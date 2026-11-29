//! One device's connection: read its ClientHello, check the name, reach the ingress (trying
//! another address while nothing has come back yet), then pass bytes both ways until either side
//! is done, the connection idles out or reaches its limits.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::TcpStream;
use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{sleep, timeout, timeout_at, Instant};

use crate::limits::Admission;
use crate::node::Node;
use crate::pool::Pool;
use crate::proxy_v2::{self, Command};
use crate::sni::{self, Hello, HelloError};
use crate::stats::bump;
use crate::{log, rand};

/// Bytes the client may send after its ClientHello before the first answer, kept for a retry.
const MAX_REPLAY: usize = 16 * 1024;

#[derive(Debug)]
enum Close {
    /// The client went away or broke the connection: nothing to count.
    Client,
    Timeout,
    Malformed(HelloError),
    TooLarge,
    Sni,
    Upstream,
    Idle,
    Cap,
    Lifetime,
    Done,
    Internal,
}

struct OpenGuard<'a>(&'a AtomicU64);
impl Drop for OpenGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

pub fn keepalive(stream: &TcpStream) {
    let sock = socket2::SockRef::from(stream);
    let ka = socket2::TcpKeepalive::new().with_time(Duration::from_secs(60)).with_interval(Duration::from_secs(15));
    let _ = sock.set_tcp_keepalive(&ka);
    let _ = stream.set_nodelay(true);
}

pub async fn handle(
    node: Arc<Node>,
    client: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    _permit: OwnedSemaphorePermit,
    _admission: Admission,
) {
    bump(&node.stats.conns_total);
    node.stats.conns_open.fetch_add(1, Relaxed);
    let _open = OpenGuard(&node.stats.conns_open);
    keepalive(&client);
    let close = tokio::select! {
        _ = node.force.cancelled() => Close::Done,
        c = serve(&node, client, peer, local) => c,
    };
    let s = &node.stats;
    match close {
        Close::Timeout => bump(&s.rejected_timeout),
        Close::Malformed(e) => {
            bump(&s.rejected_malformed);
            log::debug("hello_refused", serde_json::json!({"reason": e.reason()}));
        }
        Close::TooLarge => bump(&s.rejected_malformed),
        Close::Sni => bump(&s.rejected_sni),
        Close::Upstream => bump(&s.upstream_failures),
        Close::Idle => bump(&s.closed_idle),
        Close::Cap | Close::Lifetime => bump(&s.closed_cap),
        Close::Client | Close::Done | Close::Internal => {}
    }
}

async fn serve(node: &Arc<Node>, mut client: TcpStream, peer: SocketAddr, local: SocketAddr) -> Close {
    let c = &node.config;
    // 1. The ClientHello, whole, within the handshake time.
    let deadline = Instant::now() + c.handshake;
    // Buffers live on the heap and only as long as they are needed, so that a connection that
    // waits costs a small task and nothing more.
    let mut hello: Vec<u8> = Vec::with_capacity(1024);
    let mut tmp = vec![0u8; 4096];
    let sni = loop {
        match sni::parse(&hello, c.max_hello) {
            Ok(Hello::Complete { sni }) => break sni,
            Ok(Hello::Incomplete) => {}
            Err(e) => return Close::Malformed(e),
        }
        if hello.len() >= c.max_hello + 1024 {
            return Close::TooLarge;
        }
        let room = (c.max_hello + 1024 - hello.len()).min(tmp.len());
        let Some(slot) = tmp.get_mut(..room) else { return Close::Internal };
        match timeout_at(deadline, client.read(slot)).await {
            Err(_) => return Close::Timeout,
            Ok(Err(_)) | Ok(Ok(0)) => return Close::Client,
            Ok(Ok(n)) => hello.extend_from_slice(slot.get(..n).unwrap_or_default()),
        }
    };
    drop(tmp);
    hello.shrink_to_fit();
    let allowed = match &sni {
        Some(name) => node.allowed().contains(name),
        None => false,
    };
    if !allowed {
        return Close::Sni;
    }
    // 2. The ingress.
    let (upstream, first) = match connect(node, &mut client, hello, peer, local).await {
        Ok(v) => v,
        Err(close) => return close,
    };
    bump(&node.stats.tunnels_total);
    // 3. Both ways.
    pass(node, client, upstream, first).await
}

enum TryError {
    /// The ingress did not answer: count it against the address, try another.
    Upstream,
    /// The client went away: stop.
    Client(Close),
}

async fn connect(
    node: &Arc<Node>,
    client: &mut TcpStream,
    mut replay: Vec<u8>,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(TcpStream, Vec<u8>), Close> {
    let mut tried: Vec<SocketAddr> = Vec::new();
    let mut replayable = true;
    for attempt in 0..node.config.attempts {
        if attempt > 0 {
            if !replayable {
                break;
            }
            bump(&node.stats.upstream_retries);
            sleep(rand::between(Duration::from_millis(50), Duration::from_millis(250))).await;
        }
        let Some(addr) = node.upstreams.pick(&tried) else { break };
        tried.push(addr);
        let started = Instant::now();
        match try_one(node, addr, client, &mut replay, &mut replayable, peer, local).await {
            Ok((stream, first, connected)) => {
                node.upstreams.done(addr, Some(connected.saturating_duration_since(started)));
                return Ok((stream, first));
            }
            Err(TryError::Upstream) => node.upstreams.done(addr, None),
            Err(TryError::Client(close)) => {
                node.upstreams.release(addr);
                return Err(close);
            }
        }
    }
    Err(Close::Upstream)
}

async fn try_one(
    node: &Arc<Node>,
    addr: SocketAddr,
    client: &mut TcpStream,
    replay: &mut Vec<u8>,
    replayable: &mut bool,
    peer: SocketAddr,
    local: SocketAddr,
) -> Result<(TcpStream, Vec<u8>, Instant), TryError> {
    let c = &node.config;
    let mut upstream = match timeout(c.connect, TcpStream::connect(addr)).await {
        Ok(Ok(s)) => s,
        _ => return Err(TryError::Upstream),
    };
    let connected = Instant::now();
    keepalive(&upstream);
    let Some(nonce) = rand::nonce12() else { return Err(TryError::Client(Close::Internal)) };
    let mut out =
        proxy_v2::encode(&c.key, &Command::Proxy { source: peer, destination: local }, node.now_unix(), nonce);
    out.extend_from_slice(replay);
    let first_deadline = Instant::now() + c.first_byte;
    match timeout_at(first_deadline, upstream.write_all(&out)).await {
        Ok(Ok(())) => {}
        _ => return Err(TryError::Upstream),
    }
    let mut ubuf = vec![0u8; 4096];
    let mut cbuf = vec![0u8; 4096];
    loop {
        tokio::select! {
            r = timeout_at(first_deadline, upstream.read(&mut ubuf)) => match r {
                Ok(Ok(n)) if n > 0 => {
                    ubuf.truncate(n);
                    ubuf.shrink_to_fit();
                    return Ok((upstream, ubuf, connected));
                }
                _ => return Err(TryError::Upstream),
            },
            r = client.read(&mut cbuf) => match r {
                Ok(n) if n > 0 => {
                    let data = cbuf.get(..n).unwrap_or_default();
                    if *replayable && replay.len() + n <= MAX_REPLAY {
                        replay.extend_from_slice(data);
                    } else {
                        *replayable = false;
                    }
                    match timeout_at(first_deadline, upstream.write_all(data)).await {
                        Ok(Ok(())) => {}
                        _ => return Err(TryError::Upstream),
                    }
                }
                _ => return Err(TryError::Client(Close::Client)),
            },
        }
    }
}

/// When the connection last moved, in milliseconds since `base`.
struct Activity {
    base: Instant,
    last: AtomicU64,
}

impl Activity {
    fn touch(&self) {
        self.last.store(self.base.elapsed().as_millis() as u64, Relaxed);
    }
    fn idle_for(&self) -> Duration {
        Duration::from_millis((self.base.elapsed().as_millis() as u64).saturating_sub(self.last.load(Relaxed)))
    }
}

async fn pass(node: &Arc<Node>, mut client: TcpStream, upstream: TcpStream, first: Vec<u8>) -> Close {
    let c = &node.config;
    match timeout(c.idle, client.write_all(&first)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Close::Client,
        Err(_) => return Close::Idle,
    }
    node.stats.bytes_down.fetch_add(first.len() as u64, Relaxed);
    let first_len = first.len() as u64;
    drop(first);
    let activity = Activity { base: Instant::now(), last: AtomicU64::new(0) };
    let (cr, cw) = client.into_split();
    let (ur, uw) = upstream.into_split();
    let cap = c.max_conn_bytes.saturating_sub(first_len);
    let up = pump(cr, uw, &node.pool, &activity, &node.stats.bytes_up, c.max_conn_bytes);
    let down = pump(ur, cw, &node.pool, &activity, &node.stats.bytes_down, cap);
    let idle = async {
        loop {
            let quiet = activity.idle_for();
            if quiet >= c.idle {
                return;
            }
            sleep(c.idle - quiet + Duration::from_millis(5)).await;
        }
    };
    let both = async {
        tokio::pin!(up);
        tokio::pin!(down);
        let (first_done, other_up) = tokio::select! {
            r = &mut up => (r, false),
            r = &mut down => (r, true),
        };
        match first_done {
            Ok(()) => {
                // One side finished cleanly: the other may finish what it was sending.
                let rest = if other_up { timeout(c.fin, &mut up).await } else { timeout(c.fin, &mut down).await };
                match rest {
                    Ok(Ok(())) | Err(_) => Close::Done,
                    Ok(Err(e)) => e,
                }
            }
            Err(e) => e,
        }
    };
    tokio::select! {
        r = both => r,
        _ = idle => Close::Idle,
        _ = sleep(c.lifetime) => Close::Lifetime,
    }
}

/// Copies one way. A buffer is taken from the pool only once there is something to read.
async fn pump(
    reader: OwnedReadHalf,
    mut writer: OwnedWriteHalf,
    pool: &Arc<Pool>,
    activity: &Activity,
    counter: &AtomicU64,
    cap: u64,
) -> Result<(), Close> {
    let mut total: u64 = 0;
    loop {
        if reader.readable().await.is_err() {
            return Err(Close::Client);
        }
        let mut buf = pool.get();
        let n = match reader.try_read(&mut buf) {
            Ok(0) => {
                let _ = writer.shutdown().await;
                return Ok(());
            }
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => return Err(Close::Client),
        };
        activity.touch();
        total += n as u64;
        if total > cap {
            return Err(Close::Cap);
        }
        if writer.write_all(buf.get(..n).unwrap_or_default()).await.is_err() {
            return Err(Close::Client);
        }
        drop(buf);
        activity.touch();
        counter.fetch_add(n as u64, Relaxed);
    }
}
