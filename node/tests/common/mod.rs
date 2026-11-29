//! What the tests run the node against: a test edge (checks the PROXY header and its signature,
//! then answers as Drema's server would, over real TLS or raw), a mock API (heartbeats and the
//! signed list), and the node itself as a separate process.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, dead_code)]

use std::collections::HashSet;
use std::io::{BufRead, BufReader};
use std::net::SocketAddr;
use std::pin::Pin;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicU8, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use drema_node::key::NodeKey;
use drema_node::proxy_v2;
use drema_node::sni::{self, Hello};
use ring::signature::KeyPair as _;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

pub fn raise_limit() {
    drema_node::node::raise_file_limit();
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

// ---------- TLS material ----------

pub struct Tls {
    pub server: Arc<rustls::ServerConfig>,
    pub client: Arc<rustls::ClientConfig>,
    pub ca_pem: String,
}

pub fn tls() -> Tls {
    let names = vec!["drema.chat".to_string(), "newname.example".to_string(), "quietpier.top".to_string()];
    let ck = rcgen::generate_simple_self_signed(names).unwrap();
    let cert_der = ck.cert.der().clone();
    let key_der = rustls::pki_types::PrivateKeyDer::Pkcs8(ck.signing_key.serialize_der().into());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Tls { server: Arc::new(server), client: Arc::new(client), ca_pem: ck.cert.pem() }
}

// ---------- the edge ----------

/// A stream that gives back bytes already read before the rest.
pub struct Prefixed<S> {
    prefix: Vec<u8>,
    at: usize,
    inner: S,
}

impl<S: AsyncRead + Unpin> AsyncRead for Prefixed<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.at < self.prefix.len() {
            let n = (self.prefix.len() - self.at).min(buf.remaining());
            let at = self.at;
            buf.put_slice(&self.prefix[at..at + n]);
            self.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Prefixed<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub const NORMAL: u8 = 0;
/// Accepts and reads, never answers (a path that hangs).
pub const SILENT: u8 = 1;
/// Answers, but a file stops after 11 000 bytes (the path that freezes mid-file).
pub const FREEZE: u8 = 2;

#[derive(Default)]
pub struct EdgeLog {
    pub sources: Mutex<Vec<SocketAddr>>,
    pub accepted: AtomicU64,
    pub verified: AtomicU64,
    pub bad: AtomicU64,
    pub local: AtomicU64,
    pub nonces: Mutex<HashSet<[u8; 12]>>,
}

pub struct Edge {
    pub addr: SocketAddr,
    pub mode: Arc<AtomicU8>,
    /// Seconds the edge's clock is ahead of this machine's.
    pub skew: Arc<AtomicI64>,
    pub log: Arc<EdgeLog>,
    key: NodeKey,
    tls: Arc<rustls::ServerConfig>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Edge {
    pub async fn start(key: &NodeKey, tls: &Tls) -> Arc<Edge> {
        Edge::start_at(key, tls, "127.0.0.1:0".parse().unwrap()).await
    }

    pub async fn start_at(key: &NodeKey, tls: &Tls, at: SocketAddr) -> Arc<Edge> {
        let listener = TcpListener::bind(at).await.unwrap();
        let edge = Arc::new(Edge {
            addr: listener.local_addr().unwrap(),
            mode: Arc::new(AtomicU8::new(NORMAL)),
            skew: Arc::new(AtomicI64::new(0)),
            log: Arc::new(EdgeLog::default()),
            key: key.clone(),
            tls: tls.server.clone(),
            task: Mutex::new(None),
        });
        edge.run(listener);
        edge
    }

    fn run(self: &Arc<Self>, listener: TcpListener) {
        let me = self.clone();
        let task = tokio::spawn(async move {
            let mut conns = tokio::task::JoinSet::new();
            loop {
                let Ok((s, _)) = listener.accept().await else { continue };
                me.log.accepted.fetch_add(1, SeqCst);
                let me2 = me.clone();
                conns.spawn(async move { me2.serve(s).await });
                while conns.try_join_next().is_some() {}
            }
        });
        *self.task.lock().unwrap() = Some(task);
    }

    /// Like a crashed process: the port refuses and every open connection is cut.
    pub fn kill(&self) {
        if let Some(t) = self.task.lock().unwrap().take() {
            t.abort();
        }
    }

    pub async fn restart(self: &Arc<Self>) {
        self.kill();
        let mut tries = 0;
        let listener = loop {
            match TcpListener::bind(self.addr).await {
                Ok(l) => break l,
                Err(_) if tries < 100 => {
                    tries += 1;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("rebind {}: {e}", self.addr),
            }
        };
        self.run(listener);
    }

    async fn serve(&self, mut s: TcpStream) {
        let _ = s.set_nodelay(true);
        // The PROXY header, exactly, so nothing after it is read.
        let mut head = [0u8; 16];
        if tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut head))
            .await
            .map(|r| r.is_err())
            .unwrap_or(true)
        {
            return;
        }
        let len = u16::from_be_bytes([head[14], head[15]]) as usize;
        if len > 512 {
            self.log.bad.fetch_add(1, SeqCst);
            return;
        }
        let mut header = head.to_vec();
        header.resize(16 + len, 0);
        if s.read_exact(&mut header[16..]).await.is_err() {
            return;
        }
        let parsed = match proxy_v2::parse(&header) {
            Ok(Some(p)) => p,
            _ => {
                self.log.bad.fetch_add(1, SeqCst);
                return;
            }
        };
        let edge_now = (now() as i64 + self.skew.load(SeqCst)) as u64;
        if parsed.verify(&self.key, edge_now, 120).is_err() || !self.log.nonces.lock().unwrap().insert(parsed.nonce) {
            self.log.bad.fetch_add(1, SeqCst);
            return;
        }
        self.log.verified.fetch_add(1, SeqCst);
        match parsed.command {
            proxy_v2::Command::Proxy { source, .. } => self.log.sources.lock().unwrap().push(source),
            proxy_v2::Command::Local => {
                self.log.local.fetch_add(1, SeqCst);
            }
        }
        if self.mode.load(SeqCst) == SILENT {
            let mut sink = [0u8; 4096];
            while let Ok(n) = s.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
            return;
        }
        // The ClientHello: raw tests use www.drema.chat with a made-up hello; anything else is TLS.
        let mut hello = Vec::new();
        let mut chunk = [0u8; 4096];
        let name = loop {
            match sni::parse(&hello, 64 * 1024) {
                Ok(Hello::Complete { sni }) => break sni,
                Ok(Hello::Incomplete) => {}
                Err(_) => return,
            }
            match s.read(&mut chunk).await {
                Ok(n) if n > 0 => hello.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        if name.as_deref() == Some("www.drema.chat") {
            // Raw: one byte to say the tunnel is up, then an echo.
            if s.write_all(b"S").await.is_err() {
                return;
            }
            let (mut r, mut w) = s.into_split();
            let _ = tokio::io::copy(&mut r, &mut w).await;
            return;
        }
        let stream = Prefixed { prefix: hello, at: 0, inner: s };
        let acceptor = tokio_rustls::TlsAcceptor::from(self.tls.clone());
        let Ok(Ok(mut tls)) = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await else {
            return;
        };
        let mut first = vec![0u8; 16 * 1024];
        let n = match tls.read(&mut first).await {
            Ok(n) if n > 0 => n,
            _ => return,
        };
        first.truncate(n);
        if first.starts_with(b"GET ") {
            let size = 300_000usize;
            let _ = tls
                .write_all(
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nContent-Type: application/wasm\r\n\r\n")
                        .as_bytes(),
                )
                .await;
            let body = vec![b'x'; size];
            if self.mode.load(SeqCst) == FREEZE {
                let _ = tls.write_all(&body[..11_000]).await;
                let _ = tls.flush().await;
                tokio::time::sleep(Duration::from_secs(3600)).await;
                return;
            }
            let _ = tls.write_all(&body).await;
            let _ = tls.shutdown().await;
            return;
        }
        // Each write is flushed: rustls may otherwise keep the tail of the echo while this waits to read.
        if tls.write_all(&first).await.is_err() || tls.flush().await.is_err() {
            return;
        }
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tls.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    if tls.write_all(&buf[..n]).await.is_err() || tls.flush().await.is_err() {
                        return;
                    }
                }
                _ => {
                    let _ = tls.shutdown().await;
                    return;
                }
            }
        }
    }
}

// ---------- clients ----------

/// A TLS connection through the node to the edge's echo.
pub async fn tls_client(
    node: SocketAddr,
    tls: &Tls,
    sni: &str,
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(node).await?;
    tcp.set_nodelay(true)?;
    let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
    let connector = tokio_rustls::TlsConnector::from(tls.client.clone());
    match tokio::time::timeout(Duration::from_secs(20), connector.connect(name, tcp)).await {
        Ok(r) => r,
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS handshake timed out")),
    }
}

/// Sends `size` bytes of noise and checks the echo is the same, byte for byte.
pub async fn echo_check(node: SocketAddr, tls: &Tls, size: usize) -> Result<(), String> {
    let stream = tls_client(node, tls, "drema.chat").await.map_err(|e| format!("connect: {e}"))?;
    let (mut r, mut w) = tokio::io::split(stream);
    let data: Vec<u8> = (0..size).map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_left(7) as u8).collect();
    let expected = ring::digest::digest(&ring::digest::SHA256, &data);
    let writer = tokio::spawn(async move {
        for chunk in data.chunks(50_000) {
            w.write_all(chunk).await?;
        }
        w.flush().await?;
        Ok::<_, std::io::Error>(w)
    });
    let mut got = Vec::with_capacity(size);
    let mut buf = vec![0u8; 64 * 1024];
    while got.len() < size {
        match tokio::time::timeout(Duration::from_secs(20), r.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => got.extend_from_slice(&buf[..n]),
            other => return Err(format!("read after {} bytes: {other:?}", got.len())),
        }
    }
    let _ = writer.await;
    if ring::digest::digest(&ring::digest::SHA256, &got).as_ref() != expected.as_ref() {
        return Err("the echo differs".into());
    }
    Ok(())
}

/// A raw tunnel: a made-up ClientHello for www.drema.chat; the edge answers one byte.
pub async fn raw_tunnel(node: SocketAddr) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(node).await?;
    s.write_all(&sni::build_client_hello(Some("www.drema.chat"), 0)).await?;
    let mut b = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(20), s.read_exact(&mut b)).await {
        Ok(Ok(_)) if b[0] == b'S' => Ok(s),
        Ok(Ok(_)) => Err(std::io::Error::other("wrong answer")),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer")),
    }
}

/// Whether the node closes a connection after `payload` without anything coming back.
pub async fn closed_without_answer(node: SocketAddr, payload: &[u8]) -> bool {
    let Ok(mut s) = TcpStream::connect(node).await else { return true };
    let _ = s.write_all(payload).await;
    let mut b = [0u8; 16];
    matches!(tokio::time::timeout(Duration::from_secs(15), s.read(&mut b)).await, Ok(Ok(0)) | Ok(Err(_)))
}

// ---------- the mock API ----------

pub struct Api {
    pub addr: SocketAddr,
    pub beats: Mutex<Vec<(bool, Value)>>,
    pub date_offset: AtomicI64,
    pub status: Mutex<String>,
    pub list: Mutex<Option<Vec<u8>>>,
    pub down: AtomicBool,
    pub refuse: AtomicBool,
    key: NodeKey,
}

pub struct ListKey {
    pair: ring::signature::Ed25519KeyPair,
}

impl ListKey {
    pub fn new() -> ListKey {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        ListKey { pair: ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap() }
    }
    pub fn public(&self) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(self.pair.public_key().as_ref())
    }
    pub fn sign(&self, list: &Value) -> Vec<u8> {
        use base64::Engine as _;
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let payload = list.to_string().into_bytes();
        let mut signed = drema_node::directory::CONTEXT.to_vec();
        signed.extend_from_slice(&payload);
        let sig = self.pair.sign(&signed);
        serde_json::json!({"list": b.encode(&payload), "signature": b.encode(sig.as_ref())}).to_string().into_bytes()
    }
}

impl Api {
    pub async fn start(key: &NodeKey) -> Arc<Api> {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = Arc::new(Api {
            addr: listener.local_addr().unwrap(),
            beats: Mutex::new(Vec::new()),
            date_offset: AtomicI64::new(0),
            status: Mutex::new("active".into()),
            list: Mutex::new(None),
            down: AtomicBool::new(false),
            refuse: AtomicBool::new(false),
            key: key.clone(),
        });
        let me = api.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else { continue };
                let me = me.clone();
                tokio::spawn(async move { me.serve(s).await });
            }
        });
        api
    }

    pub fn url(&self) -> String {
        format!("http://{}/api", self.addr)
    }

    pub fn list_url(&self) -> String {
        format!("http://{}/servers.json", self.addr)
    }

    async fn serve(&self, mut s: TcpStream) {
        if self.down.load(SeqCst) {
            return;
        }
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let head_end = loop {
            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break i;
            }
            match s.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let len: usize = head
            .lines()
            .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap_or(0)))
            .unwrap_or(0);
        let mut body = buf[head_end + 4..].to_vec();
        while body.len() < len {
            match s.read(&mut chunk).await {
                Ok(n) if n > 0 => body.extend_from_slice(&chunk[..n]),
                _ => return,
            }
        }
        let first = head.lines().next().unwrap_or_default().to_string();
        let date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(0)).to_string();
        let offset = self.date_offset.load(SeqCst);
        let date = if offset == 0 {
            date
        } else {
            let t = if offset > 0 {
                SystemTime::now() + Duration::from_secs(offset as u64)
            } else {
                SystemTime::now() - Duration::from_secs((-offset) as u64)
            };
            httpdate::fmt_http_date(t)
        };
        let (status, out) = if first.starts_with("POST /api/v1/nodes/heartbeat ") {
            let auth =
                head.lines().find_map(|l| l.strip_prefix("Authorization: ").map(|v| v.to_string())).unwrap_or_default();
            let ok =
                drema_node::heartbeat::check_authorization(&self.key, &auth, "POST", "/api/v1/nodes/heartbeat", &body)
                    .is_some();
            let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            self.beats.lock().unwrap().push((ok, v));
            if self.refuse.load(SeqCst) || !ok {
                ("401 Unauthorized", "{\"ok\":false}".to_string())
            } else {
                ("200 OK", serde_json::json!({"ok": true, "status": *self.status.lock().unwrap()}).to_string())
            }
        } else if first.starts_with("GET /servers.json ") {
            match self.list.lock().unwrap().clone() {
                Some(l) => ("200 OK", String::from_utf8(l).unwrap()),
                None => ("404 Not Found", String::new()),
            }
        } else {
            ("404 Not Found", String::new())
        };
        let resp = format!("HTTP/1.1 {status}\r\nDate: {date}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}", out.len());
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.shutdown().await;
    }
}

// ---------- the node process ----------

pub struct NodeProc {
    child: Child,
    watcher: Option<Child>,
    rss_latest: Arc<AtomicU64>,
    rss_peak: Arc<AtomicU64>,
    pub pid: u32,
    pub lines: Arc<Mutex<Vec<Value>>>,
    pub addr: SocketAddr,
    pub health: SocketAddr,
}

pub fn base_env(key: &NodeKey, edges: &[&Edge], api: &Api, list_key: &ListKey) -> Vec<(String, String)> {
    let upstream = edges.iter().map(|e| e.addr.to_string()).collect::<Vec<_>>().join(",");
    vec![
        ("DREMA_NODE_KEY".into(), key.encode()),
        ("DREMA_LISTEN".into(), "127.0.0.1:0".into()),
        ("DREMA_HEALTH_LISTEN".into(), "127.0.0.1:0".into()),
        ("DREMA_UPSTREAM".into(), upstream),
        ("DREMA_API".into(), api.url()),
        ("DREMA_DIRECTORIES".into(), api.list_url()),
        ("DREMA_DIRECTORY_KEY".into(), list_key.public()),
        ("DREMA_PROBE_URL".into(), "off".into()),
        ("DREMA_HEARTBEAT_SECONDS".into(), "1".into()),
        ("DREMA_STATS_SECONDS".into(), "5".into()),
        ("DREMA_STATE_DIR".into(), "off".into()),
    ]
}

pub fn set(env: &mut Vec<(String, String)>, k: &str, v: &str) {
    env.retain(|(name, _)| name != k);
    env.push((k.into(), v.into()));
}

impl NodeProc {
    pub fn spawn(env: &[(String, String)]) -> NodeProc {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_drema-node"));
        cmd.env_clear().stdout(Stdio::piped()).stderr(Stdio::inherit());
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let pid = child.id();
        let stdout = child.stdout.take().unwrap();
        let lines = Arc::new(Mutex::new(Vec::new()));
        let l2 = lines.clone();
        let echo = std::env::var("NODE_LOG").is_ok();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if echo {
                    eprintln!("node: {line}");
                }
                if let Ok(v) = serde_json::from_str::<Value>(&line) {
                    l2.lock().unwrap().push(v);
                }
            }
        });
        // The node's memory is sampled by a process started now: once the tests hold thousands of
        // descriptors, macOS refuses to spawn new processes from this one.
        let rss_latest = Arc::new(AtomicU64::new(0));
        let rss_peak = Arc::new(AtomicU64::new(0));
        let mut watcher = Command::new("sh")
            .args(["-c", &format!("while kill -0 {pid} 2>/dev/null; do ps -o rss= -p {pid}; sleep 0.1; done")])
            .stdout(Stdio::piped())
            .spawn()
            .ok();
        if let Some(out) = watcher.as_mut().and_then(|w| w.stdout.take()) {
            let (latest, peak) = (rss_latest.clone(), rss_peak.clone());
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines() {
                    let Ok(line) = line else { break };
                    if let Ok(kb) = line.trim().parse::<u64>() {
                        latest.store(kb, SeqCst);
                        peak.fetch_max(kb, SeqCst);
                    }
                }
            });
        }
        NodeProc {
            child,
            watcher,
            rss_latest,
            rss_peak,
            pid,
            lines,
            addr: "0.0.0.0:0".parse().unwrap(),
            health: "0.0.0.0:0".parse().unwrap(),
        }
    }

    pub fn start(env: &[(String, String)]) -> NodeProc {
        let mut n = NodeProc::spawn(env);
        let tls = n
            .wait_event(|v| v["event"] == "listening" && v["what"] == "tls", Duration::from_secs(15))
            .expect("node listens");
        let health = n
            .wait_event(|v| v["event"] == "listening" && v["what"] == "health", Duration::from_secs(15))
            .expect("health listens");
        n.addr = tls["address"].as_str().unwrap().parse().unwrap();
        n.health = health["address"].as_str().unwrap().parse().unwrap();
        n
    }

    pub fn wait_event(&self, pred: impl Fn(&Value) -> bool, wait: Duration) -> Option<Value> {
        let until = Instant::now() + wait;
        loop {
            if let Some(v) = self.lines.lock().unwrap().iter().find(|v| pred(v)) {
                return Some(v.clone());
            }
            if Instant::now() > until {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn events(&self, name: &str) -> Vec<Value> {
        self.lines.lock().unwrap().iter().filter(|v| v["event"] == name).cloned().collect()
    }

    pub fn status(&self) -> Value {
        let (_, body) = drema_node::health::ask(&self.health.to_string()).unwrap();
        serde_json::from_str(&body).unwrap()
    }

    pub fn health_code(&self) -> Option<u16> {
        drema_node::health::ask(&self.health.to_string()).ok().map(|(c, _)| c)
    }

    /// The node's resident memory, KiB, sampled every 100 ms.
    pub fn rss_kb(&self) -> u64 {
        std::thread::sleep(Duration::from_millis(250));
        self.rss_latest.load(SeqCst)
    }

    pub fn peak_kb(&self) -> u64 {
        self.rss_peak.load(SeqCst)
    }

    pub fn reset_peak(&self) {
        self.rss_peak.store(0, SeqCst);
    }

    pub fn signal(&self, sig: &str) {
        let _ = Command::new("kill").args([&format!("-{sig}"), &self.pid.to_string()]).status();
    }

    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn wait_exit(&mut self, wait: Duration) -> Option<ExitStatus> {
        let until = Instant::now() + wait;
        loop {
            if let Ok(Some(s)) = self.child.try_wait() {
                return Some(s);
            }
            if Instant::now() > until {
                return None;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Waits until the status satisfies `pred`.
    pub fn wait_status(&self, pred: impl Fn(&Value) -> bool, wait: Duration) -> Value {
        let until = Instant::now() + wait;
        loop {
            let s = self.status();
            if pred(&s) || Instant::now() > until {
                return s;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for NodeProc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(w) = self.watcher.as_mut() {
            let _ = w.kill();
            let _ = w.wait();
        }
    }
}

pub struct World {
    pub key: NodeKey,
    pub tls: Tls,
    pub list_key: ListKey,
    pub api: Arc<Api>,
}

pub async fn world() -> World {
    raise_limit();
    let key = NodeKey::generate().unwrap();
    let api = Api::start(&key).await;
    World { tls: tls(), list_key: ListKey::new(), api, key }
}
