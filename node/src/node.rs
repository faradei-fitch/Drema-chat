//! The node as a whole: shared state, the listeners, the supervised background tasks, the
//! watchdog and the drain on SIGTERM.

use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::json;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{Config, BUILTIN_NAMES};
use crate::limits::{Limits, Refusal};
use crate::pool::Pool;
use crate::stats::{bump, rss_bytes, Stats};
use crate::upstream::Upstreams;
use crate::{directory, health, heartbeat, log, port, probe, relay};

pub struct Node {
    pub config: Config,
    pub stats: Stats,
    pub limits: Arc<Limits>,
    pub pool: Arc<Pool>,
    pub upstreams: Upstreams,
    allowed: RwLock<Arc<HashSet<String>>>,
    /// API addresses from the signed list (after `config.api`).
    pub apis: RwLock<Vec<String>>,
    pub list_serial: AtomicU64,
    pub server_status: Mutex<String>,
    /// Seconds to add to this machine's clock, learnt from the API's `Date`.
    pub clock_offset: AtomicI64,
    pub sem: Arc<Semaphore>,
    pub shedding: AtomicBool,
    pub listening: AtomicBool,
    /// The port devices come to, once it is bound (0 before).
    pub port: AtomicU16,
    pub cpu: crate::stats::CpuMeter,
    pub draining: AtomicBool,
    pub stop: CancellationToken,
    pub force: CancellationToken,
    pub tracker: TaskTracker,
    /// Milliseconds since `stats.started`, written every second by the runtime.
    pub tick: Arc<AtomicU64>,
    pub tls: Arc<rustls::ClientConfig>,
}

impl Node {
    pub fn new(config: Config) -> Result<Arc<Node>, String> {
        let tls = crate::http::tls_config(config.extra_ca.as_deref())?;
        Ok(Arc::new(Node {
            limits: Limits::new(config.per_ip_conns, config.per_net_conns, config.per_ip_rate, config.table_size),
            pool: Pool::new(1024),
            upstreams: Upstreams::new(config.upstreams.clone()),
            allowed: RwLock::new(Arc::new(BUILTIN_NAMES.iter().map(|s| s.to_string()).collect())),
            apis: RwLock::new(Vec::new()),
            list_serial: AtomicU64::new(0),
            server_status: Mutex::new("unknown".into()),
            clock_offset: AtomicI64::new(0),
            sem: Arc::new(Semaphore::new(config.max_conns)),
            shedding: AtomicBool::new(false),
            listening: AtomicBool::new(false),
            port: AtomicU16::new(0),
            cpu: crate::stats::CpuMeter::default(),
            draining: AtomicBool::new(false),
            stop: CancellationToken::new(),
            force: CancellationToken::new(),
            tracker: TaskTracker::new(),
            tick: Arc::new(AtomicU64::new(0)),
            stats: Stats::default(),
            tls,
            config,
        }))
    }

    pub fn allowed(&self) -> Arc<HashSet<String>> {
        self.allowed.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn set_allowed(&self, names: HashSet<String>) {
        *self.allowed.write().unwrap_or_else(|p| p.into_inner()) = Arc::new(names);
    }

    pub fn now_unix(&self) -> u64 {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) as i64;
        now.saturating_add(self.clock_offset.load(Relaxed)).max(0) as u64
    }

    /// The port devices come to: the bound one, or the configured one before it is bound.
    pub fn public_port(&self) -> u16 {
        match self.port.load(Relaxed) {
            0 => self.config.listen.port(),
            p => p,
        }
    }

    pub fn status(&self) -> String {
        self.server_status.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// Whether the runtime ticked within the last few seconds.
    pub fn alive(&self) -> bool {
        let now = self.stats.started.elapsed().as_millis() as u64;
        now.saturating_sub(self.tick.load(Relaxed)) < 5_000
    }

    pub fn summary(&self) -> serde_json::Value {
        let mut s = self.stats.snapshot();
        if let Some(map) = s.as_object_mut() {
            map.insert("version".into(), json!(env!("CARGO_PKG_VERSION")));
            map.insert("node".into(), json!(self.config.key.short_id()));
            map.insert("server_status".into(), json!(self.status()));
            map.insert("max_conns".into(), json!(self.config.max_conns));
            map.insert("upstream".into(), self.upstreams.snapshot());
            map.insert("list_serial".into(), json!(self.list_serial.load(Relaxed)));
            map.insert("allowed_names".into(), json!(self.allowed().len()));
            map.insert("rss_mb".into(), json!(rss_bytes().map(|b| b / (1024 * 1024))));
            map.insert("shedding".into(), json!(self.shedding.load(Relaxed)));
            map.insert("draining".into(), json!(self.draining.load(Relaxed)));
            map.insert("tracked_addresses".into(), json!(self.limits.tracked()));
        }
        s
    }
}

/// Runs a task forever: if it panics or ends, it is started again (unless the node stops).
pub fn supervise<F, Fut>(node: &Arc<Node>, name: &'static str, make: F)
where
    F: Fn(Arc<Node>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let node = node.clone();
    tokio::spawn(async move {
        loop {
            let result = tokio::spawn(make(node.clone())).await;
            if node.stop.is_cancelled() {
                return;
            }
            match result {
                Err(e) if e.is_panic() => {
                    bump(&node.stats.task_panics);
                    log::error("task_panicked", json!({"task": name}));
                }
                _ => log::warn("task_ended", json!({"task": name})),
            }
            sleep(Duration::from_millis(200)).await;
        }
    });
}

pub fn bind(addr: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    TcpListener::from_std(socket.into())
}

/// Binds `addr` (again and again until it works) and hands each connection to `on_accept`.
pub async fn listen<F>(node: Arc<Node>, addr: SocketAddr, what: &'static str, stop: CancellationToken, on_accept: F)
where
    F: Fn(&Arc<Node>, TcpStream, SocketAddr),
{
    let mut last_warning: Option<Instant> = None;
    loop {
        if stop.is_cancelled() {
            return;
        }
        match bind(addr) {
            Ok(listener) => {
                serve(&node, listener, what, &stop, &on_accept).await;
                return;
            }
            Err(e) => {
                if last_warning.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                    log::warn(
                        "bind_failed",
                        json!({"what": what, "address": addr.to_string(), "error": e.to_string()}),
                    );
                    last_warning = Some(Instant::now());
                }
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = sleep(Duration::from_secs(2)) => {}
                }
            }
        }
    }
}

/// Takes connections on a bound listener until `stop`.
async fn serve<F>(node: &Arc<Node>, listener: TcpListener, what: &'static str, stop: &CancellationToken, on_accept: &F)
where
    F: Fn(&Arc<Node>, TcpStream, SocketAddr),
{
    let actual = listener.local_addr().ok();
    log::info("listening", json!({"what": what, "address": actual.map(|a| a.to_string()).unwrap_or_default()}));
    if what == "tls" {
        if let Some(a) = actual {
            node.port.store(a.port(), Relaxed);
        }
        node.listening.store(true, Relaxed);
    }
    accept_loop(node, listener, stop, on_accept).await;
    if what == "tls" {
        node.listening.store(false, Relaxed);
    }
}

async fn accept_loop<F>(node: &Arc<Node>, listener: TcpListener, stop: &CancellationToken, on_accept: &F)
where
    F: Fn(&Arc<Node>, TcpStream, SocketAddr),
{
    let mut last_warning: Option<Instant> = None;
    loop {
        let accepted = tokio::select! {
            _ = stop.cancelled() => return,
            r = listener.accept() => r,
        };
        match accepted {
            Ok((stream, peer)) => on_accept(node, stream, peer),
            Err(e) => {
                // Out of file descriptors and the like: wait a little and go on.
                bump(&node.stats.accept_errors);
                if last_warning.is_none_or(|t| t.elapsed() > Duration::from_secs(10)) {
                    log::warn("accept_failed", json!({"error": e.to_string()}));
                    last_warning = Some(Instant::now());
                }
                sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// A device's connection at :443: admitted or closed at once.
fn admit_tls(node: &Arc<Node>, stream: TcpStream, peer: SocketAddr) {
    let s = &node.stats;
    let Ok(permit) = node.sem.clone().try_acquire_owned() else {
        bump(&s.rejected_capacity);
        return;
    };
    if node.shedding.load(Relaxed) {
        bump(&s.rejected_memory);
        return;
    }
    let admission = match node.limits.admit(peer.ip()) {
        Ok(a) => a,
        Err(Refusal::TableFull) => {
            bump(&s.rejected_capacity);
            return;
        }
        Err(_) => {
            bump(&s.rejected_per_ip);
            return;
        }
    };
    let local = stream.local_addr().unwrap_or(node.config.listen);
    node.tracker.spawn(relay::handle(node.clone(), stream, peer, local, permit, admission));
}

pub fn raise_file_limit() {
    use rustix::process::{getrlimit, setrlimit, Resource};
    let mut limit = getrlimit(Resource::Nofile);
    if let Some(max) = limit.maximum {
        // macOS refuses more than OPEN_MAX for the soft limit even when the hard one is unlimited.
        let want = if cfg!(target_os = "macos") { max.min(61_440) } else { max };
        if limit.current.is_none_or(|c| c < want) {
            limit.current = Some(want);
            let _ = setrlimit(Resource::Nofile, limit);
        }
    } else if cfg!(target_os = "macos") {
        limit.current = Some(61_440);
        let _ = setrlimit(Resource::Nofile, limit);
    }
}

fn start_watchdog(node: &Arc<Node>) {
    let tick = node.tick.clone();
    let started = node.stats.started;
    tokio::spawn(async move {
        loop {
            tick.store(started.elapsed().as_millis() as u64, Relaxed);
            sleep(Duration::from_secs(1)).await;
        }
    });
    let tick = node.tick.clone();
    let limit = node.config.watchdog.as_millis() as u64;
    let spawned = std::thread::Builder::new().name("watchdog".into()).spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        let now = started.elapsed().as_millis() as u64;
        let last = tick.load(Relaxed);
        if now.saturating_sub(last) > limit {
            log::error("wedged", json!({"silent_ms": now.saturating_sub(last)}));
            std::process::exit(70);
        }
    });
    if let Err(e) = spawned {
        log::warn("watchdog_not_started", json!({"error": e.to_string()}));
    }
}

async fn memory_watch(node: Arc<Node>) {
    let high = node.config.memory_limit / 100 * 85;
    let low = node.config.memory_limit / 100 * 75;
    loop {
        if let Some(rss) = rss_bytes() {
            let shedding = node.shedding.load(Relaxed);
            if !shedding && rss > high {
                node.shedding.store(true, Relaxed);
                log::warn("memory_high", json!({"rss_mb": rss >> 20, "limit_mb": node.config.memory_limit >> 20}));
            } else if shedding && rss < low {
                node.shedding.store(false, Relaxed);
                log::info("memory_ok", json!({"rss_mb": rss >> 20}));
            }
        }
        sleep(Duration::from_secs(1)).await;
    }
}

async fn stats_log(node: Arc<Node>) {
    loop {
        sleep(node.config.stats_interval).await;
        log::info("stats", node.summary());
    }
}

async fn sweep(node: Arc<Node>) {
    loop {
        sleep(Duration::from_secs(10)).await;
        node.limits.sweep();
    }
}

async fn dns(node: Arc<Node>) {
    loop {
        node.upstreams.refresh().await;
        // Until something resolves, look again soon.
        let wait = if node.upstreams.is_empty() { Duration::from_secs(2) } else { node.config.dns_interval };
        sleep(crate::rand::jitter(wait, 0.1)).await;
    }
}

async fn signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            return tokio::select! {
                _ = term.recv() => "SIGTERM",
                _ = tokio::signal::ctrl_c() => "SIGINT",
            };
        }
    }
    let _ = tokio::signal::ctrl_c().await;
    "SIGINT"
}

/// Runs until SIGTERM/SIGINT and the drain after it. Returns the exit code.
pub async fn run(config: Config) -> i32 {
    let node = match Node::new(config) {
        Ok(n) => n,
        Err(e) => {
            log::error("config", json!({"error": e}));
            return 78;
        }
    };
    let c = &node.config;
    log::info(
        "starting",
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "node": c.key.short_id(),
            "listen": if c.listen_auto { format!("{}:auto", c.listen.ip()) } else { c.listen.to_string() },
            "upstream": c.upstreams,
            "api": c.api,
            "max_conns": c.max_conns,
            "memory_limit_mb": c.memory_limit >> 20,
            "probe": c.probe_url.is_some(),
        }),
    );
    start_watchdog(&node);
    node.upstreams.refresh().await;
    let listen = c.listen;
    supervise(&node, "listener", move |n| listen_tls(n, listen));
    if let Some(addr) = c.http_listen {
        supervise(&node, "http", move |n| health::serve_http(n, addr));
    }
    supervise(&node, "health", health::serve_health);
    supervise(&node, "dns", dns);
    supervise(&node, "probe", probe::run);
    supervise(&node, "heartbeat", heartbeat::run);
    supervise(&node, "directory", directory::run);
    supervise(&node, "memory", memory_watch);
    supervise(&node, "stats", stats_log);
    supervise(&node, "sweep", sweep);

    let why = signal().await;
    node.draining.store(true, Relaxed);
    node.stop.cancel();
    node.tracker.close();
    log::info("draining", json!({"signal": why, "open": node.stats.conns_open.load(Relaxed)}));
    let drained = tokio::select! {
        _ = node.tracker.wait() => true,
        _ = sleep(node.config.drain) => false,
        _ = signal() => false,
    };
    if !drained {
        node.force.cancel();
        let _ = tokio::time::timeout(Duration::from_secs(2), node.tracker.wait()).await;
    }
    log::info("stopped", json!({"drained": drained, "open": node.stats.conns_open.load(Relaxed)}));
    0
}

async fn listen_tls(node: Arc<Node>, addr: SocketAddr) {
    let stop = node.stop.clone();
    if !node.config.listen_auto {
        listen(node, addr, "tls", stop, admit_tls).await;
        return;
    }
    // A port of its own choosing (docs/community-nodes.md, «Порт»): the one bound before (after a
    // restart of this task) or remembered, else the first of `AUTO_PORTS` that is free, else a free
    // high port. Remembered on the state volume, so the node keeps its port across restarts.
    let mut last_warning: Option<Instant> = None;
    loop {
        if stop.is_cancelled() {
            return;
        }
        let before = node.port.load(Relaxed);
        let remembered = node.config.state_dir.as_deref().and_then(port::remembered);
        match port::choose(addr.ip(), [before, remembered.unwrap_or(0)], crate::config::AUTO_PORTS) {
            Ok((listener, chosen)) => {
                if Some(chosen) != remembered {
                    if let Some(dir) = node.config.state_dir.as_deref() {
                        if let Err(e) = port::remember(dir, chosen) {
                            log::warn("state_not_saved", json!({"error": e.to_string()}));
                        }
                    }
                }
                if before != 0 && before != chosen {
                    log::warn("port_changed", json!({"from": before, "to": chosen}));
                }
                serve(&node, listener, "tls", &stop, &admit_tls).await;
                return;
            }
            Err(e) => {
                if last_warning.is_none_or(|t| t.elapsed() > Duration::from_secs(30)) {
                    log::warn(
                        "bind_failed",
                        json!({"what": "tls", "address": addr.ip().to_string(), "error": e.to_string()}),
                    );
                    last_warning = Some(Instant::now());
                }
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = sleep(Duration::from_secs(2)) => {}
                }
            }
        }
    }
}
