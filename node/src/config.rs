//! Settings, all from the environment (docs/community-nodes.md, «Настройка»).

use std::net::SocketAddr;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use crate::key::{KeyError, NodeKey};

/// The names a node passes on whatever the signed list says.
pub const BUILTIN_NAMES: &[&str] =
    &["drema.chat", "www.drema.chat", "quietpier.top", "calmroute.sbs", "softharbor.click", "edge1.calmroute.sbs"];

pub const DEFAULT_DIRECTORIES: &[&str] = &[
    "https://drema.chat/servers.json",
    "https://quietpier.top/servers.json",
    "https://calmroute.sbs/servers.json",
    "https://softharbor.click/servers.json",
    "https://edge1.calmroute.sbs/servers.json",
];

/// The public half of the key that signs the list of servers (the same key the apps carry).
pub const DIRECTORY_KEY: &str = "iuq1j1ZRSKmDkGVdrY3ITlc8OUoT6uikprgn38td7Kw";

pub const DEFAULT_PROBE_URL: &str = "https://drema.chat/core/drema_core_wasm_bg.wasm";

/// The ports a node tries in turn when `DREMA_LISTEN` names none (docs/community-nodes.md,
/// «Порт»): 443, then the other HTTPS ports that networks commonly let through. When all are
/// taken, a free high port.
pub const AUTO_PORTS: &[u16] = &[443, 8443, 2053, 2083, 2087, 2096];

/// Where the node remembers the port it chose, on a volume of its own.
pub const DEFAULT_STATE_DIR: &str = "/var/lib/drema-node";

#[derive(Debug, Clone)]
pub struct Config {
    pub key: NodeKey,
    pub listen: SocketAddr,
    /// No port was given: the node chooses one (`AUTO_PORTS`) on `listen`'s address.
    pub listen_auto: bool,
    /// Where the chosen port is remembered; `None` — nowhere.
    pub state_dir: Option<std::path::PathBuf>,
    pub http_listen: Option<SocketAddr>,
    pub health_listen: SocketAddr,
    pub upstreams: Vec<String>,
    pub api: String,
    pub directories: Vec<String>,
    pub directory_key: [u8; 32],
    pub directory_interval: Duration,
    pub max_conns: usize,
    pub memory_limit: u64,
    pub per_ip_conns: u32,
    pub per_net_conns: u32,
    pub per_ip_rate: u32,
    pub table_size: usize,
    pub handshake: Duration,
    pub idle: Duration,
    pub connect: Duration,
    pub first_byte: Duration,
    pub fin: Duration,
    pub lifetime: Duration,
    pub max_conn_bytes: u64,
    pub max_hello: usize,
    pub attempts: usize,
    pub drain: Duration,
    pub probe_url: Option<String>,
    pub probe_min_bytes: u64,
    pub probe_interval: Duration,
    pub probe_timeout: Duration,
    pub extra_ca: Option<String>,
    pub heartbeat_interval: Duration,
    pub dns_interval: Duration,
    pub stats_interval: Duration,
    pub watchdog: Duration,
    pub public_host: Option<String>,
    pub max_skew: u64,
}

pub type Env<'a> = &'a dyn Fn(&str) -> Option<String>;

fn text(env: Env, name: &str) -> Option<String> {
    env(name).map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn seconds(env: Env, name: &str, default: f64) -> Result<Duration, String> {
    match text(env, name) {
        None => Ok(Duration::from_secs_f64(default)),
        Some(v) => match v.parse::<f64>() {
            Ok(s) if s.is_finite() && s > 0.0 && s < 1e9 => Ok(Duration::from_secs_f64(s)),
            _ => Err(format!("{name} must be a positive number of seconds, not {v:?}")),
        },
    }
}

fn number<T: std::str::FromStr + PartialOrd + Copy>(
    env: Env,
    name: &str,
    default: T,
    min: T,
    max: T,
) -> Result<T, String> {
    match text(env, name) {
        None => Ok(default),
        Some(v) => match v.parse::<T>() {
            Ok(n) if n >= min && n <= max => Ok(n),
            _ => Err(format!("{name}: {v:?} is not a whole number in the allowed range")),
        },
    }
}

fn address(env: Env, name: &str, default: &str) -> Result<SocketAddr, String> {
    let v = text(env, name).unwrap_or_else(|| default.to_string());
    v.parse().map_err(|_| format!("{name} must be an address with a port such as [::]:443, not {v:?}"))
}

fn list(env: Env, name: &str, default: &[&str]) -> Vec<String> {
    match text(env, name) {
        Some(v) => v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        None => default.iter().map(|s| s.to_string()).collect(),
    }
}

/// `DREMA_LISTEN`: unset or `auto` — `[::]` and a port the node chooses; `<address>:auto` — that
/// address and a chosen port; an address with a port — exactly that.
fn listen_address(env: Env) -> Result<(SocketAddr, bool), String> {
    let v = text(env, "DREMA_LISTEN").unwrap_or_else(|| "auto".into());
    let bad = || format!("DREMA_LISTEN must be auto or an address with a port such as [::]:443, not {v:?}");
    if v.eq_ignore_ascii_case("auto") {
        return Ok((SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 443)), true));
    }
    if let Some(host) = v.strip_suffix(":auto") {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        let ip: std::net::IpAddr = host.parse().map_err(|_| bad())?;
        return Ok((SocketAddr::new(ip, 443), true));
    }
    v.parse().map(|a| (a, false)).map_err(|_| bad())
}

/// Whether a URL may be used: https anywhere, http only to this machine (tests).
pub fn url_allowed(url: &str) -> bool {
    match crate::http::Url::parse(url) {
        Ok(u) => u.tls || matches!(u.host.as_str(), "127.0.0.1" | "localhost" | "::1"),
        Err(_) => false,
    }
}

impl Config {
    pub fn from_env(env: Env) -> Result<Config, String> {
        let key = NodeKey::parse(&env("DREMA_NODE_KEY").unwrap_or_default()).map_err(|e: KeyError| e.to_string())?;
        let upstreams = list(env, "DREMA_UPSTREAM", &["nodes.drema.chat:8443"]);
        if upstreams.is_empty() || upstreams.iter().any(|u| !u.contains(':')) {
            return Err("DREMA_UPSTREAM must list host:port addresses".into());
        }
        let api = text(env, "DREMA_API").unwrap_or_else(|| "https://drema.chat/api".into());
        let api = api.trim_end_matches('/').to_string();
        if !url_allowed(&api) {
            return Err(format!("DREMA_API must be an https address, not {api:?}"));
        }
        let directories = list(env, "DREMA_DIRECTORIES", DEFAULT_DIRECTORIES);
        if let Some(bad) = directories.iter().find(|d| !url_allowed(d)) {
            return Err(format!("DREMA_DIRECTORIES: not an https address: {bad:?}"));
        }
        let directory_key = {
            let v = text(env, "DREMA_DIRECTORY_KEY").unwrap_or_else(|| DIRECTORY_KEY.into());
            let bytes = URL_SAFE_NO_PAD.decode(v.as_bytes()).map_err(|_| "DREMA_DIRECTORY_KEY is not base64url")?;
            <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "DREMA_DIRECTORY_KEY must be 32 bytes")?
        };
        let memory_limit = match text(env, "DREMA_MEMORY_LIMIT_MB") {
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|m| *m >= 32)
                .map(|m| m * 1024 * 1024)
                .ok_or("DREMA_MEMORY_LIMIT_MB must be a number of megabytes, at least 32")?,
            None => detect_memory(),
        };
        let max_conns = number(env, "DREMA_MAX_CONNS", default_max_conns(memory_limit), 1, 1_000_000)?;
        let probe_url = match text(env, "DREMA_PROBE_URL") {
            Some(v) if v.eq_ignore_ascii_case("off") => None,
            Some(v) => {
                if !url_allowed(&v) {
                    return Err(format!("DREMA_PROBE_URL must be an https address or off, not {v:?}"));
                }
                Some(v)
            }
            None => Some(DEFAULT_PROBE_URL.into()),
        };
        let http_listen = match text(env, "DREMA_HTTP_LISTEN") {
            None => None,
            Some(v) if v.eq_ignore_ascii_case("off") => None,
            Some(v) => Some(
                v.parse().map_err(|_| format!("DREMA_HTTP_LISTEN must be an address such as 0.0.0.0:80, not {v:?}"))?,
            ),
        };
        let (listen, listen_auto) = listen_address(env)?;
        let state_dir = match text(env, "DREMA_STATE_DIR") {
            Some(v) if v.eq_ignore_ascii_case("off") => None,
            Some(v) => Some(v.into()),
            None => Some(DEFAULT_STATE_DIR.into()),
        };
        Ok(Config {
            key,
            listen,
            listen_auto,
            state_dir,
            http_listen,
            health_listen: address(env, "DREMA_HEALTH_LISTEN", "127.0.0.1:8442")?,
            upstreams,
            api,
            directories,
            directory_key,
            directory_interval: seconds(env, "DREMA_DIRECTORY_SECONDS", 6.0 * 3600.0)?,
            max_conns,
            memory_limit,
            per_ip_conns: number(env, "DREMA_PER_IP_CONNS", 128, 1, 1_000_000)?,
            per_net_conns: number(env, "DREMA_PER_NET_CONNS", 1024, 1, 1_000_000)?,
            per_ip_rate: number(env, "DREMA_PER_IP_RATE", 200, 1, 1_000_000)?,
            table_size: number(env, "DREMA_TABLE_SIZE", 262_144, 16, 10_000_000)?,
            handshake: seconds(env, "DREMA_HANDSHAKE_SECONDS", 10.0)?,
            idle: seconds(env, "DREMA_IDLE_SECONDS", 300.0)?,
            connect: seconds(env, "DREMA_CONNECT_SECONDS", 3.0)?,
            first_byte: seconds(env, "DREMA_FIRST_BYTE_SECONDS", 5.0)?,
            fin: seconds(env, "DREMA_FIN_SECONDS", 30.0)?,
            lifetime: seconds(env, "DREMA_LIFETIME_SECONDS", 24.0 * 3600.0)?,
            max_conn_bytes: number(env, "DREMA_MAX_CONN_BYTES", 8 << 30, 1024, u64::MAX)?,
            max_hello: 16_384,
            attempts: number(env, "DREMA_ATTEMPTS", 3, 1, 10)?,
            drain: seconds(env, "DREMA_DRAIN_SECONDS", 20.0)?,
            probe_url,
            probe_min_bytes: number(env, "DREMA_PROBE_MIN_BYTES", 100_000, 1, u64::MAX)?,
            probe_interval: seconds(env, "DREMA_PROBE_SECONDS", 30.0)?,
            probe_timeout: seconds(env, "DREMA_PROBE_TIMEOUT_SECONDS", 10.0)?,
            extra_ca: text(env, "DREMA_EXTRA_CA"),
            heartbeat_interval: seconds(env, "DREMA_HEARTBEAT_SECONDS", 60.0)?,
            dns_interval: seconds(env, "DREMA_DNS_SECONDS", 30.0)?,
            stats_interval: seconds(env, "DREMA_STATS_SECONDS", 60.0)?,
            watchdog: seconds(env, "DREMA_WATCHDOG_SECONDS", 30.0)?,
            public_host: text(env, "DREMA_PUBLIC_HOST"),
            max_skew: 120,
        })
    }
}

/// 60 % of the memory limit at 48 KiB a connection, from 512 to 100 000.
pub fn default_max_conns(memory_limit: u64) -> usize {
    ((memory_limit / 10 * 6) / (48 * 1024)).clamp(512, 100_000) as usize
}

/// The memory this process may use: the cgroup's limit (Docker `--memory`), else the machine's.
pub fn detect_memory() -> u64 {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let machine = read("/proc/meminfo")
        .and_then(|m| {
            m.lines()
                .find(|l| l.starts_with("MemTotal:"))
                .and_then(|l| l.split_whitespace().nth(1).and_then(|kb| kb.parse::<u64>().ok()))
        })
        .map(|kb| kb * 1024)
        .unwrap_or(1 << 30);
    let cgroup = read("/sys/fs/cgroup/memory.max")
        .or_else(|| read("/sys/fs/cgroup/memory/memory.limit_in_bytes"))
        .and_then(|v| v.trim().parse::<u64>().ok());
    match cgroup {
        Some(limit) if limit > 0 && limit < machine => limit,
        _ => machine,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;
    use std::collections::HashMap;

    fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn defaults() {
        let key = NodeKey::generate().unwrap().encode();
        let env = env_of(&[("DREMA_NODE_KEY", &key)]);
        let c = Config::from_env(&env).unwrap();
        assert_eq!(c.listen, "[::]:443".parse().unwrap());
        assert!(c.listen_auto);
        assert_eq!(c.state_dir.as_deref(), Some(std::path::Path::new(DEFAULT_STATE_DIR)));
        assert_eq!(c.upstreams, vec!["nodes.drema.chat:8443"]);
        assert_eq!(c.handshake, Duration::from_secs(10));
        assert_eq!(c.idle, Duration::from_secs(300));
        assert!(c.max_conns >= 512);
        assert_eq!(c.directories.len(), 5);
    }

    #[test]
    fn refusals() {
        let key = NodeKey::generate().unwrap().encode();
        assert!(Config::from_env(&env_of(&[])).unwrap_err().contains("@nodebot"));
        assert!(
            Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_API", "http://example.org/api")])).is_err()
        );
        assert!(Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_API", "http://127.0.0.1:9/api")])).is_ok());
        assert!(Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_IDLE_SECONDS", "-1")])).is_err());
        assert!(Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_UPSTREAM", "nocolon")])).is_err());
        assert!(Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_PROBE_URL", "off")]))
            .unwrap()
            .probe_url
            .is_none());
    }

    #[test]
    fn listen_choices() {
        let key = NodeKey::generate().unwrap().encode();
        let with = |v: &str| Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_LISTEN", v)]));
        let fixed = with("0.0.0.0:8443").unwrap();
        assert_eq!((fixed.listen, fixed.listen_auto), ("0.0.0.0:8443".parse().unwrap(), false));
        let auto = with("AUTO").unwrap();
        assert_eq!((auto.listen, auto.listen_auto), ("[::]:443".parse().unwrap(), true));
        let on_v4 = with("0.0.0.0:auto").unwrap();
        assert_eq!((on_v4.listen, on_v4.listen_auto), ("0.0.0.0:443".parse().unwrap(), true));
        let on_v6 = with("[::1]:auto").unwrap();
        assert_eq!(on_v6.listen, "[::1]:443".parse().unwrap());
        assert!(with("nonsense").is_err());
        assert!(with("example.org:auto").is_err());
        let off = Config::from_env(&env_of(&[("DREMA_NODE_KEY", &key), ("DREMA_STATE_DIR", "off")])).unwrap();
        assert!(off.state_dir.is_none());
    }

    #[test]
    fn sizes_by_memory() {
        assert_eq!(default_max_conns(256 << 20), 3276);
        assert_eq!(default_max_conns(1 << 30), 13_107);
        assert_eq!(default_max_conns(16 << 20), 512);
        assert_eq!(default_max_conns(1 << 40), 100_000);
    }
}
