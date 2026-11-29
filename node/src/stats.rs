//! Counters: what the heartbeat, `/healthz` and the journal's summary report. Only numbers.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

#[derive(Debug)]
pub struct Stats {
    pub started: Instant,
    pub started_unix: u64,
    pub conns_open: AtomicU64,
    pub conns_total: AtomicU64,
    pub tunnels_total: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
    pub rejected_sni: AtomicU64,
    pub rejected_malformed: AtomicU64,
    pub rejected_capacity: AtomicU64,
    pub rejected_per_ip: AtomicU64,
    pub rejected_timeout: AtomicU64,
    pub rejected_memory: AtomicU64,
    pub rejected_draining: AtomicU64,
    pub upstream_failures: AtomicU64,
    pub upstream_retries: AtomicU64,
    pub closed_idle: AtomicU64,
    pub closed_cap: AtomicU64,
    pub accept_errors: AtomicU64,
    pub task_panics: AtomicU64,
}

impl Default for Stats {
    fn default() -> Self {
        Stats {
            started: Instant::now(),
            started_unix: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
            conns_open: AtomicU64::new(0),
            conns_total: AtomicU64::new(0),
            tunnels_total: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
            rejected_sni: AtomicU64::new(0),
            rejected_malformed: AtomicU64::new(0),
            rejected_capacity: AtomicU64::new(0),
            rejected_per_ip: AtomicU64::new(0),
            rejected_timeout: AtomicU64::new(0),
            rejected_memory: AtomicU64::new(0),
            rejected_draining: AtomicU64::new(0),
            upstream_failures: AtomicU64::new(0),
            upstream_retries: AtomicU64::new(0),
            closed_idle: AtomicU64::new(0),
            closed_cap: AtomicU64::new(0),
            accept_errors: AtomicU64::new(0),
            task_panics: AtomicU64::new(0),
        }
    }
}

pub fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Relaxed);
}

impl Stats {
    pub fn uptime_secs(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    pub fn rejected(&self) -> Value {
        json!({
            "sni": self.rejected_sni.load(Relaxed),
            "malformed": self.rejected_malformed.load(Relaxed),
            "capacity": self.rejected_capacity.load(Relaxed),
            "per_ip": self.rejected_per_ip.load(Relaxed),
            "timeout": self.rejected_timeout.load(Relaxed),
            "memory": self.rejected_memory.load(Relaxed),
            "draining": self.rejected_draining.load(Relaxed),
        })
    }

    pub fn snapshot(&self) -> Value {
        json!({
            "uptime_s": self.uptime_secs(),
            "conns_open": self.conns_open.load(Relaxed),
            "conns_total": self.conns_total.load(Relaxed),
            "tunnels_total": self.tunnels_total.load(Relaxed),
            "bytes_up": self.bytes_up.load(Relaxed),
            "bytes_down": self.bytes_down.load(Relaxed),
            "rejected": self.rejected(),
            "upstream_failures": self.upstream_failures.load(Relaxed),
            "upstream_retries": self.upstream_retries.load(Relaxed),
            "closed_idle": self.closed_idle.load(Relaxed),
            "closed_cap": self.closed_cap.load(Relaxed),
            "accept_errors": self.accept_errors.load(Relaxed),
            "task_panics": self.task_panics.load(Relaxed),
        })
    }
}

/// Resident memory of this process in bytes (Linux); `None` elsewhere.
pub fn rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmRSS:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}
