//! The addresses of Drema's ingress for nodes: resolved again and again, each behind its own
//! circuit breaker, each watched by the whole-file check (`probe`). The set is never emptied by a
//! failure: the last good answer of DNS stays, and when every breaker is open the one that opened
//! first is tried anyway.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::{log, rand};

const TRIP_AFTER: u32 = 3;
const COOLDOWN_FIRST: Duration = Duration::from_secs(1);
const COOLDOWN_MAX: Duration = Duration::from_secs(60);

#[derive(Debug, Clone)]
struct AddrState {
    addr: SocketAddr,
    failures: u32,
    trips: u32,
    open_until: Option<Instant>,
    trial: bool,
    probe_ok: bool,
    probe_last: bool,
    probe_count: u32,
    in_flight: u32,
    ewma_ms: f64,
}

impl AddrState {
    fn new(addr: SocketAddr) -> AddrState {
        AddrState {
            addr,
            failures: 0,
            trips: 0,
            open_until: None,
            trial: false,
            probe_ok: true,
            probe_last: true,
            probe_count: 2,
            in_flight: 0,
            ewma_ms: 50.0,
        }
    }
}

#[derive(Debug, Default)]
struct State {
    resolved: HashMap<String, Vec<SocketAddr>>,
    addrs: Vec<AddrState>,
}

#[derive(Debug)]
pub struct Upstreams {
    configured: Vec<String>,
    extra: RwLock<Vec<String>>,
    state: Mutex<State>,
}

impl Upstreams {
    pub fn new(configured: Vec<String>) -> Upstreams {
        Upstreams { configured, extra: RwLock::new(Vec::new()), state: Mutex::new(State::default()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Ingress addresses named by the signed list (`node_ingress`), in addition to the configured ones.
    pub fn set_extra(&self, extra: Vec<String>) {
        *self.extra.write().unwrap_or_else(|p| p.into_inner()) = extra;
    }

    pub fn targets(&self) -> Vec<String> {
        let mut all = self.configured.clone();
        for e in self.extra.read().unwrap_or_else(|p| p.into_inner()).iter() {
            if !all.contains(e) {
                all.push(e.clone());
            }
        }
        all
    }

    /// Resolves every target; a target that fails keeps its last good addresses.
    pub async fn refresh(&self) {
        let targets = self.targets();
        let mut fresh: Vec<(String, Option<Vec<SocketAddr>>)> = Vec::new();
        for t in &targets {
            let got = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host(t.as_str())).await {
                Ok(Ok(it)) => {
                    let mut v: Vec<SocketAddr> = it.collect();
                    v.dedup();
                    (!v.is_empty()).then_some(v)
                }
                _ => None,
            };
            if got.is_none() {
                log::debug("upstream_dns_failed", json!({"target": t}));
            }
            fresh.push((t.clone(), got));
        }
        let mut s = self.lock();
        for (t, got) in fresh {
            if let Some(v) = got {
                s.resolved.insert(t, v);
            }
        }
        s.resolved.retain(|t, _| targets.contains(t));
        let mut wanted: Vec<SocketAddr> = Vec::new();
        for t in &targets {
            for a in s.resolved.get(t).into_iter().flatten() {
                if !wanted.contains(a) {
                    wanted.push(*a);
                }
            }
        }
        if wanted.is_empty() {
            return;
        }
        let before: Vec<SocketAddr> = s.addrs.iter().map(|a| a.addr).collect();
        let mut next: Vec<AddrState> = Vec::with_capacity(wanted.len());
        for a in &wanted {
            match s.addrs.iter().find(|x| x.addr == *a) {
                Some(old) => next.push(old.clone()),
                None => next.push(AddrState::new(*a)),
            }
        }
        // Connections that are still counted against a dropped address do not matter: its state
        // goes with it.
        s.addrs = next;
        if before != wanted {
            log::info(
                "upstream_addresses",
                json!({"addresses": wanted.iter().map(|a| a.to_string()).collect::<Vec<_>>()}),
            );
        }
    }

    pub fn is_empty(&self) -> bool {
        self.lock().addrs.is_empty()
    }

    pub fn addresses(&self) -> Vec<SocketAddr> {
        self.lock().addrs.iter().map(|a| a.addr).collect()
    }

    /// An address to try, other than those in `exclude`. Counts it as in use until `done`.
    pub fn pick(&self, exclude: &[SocketAddr]) -> Option<SocketAddr> {
        let now = Instant::now();
        let mut s = self.lock();
        let any_probe_ok = s.addrs.iter().any(|a| a.probe_ok);
        let usable = |a: &AddrState| !exclude.contains(&a.addr) && (a.probe_ok || !any_probe_ok);
        let closed: Vec<usize> =
            s.addrs.iter().enumerate().filter(|(_, a)| usable(a) && a.open_until.is_none()).map(|(i, _)| i).collect();
        let chosen = if !closed.is_empty() {
            // Two random choices, the less loaded and faster one wins.
            let pick = |r: u64| closed.get((r % closed.len() as u64) as usize).copied();
            let (x, y) = (pick(rand::u64()), pick(rand::u64()));
            match (x, y) {
                (Some(x), Some(y)) => {
                    let score =
                        |i: usize| s.addrs.get(i).map(|a| (a.in_flight as f64 + 1.0) * a.ewma_ms).unwrap_or(f64::MAX);
                    Some(if score(y) < score(x) { y } else { x })
                }
                (x, y) => x.or(y),
            }
        } else {
            // A breaker whose time is up lets one try through.
            let half_open = s
                .addrs
                .iter()
                .enumerate()
                .filter(|(_, a)| usable(a) && !a.trial && a.open_until.is_some_and(|t| t <= now))
                .min_by_key(|(_, a)| a.open_until)
                .map(|(i, _)| i);
            match half_open {
                Some(i) => {
                    if let Some(a) = s.addrs.get_mut(i) {
                        a.trial = true;
                    }
                    Some(i)
                }
                // Everything is open: try the one that opened first rather than nothing.
                None => s
                    .addrs
                    .iter()
                    .enumerate()
                    .filter(|(_, a)| !exclude.contains(&a.addr))
                    .min_by_key(|(_, a)| a.open_until)
                    .map(|(i, _)| i),
            }
        };
        let a = s.addrs.get_mut(chosen?)?;
        a.in_flight += 1;
        Some(a.addr)
    }

    /// The outcome of a try at `addr`: `Some(time to connect)` or `None` for a failure.
    pub fn done(&self, addr: SocketAddr, outcome: Option<Duration>) {
        let now = Instant::now();
        let mut s = self.lock();
        let Some(a) = s.addrs.iter_mut().find(|a| a.addr == addr) else { return };
        a.in_flight = a.in_flight.saturating_sub(1);
        a.trial = false;
        match outcome {
            Some(took) => {
                a.ewma_ms = a.ewma_ms * 0.8 + took.as_secs_f64() * 1000.0 * 0.2;
                if a.open_until.is_some() || a.trips > 0 {
                    log::info("upstream_recovered", json!({"address": addr.to_string()}));
                }
                a.failures = 0;
                a.trips = 0;
                a.open_until = None;
            }
            None => {
                a.failures = a.failures.saturating_add(1);
                let was_open = a.open_until.is_some();
                if was_open || a.failures >= TRIP_AFTER {
                    a.trips = a.trips.saturating_add(1);
                    let shift = a.trips.saturating_sub(1).min(16);
                    let cooldown = COOLDOWN_FIRST.saturating_mul(1u32 << shift).min(COOLDOWN_MAX);
                    a.open_until = Some(now + rand::jitter(cooldown, 0.2));
                    if !was_open {
                        log::warn("upstream_down", json!({"address": addr.to_string(), "failures": a.failures}));
                    }
                }
            }
        }
    }

    /// A try that ended for the client's sake, not the address's: no verdict.
    pub fn release(&self, addr: SocketAddr) {
        let mut s = self.lock();
        if let Some(a) = s.addrs.iter_mut().find(|a| a.addr == addr) {
            a.in_flight = a.in_flight.saturating_sub(1);
            a.trial = false;
        }
    }

    /// The result of a whole-file check: two alike in a row change the state.
    pub fn probe_result(&self, addr: SocketAddr, ok: bool) {
        let mut s = self.lock();
        let Some(a) = s.addrs.iter_mut().find(|a| a.addr == addr) else { return };
        if ok == a.probe_last {
            a.probe_count = a.probe_count.saturating_add(1);
        } else {
            a.probe_last = ok;
            a.probe_count = 1;
        }
        if a.probe_count == 2 && a.probe_ok != ok {
            a.probe_ok = ok;
            if ok {
                log::info("upstream_path_whole_again", json!({"address": addr.to_string()}));
            } else {
                log::warn("upstream_path_freezes", json!({"address": addr.to_string()}));
            }
        }
    }

    pub fn snapshot(&self) -> Value {
        let s = self.lock();
        let healthy = s.addrs.iter().filter(|a| a.open_until.is_none() && a.probe_ok).count();
        json!({
            "ok": healthy > 0,
            "addresses": s.addrs.len(),
            "healthy": healthy,
            "open": s.addrs.iter().filter(|a| a.open_until.is_some()).count(),
            "freezing": s.addrs.iter().filter(|a| !a.probe_ok).count(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    async fn two() -> Upstreams {
        let u = Upstreams::new(vec!["127.0.0.1:1".into(), "127.0.0.2:1".into()]);
        u.refresh().await;
        u
    }

    #[tokio::test]
    async fn breaker_opens_and_never_leaves_nothing() {
        let u = two().await;
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let b: SocketAddr = "127.0.0.2:1".parse().unwrap();
        for _ in 0..3 {
            u.done(a, None);
        }
        // a is open: only b is picked.
        for _ in 0..50 {
            let p = u.pick(&[]).unwrap();
            assert_eq!(p, b);
            u.done(p, Some(Duration::from_millis(1)));
        }
        for _ in 0..3 {
            u.done(b, None);
        }
        // Both open: something is still picked.
        assert!(u.pick(&[]).is_some());
        // After the cooldown a single trial goes through and closes it.
        tokio::time::sleep(Duration::from_millis(1300)).await;
        let p = u.pick(&[]).unwrap();
        u.done(p, Some(Duration::from_millis(1)));
        assert_eq!(u.snapshot()["healthy"], 1);
    }

    #[tokio::test]
    async fn probe_takes_two_alike() {
        let u = two().await;
        let a: SocketAddr = "127.0.0.1:1".parse().unwrap();
        u.probe_result(a, false);
        assert_eq!(u.snapshot()["freezing"], 0);
        u.probe_result(a, false);
        assert_eq!(u.snapshot()["freezing"], 1);
        for _ in 0..20 {
            let p = u.pick(&[]).unwrap();
            assert_ne!(p, a);
            u.done(p, Some(Duration::from_millis(1)));
        }
        // If every path freezes, all are used again.
        let b: SocketAddr = "127.0.0.2:1".parse().unwrap();
        u.probe_result(b, false);
        u.probe_result(b, false);
        assert!(u.pick(&[]).is_some());
        u.probe_result(a, true);
        u.probe_result(a, true);
        assert_eq!(u.snapshot()["freezing"], 1);
    }

    #[tokio::test]
    async fn dns_failure_keeps_the_last_good_set() {
        let u = Upstreams::new(vec!["localhost:9".into(), "no-such-host.invalid:9".into()]);
        u.refresh().await;
        let n = u.addresses().len();
        assert!(n >= 1);
        u.refresh().await;
        assert_eq!(u.addresses().len(), n);
    }
}
