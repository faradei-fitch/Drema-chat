//! Per-address limits at the node: connections at once from one address and from one network,
//! and new connections per 10 s from one address. The table is bounded.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(10);

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Refusal {
    PerIp,
    PerNet,
    Rate,
    TableFull,
}

#[derive(Debug)]
struct Entry {
    conns: u32,
    window_start: Instant,
    window_count: u32,
}

#[derive(Debug, Default)]
struct Tables {
    ips: HashMap<IpAddr, Entry>,
    nets: HashMap<IpAddr, u32>,
}

#[derive(Debug)]
pub struct Limits {
    tables: Mutex<Tables>,
    per_ip: u32,
    per_net: u32,
    rate: u32,
    size: usize,
}

/// Holds one place; gives it back when dropped.
#[derive(Debug)]
pub struct Admission {
    limits: Arc<Limits>,
    ip: IpAddr,
}

impl Drop for Admission {
    fn drop(&mut self) {
        self.limits.release(self.ip);
    }
}

/// The address as one key: IPv4 mapped into IPv6 is IPv4.
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

/// The network of an address: /24 for IPv4, /48 for IPv6.
pub fn network(ip: IpAddr) -> IpAddr {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            IpAddr::V4([a, b, c, 0].into())
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
        }
    }
}

impl Limits {
    pub fn new(per_ip: u32, per_net: u32, rate: u32, size: usize) -> Arc<Limits> {
        Arc::new(Limits { tables: Mutex::new(Tables::default()), per_ip, per_net, rate, size })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Tables> {
        // A panic while the lock was held cannot leave the counters half-written (each change is
        // one statement), so a poisoned lock is taken as it is.
        self.tables.lock().unwrap_or_else(|p| p.into_inner())
    }

    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Result<Admission, Refusal> {
        let ip = canonical_ip(ip);
        let net = network(ip);
        let now = Instant::now();
        let mut t = self.lock();
        if !t.ips.contains_key(&ip) && t.ips.len() >= self.size {
            return Err(Refusal::TableFull);
        }
        let net_count = t.nets.get(&net).copied().unwrap_or(0);
        let entry = t.ips.entry(ip).or_insert(Entry { conns: 0, window_start: now, window_count: 0 });
        if now.duration_since(entry.window_start) >= WINDOW {
            entry.window_start = now;
            entry.window_count = 0;
        }
        entry.window_count = entry.window_count.saturating_add(1);
        if entry.window_count > self.rate {
            return Err(Refusal::Rate);
        }
        if entry.conns >= self.per_ip {
            return Err(Refusal::PerIp);
        }
        if net_count >= self.per_net {
            return Err(Refusal::PerNet);
        }
        entry.conns += 1;
        *t.nets.entry(net).or_insert(0) += 1;
        Ok(Admission { limits: self.clone(), ip })
    }

    fn release(&self, ip: IpAddr) {
        let net = network(ip);
        let mut t = self.lock();
        if let Some(e) = t.ips.get_mut(&ip) {
            e.conns = e.conns.saturating_sub(1);
        }
        if let Some(n) = t.nets.get_mut(&net) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                t.nets.remove(&net);
            }
        }
    }

    /// Drops addresses with nothing open whose window is over.
    pub fn sweep(&self) {
        let now = Instant::now();
        let mut t = self.lock();
        t.ips.retain(|_, e| e.conns > 0 || now.duration_since(e.window_start) < WINDOW);
    }

    pub fn tracked(&self) -> usize {
        self.lock().ips.len()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn per_ip_and_release() {
        let l = Limits::new(2, 10, 100, 100);
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        let a = l.admit(ip).unwrap();
        let _b = l.admit(ip).unwrap();
        assert_eq!(l.admit(ip).unwrap_err(), Refusal::PerIp);
        drop(a);
        let _c = l.admit(ip).unwrap();
        // The mapped form is the same address.
        assert_eq!(l.admit("::ffff:203.0.113.1".parse().unwrap()).unwrap_err(), Refusal::PerIp);
    }

    #[test]
    fn per_net() {
        let l = Limits::new(100, 3, 100, 100);
        let held: Vec<_> = (1..=3).map(|i| l.admit(format!("198.51.100.{i}").parse().unwrap()).unwrap()).collect();
        assert_eq!(l.admit("198.51.100.9".parse().unwrap()).unwrap_err(), Refusal::PerNet);
        assert!(l.admit("198.51.101.9".parse().unwrap()).is_ok());
        drop(held);
        assert!(l.admit("198.51.100.9".parse().unwrap()).is_ok());
    }

    #[test]
    fn rate_and_table() {
        let l = Limits::new(100, 100, 3, 2);
        let ip: IpAddr = "2001:db8::1".parse().unwrap();
        for _ in 0..3 {
            drop(l.admit(ip).unwrap());
        }
        assert_eq!(l.admit(ip).unwrap_err(), Refusal::Rate);
        let _x = l.admit("2001:db8::2".parse().unwrap()).unwrap();
        assert_eq!(l.admit("2001:db8::3".parse().unwrap()).unwrap_err(), Refusal::TableFull);
        l.sweep();
        assert_eq!(l.tracked(), 2);
    }
}
