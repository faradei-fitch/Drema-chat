//! Randomness: nonces from the system's generator; jitter from it too, with a fallback that only
//! spreads timings (never used for anything secret).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ring::rand::{SecureRandom as _, SystemRandom};

pub fn nonce12() -> Option<[u8; 12]> {
    let mut n = [0u8; 12];
    SystemRandom::new().fill(&mut n).ok()?;
    Some(n)
}

pub fn u64() -> u64 {
    let mut b = [0u8; 8];
    if SystemRandom::new().fill(&mut b).is_ok() {
        return u64::from_le_bytes(b);
    }
    static COUNTER: AtomicU64 = AtomicU64::new(0x9e37_79b9_7f4a_7c15);
    let t = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    let mut x = t ^ COUNTER.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    x ^= x >> 33;
    x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
    x ^= x >> 33;
    x
}

/// A number in [0, 1).
pub fn unit() -> f64 {
    (u64() >> 11) as f64 / (1u64 << 53) as f64
}

/// `d` spread by ±`frac`.
pub fn jitter(d: Duration, frac: f64) -> Duration {
    d.mul_f64((1.0 - frac + 2.0 * frac * unit()).max(0.0))
}

/// A duration evenly in [lo, hi).
pub fn between(lo: Duration, hi: Duration) -> Duration {
    lo + (hi.saturating_sub(lo)).mul_f64(unit())
}
