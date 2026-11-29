//! Buffers for passing bytes, taken only while there is something to pass. A connection that
//! waits holds none, so ten thousand quiet connections cost no buffers at all.

use std::ops::{Deref, DerefMut};
use std::sync::{Arc, Mutex};

pub const BUF_SIZE: usize = 16 * 1024;

#[derive(Debug)]
pub struct Pool {
    free: Mutex<Vec<Box<[u8]>>>,
    keep: usize,
}

#[derive(Debug)]
pub struct Buf {
    data: Option<Box<[u8]>>,
    pool: Arc<Pool>,
}

impl Pool {
    pub fn new(keep: usize) -> Arc<Pool> {
        Arc::new(Pool { free: Mutex::new(Vec::new()), keep })
    }

    pub fn get(self: &Arc<Self>) -> Buf {
        let reused = self.free.lock().unwrap_or_else(|p| p.into_inner()).pop();
        Buf { data: Some(reused.unwrap_or_else(|| vec![0u8; BUF_SIZE].into_boxed_slice())), pool: self.clone() }
    }

    pub fn idle(&self) -> usize {
        self.free.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl Drop for Buf {
    fn drop(&mut self) {
        if let Some(data) = self.data.take() {
            let mut free = self.pool.free.lock().unwrap_or_else(|p| p.into_inner());
            if free.len() < self.pool.keep {
                free.push(data);
            }
        }
    }
}

impl Deref for Buf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.data.as_deref().unwrap_or_default()
    }
}

impl DerefMut for Buf {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.data.as_deref_mut().unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_at_most_keep() {
        let pool = Pool::new(2);
        let bufs: Vec<Buf> = (0..5).map(|_| pool.get()).collect();
        assert!(bufs.iter().all(|b| b.len() == BUF_SIZE));
        drop(bufs);
        assert_eq!(pool.idle(), 2);
        let _a = pool.get();
        assert_eq!(pool.idle(), 1);
    }
}
