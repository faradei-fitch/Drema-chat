//! Load: ten thousand idle tunnels, memory under heavy traffic and under clients that do not
//! read. Run one at a time (a lock), best with `--release`. Numbers are printed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing, clippy::await_holding_lock)]

mod common;

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn unlimited(env: &mut Vec<(String, String)>) {
    set(env, "DREMA_PER_IP_CONNS", "1000000");
    set(env, "DREMA_PER_NET_CONNS", "1000000");
    set(env, "DREMA_PER_IP_RATE", "1000000");
    set(env, "DREMA_MAX_CONNS", "20000");
    // The test process does the TLS of both ends and is the slow part here, not the paths.
    set(env, "DREMA_FIRST_BYTE_SECONDS", "30");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn ten_thousand_idle_tunnels() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    unlimited(&mut env);
    // Devices come over IPv6 loopback and the node goes to the edge over IPv4: macOS has only
    // 16 384 ephemeral ports per family, and 20 000 connections are open here.
    set(&mut env, "DREMA_LISTEN", "[::1]:0");
    let node = NodeProc::start(&env);
    let base_kb = node.rss_kb();
    let n = 10_000usize;
    let started = Instant::now();
    let held = Arc::new(Mutex::new(Vec::with_capacity(n)));
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    // 50 openers at a time: the listen queue of macOS is short.
    let per = n / 50;
    for _ in 0..50 {
        let held = held.clone();
        let failed = failed.clone();
        let addr = node.addr;
        tasks.push(tokio::spawn(async move {
            for _ in 0..per {
                match raw_tunnel(addr).await {
                    Ok(s) => held.lock().unwrap().push(s),
                    Err(_) => {
                        failed.fetch_add(1, SeqCst);
                    }
                }
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let opened = held.lock().unwrap().len();
    let took = started.elapsed();
    let s = node.wait_status(|s| s["conns_open"].as_u64() == Some(opened as u64), Duration::from_secs(10));
    let rss_kb = node.rss_kb();
    eprintln!(
        "10k idle: opened {opened} in {took:?} ({} failed); node RSS {} KiB at rest, {} KiB with {opened} tunnels = {:.1} KiB each",
        failed.load(SeqCst),
        base_kb,
        rss_kb,
        (rss_kb.saturating_sub(base_kb)) as f64 / opened.max(1) as f64
    );
    assert_eq!(opened, n, "every tunnel opened");
    assert_eq!(s["conns_open"].as_u64(), Some(n as u64));
    assert_eq!(s["status"], "ok");
    // Idle tunnels hold no buffers: well under 10 KiB each.
    assert!(rss_kb.saturating_sub(base_kb) < 10 * n as u64, "{rss_kb} KiB");
    // Still serving while they are all held.
    echo_check(node.addr, &w.tls, 100_000).await.unwrap();
    // A few of them still pass bytes.
    {
        let mut h = held.lock().unwrap();
        for s in h.iter_mut().step_by(1000) {
            s.write_all(b"ping").await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
        }
    }
    // The edge closes first, as a restarted server would: the waiting ends of closed connections
    // (TIME_WAIT) then stay on the servers' ports, not on 10 000 of this machine's ephemeral ones.
    edge.kill();
    tokio::time::sleep(Duration::from_secs(1)).await;
    held.lock().unwrap().clear();
    let s = node.wait_status(|s| s["conns_open"] == 0, Duration::from_secs(20));
    assert_eq!(s["conns_open"], 0, "every place given back");
    eprintln!("10k idle: RSS after closing all: {} KiB", node.rss_kb());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn memory_stays_bounded_under_heavy_traffic() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    unlimited(&mut env);
    let node = NodeProc::start(&env);
    node.reset_peak();
    let started = Instant::now();
    let clients = 200usize;
    let size = 5_000_000usize;
    let mut tasks = Vec::new();
    for _ in 0..clients {
        let addr = node.addr;
        let tls = Tls { server: w.tls.server.clone(), client: w.tls.client.clone(), ca_pem: String::new() };
        // macOS caps the listen backlog at kern.ipc.somaxconn (128 by default), so a burst of 200
        // connects can be reset before the node accepts them; a refused connect is tried again,
        // as the apps do.
        tasks.push(tokio::spawn(async move {
            let mut tries = 0;
            loop {
                match echo_check(addr, &tls, size).await {
                    Err(e) if e.starts_with("connect:") && tries < 5 => {
                        tries += 1;
                        tokio::time::sleep(Duration::from_millis(50 * tries)).await;
                    }
                    done => break done,
                }
            }
        }));
    }
    let mut errors = 0;
    for t in tasks {
        if let Err(e) = t.await.unwrap() {
            errors += 1;
            eprintln!("heavy: {e}");
        }
    }
    let took = started.elapsed();
    let peak = node.peak_kb();
    eprintln!("heavy: node status {}", node.status());
    let total = (clients * size * 2) as f64;
    eprintln!(
        "heavy: {clients} tunnels x {} MB each way in {took:?} = {:.0} MB/s through the node; peak RSS {} KiB; {errors} errors",
        size / 1_000_000,
        total / took.as_secs_f64() / 1e6,
        peak
    );
    assert_eq!(errors, 0);
    // Two 16 KiB buffers per tunnel at most: 200 x 32 KiB = 6.4 MB, plus the runtime.
    assert!(peak < 64 * 1024, "peak RSS {peak} KiB");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn slow_readers_do_not_grow_memory() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|p| p.into_inner());
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    unlimited(&mut env);
    let node = NodeProc::start(&env);
    node.reset_peak();
    // 50 clients push as fast as they can and never read the echo: everything must stall on
    // the sockets, not pile up in the node. (More would exhaust the network memory of macOS
    // itself, ~2 MB of socket buffers each, and starve the tests after this one.)
    let sent = Arc::new(AtomicU64::new(0));
    let mut held = Vec::new();
    for _ in 0..50 {
        let mut s = raw_tunnel(node.addr).await.unwrap();
        let sent = sent.clone();
        held.push(tokio::spawn(async move {
            let chunk = vec![0x5a; 64 * 1024];
            while let Ok(Ok(())) = tokio::time::timeout(Duration::from_secs(3), s.write_all(&chunk)).await {
                sent.fetch_add(chunk.len() as u64, SeqCst);
            }
            s
        }));
    }
    let mut streams = Vec::new();
    for h in held {
        streams.push(h.await.unwrap());
    }
    let peak = node.peak_kb();
    eprintln!(
        "not reading: 50 clients wrote {} MB before backpressure stopped them; node peak RSS {peak} KiB",
        sent.load(SeqCst) / 1_000_000
    );
    assert!(peak < 64 * 1024, "peak RSS {peak} KiB");
    assert!(node.status()["status"] == "ok");
    // Reset rather than close, so that the kernel lets go of the buffered bytes at once.
    for s in streams {
        let _ = socket2::SockRef::from(&s).set_linger(Some(Duration::ZERO));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
}
