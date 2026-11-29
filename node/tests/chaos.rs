//! Chaos: for minutes, the ingress is killed, frozen, made to hang mid-file, restarted, the API
//! goes away, the node itself is paused — while clients keep connecting. The node must never
//! exit, never panic, keep its memory, and serve everyone once things calm down.
//!
//!   scripts/chaos.sh [minutes]      (or: CHAOS_SECONDS=300 cargo test --release --test chaos -- --ignored --nocapture)
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn pick(n: u64) -> u64 {
    drema_node::rand::u64() % n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn chaos() {
    let seconds: u64 = std::env::var("CHAOS_SECONDS").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    let w = world().await;
    let a = Edge::start(&w.key, &w.tls).await;
    let b = Edge::start(&w.key, &w.tls).await;
    let ca = std::env::temp_dir().join(format!("drema-node-chaos-ca-{}.pem", std::process::id()));
    std::fs::write(&ca, &w.tls.ca_pem).unwrap();
    let mut env = base_env(&w.key, &[&a, &b], &w.api, &w.list_key);
    // A third address that goes nowhere: connections to it time out, as to a blocked address.
    set(&mut env, "DREMA_UPSTREAM", &format!("{},{},10.255.255.1:443", a.addr, b.addr));
    set(&mut env, "DREMA_CONNECT_SECONDS", "1");
    set(&mut env, "DREMA_FIRST_BYTE_SECONDS", "2");
    set(&mut env, "DREMA_IDLE_SECONDS", "20");
    set(&mut env, "DREMA_PROBE_URL", "https://drema.chat/core/drema_core_wasm_bg.wasm");
    set(&mut env, "DREMA_EXTRA_CA", ca.to_str().unwrap());
    set(&mut env, "DREMA_PROBE_SECONDS", "2");
    set(&mut env, "DREMA_PROBE_TIMEOUT_SECONDS", "2");
    set(&mut env, "DREMA_MEMORY_LIMIT_MB", "256");
    // Devices over IPv6 loopback, the node to the edges over IPv4: the ephemeral ports of the two
    // families are separate, and short connections leave many of them waiting (TIME_WAIT).
    set(&mut env, "DREMA_LISTEN", "[::1]:0");
    // Every client here is 127.0.0.1: the per-address limits would be what fails them.
    set(&mut env, "DREMA_PER_IP_CONNS", "100000");
    set(&mut env, "DREMA_PER_NET_CONNS", "100000");
    set(&mut env, "DREMA_PER_IP_RATE", "1000000");
    let mut node = NodeProc::start(&env);
    node.reset_peak();

    let ok = Arc::new(AtomicU64::new(0));
    let failed = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut load = Vec::new();
    // Short connections.
    for _ in 0..24 {
        let (ok, failed, stop) = (ok.clone(), failed.clone(), stop.clone());
        let addr = node.addr;
        let tls = Tls { server: w.tls.server.clone(), client: w.tls.client.clone(), ca_pem: String::new() };
        load.push(tokio::spawn(async move {
            while !stop.load(SeqCst) {
                let size = 1_000 + pick(200_000) as usize;
                match tokio::time::timeout(Duration::from_secs(30), echo_check(addr, &tls, size)).await {
                    Ok(Ok(())) => ok.fetch_add(1, SeqCst),
                    _ => failed.fetch_add(1, SeqCst),
                };
                tokio::time::sleep(Duration::from_millis(100 + pick(200))).await;
            }
        }));
    }
    // Long ones that ping and reconnect when cut.
    for _ in 0..50 {
        let stop = stop.clone();
        let addr = node.addr;
        load.push(tokio::spawn(async move {
            while !stop.load(SeqCst) {
                let Ok(mut s) = raw_tunnel(addr).await else {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    continue;
                };
                loop {
                    if stop.load(SeqCst) || s.write_all(b"ping").await.is_err() {
                        break;
                    }
                    let mut b = [0u8; 4];
                    if !matches!(tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut b)).await, Ok(Ok(_))) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }));
    }

    let started = Instant::now();
    let mut actions = std::collections::BTreeMap::<&str, u32>::new();
    while started.elapsed() < Duration::from_secs(seconds) {
        let edge = if pick(2) == 0 { &a } else { &b };
        let action = match pick(9) {
            0 => {
                edge.kill();
                "kill"
            }
            1 => {
                edge.mode.store(NORMAL, SeqCst);
                edge.restart().await;
                "restart"
            }
            2 => {
                edge.mode.store(SILENT, SeqCst);
                "hang"
            }
            3 => {
                edge.mode.store(FREEZE, SeqCst);
                "freeze_mid_file"
            }
            4 => {
                edge.mode.store(NORMAL, SeqCst);
                "heal"
            }
            5 => {
                a.kill();
                b.kill();
                "kill_both"
            }
            6 => {
                w.api.down.store(!w.api.down.load(SeqCst), SeqCst);
                "api_flip"
            }
            7 => {
                node.signal("STOP");
                tokio::time::sleep(Duration::from_millis(300 + pick(1700))).await;
                node.signal("CONT");
                "pause_node"
            }
            _ => {
                for e in [&a, &b] {
                    e.mode.store(NORMAL, SeqCst);
                    e.restart().await;
                }
                "heal_all"
            }
        };
        *actions.entry(action).or_default() += 1;
        tokio::time::sleep(Duration::from_millis(200 + pick(2800))).await;
        assert!(node.alive(), "the node exited during chaos after {:?}", started.elapsed());
    }
    let during = (ok.load(SeqCst), failed.load(SeqCst));
    // Calm: everything healthy again.
    for e in [&a, &b] {
        e.mode.store(NORMAL, SeqCst);
        e.restart().await;
    }
    w.api.down.store(false, SeqCst);
    let calm = Instant::now();
    let mut streak = 0;
    while streak < 30 {
        if echo_check(node.addr, &w.tls, 20_000).await.is_ok() {
            streak += 1;
        } else {
            streak = 0;
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(calm.elapsed() < Duration::from_secs(90), "did not recover after the chaos: {}", node.status());
    }
    let recovered = calm.elapsed();
    stop.store(true, SeqCst);
    for l in load {
        let _ = tokio::time::timeout(Duration::from_secs(40), l).await;
    }
    let status = node.status();
    let peak = node.peak_kb();
    eprintln!(
        "chaos: {seconds} s, actions {actions:?}; during: {} passed, {} failed; recovered {recovered:?} after calm; peak RSS {peak} KiB; status {status}",
        during.0, during.1
    );
    assert!(node.alive());
    assert_eq!(status["task_panics"], 0);
    assert_eq!(status["status"], "ok");
    assert!(during.0 > 0);
    assert!(peak < 128 * 1024, "peak RSS {peak} KiB");
    let _ = std::fs::remove_file(&ca);
}
