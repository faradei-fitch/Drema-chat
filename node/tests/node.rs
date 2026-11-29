//! The node as a process against a test edge and a mock API.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::time::{Duration, Instant};

use common::*;
use drema_node::sni::build_client_hello;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forwards_byte_exact_through_tls_and_signs_the_real_address() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let node = NodeProc::start(&base_env(&w.key, &[&edge], &w.api, &w.list_key));
    let mut tasks = Vec::new();
    for _ in 0..8 {
        let addr = node.addr;
        let tls = tls_clone(&w.tls);
        tasks.push(tokio::spawn(async move { echo_check(addr, &tls, 3_000_000).await }));
    }
    for t in tasks {
        t.await.unwrap().unwrap();
    }
    // The edge believed the header and saw this machine's address, not the node's.
    assert_eq!(edge.log.verified.load(std::sync::atomic::Ordering::SeqCst), 8);
    assert_eq!(edge.log.bad.load(std::sync::atomic::Ordering::SeqCst), 0);
    let sources = edge.log.sources.lock().unwrap().clone();
    assert!(sources.iter().all(|s| s.ip().to_string() == "127.0.0.1" && s.port() != node.addr.port()));
    let s = node.status();
    assert_eq!(s["status"], "ok");
    assert!(s["bytes_up"].as_u64().unwrap() >= 24_000_000);
    assert!(s["bytes_down"].as_u64().unwrap() >= 24_000_000);
}

fn tls_clone(t: &Tls) -> Tls {
    Tls { server: t.server.clone(), client: t.client.clone(), ca_pem: t.ca_pem.clone() }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refuses_foreign_names_garbage_and_oversize() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let node = NodeProc::start(&base_env(&w.key, &[&edge], &w.api, &w.list_key));
    let a = node.addr;
    assert!(closed_without_answer(a, &build_client_hello(Some("example.com"), 0)).await, "foreign name");
    assert!(closed_without_answer(a, &build_client_hello(Some("drema.chat.evil.example"), 0)).await, "suffix trick");
    assert!(closed_without_answer(a, &build_client_hello(None, 0)).await, "no name");
    assert!(closed_without_answer(a, b"GET / HTTP/1.1\r\nHost: drema.chat\r\n\r\n").await, "plain HTTP");
    assert!(closed_without_answer(a, b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\xff").await, "malformed hello");
    assert!(closed_without_answer(a, &[0x16, 0x03, 0x01, 0xff, 0xff]).await, "huge record");
    assert!(closed_without_answer(a, &build_client_hello(Some("drema.chat"), 20_000)).await, "oversize hello");
    let mut garbage = vec![0x16, 0x03, 0x01, 0x40, 0x00];
    garbage.extend((0..16_384u32).map(|i| (i * 7919) as u8));
    assert!(closed_without_answer(a, &garbage).await, "garbage hello");
    // Nothing of that reached the edge.
    assert_eq!(edge.log.accepted.load(std::sync::atomic::Ordering::SeqCst), 0);
    // And the node still serves.
    echo_check(a, &w.tls, 100_000).await.unwrap();
    let s = node.status();
    assert_eq!(s["rejected"]["sni"], 3);
    assert!(s["rejected"]["malformed"].as_u64().unwrap() >= 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slowloris_is_cut_at_the_handshake_time() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_HANDSHAKE_SECONDS", "2");
    let node = NodeProc::start(&env);
    let hello = build_client_hello(Some("drema.chat"), 0);
    let started = Instant::now();
    let mut slow = Vec::new();
    for _ in 0..100 {
        let hello = hello.clone();
        let a = node.addr;
        slow.push(tokio::spawn(async move {
            let mut s = TcpStream::connect(a).await.unwrap();
            // One byte every 300 ms: the hello would take a minute.
            for b in hello.iter() {
                if s.write_all(&[*b]).await.is_err() {
                    return Instant::now();
                }
                let mut x = [0u8; 1];
                if let Ok(Ok(0)) | Ok(Err(_)) = tokio::time::timeout(Duration::from_millis(300), s.read(&mut x)).await {
                    return Instant::now();
                }
            }
            panic!("never cut");
        }));
    }
    // Meanwhile a normal client is served.
    echo_check(node.addr, &w.tls, 10_000).await.unwrap();
    for t in slow {
        let cut = t.await.unwrap().duration_since(started);
        assert!(cut >= Duration::from_millis(1500) && cut < Duration::from_secs(5), "cut after {cut:?}");
    }
    let s = node.wait_status(|s| s["conns_open"] == 0, Duration::from_secs(3));
    assert_eq!(s["conns_open"], 0);
    assert_eq!(s["rejected"]["timeout"], 100);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upstream_outage_then_recovery() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_CONNECT_SECONDS", "1");
    let mut node = NodeProc::start(&env);
    echo_check(node.addr, &w.tls, 50_000).await.unwrap();
    edge.kill();
    // While the edge is down, clients are closed quickly, not left hanging.
    for _ in 0..20 {
        let t = Instant::now();
        assert!(echo_check(node.addr, &w.tls, 1000).await.is_err());
        assert!(t.elapsed() < Duration::from_secs(5), "hung for {:?}", t.elapsed());
    }
    assert!(node.wait_event(|v| v["event"] == "upstream_down", Duration::from_secs(2)).is_some());
    assert_eq!(node.health_code(), Some(200), "an unreachable ingress is not a reason to restart");
    edge.restart().await;
    let back = Instant::now();
    loop {
        if echo_check(node.addr, &w.tls, 50_000).await.is_ok() {
            break;
        }
        assert!(back.elapsed() < Duration::from_secs(70), "did not recover");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("recovered {:?} after the edge came back", back.elapsed());
    for _ in 0..10 {
        echo_check(node.addr, &w.tls, 50_000).await.unwrap();
    }
    assert!(node.alive());
    assert!(node.wait_event(|v| v["event"] == "upstream_recovered", Duration::from_secs(2)).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hanging_address_is_passed_over_without_the_client_noticing() {
    let w = world().await;
    let hanging = Edge::start(&w.key, &w.tls).await;
    hanging.mode.store(SILENT, std::sync::atomic::Ordering::SeqCst);
    let good = Edge::start(&w.key, &w.tls).await;
    let dead = Edge::start(&w.key, &w.tls).await;
    dead.kill();
    let mut env = base_env(&w.key, &[&hanging, &dead, &good], &w.api, &w.list_key);
    set(&mut env, "DREMA_FIRST_BYTE_SECONDS", "1");
    set(&mut env, "DREMA_CONNECT_SECONDS", "1");
    let node = NodeProc::start(&env);
    for _ in 0..30 {
        let t = Instant::now();
        echo_check(node.addr, &w.tls, 20_000).await.unwrap();
        assert!(t.elapsed() < Duration::from_secs(4));
    }
    let s = node.status();
    assert_eq!(s["upstream_failures"], 0, "no client was failed");
    assert!(s["upstream"]["open"].as_u64().unwrap() >= 1, "{s}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn network_flap() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_CONNECT_SECONDS", "0.5");
    set(&mut env, "DREMA_FIRST_BYTE_SECONDS", "1");
    let mut node = NodeProc::start(&env);
    let addr = node.addr;
    let tls = tls_clone(&w.tls);
    let load = tokio::spawn(async move {
        let (mut ok, mut failed) = (0u32, 0u32);
        let until = Instant::now() + Duration::from_secs(8);
        while Instant::now() < until {
            match echo_check(addr, &tls, 5_000).await {
                Ok(()) => ok += 1,
                Err(_) => failed += 1,
            }
        }
        (ok, failed)
    });
    for i in 0..16 {
        match i % 3 {
            0 => edge.kill(),
            1 => edge.mode.store(SILENT, std::sync::atomic::Ordering::SeqCst),
            _ => {
                edge.mode.store(NORMAL, std::sync::atomic::Ordering::SeqCst);
                edge.restart().await;
            }
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    edge.mode.store(NORMAL, std::sync::atomic::Ordering::SeqCst);
    edge.restart().await;
    let (ok, failed) = load.await.unwrap();
    eprintln!("during the flap: {ok} passed, {failed} failed");
    let back = Instant::now();
    while echo_check(node.addr, &w.tls, 5_000).await.is_err() {
        assert!(back.elapsed() < Duration::from_secs(70), "did not recover after the flap");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("recovered {:?} after the flap", back.elapsed());
    for _ in 0..20 {
        echo_check(node.addr, &w.tls, 5_000).await.unwrap();
    }
    assert!(node.alive());
    assert_eq!(node.status()["task_panics"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_drains_open_connections() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_DRAIN_SECONDS", "10");
    let mut node = NodeProc::start(&env);
    let mut held = tls_client(node.addr, &w.tls, "drema.chat").await.unwrap();
    held.write_all(b"before").await.unwrap();
    let mut b = [0u8; 6];
    held.read_exact(&mut b).await.unwrap();
    let t = Instant::now();
    node.signal("TERM");
    assert!(node.wait_event(|v| v["event"] == "draining", Duration::from_secs(3)).is_some());
    // New connections are refused.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(TcpStream::connect(node.addr).await.is_err(), "still accepting after SIGTERM");
    // The open one keeps working.
    for _ in 0..5 {
        held.write_all(b"during").await.unwrap();
        held.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"during");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(node.alive());
    drop(held);
    let status = node.wait_exit(Duration::from_secs(5)).expect("exits once drained");
    assert_eq!(status.code(), Some(0));
    assert!(t.elapsed() < Duration::from_secs(5));
    let stopped = node.events("stopped");
    assert_eq!(stopped[0]["drained"], true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_cuts_what_is_left_after_the_drain_time() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_DRAIN_SECONDS", "1.5");
    let mut node = NodeProc::start(&env);
    let _held: Vec<_> = futures_join(node.addr, 20).await;
    let t = Instant::now();
    node.signal("TERM");
    let status = node.wait_exit(Duration::from_secs(6)).expect("exits after the drain time");
    assert_eq!(status.code(), Some(0));
    let took = t.elapsed();
    assert!(took >= Duration::from_millis(1400) && took < Duration::from_secs(5), "{took:?}");
    assert_eq!(node.events("stopped")[0]["drained"], false);
}

async fn futures_join(addr: std::net::SocketAddr, n: usize) -> Vec<TcpStream> {
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(raw_tunnel(addr).await.unwrap());
    }
    v
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heartbeat_is_signed_and_the_clock_follows_the_server() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    // The server's (and edge's) clock is 5 minutes ahead: the signed time must follow it.
    w.api.date_offset.store(300, std::sync::atomic::Ordering::SeqCst);
    edge.skew.store(300, std::sync::atomic::Ordering::SeqCst);
    *w.api.status.lock().unwrap() = "probation".into();
    let node = NodeProc::start(&base_env(&w.key, &[&edge], &w.api, &w.list_key));
    assert!(node.wait_event(|v| v["event"] == "clock_offset", Duration::from_secs(5)).is_some());
    let s = node.wait_status(|s| s["server_status"] == "probation", Duration::from_secs(5));
    assert_eq!(s["server_status"], "probation");
    let beats = w.api.beats.lock().unwrap().clone();
    assert!(!beats.is_empty());
    assert!(beats.iter().all(|(ok, _)| *ok), "every heartbeat is signed right");
    let b = &beats[0].1;
    for field in [
        "version",
        "uptime_s",
        "conns_open",
        "bytes_up",
        "bytes_down",
        "rejected",
        "upstream",
        "max_conns",
        "mem_limit_mb",
    ] {
        assert!(b.get(field).is_some(), "{field} in {b}");
    }
    // The port the node really listens on, not the 0 it was told.
    assert_eq!(b["public_port"].as_u64(), Some(node.addr.port() as u64));
    // From the second heartbeat on, the share of CPU (Linux only: it is read from /proc).
    if cfg!(target_os = "linux") {
        let beats = w.api.beats.lock().unwrap().clone();
        assert!(beats.iter().skip(1).all(|(_, b)| b["cpu_pct"].as_f64().is_some_and(|c| (0.0..=100.0).contains(&c))));
    }
    // With the corrected clock the edge accepts the signature.
    echo_check(node.addr, &w.tls, 10_000).await.unwrap();
    assert_eq!(edge.log.bad.load(std::sync::atomic::Ordering::SeqCst), 0);

    // The API goes away and comes back: the node carries on and reconnects.
    w.api.down.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(node.wait_event(|v| v["event"] == "heartbeat_failed", Duration::from_secs(5)).is_some());
    echo_check(node.addr, &w.tls, 10_000).await.unwrap();
    w.api.down.store(false, std::sync::atomic::Ordering::SeqCst);
    assert!(node.wait_event(|v| v["event"] == "heartbeat_ok", Duration::from_secs(20)).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chosen_port_is_remembered_and_reported() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let dir = std::env::temp_dir().join(format!("drema-node-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::fs::write(dir.join("state.json"), format!("{{\"v\":1,\"port\":{free}}}")).unwrap();
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_LISTEN", "127.0.0.1:auto");
    set(&mut env, "DREMA_STATE_DIR", dir.to_str().unwrap());
    {
        // The remembered port is taken first, and the heartbeat says so.
        let node = NodeProc::start(&env);
        assert_eq!(node.addr.port(), free);
        echo_check(node.addr, &w.tls, 10_000).await.unwrap();
        let until = Instant::now() + Duration::from_secs(5);
        while !w.api.beats.lock().unwrap().iter().any(|(_, b)| b["public_port"].as_u64() == Some(free as u64)) {
            assert!(Instant::now() < until, "a heartbeat with the chosen port");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
    // Someone else holds that port now: the node takes another one and remembers it.
    let _holder = std::net::TcpListener::bind(("127.0.0.1", free)).unwrap();
    let node = NodeProc::start(&env);
    assert_ne!(node.addr.port(), free);
    echo_check(node.addr, &w.tls, 10_000).await.unwrap();
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("state.json")).unwrap()).unwrap();
    assert_eq!(saved["port"].as_u64(), Some(node.addr.port() as u64));
    drop(node);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_key_is_reported_and_the_node_keeps_running() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    w.api.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let mut node = NodeProc::start(&base_env(&w.key, &[&edge], &w.api, &w.list_key));
    assert!(node.wait_event(|v| v["event"] == "key_refused", Duration::from_secs(5)).is_some());
    echo_check(node.addr, &w.tls, 10_000).await.unwrap();
    assert!(node.alive());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_signed_list_adds_names_and_a_forged_one_does_not() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let forger = ListKey::new();
    *w.api.list.lock().unwrap() = Some(forger.sign(&json!({"serial": 9, "servers": ["https://newname.example/api"]})));
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_DIRECTORY_SECONDS", "0.5");
    let node = NodeProc::start(&env);
    assert!(node.wait_event(|v| v["event"] == "list_refused", Duration::from_secs(5)).is_some());
    assert!(tls_client(node.addr, &w.tls, "newname.example").await.is_err(), "forged list let a name in");
    *w.api.list.lock().unwrap() = Some(
        w.list_key.sign(&json!({"serial": 9, "servers": ["https://drema.chat/api", "https://newname.example/api"]})),
    );
    assert!(node.wait_event(|v| v["event"] == "list_accepted", Duration::from_secs(5)).is_some());
    let mut s = tls_client(node.addr, &w.tls, "newname.example").await.unwrap();
    s.write_all(b"hi").await.unwrap();
    let mut b = [0u8; 2];
    s.read_exact(&mut b).await.unwrap();
    assert_eq!(&b, b"hi");
    // An older list is not taken after a newer one.
    *w.api.list.lock().unwrap() = Some(w.list_key.sign(&json!({"serial": 3, "servers": ["https://drema.chat/api"]})));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(node.status()["list_serial"], 9);
    assert!(tls_client(node.addr, &w.tls, "newname.example").await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_path_that_freezes_mid_file_is_taken_out() {
    let w = world().await;
    let freezing = Edge::start(&w.key, &w.tls).await;
    freezing.mode.store(FREEZE, std::sync::atomic::Ordering::SeqCst);
    let whole = Edge::start(&w.key, &w.tls).await;
    let ca = std::env::temp_dir().join(format!("drema-node-ca-{}.pem", std::process::id()));
    std::fs::write(&ca, &w.tls.ca_pem).unwrap();
    let mut env = base_env(&w.key, &[&freezing, &whole], &w.api, &w.list_key);
    set(&mut env, "DREMA_PROBE_URL", "https://drema.chat/core/drema_core_wasm_bg.wasm");
    set(&mut env, "DREMA_EXTRA_CA", ca.to_str().unwrap());
    set(&mut env, "DREMA_PROBE_SECONDS", "0.5");
    set(&mut env, "DREMA_PROBE_TIMEOUT_SECONDS", "1");
    let node = NodeProc::start(&env);
    assert!(node.wait_event(|v| v["event"] == "upstream_path_freezes", Duration::from_secs(15)).is_some());
    let s = node.status();
    assert_eq!(s["upstream"]["freezing"], 1, "{s}");
    let before = freezing.log.sources.lock().unwrap().len();
    for _ in 0..20 {
        echo_check(node.addr, &w.tls, 5_000).await.unwrap();
    }
    assert_eq!(freezing.log.sources.lock().unwrap().len(), before, "a device was sent down the freezing path");
    assert!(freezing.log.local.load(std::sync::atomic::Ordering::SeqCst) >= 2, "checks go with a LOCAL header");
    // It comes back once whole files pass again.
    freezing.mode.store(NORMAL, std::sync::atomic::Ordering::SeqCst);
    assert!(node.wait_event(|v| v["event"] == "upstream_path_whole_again", Duration::from_secs(15)).is_some());
    let _ = std::fs::remove_file(&ca);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn port_80_answers_health_and_redirects() {
    let w = world().await;
    let edge = Edge::start(&w.key, &w.tls).await;
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let mut env = base_env(&w.key, &[&edge], &w.api, &w.list_key);
    set(&mut env, "DREMA_HTTP_LISTEN", &format!("127.0.0.1:{port}"));
    let node = NodeProc::start(&env);
    assert!(node.wait_event(|v| v["event"] == "listening" && v["what"] == "http", Duration::from_secs(5)).is_some());
    let ask = |req: &'static str| async move {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        out
    };
    assert!(ask("GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n").await.starts_with("HTTP/1.1 200"));
    let r = ask("GET /anything HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(r.starts_with("HTTP/1.1 301") && r.contains("Location: https://drema.chat/"));
    drop(node);
}

#[test]
fn a_missing_or_broken_key_stops_with_a_clear_message() {
    for key in ["", "dn1_short", "not-a-key"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_drema-node"))
            .env_clear()
            .env("DREMA_NODE_KEY", key)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(78), "{key}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("\"event\":\"config\"") && text.contains("DREMA_NODE_KEY"), "{text}");
    }
}

#[test]
fn health_command_fails_without_a_node() {
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_drema-node"))
        .arg("health")
        .env("DREMA_HEALTH_LISTEN", format!("127.0.0.1:{port}"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}
