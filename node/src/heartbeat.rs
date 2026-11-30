//! The heartbeat: `POST /api/v1/nodes/heartbeat`, signed with the node's key
//! (docs/community-nodes.md, «Пульс»).

use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;
use tokio::time::sleep;

use crate::http::{self, Url};
use crate::key::{sha256_hex, NodeKey};
use crate::node::Node;
use crate::stats::rss_bytes;
use crate::{log, rand};

pub const PATH: &str = "/v1/nodes/heartbeat";
const CONTEXT: &str = "drema-node-heartbeat-v1\n";

/// The `Authorization` header for a request.
pub fn authorization(key: &NodeKey, method: &str, path: &str, ts: u64, nonce: &[u8; 12], body: &[u8]) -> String {
    let nonce = URL_SAFE_NO_PAD.encode(nonce);
    let sig = key.mac(&[
        CONTEXT.as_bytes(),
        method.as_bytes(),
        b"\n",
        path.as_bytes(),
        b"\n",
        ts.to_string().as_bytes(),
        b"\n",
        nonce.as_bytes(),
        b"\n",
        sha256_hex(body).as_bytes(),
    ]);
    format!("DremaNode v1 node={}, ts={ts}, nonce={nonce}, sig={}", key.id_text(), URL_SAFE_NO_PAD.encode(sig))
}

/// The server's check, for the tests' mock API and the server to come: the fields of the header
/// and whether the signature holds.
pub fn check_authorization(
    key: &NodeKey,
    header: &str,
    method: &str,
    path: &str,
    body: &[u8],
) -> Option<(u64, String)> {
    let rest = header.strip_prefix("DremaNode v1 ")?;
    let mut node = None;
    let mut ts = None;
    let mut nonce = None;
    let mut sig = None;
    for part in rest.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        match k {
            "node" => node = Some(v.to_string()),
            "ts" => ts = v.parse::<u64>().ok(),
            "nonce" => nonce = Some(v.to_string()),
            "sig" => sig = URL_SAFE_NO_PAD.decode(v).ok(),
            _ => return None,
        }
    }
    let (node, ts, nonce, sig) = (node?, ts?, nonce?, sig?);
    if node != key.id_text() {
        return None;
    }
    let ok = key.verify(
        &[
            CONTEXT.as_bytes(),
            method.as_bytes(),
            b"\n",
            path.as_bytes(),
            b"\n",
            ts.to_string().as_bytes(),
            b"\n",
            nonce.as_bytes(),
            b"\n",
            sha256_hex(body).as_bytes(),
        ],
        &sig,
    );
    ok.then_some((ts, nonce))
}

#[derive(Deserialize, Default)]
struct Answer {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    interval_s: Option<u64>,
    #[serde(default)]
    message: Option<String>,
}

enum Beat {
    Ok(Option<Duration>),
    Refused(u16),
    Failed,
}

pub fn body(node: &Node) -> Vec<u8> {
    let s = &node.stats;
    let up = node.upstreams.snapshot();
    let field = |k: &str| up.get(k).cloned().unwrap_or(serde_json::Value::Null);
    let mut b = json!({
        "v": 1,
        "version": env!("CARGO_PKG_VERSION"),
        "arch": std::env::consts::ARCH,
        "started_at": s.started_unix,
        "uptime_s": s.uptime_secs(),
        "conns_open": s.conns_open.load(Relaxed),
        "conns_total": s.conns_total.load(Relaxed),
        "bytes_up": s.bytes_up.load(Relaxed),
        "bytes_down": s.bytes_down.load(Relaxed),
        "rejected": s.rejected(),
        "upstream": {
            "ok": field("ok"),
            "addresses": field("addresses"),
            "healthy": field("healthy"),
            "failures": s.upstream_failures.load(Relaxed),
        },
        "max_conns": node.config.max_conns,
        "mem_limit_mb": node.config.memory_limit >> 20,
        "rss_mb": rss_bytes().map(|b| b >> 20),
        "list_serial": node.list_serial.load(Relaxed),
        "public_port": node.public_port(),
    });
    if let (Some(cpu), Some(map)) = (node.cpu.sample(), b.as_object_mut()) {
        map.insert("cpu_pct".into(), json!(cpu));
    }
    if let (Some(h), Some(map)) = (&node.config.public_host, b.as_object_mut()) {
        map.insert("public_host".into(), json!(h));
    }
    b.to_string().into_bytes()
}

fn learn_clock(node: &Node, date: Option<&str>) {
    let Some(date) = date.and_then(|d| httpdate::parse_http_date(d).ok()) else { return };
    let server = date.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let local = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let offset = server - local;
    let offset = if offset.abs() <= 2 { 0 } else { offset };
    let before = node.clock_offset.swap(offset, Relaxed);
    if (before - offset).abs() > 2 {
        log::warn("clock_offset", json!({"seconds": offset}));
    }
}

async fn beat(node: &Arc<Node>) -> Beat {
    let mut bases = vec![node.config.api.clone()];
    for a in node.apis.read().unwrap_or_else(|p| p.into_inner()).iter() {
        if !bases.contains(a) {
            bases.push(a.clone());
        }
    }
    let payload = body(node);
    let mut refused = None;
    for base in bases {
        let Ok(url) = Url::parse(&format!("{base}{PATH}")) else { continue };
        let Some(nonce) = rand::nonce12() else { return Beat::Failed };
        let auth = authorization(&node.config.key, "POST", &url.path, node.now_unix(), &nonce, &payload);
        let req = http::Request {
            method: "POST",
            url: &url,
            headers: vec![("Content-Type".into(), "application/json".into()), ("Authorization".into(), auth)],
            body: payload.clone(),
            connect_to: None,
            preamble: None,
            deadline: Duration::from_secs(15),
            max_body: 16 * 1024,
            count_until: None,
        };
        let Ok(resp) = http::send(req, &node.tls).await else { continue };
        learn_clock(node, resp.header("date"));
        match resp.status {
            200 => {
                let answer: Answer = serde_json::from_slice(&resp.body).unwrap_or_default();
                if let Some(status) = answer.status {
                    let status: String =
                        status.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(32).collect();
                    let mut current = node.server_status.lock().unwrap_or_else(|p| p.into_inner());
                    if *current != status {
                        let message: Option<String> = answer.message.map(|m| m.chars().take(300).collect());
                        log::info("server_status", json!({"status": status, "message": message}));
                        *current = status;
                    }
                }
                let interval = answer.interval_s.filter(|s| (15..=900).contains(s)).map(Duration::from_secs);
                return Beat::Ok(interval);
            }
            401 | 403 => refused = Some(resp.status),
            _ => continue,
        }
    }
    match refused {
        Some(code) => Beat::Refused(code),
        None => Beat::Failed,
    }
}

pub async fn run(node: Arc<Node>) {
    // The first heartbeat names the port the node chose: it waits for the listener a little (a port
    // of 0 would make the server check the wrong port), and goes anyway if binding takes longer.
    for _ in 0..100 {
        if node.listening.load(Relaxed) {
            break;
        }
        tokio::select! {
            _ = node.stop.cancelled() => return,
            _ = sleep(Duration::from_millis(50)) => {}
        }
    }
    let mut interval = node.config.heartbeat_interval;
    let mut backoff = Duration::from_secs(5);
    let mut refused_wait = Duration::from_secs(60);
    let mut failures: u32 = 0;
    loop {
        let wait = match beat(&node).await {
            Beat::Ok(next) => {
                if failures > 0 {
                    log::info("heartbeat_ok", json!({"after_failures": failures}));
                }
                failures = 0;
                backoff = Duration::from_secs(5);
                refused_wait = Duration::from_secs(60);
                if let Some(next) = next {
                    interval = next;
                }
                rand::jitter(interval, 0.1)
            }
            Beat::Refused(code) => {
                log::error(
                    "key_refused",
                    json!({"status": code, "hint": "the key is not accepted: check DREMA_NODE_KEY or get a new one from @nodebot"}),
                );
                let w = refused_wait;
                refused_wait = (refused_wait * 2).min(Duration::from_secs(600));
                rand::jitter(w.min(interval.max(w)), 0.1)
            }
            Beat::Failed => {
                failures = failures.saturating_add(1);
                if failures == 1 || failures.is_multiple_of(10) {
                    log::warn("heartbeat_failed", json!({"failures": failures}));
                }
                let w = backoff;
                backoff = (backoff * 2).min(Duration::from_secs(300));
                rand::jitter(w, 0.2)
            }
        };
        sleep(wait).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn signature_round_trip() {
        let key = NodeKey::generate().unwrap();
        let h = authorization(&key, "POST", "/api/v1/nodes/heartbeat", 1000, &[1; 12], b"{}");
        assert!(check_authorization(&key, &h, "POST", "/api/v1/nodes/heartbeat", b"{}").is_some());
        assert!(check_authorization(&key, &h, "POST", "/api/v1/nodes/heartbeat", b"{ }").is_none());
        assert!(check_authorization(&key, &h, "POST", "/api/v1/other", b"{}").is_none());
        let other = NodeKey::generate().unwrap();
        assert!(check_authorization(&other, &h, "POST", "/api/v1/nodes/heartbeat", b"{}").is_none());
    }
}
