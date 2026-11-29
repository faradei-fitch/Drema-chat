//! `/healthz` on 127.0.0.1 for Docker, the optional port 80 (health and a redirect), and the
//! `health` / `status` commands that ask the running node.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream as StdTcpStream};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

use crate::node::{listen, Node};

async fn read_request(stream: &mut TcpStream, max: usize, wait: Duration) -> Option<String> {
    let mut buf = Vec::with_capacity(512);
    let mut chunk = [0u8; 1024];
    let read = async {
        loop {
            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= max {
                return;
            }
            match stream.read(&mut chunk).await {
                Ok(n) if n > 0 => buf.extend_from_slice(chunk.get(..n).unwrap_or_default()),
                _ => return,
            }
        }
    };
    timeout(wait, read).await.ok()?;
    let text = String::from_utf8_lossy(&buf).to_string();
    let line = text.lines().next()?.to_string();
    Some(line)
}

async fn respond(stream: &mut TcpStream, status: &str, kind: &str, body: &str, extra: &str) {
    let text = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n{extra}\r\n{body}",
        body.len()
    );
    let _ = timeout(Duration::from_secs(2), stream.write_all(text.as_bytes())).await;
    let _ = timeout(Duration::from_secs(1), stream.shutdown()).await;
}

pub fn healthy(node: &Node) -> (&'static str, bool) {
    if !node.alive() {
        ("wedged", false)
    } else if node.draining.load(Relaxed) {
        ("draining", false)
    } else if !node.listening.load(Relaxed) {
        ("not_listening", false)
    } else {
        ("ok", true)
    }
}

pub async fn serve_health(node: Arc<Node>) {
    let addr = node.config.health_listen;
    let limit = Arc::new(Semaphore::new(64));
    let on_accept = move |node: &Arc<Node>, mut stream: TcpStream, _peer: SocketAddr| {
        let Ok(permit) = limit.clone().try_acquire_owned() else { return };
        let node = node.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Some(line) = read_request(&mut stream, 2048, Duration::from_secs(2)).await else { return };
            if line.starts_with("GET /healthz ") || line.starts_with("GET /status ") {
                let (state, ok) = healthy(&node);
                let mut body = node.summary();
                if let Some(map) = body.as_object_mut() {
                    map.insert("status".into(), json!(state));
                }
                let status = if ok { "200 OK" } else { "503 Service Unavailable" };
                respond(&mut stream, status, "application/json", &format!("{body}\n"), "").await;
            } else {
                respond(&mut stream, "404 Not Found", "text/plain", "not found\n", "").await;
            }
        });
    };
    // The health listener lives through the drain, so that Docker sees it.
    let stop = node.force.clone();
    listen(node, addr, "health", stop, on_accept).await;
    std::future::pending::<()>().await;
}

/// Port 80: `/healthz` answers `ok`; anything else goes to https://drema.chat/.
pub async fn serve_http(node: Arc<Node>, addr: SocketAddr) {
    let limit = Arc::new(Semaphore::new(1024));
    let on_accept = move |node: &Arc<Node>, mut stream: TcpStream, _peer: SocketAddr| {
        let Ok(permit) = limit.clone().try_acquire_owned() else { return };
        let node = node.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Some(line) = read_request(&mut stream, 4096, Duration::from_secs(5)).await else { return };
            if line.starts_with("GET /healthz ") || line.starts_with("HEAD /healthz ") {
                let ok = healthy(&node).1;
                respond(
                    &mut stream,
                    if ok { "200 OK" } else { "503 Service Unavailable" },
                    "text/plain",
                    if ok { "ok\n" } else { "unavailable\n" },
                    "",
                )
                .await;
            } else {
                respond(
                    &mut stream,
                    "301 Moved Permanently",
                    "text/plain",
                    "https://drema.chat/\n",
                    "Location: https://drema.chat/\r\n",
                )
                .await;
            }
        });
    };
    let stop = node.stop.clone();
    listen(node, addr, "http", stop, on_accept).await;
}

/// Asks the running node (blocking, no runtime: the Docker health check starts fast). Returns
/// the status code and the body.
pub fn ask(addr: &str) -> Result<(u16, String), String> {
    let addr: SocketAddr = addr.parse().map_err(|_| format!("bad address {addr}"))?;
    let mut stream = StdTcpStream::connect_timeout(&addr, Duration::from_secs(3)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let _ = stream.take(256 * 1024).read_to_end(&mut out);
    let text = String::from_utf8_lossy(&out).to_string();
    let status = text.split_whitespace().nth(1).and_then(|s| s.parse::<u16>().ok()).ok_or("no answer")?;
    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
    Ok((status, body))
}
