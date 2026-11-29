//! The port a node listens on when `DREMA_LISTEN` names none (docs/community-nodes.md, «Порт»),
//! and the small file on the state volume that remembers it.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use tokio::net::TcpListener;

use crate::node::bind;

const FILE: &str = "state.json";
/// The file is a few bytes; anything longer is not ours.
const MAX_FILE: u64 = 4096;

/// The port remembered in `dir`, if the file is there and sound.
pub fn remembered(dir: &Path) -> Option<u16> {
    let path = dir.join(FILE);
    if std::fs::metadata(&path).ok()?.len() > MAX_FILE {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let value: serde_json::Value = serde_json::from_str(&text).ok()?;
    value.get("port")?.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p != 0)
}

/// Writes the port to `dir` whole or not at all (a temporary file, then a rename).
pub fn remember(dir: &Path, port: u16) -> io::Result<()> {
    let tmp = dir.join(format!("{FILE}.tmp"));
    std::fs::write(&tmp, serde_json::json!({ "v": 1, "port": port }).to_string())?;
    std::fs::rename(&tmp, dir.join(FILE))
}

/// Binds the first free port of `first` (non-zero ones, in order), then of `ports`, then any free
/// port the system gives. Returns the listener and its port.
pub fn choose<const N: usize>(ip: IpAddr, first: [u16; N], ports: &[u16]) -> io::Result<(TcpListener, u16)> {
    let mut tried: Vec<u16> = Vec::with_capacity(N + ports.len());
    for port in first.into_iter().chain(ports.iter().copied()) {
        if port == 0 || tried.contains(&port) {
            continue;
        }
        tried.push(port);
        if let Ok(listener) = bind(SocketAddr::new(ip, port)) {
            return Ok((listener, port));
        }
    }
    let listener = bind(SocketAddr::new(ip, 0))?;
    let port = listener.local_addr()?.port();
    Ok((listener, port))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn takes_the_first_free_port() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        let free = free_port();
        let (_l, port) = choose(ip, [0, busy_port], &[busy_port, free]).unwrap();
        assert_eq!(port, free);
    }

    #[tokio::test]
    async fn the_remembered_port_comes_first() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let (a, b) = (free_port(), free_port());
        let (_l, port) = choose(ip, [0, b], &[a]).unwrap();
        assert_eq!(port, b);
    }

    #[tokio::test]
    async fn all_taken_gives_a_free_high_port() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let busy_port = busy.local_addr().unwrap().port();
        let (_l, port) = choose(ip, [busy_port], &[busy_port]).unwrap();
        assert!(port != busy_port && port >= 1024);
    }

    #[test]
    fn remembers_across_starts() {
        let dir = std::env::temp_dir().join(format!("drema-node-port-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(remembered(&dir), None);
        remember(&dir, 8443).unwrap();
        assert_eq!(remembered(&dir), Some(8443));
        std::fs::write(dir.join(FILE), "{\"port\": 70000}").unwrap();
        assert_eq!(remembered(&dir), None);
        std::fs::write(dir.join(FILE), "garbage").unwrap();
        assert_eq!(remembered(&dir), None);
        std::fs::remove_dir_all(&dir).unwrap();
        // A directory that is not there: nothing remembered, and saving fails without harm.
        assert_eq!(remembered(&dir), None);
        assert!(remember(&dir, 443).is_err());
    }
}
