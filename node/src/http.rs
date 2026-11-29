//! A small HTTP/1.1 client for the node's own few requests: the heartbeat, the signed list and the
//! whole-file check of a path. One request per connection, every step under a deadline, every
//! size capped. TLS is rustls with the webpki roots, so a certificate is always checked.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// With the query, always starting with `/`.
    pub path: String,
}

impl Url {
    pub fn parse(text: &str) -> Result<Url, String> {
        let (tls, rest) = if let Some(r) = text.strip_prefix("https://") {
            (true, r)
        } else if let Some(r) = text.strip_prefix("http://") {
            (false, r)
        } else {
            return Err("not an http(s) address".into());
        };
        let (authority, path) = match rest.find('/') {
            Some(i) => (rest.get(..i).unwrap_or_default(), rest.get(i..).unwrap_or("/")),
            None => (rest, "/"),
        };
        if authority.is_empty() || authority.contains('@') || path.contains('#') {
            return Err("not a plain address".into());
        }
        let default_port = if tls { 443 } else { 80 };
        let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
            let end = v6.find(']').ok_or("bad IPv6 address")?;
            let host = v6.get(..end).unwrap_or_default();
            let after = v6.get(end + 1..).unwrap_or_default();
            let port = match after.strip_prefix(':') {
                Some(p) => p.parse().map_err(|_| "bad port")?,
                None if after.is_empty() => default_port,
                None => return Err("bad address".into()),
            };
            (host.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_string(), p.parse().map_err(|_| "bad port")?),
                None => (authority.to_string(), default_port),
            }
        };
        if host.is_empty() {
            return Err("no host".into());
        }
        Ok(Url { tls, host: host.to_ascii_lowercase(), port, path: path.to_string() })
    }

    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.tls { 443 } else { 80 } {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

pub fn tls_config(extra_ca: Option<&str>) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(path) = extra_ca {
        use rustls::pki_types::pem::PemObject as _;
        let pem = std::fs::read(path).map_err(|e| format!("DREMA_EXTRA_CA {path}: {e}"))?;
        for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
            let cert = cert.map_err(|e| format!("DREMA_EXTRA_CA {path}: {e}"))?;
            roots.add(cert).map_err(|e| format!("DREMA_EXTRA_CA {path}: {e}"))?;
        }
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

pub struct Request<'a> {
    pub method: &'a str,
    pub url: &'a Url,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Connect here instead of resolving the host (the path checks).
    pub connect_to: Option<SocketAddr>,
    /// Written on the bare connection before TLS (the PROXY header of the path checks).
    pub preamble: Option<Vec<u8>>,
    pub deadline: Duration,
    pub max_body: usize,
    /// Count the body instead of keeping it, and stop once this many bytes came.
    pub count_until: Option<u64>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub body_len: u64,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

pub async fn send(req: Request<'_>, tls: &Arc<rustls::ClientConfig>) -> Result<Response, String> {
    let deadline = Instant::now() + req.deadline;
    let tcp = match req.connect_to {
        Some(addr) => timeout_at(deadline, TcpStream::connect(addr)).await,
        None => timeout_at(deadline, TcpStream::connect((req.url.host.as_str(), req.url.port))).await,
    }
    .map_err(|_| "connect timed out".to_string())?
    .map_err(|e| format!("connect: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let mut tcp = tcp;
    if let Some(pre) = &req.preamble {
        timeout_at(deadline, tcp.write_all(pre)).await.map_err(|_| "timed out")?.map_err(|e| e.to_string())?;
    }
    let mut stream: Box<dyn Stream> = if req.url.tls {
        let name = ServerName::try_from(req.url.host.clone()).map_err(|_| "bad host name")?;
        let connector = tokio_rustls::TlsConnector::from(tls.clone());
        let s = timeout_at(deadline, connector.connect(name, tcp))
            .await
            .map_err(|_| "TLS timed out")?
            .map_err(|e| format!("TLS: {e}"))?;
        Box::new(s)
    } else {
        Box::new(tcp)
    };
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nUser-Agent: drema-node/{}\r\n",
        req.method,
        req.url.path,
        req.url.host_header(),
        env!("CARGO_PKG_VERSION")
    );
    for (k, v) in &req.headers {
        if k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            return Err("bad header".into());
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !req.body.is_empty() || req.method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    out.extend_from_slice(&req.body);
    timeout_at(deadline, stream.write_all(&out)).await.map_err(|_| "timed out")?.map_err(|e| e.to_string())?;
    timeout_at(deadline, stream.flush()).await.map_err(|_| "timed out")?.map_err(|e| e.to_string())?;
    timeout_at(deadline, read_response(&mut stream, req.max_body, req.count_until))
        .await
        .map_err(|_| "response timed out".to_string())?
}

async fn read_response(
    stream: &mut Box<dyn Stream>,
    max_body: usize,
    count_until: Option<u64>,
) -> Result<Response, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = find(&buf, b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 16 * 1024 {
            return Err("headers too long".into());
        }
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("closed before the headers".into());
        }
        buf.extend_from_slice(chunk.get(..n).unwrap_or_default());
    };
    let head = String::from_utf8_lossy(buf.get(..head_end).unwrap_or_default()).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|_| status_line.starts_with("HTTP/1."))
        .ok_or("not an HTTP response")?;
    let headers: Vec<(String, String)> =
        lines.filter_map(|l| l.split_once(':').map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))).collect();
    let mut resp = Response { status, headers, body: Vec::new(), body_len: 0 };
    let mut rest = buf.get(head_end + 4..).unwrap_or_default().to_vec();
    let chunked = resp.header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let length = resp.header("content-length").and_then(|v| v.parse::<u64>().ok());
    let enough = |r: &Response| count_until.is_some_and(|n| r.body_len >= n);
    let take = |resp: &mut Response, data: &[u8]| -> Result<(), String> {
        resp.body_len += data.len() as u64;
        if count_until.is_none() {
            if resp.body.len() + data.len() > max_body {
                return Err("body too large".into());
            }
            resp.body.extend_from_slice(data);
        }
        Ok(())
    };
    if chunked {
        // Chunks are decoded from `rest`, refilled from the stream as needed.
        loop {
            let line_end = loop {
                if let Some(i) = find(&rest, b"\r\n") {
                    break i;
                }
                if rest.len() > 1024 {
                    return Err("bad chunk".into());
                }
                let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("closed inside a chunk".into());
                }
                rest.extend_from_slice(chunk.get(..n).unwrap_or_default());
            };
            let size_text = String::from_utf8_lossy(rest.get(..line_end).unwrap_or_default()).to_string();
            let size = u64::from_str_radix(size_text.split(';').next().unwrap_or_default().trim(), 16)
                .map_err(|_| "bad chunk size")?;
            rest.drain(..line_end + 2);
            if size == 0 {
                return Ok(resp);
            }
            let mut left = size;
            while left > 0 {
                if rest.is_empty() {
                    let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                    if n == 0 {
                        return Err("closed inside a chunk".into());
                    }
                    rest.extend_from_slice(chunk.get(..n).unwrap_or_default());
                }
                let n = (left as usize).min(rest.len());
                let data: Vec<u8> = rest.drain(..n).collect();
                take(&mut resp, &data)?;
                left -= n as u64;
                if enough(&resp) {
                    return Ok(resp);
                }
            }
            // The CRLF after the chunk.
            while rest.len() < 2 {
                let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Ok(resp);
                }
                rest.extend_from_slice(chunk.get(..n).unwrap_or_default());
            }
            rest.drain(..2);
        }
    }
    take(&mut resp, &rest)?;
    loop {
        if enough(&resp) || length.is_some_and(|l| resp.body_len >= l) {
            return Ok(resp);
        }
        let n = stream.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            if length.is_some_and(|l| resp.body_len < l) {
                return Err("closed before the whole body".into());
            }
            return Ok(resp);
        }
        take(&mut resp, chunk.get(..n).unwrap_or_default())?;
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn urls() {
        let u = Url::parse("https://drema.chat/api").unwrap();
        assert_eq!((u.tls, u.host.as_str(), u.port, u.path.as_str()), (true, "drema.chat", 443, "/api"));
        let u = Url::parse("http://127.0.0.1:8080").unwrap();
        assert_eq!((u.tls, u.host.as_str(), u.port, u.path.as_str()), (false, "127.0.0.1", 8080, "/"));
        let u = Url::parse("https://[::1]:9/x?y").unwrap();
        assert_eq!((u.host.as_str(), u.port, u.path.as_str()), ("::1", 9, "/x?y"));
        assert_eq!(u.host_header(), "[::1]:9");
        assert!(Url::parse("ftp://x").is_err());
        assert!(Url::parse("https://user@x/").is_err());
        assert!(Url::parse("https://:9/").is_err());
    }
}
