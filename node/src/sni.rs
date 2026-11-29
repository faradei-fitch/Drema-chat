//! Reads the name (SNI) out of a TLS ClientHello without terminating TLS. Every length is
//! checked against what is there; nothing here can index out of bounds or allocate more than the
//! limit given.

#[derive(Debug, PartialEq, Eq)]
pub enum Hello {
    /// More bytes are needed.
    Incomplete,
    /// The whole ClientHello is in the buffer. `sni` is lowercased, without a trailing dot.
    Complete { sni: Option<String> },
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum HelloError {
    /// The first byte is not a TLS handshake record.
    NotTls,
    /// A record that is not a handshake, or a version that is not TLS.
    BadRecord,
    /// The first handshake message is not a ClientHello.
    NotClientHello,
    /// The ClientHello is longer than the limit.
    TooLarge,
    /// The lengths inside do not add up, a name is not a host name, an extension repeats.
    Malformed,
}

impl HelloError {
    pub fn reason(self) -> &'static str {
        match self {
            HelloError::NotTls => "not_tls",
            HelloError::BadRecord => "bad_record",
            HelloError::NotClientHello => "not_client_hello",
            HelloError::TooLarge => "too_large",
            HelloError::Malformed => "malformed",
        }
    }
}

const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const MAX_RECORD: usize = 16_384 + 2048;

/// Looks at what has arrived so far. `max` bounds the ClientHello message itself.
pub fn parse(buf: &[u8], max: usize) -> Result<Hello, HelloError> {
    let mut handshake: Vec<u8> = Vec::new();
    let mut at = 0usize;
    loop {
        let header = match buf.get(at..at + 5) {
            Some(h) => h,
            None => {
                // Check what can be checked of a partial first header right away, so that plain
                // HTTP or garbage is refused at its first byte.
                if let Some(&first) = buf.get(at) {
                    if first != RECORD_HANDSHAKE {
                        return Err(if at == 0 { HelloError::NotTls } else { HelloError::BadRecord });
                    }
                }
                if let Some(&major) = buf.get(at + 1) {
                    if major != 3 {
                        return Err(HelloError::BadRecord);
                    }
                }
                return Ok(Hello::Incomplete);
            }
        };
        let (kind, major, minor) = (byte(header, 0)?, byte(header, 1)?, byte(header, 2)?);
        if kind != RECORD_HANDSHAKE {
            return Err(if at == 0 { HelloError::NotTls } else { HelloError::BadRecord });
        }
        if major != 3 || minor > 4 {
            return Err(HelloError::BadRecord);
        }
        let len = u16::from_be_bytes([byte(header, 3)?, byte(header, 4)?]) as usize;
        if len == 0 || len > MAX_RECORD {
            return Err(HelloError::BadRecord);
        }
        // A record that is not here whole yet: the caller bounds how much it buffers.
        let Some(payload) = buf.get(at + 5..at + 5 + len) else {
            return Ok(Hello::Incomplete);
        };
        handshake.extend_from_slice(payload);
        at += 5 + len;
        if let Some(&t) = handshake.first() {
            if t != HANDSHAKE_CLIENT_HELLO {
                return Err(HelloError::NotClientHello);
            }
        }
        if handshake.len() >= 4 {
            let msg_len =
                u32::from_be_bytes([0, byte(&handshake, 1)?, byte(&handshake, 2)?, byte(&handshake, 3)?]) as usize;
            if msg_len > max {
                return Err(HelloError::TooLarge);
            }
            if let Some(body) = handshake.get(4..4 + msg_len) {
                return Ok(Hello::Complete { sni: client_hello_sni(body)? });
            }
        }
        if handshake.len() > max + 4 {
            return Err(HelloError::TooLarge);
        }
    }
}

fn byte(buf: &[u8], i: usize) -> Result<u8, HelloError> {
    buf.get(i).copied().ok_or(HelloError::Malformed)
}

struct Reader<'a> {
    buf: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], HelloError> {
        let head = self.buf.get(..n).ok_or(HelloError::Malformed)?;
        self.buf = self.buf.get(n..).ok_or(HelloError::Malformed)?;
        Ok(head)
    }
    fn u8(&mut self) -> Result<u8, HelloError> {
        Ok(*self.take(1)?.first().ok_or(HelloError::Malformed)?)
    }
    fn u16(&mut self) -> Result<u16, HelloError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([byte(b, 0)?, byte(b, 1)?]))
    }
    fn vec8(&mut self) -> Result<&'a [u8], HelloError> {
        let n = self.u8()? as usize;
        self.take(n)
    }
    fn vec16(&mut self) -> Result<&'a [u8], HelloError> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

fn client_hello_sni(body: &[u8]) -> Result<Option<String>, HelloError> {
    let mut r = Reader { buf: body };
    let version = r.u16()?;
    if !(0x0301..=0x0304).contains(&version) {
        return Err(HelloError::Malformed);
    }
    r.take(32)?; // random
    if r.vec8()?.len() > 32 {
        return Err(HelloError::Malformed);
    }
    let suites = r.vec16()?;
    if suites.is_empty() || suites.len() % 2 != 0 {
        return Err(HelloError::Malformed);
    }
    if r.vec8()?.is_empty() {
        return Err(HelloError::Malformed);
    }
    if r.buf.is_empty() {
        return Ok(None);
    }
    let mut ext = Reader { buf: r.vec16()? };
    if !r.buf.is_empty() {
        return Err(HelloError::Malformed);
    }
    let mut seen: Vec<u16> = Vec::new();
    let mut sni = None;
    while !ext.buf.is_empty() {
        let kind = ext.u16()?;
        let data = ext.vec16()?;
        if seen.contains(&kind) {
            return Err(HelloError::Malformed);
        }
        if seen.len() < 256 {
            seen.push(kind);
        } else {
            return Err(HelloError::Malformed);
        }
        if kind == 0 {
            sni = Some(server_name(data)?);
        }
    }
    Ok(sni)
}

fn server_name(data: &[u8]) -> Result<String, HelloError> {
    let mut r = Reader { buf: data };
    let mut list = Reader { buf: r.vec16()? };
    if !r.buf.is_empty() {
        return Err(HelloError::Malformed);
    }
    let mut found = None;
    while !list.buf.is_empty() {
        let kind = list.u8()?;
        let name = list.vec16()?;
        if kind == 0 {
            if found.is_some() {
                return Err(HelloError::Malformed);
            }
            found = Some(normalize_host(name).ok_or(HelloError::Malformed)?);
        }
    }
    found.ok_or(HelloError::Malformed)
}

/// A DNS host name, lowercased, without a trailing dot; `None` for anything else (an IP address
/// in SNI is not allowed by RFC 6066 and never ours).
pub fn normalize_host(name: &[u8]) -> Option<String> {
    let name = name.strip_suffix(b".").unwrap_or(name);
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    if !name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-' || *c == b'.') {
        return None;
    }
    let text = String::from_utf8(name.to_ascii_lowercase()).ok()?;
    if text
        .split('.')
        .any(|label| label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-'))
    {
        return None;
    }
    if text.parse::<std::net::Ipv4Addr>().is_ok() || text.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return None;
    }
    Some(text)
}

/// A ClientHello as a client would send it, for tests and the examples.
pub fn build_client_hello(sni: Option<&str>, padding: usize) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[7u8; 32]);
    body.push(32);
    body.extend_from_slice(&[9u8; 32]);
    body.extend_from_slice(&[0, 4, 0x13, 0x01, 0x13, 0x02]);
    body.extend_from_slice(&[1, 0]);
    let mut ext = Vec::new();
    if let Some(name) = sni {
        let n = name.as_bytes();
        let mut entry = vec![0u8];
        entry.extend_from_slice(&(n.len() as u16).to_be_bytes());
        entry.extend_from_slice(n);
        let mut data = Vec::new();
        data.extend_from_slice(&(entry.len() as u16).to_be_bytes());
        data.extend_from_slice(&entry);
        ext.extend_from_slice(&[0, 0]);
        ext.extend_from_slice(&(data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&data);
    }
    if padding > 0 {
        ext.extend_from_slice(&[0, 21]);
        ext.extend_from_slice(&(padding as u16).to_be_bytes());
        ext.extend(std::iter::repeat_n(0u8, padding));
    }
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);
    let mut msg = vec![HANDSHAKE_CLIENT_HELLO];
    let len = body.len() as u32;
    msg.extend_from_slice(&len.to_be_bytes()[1..]);
    msg.extend_from_slice(&body);
    // Records of at most 16 KiB, as TLS splits them.
    let mut out = Vec::new();
    for chunk in msg.chunks(16_384) {
        out.extend_from_slice(&[RECORD_HANDSHAKE, 3, 1]);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn complete(sni: &str) -> Hello {
        Hello::Complete { sni: Some(sni.into()) }
    }

    #[test]
    fn reads_the_name() {
        let hello = build_client_hello(Some("Drema.Chat."), 0);
        assert_eq!(parse(&hello, 16_384), Ok(complete("drema.chat")));
        assert_eq!(parse(&build_client_hello(None, 0), 16_384), Ok(Hello::Complete { sni: None }));
    }

    #[test]
    fn every_prefix_is_incomplete_never_an_error() {
        let hello = build_client_hello(Some("drema.chat"), 300);
        for n in 0..hello.len() {
            assert_eq!(parse(&hello[..n], 16_384), Ok(Hello::Incomplete), "prefix {n}");
        }
        assert_eq!(parse(&hello, 16_384), Ok(complete("drema.chat")));
    }

    #[test]
    fn spans_records() {
        let hello = build_client_hello(Some("drema.chat"), 20_000);
        assert!(hello.len() > 20_000);
        assert_eq!(parse(&hello, 32_768), Ok(complete("drema.chat")));
        assert_eq!(parse(&hello, 16_384), Err(HelloError::TooLarge));
    }

    #[test]
    fn refuses_what_is_not_tls() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\n", 16_384), Err(HelloError::NotTls));
        assert_eq!(parse(b"G", 16_384), Err(HelloError::NotTls));
        assert_eq!(parse(&[22, 2], 16_384), Err(HelloError::BadRecord));
        assert_eq!(parse(&[22, 3, 1, 0, 0], 16_384), Err(HelloError::BadRecord));
        assert_eq!(parse(&[22, 3, 1, 0, 4, 2, 0, 0, 0], 16_384), Err(HelloError::NotClientHello));
        // A huge declared record that never comes.
        assert_eq!(parse(&[22, 3, 1, 0xff, 0xff], 16_384), Err(HelloError::BadRecord));
    }

    #[test]
    fn refuses_broken_lengths() {
        let good = build_client_hello(Some("drema.chat"), 0);
        // Flip each byte of the body in turn: never a panic, and an error or a result.
        for i in 5..good.len() {
            for v in [0u8, 0xff, good[i].wrapping_add(1)] {
                let mut bad = good.clone();
                bad[i] = v;
                let _ = parse(&bad, 16_384);
            }
        }
        // A name with a bad character.
        assert_eq!(parse(&build_client_hello(Some("dre_ma.chat"), 0), 16_384), Err(HelloError::Malformed));
        assert_eq!(parse(&build_client_hello(Some("1.2.3.4"), 0), 16_384), Err(HelloError::Malformed));
    }

    #[test]
    fn hosts() {
        assert_eq!(normalize_host(b"WWW.drema.chat"), Some("www.drema.chat".into()));
        assert_eq!(normalize_host(b"a..b"), None);
        assert_eq!(normalize_host(b"-a.b"), None);
        assert_eq!(normalize_host(b""), None);
        assert_eq!(normalize_host(b"."), None);
    }

    #[test]
    fn random_garbage_never_panics() {
        let mut x: u64 = 0x9e3779b97f4a7c15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let len = (x % 300) as usize;
            let mut buf: Vec<u8> = (0..len).map(|i| (x >> (i % 56)) as u8).collect();
            if !buf.is_empty() {
                buf[0] = 22;
            }
            if buf.len() > 1 {
                buf[1] = 3;
            }
            let _ = parse(&buf, 16_384);
        }
    }
}
