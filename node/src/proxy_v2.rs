//! The PROXY protocol v2 header a node puts before each connection, with the node's signature in
//! TLV 0xE0 (docs/community-nodes.md, «Заголовок PROXY v2 от узла»). Both halves are here: the
//! node writes it, the ingress (and the tests' edge) parses and checks it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::key::NodeKey;

pub const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
pub const TLV_NODE_AUTH: u8 = 0xE0;
pub const AUTH_VERSION: u8 = 1;
const AUTH_LEN: usize = 1 + 16 + 8 + 12 + 32;
const CONTEXT: &[u8] = b"drema-node-v1\0";
/// The ingress refuses longer headers.
pub const MAX_HEADER: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// The node's own connection (path checks).
    Local,
    /// A device's connection: where it came from, and where it came to at the node.
    Proxy { source: SocketAddr, destination: SocketAddr },
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ProxyError {
    Signature,
    Version,
    Family,
    TooLong,
    Malformed,
    NoAuth,
    AuthVersion,
    BadMac,
    Clock,
}

/// An IPv4 address mapped into IPv6 is written as IPv4.
pub fn canonical(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        SocketAddr::V4(_) => addr,
    }
}

fn family_and_source(command: &Command) -> (u8, u8, Vec<u8>, Vec<u8>) {
    match command {
        Command::Local => (0x0, 0x00, Vec::new(), Vec::new()),
        Command::Proxy { source, destination } => {
            let (s, d) = (canonical(*source), canonical(*destination));
            match (s.ip(), d.ip()) {
                (IpAddr::V4(si), IpAddr::V4(di)) => {
                    let mut src = si.octets().to_vec();
                    src.extend_from_slice(&s.port().to_be_bytes());
                    let mut dst = di.octets().to_vec();
                    dst.extend_from_slice(&d.port().to_be_bytes());
                    (0x1, 0x11, src, dst)
                }
                (si, di) => {
                    let v6 = |ip: IpAddr| match ip {
                        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
                        IpAddr::V6(v6) => v6,
                    };
                    let mut src = v6(si).octets().to_vec();
                    src.extend_from_slice(&s.port().to_be_bytes());
                    let mut dst = v6(di).octets().to_vec();
                    dst.extend_from_slice(&d.port().to_be_bytes());
                    (0x1, 0x21, src, dst)
                }
            }
        }
    }
}

fn mac_input(node_id: &[u8; 16], time: u64, nonce: &[u8; 12], command: u8, family: u8, source: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(CONTEXT.len() + 16 + 8 + 12 + 2 + source.len());
    m.extend_from_slice(CONTEXT);
    m.extend_from_slice(node_id);
    m.extend_from_slice(&time.to_be_bytes());
    m.extend_from_slice(nonce);
    m.push(command);
    m.push(family);
    m.extend_from_slice(source);
    m
}

/// The header for one connection, signed with the node's key.
pub fn encode(key: &NodeKey, command: &Command, unix_time: u64, nonce: [u8; 12]) -> Vec<u8> {
    let (cmd, family, src, dst) = family_and_source(command);
    let mac = key.mac(&[&mac_input(key.id(), unix_time, &nonce, cmd, family, &src)]);
    let mut tlv = Vec::with_capacity(3 + AUTH_LEN);
    tlv.push(TLV_NODE_AUTH);
    tlv.extend_from_slice(&(AUTH_LEN as u16).to_be_bytes());
    tlv.push(AUTH_VERSION);
    tlv.extend_from_slice(key.id());
    tlv.extend_from_slice(&unix_time.to_be_bytes());
    tlv.extend_from_slice(&nonce);
    tlv.extend_from_slice(&mac);
    let body_len = src.len() + dst.len() + tlv.len();
    let mut out = Vec::with_capacity(16 + body_len);
    out.extend_from_slice(&SIGNATURE);
    out.push(0x20 | cmd);
    out.push(family);
    out.extend_from_slice(&(body_len as u16).to_be_bytes());
    // The address block is source address, destination address, source port, destination port.
    let split = |v: &[u8]| -> (Vec<u8>, Vec<u8>) {
        let n = v.len().saturating_sub(2);
        (v.get(..n).unwrap_or_default().to_vec(), v.get(n..).unwrap_or_default().to_vec())
    };
    let (sa, sp) = split(&src);
    let (da, dp) = split(&dst);
    out.extend_from_slice(&sa);
    out.extend_from_slice(&da);
    out.extend_from_slice(&sp);
    out.extend_from_slice(&dp);
    out.extend_from_slice(&tlv);
    out
}

/// A parsed header, not yet checked.
#[derive(Debug, Clone)]
pub struct Parsed {
    pub command: Command,
    pub node_id: [u8; 16],
    pub time: u64,
    pub nonce: [u8; 12],
    mac: [u8; 32],
    signed: Vec<u8>,
    /// How many bytes of the buffer the header took.
    pub len: usize,
}

impl Parsed {
    /// Checks the signature with the node's key and the time against `now` (seconds).
    pub fn verify(&self, key: &NodeKey, now: u64, max_skew: u64) -> Result<(), ProxyError> {
        if key.id() != &self.node_id || !key.verify(&[&self.signed], &self.mac) {
            return Err(ProxyError::BadMac);
        }
        if now.abs_diff(self.time) > max_skew {
            return Err(ProxyError::Clock);
        }
        Ok(())
    }
}

fn get(buf: &[u8], range: std::ops::Range<usize>) -> Result<&[u8], ProxyError> {
    buf.get(range).ok_or(ProxyError::Malformed)
}

fn arr<const N: usize>(buf: &[u8], at: usize) -> Result<[u8; N], ProxyError> {
    let mut out = [0u8; N];
    out.copy_from_slice(get(buf, at..at + N)?);
    Ok(out)
}

fn u16_at(buf: &[u8], at: usize) -> Result<u16, ProxyError> {
    Ok(u16::from_be_bytes(arr::<2>(buf, at)?))
}

/// `Ok(None)` while the header is not here whole.
pub fn parse(buf: &[u8]) -> Result<Option<Parsed>, ProxyError> {
    let have = buf.len().min(12);
    if buf.get(..have) != SIGNATURE.get(..have) {
        return Err(ProxyError::Signature);
    }
    let Some(head) = buf.get(..16) else { return Ok(None) };
    let [ver_cmd, family] = arr::<2>(head, 12)?;
    if ver_cmd >> 4 != 2 {
        return Err(ProxyError::Version);
    }
    let cmd = ver_cmd & 0x0f;
    let len = u16_at(head, 14)? as usize;
    if 16 + len > MAX_HEADER {
        return Err(ProxyError::TooLong);
    }
    let Some(body) = buf.get(16..16 + len) else { return Ok(None) };
    let (command, addr_len, source) = match (cmd, family) {
        (0x0, _) => (Command::Local, 0usize, Vec::new()),
        (0x1, 0x11) => {
            let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(arr::<4>(body, 0)?)), u16_at(body, 8)?);
            let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::from(arr::<4>(body, 4)?)), u16_at(body, 10)?);
            let mut signed_src = get(body, 0..4)?.to_vec();
            signed_src.extend_from_slice(get(body, 8..10)?);
            (Command::Proxy { source, destination }, 12, signed_src)
        }
        (0x1, 0x21) => {
            let source = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(arr::<16>(body, 0)?)), u16_at(body, 32)?);
            let destination = SocketAddr::new(IpAddr::V6(Ipv6Addr::from(arr::<16>(body, 16)?)), u16_at(body, 34)?);
            let mut signed_src = get(body, 0..16)?.to_vec();
            signed_src.extend_from_slice(get(body, 32..34)?);
            (Command::Proxy { source, destination }, 36, signed_src)
        }
        (0x1, _) => return Err(ProxyError::Family),
        _ => return Err(ProxyError::Version),
    };
    let signed_family = if cmd == 0 { 0 } else { family };
    let mut tlvs = body.get(addr_len..).ok_or(ProxyError::Malformed)?;
    let mut auth: Option<&[u8]> = None;
    while !tlvs.is_empty() {
        let kind = *tlvs.first().ok_or(ProxyError::Malformed)?;
        let n = u16_at(tlvs, 1)? as usize;
        let value = get(tlvs, 3..3 + n)?;
        if kind == TLV_NODE_AUTH {
            if auth.is_some() {
                return Err(ProxyError::Malformed);
            }
            auth = Some(value);
        }
        tlvs = tlvs.get(3 + n..).ok_or(ProxyError::Malformed)?;
    }
    let auth = auth.ok_or(ProxyError::NoAuth)?;
    if auth.len() != AUTH_LEN {
        return Err(ProxyError::Malformed);
    }
    if auth.first() != Some(&AUTH_VERSION) {
        return Err(ProxyError::AuthVersion);
    }
    let node_id = arr::<16>(auth, 1)?;
    let time = u64::from_be_bytes(arr::<8>(auth, 17)?);
    let nonce = arr::<12>(auth, 25)?;
    let mac = arr::<32>(auth, 37)?;
    let signed = mac_input(&node_id, time, &nonce, cmd, signed_family, &source);
    Ok(Some(Parsed { command, node_id, time, nonce, mac, signed, len: 16 + len }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    fn key() -> NodeKey {
        NodeKey::new([3; 16], [4; 32])
    }

    #[test]
    fn round_trip_v4_v6_local() {
        let k = key();
        for command in [
            Command::Local,
            Command::Proxy {
                source: "203.0.113.7:51000".parse().unwrap(),
                destination: "198.51.100.1:443".parse().unwrap(),
            },
            Command::Proxy {
                source: "[2001:db8::7]:51000".parse().unwrap(),
                destination: "[2001:db8::1]:443".parse().unwrap(),
            },
        ] {
            let mut h = encode(&k, &command, 1_000, [5; 12]);
            h.extend_from_slice(b"tail");
            for n in 0..h.len() - 4 {
                assert!(parse(&h[..n]).unwrap().is_none(), "prefix {n}");
            }
            let p = parse(&h).unwrap().unwrap();
            assert_eq!(p.command, command);
            assert_eq!(&h[p.len..], b"tail");
            assert_eq!(p.verify(&k, 1_050, 120), Ok(()));
            assert_eq!(p.verify(&k, 1_500, 120), Err(ProxyError::Clock));
            assert_eq!(p.verify(&NodeKey::new([3; 16], [5; 32]), 1_000, 120), Err(ProxyError::BadMac));
        }
    }

    #[test]
    fn mapped_addresses_are_written_as_v4() {
        let command = Command::Proxy {
            source: "[::ffff:203.0.113.7]:51000".parse().unwrap(),
            destination: "[::ffff:198.51.100.1]:443".parse().unwrap(),
        };
        let h = encode(&key(), &command, 1, [0; 12]);
        assert_eq!(h[13], 0x11);
        let p = parse(&h).unwrap().unwrap();
        assert_eq!(
            p.command,
            Command::Proxy {
                source: "203.0.113.7:51000".parse().unwrap(),
                destination: "198.51.100.1:443".parse().unwrap()
            }
        );
    }

    #[test]
    fn a_changed_address_breaks_the_signature() {
        let k = key();
        let command = Command::Proxy {
            source: "203.0.113.7:51000".parse().unwrap(),
            destination: "198.51.100.1:443".parse().unwrap(),
        };
        let mut h = encode(&k, &command, 1_000, [5; 12]);
        h[16] ^= 1; // first byte of the source address
        assert_eq!(parse(&h).unwrap().unwrap().verify(&k, 1_000, 120), Err(ProxyError::BadMac));
    }

    #[test]
    fn refuses_garbage() {
        assert_eq!(parse(b"\x16\x03\x01").unwrap_err(), ProxyError::Signature);
        let mut h = encode(&key(), &Command::Local, 1, [0; 12]);
        h[12] = 0x11;
        assert_eq!(parse(&h).unwrap_err(), ProxyError::Version);
        let mut long = SIGNATURE.to_vec();
        long.extend_from_slice(&[0x21, 0x11, 0x02, 0x00]);
        assert_eq!(parse(&long).unwrap_err(), ProxyError::TooLong);
        let mut no_auth = SIGNATURE.to_vec();
        no_auth.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
        assert_eq!(parse(&no_auth).unwrap_err(), ProxyError::NoAuth);
        let good = encode(&key(), &Command::Local, 1, [0; 12]);
        for i in 12..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0xff;
            let _ = parse(&bad);
        }
    }
}
