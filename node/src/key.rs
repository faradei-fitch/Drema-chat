//! The node's key (`DREMA_NODE_KEY`, docs/community-nodes.md, «Ключ узла»):
//! `dn1_` + base64url(node_id 16 ‖ secret 32 ‖ check 4), check = SHA-256(node_id ‖ secret)[..4].

use std::fmt;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use ring::{digest, hmac, rand::SecureRandom as _};

pub const PREFIX: &str = "dn1_";

#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    Missing,
    Prefix,
    Encoding,
    Length,
    Check,
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KeyError::Missing => "DREMA_NODE_KEY is not set: get a key from @nodebot in Drema",
            KeyError::Prefix => "DREMA_NODE_KEY must start with dn1_",
            KeyError::Encoding => "DREMA_NODE_KEY is not valid base64url",
            KeyError::Length => "DREMA_NODE_KEY has the wrong length: copy it whole",
            KeyError::Check => "DREMA_NODE_KEY does not pass its check: a character is wrong, copy it again",
        })
    }
}

#[derive(Clone)]
pub struct NodeKey {
    id: [u8; 16],
    secret: hmac::Key,
    raw_secret: [u8; 32],
}

impl fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeKey({})", self.short_id())
    }
}

impl PartialEq for NodeKey {
    fn eq(&self, other: &Self) -> bool {
        self.id == other.id && ct_eq(&self.raw_secret, &other.raw_secret)
    }
}

impl NodeKey {
    pub fn new(id: [u8; 16], raw_secret: [u8; 32]) -> NodeKey {
        NodeKey { id, secret: hmac::Key::new(hmac::HMAC_SHA256, &raw_secret), raw_secret }
    }

    /// A fresh key, for tests and for the issuing side.
    pub fn generate() -> Option<NodeKey> {
        let rng = ring::rand::SystemRandom::new();
        let mut id = [0u8; 16];
        let mut secret = [0u8; 32];
        rng.fill(&mut id).ok()?;
        rng.fill(&mut secret).ok()?;
        Some(NodeKey::new(id, secret))
    }

    pub fn parse(text: &str) -> Result<NodeKey, KeyError> {
        let text = text.trim();
        if text.is_empty() {
            return Err(KeyError::Missing);
        }
        let body = text.strip_prefix(PREFIX).ok_or(KeyError::Prefix)?;
        let bytes = URL_SAFE_NO_PAD.decode(body).map_err(|_| KeyError::Encoding)?;
        if bytes.len() != 52 {
            return Err(KeyError::Length);
        }
        let (id_part, rest) = bytes.split_at(16);
        let (secret_part, check) = rest.split_at(32);
        let mut id = [0u8; 16];
        id.copy_from_slice(id_part);
        let mut secret = [0u8; 32];
        secret.copy_from_slice(secret_part);
        if !ct_eq(&checksum(&id, &secret), check) {
            return Err(KeyError::Check);
        }
        Ok(NodeKey::new(id, secret))
    }

    pub fn encode(&self) -> String {
        let mut bytes = Vec::with_capacity(52);
        bytes.extend_from_slice(&self.id);
        bytes.extend_from_slice(&self.raw_secret);
        bytes.extend_from_slice(&checksum(&self.id, &self.raw_secret));
        format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn id(&self) -> &[u8; 16] {
        &self.id
    }

    pub fn id_text(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.id)
    }

    /// What the journal shows: the first 8 hex characters of the id.
    pub fn short_id(&self) -> String {
        self.id.iter().take(4).map(|b| format!("{b:02x}")).collect()
    }

    /// HMAC-SHA256 of the parts, one after another.
    pub fn mac(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut ctx = hmac::Context::with_key(&self.secret);
        for part in parts {
            ctx.update(part);
        }
        let tag = ctx.sign();
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Constant-time check of a MAC over the parts.
    pub fn verify(&self, parts: &[&[u8]], mac: &[u8]) -> bool {
        let message: Vec<u8> = parts.concat();
        hmac::verify(&self.secret, &message, mac).is_ok()
    }
}

/// Equality that takes the same time wherever the first difference is.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn checksum(id: &[u8; 16], secret: &[u8; 32]) -> [u8; 4] {
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(id);
    ctx.update(secret);
    let sum = ctx.finish();
    let mut out = [0u8; 4];
    for (o, b) in out.iter_mut().zip(sum.as_ref()) {
        *o = *b;
    }
    out
}

pub fn sha256_hex(data: &[u8]) -> String {
    digest::digest(&digest::SHA256, data).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn round_trip_and_checks() {
        let key = NodeKey::generate().unwrap();
        let text = key.encode();
        assert!(text.starts_with("dn1_"));
        assert_eq!(text.len(), 4 + 70);
        assert_eq!(NodeKey::parse(&text).unwrap(), key);
        assert_eq!(NodeKey::parse(&format!("  {text}\n")).unwrap(), key);
        assert_eq!(NodeKey::parse(""), Err(KeyError::Missing));
        assert_eq!(NodeKey::parse("dn2_abc"), Err(KeyError::Prefix));
        assert_eq!(NodeKey::parse("dn1_***"), Err(KeyError::Encoding));
        assert_eq!(NodeKey::parse("dn1_AAAA"), Err(KeyError::Length));
        // One character changed.
        let mut broken: Vec<char> = text.chars().collect();
        let i = 10;
        broken[i] = if broken[i] == 'A' { 'B' } else { 'A' };
        let broken: String = broken.into_iter().collect();
        assert_eq!(NodeKey::parse(&broken), Err(KeyError::Check));
        assert!(!format!("{key:?}").contains(&text[4..20]));
    }

    #[test]
    fn mac_matches_ring() {
        let key = NodeKey::new([1; 16], [2; 32]);
        let mac = key.mac(&[b"ab", b"c"]);
        let expected = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &[2; 32]), b"abc");
        assert_eq!(&mac[..], expected.as_ref());
        assert!(key.verify(&[b"abc"], &mac));
        assert!(!key.verify(&[b"abd"], &mac));
    }
}
