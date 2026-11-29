//! The signed list of servers (docs/community-nodes.md): the names a node lets through, more API
//! addresses for the heartbeat, more ingress addresses. Believed only with a valid signature
//! and a serial no smaller than the one already taken.

use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Deserialize;
use serde_json::json;
use tokio::time::sleep;

use crate::config::BUILTIN_NAMES;
use crate::http::{self, Url};
use crate::node::Node;
use crate::{log, rand, sni};

pub const CONTEXT: &[u8] = b"drema/v1/servers\0";

#[derive(Deserialize)]
struct Published {
    list: String,
    signature: String,
}

#[derive(Deserialize, Debug, PartialEq)]
pub struct List {
    pub serial: u64,
    pub servers: Vec<String>,
    #[serde(default)]
    pub relays: Vec<String>,
    #[serde(default)]
    pub node_ingress: Vec<String>,
}

pub fn verify(published: &[u8], key: &[u8; 32]) -> Result<List, String> {
    let p: Published = serde_json::from_slice(published).map_err(|_| "not a signed list")?;
    let payload = URL_SAFE_NO_PAD.decode(p.list.trim_end_matches('=')).map_err(|_| "bad list encoding")?;
    let signature = URL_SAFE_NO_PAD.decode(p.signature.trim_end_matches('=')).map_err(|_| "bad signature encoding")?;
    let mut signed = CONTEXT.to_vec();
    signed.extend_from_slice(&payload);
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, key)
        .verify(&signed, &signature)
        .map_err(|_| "the signature does not match")?;
    serde_json::from_slice(&payload).map_err(|e| format!("bad list: {e}"))
}

/// The names to let through: the built-in ones and every server host of the list.
pub fn names(list: &List) -> HashSet<String> {
    let mut names: HashSet<String> = BUILTIN_NAMES.iter().map(|s| s.to_string()).collect();
    for s in list.servers.iter().take(64) {
        if let Ok(u) = Url::parse(s) {
            if let Some(h) = sni::normalize_host(u.host.as_bytes()) {
                names.insert(h);
            }
        }
    }
    names
}

fn apply(node: &Node, list: &List) {
    let names = names(list);
    let count = names.len();
    node.set_allowed(names);
    let apis: Vec<String> = list
        .servers
        .iter()
        .filter(|s| !list.relays.contains(s) && s.starts_with("https://"))
        .take(32)
        .map(|s| s.trim_end_matches('/').to_string())
        .collect();
    *node.apis.write().unwrap_or_else(|p| p.into_inner()) = apis;
    let ingress: Vec<String> = list
        .node_ingress
        .iter()
        .filter(|a| a.len() < 256 && a.contains(':') && !a.contains('/'))
        .take(16)
        .cloned()
        .collect();
    node.upstreams.set_extra(ingress);
    let before = node.list_serial.swap(list.serial, Relaxed);
    if before != list.serial {
        log::info("list_accepted", json!({"serial": list.serial, "names": count}));
    }
}

pub async fn fetch_once(node: &Arc<Node>) -> bool {
    let current = node.list_serial.load(Relaxed);
    for address in &node.config.directories {
        let Ok(url) = Url::parse(address) else { continue };
        let req = http::Request {
            method: "GET",
            url: &url,
            headers: vec![("Accept".into(), "application/json".into())],
            body: Vec::new(),
            connect_to: None,
            preamble: None,
            deadline: Duration::from_secs(15),
            max_body: 256 * 1024,
            count_until: None,
        };
        match http::send(req, &node.tls).await {
            Ok(resp) if resp.status == 200 => match verify(&resp.body, &node.config.directory_key) {
                Ok(list) if list.serial >= current => {
                    apply(node, &list);
                    return true;
                }
                Ok(_) => log::debug("list_older", json!({"from": address})),
                Err(e) => log::warn("list_refused", json!({"from": address, "error": e})),
            },
            Ok(resp) => log::debug("list_unavailable", json!({"from": address, "status": resp.status})),
            Err(e) => log::debug("list_unavailable", json!({"from": address, "error": e})),
        }
    }
    false
}

pub async fn run(node: Arc<Node>) {
    sleep(Duration::from_secs(1)).await;
    loop {
        let ok = fetch_once(&node).await;
        let wait = if ok {
            node.config.directory_interval
        } else {
            node.config.directory_interval.min(Duration::from_secs(300))
        };
        sleep(rand::jitter(wait, 0.1)).await;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// The list published at drema.chat on 2026-11-29 (serial 4), with the apps' key.
    const PUBLISHED: &str = r#"{"list":"eyJ2IjoxLCJzZXJpYWwiOjQsImlzc3VlZF9hdCI6IjIwMjYtMTEtMTZUMDk6MjQ6MTAuNjMyWiIsInNlcnZlcnMiOlsiaHR0cHM6Ly9kcmVtYS5jaGF0L2FwaSIsImh0dHBzOi8vcXVpZXRwaWVyLnRvcC9hcGkiLCJodHRwczovL2NhbG1yb3V0ZS5zYnMvYXBpIiwiaHR0cHM6Ly9zb2Z0aGFyYm9yLmNsaWNrL2FwaSIsImh0dHBzOi8vZWRnZTEuY2FsbXJvdXRlLnNicy9hcGkiXSwiZGlyZWN0b3JpZXMiOlsiaHR0cHM6Ly9kcmVtYS5jaGF0L3NlcnZlcnMuanNvbiIsImh0dHBzOi8vcXVpZXRwaWVyLnRvcC9zZXJ2ZXJzLmpzb24iLCJodHRwczovL2NhbG1yb3V0ZS5zYnMvc2VydmVycy5qc29uIiwiaHR0cHM6Ly9zb2Z0aGFyYm9yLmNsaWNrL3NlcnZlcnMuanNvbiIsImh0dHBzOi8vZWRnZTEuY2FsbXJvdXRlLnNicy9zZXJ2ZXJzLmpzb24iXSwicmVsYXlzIjpbImh0dHBzOi8vZWRnZTEuY2FsbXJvdXRlLnNicy9hcGkiXSwibmFtZXMiOnsiaHR0cHM6Ly9kcmVtYS5jaGF0L2FwaSI6ItCe0YHQvdC-0LLQvdC-0LkiLCJodHRwczovL3F1aWV0cGllci50b3AvYXBpIjoi0J_RgNC40YfQsNC7IiwiaHR0cHM6Ly9jYWxtcm91dGUuc2JzL2FwaSI6ItCi0YDQvtC_0LAiLCJodHRwczovL3NvZnRoYXJib3IuY2xpY2svYXBpIjoi0JPQsNCy0LDQvdGMIiwiaHR0cHM6Ly9lZGdlMS5jYWxtcm91dGUuc2JzL2FwaSI6ItCc0L7RgdGCIn19","signature":"1raNY5TZCfj1zYPGnWbM2sCx0dFBK7xRA3YSF9ME_K9l6SIV4sFuDNfE1BrcJAAuxJoFIAEF2Rb__hUYCjK-DA"}"#;

    fn key() -> [u8; 32] {
        URL_SAFE_NO_PAD.decode(crate::config::DIRECTORY_KEY).unwrap().try_into().unwrap()
    }

    #[test]
    fn verifies_the_real_list() {
        let list = verify(PUBLISHED.as_bytes(), &key()).unwrap();
        assert_eq!(list.serial, 4);
        assert_eq!(list.relays, vec!["https://edge1.calmroute.sbs/api"]);
        let n = names(&list);
        assert!(n.contains("drema.chat") && n.contains("softharbor.click") && n.contains("edge1.calmroute.sbs"));
    }

    #[test]
    fn refuses_a_changed_list() {
        let mut v: serde_json::Value = serde_json::from_str(PUBLISHED).unwrap();
        let payload = URL_SAFE_NO_PAD.decode(v["list"].as_str().unwrap()).unwrap();
        let forged = String::from_utf8(payload).unwrap().replace("quietpier.top", "evil.example");
        v["list"] = URL_SAFE_NO_PAD.encode(forged).into();
        assert!(verify(v.to_string().as_bytes(), &key()).is_err());
        assert!(verify(b"{}", &key()).is_err());
        assert!(verify(PUBLISHED.as_bytes(), &[0; 32]).is_err());
    }
}
