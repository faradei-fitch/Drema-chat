//! The whole-file check of each ingress address:
//! a path that answers but freezes mid-file is taken out of the choice.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::task::JoinSet;
use tokio::time::sleep;

use crate::http::{self, Url};
use crate::node::Node;
use crate::proxy_v2::{self, Command};
use crate::rand;

pub async fn check(node: &Node, url: &Url, addr: SocketAddr) -> bool {
    let Some(nonce) = rand::nonce12() else { return false };
    let header = proxy_v2::encode(&node.config.key, &Command::Local, node.now_unix(), nonce);
    let req = http::Request {
        method: "GET",
        url,
        headers: vec![("Accept-Encoding".into(), "identity".into())],
        body: Vec::new(),
        connect_to: Some(addr),
        preamble: Some(header),
        deadline: node.config.probe_timeout,
        max_body: 0,
        count_until: Some(node.config.probe_min_bytes),
    };
    match http::send(req, &node.tls).await {
        Ok(resp) => resp.status == 200 && resp.body_len >= node.config.probe_min_bytes,
        Err(_) => false,
    }
}

pub async fn run(node: Arc<Node>) {
    let Some(url) = node.config.probe_url.as_deref().and_then(|u| Url::parse(u).ok()) else {
        std::future::pending::<()>().await;
        return;
    };
    sleep(Duration::from_secs(3)).await;
    loop {
        let mut set = JoinSet::new();
        for addr in node.upstreams.addresses().into_iter().take(16) {
            let node = node.clone();
            let url = url.clone();
            set.spawn(async move { (addr, check(&node, &url, addr).await) });
        }
        while let Some(done) = set.join_next().await {
            if let Ok((addr, ok)) = done {
                node.upstreams.probe_result(addr, ok);
            }
        }
        sleep(rand::jitter(node.config.probe_interval, 0.1)).await;
    }
}
