//! Drema community node (docs/community-nodes.md): takes TLS connections of Drema's apps on :443,
//! checks the name in the ClientHello and passes the bytes, unopened, to Drema's ingress for
//! nodes behind a signed PROXY v2 header.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

pub mod config;
pub mod directory;
pub mod health;
pub mod heartbeat;
pub mod http;
pub mod key;
pub mod limits;
pub mod log;
pub mod node;
pub mod pool;
pub mod port;
pub mod probe;
pub mod proxy_v2;
pub mod rand;
pub mod relay;
pub mod sni;
pub mod stats;
pub mod upstream;
