//! `drema-node` — run the node (default), `health` (Docker's check), `status`, `version`,
//! `keygen` (a key for local tests; real keys come from @nodebot).
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use drema_node::{config::Config, health, key::NodeKey, log, node};
use serde_json::json;

fn health_address() -> String {
    std::env::var("DREMA_HEALTH_LISTEN")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| "127.0.0.1:8442".into())
}

fn main() {
    let command = std::env::args().nth(1).unwrap_or_else(|| "run".into());
    let code = match command.as_str() {
        "run" => run(),
        "health" => match health::ask(&health_address()) {
            Ok((200, _)) => 0,
            Ok((status, body)) => {
                eprintln!("unhealthy ({status}): {}", body.trim());
                1
            }
            Err(e) => {
                eprintln!("no answer from the node: {e}");
                1
            }
        },
        "status" => match health::ask(&health_address()) {
            Ok((_, body)) => {
                match serde_json::from_str::<serde_json::Value>(&body) {
                    Ok(v) => println!("{}", serde_json::to_string_pretty(&v).unwrap_or(body)),
                    Err(_) => println!("{body}"),
                }
                0
            }
            Err(e) => {
                eprintln!("no answer from the node: {e}");
                1
            }
        },
        "version" | "--version" | "-V" => {
            println!("drema-node {}", env!("CARGO_PKG_VERSION"));
            0
        }
        "keygen" => match NodeKey::generate() {
            Some(k) => {
                println!("{}", k.encode());
                0
            }
            None => 1,
        },
        _ => {
            eprintln!("usage: drema-node [run | health | status | version | keygen]");
            64
        }
    };
    std::process::exit(code);
}

fn run() -> i32 {
    log::set_level(&std::env::var("DREMA_LOG").unwrap_or_default());
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(|l| format!("{}:{}", l.file(), l.line())).unwrap_or_default();
        let message = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        log::error("panic", json!({"at": place, "message": message}));
    }));
    let env = |name: &str| std::env::var(name).ok();
    let config = match Config::from_env(&env) {
        Ok(c) => c,
        Err(e) => {
            log::error("config", json!({"error": e}));
            return 78;
        }
    };
    node::raise_file_limit();
    let runtime = match tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("drema-node").build() {
        Ok(r) => r,
        Err(e) => {
            log::error("runtime", json!({"error": e.to_string()}));
            return 71;
        }
    };
    // The process exits right after: the runtime is not dropped, so a stuck DNS lookup on a
    // blocking thread cannot hold the exit.
    let code = runtime.block_on(node::run(config));
    std::mem::forget(runtime);
    code
}
