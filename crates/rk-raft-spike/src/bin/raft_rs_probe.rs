//! Standalone single-node `raft-rs 0.7.0` OS process probe for release binary `.text` size,
//! 3-process idle RSS/PSS (`/proc/<pid>/smaps_rollup`), and idle wakeup measurements.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::let_underscore_must_use,
    clippy::map_err_ignore
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Duration;

use rk_raft_spike::net::{NetDelayInjector, NetDelayProfile};
use rk_raft_spike::raft_rs_node::RaftRsNodeHandle;
use tokio::net::TcpListener;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let id: u64 = parse_arg(&args, "--id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let bind = parse_arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:0".to_owned());
    let wal_path = parse_arg(&args, "--wal").map_or_else(
        || PathBuf::from(format!("/tmp/rk-raft-rs-probe-{id}.wal")),
        PathBuf::from,
    );
    let idle_ms: u64 = parse_arg(&args, "--idle-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3_000);
    let mut peers = parse_peers(&args);

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("raft-rs-probe: failed to build tokio runtime");
        return;
    };

    let wal_path_run = wal_path.clone();
    rt.block_on(async move {
        let Ok(listener) = TcpListener::bind(&bind).await else {
            eprintln!("raft-rs-probe: failed to bind {bind}");
            return;
        };
        let Ok(local_addr) = listener.local_addr() else {
            eprintln!("raft-rs-probe: local_addr failed");
            return;
        };
        peers.entry(id).or_insert_with(|| local_addr.to_string());

        let delay = NetDelayInjector::new(NetDelayProfile::loopback(), id);
        let Ok(mut node) =
            RaftRsNodeHandle::start_with_listener(id, listener, peers, &wal_path_run, &delay)
        else {
            eprintln!("raft-rs-probe: failed to start node {id}");
            return;
        };

        tokio::time::sleep(Duration::from_millis(1_100)).await;
        if let Ok(st) = node.status().await {
            if st.is_leader {
                let _ = node
                    .propose_kv(1, "probe-init".to_owned(), vec![b'x'; 256])
                    .await;
            }
            println!(
                "READY engine=raft-rs id={id} pid={} addr={} term={} leader={}",
                std::process::id(),
                node.addr,
                st.term,
                st.leader_id
            );
        }

        tokio::time::sleep(Duration::from_millis(idle_ms)).await;
        node.shutdown().await;
    });

    let _ = std::fs::remove_file(&wal_path);
}

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}

fn parse_peers(args: &[String]) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    for win in args.windows(2) {
        if win[0] == "--peer" {
            if let Some((id_str, addr)) = win[1].split_once('=') {
                if let Ok(pid) = id_str.parse::<u64>() {
                    out.insert(pid, addr.to_owned());
                }
            }
        }
    }
    out
}
