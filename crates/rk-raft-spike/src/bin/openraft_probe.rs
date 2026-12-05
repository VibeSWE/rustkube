//! Standalone single-node `openraft 0.9.26` OS process probe for release binary `.text` size,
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

use openraft::BasicNode;
use rk_raft_spike::net::{NetDelayInjector, NetDelayProfile};
use rk_raft_spike::openraft_node::{KvCommand, OpenRaftNodeHandle};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let id: u64 = parse_arg(&args, "--id")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let bind = parse_arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:0".to_owned());
    let wal_path = parse_arg(&args, "--wal").map_or_else(
        || PathBuf::from(format!("/tmp/rk-openraft-probe-{id}.wal")),
        PathBuf::from,
    );
    let idle_ms: u64 = parse_arg(&args, "--idle-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(3_000);
    let do_init = args.iter().any(|a| a == "--init");
    let peers = parse_peers(&args);

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("openraft-probe: failed to build tokio runtime");
        return;
    };

    let wal_path_run = wal_path.clone();
    rt.block_on(async move {
        let delay = NetDelayInjector::new(NetDelayProfile::loopback(), id);
        let Ok(mut node) = OpenRaftNodeHandle::start(id, &bind, &wal_path_run, delay).await else {
            eprintln!("openraft-probe: failed to start node {id}");
            return;
        };

        if do_init && !peers.is_empty() {
            tokio::time::sleep(Duration::from_millis(300)).await;
            let members: BTreeMap<u64, BasicNode> = peers
                .into_iter()
                .map(|(pid, addr)| (pid, BasicNode { addr }))
                .collect();
            let _ = node.raft.initialize(members).await;
        }

        // Wait briefly for election to settle, then run one warm write if leader.
        tokio::time::sleep(Duration::from_millis(800)).await;
        let m = node.raft.metrics().borrow().clone();
        if m.current_leader == Some(id) {
            let _ = node
                .raft
                .client_write(KvCommand {
                    seq: 1,
                    key: "probe-init".to_owned(),
                    value: vec![b'x'; 256],
                })
                .await;
        }

        println!(
            "READY engine=openraft id={id} pid={} addr={} term={} leader={:?}",
            std::process::id(),
            node.addr,
            node.raft.metrics().borrow().current_term,
            node.raft.metrics().borrow().current_leader
        );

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
