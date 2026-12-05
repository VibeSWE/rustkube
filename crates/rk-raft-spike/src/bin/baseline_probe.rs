//! Minimal baseline binary (Tokio + loopback TCP + `AsyncDiskWal`, zero Raft engine)
//! for measuring exact `.text` and stripped release binary size deltas of `openraft` vs `raft-rs`.

#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    clippy::let_underscore_must_use,
    clippy::map_err_ignore
)]

use std::path::PathBuf;
use std::time::Duration;

use rk_raft_spike::net::{NetDelayInjector, NetDelayProfile};
use rk_raft_spike::wal::{AsyncDiskWal, WalControl};
use tokio::net::TcpListener;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let wal_path = parse_arg(&args, "--wal").map_or_else(
        || PathBuf::from("/tmp/rk-raft-spike-baseline.wal"),
        PathBuf::from,
    );
    let bind = parse_arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:0".to_owned());
    let idle_ms: u64 = parse_arg(&args, "--idle-ms")
        .and_then(|s| s.parse().ok())
        .unwrap_or(100);

    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("baseline-probe: failed to build tokio runtime");
        return;
    };

    let wal_path_run = wal_path.clone();
    rt.block_on(async move {
        let Ok(listener) = TcpListener::bind(&bind).await else {
            eprintln!("baseline-probe: failed to bind {bind}");
            return;
        };
        let ctl = WalControl::new();
        let Ok(wal) = AsyncDiskWal::open(&wal_path_run, ctl) else {
            eprintln!("baseline-probe: failed to open wal");
            return;
        };
        let delay = NetDelayInjector::new(NetDelayProfile::loopback(), 1);
        delay.delay_one_way().await;
        let _ = wal.append_and_sync(b"baseline-init").await;

        if let Ok(addr) = listener.local_addr() {
            println!("READY pid={} addr={addr}", std::process::id());
        }
        tokio::time::sleep(Duration::from_millis(idle_ms)).await;
        wal.shutdown().await;
    });

    let _ = std::fs::remove_file(&wal_path);
}

fn parse_arg(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
