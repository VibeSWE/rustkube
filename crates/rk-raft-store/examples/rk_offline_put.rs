//! Harness tool (verification only, never shipped): writes ONE raw key/value into a **stopped**
//! single-node RustKube store, `<data-dir>/store`, through the normal crash-safe `RaftStore` /
//! `rk-wal` write path. The dp-proof harness uses it to plant an undecodable persisted RBAC
//! entry so the next server start boots DEGRADED (`degraded_boot_retires`,
//! `terminal_stop_retires`); `rustkube-server-single store delete-key` removes it again.
//!
//! ```text
//! cargo build --locked --release -p rk-raft-store --example rk_offline_put
//! rk_offline_put <data-dir> <key> <value-hex>
//! ```
//!
//! The ring geometry is read from the existing segments (`seg-*.wal`: their count and their
//! common length), so the tool never grows or reshapes the ring. The WAL directory's exclusive
//! lock refuses a running server. Periodic checkpoints are disabled, so only the term-start entry
//! and the single put are appended.

use std::io::Write as _;
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{KvStore as _, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig, SyncChoice, SyncMode};

/// Wakes the thread that polls the future.
struct ThreadWaker(std::thread::Thread);

impl Wake for ThreadWaker {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Minimal executor for the one `txn` future (no async runtime in this crate's dependencies).
fn block_on<F: std::future::Future>(fut: F) -> F::Output {
    let mut fut = std::pin::pin!(fut);
    let waker = Waker::from(Arc::new(ThreadWaker(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = fut.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

/// The ring as it exists on disk: `seg-*.wal` count and their (equal) length.
fn geometry(wal_dir: &Path) -> Result<Geometry, String> {
    let rd = |e: std::io::Error| format!("read {}: {e}", wal_dir.display());
    let mut slots = 0_u32;
    let mut segment_len = None;
    for entry in std::fs::read_dir(wal_dir).map_err(rd)? {
        let entry = entry.map_err(rd)?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if !(name.starts_with("seg-") && name.ends_with(".wal")) {
            continue;
        }
        let len = entry.metadata().map_err(rd)?.len();
        if *segment_len.get_or_insert(len) != len {
            return Err(format!(
                "segments of different lengths in {}",
                wal_dir.display()
            ));
        }
        slots = slots.checked_add(1).ok_or("too many segments")?;
    }
    let segment_len =
        segment_len.ok_or_else(|| format!("no seg-*.wal in {}", wal_dir.display()))?;
    Ok(Geometry { segment_len, slots })
}

/// Lower-case or upper-case hex, even length.
fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let digit = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("not a hex digit: {:?}", char::from(c))),
        }
    };
    s.as_bytes()
        .chunks(2)
        .map(|pair| match *pair {
            [hi, lo] => Ok((digit(hi)? << 4) | digit(lo)?),
            _ => Err("odd number of hex digits".to_owned()),
        })
        .collect()
}

fn run(args: &[String]) -> Result<String, String> {
    let [data_dir, key, value_hex] = args else {
        return Err("usage: rk_offline_put <data-dir> <key> <value-hex>".to_owned());
    };
    let value = unhex(value_hex)?;
    let store_dir = Path::new(data_dir).join("store");
    let wal_dir = store_dir.join("wal");
    let mut wal = LinuxStoreConfig::new(&wal_dir);
    wal.geometry = geometry(&wal_dir)?;
    wal.sync = SyncChoice::Fixed(SyncMode::BufferedFdatasync);
    let cfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };
    let (store, _report) = RaftStore::open_linux(wal, store_dir.join("checkpoints"), cfg)
        .map_err(|e| format!("open {}: {e}", store_dir.display()))?;
    let outcome = block_on(store.txn(TxnRequest::put(key.clone().into_bytes(), value.clone())));
    store.shutdown();
    let outcome = outcome.map_err(|e| format!("put {key:?}: {e}"))?;
    let rev = outcome
        .committed_rev()
        .ok_or_else(|| format!("put {key:?} did not commit"))?;
    Ok(format!(
        "put {key:?} ({} bytes) at revision {} into {}\n",
        value.len(),
        rev.0,
        store_dir.display()
    ))
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(msg) => {
            if std::io::stdout().write_all(msg.as_bytes()).is_err() {
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            // Exit status 2 whether or not stderr is writable.
            let _ignored = std::io::stderr().write_all(format!("rk_offline_put: {e}\n").as_bytes());
            ExitCode::from(2)
        }
    }
}
