//! Shared fixtures.

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use bytes::Bytes;
use rk_raft_store::{OpenReport, RaftConfig, RaftStore};
use rk_raft_store_snapshot::{DataDirOptions, SyncChoice, SyncMode, open_data_dir};
use rk_store_api::{BatchOp, BatchTxnRequest, KvEntry, Revision, TxnOutcome, TxnRequest};
use rk_wal::{Geometry, LinuxStoreConfig};

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Minimal executor: poll, park until woken.
pub(crate) fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        thread::park();
    }
}

/// A fresh, empty directory under the cargo test tmpdir.
pub(crate) fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-snap-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    d
}

pub(crate) const SYNC: SyncChoice = SyncChoice::Fixed(SyncMode::BufferedFdatasync);

pub(crate) fn wal_cfg() -> LinuxStoreConfig {
    LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 256 * 1024,
            slots: 4,
        },
        sync: SYNC,
        allow_volatile: true,
        ..LinuxStoreConfig::new("unused")
    }
}

pub(crate) fn dopts() -> DataDirOptions {
    DataDirOptions {
        sync: SYNC,
        allow_volatile: true,
        raft: RaftConfig::default(),
    }
}

/// Opens (creating if needed) the data dir `dir` with the test geometry.
pub(crate) fn open(dir: &Path) -> (RaftStore, OpenReport) {
    if !dir.exists() {
        fs::create_dir_all(dir).unwrap();
    }
    open_data_dir(dir, wal_cfg(), RaftConfig::default()).unwrap()
}

pub(crate) fn committed(o: TxnOutcome) -> Revision {
    match o {
        TxnOutcome::Committed { rev, .. } => rev,
        other => panic!("not committed: {other:?}"),
    }
}

pub(crate) fn put(store: &RaftStore, key: &str, value: impl Into<Bytes>) -> Revision {
    committed(
        store
            .txn_blocking(TxnRequest::put(key.to_owned(), value))
            .unwrap(),
    )
}

/// A workload spanning a checkpoint, the WAL tail after it, updates (versions > 1),
/// deletes (revision gaps), a batch, an explicit compaction and binary values.
pub(crate) fn populate(store: &RaftStore) {
    for i in 0..40u32 {
        put(
            store,
            &format!("/registry/pods/ns/p{i:02}"),
            format!("pod-{i}-v1"),
        );
    }
    for i in (0..40u32).step_by(3) {
        put(
            store,
            &format!("/registry/pods/ns/p{i:02}"),
            format!("pod-{i}-v2"),
        );
        put(
            store,
            &format!("/registry/pods/ns/p{i:02}"),
            format!("pod-{i}-v3"),
        );
    }
    let mid = put(store, "/registry/configmaps/kube-system/c0", "cm0");
    block_on(store.checkpoint()).unwrap();
    for i in (0..40u32).step_by(5) {
        committed(
            store
                .txn_blocking(TxnRequest::delete(
                    format!("/registry/pods/ns/p{i:02}"),
                    None,
                ))
                .unwrap(),
        );
    }
    let resp = store
        .batch_txn_blocking(BatchTxnRequest::new(vec![
            BatchOp::put(
                Bytes::from_static(b"/registry/configmaps/default/a"),
                Bytes::from_static(b"batch-a"),
            ),
            BatchOp::put(
                Bytes::from_static(b"/registry/configmaps/default/b"),
                Bytes::from_static(b"batch-b"),
            ),
        ]))
        .unwrap();
    assert!(resp.mutated);
    store.compact_blocking(mid).unwrap();
    let all: Vec<u8> = (0..=255u8).collect();
    put(store, "/registry/secrets/default/binary", all);
    put(store, "/registry/events/default/e1", "");
    put(store, "/registry/leases/kube-node-lease/n1", "lease");
    committed(
        store
            .txn_blocking(TxnRequest::delete(
                "/registry/leases/kube-node-lease/n1",
                None,
            ))
            .unwrap(),
    );
}

/// `(head, replicated compaction floor, live keyspace)`.
pub(crate) fn dump(store: &RaftStore) -> (Revision, Revision, Vec<KvEntry>) {
    let snap = store.mvcc().snapshot();
    let entries = snap.iter_prefix(b"").map(|e| (**e).clone()).collect();
    (snap.revision(), store.compacted_rev(), entries)
}

pub(crate) fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

/// Every regular file under `root` with its bytes.
pub(crate) fn files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let bytes = fs::read(&p).unwrap();
                out.push((p, bytes));
            }
        }
    }
    out
}

/// A synthetic, valid keyspace of `n` keys at head `INITIAL + 10 n`.
pub(crate) fn synthetic(n: u64) -> (Revision, Vec<KvEntry>) {
    let base = rk_store_api::INITIAL_REVISION;
    let entries = (0..n)
        .map(|i| KvEntry {
            key: Bytes::from(format!("/registry/things/ns/k{i:04}")),
            value: Bytes::from(format!("value-{i:04}")),
            create_rev: Revision(base + 1 + i * 10),
            mod_rev: Revision(base + 5 + i * 10),
            version: 1 + i % 4,
        })
        .collect();
    (Revision(base + 10 * n.max(1)), entries)
}
