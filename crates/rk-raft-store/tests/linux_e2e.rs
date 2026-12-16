//! The threaded [`RaftStore`] on a real filesystem: `rk-wal`'s `LinuxDirectStore` +
//! [`DirCheckpointStore`] under `CARGO_TARGET_TMPDIR` (fixed buffered sync mode so it
//! runs on any filesystem), driven through the async [`KvStore`] API with a tiny
//! thread-parking executor and through the blocking API from many threads.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::needless_pass_by_value,
    clippy::cognitive_complexity,
    clippy::needless_collect
)]

use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use rk_raft_store::checkpoint::{DEFAULT_MAX_CHECKPOINT_BYTES, DirCheckpointOptions};
use rk_raft_store::{
    DirCheckpointStore, ErrorKind, LoadedCheckpoints, RaftConfig, RaftStore, load_latest,
};
use rk_store_api::{
    BatchOp, BatchTxnRequest, INITIAL_REVISION, KvStore, Revision, StoreError, TxnOutcome,
    TxnRequest, WatchCursor, WatchEvent,
};
use rk_wal::{Geometry, LinuxStoreConfig, ProbeConfig, SyncChoice, SyncMode, WalErrorKind};

mod format_golden;

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Minimal executor: poll, park until woken.
fn block_on<F: Future>(f: F) -> F::Output {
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

/// A fresh, existing root: the WAL (`root/wal`) and checkpoint (`root/ckpt`)
/// directories are created as leaves only, so their parent must already exist.
fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-raft-store-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    fs::create_dir_all(&d).unwrap();
    d
}

fn wal_cfg(root: &Path, segment_len: u64, slots: u32) -> LinuxStoreConfig {
    LinuxStoreConfig {
        geometry: Geometry { segment_len, slots },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(root.join("wal"))
    }
}

fn open(root: &Path, segment_len: u64, slots: u32, cfg: RaftConfig) -> RaftStore {
    let (store, _) =
        RaftStore::open_linux(wal_cfg(root, segment_len, slots), root.join("ckpt"), cfg).unwrap();
    store
}

fn committed(o: TxnOutcome) -> Revision {
    match o {
        TxnOutcome::Committed { rev, .. } => rev,
        TxnOutcome::Conflict { .. } => panic!("unexpected conflict"),
    }
}

#[test]
fn persists_across_restart_with_checkpoint_and_wal_tail() {
    let root = test_dir("e2e");
    let cfg = RaftConfig::default();
    let (store, report) =
        RaftStore::open_linux(wal_cfg(&root, 256 * 1024, 4), root.join("ckpt"), cfg).unwrap();
    assert_eq!((report.term, report.checkpoint_index), (1, None));
    let r0 = store.current_revision();
    assert_eq!(r0, Revision(INITIAL_REVISION));

    let mut watch = store.subscribe(b"/registry/", r0).unwrap();
    let a = committed(block_on(store.txn(TxnRequest::create("/registry/a", "a1"))).unwrap());
    assert_eq!(a, Revision(INITIAL_REVISION + 1));
    // Failed CAS: Conflict, no WAL write, no revision burnt.
    let conflict = block_on(store.txn(TxnRequest::create("/registry/a", "dup"))).unwrap();
    assert!(matches!(conflict, TxnOutcome::Conflict { rev, .. } if rev == a));
    assert_eq!(store.current_revision(), a);
    let a2 = committed(block_on(store.txn(TxnRequest::update("/registry/a", a, "a2"))).unwrap());
    assert_eq!(a2, Revision(a.get() + 1));
    let b = block_on(store.batch_txn(BatchTxnRequest::new(vec![
        BatchOp::put("/registry/b", "b1"),
        BatchOp::put("/registry/c", "c1"),
        BatchOp::delete("/registry/missing"),
    ])))
    .unwrap();
    assert!(b.mutated);
    assert_eq!(b.rev, Revision(a2.get() + 1));
    assert_eq!(
        block_on(store.txn(TxnRequest::delete("/registry/zzz", None))),
        Err(StoreError::NotFound)
    );

    // Watch sees exactly the durable commits, in order.
    let mut seen = Vec::new();
    while let Some(ev) = watch.try_next().unwrap() {
        seen.push((ev.type_str(), ev.rev()));
    }
    assert_eq!(
        seen,
        vec![
            ("ADDED", a),
            ("MODIFIED", a2),
            ("ADDED", b.rev),
            ("ADDED", b.rev)
        ]
    );

    let ckpt = block_on(store.checkpoint()).unwrap();
    assert!(
        ckpt >= 4,
        "checkpoint covers the noop + 3 entries, got {ckpt}"
    );
    let d = committed(block_on(store.txn(TxnRequest::delete("/registry/b", None))).unwrap());
    let compacted = block_on(store.compact(a2)).unwrap();
    assert_eq!(compacted, a2);
    assert_eq!(store.compacted_revision(), a2);
    assert!(matches!(
        block_on(store.get(b"/registry/a", Some(a))),
        Err(StoreError::Compacted { .. })
    ));
    let rv = store
        .txn_blocking(
            TxnRequest::put("/registry/rv", "{\"rv\":\"0000000000000\"}").with_rv_offset(7),
        )
        .unwrap();
    let rv_rev = committed(rv);
    let before = block_on(store.list_page(b"/registry/", None, 100, None)).unwrap();
    store.shutdown();
    assert!(matches!(
        block_on(store.txn(TxnRequest::put("/registry/late", "x"))),
        Err(StoreError::Transient(_))
    ));
    drop(store);

    let (store, report) =
        RaftStore::open_linux(wal_cfg(&root, 256 * 1024, 4), root.join("ckpt"), cfg).unwrap();
    assert_eq!(report.term, 2);
    assert_eq!(report.checkpoint_index, Some(ckpt));
    assert!(report.replayed_entries >= 3, "{report:?}");
    let after = block_on(store.list_page(b"/registry/", None, 100, None)).unwrap();
    assert_eq!(after.entries, before.entries);
    assert_eq!(store.current_revision(), rv_rev);
    assert!(store.compacted_revision() >= a2);
    let (cur, _) = block_on(store.get(b"/registry/a", None)).unwrap();
    let cur = cur.unwrap();
    assert_eq!((cur.create_rev, cur.mod_rev, cur.version), (a, a2, 2));
    assert!(
        block_on(store.get(b"/registry/b", None))
            .unwrap()
            .0
            .is_none()
    );
    let (rvv, _) = block_on(store.get(b"/registry/rv", None)).unwrap();
    assert_eq!(
        rvv.unwrap().value.as_ref(),
        format!("{{\"rv\":\"{}\"}}", rv_rev.get()).as_bytes()
    );
    assert!(d > b.rev);

    // A fresh write continues the dense revision sequence.
    let next = committed(block_on(store.txn(TxnRequest::put("/registry/a", "a3"))).unwrap());
    assert_eq!(next, Revision(rv_rev.get() + 1));
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn corrupt_newest_checkpoint_falls_back_to_the_previous_one() {
    let root = test_dir("fallback");
    let cfg = RaftConfig {
        retain_checkpoints: 2,
        ..RaftConfig::default()
    };
    let store = open(&root, 256 * 1024, 4, cfg);
    let mut expect = Vec::new();
    for round in 0..3u32 {
        for i in 0..10u32 {
            let k = format!("/f/{i}");
            let r = committed(
                store
                    .txn_blocking(TxnRequest::put(k.clone(), format!("{round}")))
                    .unwrap(),
            );
            expect.push((k, r));
        }
        block_on(store.checkpoint()).unwrap();
    }
    let rev = store.current_revision();
    store.shutdown();
    drop(store);

    let opts = DirCheckpointOptions {
        allow_volatile: true,
    };
    let mut ck = DirCheckpointStore::open_with(root.join("ckpt"), opts).unwrap();
    let LoadedCheckpoints {
        latest,
        retained_valid,
        ..
    } = load_latest(&mut ck, 2, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
    assert_eq!(retained_valid.len(), 2, "two checkpoints retained");
    let newest = latest.unwrap().meta.applied_index;
    let path = root
        .join("ckpt")
        .join(format!("checkpoint-{newest:020}.chk"));
    let mut raw = fs::read(&path).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    fs::write(&path, raw).unwrap();

    let (store, report) =
        RaftStore::open_linux(wal_cfg(&root, 256 * 1024, 4), root.join("ckpt"), cfg).unwrap();
    assert_eq!(report.skipped_checkpoints, vec![newest]);
    assert!(report.checkpoint_index.unwrap() < newest);
    assert_eq!(store.current_revision(), rev);
    for (k, r) in expect.iter().rev().take(10) {
        let (e, _) = block_on(store.get(k.as_bytes(), None)).unwrap();
        assert_eq!(e.unwrap().mod_rev, *r);
    }
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn concurrent_writers_group_commit_and_stay_dense() {
    let root = test_dir("group");
    let store = open(&root, 1 << 20, 4, RaftConfig::default());
    let threads = 8u32;
    let per = 150u32;
    let handles: Vec<_> = (0..threads)
        .map(|t| {
            let s = store.clone();
            thread::spawn(move || {
                let mut revs = Vec::new();
                for i in 0..per {
                    let key = format!("/g/{t}/{i}");
                    revs.push(committed(
                        s.txn_blocking(TxnRequest::create(key, "v")).unwrap(),
                    ));
                }
                revs
            })
        })
        .collect();
    let mut all: Vec<u64> = handles
        .into_iter()
        .flat_map(|h| h.join().unwrap())
        .map(Revision::get)
        .collect();
    all.sort_unstable();
    let n = u64::from(threads * per);
    assert_eq!(
        all,
        (INITIAL_REVISION + 1..=INITIAL_REVISION + n).collect::<Vec<_>>()
    );
    let stats = store.stats();
    assert_eq!(stats.proposals, n);
    assert!(stats.wal_rounds <= n);
    store.shutdown();
    drop(store);
    let store = open(&root, 1 << 20, 4, RaftConfig::default());
    assert_eq!(store.current_revision(), Revision(INITIAL_REVISION + n));
    let page = block_on(store.list_page(b"/g/", None, 10_000, None)).unwrap();
    assert_eq!(page.entries.len() as u64, n);
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn ring_full_backpressure_checkpoints_inline_and_recycles() {
    let root = test_dir("ringfull");
    let cfg = RaftConfig {
        checkpoint_every_entries: 0,
        retain_checkpoints: 2,
        ..RaftConfig::default()
    };
    // 3 × 16 KiB segments hold only a handful of 4 KiB frames: writes must keep going
    // by checkpointing inline and recycling segments.
    let store = open(&root, 16 * 1024, 3, cfg);
    let mut last = Revision(INITIAL_REVISION);
    for i in 0..120u32 {
        let v = vec![b'x'; 1500];
        last = committed(
            store
                .txn_blocking(TxnRequest::put(format!("/r/{}", i % 7), v))
                .unwrap(),
        );
    }
    let stats = store.stats();
    assert!(stats.ring_full_stalls > 0, "{stats:?}");
    assert!(stats.checkpoints > 0, "{stats:?}");
    store.shutdown();
    drop(store);
    let store = open(&root, 16 * 1024, 3, cfg);
    assert_eq!(store.current_revision(), last);
    let (e, _) = block_on(store.get(b"/r/0", None)).unwrap();
    assert_eq!(e.unwrap().version, 18);
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn futures_are_small_and_reads_complete_on_first_poll() {
    let root = test_dir("futs");
    let store = open(&root, 256 * 1024, 4, RaftConfig::default());
    assert!(core::mem::size_of_val(&store.get(b"/x", None)) <= 512);
    assert!(core::mem::size_of_val(&store.list_page(b"/", None, 10, None)) <= 512);
    assert!(core::mem::size_of_val(&store.read_index()) <= 512);
    let txn = store.txn(TxnRequest::put("/x", "1"));
    assert!(core::mem::size_of_val(&txn) <= 512);
    block_on(txn).unwrap();
    {
        let mut get = pin!(store.get(b"/x", None));
        let waker = Waker::noop();
        assert!(
            get.as_mut()
                .poll(&mut Context::from_waker(waker))
                .is_ready()
        );
    }
    let mut wl = store.watch_list(b"/").unwrap();
    assert!(matches!(
        wl.try_next().unwrap(),
        Some(WatchEvent::Added { .. })
    ));
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

/// `open_linux` surfaces the block store's report: a fixed mode is reported as chosen
/// (no probe), and a probed open reports the probe and the mode it selected, so the
/// server can log which durability mode it is really running with.
#[test]
fn open_linux_reports_the_selected_wal_sync_mode() {
    let root = test_dir("wal-store-report");
    let (store, report) = RaftStore::open_linux(
        wal_cfg(&root, 256 * 1024, 4),
        root.join("ckpt"),
        RaftConfig::default(),
    )
    .unwrap();
    let ws = report
        .wal_store
        .expect("open_linux records the block store report");
    assert_eq!(ws.mode, Some(SyncMode::BufferedFdatasync));
    assert!(ws.probe.is_none(), "a fixed mode never probes");
    assert_eq!(ws.created_slots, 4);
    // F-155: `drop` only *requests* the stop; the writer thread may still hold the WAL
    // `flock` and the in-process reopen below would then be refused (`Locked`).
    // `shutdown()` returns only after the writer released it.
    store.shutdown();
    drop(store);

    let probed = LinuxStoreConfig {
        sync: SyncChoice::Probe(ProbeConfig {
            warmup: 1,
            iterations: 4,
            ..ProbeConfig::default()
        }),
        ..wal_cfg(&root, 256 * 1024, 4)
    };
    let (store, report) =
        RaftStore::open_linux(probed, root.join("ckpt"), RaftConfig::default()).unwrap();
    let ws = report
        .wal_store
        .expect("open_linux records the block store report");
    let probe = ws
        .probe
        .as_ref()
        .expect("a probed open keeps the probe report");
    assert_eq!(ws.mode, Some(probe.selected));
    assert_eq!(probe.fs, ws.fs);
    assert!(!probe.results.is_empty());
    assert_eq!(ws.created_slots, 0, "the reopen reuses every segment");
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

/// F-155: dropping the last handle without `shutdown()` waits (bounded) for the writer to
/// release the WAL `flock`, so an in-process reopen right after the drop is not refused
/// with `Locked`; while the first store is alive a second opener still is.
#[test]
fn reopen_right_after_dropping_the_last_handle_is_not_locked() {
    let root = test_dir("drop-reopen");
    let mut store = open(&root, 256 * 1024, 4, RaftConfig::default());
    for i in 0..5 {
        let rev = committed(
            store
                .txn_blocking(TxnRequest::put(format!("/registry/k{i}"), "v"))
                .unwrap(),
        );
        let e = RaftStore::open_linux(
            wal_cfg(&root, 256 * 1024, 4),
            root.join("ckpt"),
            RaftConfig::default(),
        )
        .unwrap_err();
        assert_eq!(e.kind(), ErrorKind::Wal, "{e}");
        assert_eq!(e.wal().unwrap().kind(), WalErrorKind::Locked, "{e}");
        // No `shutdown()`: the drop alone must free the lock for the reopen below.
        drop(store);
        store = open(&root, 256 * 1024, 4, RaftConfig::default());
        assert!(store.current_revision() >= rev);
    }
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

fn is_volatile(p: &Path) -> bool {
    rk_wal::device::open_dir(p)
        .and_then(|fd| rk_wal::device::fs_kind(&fd))
        .is_ok_and(rk_wal::FsKind::is_volatile)
}

#[test]
fn volatile_checkpoint_dir_is_refused_like_a_volatile_wal() {
    let shm = Path::new("/dev/shm");
    let target = Path::new(env!("CARGO_TARGET_TMPDIR"));
    if !is_volatile(shm) || is_volatile(target) {
        eprintln!("skip: needs a tmpfs /dev/shm and a non-volatile target dir");
        return;
    }
    let root = test_dir("volatile");
    let ckpt = shm.join(format!("rk-raft-store-volatile-{}", std::process::id()));
    drop(fs::remove_dir_all(&ckpt));
    let strict = LinuxStoreConfig {
        allow_volatile: false,
        ..wal_cfg(&root, 256 * 1024, 4)
    };
    let e = RaftStore::open_linux(strict.clone(), &ckpt, RaftConfig::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::VolatileFs, "{e}");
    assert_eq!(
        DirCheckpointStore::open(&ckpt).unwrap_err().kind(),
        ErrorKind::VolatileFs
    );
    // A volatile *WAL* directory surfaces as the very same kind (WAL source kept).
    let wal_shm = shm.join(format!("rk-raft-store-volwal-{}", std::process::id()));
    drop(fs::remove_dir_all(&wal_shm));
    let e = RaftStore::open_linux(
        LinuxStoreConfig {
            dir: wal_shm.clone(),
            ..strict
        },
        root.join("ckpt"),
        RaftConfig::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::VolatileFs, "{e}");
    assert_eq!(e.wal().unwrap().kind(), WalErrorKind::VolatileFs);
    drop(fs::remove_dir_all(&wal_shm));
    // The same explicit opt-in as the WAL's covers the checkpoint directory too.
    let (store, _) = RaftStore::open_linux(
        LinuxStoreConfig {
            allow_volatile: true,
            ..strict
        },
        &ckpt,
        RaftConfig::default(),
    )
    .unwrap();
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&ckpt).unwrap();
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn rejected_second_opener_never_sweeps_the_active_writers_tmp() {
    let root = test_dir("lock");
    let store = open(&root, 256 * 1024, 4, RaftConfig::default());
    // An in-flight checkpoint temp file of the active writer.
    let tmp = root
        .join("ckpt")
        .join(format!("checkpoint-{:020}.tmp", 999_999));
    fs::write(&tmp, b"in flight").unwrap();
    let second = RaftStore::open_linux(
        wal_cfg(&root, 256 * 1024, 4),
        root.join("ckpt"),
        RaftConfig::default(),
    );
    let e = second.expect_err("the WAL flock refuses a second opener");
    assert_eq!(e.kind(), ErrorKind::Wal, "{e}");
    assert!(tmp.exists(), "the refused opener swept nothing");
    store.shutdown();
    drop(store);
    // The next legitimate open (lock free) sweeps it.
    let store = open(&root, 256 * 1024, 4, RaftConfig::default());
    assert!(!tmp.exists());
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn huge_corrupt_checkpoint_on_disk_falls_back_without_reading_it() {
    let root = test_dir("huge");
    let cfg = RaftConfig {
        max_checkpoint_bytes: 1 << 20,
        ..RaftConfig::default()
    };
    let store = open(&root, 256 * 1024, 4, cfg);
    store.txn_blocking(TxnRequest::put("/h/a", "1")).unwrap();
    let good = block_on(store.checkpoint()).unwrap();
    let rev = store.current_revision();
    store.shutdown();
    drop(store);
    // A sparse 32 GiB "newest checkpoint" (rot, or a filesystem that lost the protocol).
    let huge = fs::File::create(
        root.join("ckpt")
            .join(format!("checkpoint-{:020}.chk", good + 1)),
    )
    .unwrap();
    huge.set_len(32 << 30).unwrap();
    drop(huge);
    let (store, report) =
        RaftStore::open_linux(wal_cfg(&root, 256 * 1024, 4), root.join("ckpt"), cfg).unwrap();
    assert_eq!(report.checkpoint_index, Some(good));
    assert_eq!(report.skipped_checkpoints, vec![good + 1]);
    assert_eq!(store.current_revision(), rev);
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn wal_and_checkpoint_dirs_are_created_as_leaves_only() {
    let root = test_dir("leaf");
    let missing = root.join("missing");
    // Missing immediate parents are refused (never `mkdir -p`), nothing is created.
    let e = RaftStore::open_linux(
        wal_cfg(&missing, 256 * 1024, 4),
        root.join("ckpt"),
        RaftConfig::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Wal, "{e}");
    assert!(!missing.exists());
    let e = RaftStore::open_linux(
        wal_cfg(&root, 256 * 1024, 4),
        missing.join("ckpt"),
        RaftConfig::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Wal, "{e}");
    assert!(!missing.exists());
    // Existing parents: both leaves are created, and reopening (leaves exist) works.
    let store = open(&root, 256 * 1024, 4, RaftConfig::default());
    store.txn_blocking(TxnRequest::put("/l/a", "1")).unwrap();
    store.shutdown();
    drop(store);
    // `shutdown()` returned: the checkpoint thread is gone and the WAL lock is free.
    let store = open(&root, 256 * 1024, 4, RaftConfig::default());
    assert!(block_on(store.get(b"/l/a", None)).unwrap().0.is_some());
    store.shutdown();
    drop(store);
    fs::remove_dir_all(&root).unwrap();
}
