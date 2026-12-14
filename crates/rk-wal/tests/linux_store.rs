//! [`LinuxDirectStore`] against a real filesystem: exclusive locking, layout refusals, the true
//! `O_DSYNC` bit, volatile-filesystem rejection, probe hygiene, end-to-end durability across
//! reopen, and the `RK_WAL_BENCH=1` latency gate (sparse and burst32 p95 `<= 50 ms`).
//!
//! Functional tests run under `CARGO_TARGET_TMPDIR` with a fixed buffered mode so they pass on
//! any filesystem; the bench uses the production probe and refuses a volatile filesystem.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stdout
)]

use std::fs;
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{FileExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};
use std::time::Instant;

use rk_wal::device::{
    DurableFile, Prealloc, create_dir_durable, create_private_file, fs_kind, open_dir,
    preallocate_new, segment_path,
};
use rk_wal::probe::{PROBE_CACHE_FILE, PROBE_FILE_PREFIX};
use rk_wal::{
    AlignedBuf, BLOCK, BlockStore, EngineOptions, FsKind, Geometry, LatencyStats, LinuxDirectStore,
    LinuxStoreConfig, LinuxWal, O_DSYNC_ONLY, ProbeConfig, SyncChoice, SyncMode, Wal, WalErrorKind,
    WalRecordKind,
};

fn test_dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-wal-{name}-{}", std::process::id()));
    drop(fs::remove_dir_all(&d));
    d
}

fn small_cfg(dir: &Path, slots: u32) -> LinuxStoreConfig {
    LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 64 * 1024,
            slots,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(dir)
    }
}

fn open_wal(cfg: LinuxStoreConfig) -> rk_wal::Result<LinuxWal> {
    Wal::open_linux(cfg, EngineOptions::default())
}

fn replay_all(wal: &LinuxWal) -> Vec<(u64, Vec<u8>)> {
    let mut out = Vec::new();
    let first = wal.first_index();
    wal.replay(first, u64::MAX, |r| {
        out.push((r.index, r.data.to_vec()));
        ControlFlow::Continue(())
    })
    .unwrap();
    out
}

#[test]
fn end_to_end_durable_across_reopen() {
    let dir = test_dir("e2e");
    let wal = open_wal(small_cfg(&dir, 3)).unwrap();
    for i in 1..=20u64 {
        assert_eq!(
            wal.append(WalRecordKind::Entry, &i.to_le_bytes()).unwrap(),
            i
        );
    }
    let (a, b) = wal
        .append_many(&[
            (WalRecordKind::HardState, b"hs"),
            (WalRecordKind::Checkpoint, b"cp"),
        ])
        .unwrap();
    assert_eq!((a, b), (21, 22));
    let report = wal.with_engine(|e| e.store().report().clone());
    assert_eq!(report.mode, Some(SyncMode::BufferedFdatasync));
    assert_eq!(report.created_slots, 3);
    drop(wal);
    for slot in 0..3 {
        let md = fs::metadata(segment_path(&dir, slot)).unwrap();
        assert_eq!(md.len(), 64 * 1024);
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o777,
            0o600
        );
    }
    let wal = open_wal(small_cfg(&dir, 3)).unwrap();
    assert_eq!(wal.durable_index(), 22);
    let all = replay_all(&wal);
    assert_eq!(all.len(), 22);
    for (i, (idx, d)) in all.iter().take(20).enumerate() {
        assert_eq!(*idx, i as u64 + 1);
        assert_eq!(d, &(i as u64 + 1).to_le_bytes());
    }
    // 20 one-block frames + 1 fill 2 of 3 slots (15 frames each): the sealed reopen
    // activates the third.
    assert_eq!(wal.append(WalRecordKind::Entry, b"next").unwrap(), 23);
    assert_eq!(
        wal.with_engine(|e| e.store().report().created_slots),
        0,
        "no slot recreated"
    );
    drop(wal);
    // The ring may grow (more slots), never shrink.
    let wal = open_wal(small_cfg(&dir, 4)).unwrap();
    assert_eq!(wal.durable_index(), 23);
    drop(wal);
    let e = open_wal(small_cfg(&dir, 3)).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Layout);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn second_writer_is_locked_out() {
    let dir = test_dir("lock");
    let wal = open_wal(small_cfg(&dir, 2)).unwrap();
    let e = LinuxDirectStore::open(small_cfg(&dir, 2)).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Locked);
    drop(wal);
    LinuxDirectStore::open(small_cfg(&dir, 2)).unwrap();
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn layout_violations_are_refused_before_any_write() {
    let dir = test_dir("layout");
    drop(open_wal(small_cfg(&dir, 2)).unwrap());
    let seg0 = segment_path(&dir, 0);
    let seg1 = segment_path(&dir, 1);
    let expect_layout = |what: &str| {
        let e = LinuxDirectStore::open(small_cfg(&dir, 2)).unwrap_err();
        assert_eq!(e.kind(), WalErrorKind::Layout, "{what}: {e}");
    };

    // Wrong length.
    let f = fs::OpenOptions::new().write(true).open(&seg1).unwrap();
    f.set_len(60 * 1024).unwrap();
    expect_layout("short segment");
    f.set_len(64 * 1024).unwrap();
    drop(f);

    // Non-UTF-8 and non-canonical names that match seg-*.wal on raw bytes.
    let bad = dir.join(std::ffi::OsStr::from_bytes(b"seg-\xff\xfe.wal"));
    fs::write(&bad, b"").unwrap();
    expect_layout("non-UTF-8 name");
    fs::remove_file(&bad).unwrap();
    let bad = dir.join("seg-1.wal");
    fs::write(&bad, b"").unwrap();
    expect_layout("non-canonical name");
    fs::remove_file(&bad).unwrap();

    // Symlink and hard link.
    let real = fs::read(&seg1).unwrap();
    fs::remove_file(&seg1).unwrap();
    std::os::unix::fs::symlink(&seg0, &seg1).unwrap();
    expect_layout("symlinked segment");
    fs::remove_file(&seg1).unwrap();
    fs::hard_link(&seg0, &seg1).unwrap();
    expect_layout("hard-linked segment");
    fs::remove_file(&seg1).unwrap();
    fs::write(&seg1, &real).unwrap();

    // Unrelated files are ignored; the healthy ring opens again.
    fs::write(dir.join("notes.txt"), b"x").unwrap();
    drop(open_wal(small_cfg(&dir, 2)).unwrap());
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn o_dsync_only_is_the_true_dsync_bit() {
    let dir = test_dir("dsync");
    fs::create_dir_all(&dir).unwrap();
    let p = dir.join("f");
    fs::write(&p, vec![0u8; 8192]).unwrap();
    let fd = rustix::fs::open(
        &p,
        rustix::fs::OFlags::RDWR | O_DSYNC_ONLY,
        rustix::fs::Mode::empty(),
    )
    .unwrap();
    let fl = rustix::fs::fcntl_getfl(&fd).unwrap();
    assert!(fl.contains(O_DSYNC_ONLY), "O_DSYNC set");
    // O_SYNC = O_DSYNC | __O_SYNC (0o4000000): must NOT be set.
    assert_eq!(fl.bits() & 0o4_000_000, 0, "O_SYNC must not be requested");
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn volatile_filesystem_is_refused() {
    let shm = Path::new("/dev/shm");
    let Ok(d) = open_dir(shm) else {
        println!("skip: no /dev/shm");
        return;
    };
    if fs_kind(&d).unwrap() != FsKind::Tmpfs {
        println!("skip: /dev/shm is not tmpfs");
        return;
    }
    let dir = shm.join(format!("rk-wal-volatile-{}", std::process::id()));
    drop(fs::remove_dir_all(&dir));
    let cfg = LinuxStoreConfig {
        allow_volatile: false,
        ..small_cfg(&dir, 2)
    };
    let e = LinuxDirectStore::open(cfg).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::VolatileFs);
    let e = rk_wal::probe_sync_modes(&dir, false, &ProbeConfig::default()).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::VolatileFs);
    assert!(
        fs::read_dir(&dir).unwrap().next().is_none(),
        "nothing written"
    );
    drop(fs::remove_dir_all(&dir));
}

#[test]
fn probe_leaves_no_files_and_refuses_zero_iterations() {
    let dir = test_dir("probe");
    let cfg = ProbeConfig {
        warmup: 1,
        iterations: 4,
        allow_volatile: true,
        ..ProbeConfig::default()
    };
    let rep = rk_wal::probe_sync_modes(&dir, true, &cfg).unwrap();
    assert_eq!(rep.results.len(), SyncMode::ALL.len());
    assert!(rep.results.iter().any(|(m, _)| *m == rep.selected));
    let leftovers: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|n| n.as_bytes().starts_with(PROBE_FILE_PREFIX.as_bytes()))
        .collect();
    assert!(
        leftovers.is_empty(),
        "probe files left behind: {leftovers:?}"
    );
    let zero = ProbeConfig {
        iterations: 0,
        ..cfg
    };
    assert_eq!(
        rk_wal::probe_sync_modes(&dir, true, &zero)
            .unwrap_err()
            .kind(),
        WalErrorKind::InvalidConfig
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn write_before_prepare_is_refused() {
    let dir = test_dir("prepare");
    let mut s = LinuxDirectStore::open(small_cfg(&dir, 2)).unwrap();
    let mut buf = [0u8; 4096];
    s.read_at(0, 0, &mut buf).unwrap();
    assert!(buf.iter().all(|&b| b == 0), "missing slot reads as zeros");
    assert_eq!(
        s.write_durable(0, 0, &buf).unwrap_err().kind(),
        WalErrorKind::InvalidConfig
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn stale_probe_files_are_swept_under_the_lock() {
    let dir = test_dir("stale-probe");
    fs::create_dir_all(&dir).unwrap();
    let stale = dir.join(format!("{PROBE_FILE_PREFIX}1-deadbeef-0"));
    fs::write(&stale, b"left by a crashed probe").unwrap();
    let keep = dir.join("operator-notes.txt");
    fs::write(&keep, b"x").unwrap();
    let wal = open_wal(small_cfg(&dir, 2)).unwrap();
    assert_eq!(
        wal.with_engine(|e| e.store().report().stale_probes_removed),
        1
    );
    assert!(!stale.exists(), "stale probe file removed");
    assert!(keep.exists(), "unrelated files untouched");
    // The standalone probe takes the same lock, so it can never race the sweep.
    let e = rk_wal::probe_sync_modes(&dir, false, &ProbeConfig::default()).unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Locked);
    drop(wal);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn segment_swapped_after_validation_is_refused() {
    let dir = test_dir("swap");
    drop(open_wal(small_cfg(&dir, 2)).unwrap());
    // Recovery validates and pins seg-0000.wal's (dev, ino) ...
    let mut store = LinuxDirectStore::open(small_cfg(&dir, 2)).unwrap();
    // ... then the entry is replaced by a different inode with identical length and bytes.
    let seg0 = segment_path(&dir, 0);
    let imposter = dir.join("imposter");
    fs::copy(&seg0, &imposter).unwrap();
    fs::rename(&imposter, &seg0).unwrap();
    let e = store.prepare_for_writes().unwrap_err();
    assert_eq!(e.kind(), WalErrorKind::Layout, "{e}");
    drop(store);
    // A fresh open validates (and pins) the new inode.
    drop(open_wal(small_cfg(&dir, 2)).unwrap());
    fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------------------------
// Bounded start-up I/O: segments are preallocated, never zero-written.
// ---------------------------------------------------------------------------------------------

/// Bytes this thread passed to `write(2)`-family syscalls (`/proc/thread-self/io` `wchar`;
/// per-thread, so concurrently running tests never leak into it). `None` where per-thread I/O
/// accounting is unavailable.
fn thread_wchar() -> Option<u64> {
    fs::read_to_string("/proc/thread-self/io")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("wchar:"))?
        .trim()
        .parse()
        .ok()
}

/// Write budget of a fresh 8-slot open: the segments themselves must contribute **zero** data
/// bytes (before: `8 × segment_len` of zeros, 32 MiB here, 512 MiB for an HA voter's default
/// 8 × 64 MiB ring).
const STARTUP_WRITE_BUDGET: u64 = 16 * 1024;

#[test]
fn fresh_ring_is_preallocated_without_writing_segment_data() {
    const SEG: u64 = 4 << 20;
    const SLOTS: u32 = 8;
    let dir = test_dir("prealloc-ring");
    let cfg = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: SEG,
            slots: SLOTS,
        },
        ..small_cfg(&dir, SLOTS)
    };
    let before = thread_wchar();
    let mut store = LinuxDirectStore::open(cfg.clone()).unwrap();
    store.prepare_for_writes().unwrap();
    let after = thread_wchar();
    assert_eq!(store.report().created_slots, SLOTS);
    match (before, after) {
        (Some(b), Some(a)) => assert!(
            a - b <= STARTUP_WRITE_BUDGET,
            "fresh {SLOTS} x {SEG} B ring wrote {} B at start-up",
            a - b
        ),
        _ => println!("note: /proc/thread-self/io unavailable, write budget not measured"),
    }
    // Full-length regular files that read as zeros everywhere (first, middle and last block),
    // and no `.tmp` left behind.
    let mut buf = AlignedBuf::zeroed(BLOCK);
    for slot in 0..SLOTS {
        assert_eq!(fs::metadata(segment_path(&dir, slot)).unwrap().len(), SEG);
        for off in [0, SEG / 2, SEG - BLOCK as u64] {
            buf.as_mut_slice().fill(0xA5);
            store.read_at(slot, off, buf.as_mut_slice()).unwrap();
            assert!(
                buf.as_slice().iter().all(|&b| b == 0),
                "slot {slot} @ {off}"
            );
        }
    }
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert!(
        names.iter().all(|n| !n.as_bytes().ends_with(b".tmp")),
        "{names:?}"
    );
    drop(store);
    // The preallocated ring recovers as all-unused and takes records from index 1; a reopen
    // creates nothing.
    let wal = open_wal(cfg.clone()).unwrap();
    assert_eq!(wal.append(WalRecordKind::Entry, b"first").unwrap(), 1);
    assert_eq!(wal.with_engine(|e| e.store().report().created_slots), 0);
    drop(wal);
    let wal = open_wal(cfg).unwrap();
    assert_eq!(replay_all(&wal), vec![(1, b"first".to_vec())]);
    drop(wal);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn preallocate_new_sizes_without_writing_and_reads_zeros() {
    const LEN: u64 = 1 << 20;
    let dir = test_dir("prealloc-file");
    create_dir_durable(&dir).unwrap();
    let f = create_private_file(&dir.join("seg")).unwrap();
    let before = thread_wchar();
    let (_, how) = preallocate_new(&f, LEN, false).unwrap();
    if let (Some(b), Some(a)) = (before, thread_wchar()) {
        assert_eq!(a, b, "preallocation passed data to write(2)");
    }
    let md = f.metadata().unwrap();
    assert_eq!(md.len(), LEN);
    if how == Prealloc::Fallocate {
        // Extents are reserved up front (ENOSPC surfaces at start-up, not mid-run).
        assert!(md.blocks() * 512 >= LEN, "{} blocks", md.blocks());
    }
    let mut buf = vec![0xA5u8; 64 * 1024];
    for off in (0..LEN).step_by(buf.len()) {
        f.read_exact_at(&mut buf, off).unwrap();
        assert!(buf.iter().all(|&b| b == 0), "@ {off}");
    }
    fs::remove_dir_all(&dir).unwrap();
}

/// `O_DIRECT` + `fdatasync` over preallocated (unwritten) extents: rotation through every
/// slot, wrap-around recycling of compacted slots, and recovery of the exact suffix after a
/// reopen. Skipped where the filesystem refuses `O_DIRECT`.
#[test]
fn direct_io_rotates_and_recycles_through_preallocated_segments() {
    const SLOTS: u32 = 3;
    const RECORDS: u64 = 120;
    const KEEP: u64 = 16;
    let dir = test_dir("prealloc-direct");
    create_dir_durable(&dir).unwrap();
    let probe = dir.join("odirect-check");
    drop(create_private_file(&probe).unwrap());
    if let Err(e) = DurableFile::open(&probe, SyncMode::DirectFdatasync) {
        println!("skip: O_DIRECT unsupported here ({e})");
        fs::remove_dir_all(&dir).unwrap();
        return;
    }
    fs::remove_file(&probe).unwrap();
    let cfg = LinuxStoreConfig {
        sync: SyncChoice::Fixed(SyncMode::DirectFdatasync),
        ..small_cfg(&dir, SLOTS)
    };
    let wal = open_wal(cfg.clone()).unwrap();
    for i in 1..=RECORDS {
        let data = i.to_le_bytes();
        assert_eq!(wal.append(WalRecordKind::Entry, &data).unwrap(), i);
        wal.advance_compacted_index(i.saturating_sub(KEEP)).unwrap();
    }
    let stats = wal.engine_stats();
    // 120 one-block frames over 15-frame segments: every slot activated, then recycled.
    assert!(stats.activations > u64::from(SLOTS), "{stats:?}");
    assert!(stats.recycled > 0, "{stats:?}");
    assert_eq!(wal.with_engine(|e| e.store().report().created_slots), SLOTS);
    drop(wal);
    let opts = EngineOptions {
        compacted_index: RECORDS - KEEP,
        ..EngineOptions::default()
    };
    let wal = Wal::open_linux(cfg, opts).unwrap();
    assert_eq!(wal.durable_index(), RECORDS);
    let all = replay_all(&wal);
    let first = all.first().unwrap().0;
    assert!(first <= RECORDS - KEEP + 1, "suffix starts at {first}");
    for (k, (idx, data)) in all.iter().enumerate() {
        assert_eq!(*idx, first + k as u64);
        assert_eq!(data.as_slice(), &idx.to_le_bytes());
    }
    assert_eq!(all.last().unwrap().0, RECORDS);
    drop(wal);
    fs::remove_dir_all(&dir).unwrap();
}

// ---------------------------------------------------------------------------------------------
// RK_WAL_BENCH=1 latency gate.
// ---------------------------------------------------------------------------------------------

const BUDGET_NS: u64 = 50_000_000;

/// Astra 6.2: under a `-wx` parent, `mkdir` succeeds but the parent `fsync` cannot open it
/// (`EACCES`). The first open must fail *and* roll the new directory back, and a retry —
/// including one that finds the directory already present (a rollback that could not run) —
/// must fail the same way instead of proceeding on an entry that was never made durable.
#[test]
fn create_dir_durable_fails_first_and_retry_under_a_write_only_parent() {
    use std::os::unix::fs::PermissionsExt as _;
    if rustix::process::geteuid().is_root() {
        // CAP_DAC_OVERRIDE bypasses the missing read bit: nothing to test as root.
        return;
    }
    let parent = test_dir("wx-parent");
    fs::create_dir_all(&parent).unwrap();
    let dir = parent.join("wal");
    let mode = |m: u32| fs::set_permissions(&parent, fs::Permissions::from_mode(m)).unwrap();
    mode(0o300);
    let first = create_dir_durable(&dir).map_err(|e| e.raw_os_error());
    let rolled_back = !dir.exists();
    let retry = create_dir_durable(&dir).map_err(|e| e.raw_os_error());
    let store = LinuxDirectStore::open(small_cfg(&dir, 2)).map_err(|e| e.raw_os_error());
    let still_absent = !dir.exists();
    // Nested missing ancestor (`parent/a/wal`) must fail with ENOENT and never create `a`
    // (avoiding a crash-stranded unsynced intermediate directory beneath a `-wx` base).
    let nested_ancestor = parent.join("a");
    let nested = create_dir_durable(&nested_ancestor.join("wal")).map_err(|e| e.raw_os_error());
    let nested_absent = !nested_ancestor.exists();
    // The entry already exists (as after a crash, or a failed rollback, between `mkdir` and
    // the parent `fsync`): existence alone is no proof of durability.
    fs::create_dir(&dir).unwrap();
    let existing = create_dir_durable(&dir).map_err(|e| e.raw_os_error());
    let existing_store = LinuxDirectStore::open(small_cfg(&dir, 2)).map_err(|e| e.raw_os_error());
    mode(0o700);
    let leftover: Vec<_> = fs::read_dir(&dir).unwrap().collect();
    let readable = create_dir_durable(&dir);
    fs::remove_dir_all(&parent).unwrap();

    let eacces = Some(rustix::io::Errno::ACCESS.raw_os_error());
    let enoent = Some(rustix::io::Errno::NOENT.raw_os_error());
    assert_eq!(first.unwrap_err(), eacces, "first open");
    assert!(rolled_back, "the unsynced directory is removed again");
    assert_eq!(retry.unwrap_err(), eacces, "retry");
    assert_eq!(store.unwrap_err(), eacces, "store open");
    assert!(still_absent);
    assert_eq!(
        nested.unwrap_err(),
        enoent,
        "missing intermediate ancestor must fail with ENOENT"
    );
    assert!(nested_absent, "intermediate ancestor must never be created");
    assert_eq!(existing.unwrap_err(), eacces, "retry on an existing entry");
    assert_eq!(
        existing_store.unwrap_err(),
        eacces,
        "store open on an existing entry"
    );
    assert!(
        leftover.is_empty(),
        "nothing written beneath the unsynced entry"
    );
    assert!(
        !readable.unwrap(),
        "readable parent: synced, nothing created"
    );
}

fn bench_dir() -> PathBuf {
    let base = std::env::var_os("RK_WAL_DIR")
        .map_or_else(|| PathBuf::from(env!("CARGO_TARGET_TMPDIR")), PathBuf::from);
    base.join(format!("rk-wal-bench-{}", std::process::id()))
}

#[test]
fn bench_probe_sparse_and_burst32_p95_within_budget() {
    if std::env::var("RK_WAL_BENCH").as_deref() != Ok("1") {
        println!("skip: set RK_WAL_BENCH=1 (optionally RK_WAL_DIR) to run the latency gate");
        return;
    }
    let dir = bench_dir();
    drop(fs::remove_dir_all(&dir));
    let cfg = LinuxStoreConfig::new(&dir);
    let t = Instant::now();
    let wal = Arc::new(Wal::open_linux(cfg, EngineOptions::default()).unwrap());
    let open_ms = t.elapsed().as_millis();
    let report = wal.with_engine(|e| e.store().report().clone());
    assert!(
        !report.fs.is_volatile(),
        "bench must run on a durable filesystem"
    );
    let probe = report.probe.clone().expect("probe ran");
    let mode = report.mode.expect("mode selected");
    println!(
        "rk-wal bench: dir={} fs={} nocow={} dir+C={:?} segments+C={} open={open_ms}ms selected={}",
        dir.display(),
        report.fs.label(),
        report.nocow.label(),
        report.dir_nocow,
        report.segments_nocow.label(),
        mode.label()
    );
    for (m, o) in &probe.results {
        println!("  probe {:<20} {o:?}", m.label());
    }

    // Sparse: one writer, 500 × 1 KiB, each waits for its own durable ack.
    let rec = vec![0xA5u8; 1024];
    let mut sparse = Vec::with_capacity(500);
    for _ in 0..500 {
        let t = Instant::now();
        wal.append(WalRecordKind::Entry, &rec).unwrap();
        sparse.push(u64::try_from(t.elapsed().as_nanos()).unwrap());
    }
    let sparse = LatencyStats::from_samples(&mut sparse);

    // Burst32: 50 rounds of 32 threads released together, one 1 KiB record each.
    let lat = Mutex::new(Vec::with_capacity(32 * 50));
    let before = wal.stats();
    for _ in 0..50 {
        let barrier = Barrier::new(32);
        std::thread::scope(|s| {
            for _ in 0..32 {
                let (wal, barrier, lat, rec) = (&wal, &barrier, &lat, &rec);
                std::thread::Builder::new()
                    .stack_size(256 << 10)
                    .spawn_scoped(s, move || {
                        barrier.wait();
                        let t = Instant::now();
                        wal.append(WalRecordKind::Entry, rec).unwrap();
                        let ns = u64::try_from(t.elapsed().as_nanos()).unwrap();
                        lat.lock().unwrap().push(ns);
                    })
                    .unwrap();
            }
        });
    }
    let mut burst = lat.into_inner().unwrap();
    let burst = LatencyStats::from_samples(&mut burst);
    let after = wal.stats();
    let batches = after.batches - before.batches;
    println!("  sparse  x500   {sparse}");
    println!(
        "  burst32 x50    {burst}  batches={batches} (avg {:.1} rec/batch, max {})",
        1600.0 / batches as f64,
        after.max_batch
    );
    assert_eq!(wal.durable_index(), 500 + 1600);
    assert!(
        sparse.p95 <= BUDGET_NS,
        "sparse p95 {} ns over budget",
        sparse.p95
    );
    assert!(
        burst.p95 <= BUDGET_NS,
        "burst32 p95 {} ns over budget",
        burst.p95
    );
    drop(wal);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn probe_cache_reuses_and_revalidates_across_reopen_and_invalidates_on_drift() {
    let dir = test_dir("probe-cache");
    let mut cfg = small_cfg(&dir, 4);
    cfg.sync = SyncChoice::Probe(ProbeConfig {
        warmup: 1,
        iterations: 2,
        tie_tolerance_pct: 15,
        allow_volatile: true,
    });

    // 1. First open: cache miss -> full 4-mode probe -> persists cache.
    let wal = open_wal(cfg.clone()).unwrap();
    let rep1 = wal.with_engine(|e| e.store().report().clone());
    assert!(!rep1.probe_cached, "first open must run full probe");
    let mode1 = rep1.mode.expect("selected mode");
    assert_eq!(
        rep1.probe.as_ref().unwrap().results.len(),
        SyncMode::ALL.len()
    );
    assert!(dir.join(PROBE_CACHE_FILE).is_file());
    drop(wal);

    // 2. Reopen with identical config/storage: cache hit with live 1-block verification.
    let wal = open_wal(cfg.clone()).unwrap();
    let rep2 = wal.with_engine(|e| e.store().report().clone());
    assert!(rep2.probe_cached, "second open should reuse verified cache");
    assert_eq!(rep2.mode, Some(mode1));
    assert_eq!(rep2.probe.as_ref().unwrap().results.len(), 1);
    drop(wal);

    // 3. Corrupt cache payload: CRC mismatch forces full re-probe and repairs cache.
    let cache_path = dir.join(PROBE_CACHE_FILE);
    let mut raw = fs::read(&cache_path).unwrap();
    raw[10] ^= 0xFF;
    fs::write(&cache_path, &raw).unwrap();
    let wal = open_wal(cfg.clone()).unwrap();
    let rep3 = wal.with_engine(|e| e.store().report().clone());
    assert!(
        !rep3.probe_cached,
        "corrupt cache must trigger full re-probe"
    );
    assert_eq!(
        rep3.probe.as_ref().unwrap().results.len(),
        SyncMode::ALL.len()
    );
    drop(wal);

    // 4. Policy change (tie_tolerance_pct): key mismatch forces full re-probe.
    let mut cfg_changed = cfg.clone();
    cfg_changed.sync = SyncChoice::Probe(ProbeConfig {
        warmup: 1,
        iterations: 2,
        tie_tolerance_pct: 25,
        allow_volatile: true,
    });
    let wal = open_wal(cfg_changed).unwrap();
    let rep4 = wal.with_engine(|e| e.store().report().clone());
    assert!(
        !rep4.probe_cached,
        "changed tie_tolerance_pct must invalidate cache"
    );
    drop(wal);

    // 5. Symlink cache file is ignored (O_NOFOLLOW) and replaced on full re-probe.
    let decoy = dir.join("decoy");
    fs::write(&decoy, b"not-a-cache").unwrap();
    fs::remove_file(&cache_path).unwrap();
    std::os::unix::fs::symlink(&decoy, &cache_path).unwrap();
    let wal = open_wal(cfg).unwrap();
    let rep5 = wal.with_engine(|e| e.store().report().clone());
    assert!(
        !rep5.probe_cached,
        "symlinked cache file must be ignored and re-probed"
    );
    assert!(
        fs::symlink_metadata(&cache_path)
            .unwrap()
            .file_type()
            .is_file()
    );
    drop(wal);

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn probe_cache_never_bypasses_volatile_fs_refusal() {
    let dir = test_dir("probe-cache-volatile");
    let mut allow_cfg = small_cfg(&dir, 4);
    allow_cfg.sync = SyncChoice::Probe(ProbeConfig {
        warmup: 1,
        iterations: 2,
        tie_tolerance_pct: 15,
        allow_volatile: true,
    });
    let wal = open_wal(allow_cfg).unwrap();
    let fs_detected = wal.with_engine(|e| e.store().report().fs);
    drop(wal);

    if fs_detected.is_volatile() {
        let mut strict_cfg = small_cfg(&dir, 4);
        strict_cfg.allow_volatile = false;
        strict_cfg.sync = SyncChoice::Probe(ProbeConfig {
            warmup: 1,
            iterations: 2,
            tie_tolerance_pct: 15,
            allow_volatile: false,
        });
        let err = LinuxDirectStore::open(strict_cfg).unwrap_err();
        assert_eq!(err.kind(), WalErrorKind::VolatileFs);
    }

    fs::remove_dir_all(&dir).unwrap();
}
