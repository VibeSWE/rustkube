//! Astra 6.2 R2 regressions: fail-closed restored-store open, `restore --force` vs
//! `open_restored_single_voter` mutual exclusion, 1,024-provider archives, FIFO-safe
//! checkpoint reads, bind-mounted target aliases, regular-file targets.

use std::fs;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use bytes::Bytes;
use rk_raft_store::RaftConfig;
use rk_raft_store::checkpoint::checkpoint_file_name;
use rk_raft_store_snapshot::{
    CHECKPOINT_SUBDIR, CaptureMeta, ErrorKind, RESTORE_INDEX, RestoreOptions, RestoreTarget,
    SaveOptions, SourceIdentity, SourceKind, WAL_SUBDIR, open_restored_single_voter,
    parse_initial_cluster, restore, save_checkpoint_only, verify_file, write_archive,
};
use rk_store_api::{KvEntry, Revision};

use crate::common::{block_on, dump, files, open, populate, put, synthetic, test_dir, wal_cfg};

fn one(node: &str, dir: &Path) -> [RestoreTarget; 1] {
    [RestoreTarget {
        node: node.into(),
        data_dir: dir.to_path_buf(),
    }]
}

fn write_snap(path: &Path, head: Revision, entries: &[KvEntry]) {
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: Revision(0),
        term: 0,
        applied_index: 0,
        source: SourceKind::Other,
    };
    let mut buf = Vec::new();
    write_archive(&mut buf, entries, &meta, &SourceIdentity::default(), 1).unwrap();
    fs::write(path, buf).unwrap();
}

fn force() -> RestoreOptions {
    RestoreOptions {
        force: true,
        ..RestoreOptions::default()
    }
}

fn ckpt(dir: &Path) -> PathBuf {
    dir.join(CHECKPOINT_SUBDIR)
        .join(checkpoint_file_name(RESTORE_INDEX, false))
}

fn wal_entries(dir: &Path) -> usize {
    fs::read_dir(dir.join(WAL_SUBDIR)).unwrap().count()
}

fn raft(max_checkpoint_bytes: u64) -> RaftConfig {
    RaftConfig {
        max_checkpoint_bytes,
        ..RaftConfig::default()
    }
}

// ------------------------------------------------------------------- P1-1

#[test]
fn restored_open_fails_closed_on_an_oversized_missing_or_corrupt_checkpoint() {
    let root = test_dir("r2-open-check");
    let (head, es) = synthetic(6);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let d = root.join("d");
    restore(&snap, &voters, &one("n1", &d), &RestoreOptions::default()).unwrap();
    let before = fs::read(ckpt(&d)).unwrap();
    assert!(before.len() > 52);

    // The smallest valid store bound: the store itself would skip the checkpoint and
    // start EMPTY. The opener refuses first and leaves everything untouched.
    let e = open_restored_single_voter(&d, wal_cfg(), raft(52)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.detail().contains("checkpoint limit"), "{e}");
    assert_eq!(fs::read(ckpt(&d)).unwrap(), before, "checkpoint untouched");
    assert_eq!(wal_entries(&d), 0, "no WAL segment created");

    // One byte under the file length: refused; exactly the length: opens with every key.
    let len = before.len() as u64;
    let e = open_restored_single_voter(&d, wal_cfg(), raft(len - 1)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(wal_entries(&d), 0);

    // A corrupt checkpoint (one flipped value byte, CRC now wrong) fails closed too.
    let mut bad = before.clone();
    let at = bad.len() - 10;
    bad[at] ^= 0x01;
    fs::write(ckpt(&d), &bad).unwrap();
    let e = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert_eq!(fs::read(ckpt(&d)).unwrap(), bad);
    assert_eq!(wal_entries(&d), 0);

    // … and so does a missing one.
    fs::remove_file(ckpt(&d)).unwrap();
    let e = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert_eq!(wal_entries(&d), 0);

    // Restored intact: it opens, serves the exact keyspace and, once the WAL has
    // segments, later opens are the store's own recovery.
    fs::write(ckpt(&d), &before).unwrap();
    let (_, s, _) = open_restored_single_voter(&d, wal_cfg(), raft(len)).unwrap();
    assert_eq!(dump(&s).2, es);
    s.shutdown();
    drop(s);
    let (_, s, _) = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap();
    put(&s, "/registry/x", "y");
    block_on(s.checkpoint()).unwrap();
    s.shutdown();
    drop(s);
    assert!(wal_entries(&d) > 0);
    let (_, s, _) = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap();
    assert_eq!(dump(&s).2.len(), es.len() + 1);
    s.shutdown();
}

// ------------------------------------------------------------------- P1-2

#[test]
fn forced_restore_and_restored_open_are_mutually_exclusive() {
    let root = test_dir("r2-exclusive");
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let (head, a) = synthetic(3);
    let snap_a = root.join("a.rksnap");
    write_snap(&snap_a, head, &a);
    let (head_b, b) = synthetic(7);
    let snap_b = root.join("b.rksnap");
    write_snap(&snap_b, head_b, &b);
    let d = root.join("d");
    restore(&snap_a, &voters, &one("n1", &d), &RestoreOptions::default()).unwrap();

    // A restore holding the data dir's lock (simulated): the open is refused before it
    // touches anything.
    let held = fs::File::open(&d).unwrap();
    rustix::fs::flock(
        held.as_fd(),
        rustix::fs::FlockOperation::NonBlockingLockExclusive,
    )
    .unwrap();
    let before = files(&d);
    let e = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(files(&d), before);
    // … and so is a second forced restore.
    let e = restore(&snap_b, &voters, &one("n1", &d), &force()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    drop(held);

    // An opened restored store: a forced restore is refused while it runs.
    let (_, s, _) = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap();
    let e = restore(&snap_b, &voters, &one("n1", &d), &force()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert_eq!(dump(&s).2, a);
    s.shutdown();
    drop(s);

    // Racing: whatever interleaving happens, a store that opened while the restore also
    // succeeded must be running on the *restored* (B) data — never on the swapped-out A.
    for round in 0..12 {
        let d = root.join(format!("race{round}"));
        restore(&snap_a, &voters, &one("n1", &d), &RestoreOptions::default()).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let (d1, b1, v1, s1) = (
            d.clone(),
            Arc::clone(&barrier),
            voters.clone(),
            snap_b.clone(),
        );
        let restorer = thread::spawn(move || {
            b1.wait();
            restore(&s1, &v1, &one("n1", &d1), &force())
        });
        barrier.wait();
        let opened = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default());
        let restored = restorer.join().unwrap();
        match (&opened, &restored) {
            (Ok((_, s, _)), Ok(_)) => assert_eq!(dump(s).2, b, "store on swapped-out data"),
            (Ok((_, s, _)), Err(e)) => {
                assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
                assert_eq!(dump(s).2, a);
            }
            (Err(e), Ok(_)) => assert_eq!(e.kind(), ErrorKind::Refused, "{e}"),
            (Err(o), Err(r)) => panic!("both failed: {o} / {r}"),
        }
        if let Ok((_, s, _)) = opened {
            s.shutdown();
        }
    }
}

// ------------------------------------------------------------------- P1-3

#[test]
fn forced_restore_over_a_dir_without_rk_wal_leaves_the_backup_as_it_was() {
    let root = test_dir("r2-no-wal");
    let (head, es) = synthetic(2);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let d = root.join("d");
    fs::create_dir(&d).unwrap();
    fs::write(d.join("notes"), b"operator data").unwrap();
    let rep = restore(&snap, &voters, &one("n1", &d), &force()).unwrap();
    let backup = rep.restored[0].replaced.clone().unwrap();
    let names: Vec<_> = fs::read_dir(&backup)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, ["notes"], "the lock's own rk-wal was removed again");
    assert!(d.join(WAL_SUBDIR).is_dir());
}

// ------------------------------------------------------------------- P2-8

#[test]
fn an_archive_with_exactly_1024_providers_verifies_with_explicit_rows() {
    let root = test_dir("r2-1024");
    let base = rk_store_api::INITIAL_REVISION;
    for n in [1024u64, 1025] {
        let es: Vec<KvEntry> = (0..n)
            .map(|i| KvEntry {
                key: Bytes::from(format!("/registry/secrets/ns/s{i:05}")),
                value: Bytes::from(format!("k8s:enc:kms:v2:p{i:05}:blob")),
                create_rev: Revision(base + 1 + i),
                mod_rev: Revision(base + 1 + i),
                version: 1,
            })
            .collect();
        let p = root.join(format!("p{n}.rksnap"));
        write_snap(&p, Revision(base + n + 1), &es);
        let v = verify_file(&p).unwrap();
        let providers = &v.header.inventory.providers;
        assert_eq!(providers.len(), 1024);
        let other = providers.iter().find(|(p, _)| p == "<other>");
        if n == 1024 {
            assert!(other.is_none(), "1,024 distinct providers stay explicit");
        } else {
            assert_eq!(other.map(|(_, c)| *c), Some(2));
        }
    }
}

// ------------------------------------------------------------------- P2-10

#[test]
fn a_fifo_named_like_a_checkpoint_never_blocks_a_checkpoint_only_save() {
    let root = test_dir("r2-fifo");
    let src = root.join("src");
    let (store, _) = open(&src);
    populate(&store);
    block_on(store.checkpoint()).unwrap();
    store.shutdown();
    drop(store);
    // Newer than every real checkpoint, so it is tried first.
    let fifo = src
        .join(CHECKPOINT_SUBDIR)
        .join(checkpoint_file_name(u64::MAX >> 1, false));
    rustix::fs::mknodat(
        rustix::fs::CWD,
        fifo.as_path(),
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
    let out = root.join("out.rksnap");
    let (tx, rx) = mpsc::sync_channel(1);
    let (s2, o2) = (src.clone(), out.clone());
    thread::spawn(move || {
        drop(tx.send(save_checkpoint_only(
            &s2,
            &o2,
            1 << 30,
            &SaveOptions::default(),
        )));
    });
    let rep = rx
        .recv_timeout(Duration::from_secs(60))
        .expect("save --from-checkpoint hung on a FIFO")
        .unwrap();
    assert!(rep.header.key_count > 0);
    verify_file(&out).unwrap();
}

// ------------------------------------------------------------------- P2-11

#[test]
fn bind_mounted_aliases_of_one_target_are_rejected() {
    let root = test_dir("r2-bind");
    let (head, es) = synthetic(2);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("a=http://a:1,b=http://b:1").unwrap();
    let (real, alias) = (root.join("real"), root.join("alias"));
    fs::create_dir(&real).unwrap();
    fs::create_dir(&alias).unwrap();
    // Needs CAP_SYS_ADMIN: skipped (the symlink / `.` aliases are covered in `safety`).
    if rustix::mount::mount_bind(real.as_path(), alias.as_path()).is_err() {
        return;
    }
    fs::create_dir(real.join("n")).unwrap();
    let t = |node: &str, d: PathBuf| RestoreTarget {
        node: node.into(),
        data_dir: d,
    };
    let res = restore(
        &snap,
        &voters,
        &[t("a", real.join("n")), t("b", alias.join("n"))],
        &RestoreOptions::default(),
    );
    let inner = restore(
        &snap,
        &voters,
        &[
            t("a", real.join("n")),
            t("b", alias.join("n").join("inner")),
        ],
        &RestoreOptions::default(),
    );
    rustix::mount::unmount(alias.as_path(), rustix::mount::UnmountFlags::DETACH).ok();
    assert_eq!(res.unwrap_err().kind(), ErrorKind::InvalidArgument);
    assert_eq!(inner.unwrap_err().kind(), ErrorKind::InvalidArgument);
    assert_eq!(fs::read_dir(real.join("n")).unwrap().count(), 0);
}

// ------------------------------------------------------------------- P2-13

#[test]
fn forced_restore_over_a_regular_file_moves_it_aside() {
    let root = test_dir("r2-file-target");
    let (head, es) = synthetic(3);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let d = root.join("d");
    fs::write(&d, b"not a directory").unwrap();
    let e = restore(&snap, &voters, &one("n1", &d), &RestoreOptions::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    let rep = restore(&snap, &voters, &one("n1", &d), &force()).unwrap();
    let backup = rep.restored[0].replaced.clone().unwrap();
    assert!(
        backup
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with("d.pre-restore-")
    );
    assert_eq!(fs::read(&backup).unwrap(), b"not a directory");
    let (_, s, _) = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap();
    assert_eq!(dump(&s).2, es);
    s.shutdown();
}

// ------------------------------------------------------------------- R3 P1-1

/// Astra 6.2 R3 P1-1: a first open stopped right after `rk-wal` allocated its first
/// segment file — before the term-start `Noop` committed anything. The retry must not
/// skip the checkpoint preflight because a segment exists: an oversized (for this
/// `max_checkpoint_bytes`) or corrupt checkpoint is still refused before
/// `RaftStore::open` could discard it and start empty, and both the checkpoint and the
/// allocated segment are left exactly as they were.
#[test]
fn an_allocated_empty_wal_segment_never_skips_the_checkpoint_preflight() {
    let root = test_dir("r3-empty-seg");
    let (head, es) = synthetic(6);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let d = root.join("d");
    restore(&snap, &voters, &one("n1", &d), &RestoreOptions::default()).unwrap();
    let before = fs::read(ckpt(&d)).unwrap();
    let seg = d.join(WAL_SUBDIR).join("seg-0000.wal");
    let allocated = vec![0u8; 256 * 1024];
    fs::write(&seg, &allocated).unwrap();

    let e = open_restored_single_voter(&d, wal_cfg(), raft(52)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.detail().contains("checkpoint limit"), "{e}");
    assert_eq!(fs::read(ckpt(&d)).unwrap(), before, "checkpoint untouched");
    assert_eq!(fs::read(&seg).unwrap(), allocated, "segment untouched");
    assert_eq!(wal_entries(&d), 1);

    let mut bad = before.clone();
    let at = bad.len() - 10;
    bad[at] ^= 0x01;
    fs::write(ckpt(&d), &bad).unwrap();
    let e = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert_eq!(fs::read(ckpt(&d)).unwrap(), bad);
    assert_eq!(fs::read(&seg).unwrap(), allocated);

    fs::remove_file(ckpt(&d)).unwrap();
    let e = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Corrupt, "{e}");
    assert_eq!(fs::read(&seg).unwrap(), allocated);
}

#[test]
fn restored_open_and_cold_save_accept_flags_one_ttl_checkpoint() {
    use rk_raft_store::CHECKPOINT_FLAG_TTLS;
    use rk_raft_store_snapshot::{load_verified, save_data_dir};
    use rk_store_api::{ExpectRev, TxnRequest, TxnReturnFlags, WriteOp};

    use crate::common::dopts;

    let root = test_dir("flags1-preflight");
    let (head, es) = synthetic(3);
    let snap = root.join("s.rksnap");
    write_snap(&snap, head, &es);
    let voters = parse_initial_cluster("n1=http://h:1").unwrap();
    let d = root.join("d");
    restore(&snap, &voters, &one("n1", &d), &RestoreOptions::default()).unwrap();

    // Open the manifest-restored voter, write a TTL-leased Event, and publish a
    // newer checkpoint carrying CHECKPOINT_FLAG_TTLS (flags == 1).
    let (_, store, _) = open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap();
    store
        .txn_blocking(TxnRequest {
            key: Bytes::from_static(b"/registry/events/default/flags1-ev"),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: Bytes::from_static(b"ttl-ev"),
                ttl_secs: Some(3600),
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        })
        .unwrap();
    let ckpt_idx = block_on(store.checkpoint()).unwrap();
    store.shutdown();
    drop(store);

    let ckpt_bytes = fs::read(
        d.join(CHECKPOINT_SUBDIR)
            .join(checkpoint_file_name(ckpt_idx, false)),
    )
    .unwrap();
    assert_eq!(
        u16::from_le_bytes([ckpt_bytes[6], ckpt_bytes[7]]),
        CHECKPOINT_FLAG_TTLS
    );

    // 1. Next manifest-aware open must accept the valid flags==1 checkpoint.
    let (_, reopened, _) =
        open_restored_single_voter(&d, wal_cfg(), RaftConfig::default()).unwrap();
    reopened.shutdown();
    drop(reopened);

    // 2. Cold save of the restored data dir must also accept the valid flags==1
    //    checkpoint and preserve the 3600s lease in the archive.
    let cold_out = root.join("cold-after-flags1.rksnap");
    save_data_dir(&d, &cold_out, &dopts(), &SaveOptions::default()).unwrap();
    let loaded = load_verified(&cold_out).unwrap();
    assert!(
        loaded.ttls.iter().any(|&(_, ttl)| ttl == 3600),
        "cold save must preserve the 3600s TTL from the flags==1 checkpoint: {:?}",
        loaded.ttls
    );
}
