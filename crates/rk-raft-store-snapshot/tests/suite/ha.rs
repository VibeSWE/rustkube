//! F-046: HA cold save of stopped voters at a rollback fence (`save_ha_data_dirs`) over
//! real `ha/{wal,checkpoints}` data dirs: the committed marker is captured with voter
//! dirs left byte-identical; a fence above the provable head, a missing majority, an
//! unknown voter count, a running voter and mixed histories are refused with nothing
//! written.

use std::path::{Path, PathBuf};

use rk_raft_store::ha::lineage;
use rk_raft_store_snapshot::{
    ErrorKind, HaSaveOptions, SaveOptions, SourceKind, load_verified, save_ha_data_dirs,
};
use rk_store_api::Revision;

use crate::common::test_dir;
use crate::ha_fixture::{
    CLUSTER, MARKER, cluster_log, head_rev, hold_wal_lock, three_voters, tree_digest, write_voter,
};

const KEYS: u64 = 5;

fn hopts(fence: u64) -> HaSaveOptions {
    let mut o = HaSaveOptions::new(Revision(fence));
    o.voter_count = Some(3);
    o.allow_volatile = true;
    o
}

fn refused(dirs: &[PathBuf], out: &Path, o: &HaSaveOptions) {
    let e = save_ha_data_dirs(dirs, out, o, &SaveOptions::default()).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(!out.exists(), "nothing written");
}

#[test]
fn ha_save_captures_the_committed_marker_and_leaves_voters_byte_identical() {
    let root = test_dir("ha-save");
    let dirs = three_voters(&root, KEYS);
    let before: Vec<_> = dirs.iter().map(|d| tree_digest(d.as_path())).collect();
    let out = root.join("ha.rksnap");
    let rep =
        save_ha_data_dirs(&dirs, &out, &hopts(head_rev(KEYS)), &SaveOptions::default()).unwrap();
    assert_eq!(rep.header.head_rev, Revision(head_rev(KEYS)));
    assert_eq!(rep.header.source, SourceKind::DataDir);
    assert_eq!(
        (rep.header.source_term, rep.header.source_applied_index),
        (1, KEYS + 2)
    );
    let loaded = load_verified(&out).unwrap();
    assert_eq!(loaded.entries.len(), usize::try_from(KEYS + 1).unwrap());
    let marker = loaded
        .entries
        .iter()
        .find(|e| e.key.as_ref() == MARKER.as_bytes())
        .expect("the acknowledged marker is in the archive");
    assert_eq!(marker.mod_rev, Revision(head_rev(KEYS)));
    let after: Vec<_> = dirs.iter().map(|d| tree_digest(d.as_path())).collect();
    assert_eq!(before, after, "voter dirs must stay byte-identical");
}

#[test]
fn ha_save_below_the_fence_or_without_a_majority_writes_nothing() {
    let root = test_dir("ha-fence");
    let dirs = three_voters(&root, KEYS);
    let out = root.join("f.rksnap");
    // The provable head is the marker's revision: one above it is refused.
    refused(&dirs, &out, &hopts(head_rev(KEYS) + 1));
    // One voter of three is not a majority.
    refused(&dirs[..1], &out, &hopts(0));
    // No voter holds a snapshot recording the membership: the count is required.
    let mut unknown = hopts(0);
    unknown.voter_count = None;
    refused(&dirs, &out, &unknown);
    // Voters 2 and 3 cannot prove the marker (only voter 2 holds it, uncommitted): their
    // provable head stops one revision short, so the marker's fence refuses them.
    refused(&dirs[1..], &out, &hopts(head_rev(KEYS)));
    let rep = save_ha_data_dirs(
        &dirs[1..],
        &out,
        &hopts(head_rev(KEYS) - 1),
        &SaveOptions::default(),
    )
    .unwrap();
    assert_eq!(rep.header.head_rev, Revision(head_rev(KEYS) - 1));
}

#[test]
fn ha_save_refuses_a_running_voter_and_mixed_histories() {
    let root = test_dir("ha-refuse");
    let dirs = three_voters(&root, KEYS);
    let out = root.join("r.rksnap");
    {
        let _running = hold_wal_lock(&dirs[1]);
        refused(&dirs, &out, &hopts(0));
    }
    let foreign = root.join("foreign");
    write_voter(
        &foreign,
        3,
        &cluster_log(KEYS),
        KEYS + 2,
        lineage::fresh(CLUSTER + 1, &[1, 2, 3]),
    );
    let mixed = vec![dirs[0].clone(), dirs[1].clone(), foreign];
    refused(&mixed, &out, &hopts(0));
    // The same voter twice is never two voters.
    let twice = vec![dirs[0].clone(), dirs[0].clone()];
    refused(&twice, &out, &hopts(0));
    // Stopped again: the save succeeds.
    save_ha_data_dirs(&dirs, &out, &hopts(0), &SaveOptions::default()).unwrap();
}

/// Recursively copies `from` to `to` (a collector duplicating a node backup).
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let dst = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &dst);
        } else {
            std::fs::copy(entry.path(), &dst).unwrap();
        }
    }
}

/// F-100 (Astra rc2 #3): copies of one voter are never independent votes. Voter 1
/// alone holds the marker committed. Voter 1 plus a filesystem copy of voter 1 (or a
/// moved copy, or a symlink to it) must not certify the marker as a majority of three:
/// the save refuses with nothing written. A store without a member identity (an older
/// release's) and one recording another cluster are refused too. The two distinct
/// voters 1 + 3 still save.
#[test]
fn ha_save_never_counts_copies_of_one_voter_as_a_majority() {
    use rk_raft_store::ha::identity::{VOTER_ID_FILE, VoterIdentity, write_voter_identity};

    let root = test_dir("ha-copies");
    let dirs = three_voters(&root, KEYS);
    let out = root.join("c.rksnap");
    let copy = root.join("n1-copy");
    copy_tree(&dirs[0], &copy);
    refused(&[dirs[0].clone(), copy.clone()], &out, &hopts(0));
    let moved = root.join("moved/n1");
    std::fs::create_dir_all(moved.parent().unwrap()).unwrap();
    std::fs::rename(&copy, &moved).unwrap();
    refused(&[dirs[0].clone(), moved], &out, &hopts(0));
    // Other paths to the same store: a symlink, and `n1/.` (one inode).
    let link = root.join("n1-link");
    std::os::unix::fs::symlink(&dirs[0], &link).unwrap();
    refused(&[dirs[0].clone(), link], &out, &hopts(0));
    refused(&[dirs[0].clone(), dirs[0].join(".")], &out, &hopts(0));

    // An older store without an identity is refused (never guessed distinct).
    let ha3 = dirs[2].join("ha");
    std::fs::remove_file(ha3.join(VOTER_ID_FILE)).unwrap();
    let e = save_ha_data_dirs(
        &[dirs[0].clone(), dirs[2].clone()],
        &out,
        &hopts(0),
        &SaveOptions::default(),
    )
    .unwrap_err();
    assert_eq!(e.kind(), ErrorKind::Refused, "{e}");
    assert!(e.to_string().contains("no member identity"), "{e}");
    // Another cluster's identity.
    let foreign = VoterIdentity {
        node_id: 3,
        cluster_id: crate::ha_fixture::CLUSTER + 1,
    };
    write_voter_identity(&ha3, &foreign).unwrap();
    refused(&[dirs[0].clone(), dirs[2].clone()], &out, &hopts(0));
    // Restored: two distinct members of three save the provable head.
    let three = VoterIdentity {
        node_id: 3,
        cluster_id: crate::ha_fixture::CLUSTER,
    };
    // F-163: a record is never replaced in place; the operator removes it first.
    std::fs::remove_file(ha3.join(VOTER_ID_FILE)).unwrap();
    write_voter_identity(&ha3, &three).unwrap();
    save_ha_data_dirs(
        &[dirs[0].clone(), dirs[2].clone()],
        &out,
        &hopts(0),
        &SaveOptions::default(),
    )
    .unwrap();
}

#[test]
fn save_verified_stream_roundtrip_and_durability_refusals() {
    use std::os::unix::fs::PermissionsExt as _;

    use rk_raft_store_snapshot::{
        CaptureMeta, HaSeedOptions, HaSeedTarget, SourceIdentity, save_verified_stream, seed_ha,
        write_mvcc_snapshot,
    };

    let root = test_dir("stream-verify");
    let (store, _) = crate::common::open(&root.join("src"));
    crate::common::populate(&store);
    let (_, _, expected_entries) = crate::common::dump(&store);
    let cap = store.capture_blocking().unwrap();
    store.shutdown();

    let head = cap.snapshot.revision();
    let meta = CaptureMeta {
        head_rev: head,
        compacted_rev: cap.compacted_rev.min(head),
        term: 7,
        applied_index: 42,
        source: SourceKind::Live,
    };
    let identity = SourceIdentity {
        cluster_id: "0123456789abcdef".to_owned(),
        node_id: "2".to_owned(),
        voters: vec!["1".to_owned(), "2".to_owned(), "3".to_owned()],
    };
    let mut raw = Vec::new();
    write_mvcc_snapshot(&mut raw, &cap, &meta, &identity, 1_700_000_000).unwrap();

    // 1. Valid stream publishes atomically with mode 0600 and no leftover temp files.
    let dest = root.join("live.rksnap");
    let rep = save_verified_stream(&dest, false, Some(head), &mut |w| {
        for chunk in raw.chunks(137) {
            w.write_all(chunk).unwrap();
        }
        Ok(())
    })
    .unwrap();
    assert_eq!(rep.header.source, SourceKind::Live);
    assert_eq!(rep.header.head_rev, head);
    assert_eq!(rep.header.source_term, 7);
    assert_eq!(rep.header.source_applied_index, 42);
    assert_eq!(rep.header.identity, identity);
    assert_eq!(
        std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let loaded = load_verified(&dest).unwrap();
    assert_eq!(loaded.entries, expected_entries);
    let leftover: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains(".tmp-"))
        .collect();
    assert!(leftover.is_empty(), "leftover tmp files: {leftover:?}");

    // 2. seed_ha accepts the SourceKind::Live archive and produces seeded voter dirs.
    let seed_root = root.join("seed");
    std::fs::create_dir_all(&seed_root).unwrap();
    let targets: Vec<_> = [1u64, 2, 3]
        .into_iter()
        .map(|id| HaSeedTarget {
            voter: id,
            data_dir: seed_root.join(format!("n{id}")),
        })
        .collect();
    let sopts = HaSeedOptions {
        cluster_id: 0xfedc_ba98_7654_3210,
        voters: vec![1, 2, 3],
        max_checkpoint_bytes: 64 << 20,
        allow_volatile: true,
        expect_sha256: Some(rep.sha256),
    };
    seed_ha(&dest, &targets, &sopts).unwrap();

    // 3. Existing dest refused without overwrite.
    let err = save_verified_stream(&dest, false, None, &mut |w| {
        w.write_all(&raw).unwrap();
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused, "{err}");

    // 4. Truncated stream rejected with Corrupt; dest not created and no tmp left behind.
    let trunc = root.join("trunc.rksnap");
    let err = save_verified_stream(&trunc, false, None, &mut |w| {
        w.write_all(&raw[..raw.len() - 10]).unwrap();
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt, "{err}");
    assert!(!trunc.exists());

    // 5. Corrupted stream with overwrite=true leaves existing dest untouched!
    let mut bad = raw.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0xFF;
    let orig_bytes = std::fs::read(&dest).unwrap();
    let err = save_verified_stream(&dest, true, None, &mut |w| {
        w.write_all(&bad).unwrap();
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt, "{err}");
    assert_eq!(std::fs::read(&dest).unwrap(), orig_bytes);

    // 6. Fence revision above head refused without creating dest.
    let fenced = root.join("fenced.rksnap");
    let err = save_verified_stream(&fenced, false, Some(Revision(head.get() + 1)), &mut |w| {
        w.write_all(&raw).unwrap();
        Ok(())
    })
    .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused, "{err}");
    assert!(!fenced.exists());
}

#[test]
#[ignore = "release benchmark: run with --release -- --ignored --nocapture"]
fn bench_online_snapshot_stream() {
    use std::time::Instant;

    use bytes::Bytes;
    use rk_mvcc_cacher::{CommittedEntry, CommittedPut, MvccCacher};
    use rk_raft_store::StoreCapture;
    use rk_raft_store_snapshot::{
        CaptureMeta, SourceIdentity, save_verified_stream, write_mvcc_snapshot,
    };
    use rk_store_api::TxnReturnFlags;

    struct CountSink(u64);
    impl std::io::Write for CountSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 += buf.len() as u64;
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let root = test_dir("bench-stream");
    let val = Bytes::from(vec![b'x'; 2048]);
    let identity = SourceIdentity {
        cluster_id: "0123456789abcdef".to_owned(),
        node_id: "2".to_owned(),
        voters: vec!["1".to_owned(), "2".to_owned(), "3".to_owned()],
    };

    for &n_keys in &[1_000usize, 10_000, 25_000] {
        let mvcc = MvccCacher::new();
        for chunk_start in (0..n_keys).step_by(250) {
            let base = mvcc.snapshot().revision().get();
            let chunk_end = (chunk_start + 250).min(n_keys);
            let ops: Vec<CommittedEntry> = (chunk_start..chunk_end)
                .enumerate()
                .map(|(off, i)| {
                    let r = Revision(base + off as u64 + 1);
                    CommittedEntry::Put {
                        put: CommittedPut {
                            key: Bytes::from(format!("/registry/configmaps/default/cm-{i:06}")),
                            value: val.clone(),
                            create_rev: r,
                            mod_rev: r,
                            version: 1,
                        },
                        flags: TxnReturnFlags::default(),
                    }
                })
                .collect();
            mvcc.apply_committed_batch(ops).unwrap();
        }
        let t_cap = Instant::now();
        let snap = mvcc.snapshot();
        let cap_us = t_cap.elapsed().as_nanos() as f64 / 1_000.0;
        let head = snap.revision();
        let capture = StoreCapture {
            snapshot: snap,
            compacted_rev: Revision(0),
            ttls: None,
        };
        let meta = CaptureMeta {
            head_rev: head,
            compacted_rev: Revision(0),
            term: 3,
            applied_index: n_keys as u64,
            source: SourceKind::Live,
        };

        // Measure pure streaming encode into memory sink (5 rounds, take median).
        let mut enc_ms = Vec::new();
        let mut wire_bytes = 0u64;
        for _ in 0..5 {
            let mut sink = CountSink(0);
            let t0 = Instant::now();
            write_mvcc_snapshot(&mut sink, &capture, &meta, &identity, 1_700_000_000).unwrap();
            enc_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
            wire_bytes = sink.0;
        }
        enc_ms.sort_by(f64::total_cmp);
        let med_enc = enc_ms[enc_ms.len() / 2];
        let enc_mbs = (wire_bytes as f64 / (1024.0 * 1024.0)) / (med_enc / 1_000.0);

        // Measure full client-side staged write + CRC32C/SHA-256 verify + fsync + publish.
        let mut full_ms = Vec::new();
        let dest = root.join(format!("snap-{n_keys}.rksnap"));
        for _ in 0..3 {
            let t0 = Instant::now();
            save_verified_stream(&dest, true, Some(head), &mut |w| {
                write_mvcc_snapshot(w, &capture, &meta, &identity, 1_700_000_000)?;
                Ok(())
            })
            .unwrap();
            full_ms.push(t0.elapsed().as_secs_f64() * 1_000.0);
        }
        full_ms.sort_by(f64::total_cmp);
        let med_full = full_ms[full_ms.len() / 2];
        let full_mbs = (wire_bytes as f64 / (1024.0 * 1024.0)) / (med_full / 1_000.0);
        eprintln!(
            "BENCH keys={n_keys:>5} bytes={:>8} ({:>5.1} MiB) | snap_clone={cap_us:>6.2} us | encode={med_enc:>6.2} ms ({enc_mbs:>6.1} MiB/s) | save+verify+fsync={med_full:>6.2} ms ({full_mbs:>6.1} MiB/s)",
            wire_bytes,
            wire_bytes as f64 / (1024.0 * 1024.0),
        );
        let _ = std::fs::remove_file(&dest);
    }
}
