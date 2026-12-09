//! F-060: `seed_ha` turns one archive (a single-node save or an F-046 HA save) into
//! seeded HA data dirs: the archive's exact keyspace as an authoritative snapshot of the
//! seeded voters under the seeded lineage, byte-identical across voters whether seeded
//! on one machine or one host at a time, plus a sealed `rk-ha-seed` record and no
//! single-node manifest; every refusal leaves nothing behind.

use std::fs;
use std::path::{Path, PathBuf};

use rk_raft_store::checkpoint::{DirCheckpointOptions, DirCheckpointStore};
use rk_raft_store::ha::lineage;
use rk_raft_store::ha::snapshot::load_snapshots;
use rk_raft_store_snapshot::{
    ErrorKind, HaSaveOptions, HaSeedOptions, HaSeedRecord, HaSeedTarget, MANIFEST_FILE, SEED_FILE,
    SaveOptions, load_verified, save_ha_data_dirs, save_live, seed_ha,
};
use rk_store_api::{KvEntry, Revision};

use crate::common::{dump, files, open, populate, test_dir};
use crate::ha_fixture::{head_rev, three_voters};

const CLUSTER_ID: u64 = 0x5eed_c1a5_7e40_0001;

fn single_node_archive(root: &Path) -> (PathBuf, Vec<KvEntry>) {
    let (store, _) = open(&root.join("src"));
    populate(&store);
    let (_, _, entries) = dump(&store);
    let snap = root.join("src.rksnap");
    save_live(&store, &snap, &SaveOptions::default()).unwrap();
    store.shutdown();
    (snap, entries)
}

fn sopts(voters: &[u64]) -> HaSeedOptions {
    HaSeedOptions {
        cluster_id: CLUSTER_ID,
        voters: voters.to_vec(),
        max_checkpoint_bytes: 64 << 20,
        allow_volatile: true,
        expect_sha256: None,
    }
}

/// One target per voter under `root` (created: like a restore, a seed needs the parent).
fn targets(root: &Path, voters: &[u64]) -> Vec<HaSeedTarget> {
    fs::create_dir_all(root).unwrap();
    voters
        .iter()
        .map(|&voter| HaSeedTarget {
            voter,
            data_dir: root.join(format!("v{voter}")),
        })
        .collect()
}

/// The seed snapshot's files (relative path → bytes).
fn snapshot_files(data_dir: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let ck = data_dir.join("ha").join("checkpoints");
    let mut out: Vec<_> = files(&ck)
        .into_iter()
        .map(|(p, b)| (p.strip_prefix(&ck).unwrap().to_path_buf(), b))
        .collect();
    out.sort();
    out
}

/// Checks one seeded data dir end to end and returns its snapshot files.
fn check_seeded(
    t: &HaSeedTarget,
    voters: &[u64],
    sha: [u8; 32],
    want: &[KvEntry],
) -> Vec<(PathBuf, Vec<u8>)> {
    let d = &t.data_dir;
    assert!(!d.join(MANIFEST_FILE).exists(), "no single-node manifest");
    assert!(!d.join("store").exists(), "no single-node store");
    assert_eq!(fs::read_dir(d.join("ha").join("wal")).unwrap().count(), 0);
    let rec = HaSeedRecord::decode(&fs::read_to_string(d.join(SEED_FILE)).unwrap()).unwrap();
    let lineage = lineage::seeded(CLUSTER_ID, voters, &sha);
    assert_eq!(
        (rec.archive_sha256, rec.cluster_id, rec.voter, rec.lineage),
        (sha, CLUSTER_ID, t.voter, lineage)
    );
    assert_eq!(rec.voters, voters);
    // F-098: the record binds the one seeded checkpoint file.
    rec.verify_seeded_media(d).expect("seeded media verifies");
    let mut store = DirCheckpointStore::open_with(
        d.join("ha").join("checkpoints"),
        DirCheckpointOptions {
            allow_volatile: true,
        },
    )
    .unwrap();
    let loaded = load_snapshots(&mut store, CLUSTER_ID, u64::MAX, u64::MAX).unwrap();
    let (meta, ck, _) = loaded.latest.expect("a seed snapshot");
    assert_eq!(meta.lineage_id, lineage);
    assert_eq!(meta.membership.voters(), voters);
    assert!(meta.authoritative_membership);
    assert_eq!(ck.entries, want, "the archive's exact keyspace");
    assert!(
        ck.meta.current_rev.get() >= rec.head_rev,
        "the seed snapshot covers the archived head (the replica's F-098 fence)"
    );
    assert_eq!(rec.checkpoint.map(|(i, _)| i), Some(meta.index));
    snapshot_files(d)
}

#[test]
fn single_node_archive_seeds_identical_ha_voters() {
    let root = test_dir("ha-seed-single");
    let (snap, want) = single_node_archive(&root);
    let sha = load_verified(&snap).unwrap().sha256;
    let voters = [1, 2, 3];
    let ts = targets(&root.join("one"), &voters);
    fs::create_dir_all(root.join("one")).unwrap();
    fs::create_dir(&ts[1].data_dir).unwrap(); // an empty target is fine
    let rep = seed_ha(&snap, &ts, &sopts(&voters)).unwrap();
    assert_eq!(rep.seeded, ts);
    assert_eq!(rep.lineage, lineage::seeded(CLUSTER_ID, &voters, &sha));
    let first = check_seeded(&ts[0], &voters, sha, &want);
    for t in &ts[1..] {
        assert_eq!(check_seeded(t, &voters, sha, &want), first);
    }
    // No staging leftovers next to the targets.
    let mut names: Vec<_> = fs::read_dir(root.join("one"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(names, ["v1", "v2", "v3"]);

    // Per host (`--voter-id N --data-dir d`): the same bytes, voter by voter.
    for (i, &v) in voters.iter().enumerate() {
        let host = root.join(format!("host{v}"));
        fs::create_dir_all(&host).unwrap();
        let t = HaSeedTarget {
            voter: v,
            data_dir: host.join("data"),
        };
        let o = HaSeedOptions {
            expect_sha256: Some(sha),
            ..sopts(&[3, 1, 2])
        };
        seed_ha(&snap, std::slice::from_ref(&t), &o).unwrap();
        assert_eq!(check_seeded(&t, &voters, sha, &want), first, "voter {i}");
    }
}

#[test]
fn ha_archive_seeds_and_a_different_token_gives_a_different_lineage() {
    let root = test_dir("ha-seed-ha");
    let dirs = three_voters(&root.join("old"), 4);
    let snap = root.join("ha.rksnap");
    let mut ho = HaSaveOptions::new(Revision(head_rev(4)));
    ho.voter_count = Some(3);
    ho.allow_volatile = true;
    save_ha_data_dirs(&dirs, &snap, &ho, &SaveOptions::default()).unwrap();
    let loaded = load_verified(&snap).unwrap();
    let voters = [4, 5, 6];
    let ts = targets(&root.join("new"), &voters);
    let rep = seed_ha(&snap, &ts, &sopts(&voters)).unwrap();
    for t in &ts {
        check_seeded(t, &voters, loaded.sha256, &loaded.entries);
    }
    let other = HaSeedOptions {
        cluster_id: CLUSTER_ID ^ 1,
        ..sopts(&voters)
    };
    let rep2 = seed_ha(&snap, &targets(&root.join("other"), &voters), &other).unwrap();
    assert_ne!(rep.lineage, rep2.lineage);
}

fn refused(snap: &Path, ts: &[HaSeedTarget], o: &HaSeedOptions, kind: ErrorKind) {
    let parent = ts[0].data_dir.parent().unwrap();
    let before: Vec<_> = fs::read_dir(parent)
        .map(|r| r.map(|e| e.unwrap().file_name()).collect())
        .unwrap_or_default();
    let e = seed_ha(snap, ts, o).unwrap_err();
    assert_eq!(e.kind(), kind, "{e}");
    let after: Vec<_> = fs::read_dir(parent)
        .map(|r| r.map(|e| e.unwrap().file_name()).collect())
        .unwrap_or_default();
    assert_eq!(before, after, "nothing written: {e}");
}

#[test]
fn refusals_write_nothing() {
    let root = test_dir("ha-seed-refuse");
    let (snap, _) = single_node_archive(&root);
    let dir = root.join("t");
    fs::create_dir_all(&dir).unwrap();
    let voters = [1, 2, 3];
    let ts = targets(&dir, &voters);

    // Not the archive the caller checked (e.g. for its encryption keys).
    let o = HaSeedOptions {
        expect_sha256: Some([7; 32]),
        ..sopts(&voters)
    };
    refused(&snap, &ts, &o, ErrorKind::Refused);
    // Bad voter sets / cluster IDs / targets.
    refused(&snap, &ts, &sopts(&[1, 2, 2]), ErrorKind::InvalidArgument);
    refused(&snap, &ts, &sopts(&[0, 1, 2]), ErrorKind::InvalidArgument);
    let zero = HaSeedOptions {
        cluster_id: 0,
        ..sopts(&voters)
    };
    refused(&snap, &ts, &zero, ErrorKind::InvalidArgument);
    refused(
        &snap,
        &targets(&dir, &[1, 9]),
        &sopts(&voters),
        ErrorKind::InvalidArgument,
    );
    // A non-empty target (never overwritten: no `force` for seeds).
    fs::create_dir(&ts[2].data_dir).unwrap();
    fs::write(ts[2].data_dir.join("keep"), b"x").unwrap();
    refused(&snap, &ts, &sopts(&voters), ErrorKind::Refused);
    fs::remove_dir_all(&ts[2].data_dir).unwrap();
    // Checkpoint over the limit.
    let small = HaSeedOptions {
        max_checkpoint_bytes: 64,
        ..sopts(&voters)
    };
    refused(&snap, &ts, &small, ErrorKind::Refused);
    // A damaged archive.
    let bad = root.join("bad.rksnap");
    let mut bytes = fs::read(&snap).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0x40;
    fs::write(&bad, bytes).unwrap();
    let e = seed_ha(&bad, &ts, &sopts(&voters)).unwrap_err();
    assert!(
        matches!(e.kind(), ErrorKind::Corrupt | ErrorKind::Unsupported),
        "{e}"
    );
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0, "nothing written");
}
