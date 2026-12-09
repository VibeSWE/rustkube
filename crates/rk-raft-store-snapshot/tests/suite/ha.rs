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
    refused(&[dirs[0].clone(), moved.clone()], &out, &hopts(0));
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
