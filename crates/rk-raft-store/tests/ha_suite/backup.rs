//! Cold backup / restore of HA replicas through `ha::backup::copy_snapshot_store` (the
//! one copy path for an HA snapshot store, design C of `ha::durability`): every voter
//! of a 3-voter cluster is stopped, its snapshot store is copied into a fresh store, and
//! the restored voters must open (no fail-closed error), recover the source's
//! `(term, vote, watermark, lineage)` and serve again. The WAL ring is copied whole
//! (here: the simulated disk keeps its bytes). A copy that drops `hard-state.marks`
//! under an `"HK"` sidecar fails closed with `CheckpointCorrupt`.

use rk_raft_store::checkpoint::{
    DEFAULT_MAX_CHECKPOINT_BYTES, MARK_FILE_NAME, checkpoint_file_name,
};
use rk_raft_store::ha::backup::copy_snapshot_store;
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, load_hard_state};
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::{Replica, Request};
use rk_raft_store::{CheckpointStore, ErrorKind, Proposal, durable_file_names};
use rk_store_api::TxnRequest;

use crate::sim::{Cluster, ClusterSpec, SimCkpts, call};

const VOTERS: [u64; 3] = [1, 2, 3];

fn put(key: &str) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        key.to_owned(),
        "v".to_owned(),
    )))
}

fn cluster(seed: u64, marks: bool) -> Cluster {
    let mut spec = ClusterSpec::new(&VOTERS, seed);
    spec.marks = marks;
    spec.tune = |c| c.checkpoint_every_entries = 16;
    Cluster::new(&spec)
}

/// A fresh snapshot store holding the design-C mark slots.
fn fresh_store() -> SimCkpts {
    SimCkpts {
        marks: true,
        ..SimCkpts::default()
    }
}

/// A probe copy of `ck` (opening a replica on it never touches `ck`).
fn probe(ck: &SimCkpts) -> SimCkpts {
    SimCkpts {
        inner: ck.inner.clone(),
        marks: ck.marks,
        ..SimCkpts::default()
    }
}

/// The first two bytes of the hard-state sidecar (`"HL"` or `"HK"`).
fn sidecar_magic(ck: &mut SimCkpts) -> Vec<u8> {
    ck.inner.read(HARD_STATE_INDEX, 64).unwrap()[..2].to_vec()
}

/// Writes `n` keys through the leader (request ids from `first_id`), lets every voter
/// apply them and its disk drain, then stops every voter: the cold point of a backup.
fn write_and_stop(c: &mut Cluster, n: u64, first_id: ReqId) {
    let leader = c.wait_leader(5_000);
    let mut next = first_id;
    for i in 0..n {
        let key = format!("/registry/backup/{first_id}/{i}");
        let resp = call(c, leader, put(&key), &mut next, 2_000);
        assert!(resp.is_some(), "write {key}\n{}", c.describe());
    }
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.run(200);
    for id in VOTERS {
        c.crash(id);
    }
}

/// Backs up every stopped voter through `copy_snapshot_store` into a fresh store, checks
/// that the restored voter opens with the source's hard state and recovers the same
/// term, watermark and log end as the original, then swaps the restored store in.
fn restore_every_voter(c: &mut Cluster) {
    for id in VOTERS {
        let n = c.nodes.get_mut(&id).unwrap();
        let before = load_hard_state(&mut n.ckpts).unwrap();
        let mut restored = fresh_store();
        let rep = copy_snapshot_store(&mut n.ckpts, &mut restored, DEFAULT_MAX_CHECKPOINT_BYTES)
            .unwrap_or_else(|e| panic!("voter {id}: backup / restore failed: {e}"));
        assert_eq!(rep.hard_state, before, "voter {id}");
        assert_eq!(rep.marks, before.marks_required, "voter {id}");
        assert_eq!(
            rep.files.first().map(String::as_str) == Some(MARK_FILE_NAME),
            rep.marks,
            "voter {id}: {:?}",
            rep.files
        );
        assert_eq!(
            rep.files.last(),
            Some(&checkpoint_file_name(HARD_STATE_INDEX, false)),
            "voter {id}: the sidecar is restored last"
        );
        assert_eq!(
            rep.files,
            durable_file_names(&mut restored).unwrap(),
            "voter {id}"
        );
        assert_eq!(
            load_hard_state(&mut restored).unwrap(),
            before,
            "voter {id}"
        );

        let (orig, _) = Replica::open(n.boot_cfg(), n.disk.fork(), &mut probe(&n.ckpts)).unwrap();
        let (back, _) = Replica::open(n.boot_cfg(), n.disk.fork(), &mut probe(&restored))
            .unwrap_or_else(|e| panic!("restored voter {id} failed to open: {e}"));
        let state = |r: &Replica| {
            let nd = r.node();
            (
                nd.term(),
                nd.watermark(),
                nd.log().last_index(),
                nd.commit(),
            )
        };
        assert_eq!(state(&back), state(&orig), "voter {id}");
        n.ckpts = restored;
    }
}

fn assert_clean(c: &mut Cluster) {
    c.flush_history();
    assert!(c.violations.is_empty(), "{:?}", c.violations);
    assert!(
        c.history.disagreements.is_empty(),
        "{:?}",
        c.history.disagreements
    );
}

/// The supervisor's landing condition for design C: a cold backup of every voter of a
/// 3-voter `"HK"` cluster carries `hard-state.marks`, and every restored voter starts
/// with the same term / vote / mark and serves again.
#[test]
fn cold_backup_of_three_hk_voters_restores_the_mark_file_and_every_voter_starts() {
    let mut c = cluster(0xBAC0_0001, true);
    write_and_stop(&mut c, 40, 0);
    for id in VOTERS {
        let n = c.nodes.get_mut(&id).unwrap();
        assert_eq!(sidecar_magic(&mut n.ckpts), b"HK", "voter {id}");
        assert!(n.ckpts.read_mark_slots().unwrap().is_some(), "voter {id}");
    }
    restore_every_voter(&mut c);
    for id in VOTERS {
        c.start(id);
    }
    write_and_stop(&mut c, 8, 1_000);
    for id in VOTERS {
        let n = c.nodes.get_mut(&id).unwrap();
        assert!(
            load_hard_state(&mut n.ckpts).unwrap().marks_required,
            "voter {id}"
        );
    }
    assert_clean(&mut c);
}

/// A backup taken before design C (`"HL"` sidecars, no mark file) restores into
/// mark-capable stores unchanged, every voter starts, and each upgrades itself to
/// `"HK"` + `hard-state.marks` on its next watermark advance (no migration step).
#[test]
fn hl_only_backup_restores_and_upgrades_to_the_mark_file() {
    let mut c = cluster(0xBAC0_0002, false);
    write_and_stop(&mut c, 24, 0);
    for id in VOTERS {
        let n = c.nodes.get_mut(&id).unwrap();
        assert_eq!(sidecar_magic(&mut n.ckpts), b"HL", "voter {id}");
        let files = durable_file_names(&mut n.ckpts).unwrap();
        assert!(
            !files.iter().any(|f| f == MARK_FILE_NAME),
            "voter {id}: {files:?}"
        );
    }
    restore_every_voter(&mut c);
    for id in VOTERS {
        c.start(id);
    }
    write_and_stop(&mut c, 8, 1_000);
    for id in VOTERS {
        let n = c.nodes.get_mut(&id).unwrap();
        assert_eq!(sidecar_magic(&mut n.ckpts), b"HK", "voter {id}");
        assert!(n.ckpts.read_mark_slots().unwrap().is_some(), "voter {id}");
    }
    assert_clean(&mut c);
}

/// Negative: a copier that predates design C (only the listed checkpoints) drops
/// `hard-state.marks`. Under `"HK"` the copy fails closed with `CheckpointCorrupt`, both
/// in `load_hard_state` and in `Replica::open`. `copy_snapshot_store` refuses such a
/// store as a source, a target that cannot hold the mark file, and a non-empty target.
#[test]
fn backup_without_the_mark_file_fails_closed_under_hk() {
    let mut c = cluster(0xBAC0_0003, true);
    write_and_stop(&mut c, 16, 0);
    let n = c.nodes.get_mut(&1).unwrap();
    assert_eq!(sidecar_magic(&mut n.ckpts), b"HK");

    let mut partial = fresh_store();
    for index in n.ckpts.list().unwrap() {
        let bytes = n.ckpts.read(index, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
        partial.publish(index, &bytes).unwrap();
    }
    assert!(partial.read_mark_slots().unwrap().is_none());
    let e = load_hard_state(&mut partial).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
    let e = Replica::open(n.boot_cfg(), n.disk.fork(), &mut probe(&partial)).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);

    let mut sink = fresh_store();
    let e = copy_snapshot_store(&mut partial, &mut sink, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::CheckpointCorrupt);
    assert!(sink.inner.list().unwrap().is_empty(), "nothing restored");

    let mut no_slots = SimCkpts::default();
    let e =
        copy_snapshot_store(&mut n.ckpts, &mut no_slots, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidConfig);
    assert!(
        no_slots.inner.list().unwrap().is_empty(),
        "nothing restored"
    );

    let mut occupied = probe(&n.ckpts);
    let e =
        copy_snapshot_store(&mut n.ckpts, &mut occupied, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::InvalidConfig);
}
