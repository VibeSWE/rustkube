//! Regression tests for single-node `rk-raft-store-single` upgrade (Case B) and
//! fail-closed rejection of uncertified non-empty checkpoints (Case C).

use bytes::Bytes;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::{HaSnapMeta, decode_snapshot_meta, encode_snapshot};
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica, Request};
use rk_raft_store::{
    CheckpointRun, CheckpointStore, ErrorKind, Proposal, RaftConfig, RaftCore, Round, Slot,
};
use rk_store_api::TxnRequest;

use crate::regress_r5::file_is_authoritative;
use crate::regress_r6::{joiner_cfg, snapshot_of};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

// ---------------------------------------------------------------------- shared helpers

fn put(key: &str) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        key.to_owned(),
        Bytes::from("v"),
    )))
}

pub(crate) fn ok_write(c: &mut Cluster, node: u64, key: &str, ids: &mut ReqId) {
    let resp = call(c, node, put(key), ids, 3_000);
    assert!(
        matches!(resp, Some(Response::Proposal(Ok(_)))),
        "write {key} via {node}: {resp:?}\n    {}",
        c.describe()
    );
}

pub(crate) fn conf_ok(c: &mut Cluster, leader: u64, change: ConfChange, ids: &mut ReqId) {
    let req = Request::Conf {
        change,
        force: false,
    };
    let resp = call(c, leader, req, ids, 3_000);
    assert!(
        matches!(resp, Some(Response::Conf(Ok(_)))),
        "{change:?}: {resp:?}\n    {}",
        c.describe()
    );
}

/// Adds `id` as a learner and promotes it once the leader saw it caught up.
pub(crate) fn join_and_promote(c: &mut Cluster, leader: u64, id: u64, ids: &mut ReqId) {
    conf_ok(c, leader, ConfChange::AddLearner(id), ids);
    assert!(
        c.run_until(5_000, |c| {
            let l = c.replica(leader).unwrap().node();
            l.match_index(id) == Some(l.commit()) && l.reachable(id)
        }),
        "learner {id} never caught up\n    {}",
        c.describe()
    );
    conf_ok(c, leader, ConfChange::PromoteLearner(id), ids);
}

/// Publishes a checkpoint of live replica `id` at its applied index (>= `at_least`).
pub(crate) fn checkpoint(c: &mut Cluster, id: u64, at_least: u64) -> u64 {
    c.replica_mut(id).unwrap().request_snapshot();
    assert!(
        c.run_until(2_000, |c| {
            c.replica(id)
                .and_then(Replica::latest_snapshot)
                .is_some_and(|b| b.index >= at_least)
        }),
        "replica {id} never checkpointed\n    {}",
        c.describe()
    );
    c.replica(id).unwrap().latest_snapshot().unwrap().index
}

pub(crate) fn no_violations(c: &Cluster) {
    assert!(
        c.violations.is_empty() && c.history.disagreements.is_empty(),
        "{:?} {:?}",
        c.violations,
        c.history.disagreements
    );
}

// ---------------------------------------------------------------------- Case B: single-node upgrade

/// A real `rk-raft-store-single` (`RaftCore`) store with a raw `"RKCK"` checkpoint and
/// post-checkpoint WAL writes upgrades in place into a 1-node HA founder when opened with
/// `initial_voters = [1]`, commits new writes, grows to `{1, 2, 3}`, and fails closed if
/// opened with any other `initial_voters` (`[1, 2, 3]`, `[]`, `[2]`).
#[test]
fn single_node_rkck_checkpoint_upgrades_only_with_self_initial_voters_and_grows() {
    let mut spec = ClusterSpec::new(&[1], 0x7101);
    spec.joiners = vec![2, 3];
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let disk = Disk::new(256 << 10, 8);
    let mut ck = SimCkpts::default();
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut slots = vec![
            Slot::new(Proposal::Txn(TxnRequest::put("/single/a", "1"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/single/b", "2"))),
        ];
        core.stage(&mut slots);
        assert_eq!(core.commit_staged(&mut slots), Round::Done);
        let job = core.begin_checkpoint();
        let CheckpointRun::Published(done) = job.run(&mut ck).unwrap() else {
            panic!("single-node checkpoint was superseded");
        };
        core.finish_checkpoint(done).unwrap();
        // One more write after the checkpoint to prove post-checkpoint WAL replay works.
        let mut tail = vec![Slot::new(Proposal::Txn(TxnRequest::put("/single/c", "3")))];
        core.stage(&mut tail);
        assert_eq!(core.commit_staged(&mut tail), Round::Done);
    }

    // Wrong `initial_voters` MUST fail closed.
    for bad in [&[][..], &[1, 2, 3][..], &[2][..], &[1, 2][..]] {
        let mut cfg = HaConfig::new(CLUSTER, 1, bad);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 16 << 10;
        let mut copy = SimCkpts {
            inner: ck.inner.clone(),
            ..SimCkpts::default()
        };
        let err = Replica::open(cfg, disk.fork(), &mut copy).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidConfig,
            "single-node upgrade should fail closed for initial_voters={bad:?}"
        );
    }

    // `initial_voters = [1]` promotes cleanly into a 1-node HA cluster and grows to {1, 2, 3}.
    let mut c = Cluster::new(&spec);
    c.crash(1);
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk;
        n1.ckpts = ck;
    }
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);
    assert_eq!(c.replica(1).unwrap().node().membership().voters(), &[1][..]);

    // Pre-upgrade keys (checkpointed + post-checkpoint WAL) survive intact.
    for (k, v) in [
        (&b"/single/a"[..], &b"1"[..]),
        (&b"/single/b"[..], &b"2"[..]),
        (&b"/single/c"[..], &b"3"[..]),
    ] {
        let got = c.replica(1).unwrap().mvcc().get_sync(k, None).unwrap().0;
        assert_eq!(got.map(|e| e.value), Some(Bytes::from_static(v)));
    }

    let mut ids: ReqId = 0;
    ok_write(&mut c, 1, "/ha/after-upgrade", &mut ids);
    join_and_promote(&mut c, 1, 2, &mut ids);
    join_and_promote(&mut c, 1, 3, &mut ids);
    ok_write(&mut c, 1, "/ha/three-voters", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());

    for id in [1, 2, 3] {
        let r = c.replica(id).unwrap();
        assert_eq!(r.node().membership().voters(), &[1, 2, 3][..]);
        let got = r.mvcc().get_sync(b"/single/c", None).unwrap().0;
        assert_eq!(got.map(|e| e.value), Some(Bytes::from_static(b"3")));
    }

    // Authoritative HA checkpoint after upgrade replaces the single-node checkpoint.
    let applied = c.replica(1).unwrap().applied();
    let idx = checkpoint(&mut c, 1, applied);
    assert!(file_is_authoritative(
        &mut c.nodes.get_mut(&1).unwrap().ckpts,
        idx
    ));
    c.crash(1);
    c.start(1);
    assert_eq!(
        c.replica(1).unwrap().node().membership().voters(),
        &[1, 2, 3][..]
    );
    let l = c.wait_leader(5_000);
    ok_write(&mut c, l, "/ha/post-restart", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

/// An uncertified `RKHS` checkpoint with empty `(voters, learners)` (representing a
/// single-node checkpoint without membership or auth bit) obeys the exact same Case B
/// rule: permitted ONLY for `initial_voters = [1]`, fails closed for `[1, 2, 3]` or `[]`.
#[test]
fn single_node_empty_rkhs_checkpoint_upgrades_only_with_self_initial_voters() {
    let mut spec = ClusterSpec::new(&[1], 0x7102);
    spec.joiners = vec![2, 3];
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    assert_eq!(c.wait_leader(5_000), 1);
    ok_write(&mut c, 1, "/pre", &mut ids);
    let applied = c.replica(1).unwrap().applied();
    let idx = checkpoint(&mut c, 1, applied);

    // Rewrite node 1's checkpoint as uncertified with empty voters and empty learners.
    let file = c
        .nodes
        .get_mut(&1)
        .unwrap()
        .ckpts
        .read(idx, u64::MAX)
        .unwrap();
    let (mut meta, _, _) = decode_snapshot_meta(&file).unwrap();
    meta.membership = Membership::default();
    meta.authoritative_membership = false;
    let m = c.replica(1).unwrap().mvcc();
    let single_blob = encode_snapshot(
        &meta,
        m.current_revision(),
        m.compacted_revision(),
        &m.snapshot(),
        1,
    )
    .unwrap()
    .bytes;
    c.crash(1);
    c.nodes
        .get_mut(&1)
        .unwrap()
        .ckpts
        .publish(idx, &single_blob)
        .unwrap();

    // Fails closed if opened with `[1, 2, 3]`, `[]`, or `[2]`.
    for bad in [&[][..], &[1, 2, 3][..], &[2][..]] {
        let mut cfg = c.nodes[&1].cfg.clone();
        cfg.initial_voters = bad.to_vec();
        let mut copy = SimCkpts {
            inner: c.nodes[&1].ckpts.inner.clone(),
            ..SimCkpts::default()
        };
        let err = Replica::open(cfg, c.nodes[&1].disk.fork(), &mut copy).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig, "bad={bad:?}");
    }

    // Opens cleanly with `[1]`, commits writes, and grows to `{1, 2, 3}`.
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);
    assert_eq!(c.replica(1).unwrap().node().membership().voters(), &[1][..]);
    ok_write(&mut c, 1, "/post", &mut ids);
    join_and_promote(&mut c, 1, 2, &mut ids);
    join_and_promote(&mut c, 1, 3, &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- Case C: fail closed

/// Any checkpoint lacking the authoritative bit while carrying non-empty `voters` or
/// `learners` (e.g. `{4, 5}`, `{2, 3, 4}`, `{4}`, or learners-only `[2]`) MUST fail
/// closed on open with `ErrorKind::CheckpointCorrupt` — never open passive or guess
/// membership from `initial_voters`.
#[test]
fn uncertified_non_empty_checkpoint_always_fails_closed() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let base_cfg = joiner_cfg();
    let (r, _) = Replica::open(base_cfg.clone(), disk.fork(), &mut ck).unwrap();

    let learner_only = Membership::default()
        .apply(ConfChange::AddLearner(2))
        .unwrap();
    let memberships = [
        ("partial {4, 5}", Membership::with_voters(&[4, 5])),
        ("partial {2, 3, 4}", Membership::with_voters(&[2, 3, 4])),
        ("partial {4}", Membership::with_voters(&[4])),
        ("full {1, 2, 3, 4}", Membership::with_voters(&[1, 2, 3, 4])),
        ("learners-only [2]", learner_only),
    ];
    let boots: &[&[u64]] = &[&[], &[4], &[1, 2, 3, 4], &[1, 2, 3, 4, 5], &[4, 5]];

    for (label, membership) in memberships {
        let mut store = SimCkpts::default();
        let meta = HaSnapMeta {
            cluster_id: CLUSTER,
            index: 5,
            term: 1,
            wal_floor: 0,
            membership: membership.clone(),
            requires_reset: false,
            min_replay_lsn: 0,
            authoritative_membership: false,
            lineage_id: 0,
        };
        let bytes = snapshot_of(&r, meta.index, meta.term, membership);
        store.publish(5, &bytes).unwrap();
        assert!(!file_is_authoritative(&mut store, 5));

        for &boot in boots {
            let mut cfg = base_cfg.clone();
            cfg.initial_voters = boot.to_vec();
            let mut copy = SimCkpts {
                inner: store.inner.clone(),
                ..SimCkpts::default()
            };
            let err = Replica::open(cfg, disk.fork(), &mut copy).unwrap_err();
            assert_eq!(
                err.kind(),
                ErrorKind::CheckpointCorrupt,
                "{label} with initial_voters={boot:?} did not fail closed"
            );
        }
    }
}
