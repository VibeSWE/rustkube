//! Regression tests for multi-removal survivors (`{3, 4, 5}` from `[1..5]`) recovering
//! authoritatively regardless of original `initial_voters`, and authoritative empty-voter
//! pre-join checkpoints staying non-voting.

use rk_raft_store::CheckpointStore;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::Role;
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::snapshot::{HaSnapMeta, encode_snapshot};
use rk_raft_store::ha::{ConfChange, Membership, Request};

use crate::regress_r5::{Joiner, file_is_authoritative};
use crate::regress_r6::joiner_cfg;
use crate::regress_r7::{checkpoint, conf_ok, no_violations, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

fn voters(c: &Cluster, id: u64) -> Vec<u64> {
    c.replica(id).unwrap().node().membership().voters().to_vec()
}

/// Bootstrap `{1, 2, 3, 4, 5}`, remove `1` and `2` in separate committed changes,
/// checkpoint `{3, 4, 5}` on all 3 survivors, then restart all 3 with their original
/// `initial_voters = [1, 2, 3, 4, 5]` while `1` and `2` remain offline. All 3 survivors
/// immediately trust their authoritative `{3, 4, 5}` checkpoints, elect a leader,
/// transfer leadership, and commit new writes with zero violations.
#[test]
fn multi_removal_survivors_3_4_5_recover_authoritative_with_original_initial_voters() {
    let mut spec = ClusterSpec::new(&[1, 2, 3, 4, 5], 0x9101);
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let mut l = c.wait_leader(5_000);
    if l == 1 || l == 2 {
        let resp = call(&mut c, l, Request::Transfer(3), &mut ids, 3_000);
        assert!(resp.is_some(), "transfer to 3: {}", c.describe());
        assert!(
            c.run_until(5_000, |c| {
                c.leader() == Some(3) && c.replica(3).unwrap().node().can_propose()
            }),
            "{}",
            c.describe()
        );
        l = 3;
    }
    ok_write(&mut c, l, "/boot", &mut ids);

    // Remove 1 and 2 in separate committed membership changes.
    conf_ok(&mut c, l, ConfChange::RemoveMember(1), &mut ids);
    c.crash(1);
    conf_ok(&mut c, l, ConfChange::RemoveMember(2), &mut ids);
    c.crash(2);

    for i in 0..5 {
        ok_write(&mut c, l, &format!("/surv/{i}"), &mut ids);
    }
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());

    let applied = c.replica(l).unwrap().applied();
    for id in [3, 4, 5] {
        assert_eq!(voters(&c, id), [3, 4, 5]);
        let idx = checkpoint(&mut c, id, applied);
        assert!(file_is_authoritative(
            &mut c.nodes.get_mut(&id).unwrap().ckpts,
            idx
        ));
    }

    // Restart all 3 survivors with original `initial_voters = [1, 2, 3, 4, 5]` while 1 & 2 stay offline.
    for id in [3, 4, 5] {
        c.crash(id);
    }
    for id in [3, 4, 5] {
        assert_eq!(c.nodes[&id].cfg.initial_voters, [1, 2, 3, 4, 5]);
        c.start(id);
        assert_eq!(
            voters(&c, id),
            [3, 4, 5],
            "survivor {id} did not recover authoritative {{3, 4, 5}}"
        );
    }

    let l2 = c.wait_leader(5_000);
    assert!([3, 4, 5].contains(&l2), "unexpected leader {l2}");
    for i in 0..5 {
        ok_write(&mut c, l2, &format!("/after-restart/{i}"), &mut ids);
    }

    // Transfer leadership to another survivor and keep committing.
    let target = if l2 == 3 { 4 } else { 3 };
    let resp = call(&mut c, l2, Request::Transfer(target), &mut ids, 3_000);
    assert!(resp.is_some(), "transfer to {target}: {}", c.describe());
    assert!(
        c.run_until(5_000, |c| {
            c.leader() == Some(target) && c.replica(target).unwrap().node().can_propose()
        }),
        "{}",
        c.describe()
    );
    ok_write(&mut c, target, "/after-transfer", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

/// Case D edge case: an authoritative checkpoint carrying empty `voters` (e.g. an empty
/// pre-join snapshot) opens cleanly as non-voting (never campaigns, never grants votes)
/// until the cluster leader replicates a full-membership `RC` record.
#[test]
fn authoritative_empty_voter_checkpoint_stays_non_voting_until_full_membership() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let cfg = joiner_cfg();
    let n = Joiner::open(&cfg, &disk, &mut ck);
    let m = n.r.mvcc();
    let meta = HaSnapMeta {
        cluster_id: CLUSTER,
        index: 3,
        term: 1,
        wal_floor: 0,
        membership: Membership::default(),
        requires_reset: false,
        min_replay_lsn: 0,
        authoritative_membership: true,
        lineage_id: crate::regress_r2::rig_lineage(),
    };
    let blob = encode_snapshot(
        &meta,
        m.current_revision(),
        m.compacted_revision(),
        &m.snapshot(),
        1,
    )
    .unwrap();
    drop(n);
    ck.publish(3, &blob.bytes).unwrap();
    assert!(file_is_authoritative(&mut ck, 3));

    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    assert_eq!(n.r.applied(), 3);
    assert!(n.r.node().membership().voters().is_empty());
    assert!(n.r.node().snapshot_source().is_none() && n.r.node().snapshot_source_meta().is_none());
    for _ in 0..300 {
        n.r.tick();
        n.pump(&mut ck);
    }
    assert_eq!(n.r.node().role(), Role::Follower);
    assert_eq!(n.r.node().stats().elections, 0);
    for pre in [true, false] {
        assert_eq!(n.vote_answer(&mut ck, 1, 2, pre), Some(false));
    }

    // Leader replicates full membership `{1, 2, 3, 4}`: now a voter.
    let full = Membership::with_voters(&[1, 2, 3, 4]);
    let entry = HaEntry::conf(2, 4, ConfChange::PromoteLearner(4), &full);
    n.r.step(Message {
        cluster_id: CLUSTER,
        from: 1,
        to: 4,
        term: 2,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: 3,
            prev_term: 1,
            commit: 4,
            entries: vec![entry],
        },
    });
    n.pump(&mut ck);
    assert_eq!(n.r.applied(), 4);
    assert_eq!(n.r.node().membership().voters(), &[1, 2, 3, 4][..]);
    for _ in 0..100 {
        n.r.tick();
        n.pump(&mut ck);
    }
    assert!(n.r.node().stats().elections > 0);
}
