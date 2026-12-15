//! Regression tests for Astra 6.2 R11 findings:
//!
//! * `P1-1`: immediate Raft §4.1 membership adoption on log append/replay, clean rollback
//!   on uncommitted suffix truncation, snapshot membership pinned to `applied`, and Raft
//!   §4.2.2 leader self-removal stepping down only on commit;
//! * `P1-2`: single-node checkpoint + full WAL ring recovers its committed single-node
//!   prefix on HA open, snapshots to reclaim ring space, elects itself, and commits new
//!   HA writes;
//! * `P1-3`: WAL-only pre-HA single-node store (no checkpoint) enforces the singleton
//!   `initial_voters == [self.id]` guard before writing any HA sidecar and preserves
//!   acknowledged keys when opened with `[1]`;
//! * `P2-4`: `initial_voters` exceeding `MAX_MEMBERS` (64) after deduplication fails
//!   closed with `ErrorKind::InvalidConfig` before touching disk or snapshots.

use bytes::Bytes;
use rk_raft_store::ha::conf::MAX_MEMBERS;
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{NodeConfig, NodeState, RaftNode, Role};
use rk_raft_store::ha::persist::HARD_STATE_INDEX;
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::snapshot::decode_snapshot_meta;
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica, Request};
use rk_raft_store::{
    CheckpointRun, CheckpointStore, EntryKind, ErrorKind, Proposal, RaftConfig, RaftCore, Round,
    Slot,
};
use rk_store_api::TxnRequest;

use crate::regress_r5::Joiner;
use crate::regress_r7::{conf_ok, join_and_promote, no_violations, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

// ---------------------------------------------------------------------- P1-1

/// Exact Astra 6.2 R11 P1-1 schedule:
///
/// Voters `{1, 2}`, leader `1`, caught-up learner `3`. `1` proposes `PromoteLearner(3)`
/// at index `k`. Both `2` and `3` durably append `k`, `1` commits `k` and notifies ONLY
/// `3` (the link `1 <-> 2` is cut before `1` sends the commit update to `2`), then `1`
/// crashes. Even though `2` has `commit < k` (and even across a restart of `2`!), `2`
/// immediately adopted `{1, 2, 3}` on log append (Ongaro §4.1), so `2` and `3` elect a
/// leader immediately and commit new writes with zero deadlock.
#[test]
fn p1_1_uncommitted_promote_adopted_on_append_prevents_election_deadlock() {
    let mut spec = ClusterSpec::new(&[1, 2], 0x1101);
    spec.joiners = vec![3];
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;

    // Ensure node 1 is the leader of `{1, 2}`.
    let l = c.wait_leader(5_000);
    if l != 1 {
        let resp = call(&mut c, l, Request::Transfer(1), &mut ids, 3_000);
        assert!(resp.is_some(), "transfer to 1: {}", c.describe());
        assert!(
            c.run_until(5_000, |c| {
                c.leader() == Some(1) && c.replica(1).unwrap().node().can_propose()
            }),
            "{}",
            c.describe()
        );
    }
    ok_write(&mut c, 1, "/before-promote", &mut ids);

    // Add learner 3 and let it catch up fully.
    conf_ok(&mut c, 1, ConfChange::AddLearner(3), &mut ids);
    assert!(
        c.run_until(5_000, |c| {
            let l = c.replica(1).unwrap().node();
            l.match_index(3) == Some(l.commit()) && l.reachable(3)
        }),
        "learner 3 never caught up\n    {}",
        c.describe()
    );
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());

    let pre_commit = c.replica(1).unwrap().node().commit();
    let promote_index = c.replica(1).unwrap().node().log().last_index() + 1;

    // Stall leader 1's disk briefly only if needed? No — submit PromoteLearner(3), step
    // millisecond-by-millisecond until BOTH 2 and 3 have durably persisted `promote_index`
    // while `2` still has `commit < promote_index`, then cut `1 -> 2` BEFORE `1`'s commit
    // broadcast reaches `2`!
    ids += 1;
    let promote_req = ids;
    assert!(c.submit(
        1,
        promote_req,
        Request::Conf {
            change: ConfChange::PromoteLearner(3),
            force: false,
        },
    ));
    // Cut 1 -> 2 the instant 2 has received/appended `promote_index` (before 2 persists
    // and replies to 1, so 1 cannot have sent a commit update to 2 yet), then let both 2
    // and 3 finish persisting `promote_index`.
    assert!(
        c.run_until(1_000, |c| {
            c.replica(2).unwrap().node().log().last_index() >= promote_index
        }),
        "2 never received PromoteLearner(3)\n    {}",
        c.describe()
    );
    // Drop all future messages FROM 1 TO 2 so 2 NEVER learns that `promote_index` committed.
    c.nodes.get_mut(&2).unwrap().cut_from.insert(1);
    assert!(
        c.run_until(1_000, |c| {
            let p2 = c.replica(2).unwrap().node().persisted();
            let p3 = c.replica(3).unwrap().node().persisted();
            p2 >= promote_index && p3 >= promote_index
        }),
        "2 and 3 never persisted PromoteLearner(3)\n    {}",
        c.describe()
    );
    assert!(
        c.replica(2).unwrap().node().commit() < promote_index,
        "2 already received commit before cut: commit={} promote={promote_index}",
        c.replica(2).unwrap().node().commit()
    );
    // Let 1 commit `promote_index` and deliver the commit update to 3 ONLY.
    assert!(
        c.run_until(2_000, |c| {
            c.replica(1).unwrap().node().commit() >= promote_index
                && c.replica(3).unwrap().node().commit() >= promote_index
                && c.replica(3).unwrap().applied() >= promote_index
        }),
        "1 and 3 did not commit PromoteLearner(3)\n    {}",
        c.describe()
    );
    // Confirm Astra's exact state:
    // - 2 has persisted `promote_index` but its commit is STILL `< promote_index`;
    // - 2 ALREADY has active membership `{1, 2, 3}` (Ongaro §4.1);
    // - 3 has committed & applied `promote_index` with membership `{1, 2, 3}`.
    assert!(c.replica(2).unwrap().node().commit() <= pre_commit);
    assert!(c.replica(2).unwrap().node().persisted() >= promote_index);
    assert_eq!(
        c.replica(2).unwrap().node().membership().voters(),
        &[1, 2, 3][..]
    );
    assert_eq!(
        c.replica(3).unwrap().node().membership().voters(),
        &[1, 2, 3][..]
    );

    // Crash leader 1 (and clear the cut on 2). Also crash+restart 2 to prove WAL replay
    // restores the uncommitted `{1, 2, 3}` membership too!
    c.crash(1);
    c.heal();
    c.crash(2);
    c.start(2);
    assert!(c.replica(2).unwrap().node().commit() < promote_index);
    assert_eq!(
        c.replica(2).unwrap().node().membership().voters(),
        &[1, 2, 3][..],
        "WAL replay on 2 did not restore uncommitted PromoteLearner(3)"
    );

    // `{2, 3}` must immediately elect a leader and commit new writes with 1 still down.
    let new_leader = c.wait_leader(5_000);
    assert!(
        new_leader == 2 || new_leader == 3,
        "unexpected leader {new_leader}"
    );
    ok_write(&mut c, new_leader, "/after-1-died", &mut ids);
    assert!(
        c.run_until(5_000, |c| {
            let l = c.leader().unwrap();
            let cm = c.replica(l).unwrap().node().commit();
            [2, 3]
                .iter()
                .all(|&id| c.replica(id).unwrap().applied() == cm)
        }),
        "{}",
        c.describe()
    );
    for id in [2, 3] {
        let got = c
            .replica(id)
            .unwrap()
            .mvcc()
            .get_sync(b"/after-1-died", None)
            .unwrap()
            .0;
        assert!(got.is_some(), "replica {id} missing /after-1-died");
    }
    c.flush_history();
    no_violations(&c);
}

/// Uncommitted `"RC"` entries roll back cleanly when truncated by a higher-term leader,
/// AND a snapshot taken at `applied` records `membership_at(applied)` rather than any
/// uncommitted `"RC"` entry above `applied`.
#[test]
fn p1_1_uncommitted_conf_rolls_back_on_truncation_and_is_excluded_from_snapshot() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 2, &[1, 2]);
    cfg.node.boot_nonce = 2;
    cfg.max_entry_bytes = 16 << 10;
    cfg.checkpoint_every_entries = 0;
    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    n.pump(&mut ck);

    let with_learner = Membership::with_voters(&[1, 2])
        .apply(ConfChange::AddLearner(3))
        .unwrap();
    let promoted = with_learner.apply(ConfChange::PromoteLearner(3)).unwrap();

    // Commit index 1 (Noop) and index 2 (AddLearner(3)), and append UNCOMMITTED index 3
    // (PromoteLearner(3)) from term 1 leader 1.
    let entries = vec![
        HaEntry::store(1, 1, EntryKind::Noop).unwrap(),
        HaEntry::conf(1, 2, ConfChange::AddLearner(3), &with_learner),
        HaEntry::conf(1, 3, ConfChange::PromoteLearner(3), &promoted),
    ];
    n.r.step(Message {
        cluster_id: CLUSTER,
        from: 1,
        to: 2,
        term: 1,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: 0,
            prev_term: 0,
            commit: 2,
            entries,
        },
    });
    n.pump(&mut ck);
    assert_eq!(n.r.applied(), 2);
    // Active membership reflects uncommitted index 3 (`{1, 2, 3}`).
    assert_eq!(n.r.node().membership().voters(), &[1, 2, 3][..]);
    // Membership at `applied = 2` is still `{1, 2}` + learner `3`!
    assert_eq!(n.r.node().membership_at(2), with_learner);

    // Snapshot at `applied = 2` MUST persist `{1, 2}` + learner `3`, NOT uncommitted `{1, 2, 3}`.
    n.r.request_snapshot();
    n.pump(&mut ck);
    let snap = n.r.latest_snapshot().expect("snapshot at 2");
    assert_eq!(snap.index, 2);
    let raw_file = ck.read(2, u64::MAX).unwrap();
    let (meta, _, _) = decode_snapshot_meta(&raw_file).unwrap();
    assert_eq!(meta.membership, with_learner);

    // Higher-term leader (term 2) truncates uncommitted index 3 and replaces it with a Noop.
    n.r.step(Message {
        cluster_id: CLUSTER,
        from: 1,
        to: 2,
        term: 2,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: 2,
            prev_term: 1,
            commit: 3,
            entries: vec![HaEntry::store(2, 3, EntryKind::Noop).unwrap()],
        },
    });
    n.pump(&mut ck);
    assert_eq!(n.r.applied(), 3);
    assert_eq!(
        n.r.node().membership(),
        &with_learner,
        "truncated uncommitted PromoteLearner(3) did not roll back"
    );

    // While leader 1's lease is active, 2 ignores disruptive (Pre)Votes from learner 3
    // without bumping its term or granting a vote.
    let next_term = n.r.node().term() + 2;
    assert_eq!(n.vote_answer(&mut ck, 3, next_term, true), None);
    assert_eq!(n.vote_answer(&mut ck, 3, next_term, false), None);
    assert_eq!(n.r.node().term(), 2);
}

/// Raft §4.2.2: a leader that appends a config change removing itself adopts `C_new`
/// immediately, stays leader while uncommitted (driving commit using `C_new`), and steps
/// down once the removal entry commits.
#[test]
fn p1_1_leader_self_removal_drives_commit_with_c_new_and_steps_down_on_commit() {
    let mut cfg = NodeConfig::new(CLUSTER, 1);
    cfg.pre_vote = false;
    let m0 = Membership::with_voters(&[1, 2, 3]);
    let mut leader = RaftNode::new(
        cfg,
        NodeState {
            log: RaftLog::new(0, 0),
            membership: m0.clone(),
            ..NodeState::default()
        },
    );
    // Elect node 1 as leader in term 1.
    for _ in 0..30 {
        leader.tick();
        if leader.role() == Role::Candidate {
            break;
        }
    }
    assert_eq!(leader.role(), Role::Candidate);
    let (_, jobs) = leader.take_ready();
    for j in jobs {
        leader.on_persisted(j.seq, j.last());
    }
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term: leader.term(),
        lineage_id: 0,
        body: MsgBody::VoteResp {
            pre: false,
            granted: true,
        },
    });
    assert_eq!(leader.role(), Role::Leader);
    let term = leader.term();
    let (_, jobs) = leader.take_ready();
    for j in jobs {
        leader.on_persisted(j.seq, j.last());
    }
    // Commit term-start Noop (index 1) via ack from 2.
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: false,
            index: 1,
            hint: 0,
        },
    });
    assert_eq!(leader.commit(), 1);

    // Append RemoveMember(1): C_new = {2, 3}.
    let c_new = m0.apply(ConfChange::RemoveMember(1)).unwrap();
    let (t, idx) = leader.next_entry_pos();
    let rm_idx = leader
        .append(HaEntry::conf(t, idx, ConfChange::RemoveMember(1), &c_new))
        .unwrap();
    assert_eq!(leader.membership().voters(), &[2, 3][..]);
    assert_eq!(
        leader.role(),
        Role::Leader,
        "leader must NOT step down while self-removal is uncommitted"
    );
    let (_, jobs) = leader.take_ready();
    for j in jobs {
        leader.on_persisted(j.seq, j.last());
    }
    // Leader 1's own persistence alone + ack from 2 (1 of 2 in C_new) MUST NOT commit!
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: false,
            index: rm_idx,
            hint: 0,
        },
    });
    assert!(
        leader.commit() < rm_idx,
        "C_new quorum requires both 2 and 3"
    );
    assert_eq!(leader.role(), Role::Leader);

    // Ack from 3 completes C_new = {2, 3} quorum -> commits rm_idx, broadcasts commit,
    // and steps leader 1 down to Follower!
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 3,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: false,
            index: rm_idx,
            hint: 0,
        },
    });
    assert_eq!(leader.commit(), rm_idx);
    assert_eq!(
        leader.role(),
        Role::Follower,
        "leader must step down once self-removal commits"
    );
    let (msgs, _) = leader.take_ready();
    assert!(
        msgs.iter().any(|m| {
            matches!(
                m.body,
                MsgBody::Append { commit, .. } if commit >= rm_idx
            )
        }),
        "removed leader did not broadcast commit before stepping down"
    );
}

// ---------------------------------------------------------------------- P1-2

/// Single-node store checkpoints at `S`, then fills the WAL ring to capacity with
/// acknowledged post-checkpoint single-node writes (no HA hard-state record yet).
/// Reopening with `initial_voters = [1]` recovers the entire pre-HA single-node WAL
/// prefix as committed, compacts/snapshots on `RingFull` to reclaim ring space, elects
/// itself, and commits new HA writes cleanly.
#[test]
fn p1_2_full_ring_single_node_upgrade_recovers_committed_prefix_and_compacts() {
    // Small 4 x 64 KiB WAL ring so post-checkpoint writes fill it to capacity quickly.
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut written_tail = 0usize;
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut init = vec![
            Slot::new(Proposal::Txn(TxnRequest::put("/ckpt/a", "alpha"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/ckpt/b", "beta"))),
        ];
        core.stage(&mut init);
        assert_eq!(core.commit_staged(&mut init), Round::Done);

        // Take a raw `RKCK` checkpoint at S.
        let job = core.begin_checkpoint();
        let CheckpointRun::Published(done) = job.run(&mut ck).unwrap() else {
            panic!("single-node checkpoint was superseded");
        };
        core.finish_checkpoint(done).unwrap();

        // Fill the WAL ring to capacity with acknowledged post-checkpoint writes until
        // the next single-node write hits `Round::RingFull`.
        let payload = Bytes::from(vec![b'x'; 4096]);
        loop {
            let key = format!("/tail/{written_tail:04}");
            let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put(
                key,
                payload.clone(),
            )))];
            core.stage(&mut s);
            match core.commit_staged(&mut s) {
                Round::Done => written_tail += 1,
                Round::RingFull => break,
            }
            assert!(written_tail < 200, "ring never filled");
        }
        // Top off any remaining small slack so even a tiny HA term-start Noop hits RingFull.
        let tiny = Bytes::from(vec![b'y'; 256]);
        loop {
            let key = format!("/tail/{written_tail:04}");
            let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put(key, tiny.clone())))];
            core.stage(&mut s);
            match core.commit_staged(&mut s) {
                Round::Done => written_tail += 1,
                Round::RingFull => break,
            }
            assert!(written_tail < 1000, "ring slack never filled");
        }
        assert!(written_tail > 10, "expected many post-checkpoint entries");
    }

    // Reopen as a 1-node HA founder with `checkpoint_every_entries = 0` so ONLY `RingFull`
    // triggers snapshot compaction.
    let mut spec = ClusterSpec::new(&[1], 0x1102);
    spec.disk = (64 << 10, 4);
    spec.tune = |c| {
        c.checkpoint_every_entries = 0;
        c.max_entry_bytes = 8 << 10;
    };
    let mut c = Cluster::new(&spec);
    c.crash(1);
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk;
        n1.ckpts = ck;
    }
    c.start(1);

    // Every acknowledged post-checkpoint single-node key is already applied on open!
    {
        let r1 = c.replica(1).unwrap();
        assert_eq!(r1.applied(), r1.node().commit());
        assert_eq!(r1.node().membership().voters(), &[1][..]);
        let got_a = r1.mvcc().get_sync(b"/ckpt/a", None).unwrap().0;
        assert_eq!(got_a.map(|e| e.value), Some(Bytes::from_static(b"alpha")));
        let last_key = format!("/tail/{:04}", written_tail - 1);
        assert!(
            r1.mvcc()
                .get_sync(last_key.as_bytes(), None)
                .unwrap()
                .0
                .is_some(),
            "post-checkpoint tail key {last_key} missing on open"
        );
    }

    // Founder must compact via snapshot, reclaim the full WAL ring, elect itself leader,
    // and commit new HA writes without stalling.
    assert_eq!(c.wait_leader(5_000), 1);
    assert!(
        c.replica(1).unwrap().stats().snapshots_published >= 1,
        "founder should have published a compaction snapshot to free the full ring"
    );
    let mut ids: ReqId = 0;
    for i in 0..5 {
        ok_write(&mut c, 1, &format!("/ha/post-full-ring/{i}"), &mut ids);
    }

    // Restart once more as a normal HA node to verify clean recovery of all keys.
    c.crash(1);
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);
    let r1 = c.replica(1).unwrap();
    for k in [
        "/ckpt/a".to_owned(),
        "/ckpt/b".to_owned(),
        format!("/tail/{:04}", written_tail - 1),
        "/ha/post-full-ring/4".to_owned(),
    ] {
        assert!(
            r1.mvcc().get_sync(k.as_bytes(), None).unwrap().0.is_some(),
            "key {k} lost after HA restart"
        );
    }
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P1-3

/// A WAL-only pre-HA single-node store (writes acknowledged on node `1`, stopped BEFORE
/// its first checkpoint: zero snapshots, non-empty WAL, zero HA hard-state records) MUST
/// fail closed with `ErrorKind::InvalidConfig` when opened with `initial_voters != [1]`
/// (without writing any HA sidecar), and MUST succeed and preserve its keys when opened
/// with `initial_voters = [1]`.
#[test]
fn p1_3_wal_only_single_node_store_enforces_singleton_guard_and_preserves_keys() {
    let disk = Disk::new(256 << 10, 8);
    let mut ck = SimCkpts::default();
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut slots = vec![
            Slot::new(Proposal::Txn(TxnRequest::put("/wal-only/a", "one"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/wal-only/b", "two"))),
        ];
        core.stage(&mut slots);
        assert_eq!(core.commit_staged(&mut slots), Round::Done);
        // Stop WITHOUT taking any checkpoint!
    }
    assert!(ck.list().unwrap().is_empty(), "expected zero checkpoints");

    // Wrong `initial_voters` MUST fail closed BEFORE writing any hard-state sidecar.
    for bad in [&[1, 2, 3][..], &[][..], &[2][..], &[1, 2][..]] {
        let mut cfg = HaConfig::new(CLUSTER, 1, bad);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 16 << 10;
        let err = Replica::open(cfg, disk.fork(), &mut ck).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidConfig,
            "WAL-only single-node store should fail closed for initial_voters={bad:?}"
        );
        // Confirm no HA sidecar was persisted by the rejected open.
        assert!(
            ck.read(HARD_STATE_INDEX, 64).is_err(),
            "rejected open wrote a hard-state sidecar for initial_voters={bad:?}"
        );
    }

    // Reopening with `initial_voters = [1]` succeeds, preserves acknowledged keys, and
    // can grow safely to `{1, 2, 3}`.
    let mut spec = ClusterSpec::new(&[1], 0x1103);
    spec.joiners = vec![2, 3];
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    c.crash(1);
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk;
        n1.ckpts = ck;
    }
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);
    for (k, v) in [
        (&b"/wal-only/a"[..], &b"one"[..]),
        (&b"/wal-only/b"[..], &b"two"[..]),
    ] {
        let got = c.replica(1).unwrap().mvcc().get_sync(k, None).unwrap().0;
        assert_eq!(got.map(|e| e.value), Some(Bytes::from_static(v)));
    }
    let mut ids: ReqId = 0;
    ok_write(&mut c, 1, "/ha/after-wal-only-upgrade", &mut ids);
    join_and_promote(&mut c, 1, 2, &mut ids);
    join_and_promote(&mut c, 1, 3, &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    for id in [1, 2, 3] {
        let got = c
            .replica(id)
            .unwrap()
            .mvcc()
            .get_sync(b"/wal-only/a", None)
            .unwrap()
            .0;
        assert_eq!(got.map(|e| e.value), Some(Bytes::from_static(b"one")));
    }
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P2-4

/// Opening with more than `MAX_MEMBERS` (64) distinct `initial_voters` fails closed with
/// `ErrorKind::InvalidConfig` before touching disk or snapshots, while 64 distinct
/// voters (even with duplicate entries in the input slice) succeeds and snapshots cleanly.
#[test]
fn p2_4_initial_voters_over_max_members_fails_closed() {
    assert_eq!(MAX_MEMBERS, 64);
    let sixty_five: Vec<u64> = (1..=65).collect();
    assert!(Membership::bootstrap(&sixty_five).is_err());

    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 1, &sixty_five);
    cfg.node.boot_nonce = 1;
    cfg.max_entry_bytes = 8 << 10;
    let err = Replica::open(cfg, disk.fork(), &mut ck).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    assert!(ck.list().unwrap().is_empty(), "failed open touched ckpts");

    // 64 distinct voters (with a duplicate `1` -> 65 raw elements, 64 deduplicated) succeeds.
    let mut sixty_four_with_dup: Vec<u64> = (1..=64).collect();
    sixty_four_with_dup.push(1);
    assert_eq!(
        Membership::bootstrap(&sixty_four_with_dup)
            .unwrap()
            .voters()
            .len(),
        64
    );
    let mut cfg64 = HaConfig::new(CLUSTER, 1, &sixty_four_with_dup);
    cfg64.node.boot_nonce = 1;
    cfg64.max_entry_bytes = 8 << 10;
    let (r, _w) = Replica::open(cfg64, disk, &mut ck).unwrap();
    assert_eq!(r.node().membership().voters().len(), 64);
}
