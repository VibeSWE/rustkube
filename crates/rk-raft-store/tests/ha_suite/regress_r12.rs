//! Regression tests for Astra 6.2 R12 findings (4 P1 + 2 P2):
//!
//! * `P1-1`: textbook Raft §4.1/§5.2 voting on partial promotion delivery (Schedule A:
//!   only promoted learner `3` persisted `PromoteLearner(3)`; Schedule B: only old voter
//!   `2` persisted `PromoteLearner(3)`);
//! * `P1-2`: per-record/per-segment WAL replay spans release committed prefix `<= N`
//!   when snapshotting at `applied == N`, breaking `RingFull` after a crash between
//!   persisting `N+1` (`commit = N`) and recording `commit = N+1`;
//! * `P1-3`: single-node upgrade durably publishes the founder's authoritative HA
//!   snapshot `{1}` at `N` BEFORE publishing the first term/vote sidecar, so crashing
//!   after sidecar publication and reopening with `[1, 2, 3]` preserves authoritative
//!   `{1}` and every acknowledged legacy key;
//! * `P1-4`: `RaftNode::append` enforces both Raft §4.1 preconditions (current-term
//!   commit and at most one uncommitted `"RC"` config change) at the public consensus
//!   core boundary;
//! * `P2-5`: rejected opens of raw `RKCK` checkpoints and pre-HA WAL-only stores fail
//!   closed with `ErrorKind::InvalidConfig` BEFORE opening `WalWriter`, leaving WAL
//!   bytes (including an orphan segment after a chain break) byte-for-byte untouched;
//! * `P2-6`: `MAX_MEMBERS` (64) on `initial_voters` is enforced ONLY when recovery
//!   consumes `initial_voters` (fresh bootstrap), NOT when reopening an authoritative HA
//!   snapshot.

use bytes::Bytes;
use rk_raft_store::ha::conf::MAX_MEMBERS;
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{
    HardState, LogMark, NodeConfig, NodeState, PersistJob, RaftNode, Role,
};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, ReplayBase, WalWriter};
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::snapshot::decode_snapshot_meta;
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica, Request};
use rk_raft_store::{
    CheckpointRun, CheckpointStore, EntryKind, ErrorKind, Proposal, RaftConfig, RaftCore, Round,
    Slot,
};
use rk_store_api::TxnRequest;
use rk_wal::{ChainBreakPolicy, EngineOptions, WalEngine};

use crate::regress_r5::file_is_authoritative;
use crate::regress_r7::{checkpoint, conf_ok, no_violations, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

// ---------------------------------------------------------------------- P1-1

/// Helper: bootstrap voters `{1, 2}` with leader `1` and a fully caught-up learner `3`.
fn setup_two_voters_and_caught_up_learner(seed: u64) -> (Cluster, ReqId) {
    let mut spec = ClusterSpec::new(&[1, 2], seed);
    spec.joiners = vec![3];
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;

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
    (c, ids)
}

/// Astra 6.2 R12 P1-1 Schedule A:
/// Voters `{1, 2}` + caught-up learner `3`. Leader `1` persists `PromoteLearner(3)` and
/// ONLY `3` persists it before `1` crashes (`2` never receives `PromoteLearner(3)` and
/// still considers voters to be `{1, 2}` with learner `3`). Under textbook Raft
/// §4.1/§5.2 voting, `3` campaigns in `{1, 2, 3}`, `2` grants its vote to the up-to-date
/// candidate `3`, and `{2, 3}` elects `3` and commits new writes cleanly.
#[test]
fn p1_1_schedule_a_only_promoted_learner_persisted_promote_elects_3_and_commits() {
    let (mut c, mut ids) = setup_two_voters_and_caught_up_learner(0x1201);
    let promote_index = c.replica(1).unwrap().node().log().last_index() + 1;

    // Cut 1 -> 2 BEFORE proposing PromoteLearner(3) so ONLY 1 and 3 persist it.
    c.nodes.get_mut(&2).unwrap().cut_from.insert(1);
    ids += 1;
    assert!(c.submit(
        1,
        ids,
        Request::Conf {
            change: ConfChange::PromoteLearner(3),
            force: false,
        },
    ));
    assert!(
        c.run_until(2_000, |c| {
            c.replica(1).unwrap().node().persisted() >= promote_index
                && c.replica(3).unwrap().node().persisted() >= promote_index
        }),
        "1 and 3 did not persist PromoteLearner(3)\n    {}",
        c.describe()
    );
    // Confirm Astra Schedule A state: 3 adopted `{1, 2, 3}`, 2 still has `{1, 2}` + learner 3.
    assert_eq!(
        c.replica(3).unwrap().node().membership().voters(),
        &[1, 2, 3][..]
    );
    assert_eq!(
        c.replica(2).unwrap().node().membership().voters(),
        &[1, 2][..]
    );
    assert!(c.replica(2).unwrap().node().membership().is_learner(3));
    assert!(c.replica(2).unwrap().node().log().last_index() < promote_index);

    // Crash leader 1 and heal network between survivors `{2, 3}`.
    c.crash(1);
    c.heal();

    // `{2, 3}` must elect 3 (2's log lacks `promote_index`, so only 3 is up to date) and
    // commit new writes cleanly.
    let new_leader = c.wait_leader(5_000);
    assert_eq!(
        new_leader,
        3,
        "expected 3 to win election\n    {}",
        c.describe()
    );
    ok_write(&mut c, 3, "/schedule-a-write", &mut ids);
    assert!(
        c.run_until(5_000, |c| {
            let cm = c.replica(3).unwrap().node().commit();
            [2, 3].iter().all(|&id| {
                let r = c.replica(id).unwrap();
                r.applied() == cm && r.node().membership().voters() == [1, 2, 3]
            })
        }),
        "{}",
        c.describe()
    );
    for id in [2, 3] {
        let got = c
            .replica(id)
            .unwrap()
            .mvcc()
            .get_sync(b"/schedule-a-write", None)
            .unwrap()
            .0;
        assert!(got.is_some(), "replica {id} missing /schedule-a-write");
    }
    c.flush_history();
    no_violations(&c);
}

/// Astra 6.2 R12 P1-1 Schedule B:
/// Voters `{1, 2}` + caught-up learner `3`. Leader `1` persists `PromoteLearner(3)` and
/// ONLY `2` persists it before `1` crashes (`3` never receives `PromoteLearner(3)` and
/// still considers itself a learner in `{1, 2}` + learner `3`). Under textbook Raft
/// §4.1/§5.2 voting, `2` campaigns in `{1, 2, 3}`, `3` grants its vote to the up-to-date
/// candidate `2` (without ever campaigning as a learner), and `{2, 3}` elects `2` and
/// commits new writes cleanly.
#[test]
fn p1_1_schedule_b_only_old_voter_persisted_promote_elects_2_and_commits() {
    let (mut c, mut ids) = setup_two_voters_and_caught_up_learner(0x1202);
    let promote_index = c.replica(1).unwrap().node().log().last_index() + 1;

    // Cut 1 -> 3 BEFORE proposing PromoteLearner(3) so ONLY 1 and 2 persist it.
    c.nodes.get_mut(&3).unwrap().cut_from.insert(1);
    ids += 1;
    assert!(c.submit(
        1,
        ids,
        Request::Conf {
            change: ConfChange::PromoteLearner(3),
            force: false,
        },
    ));
    assert!(
        c.run_until(2_000, |c| {
            c.replica(1).unwrap().node().persisted() >= promote_index
                && c.replica(2).unwrap().node().persisted() >= promote_index
        }),
        "1 and 2 did not persist PromoteLearner(3)\n    {}",
        c.describe()
    );
    // Confirm Astra Schedule B state: 2 adopted `{1, 2, 3}`, 3 still sees itself as a learner.
    assert_eq!(
        c.replica(2).unwrap().node().membership().voters(),
        &[1, 2, 3][..]
    );
    assert_eq!(
        c.replica(3).unwrap().node().membership().voters(),
        &[1, 2][..]
    );
    assert!(c.replica(3).unwrap().node().membership().is_learner(3));
    assert!(c.replica(3).unwrap().node().log().last_index() < promote_index);

    // Crash leader 1 and heal network between survivors `{2, 3}`.
    c.crash(1);
    c.heal();

    // `{2, 3}` must elect 2 (3 is a learner and never campaigns, yet grants its vote to
    // up-to-date candidate 2) and commit new writes cleanly.
    let new_leader = c.wait_leader(5_000);
    assert_eq!(
        new_leader,
        2,
        "expected 2 to win election\n    {}",
        c.describe()
    );
    assert_eq!(
        c.replica(3).unwrap().node().stats().elections,
        0,
        "learner 3 must never campaign before receiving PromoteLearner(3)"
    );
    ok_write(&mut c, 2, "/schedule-b-write", &mut ids);
    assert!(
        c.run_until(5_000, |c| {
            let cm = c.replica(2).unwrap().node().commit();
            [2, 3].iter().all(|&id| {
                let r = c.replica(id).unwrap();
                r.applied() == cm && r.node().membership().voters() == [1, 2, 3]
            })
        }),
        "{}",
        c.describe()
    );
    for id in [2, 3] {
        let got = c
            .replica(id)
            .unwrap()
            .mvcc()
            .get_sync(b"/schedule-b-write", None)
            .unwrap()
            .0;
        assert!(got.is_some(), "replica {id} missing /schedule-b-write");
    }
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P1-2

/// Astra 6.2 R12 P1-2:
/// Checkpoint-free legacy WAL through index `N` with exactly 1 free segment (3 of 4
/// segments full) → founder writes term-start Noop at `N+1` + hard state `commit = N`
/// into that 4th (last free) segment and crashes BEFORE recording `commit = N+1`.
/// On reopen with `[1]`, the WAL seals segment 3 so the new term-start Noop hits
/// `RingFull`. Because WAL replay recorded per-record `wal_spans` instead of collapsing
/// the whole WAL into one span ending at `N+1`, snapshotting at `applied == N` releases
/// every WAL segment `<= N`, frees the ring immediately, persists the new term-start
/// Noop cleanly, and commits new HA writes.
#[test]
fn p1_2_replayed_wal_spans_release_committed_prefix_and_break_ring_full() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut written = 0u64;

    // 1. Write legacy single-node entries until exactly 3 of 4 segments are occupied
    //    (leaving exactly 1 free segment) with zero checkpoints.
    let n;
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let payload = Bytes::from(vec![b'p'; 4096]);
        loop {
            let key = format!("/legacy/{written:04}");
            let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put(
                key,
                payload.clone(),
            )))];
            core.stage(&mut s);
            assert_eq!(core.commit_staged(&mut s), Round::Done);
            written += 1;
            let probe = WalEngine::open(disk.fork(), EngineOptions::default()).unwrap();
            if probe.recovery().segments == 3 {
                n = probe.durable_index();
                break;
            }
            assert!(written < 100, "never reached 3 occupied segments");
        }
    }
    assert!(ck.list().unwrap().is_empty(), "expected zero checkpoints");

    // 2. Simulate founder opening with `[1]` (pre-P1-3 / WAL-only without snapshot),
    //    persisting term-start Noop at `N+1` + hard state `commit = N` into the 4th
    //    (last free) segment, and crashing BEFORE recording `commit = N+1`.
    {
        let (mut w, rec) = WalWriter::open(
            disk.clone(),
            0,
            ChainBreakPolicy::TruncateToPrefix,
            ReplayBase::default(),
        )
        .unwrap();
        assert_eq!(rec.log.last_index(), n);
        assert_eq!(w.wal().recovery().segments, 3);

        let noop = HaEntry::store(1, n + 1, EntryKind::Noop).unwrap();
        let job = PersistJob {
            seq: 1,
            reset: None,
            entries: vec![noop],
            hard_state: HardState {
                term: 1,
                vote: 1,
                commit: n,
                lineage_id: 0,
            },
            watermark: LogMark::at(n + 1, 1),
        };
        w.persist(&job, &mut ck).unwrap();
    }
    // Verify all 4 segments are now occupied and zero checkpoints exist on disk.
    {
        let probe = WalEngine::open(disk.fork(), EngineOptions::default()).unwrap();
        assert_eq!(
            probe.recovery().segments,
            4,
            "all 4 WAL segments should be occupied before reopen"
        );
    }
    assert!(
        ck.list()
            .unwrap()
            .into_iter()
            .all(|i| i == HARD_STATE_INDEX),
        "expected zero snapshots before reopen"
    );

    // 3. Reopen with `[1]` and `checkpoint_every_entries = 0` so ONLY `RingFull` triggers
    //    snapshotting at `applied == N`.
    let mut spec = ClusterSpec::new(&[1], 0x1203);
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

    // Immediately after open: applied == commit == N, while log holds uncommitted N+1.
    {
        let r1 = c.replica(1).unwrap();
        assert_eq!(r1.applied(), n);
        assert_eq!(r1.node().commit(), n);
        assert!(r1.node().log().last_index() > n);
    }

    // Founder must snapshot at N, release WAL records `<= N`, persist the new term-start
    // Noop without wedging on `RingFull`, elect itself leader, and commit new writes!
    assert_eq!(c.wait_leader(5_000), 1);
    assert!(
        c.replica(1).unwrap().stats().snapshots_published >= 1,
        "founder should have published a snapshot at N to release WAL prefix <= N"
    );
    let mut ids: ReqId = 0;
    for i in 0..5 {
        ok_write(&mut c, 1, &format!("/post-unwedge/{i}"), &mut ids);
    }

    // Verify both the legacy keys and new HA keys are intact.
    let r1 = c.replica(1).unwrap();
    for k in [
        "/legacy/0000".to_owned(),
        format!("/legacy/{:04}", written - 1),
        "/post-unwedge/4".to_owned(),
    ] {
        assert!(
            r1.mvcc().get_sync(k.as_bytes(), None).unwrap().0.is_some(),
            "key {k} missing after RingFull recovery"
        );
    }
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P1-3

/// Astra 6.2 R12 P1-3:
/// Legacy WAL-only store (zero checkpoints) → open founder `1` with `[1]` → founder
/// publishes its authoritative HA snapshot `{1}` at `N` BEFORE writing any sidecar →
/// even if founder publishes its first term/vote sidecar and crashes BEFORE any HA WAL
/// write, reopening with `[1, 2, 3]` alongside fresh `{2, 3}` recovers authoritative
/// `{1}` at `commit = N`, preserving every acknowledged legacy key.
#[test]
fn p1_3_wal_only_upgrade_persists_authoritative_snapshot_before_sidecar() {
    let disk = Disk::new(256 << 10, 8);
    let mut ck = SimCkpts::default();
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut slots = vec![
            Slot::new(Proposal::Txn(TxnRequest::put("/legacy/a", "alpha"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/legacy/b", "beta"))),
        ];
        core.stage(&mut slots);
        assert_eq!(core.commit_staged(&mut slots), Round::Done);
    }
    assert!(ck.list().unwrap().is_empty(), "expected WAL-only store");

    // Open founder 1 with `[1]`, persist ONLY the first term/vote sidecar (ZERO HA WAL
    // writes!), then simulate an immediate crash.
    let committed_n;
    {
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 16 << 10;
        cfg.checkpoint_every_entries = 0;
        let (mut r, mut w) = Replica::open(cfg, disk.clone(), &mut ck).unwrap();
        committed_n = r.applied();
        assert!(committed_n >= 2, "expected legacy committed prefix >= 2");
        // Authoritative HA snapshot at `N` MUST ALREADY be durable before any job runs!
        assert!(
            file_is_authoritative(&mut ck, committed_n),
            "upgrade open did not durably persist authoritative snapshot at {committed_n}"
        );
        let raw = ck.read(committed_n, u64::MAX).unwrap();
        let (meta, _, _) = decode_snapshot_meta(&raw).unwrap();
        assert!(meta.authoritative_membership);
        assert_eq!(meta.membership.voters(), &[1][..]);

        // Publish the founder's first term/vote sidecar, then CRASH before any WAL write!
        let ready = r.advance(&mut ck);
        assert!(!ready.persist.is_empty(), "expected term-start persist job");
        w.persist_hard_state(&ready.persist[0], &mut ck).unwrap();
        assert!(w.sidecar().term >= 1);
        assert_eq!(w.sidecar().vote, 1);
        // Crash right here: ZERO HA WAL writes occurred!
    }

    // Reopen node 1 with misconfigured `initial_voters = [1, 2, 3]`: it MUST ignore
    // `initial_voters`, recover authoritative `{1}` at `commit == committed_n`, and
    // preserve every acknowledged legacy key.
    {
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
        cfg.node.boot_nonce = 2;
        cfg.max_entry_bytes = 16 << 10;
        let (r1, _w1) = Replica::open(cfg, disk.fork(), &mut ck).unwrap();
        assert_eq!(
            r1.node().membership().voters(),
            &[1][..],
            "reopen with [1, 2, 3] failed to keep authoritative sole-voter membership"
        );
        assert_eq!(r1.node().commit(), committed_n);
        assert_eq!(r1.applied(), committed_n);
        assert_eq!(
            r1.mvcc()
                .get_sync(b"/legacy/a", None)
                .unwrap()
                .0
                .map(|e| e.value),
            Some(Bytes::from_static(b"alpha"))
        );
        assert_eq!(
            r1.mvcc()
                .get_sync(b"/legacy/b", None)
                .unwrap()
                .0
                .map(|e| e.value),
            Some(Bytes::from_static(b"beta"))
        );
    }

    // Even if fresh nodes 2 & 3 boot with `[1, 2, 3]` while founder 1 stays offline,
    // elect a leader, commit past founder 1's index, compact to a snapshot past founder
    // 1's log tip, and deliver higher-term `Append` + `InstallSnapshot` once founder 1
    // starts (even with `[1, 2, 3]`), founder 1 stays authoritative `{1}` at `commit >= N`
    // and retains every acknowledged legacy key.
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x1204);
    spec.tune = |c| {
        c.checkpoint_every_entries = 0;
        c.log_retain_entries = 0;
    };
    let mut c = Cluster::new(&spec);
    for id in [1, 2, 3] {
        c.crash(id);
    }
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk;
        n1.ckpts = ck;
    }
    for id in [2, 3] {
        let n = c.nodes.get_mut(&id).unwrap();
        n.disk = Disk::new(spec.disk.0, spec.disk.1);
        n.ckpts = SimCkpts::default();
    }
    // Start ONLY fresh `{2, 3}` while founder 1 is offline.
    for id in [2, 3] {
        c.start(id);
    }
    assert!(
        c.run_until(5_000, |c| {
            [2, 3].into_iter().any(|id| {
                c.replica(id)
                    .is_some_and(|r| r.node().is_leader() && r.node().can_propose())
            })
        }),
        "fresh {{2, 3}} never elected a leader\n    {}",
        c.describe()
    );
    let fresh_l = [2, 3]
        .into_iter()
        .find(|&id| c.replica(id).is_some_and(|r| r.node().is_leader()))
        .unwrap();
    let mut ids: ReqId = 0;
    // Commit well past founder 1's index (`committed_n`) and overwrite `/legacy/a` on `{2, 3}`.
    let resp = call(
        &mut c,
        fresh_l,
        Request::Propose(Proposal::Txn(TxnRequest::put("/legacy/a", "clobbered"))),
        &mut ids,
        3_000,
    );
    assert!(resp.is_some(), "fresh leader write failed");
    for i in 0..(committed_n + 6) {
        ok_write(&mut c, fresh_l, &format!("/fresh/{i}"), &mut ids);
    }
    let fresh_commit = c.replica(fresh_l).unwrap().node().commit();
    assert!(fresh_commit > committed_n + 4);
    assert!(
        c.run_until(5_000, |c| c.replica(fresh_l).unwrap().applied()
            >= fresh_commit),
        "{}",
        c.describe()
    );
    // Compact fresh leader past founder 1's log tip so leader MUST send `InstallSnapshot`
    // (not just `Append`) to node 1 once node 1 comes online.
    let snap_idx = checkpoint(&mut c, fresh_l, fresh_commit);
    assert!(snap_idx > committed_n + 4);
    assert!(
        c.replica(fresh_l).unwrap().node().log().first_index() > committed_n + 1,
        "fresh leader did not compact past founder 1's log tip"
    );

    // Now start founder 1 (with `[1, 2, 3]`) and let fresh leader bombard it with
    // higher-term `Append`, `Heartbeat`, and `InstallSnapshot`!
    c.start(1);
    c.run_until(2_000, |_| false);
    let r1 = c.replica(1).unwrap();
    assert_eq!(r1.node().membership().voters(), &[1][..]);
    assert_eq!(r1.stats().snapshots_installed, 0);
    assert!(r1.node().commit() >= committed_n);
    assert_eq!(
        r1.mvcc()
            .get_sync(b"/legacy/a", None)
            .unwrap()
            .0
            .map(|e| e.value),
        Some(Bytes::from_static(b"alpha")),
        "fresh {{2, 3}} overwrote acknowledged legacy key on node 1!"
    );
    assert_eq!(
        r1.mvcc()
            .get_sync(b"/legacy/b", None)
            .unwrap()
            .0
            .map(|e| e.value),
        Some(Bytes::from_static(b"beta"))
    );
}

// ---------------------------------------------------------------------- P1-4

/// Astra 6.2 R12 P1-4:
/// Calling `RaftNode::append` directly on a leader MUST enforce both Raft §4.1
/// preconditions at the consensus core boundary:
/// 1. Reject `"RC"` entries before the leader commits an entry in its current term;
/// 2. Reject a second `"RC"` entry while an earlier `"RC"` entry is uncommitted (so two
///    consecutive uncommitted removals can never activate `{1}`);
/// 3. Reject non-single-step membership transitions.
#[test]
fn p1_4_raft_node_append_enforces_single_pending_conf_and_current_term_commit() {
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

    // Elect 1 in `{1, 2, 3}` in term 1.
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
    assert_eq!(leader.commit(), 0);

    // 1. Before current-term Noop commits: `RaftNode::append` MUST reject `"RC"`.
    let m_no_2 = m0.apply(ConfChange::RemoveMember(2)).unwrap();
    let (t, idx) = leader.next_entry_pos();
    assert!(
        leader
            .append(HaEntry::conf(t, idx, ConfChange::RemoveMember(2), &m_no_2))
            .is_err(),
        "RaftNode::append allowed conf change before current-term commit"
    );
    assert_eq!(leader.membership().voters(), &[1, 2, 3][..]);

    // Commit term-start Noop (index 1) via ack from 2, then isolate 1 (no further acks).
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

    // 2. Append first removal `RemoveMember(2)` -> activates `{1, 3}` (uncommitted).
    let (t, idx) = leader.next_entry_pos();
    let rm2_idx = leader
        .append(HaEntry::conf(t, idx, ConfChange::RemoveMember(2), &m_no_2))
        .unwrap();
    assert_eq!(leader.membership().voters(), &[1, 3][..]);
    assert!(leader.commit() < rm2_idx);

    // Second uncommitted removal `RemoveMember(3)` MUST be rejected by `RaftNode::append`,
    // and `{1}` MUST NEVER be activated while `RemoveMember(2)` is uncommitted!
    let m_only_1 = m_no_2.apply(ConfChange::RemoveMember(3)).unwrap();
    let (t, idx) = leader.next_entry_pos();
    assert!(
        leader
            .append(HaEntry::conf(
                t,
                idx,
                ConfChange::RemoveMember(3),
                &m_only_1,
            ))
            .is_err(),
        "RaftNode::append allowed second uncommitted conf change"
    );
    assert_eq!(
        leader.membership().voters(),
        &[1, 3][..],
        "rejected second conf change mutated active membership"
    );
    assert_eq!(leader.log().last_index(), rm2_idx);

    // 3. Once `RemoveMember(2)` commits, a multi-step jump masquerading as a single
    //    `AddLearner(4)` (simultaneously dropping 3) MUST still be rejected.
    let (_, jobs) = leader.take_ready();
    for j in jobs {
        leader.on_persisted(j.seq, j.last());
    }
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 3,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: false,
            index: rm2_idx,
            hint: 0,
        },
    });
    assert_eq!(leader.commit(), rm2_idx);
    let bogus = Membership::with_voters(&[1])
        .apply(ConfChange::AddLearner(4))
        .unwrap();
    assert!(bogus.reflects(ConfChange::AddLearner(4)));
    let (t, idx) = leader.next_entry_pos();
    assert!(
        leader
            .append(HaEntry::conf(t, idx, ConfChange::AddLearner(4), &bogus))
            .is_err(),
        "RaftNode::append accepted non-single-step membership transition"
    );
    assert_eq!(leader.membership().voters(), &[1, 3][..]);
}

// ---------------------------------------------------------------------- P2-5

/// Helper: build a legacy `RaftCore` WAL spanning 3 segments (slots 0, 1, 2), optionally
/// checkpointed with a raw `RKCK`, and corrupt slot 1's header so slot 2 is a genuine
/// orphan segment after a chain break.
fn build_legacy_store_with_orphan_segment(with_rkck: bool) -> (Disk, SimCkpts) {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let rcfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };

    // Segment 0: write `/k1` and optionally publish raw `RKCK` checkpoint at index 1.
    {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put("/k1", "v1")))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
        if with_rkck {
            let job = core.begin_checkpoint();
            let CheckpointRun::Published(done) = job.run(&mut ck).unwrap() else {
                panic!("checkpoint superseded");
            };
            core.finish_checkpoint(done).unwrap();
        }
    }
    // Segment 1 (seal-on-open activates a new slot): write `/k2`.
    {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put("/k2", "v2")))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
    }
    // Segment 2 (seal-on-open activates a third slot): write `/k3`.
    {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put("/k3", "v3")))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
    }
    // Corrupt slot 1's segment header so slot 2 becomes an orphan segment after a chain
    // break that `WalEngine::open(..., TruncateToPrefix)` would scrub.
    {
        let mut st = disk.store();
        st.image_mut(1).unwrap()[0] ^= 0xff;
    }

    // Positive control: prove that opening a fork directly with `TruncateToPrefix` DOES
    // detect the chain break and scrub/mutate the WAL bytes.
    let control = disk.fork();
    let before_ctrl = control.store().images().to_vec();
    let eng = WalEngine::open(
        control.clone(),
        EngineOptions {
            chain_break: ChainBreakPolicy::TruncateToPrefix,
            compacted_index: 0,
        },
    )
    .unwrap();
    assert!(eng.recovery().chain_break());
    assert_ne!(
        control.store().images(),
        before_ctrl.as_slice(),
        "positive control: TruncateToPrefix should have scrubbed the orphan segment"
    );

    (disk, ck)
}

/// Astra 6.2 R12 P2-5:
/// Attempting to open a raw `RKCK` single-node checkpoint (OR a WAL-only pre-HA store)
/// containing an orphan segment after a chain break with invalid `initial_voters = [1, 2, 3]`
/// MUST fail closed with `ErrorKind::InvalidConfig` BEFORE opening `WalWriter`, leaving
/// every WAL segment on disk byte-for-byte untouched (zero writes).
#[test]
fn p2_5_rejected_raw_rkck_and_wal_only_upgrade_leave_wal_bytes_untouched() {
    for (label, with_rkck) in [("raw RKCK checkpoint", true), ("WAL-only pre-HA", false)] {
        let (disk, mut ck) = build_legacy_store_with_orphan_segment(with_rkck);
        let before_images = disk.store().images().to_vec();
        let before_writes = disk.store().writes();

        let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 8 << 10;
        assert_eq!(cfg.chain_break, ChainBreakPolicy::TruncateToPrefix);

        let err = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidConfig,
            "{label}: expected InvalidConfig on rejected open"
        );
        assert_eq!(
            disk.store().writes(),
            before_writes,
            "{label}: rejected open wrote to the WAL!"
        );
        assert_eq!(
            disk.store().images(),
            before_images.as_slice(),
            "{label}: rejected open mutated WAL bytes on disk!"
        );
        assert!(
            ck.read(HARD_STATE_INDEX, 64).is_err(),
            "{label}: rejected open wrote a hard-state sidecar!"
        );
    }
}

// ---------------------------------------------------------------------- P2-6

/// Astra 6.2 R12 P2-6:
/// Reopening a valid 3-voter authoritative HA snapshot with 65 distinct unused
/// `initial_voters` MUST succeed and recover the authoritative 3-voter membership
/// (ignoring `initial_voters`), while opening a fresh empty store with 65 distinct
/// `initial_voters` still fails closed with `ErrorKind::InvalidConfig`.
#[test]
fn p2_6_max_members_enforced_only_when_initial_voters_consumed() {
    assert_eq!(MAX_MEMBERS, 64);
    let sixty_five: Vec<u64> = (1..=65).collect();

    // 1. Fresh empty store with 65 distinct `initial_voters` MUST fail closed before
    //    touching disk or snapshots.
    {
        let disk = Disk::new(64 << 10, 4);
        let mut ck = SimCkpts::default();
        let before_writes = disk.store().writes();
        let mut cfg = HaConfig::new(CLUSTER, 1, &sixty_five);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 8 << 10;
        let err = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(disk.store().writes(), before_writes);
        assert!(ck.list().unwrap().is_empty());
    }

    // 2. Valid 3-voter cluster publishes an authoritative HA snapshot on node 1.
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x1206);
    spec.tune = |c| c.checkpoint_every_entries = 0;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let l = c.wait_leader(5_000);
    ok_write(&mut c, l, "/auth-3-voter", &mut ids);
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    let applied = c.replica(1).unwrap().applied();
    let snap_idx = checkpoint(&mut c, 1, applied);
    assert!(file_is_authoritative(
        &mut c.nodes.get_mut(&1).unwrap().ckpts,
        snap_idx
    ));

    // Reopen node 1 with 65 distinct unused `initial_voters`: MUST succeed with the
    // authoritative `{1, 2, 3}` membership!
    c.crash(1);
    let n1 = c.nodes.get_mut(&1).unwrap();
    let mut reopen_cfg = n1.cfg.clone();
    reopen_cfg.initial_voters = sixty_five;
    let (r1, _w1) = Replica::open(reopen_cfg, n1.disk.fork(), &mut n1.ckpts).unwrap();
    assert_eq!(r1.node().membership().voters(), &[1, 2, 3][..]);
    assert_eq!(r1.applied(), snap_idx);
    assert!(
        r1.mvcc()
            .get_sync(b"/auth-3-voter", None)
            .unwrap()
            .0
            .is_some()
    );
}
