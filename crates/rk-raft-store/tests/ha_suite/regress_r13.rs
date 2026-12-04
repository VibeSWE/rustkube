//! Regression tests for Astra 6.2 R13 findings (4 P1 + 2 P2):
//!
//! * `P1-1`: single-node upgrade recovery tracks committed `"RC"` membership entries
//!   through the target commit index so learners and promotions survive upgrade snapshot
//!   publication and log compaction;
//! * `P1-2`: a persisted nonzero hard-state sidecar written before the first HA WAL write
//!   never bypasses the singleton bootstrap guard over un-upgraded legacy WAL entries;
//! * `P1-3`: an existing authoritative snapshot at `N` carrying a stale coarse
//!   `wal_floor == 0` on a full WAL ring with uncommitted `N+1` raises its durable floor
//!   on recovery, frees recyclable segments, and commits new writes;
//! * `P1-4`: an upgraded founder (upgrade lineage) ignores a fresh `[1, 2, 3]` quorum's
//!   (fresh lineage) `RequestVote`, `AppendEntries`, `Heartbeat`, and `InstallSnapshot`
//!   (never stepping down, adopting a foreign term, or losing acknowledged data), while
//!   still allowing normal `{1} -> AddLearner(2) -> Promote(2)` growth and uncommitted
//!   `{1, 2} -> {1}` shrink rollback (since R14 the fence is the cluster lineage, see
//!   `regress_r14`);
//! * `P2-5`: a damaged legacy WAL whose first frame is corrupt while a later segment is
//!   intact (empty surviving prefix, orphan segment) never qualifies as a fresh empty
//!   store and rejects `[1, 2, 3]` without scrubbing disk;
//! * `P2-6`: `validate_wal_limits` runs against WAL geometry BEFORE destructive
//!   `WalWriter::open` / orphan scrubbing, leaving disk bytes 100% untouched on
//!   `InvalidConfig`.

use bytes::Bytes;
use rk_raft_store::ha::lineage;
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody, SnapshotChunk};
use rk_raft_store::ha::node::{
    HardState, LogMark, NodeConfig, NodeState, PersistJob, RaftNode, Role,
};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, ReplayBase, WalWriter};
use rk_raft_store::ha::replica::ReqId;
use rk_raft_store::ha::snapshot::{decode_snapshot_meta, rewrite_local_meta, wire_blob};
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica, Request};
use rk_raft_store::{
    CheckpointRun, CheckpointStore, EntryKind, ErrorKind, Proposal, RaftConfig, RaftCore, Round,
    Slot,
};
use rk_store_api::TxnRequest;
use rk_wal::{BlockStore, ChainBreakPolicy, EngineOptions, WalEngine};

use crate::regress_r5::file_is_authoritative;
use crate::regress_r7::{checkpoint, join_and_promote, no_violations, ok_write};
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

// ---------------------------------------------------------------------- P1-1

/// Build a raw `"RKCK"` checkpoint at index 1 followed by committed HA WAL entries
/// (including `AddLearner(2)` and optionally `PromoteLearner(2)`) with NO HA snapshot
/// published (simulating either a crash before HA snapshot or fallback to a retained raw
/// `"RKCK"` checkpoint).
fn build_rkck_with_committed_conf_changes(promote_two: bool) -> (Disk, SimCkpts, u64) {
    let disk = Disk::new(256 << 10, 8);
    let mut ck = SimCkpts::default();
    let rcfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };
    let ckpt_idx;
    {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put(
            "/legacy/seed",
            "v0",
        )))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
        let job = core.begin_checkpoint();
        let CheckpointRun::Published(done) = job.run(&mut ck).unwrap() else {
            panic!("raw RKCK checkpoint superseded");
        };
        ckpt_idx = core.applied_index();
        core.finish_checkpoint(done).unwrap();
    }
    assert!(
        ck.read(ckpt_idx, u64::MAX).unwrap().starts_with(b"RKCK"),
        "expected raw RKCK checkpoint"
    );

    // Write committed HA WAL entries above the raw RKCK checkpoint without publishing
    // any HA snapshot.
    let commit_target;
    {
        let (mut w, rec) = WalWriter::open(
            disk.clone(),
            ckpt_idx,
            ChainBreakPolicy::TruncateToPrefix,
            ReplayBase {
                at: (ckpt_idx, 1),
                ..ReplayBase::default()
            },
        )
        .unwrap();
        assert_eq!(rec.log.last_index(), ckpt_idx);

        let m_add = Membership::with_voters(&[1])
            .apply(ConfChange::AddLearner(2))
            .unwrap();
        let mut entries = vec![
            HaEntry::store(2, ckpt_idx + 1, EntryKind::Noop).unwrap(),
            HaEntry::conf(2, ckpt_idx + 2, ConfChange::AddLearner(2), &m_add),
        ];
        if promote_two {
            let m_prom = m_add.apply(ConfChange::PromoteLearner(2)).unwrap();
            entries.push(HaEntry::conf(
                2,
                ckpt_idx + 3,
                ConfChange::PromoteLearner(2),
                &m_prom,
            ));
        }
        commit_target = entries.last().unwrap().index;
        let job = PersistJob {
            seq: 1,
            reset: None,
            entries,
            hard_state: HardState {
                term: 2,
                vote: 1,
                commit: commit_target,
                lineage_id: 0,
            },
            watermark: LogMark::at(commit_target, 2),
        };
        w.persist(&job, &mut ck).unwrap();
    }
    // Only the raw RKCK checkpoint (+ sidecar) exists on disk — zero HA snapshots.
    assert!(
        ck.list()
            .unwrap()
            .into_iter()
            .filter(|&i| i != HARD_STATE_INDEX)
            .collect::<Vec<_>>()
            == vec![ckpt_idx]
    );
    (disk, ck, commit_target)
}

/// Astra 6.2 R13 P1-1:
/// Reopening a raw `RKCK` checkpoint whose WAL holds committed `"RC"` membership entries
/// (`AddLearner(2)`, and separately `AddLearner(2)` + `PromoteLearner(2)`) with `[1]`
/// MUST preserve the committed membership in both the live replica and the published
/// authoritative upgrade snapshot (never resetting to `{1}` and compacting away the `"RC"`
/// entry).
#[test]
fn p1_1_upgrade_recovery_preserves_committed_learner_and_promotion() {
    for (label, promote_two, exp_voters, exp_learners) in [
        (
            "raw RKCK + committed AddLearner(2)",
            false,
            &[1u64][..],
            &[2u64][..],
        ),
        (
            "raw RKCK + committed AddLearner(2) + PromoteLearner(2)",
            true,
            &[1u64, 2][..],
            &[][..],
        ),
    ] {
        let (disk, mut ck, commit_target) = build_rkck_with_committed_conf_changes(promote_two);

        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 16 << 10;
        cfg.checkpoint_every_entries = 0;

        let (r1, _w1) = Replica::open(cfg.clone(), disk.fork(), &mut ck).unwrap();
        assert_eq!(r1.applied(), commit_target, "{label}: applied index");
        assert_eq!(
            r1.node().membership().voters(),
            exp_voters,
            "{label}: live voters lost committed membership change"
        );
        assert_eq!(
            r1.node().membership().learners(),
            exp_learners,
            "{label}: live learners lost committed membership change"
        );

        // Published authoritative upgrade snapshot on disk must carry the exact committed
        // membership too (so a subsequent restart preserves it after log compaction).
        assert!(
            file_is_authoritative(&mut ck, commit_target),
            "{label}: authoritative upgrade snapshot not published at {commit_target}"
        );
        let raw = ck.read(commit_target, u64::MAX).unwrap();
        let (meta, _, _) = decode_snapshot_meta(&raw).unwrap();
        assert!(meta.authoritative_membership);
        assert_eq!(meta.membership.voters(), exp_voters, "{label}: snap voters");
        assert_eq!(
            meta.membership.learners(),
            exp_learners,
            "{label}: snap learners"
        );
        assert_eq!(
            r1.mvcc()
                .get_sync(b"/legacy/seed", None)
                .unwrap()
                .0
                .map(|e| e.value),
            Some(Bytes::from_static(b"v0"))
        );

        // Reopen again from the authoritative snapshot: membership and legacy data hold.
        drop((r1, _w1));
        cfg.node.boot_nonce = 2;
        let (r2, _w2) = Replica::open(cfg, disk, &mut ck).unwrap();
        assert_eq!(r2.node().membership().voters(), exp_voters);
        assert_eq!(r2.node().membership().learners(), exp_learners);
        assert_eq!(r2.applied(), commit_target);
        assert_eq!(
            r2.mvcc()
                .get_sync(b"/legacy/seed", None)
                .unwrap()
                .0
                .map(|e| e.value),
            Some(Bytes::from_static(b"v0"))
        );
    }
}

// ---------------------------------------------------------------------- P1-2

/// Astra 6.2 R13 P1-2:
/// Legacy WAL entries through `N`, zero checkpoints, AND a persisted nonzero hard-state
/// sidecar written before any HA WAL record:
/// 1. Reopening with `[1, 2, 3]` MUST reject with `ErrorKind::InvalidConfig` BEFORE
///    mutating WAL bytes or checkpoints (never bypassing the singleton guard);
/// 2. Reopening with `[1]` MUST recover the entire legacy prefix `1..=N` as committed,
///    publish the authoritative `{1}` snapshot at `N`, and preserve every legacy key.
#[test]
fn p1_2_nonzero_sidecar_cannot_bypass_singleton_guard_over_legacy_wal() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let n;
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![
            Slot::new(Proposal::Txn(TxnRequest::put("/legacy/k1", "one"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/legacy/k2", "two"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/legacy/k3", "three"))),
        ];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
        n = core.applied_index();
    }
    assert!(ck.list().unwrap().is_empty(), "expected zero checkpoints");

    // Persist a nonzero hard-state sidecar BEFORE any HA WAL write occurs (e.g. a
    // founder's first term/vote persisted before the WAL write or snapshot completed).
    {
        let (mut w, _) = WalWriter::open(
            disk.fork(),
            0,
            ChainBreakPolicy::TruncateToPrefix,
            ReplayBase::default(),
        )
        .unwrap();
        let job = PersistJob {
            seq: 1,
            reset: None,
            entries: Vec::new(),
            hard_state: HardState {
                term: 1,
                vote: 1,
                commit: 0,
                lineage_id: 0,
            },
            watermark: LogMark::default(),
        };
        w.persist_hard_state(&job, &mut ck).unwrap();
    }
    assert_eq!(ck.list().unwrap(), vec![HARD_STATE_INDEX]);

    // 1. Reopen with `[1, 2, 3]`: MUST fail closed with `InvalidConfig` and zero WAL writes.
    let before_images = disk.store().images().to_vec();
    let before_writes = disk.store().writes();
    {
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 8 << 10;
        let err = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidConfig);
        assert_eq!(disk.store().writes(), before_writes);
        assert_eq!(disk.store().images(), before_images.as_slice());
        assert_eq!(ck.list().unwrap(), vec![HARD_STATE_INDEX]);
    }

    // 2. Reopen with `[1]`: MUST upgrade cleanly, committing all legacy writes through `N`.
    {
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 2;
        cfg.max_entry_bytes = 8 << 10;
        let (r1, _w1) = Replica::open(cfg, disk, &mut ck).unwrap();
        assert_eq!(r1.node().membership().voters(), &[1][..]);
        assert_eq!(r1.node().commit(), n);
        assert_eq!(r1.applied(), n);
        assert!(file_is_authoritative(&mut ck, n));
        for (k, v) in [
            (&b"/legacy/k1"[..], &b"one"[..]),
            (&b"/legacy/k2"[..], &b"two"[..]),
            (&b"/legacy/k3"[..], &b"three"[..]),
        ] {
            assert_eq!(
                r1.mvcc().get_sync(k, None).unwrap().0.map(|e| e.value),
                Some(Bytes::copy_from_slice(v))
            );
        }
    }
}

// ---------------------------------------------------------------------- P1-3

/// Astra 6.2 R13 P1-3:
/// Full-ring WAL (4/4 segments occupied) with committed entries `1..=N`, durable
/// uncommitted entry `N+1` (`HardState.commit == N`), AND an existing authoritative
/// snapshot at `N` carrying a stale coarse `wal_floor == 0`.
/// On reopen, recovery MUST prove the strictly higher WAL floor covering `<= N`, durably
/// republish snapshot `N` with the raised floor, free recyclable segments, append the
/// sole voter's term-start entry without wedging on `RingFull`, and commit new writes.
#[test]
fn p1_3_existing_snapshot_with_stale_zero_floor_raises_floor_and_unwedges_full_ring() {
    let disk = Disk::new(64 << 10, 4);
    let ck = SimCkpts::default();
    let mut written = 0u64;

    // 1. Populate 3 of 4 WAL segments on a 1-node HA cluster, then snapshot at `N`.
    let mut spec = ClusterSpec::new(&[1], 0x1303);
    spec.disk = (64 << 10, 4);
    spec.tune = |c| {
        c.checkpoint_every_entries = 0;
        c.max_entry_bytes = 8 << 10;
    };
    let mut c = Cluster::new(&spec);
    c.crash(1);
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk.clone();
        n1.ckpts = ck;
    }
    c.start(1);
    assert_eq!(c.wait_leader(5_000), 1);

    let mut ids: ReqId = 0;
    let payload = Bytes::from(vec![b'q'; 4096]);
    loop {
        let key = format!("/base/{written:04}");
        let resp = call(
            &mut c,
            1,
            Request::Propose(Proposal::Txn(TxnRequest::put(key, payload.clone()))),
            &mut ids,
            3_000,
        );
        assert!(resp.is_some());
        written += 1;
        let probe = WalEngine::open(
            c.nodes.get(&1).unwrap().disk.fork(),
            EngineOptions::default(),
        )
        .unwrap();
        if probe.recovery().segments == 3 {
            break;
        }
        assert!(written < 100, "never reached 3 occupied segments");
    }
    let n = c.replica(1).unwrap().applied();
    let snap_idx = checkpoint(&mut c, 1, n);
    assert_eq!(snap_idx, n);
    c.crash(1);

    let (disk, mut ck) = {
        let n1 = c.nodes.get_mut(&1).unwrap();
        (n1.disk.fork(), core::mem::take(&mut n1.ckpts))
    };

    // 2. Rewrite the existing authoritative snapshot at `N` so its stored `wal_floor == 0`
    //    (stale coarse floor), and write durable uncommitted `N+1` + `commit = N` into
    //    the 4th (last free) segment so the entire 4-segment ring is full.
    {
        let raw = ck.read(n, u64::MAX).unwrap();
        let (meta, _, _) = decode_snapshot_meta(&raw).unwrap();
        assert!(meta.authoritative_membership);
        assert!(meta.wal_floor > 0);
        let stale = rewrite_local_meta(&raw, 0, false, meta.min_replay_lsn).unwrap();
        ck.publish(n, &stale).unwrap();
        let (stale_meta, _, _) = decode_snapshot_meta(&ck.read(n, u64::MAX).unwrap()).unwrap();
        assert_eq!(stale_meta.wal_floor, 0);
    }
    let snap_term = decode_snapshot_meta(&ck.read(n, u64::MAX).unwrap())
        .unwrap()
        .0
        .term;
    {
        let (mut w, rec) = WalWriter::open(
            disk.clone(),
            0,
            ChainBreakPolicy::TruncateToPrefix,
            ReplayBase {
                at: (n, snap_term),
                ..ReplayBase::default()
            },
        )
        .unwrap();
        assert_eq!(w.wal().recovery().segments, 3);
        let cur_term = rec.hard_state.term.max(snap_term);
        let noop = HaEntry::store(cur_term, n + 1, EntryKind::Noop).unwrap();
        let job = PersistJob {
            seq: 1,
            reset: None,
            entries: vec![noop],
            hard_state: HardState {
                term: cur_term,
                vote: 1,
                commit: n,
                lineage_id: 0,
            },
            watermark: LogMark::at(n + 1, cur_term),
        };
        w.persist(&job, &mut ck).unwrap();
    }
    {
        let probe = WalEngine::open(disk.fork(), EngineOptions::default()).unwrap();
        assert_eq!(
            probe.recovery().segments,
            4,
            "all 4 segments must be occupied before reopen"
        );
    }

    // 3. Reopen: recovery MUST raise the stale `wal_floor == 0` on snapshot `N`, advance
    //    the WAL floor, persist the new term-start entry without wedging on `RingFull`,
    //    elect founder 1, and commit new writes!
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        n1.disk = disk;
        n1.ckpts = ck;
    }
    c.start(1);
    {
        let n1 = c.nodes.get_mut(&1).unwrap();
        let raw = n1.ckpts.read(n, u64::MAX).unwrap();
        let (meta, _, _) = decode_snapshot_meta(&raw).unwrap();
        assert!(
            meta.wal_floor > 0,
            "recovery failed to durably raise stale wal_floor == 0 on snapshot {n}"
        );
    }
    assert_eq!(c.wait_leader(5_000), 1);
    for i in 0..6 {
        ok_write(&mut c, 1, &format!("/after-floor-raise/{i}"), &mut ids);
    }
    let r1 = c.replica(1).unwrap();
    for k in [
        "/base/0000".to_owned(),
        format!("/base/{:04}", written - 1),
        "/after-floor-raise/5".to_owned(),
    ] {
        assert!(
            r1.mvcc().get_sync(k.as_bytes(), None).unwrap().0.is_some(),
            "missing key {k}"
        );
    }
    c.flush_history();
    no_violations(&c);
}

// ---------------------------------------------------------------------- P1-4

/// Astra 6.2 R13 P1-4:
/// 1. Founder 1 upgrades with `[1]` (authoritative `{1}` snapshot) and goes offline while
///    fresh nodes `{2, 3}` (bootstrapped with `[1, 2, 3]` and same `cluster_id`) elect a
///    leader, commit past founder 1's index, compact to a snapshot past founder 1's log
///    tip, and send higher-term `RequestVote`, `AppendEntries`, `Heartbeat`, and
///    `InstallSnapshot` to founder 1 -> founder 1 ignores all foreign leadership/election
///    traffic, retains `{1}`, never adopts the foreign term, never installs the foreign
///    snapshot, and keeps every legacy key intact;
/// 2. Normal 1-node growth `{1} -> AddLearner(2) -> PromoteLearner(2)` still works;
/// 3. Uncommitted multi-node shrink `{1, 2} -> {1}` still rolls back cleanly on a
///    higher-term leader overwrite from node 2.
#[test]
fn p1_4_sole_committed_voter_rejects_foreign_quorum_and_allows_growth_and_shrink_rollback() {
    // Part 1: Conflicting bootstrap with same cluster_id — fresh `{2, 3}` commit & compact
    // past founder 1's log tip and deliver higher-term `Append` + `InstallSnapshot`.
    let disk1 = Disk::new(256 << 10, 8);
    let mut ck1 = SimCkpts::default();
    let legacy_n;
    {
        let rcfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (mut core, _) = RaftCore::open(disk1.clone(), &mut ck1, rcfg).unwrap();
        let mut s = vec![
            Slot::new(Proposal::Txn(TxnRequest::put("/founder/a", "keep-a"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/founder/b", "keep-b"))),
        ];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
        legacy_n = core.applied_index();
    }
    // Upgrade founder 1 with `[1]`, persisting its authoritative `{1}` snapshot.
    let founder_term;
    {
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 16 << 10;
        cfg.checkpoint_every_entries = 0;
        let (mut r1, mut w1) = Replica::open(cfg, disk1.clone(), &mut ck1).unwrap();
        assert!(file_is_authoritative(&mut ck1, legacy_n));
        let ready = r1.advance(&mut ck1);
        for j in &ready.persist {
            let done = w1.persist(j, &mut ck1).unwrap();
            r1.on_persisted(done);
        }
        let _ = r1.advance(&mut ck1);
        founder_term = r1.node().term();
        assert_eq!(
            r1.node().lineage_id(),
            lineage::upgrade(CLUSTER, 1, legacy_n),
            "upgraded founder carries the upgrade lineage"
        );
    }

    // Fresh `{2, 3}` boot with `[1, 2, 3]` (founder 1 stays offline), elect leader,
    // commit past `legacy_n`, and publish + compact to a snapshot past founder 1's tip.
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x1304);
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
        n1.disk = disk1;
        n1.ckpts = ck1;
    }
    for id in [2, 3] {
        let n = c.nodes.get_mut(&id).unwrap();
        n.disk = Disk::new(spec.disk.0, spec.disk.1);
        n.ckpts = SimCkpts::default();
        c.start(id);
    }
    assert!(
        c.run_until(5_000, |c| {
            [2, 3].into_iter().any(|id| {
                c.replica(id)
                    .is_some_and(|r| r.node().is_leader() && r.node().can_propose())
            })
        }),
        "fresh {{2, 3}} failed to elect\n    {}",
        c.describe()
    );
    let fresh_l = [2, 3]
        .into_iter()
        .find(|&id| c.replica(id).is_some_and(|r| r.node().is_leader()))
        .unwrap();
    let mut ids: ReqId = 0;
    for i in 0..(legacy_n + 8) {
        ok_write(&mut c, fresh_l, &format!("/fresh/k/{i}"), &mut ids);
    }
    let fresh_commit = c.replica(fresh_l).unwrap().node().commit();
    assert!(
        c.run_until(5_000, |c| c.replica(fresh_l).unwrap().applied()
            >= fresh_commit),
        "{}",
        c.describe()
    );
    let fresh_snap_idx = checkpoint(&mut c, fresh_l, fresh_commit);
    let fresh_snap_blob = wire_blob(c.replica(fresh_l).unwrap().latest_snapshot().unwrap())
        .unwrap_or_else(|_| {
            c.replica(fresh_l)
                .unwrap()
                .latest_snapshot()
                .unwrap()
                .clone()
        });
    assert!(fresh_snap_idx > legacy_n + 5);

    // Bring founder 1 online and ALSO directly deliver higher-term Vote, Append,
    // Heartbeat, and full InstallSnapshot chunk from `fresh_l` to founder 1.
    c.start(1);
    let r1_term_before = c.replica(1).unwrap().node().term();
    let foreign_term = r1_term_before + 10;
    let fresh_lineage = c.replica(fresh_l).unwrap().node().lineage_id();
    assert_eq!(fresh_lineage, lineage::fresh(CLUSTER, &[1, 2, 3]));
    assert_ne!(fresh_lineage, c.replica(1).unwrap().node().lineage_id());
    {
        let r1 = c.replica_mut(1).unwrap();
        r1.step(Message {
            cluster_id: CLUSTER,
            from: fresh_l,
            to: 1,
            term: foreign_term,
            lineage_id: fresh_lineage,
            body: MsgBody::Vote {
                pre: false,
                force: true,
                last_index: fresh_snap_idx,
                last_term: foreign_term,
            },
        });
        r1.step(Message {
            cluster_id: CLUSTER,
            from: fresh_l,
            to: 1,
            term: foreign_term,
            lineage_id: fresh_lineage,
            body: MsgBody::Heartbeat {
                commit: fresh_snap_idx,
                ctx: 1,
            },
        });
        r1.step(Message {
            cluster_id: CLUSTER,
            from: fresh_l,
            to: 1,
            term: foreign_term,
            lineage_id: fresh_lineage,
            body: MsgBody::Snapshot(SnapshotChunk {
                index: fresh_snap_blob.index,
                term: fresh_snap_blob.term,
                total_len: fresh_snap_blob.bytes.len() as u64,
                total_crc: fresh_snap_blob.crc,
                offset: 0,
                data: fresh_snap_blob.bytes.clone(),
            }),
        });
    }
    c.run_until(2_000, |_| false);
    let r1 = c.replica(1).unwrap();
    assert_eq!(r1.node().membership().voters(), &[1][..]);
    assert_eq!(r1.stats().snapshots_installed, 0);
    assert!(
        r1.stats().node.foreign_lineage >= 3,
        "foreign traffic not fenced"
    );
    assert!(
        r1.node().term() < foreign_term,
        "sole committed voter adopted foreign term {} (founder_term={founder_term})",
        r1.node().term()
    );
    assert_eq!(
        r1.mvcc()
            .get_sync(b"/founder/a", None)
            .unwrap()
            .0
            .map(|e| e.value),
        Some(Bytes::from_static(b"keep-a"))
    );
    assert_eq!(
        r1.mvcc()
            .get_sync(b"/founder/b", None)
            .unwrap()
            .0
            .map(|e| e.value),
        Some(Bytes::from_static(b"keep-b"))
    );
    assert!(
        r1.mvcc().get_sync(b"/fresh/k/0", None).unwrap().0.is_none(),
        "foreign cluster key leaked onto founder 1"
    );

    // Part 2: Normal 1-node growth `{1} -> AddLearner(2) -> PromoteLearner(2)` still works.
    let mut gspec = ClusterSpec::new(&[1], 0x1305);
    gspec.joiners = vec![2];
    gspec.tune = |c| c.checkpoint_every_entries = 0;
    let mut gc = Cluster::new(&gspec);
    let mut gids: ReqId = 0;
    assert_eq!(gc.wait_leader(5_000), 1);
    ok_write(&mut gc, 1, "/grow/1", &mut gids);
    join_and_promote(&mut gc, 1, 2, &mut gids);
    ok_write(&mut gc, 1, "/grow/2", &mut gids);
    assert!(gc.run_until(5_000, Cluster::converged), "{}", gc.describe());
    assert_eq!(
        gc.replica(1).unwrap().node().membership().voters(),
        &[1, 2][..]
    );
    assert_eq!(
        gc.replica(2).unwrap().node().membership().voters(),
        &[1, 2][..]
    );
    gc.flush_history();
    no_violations(&gc);

    // Part 3: Uncommitted shrink `{1, 2} -> {1}` still rolls back on higher-term Append.
    let mut ncfg = NodeConfig::new(CLUSTER, 1);
    ncfg.pre_vote = false;
    let m12 = Membership::with_voters(&[1, 2]);
    let mut leader = RaftNode::new(
        ncfg,
        NodeState {
            log: RaftLog::new(0, 0),
            membership: m12.clone(),
            ..NodeState::default()
        },
    );
    for _ in 0..30 {
        leader.tick();
        if leader.role() == Role::Candidate {
            break;
        }
    }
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
    let term1 = leader.term();
    let (_, jobs) = leader.take_ready();
    for j in jobs {
        leader.on_persisted(j.seq, j.last());
    }
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term: term1,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: false,
            index: 1,
            hint: 0,
        },
    });
    assert_eq!(leader.commit(), 1);
    // Append uncommitted `RemoveMember(2)` -> active `{1}`, committed still `{1, 2}`.
    let m1 = m12.apply(ConfChange::RemoveMember(2)).unwrap();
    let (t, idx) = leader.next_entry_pos();
    let rm_idx = leader
        .append(HaEntry::conf(t, idx, ConfChange::RemoveMember(2), &m1))
        .unwrap();
    assert_eq!(leader.membership().voters(), &[1][..]);
    assert!(leader.commit() < rm_idx);
    // Higher-term Append from voter 2 overwrites uncommitted `RemoveMember(2)` and restores `{1, 2}`.
    leader.step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term: term1 + 1,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: 1,
            prev_term: term1,
            commit: 2,
            entries: vec![HaEntry::store(term1 + 1, 2, EntryKind::Noop).unwrap()],
        },
    });
    assert_eq!(leader.role(), Role::Follower);
    assert_eq!(leader.term(), term1 + 1);
    assert_eq!(leader.membership().voters(), &[1, 2][..]);
}

// ---------------------------------------------------------------------- P2-5

/// Astra 6.2 R13 P2-5:
/// Legacy WAL spanning 2 segments with zero checkpoints and zero sidecar, where the first
/// frame of segment 0 is corrupted while segment 1 is intact: `TruncateToPrefix` recovers
/// 0 records and marks segment 1 orphaned. Reopening with `[1, 2, 3]` MUST reject with
/// `ErrorKind::InvalidConfig` BEFORE scrubbing disk (leaving every byte untouched).
#[test]
fn p2_5_damaged_legacy_wal_with_empty_prefix_rejected_without_scrubbing() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let rcfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };
    // Segment 0: write `/k1`.
    {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put("/k1", "v1")))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
    }
    // Segment 1 (seal-on-open activates slot 1): write `/k2`.
    {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put("/k2", "v2")))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
    }
    // Corrupt block 1 (first frame) of segment 0 while keeping segment 0's header and all
    // of segment 1 intact.
    {
        let mut st = disk.store();
        st.image_mut(0).unwrap()[4096] ^= 0xff;
    }
    assert!(ck.list().unwrap().is_empty());

    // Positive control: `WalEngine::open(..., TruncateToPrefix)` recovers 0 records with
    // 1 orphan segment and scrubs disk bytes.
    {
        let control = disk.fork();
        let before = control.store().images().to_vec();
        let eng = WalEngine::open(
            control.clone(),
            EngineOptions {
                chain_break: ChainBreakPolicy::TruncateToPrefix,
                compacted_index: 0,
            },
        )
        .unwrap();
        assert_eq!(eng.durable_index(), 0);
        assert_eq!(eng.recovery().orphan_segments, 1);
        assert!(eng.recovery().chain_break());
        assert_ne!(control.store().images(), before.as_slice());
    }

    // Reopen with `[1, 2, 3]` under `TruncateToPrefix`: MUST fail closed with
    // `InvalidConfig` and leave every WAL byte and checkpoint untouched.
    let before_images = disk.store().images().to_vec();
    let before_writes = disk.store().writes();
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
    cfg.node.boot_nonce = 1;
    cfg.max_entry_bytes = 8 << 10;
    assert_eq!(cfg.chain_break, ChainBreakPolicy::TruncateToPrefix);

    let err = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidConfig);
    assert_eq!(disk.store().writes(), before_writes);
    assert_eq!(disk.store().images(), before_images.as_slice());
    assert!(ck.list().unwrap().is_empty());
}

// ---------------------------------------------------------------------- P2-6

/// Astra 6.2 R13 P2-6:
/// Legacy orphan-segment fixture opened with valid `[1]` bootstrap but out-of-range
/// `max_entry_bytes` (both above the WAL record limit and above a quarter of the ring):
/// `Replica::open` MUST reject with `ErrorKind::InvalidConfig` BEFORE calling writable
/// `WalWriter::open`, leaving every WAL segment on disk byte-for-byte untouched (orphan
/// segment NOT scrubbed).
#[test]
fn p2_6_wal_limit_validation_runs_before_destructive_recovery() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let rcfg = RaftConfig {
        checkpoint_every_entries: 0,
        ..RaftConfig::default()
    };
    for (k, v) in [("/k1", "v1"), ("/k2", "v2"), ("/k3", "v3")] {
        let (mut core, _) = RaftCore::open(disk.clone(), &mut ck, rcfg).unwrap();
        let mut s = vec![Slot::new(Proposal::Txn(TxnRequest::put(k, v)))];
        core.stage(&mut s);
        assert_eq!(core.commit_staged(&mut s), Round::Done);
    }
    // Corrupt slot 1's header so slot 2 is an orphan segment that `WalWriter::open` with
    // `TruncateToPrefix` would scrub if reached.
    {
        let mut st = disk.store();
        st.image_mut(1).unwrap()[0] ^= 0xff;
    }

    let (max_record, ring_bytes) = WalWriter::<Disk>::limits_for_geometry(disk.geometry()).unwrap();
    let over_record = usize::try_from(max_record + 1).unwrap();
    let over_quarter = usize::try_from(ring_bytes / 4).unwrap();

    for (label, bad_max_entry) in [
        ("over WAL record limit", over_record),
        ("over quarter of WAL ring", over_quarter),
    ] {
        let before_images = disk.store().images().to_vec();
        let before_writes = disk.store().writes();
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = bad_max_entry;
        assert_eq!(cfg.chain_break, ChainBreakPolicy::TruncateToPrefix);

        let err = Replica::open(cfg, disk.clone(), &mut ck).unwrap_err();
        assert_eq!(
            err.kind(),
            ErrorKind::InvalidConfig,
            "{label}: expected InvalidConfig"
        );
        assert_eq!(
            disk.store().writes(),
            before_writes,
            "{label}: failed open wrote to WAL!"
        );
        assert_eq!(
            disk.store().images(),
            before_images.as_slice(),
            "{label}: failed open scrubbed orphan segment on disk!"
        );
        assert!(
            ck.list().unwrap().is_empty(),
            "{label}: failed open wrote checkpoints!"
        );
    }
}
