//! Regression tests, one per consensus / crash-recovery finding of the Phase-2 review
//! (`P1-1` … `P1-8`, `P2-1`; `P2-4`'s checker self-test lives in [`crate::dst`]).

use bytes::Bytes;
use rk_raft_store::ha::msg::{Message, MsgBody};
use rk_raft_store::ha::node::{NodeEvent, NodeState, RaftNode, Role};
use rk_raft_store::ha::persist::{HARD_STATE_INDEX, ReplayBase, WalWriter};
use rk_raft_store::ha::replica::{HaReady, ReqId, Response};
use rk_raft_store::ha::snapshot::SnapshotTask;
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, NodeConfig, Replica, Request};
use rk_raft_store::{CheckpointStore, ErrorKind, Proposal};
use rk_store_api::TxnRequest;
use rk_wal::ChainBreakPolicy;

use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

fn put(key: &str, val: Bytes) -> Request {
    Request::Propose(Proposal::Txn(TxnRequest::put(
        Bytes::from(key.to_owned()),
        val,
    )))
}

/// ~`len` bytes that zstd cannot shrink much (a per-`i` xorshift stream).
fn noisy(i: u64, len: usize) -> Bytes {
    let mut x = i.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            b'a' + (x % 26) as u8
        })
        .collect::<Vec<u8>>()
        .into()
}

fn ok_write(c: &mut Cluster, node: u64, key: &str, val: Bytes, ids: &mut ReqId) {
    let resp = call(c, node, put(key, val), ids, 3_000);
    assert!(
        matches!(resp, Some(Response::Proposal(Ok(_)))),
        "write {key}: {resp:?}\n    {}",
        c.describe()
    );
}

fn conf(c: &mut Cluster, node: u64, change: ConfChange, ids: &mut ReqId) -> Option<Response> {
    let req = Request::Conf {
        change,
        force: false,
    };
    call(c, node, req, ids, 3_000)
}

fn snapshots(ck: &mut SimCkpts) -> Vec<u64> {
    let mut l = ck.inner.list().unwrap();
    l.retain(|&i| i != HARD_STATE_INDEX);
    l
}

fn no_violations(c: &Cluster) {
    assert!(
        c.violations.is_empty() && c.history.disagreements.is_empty(),
        "{:?} {:?}",
        c.violations,
        c.history.disagreements
    );
}

// ------------------------------------------------------------------ P1-1

fn log_only(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 0;
}

/// A learner that catches up purely from the log (no snapshot) adopts the *cluster's*
/// membership from the conf entries themselves: after promotion it is one voter of
/// four, never a cluster of one that elects itself.
#[test]
fn p1_1_log_catchup_joiner_adopts_the_exact_cluster_membership() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x9101);
    spec.joiners = vec![4];
    spec.tune = log_only;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(5_000);
    for i in 0..20 {
        ok_write(
            &mut c,
            leader,
            &format!("/a/{i}"),
            Bytes::from("v"),
            &mut ids,
        );
    }
    let resp = conf(&mut c, leader, ConfChange::AddLearner(4), &mut ids);
    assert!(matches!(resp, Some(Response::Conf(Ok(_)))), "{resp:?}");
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    assert_eq!(c.replica(4).unwrap().stats().snapshots_installed, 0);
    // Promotion waits for the leader to see the learner's durable acknowledgement.
    assert!(c.run_until(2_000, |c| {
        let l = c.replica(leader).unwrap().node();
        l.match_index(4) == Some(l.commit())
    }));
    let resp = conf(&mut c, leader, ConfChange::PromoteLearner(4), &mut ids);
    assert!(matches!(resp, Some(Response::Conf(Ok(_)))), "{resp:?}");
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    let m = c.replica(4).unwrap().node().membership().clone();
    assert_eq!(m.voters(), &[1, 2, 3, 4][..], "{m:?}");
    assert!(m.learners().is_empty());

    // Cut off alone it can never win: it needs three of four votes.
    c.net.isolate(4);
    for _ in 0..3_000 {
        c.step();
        assert_ne!(c.replica(4).unwrap().node().role(), Role::Leader);
    }
    // The membership survives a restart (replayed from the conf entries).
    c.crash(4);
    c.start(4);
    let m = c.replica(4).unwrap().node().membership().clone();
    assert_eq!(m.voters(), &[1, 2, 3, 4][..], "{m:?}");
    c.net.heal_all();
    assert!(c.run_until(5_000, Cluster::converged), "{}", c.describe());
    no_violations(&c);
}

// ------------------------------------------------------------------ P1-2

fn follower(boot: u64) -> RaftNode {
    let mut cfg = NodeConfig::new(CLUSTER, 1);
    cfg.boot_nonce = boot;
    let mut n = RaftNode::new(
        cfg,
        NodeState {
            membership: Membership::with_voters(&[1, 2, 3]),
            ..NodeState::default()
        },
    );
    n.step(msg(2, 1, MsgBody::Heartbeat { commit: 0, ctx: 0 }));
    assert_eq!(n.leader(), 2);
    let _ = n.take_ready();
    n
}

fn msg(from: u64, term: u64, body: MsgBody) -> Message {
    Message {
        cluster_id: CLUSTER,
        from,
        to: 1,
        term,
        lineage_id: 0,
        body,
    }
}

fn read_events(n: &mut RaftNode) -> Vec<NodeEvent> {
    n.take_events()
        .into_iter()
        .filter(|e| {
            matches!(
                e,
                NodeEvent::ReadReady { .. } | NodeEvent::ReadFailed { .. }
            )
        })
        .collect()
}

/// A follower's ReadIndex request ids restart at 1 on every boot: the per-boot nonce
/// keeps a delayed answer to the previous incarnation's request from satisfying a new
/// read with the same id (it would be served at a stale index).
#[test]
fn p1_2_follower_read_index_contexts_are_unique_across_restarts() {
    let mut before = follower(0xAAAA);
    before.read_index(1);
    let (sent, _) = before.take_ready();
    let stale = sent
        .iter()
        .find_map(|m| match m.body {
            MsgBody::ReadIndex { ctx, boot } => Some((ctx, boot)),
            _ => None,
        })
        .unwrap();
    assert_eq!(stale, (1, 0xAAAA));
    drop(before); // crash

    let mut after = follower(0xBBBB);
    after.read_index(1);
    let (sent, _) = after.take_ready();
    assert!(sent.iter().any(|m| m.body
        == MsgBody::ReadIndex {
            ctx: 1,
            boot: 0xBBBB
        }));
    // The leader answers the pre-restart request late, at an old index.
    after.step(msg(
        2,
        1,
        MsgBody::ReadIndexResp {
            ctx: 1,
            boot: 0xAAAA,
            index: 3,
            ok: true,
        },
    ));
    assert_eq!(read_events(&mut after), vec![]);
    after.step(msg(
        2,
        1,
        MsgBody::ReadIndexResp {
            ctx: 1,
            boot: 0xBBBB,
            index: 9,
            ok: true,
        },
    ));
    assert_eq!(
        read_events(&mut after),
        vec![NodeEvent::ReadReady { ctx: 1, index: 9 }]
    );

    // Production boots draw a fresh, non-zero nonce per open.
    let nonce = || {
        let mut ck = SimCkpts::default();
        let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
        cfg.max_entry_bytes = 16 << 10;
        let (r, _) = Replica::open(cfg, Disk::new(256 << 10, 64), &mut ck).unwrap();
        r.config().node.boot_nonce
    };
    let (a, b) = (nonce(), nonce());
    assert!(a != 0 && b != 0 && a != b, "{a:#x} {b:#x}");
}

// ------------------------------------------------------------------ P1-3

fn snap_small(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 0;
    cfg.log_retain_entries = 4;
}

/// A follower holding a long, conflicting uncommitted suffix installs a snapshot and
/// crashes after the snapshot is published but before its WAL reset marker is durable:
/// recovery must not resurrect the stale suffix on top of the snapshot.
#[test]
fn p1_3_crash_between_snapshot_publish_and_reset_marker() {
    let mut spec = ClusterSpec::new(&[1, 2, 3, 4, 5], 0x9103);
    spec.tune = snap_small;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let old = c.wait_leader(5_000);
    ok_write(&mut c, old, "/base", Bytes::from("0"), &mut ids);
    assert!(c.run_until(3_000, Cluster::converged));
    let f = (1..=5).find(|&i| i != old).unwrap();
    let pair = [old, f];
    let rest: Vec<u64> = (1..=5).filter(|i| !pair.contains(i)).collect();
    for &a in &pair {
        for &b in &rest {
            c.net.partition(a as usize, b as usize);
            c.net.partition(b as usize, a as usize);
        }
    }
    // 150 writes reach the minority follower but can never commit.
    for i in 0..150u64 {
        ids += 1;
        c.submit(old, ids, put(&format!("/lost/{i}"), Bytes::from("x")));
    }
    let base_last = c.replica(f).unwrap().node().log().last_index();
    assert!(
        c.run_until(3_000, |c| c.replica(f).unwrap().node().persisted()
            >= base_last + 150)
    );
    let stale_last = c.replica(f).unwrap().node().log().last_index();
    let stale_term = c.replica(f).unwrap().node().term();

    // The majority elects a new leader, commits 60 writes and compacts behind them.
    let new = loop {
        c.step();
        if let Some(l) = rest.iter().copied().find(|&id| {
            c.replica(id)
                .is_some_and(|r| r.node().role() == Role::Leader && r.node().can_propose())
        }) {
            break l;
        }
        assert!(c.now < 60_000, "{}", c.describe());
    };
    for i in 0..60 {
        ok_write(
            &mut c,
            new,
            &format!("/won/{i}"),
            Bytes::from("y"),
            &mut ids,
        );
    }
    for &id in &rest {
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(c.run_until(3_000, |c| {
        c.replica(new)
            .unwrap()
            .latest_snapshot()
            .is_some_and(|b| b.index >= base_last + 60)
    }));
    let snap = c.replica(new).unwrap().latest_snapshot().unwrap().index;
    assert!(
        stale_last > snap,
        "stale suffix {stale_last} must reach past {snap}"
    );
    assert!(c.replica(new).unwrap().node().log().first_index() > base_last + 1);

    // Heal: the follower must take the snapshot; crash it at once (marker not durable).
    c.net.heal_all();
    assert!(
        c.run_until(10_000, |c| c
            .replica(f)
            .is_some_and(|r| r.stats().snapshots_installed >= 1)),
        "{}",
        c.describe()
    );
    let installed = c.replica(f).unwrap().node().log().snapshot_index();
    c.crash(f);
    c.start(f);
    let r = c.replica(f).unwrap();
    let log = r.node().log();
    assert!(r.node().term() > stale_term);
    assert_eq!(
        (log.snapshot_index(), log.last_index()),
        (installed, installed),
        "stale entries replayed over the snapshot"
    );
    assert!(log.is_empty());
    assert!(c.run_until(10_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
    // And again after a clean restart: the reset marker is durable now.
    c.crash(f);
    c.start(f);
    assert!(c.run_until(10_000, Cluster::converged), "{}", c.describe());
    c.flush_history();
    no_violations(&c);
}

// ------------------------------------------------------------------ P1-4

/// Persists every job of `ready` (sidecar first, like the production writer).
fn persist(r: &mut Replica, wal: &mut WalWriter<Disk>, ck: &mut SimCkpts, ready: &HaReady) {
    for job in &ready.persist {
        let done = wal.persist(job, ck).unwrap();
        r.on_persisted(done);
    }
}

/// Steps `r` until no persistence is pending; returns every message it sent.
fn drain(r: &mut Replica, wal: &mut WalWriter<Disk>, ck: &mut SimCkpts) -> Vec<Message> {
    let mut out = Vec::new();
    for _ in 0..16 {
        let ready = r.advance(ck);
        out.extend(ready.messages.iter().cloned());
        if ready.persist.is_empty() {
            break;
        }
        persist(r, wal, ck, &ready);
    }
    out
}

fn vote(from: u64, term: u64) -> Message {
    msg(
        from,
        term,
        MsgBody::Vote {
            pre: false,
            force: false,
            last_index: 0,
            last_term: 0,
        },
    )
}

fn granted(sent: &[Message], to: u64) -> Option<bool> {
    sent.iter().find_map(|m| match m.body {
        MsgBody::VoteResp {
            pre: false,
            granted,
        } if m.to == to => Some(granted),
        _ => None,
    })
}

/// `TruncateToPrefix` may drop a torn WAL tail holding the latest `(term, vote)`; the
/// hard-state sidecar (published before the vote is sent) keeps it, so the replica
/// never votes twice in one term.
#[test]
fn p1_4_truncate_to_prefix_never_loses_the_durable_vote() {
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
    cfg.max_entry_bytes = 8 << 10;
    cfg.chain_break = ChainBreakPolicy::TruncateToPrefix;
    cfg.node.boot_nonce = 7;
    let disk = Disk::new(64 << 10, 8);
    let mut ck = SimCkpts::default();
    let (mut r, mut wal) = Replica::open(cfg.clone(), disk.clone(), &mut ck).unwrap();
    r.step(vote(2, 5));
    let sent = drain(&mut r, &mut wal, &mut ck);
    assert_eq!(granted(&sent, 2), Some(true), "{sent:?}");
    assert_eq!((r.node().term(), r.node().hard_state().vote), (5, 2));
    drop((r, wal)); // crash

    // Tear every record the WAL holds (segment headers intact).
    {
        let mut st = disk.store();
        for slot in 0..8 {
            let img = st.image_mut(slot).unwrap();
            for b in img.iter_mut().skip(4096) {
                *b ^= 0x5A;
            }
        }
    }
    let (_, rec) = WalWriter::open(
        disk.clone(),
        0,
        ChainBreakPolicy::TruncateToPrefix,
        ReplayBase::default(),
    )
    .unwrap();
    assert_eq!(rec.hard_state.term, 0, "the WAL alone lost the vote");

    let (mut r, mut wal) = Replica::open(cfg, disk, &mut ck).unwrap();
    assert_eq!((r.node().term(), r.node().hard_state().vote), (5, 2));
    r.step(vote(3, 5));
    let sent = drain(&mut r, &mut wal, &mut ck);
    assert_eq!(
        granted(&sent, 3),
        Some(false),
        "second vote in term 5: {sent:?}"
    );
    r.step(vote(2, 5));
    let sent = drain(&mut r, &mut wal, &mut ck);
    assert_eq!(granted(&sent, 2), Some(true), "{sent:?}");
}

// ------------------------------------------------------------------ P1-5

fn tiny_chunks(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 0;
    cfg.log_retain_entries = 8;
    cfg.node.snapshot_chunk_bytes = 256;
}

/// The receiver restarts mid-transfer and loses its partial buffer: the sender rewinds
/// to offset 0 instead of streaming the tail forever, so catch-up completes under the
/// same leader in the same term.
#[test]
fn p1_5_receiver_restart_mid_snapshot_rewinds_the_sender() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x9105);
    spec.joiners = vec![4];
    spec.tune = tiny_chunks;
    let mut c = Cluster::new(&spec);
    let mut ids: ReqId = 0;
    let leader = c.wait_leader(5_000);
    for i in 0..60u64 {
        ok_write(&mut c, leader, &format!("/s/{i}"), noisy(i, 200), &mut ids);
    }
    assert!(c.run_until(3_000, Cluster::converged));
    for id in [1, 2, 3] {
        c.replica_mut(id).unwrap().request_snapshot();
    }
    assert!(c.run_until(3_000, |c| {
        [1, 2, 3]
            .iter()
            .all(|&id| c.replica(id).unwrap().latest_snapshot().is_some())
    }));
    c.run(20);
    let total = c
        .replica(leader)
        .unwrap()
        .latest_snapshot()
        .unwrap()
        .bytes
        .len() as u64;
    assert!(
        total > 20 * 256,
        "snapshot of {total} B is too small to interrupt"
    );
    let term = c.replica(leader).unwrap().node().term();
    let resp = conf(&mut c, leader, ConfChange::AddLearner(4), &mut ids);
    assert!(matches!(resp, Some(Response::Conf(Ok(_)))), "{resp:?}");
    assert!(
        c.run_until(5_000, |c| c
            .replica(leader)
            .and_then(|r| r.node().progress(4))
            .and_then(|p| p.snapshot_sent)
            .is_some_and(|(acked, _)| acked > 4 * 256 && acked < total)),
        "{}",
        c.describe()
    );
    c.crash(4);
    c.start(4);
    assert!(c.run_until(10_000, Cluster::converged), "{}", c.describe());
    assert_eq!(c.leader(), Some(leader));
    assert_eq!(c.replica(leader).unwrap().node().term(), term);
    assert_eq!(c.replica(4).unwrap().stats().snapshots_installed, 1);
    c.flush_history();
    no_violations(&c);
}

// ------------------------------------------------------------------ P1-6

fn solo(seed: u64, tune: fn(&mut HaConfig)) -> (Cluster, ReqId) {
    let mut spec = ClusterSpec::new(&[1], seed);
    spec.tune = tune;
    let mut c = Cluster::new(&spec);
    c.wait_leader(2_000);
    (c, 0)
}

fn raw_cap(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 0;
    cfg.max_snapshot_raw_bytes = 2048;
}

/// A snapshot over the configured size limit is refused before it is published
/// (recovery would refuse to load it and fail the replica).
#[test]
fn p1_6a_oversized_snapshot_is_never_published() {
    let (mut c, mut ids) = solo(0x9161, raw_cap);
    for i in 0..30u64 {
        ok_write(&mut c, 1, &format!("/big/{i}"), noisy(i, 200), &mut ids);
    }
    c.replica_mut(1).unwrap().request_snapshot();
    c.run(50);
    let st = c.replica(1).unwrap().stats();
    assert!(st.snapshot_failures >= 1, "{st:?}");
    assert_eq!(st.snapshots_published, 0);
    assert!(snapshots(&mut c.nodes.get_mut(&1).unwrap().ckpts).is_empty());
    let applied = c.replica(1).unwrap().applied();
    c.crash(1);
    c.start(1);
    c.wait_leader(2_000);
    assert!(c.replica(1).unwrap().applied() >= applied);
    no_violations(&c);
}

fn snap_every_20(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 20;
    cfg.log_retain_entries = 4;
}

/// A transient snapshot read error fails recovery *closed*: the (valid) snapshot is
/// neither skipped nor deleted, and opens fine once the fault clears.
#[test]
fn p1_6b_transient_snapshot_read_error_never_deletes_it() {
    let (mut c, mut ids) = solo(0x9162, snap_every_20);
    for i in 0..45u64 {
        ok_write(&mut c, 1, &format!("/k/{i}"), Bytes::from("v"), &mut ids);
    }
    c.run(50);
    let n = c.nodes.get_mut(&1).unwrap();
    let before = snapshots(&mut n.ckpts);
    assert!(!before.is_empty());
    c.crash(1);
    let n = c.nodes.get_mut(&1).unwrap();
    n.ckpts.fail_snapshot_reads = true;
    let res = Replica::open(n.boot_cfg(), n.disk.clone(), &mut n.ckpts);
    assert!(res.is_err(), "recovery must fail closed on EIO");
    assert_eq!(
        snapshots(&mut n.ckpts),
        before,
        "a snapshot was deleted on EIO"
    );
    n.ckpts.fail_snapshot_reads = false;
    c.start(1);
    c.wait_leader(2_000);
    let r = c.replica(1).unwrap();
    assert_eq!(r.latest_snapshot().map(|b| b.index), before.last().copied());
    no_violations(&c);
}

fn many_snaps(cfg: &mut HaConfig) {
    cfg.checkpoint_every_entries = 20;
    cfg.log_retain_entries = 4;
    cfg.retain_snapshots = 1;
    cfg.max_entry_bytes = 16 << 10;
}

/// Obsolete snapshots that cannot be pruned (remove fails) must never lower the WAL
/// floor recovery opens at, after the ring has recycled the records below the newest.
#[test]
fn p1_6c_unpruned_obsolete_snapshot_never_lowers_the_wal_floor() {
    let mut spec = ClusterSpec::new(&[1], 0x9163);
    spec.tune = many_snaps;
    spec.disk = (64 << 10, 8);
    let mut c = Cluster::new(&spec);
    c.nodes.get_mut(&1).unwrap().ckpts.fail_remove = true;
    let mut ids: ReqId = 0;
    c.wait_leader(2_000);
    for i in 0..600u64 {
        ok_write(
            &mut c,
            1,
            &format!("/w/{}", i % 50),
            noisy(i, 1024),
            &mut ids,
        );
    }
    c.run(50);
    let n = c.nodes.get_mut(&1).unwrap();
    let kept = snapshots(&mut n.ckpts);
    assert!(kept.len() > 5, "obsolete snapshots should remain: {kept:?}");
    let applied = c.replica(1).unwrap().applied();
    c.crash(1);
    c.start(1);
    c.wait_leader(2_000);
    assert!(c.replica(1).unwrap().applied() >= applied);
    ok_write(&mut c, 1, "/after", Bytes::from("ok"), &mut ids);
    no_violations(&c);
}

// ------------------------------------------------------------------ P1-7

fn ring_burst(cfg: &mut HaConfig) {
    cfg.proposal_timeout_ticks = 5_000;
    cfg.max_entry_bytes = 16 << 10;
    cfg.checkpoint_every_entries = 32;
    cfg.log_retain_entries = 4;
}

/// A burst of proposals larger than the whole WAL ring is cut into ring-sized jobs, so
/// `RingFull` (waiting for a snapshot to free space) always makes progress.
#[test]
fn p1_7_proposal_burst_larger_than_the_wal_ring_completes() {
    let mut spec = ClusterSpec::new(&[1], 0x9107);
    spec.tune = ring_burst;
    spec.disk = (64 << 10, 16);
    let mut c = Cluster::new(&spec);
    c.wait_leader(2_000);
    let burst: u64 = 120;
    for i in 0..burst {
        c.submit(1, i + 1, put(&format!("/burst/{i}"), noisy(i, 12 << 10)));
    }
    let answered = c.run_until(20_000, |c| c.responses.len() as u64 >= burst);
    assert!(
        answered,
        "{} of {burst} answered\n    {}",
        c.responses.len(),
        c.describe()
    );
    for (_, id, resp) in &c.responses {
        assert!(
            matches!(resp, Response::Proposal(Ok(_))),
            "{id}: {resp:?}\n    {}",
            c.describe()
        );
    }
    // The ring was recycled more than once over (1.4 MiB through a 960 KiB ring).
    let w = c.nodes[&1].wal.as_ref().unwrap().wal();
    assert!(w.compacted_index() > 0 && w.first_index() > 1);
    let r = c.replica(1).unwrap();
    assert!(r.node().persisted() >= r.node().commit());
    assert!(r.stats().snapshots_published >= 2);
    no_violations(&c);
}

// ------------------------------------------------------------------ P1-8

/// A learner the leader never heard from (`matched == 0`) cannot be promoted: with one
/// voter it would immediately halve the quorum's availability (2 of 2 needed).
#[test]
fn p1_8_unreachable_learner_is_never_promoted() {
    let (mut c, mut ids) = solo(0x9108, |_| {});
    let resp = conf(&mut c, 1, ConfChange::AddLearner(5), &mut ids);
    assert!(matches!(resp, Some(Response::Conf(Ok(_)))), "{resp:?}");
    c.run(200);
    let resp = conf(&mut c, 1, ConfChange::PromoteLearner(5), &mut ids);
    match resp {
        Some(Response::Conf(Err(e))) => {
            assert!(format!("{e:?}").contains("unreachable"), "{e:?}");
        }
        other => panic!("promotion of an unreachable learner: {other:?}"),
    }
    let m = c.replica(1).unwrap().node().membership().clone();
    assert_eq!((m.voters(), m.learners()), (&[1][..], &[5][..]));
    ok_write(&mut c, 1, "/still", Bytes::from("writable"), &mut ids);
}

// ------------------------------------------------------------------ P2-1

/// Runs `r` (a sole voter) until it proposes and hands out a snapshot task.
fn snapshot_task(r: &mut Replica, wal: &mut WalWriter<Disk>, ck: &mut SimCkpts) -> SnapshotTask {
    for _ in 0..50 {
        if r.node().can_propose() && r.applied() >= r.node().term_start() {
            break;
        }
        r.tick();
        let ready = r.advance(ck);
        persist(r, wal, ck, &ready);
    }
    let target = r.applied() + 5;
    for i in 0..5u64 {
        r.submit(target + i, put(&format!("/t/{i}"), Bytes::from("v")));
    }
    for _ in 0..200 {
        r.tick();
        if r.applied() >= target {
            r.request_snapshot();
        }
        let mut ready = r.advance(ck);
        persist(r, wal, ck, &ready);
        if let Some(t) = ready.snapshot.take() {
            return t;
        }
    }
    panic!(
        "no snapshot task: applied {} target {target} latest {:?} {:?}",
        r.applied(),
        r.latest_snapshot().map(|b| b.index),
        r.stats()
    );
}

fn sole(ck: &mut SimCkpts) -> (Replica, WalWriter<Disk>) {
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1]);
    cfg.checkpoint_every_entries = 0;
    cfg.max_entry_bytes = 16 << 10;
    cfg.node.boot_nonce = 9;
    Replica::open(cfg, Disk::new(256 << 10, 64), ck).unwrap()
}

/// A snapshot task only publishes into the store bound to its replica instance, and a
/// replica ignores a completion that another instance's task produced.
#[test]
fn p2_1_snapshot_tasks_are_bound_to_their_checkpoint_store() {
    let (mut cka, mut ckb) = (SimCkpts::default(), SimCkpts::default());
    let (mut a, mut wa) = sole(&mut cka);
    let (mut b, mut wb) = sole(&mut ckb);
    let task = snapshot_task(&mut a, &mut wa, &mut cka);
    let e = task.run(&mut ckb).unwrap_err();
    assert_eq!(e.kind(), ErrorKind::ForeignCheckpoint);
    assert!(snapshots(&mut ckb).is_empty());
    a.on_snapshot_done(Err(e));

    let task = snapshot_task(&mut a, &mut wa, &mut cka);
    let run = task.run(&mut cka).unwrap();
    assert!(run.published_index().is_some());
    let _ = snapshot_task(&mut b, &mut wb, &mut ckb); // b has its own task in flight
    b.on_snapshot_done(Ok(run));
    assert!(b.latest_snapshot().is_none());
    assert_eq!(b.stats().snapshots_published, 0);
}
