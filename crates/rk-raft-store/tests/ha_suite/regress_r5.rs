//! Regression tests, one (or more) per finding of the Astra 6.2 R5 review of
//! `rk-raft-store-ha` — `P1-1` (local snapshots of a provisional membership), `P2-3`
//! (transient snapshot failures), `P2-4` (oversized recovered snapshot as the only
//! transfer source), `P2-5` (duplicate heartbeat rejections) — plus per-op
//! [`BatchOp::expect`] on the HA write path. `P1-2` (the production WAL writer refilling
//! the ring between the floor and the reset marker) drives the real writer thread and
//! lives with it, in the unit tests of `rk_raft_store::ha::store`.

use std::collections::VecDeque;

use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody, SnapshotChunk};
use rk_raft_store::ha::node::{HardState, NodeState, RaftNode, Role};
use rk_raft_store::ha::persist::WalWriter;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::{decode_snapshot_meta, encode_snapshot};
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica, Request};
use rk_raft_store::{CheckpointStore, Proposal, ProposalResult};
use rk_store_api::{
    BatchOp, BatchTxnRequest, ExpectRev, Revision, StoreError, TxnOutcome, TxnRequest,
};

use crate::regress_r2::{
    Rig, append, max_acked, msg, noops, put_entry, rig_cfg, snapshot_requires_reset,
};
use crate::regress_r4::Net;
use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts, call};

// ---------------------------------------------------------------------- helpers

/// `true` when the checkpoint file carries flag bit 3 (authoritative membership).
pub(crate) fn file_is_authoritative(ck: &mut SimCkpts, index: u64) -> bool {
    let file = ck.read(index, u64::MAX).unwrap();
    let (meta, _, _) = decode_snapshot_meta(&file).unwrap();
    assert_eq!(file[6] & 8 != 0, meta.authoritative_membership);
    meta.authoritative_membership
}

/// A hand-driven replica with its own WAL writer and snapshot store.
pub(crate) struct Joiner {
    pub(crate) r: Replica,
    pub(crate) w: WalWriter<Disk>,
    pub(crate) sent: Vec<Message>,
}

impl Joiner {
    pub(crate) fn open(cfg: &HaConfig, disk: &Disk, ck: &mut SimCkpts) -> Self {
        let (r, w) = Replica::open(cfg.clone(), disk.clone(), ck).unwrap();
        Joiner {
            r,
            w,
            sent: Vec::new(),
        }
    }

    pub(crate) fn pump(&mut self, ck: &mut SimCkpts) {
        for _ in 0..16 {
            let ready = self.r.advance(ck);
            if let Some(f) = ready.wal_floor {
                self.w.advance_floor(f).unwrap();
            }
            let busy =
                !ready.persist.is_empty() || ready.snapshot.is_some() || !ready.messages.is_empty();
            self.sent.extend(ready.messages);
            for job in &ready.persist {
                let done = self.w.persist(job, ck).unwrap();
                self.r.on_persisted(done);
            }
            if let Some(t) = ready.snapshot {
                let run = t.run(ck);
                self.r.on_snapshot_done(run);
            }
            if !busy {
                return;
            }
        }
    }

    /// The answer (if any) to an up-to-date (pre-)vote request of `from` at `term`.
    pub(crate) fn vote_answer(
        &mut self,
        ck: &mut SimCkpts,
        from: u64,
        term: u64,
        pre: bool,
    ) -> Option<bool> {
        let mark = self.sent.len();
        self.r.step(Message {
            cluster_id: CLUSTER,
            from,
            to: self.r.node().id(),
            term,
            lineage_id: 0,
            body: MsgBody::Vote {
                pre,
                force: false,
                last_index: 1_000,
                last_term: term,
            },
        });
        self.pump(ck);
        self.sent[mark..].iter().find_map(|m| match m.body {
            MsgBody::VoteResp { pre: p, granted } if m.to == from && p == pre => Some(granted),
            _ => None,
        })
    }
}

/// Makes the hand-driven replica `1` leader, answering its (pre-)vote requests from
/// `voter` only (every other peer is offline).
fn elect(f: &mut Rig, voter: u64) {
    let mut seen = f.sent.len();
    for _ in 0..500 {
        f.r.tick();
        f.pump();
        let asks: Vec<(bool, u64)> = f.sent[seen..]
            .iter()
            .filter_map(|m| match m.body {
                MsgBody::Vote { pre, .. } if m.to == voter => Some((pre, m.term)),
                _ => None,
            })
            .collect();
        seen = f.sent.len();
        for (pre, term) in asks {
            f.step(msg(voter, term, MsgBody::VoteResp { pre, granted: true }));
            f.pump();
        }
        if f.r.node().is_leader() {
            return;
        }
    }
    panic!("replica 1 never won an election with {voter}'s vote");
}

fn chunks_to(sent: &[Message], to: u64) -> Vec<SnapshotChunk> {
    sent.iter()
        .filter(|m| m.to == to)
        .filter_map(|m| match &m.body {
            MsgBody::Snapshot(c) => Some(c.clone()),
            _ => None,
        })
        .collect()
}

fn reassemble(chunks: &[SnapshotChunk], index: u64) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut total = (0, 0);
    for c in chunks.iter().filter(|c| c.index == index) {
        if c.offset == buf.len() as u64 {
            buf.extend_from_slice(&c.data);
            total = (c.total_len, c.total_crc);
        }
    }
    assert_eq!(buf.len() as u64, total.0, "incomplete stream");
    assert_eq!(rk_wal::crc32c(&buf), total.1);
    buf
}

// ---------------------------------------------------------------------- BatchOp.expect

fn batch(c: &mut Cluster, leader: u64, ids: &mut ReqId, ops: Vec<BatchOp>) -> Response {
    let req = Request::Propose(Proposal::Batch(BatchTxnRequest::new(ops)));
    call(c, leader, req, ids, 3_000).expect("no answer")
}

fn head(c: &Cluster) -> Vec<u64> {
    c.alive()
        .into_iter()
        .map(|id| c.replica(id).unwrap().mvcc().current_revision().get())
        .collect()
}

/// The HA leader evaluates every per-op `expect` against the pre-batch state before
/// staging anything (and before the no-op fast path), exactly like the single-voter
/// `stage_batch`: the first failure answers `Conflict { current }` with no entry and no
/// revision bump on any replica.
#[test]
fn ha_batch_txn_per_op_expect_is_all_or_nothing() {
    let mut c = Cluster::new(&ClusterSpec::new(&[1, 2, 3], 0x5B01));
    let leader = c.wait_leader(2_000);
    let mut ids: ReqId = 0;
    let resp = call(
        &mut c,
        leader,
        Request::Propose(Proposal::Txn(TxnRequest::put("/b/1", "v"))),
        &mut ids,
        3_000,
    );
    let r1 = match resp {
        Some(Response::Proposal(Ok(ProposalResult::Txn(TxnOutcome::Committed {
            rev, ..
        })))) => rev,
        o => panic!("unexpected {o:?}"),
    };
    c.run(200);
    let before = head(&c);
    let conflict = |current| Response::Proposal(Err(StoreError::Conflict { current }));

    // Op 1 would succeed; op 2's `Absent` fails on the live `/b/1`.
    let r = batch(
        &mut c,
        leader,
        &mut ids,
        vec![
            BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
            BatchOp::put("/b/1", "y").with_expect(ExpectRev::Absent),
        ],
    );
    assert_eq!(r, conflict(Some(r1)));
    // A stale `Exact` on a delete aborts the batch too.
    let r = batch(
        &mut c,
        leader,
        &mut ids,
        vec![
            BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
            BatchOp::delete("/b/1").with_expect(ExpectRev::Exact(Revision(r1.get() + 7))),
        ],
    );
    assert_eq!(r, conflict(Some(r1)));
    // `Exact` on an absent key fails even for an otherwise no-op batch.
    let r = batch(
        &mut c,
        leader,
        &mut ids,
        vec![BatchOp::delete("/b/none").with_expect(ExpectRev::Exact(r1))],
    );
    assert_eq!(r, conflict(None));
    c.run(200);
    assert_eq!(
        head(&c),
        before,
        "a failed precondition advanced a revision"
    );
    for id in c.alive() {
        let m = c.replica(id).unwrap().mvcc();
        assert!(m.get_sync(b"/b/2", None).unwrap().0.is_none());
    }

    // All preconditions hold (a repeated key checks the pre-batch state each time):
    // one atomic commit at the next revision.
    let r = batch(
        &mut c,
        leader,
        &mut ids,
        vec![
            BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
            BatchOp::put("/b/2", "z").with_expect(ExpectRev::Absent),
            BatchOp::delete("/b/1").with_expect(ExpectRev::Exact(r1)),
        ],
    );
    let ok = match r {
        Response::Proposal(Ok(ProposalResult::Batch(b))) => b,
        o => panic!("unexpected {o:?}"),
    };
    assert!(ok.mutated);
    assert_eq!(ok.rev.get(), before[0] + 1);
    c.run(300);
    assert!(c.converged(), "{}", c.describe());
    for id in c.alive() {
        let m = c.replica(id).unwrap().mvcc();
        assert!(m.get_sync(b"/b/1", None).unwrap().0.is_none());
        let v = m.get_sync(b"/b/2", None).unwrap().0.unwrap();
        assert_eq!(v.value.as_ref(), b"z");
        assert_eq!(m.current_revision(), ok.rev);
    }
}

// ---------------------------------------------------------------------- P1-1

/// An uninitialized joiner (`initial_voters = []`, `voters = {}`) takes a local
/// checkpoint before joining. The checkpoint carries the authoritative bit with empty
/// voters, never becomes a send source, and reopening from it keeps the joiner
/// non-voting (no campaign, no vote) until a full-membership `RC` record arrives.
#[test]
fn p1_1_empty_voter_pre_join_checkpoint_stays_non_voting_after_reopen() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 4, &[]);
    cfg.node.boot_nonce = 0x4;
    cfg.max_entry_bytes = 16 << 10;

    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    // The leader's first `Append` hands the joiner its lineage (R16: every
    // authoritative snapshot it later publishes must carry one).
    n.r.step(Message {
        cluster_id: CLUSTER,
        from: 1,
        to: 4,
        term: 1,
        lineage_id: crate::regress_r2::rig_lineage(),
        body: MsgBody::Append {
            prev_index: 0,
            prev_term: 0,
            commit: 3,
            entries: noops(1, 1..=3),
        },
    });
    n.pump(&mut ck);
    assert_eq!(n.r.applied(), 3);
    assert!(n.r.node().membership().voters().is_empty());
    n.r.request_snapshot();
    n.pump(&mut ck);
    assert_eq!(n.r.stats().snapshots_published, 1);
    assert_eq!(n.r.latest_snapshot().map(|b| b.index), Some(3));
    assert!(
        file_is_authoritative(&mut ck, 3),
        "HA checkpoint must always set authoritative bit"
    );
    assert!(
        n.r.node().snapshot_source().is_none() && n.r.node().snapshot_source_meta().is_none(),
        "empty-voter snapshot became a send source"
    );
    drop(n);

    // Reopen from the empty-voter authoritative checkpoint: still non-voting.
    let mut n = Joiner::open(&cfg, &disk, &mut ck);
    assert_eq!(n.r.applied(), 3);
    assert_eq!(n.r.node().log().snapshot_index(), 3);
    assert!(n.r.node().membership().voters().is_empty());
    assert!(n.r.node().snapshot_source().is_none() && n.r.node().snapshot_source_meta().is_none());
    for _ in 0..500 {
        n.r.tick();
        n.pump(&mut ck);
    }
    assert_eq!(n.r.node().role(), Role::Follower);
    assert_eq!(n.r.node().stats().elections, 0, "empty-voter campaigned");
    assert_eq!(n.r.node().commit(), 3);
    for pre in [true, false] {
        assert_eq!(
            n.vote_answer(&mut ck, 1, 2, pre),
            Some(false),
            "granted a vote (pre = {pre})"
        );
    }

    // A full-membership RC record makes it a voter of `{1, 2, 3, 4}`.
    let full = Membership::with_voters(&[1, 2, 3, 4])
        .apply(ConfChange::AddLearner(5))
        .unwrap();
    let term = n.r.node().term().max(2);
    n.r.step(Message {
        cluster_id: CLUSTER,
        from: 1,
        to: 4,
        term,
        lineage_id: 0,
        body: MsgBody::Append {
            prev_index: 3,
            prev_term: 1,
            commit: 4,
            entries: vec![HaEntry::conf(term, 4, ConfChange::AddLearner(5), &full)],
        },
    });
    n.pump(&mut ck);
    assert_eq!(n.r.applied(), 4);
    assert_eq!(n.r.node().membership().voters(), &[1, 2, 3, 4][..]);

    // Its next checkpoint persists `{1, 2, 3, 4}` authoritatively and becomes a send source.
    n.r.request_snapshot();
    n.pump(&mut ck);
    assert_eq!(n.r.latest_snapshot().map(|b| b.index), Some(4));
    assert!(file_is_authoritative(&mut ck, 4));
    assert!(n.r.node().snapshot_source_meta().is_some());
    assert!(n.r.node().snapshot_source().is_none());
    drop(n);
    let n = Joiner::open(&cfg, &disk, &mut ck);
    assert_eq!(n.r.node().membership().voters(), &[1, 2, 3, 4][..]);
    assert!(n.r.node().snapshot_source_meta().is_some());
    assert!(n.r.node().snapshot_source().is_none());
}

/// A fenced reset snapshot of an uninitialized joiner (`initial_voters = []`) persists
/// empty voters authoritatively, and reopening keeps it non-voting.
#[test]
fn p1_1_fenced_reset_snapshot_of_empty_joiner_stays_non_voting() {
    let mut f = Rig::new(rig_cfg(|c| c.initial_voters = Vec::new()));
    assert!(f.r.node().membership().voters().is_empty());
    // The leader's first `Append` hands the joiner its lineage (see above).
    f.step(Message {
        lineage_id: crate::regress_r2::rig_lineage(),
        ..append(2, 1, (0, 0), 50, noops(1, 1..=50))
    });
    f.pump();
    assert_eq!(f.r.applied(), 50);
    let mut last = 50;
    while f.ring_full == 0 {
        let es: Vec<HaEntry> = (1..=2)
            .map(|k| put_entry(1, last + k, 1, 8 << 10))
            .collect();
        f.step(append(2, 1, (last, 1), 50, es));
        last += 2;
        f.pump();
        assert!(last < 400, "ring never filled");
    }
    let rev0 = f.r.mvcc().current_revision().get();
    let repl: Vec<HaEntry> = (51..=54)
        .map(|i| put_entry(2, i, rev0 + i - 50, 1 << 10))
        .collect();
    f.step(append(3, 2, (50, 1), 52, repl));
    f.pump();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(52));
    assert!(snapshot_requires_reset(&mut f));
    assert!(
        file_is_authoritative(&mut f.ck, 52),
        "HA fenced snapshot must set authoritative bit"
    );
    assert!(f.queue.is_empty());

    f.crash();
    assert_eq!(f.r.node().log().snapshot_index(), 52);
    assert!(f.r.node().membership().voters().is_empty());
    for _ in 0..200 {
        f.r.tick();
        f.pump();
    }
    assert_eq!(f.r.node().stats().elections, 0);
}

// ---------------------------------------------------------------------- P2-3

/// R4 `P1-2`'s full ring behind a committed overwrite — but the fenced reset snapshot's
/// publish fails with `ENOSPC` before the rename. Once space is freed, the follower
/// recovers on an idle cluster (ticks only, no new leader traffic): the transient failure
/// only backed retries off, it never latched the stuck index.
#[test]
fn p2_3_transient_enospc_never_latches_the_fenced_reset_snapshot() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 50, noops(1, 1..=50)));
    f.pump();
    let mut last = 50;
    while f.ring_full == 0 {
        let es: Vec<HaEntry> = (1..=2)
            .map(|k| put_entry(1, last + k, 1, 8 << 10))
            .collect();
        f.step(append(2, 1, (last, 1), 50, es));
        last += 2;
        f.pump();
        assert!(last < 400, "ring never filled");
    }

    // (Filling the ring may already have published an ordinary snapshot of `..=50`.)
    let before = f.r.latest_snapshot().map(|b| b.index);
    assert!(before.is_none_or(|i| i <= 50));
    f.ck.fail_publish = true;
    let rev0 = f.r.mvcc().current_revision().get();
    let repl: Vec<HaEntry> = (51..=54)
        .map(|i| put_entry(2, i, rev0 + i - 50, 1 << 10))
        .collect();
    let mark = f.sent.len();
    f.step(append(3, 2, (50, 1), 52, repl));
    f.pump();
    assert!(f.r.stats().snapshot_failures >= 1, "no fenced attempt");
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), before);
    assert!(
        !f.queue.is_empty(),
        "the replacement wrote past a full ring"
    );
    assert!(!f.r.is_poisoned());
    // Still out of space for a while: retries back off (bounded, never a hot loop).
    for _ in 0..30 {
        f.r.tick();
        f.pump();
    }
    let failures = f.r.stats().snapshot_failures;
    assert!(
        (2..=10).contains(&failures),
        "{failures} attempts in 30 ticks (none retried / no backoff)"
    );
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), before);

    // Space freed; the cluster stays idle.
    f.ck.fail_publish = false;
    let healthy = (0..200).any(|_| {
        f.r.tick();
        f.pump();
        f.queue.is_empty()
    });
    assert!(healthy, "fenced reset never retried after ENOSPC cleared");
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(52));
    assert!(snapshot_requires_reset(&mut f));
    assert_eq!(f.r.node().persisted(), 54);
    assert_eq!(max_acked(f.sent_since(mark)), 54);
    f.crash();
    assert_eq!(f.log_end(), (54, 2));
}

/// An explicit checkpoint request is never held back by an earlier transient failure
/// (nor by its backoff): it runs at once, at the same applied index.
#[test]
fn p2_3_explicit_checkpoint_retries_at_once_after_enospc() {
    let mut f = Rig::new(rig_cfg(|c| c.initial_voters = vec![1]));
    f.pump();
    assert!(f.r.node().is_leader());
    let applied = f.r.applied();
    assert!(applied > 0);
    f.ck.fail_publish = true;
    f.r.request_snapshot();
    f.pump();
    assert_eq!(f.r.stats().snapshot_failures, 1);
    assert!(f.r.latest_snapshot().is_none());
    // Same applied index, no tick in between.
    f.ck.fail_publish = false;
    f.r.request_snapshot();
    f.pump();
    assert_eq!(f.r.applied(), applied);
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(applied));
    assert_eq!(f.r.stats().snapshots_published, 1);
}

// ---------------------------------------------------------------------- P2-4

/// Three voters. `A` (1) reopens at snapshot `S = 20`, written with weak compression and
/// now over a lowered publication cap, with a compression level that fits the same state
/// under it. `C` (3) is offline; `A` is elected with lagging `B`'s (2) vote. `A`'s
/// term-start entry cannot commit until `B` catches up, so `applied == newest == S`:
/// `A` must re-encode `S` for transfer (never touching the disk), stream it to `B`, and
/// the commit index advances.
#[test]
fn p2_4_oversized_recovered_snapshot_is_reencoded_for_the_first_transfer() {
    let mut f = Rig::new(rig_cfg(|c| c.zstd_level = -7));
    let rev0 = f.r.mvcc().current_revision().get();
    for k in 0..5u64 {
        let es: Vec<HaEntry> = (1..=4)
            .map(|i| put_entry(1, k * 4 + i, rev0 + k * 4 + i, 8 << 10))
            .collect();
        let prev = (k * 4, if k == 0 { 0 } else { 1 });
        f.step(append(2, 1, prev, k * 4 + 4, es));
        f.pump();
    }
    assert_eq!(f.r.applied(), 20);
    f.r.request_snapshot();
    f.pump();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));
    let on_disk = f.ck.read(20, u64::MAX).unwrap();
    let big = on_disk.len() as u64;
    let (meta, _, _) = decode_snapshot_meta(&on_disk).unwrap();
    let m = f.r.mvcc();
    let small = encode_snapshot(
        &meta,
        m.current_revision(),
        m.compacted_revision(),
        &m.snapshot(),
        3,
    )
    .unwrap()
    .bytes
    .len() as u64;
    assert!(
        small + 4096 < big,
        "level 3 ({small} B) does not beat level -7 ({big} B)"
    );
    let cap = (small + big) / 2;

    f.cfg.zstd_level = 3;
    f.cfg.max_snapshot_file_bytes = cap;
    f.cfg.node.max_snapshot_bytes = cap;
    f.reopen().unwrap();
    f.pump();
    assert_eq!(f.r.applied(), 20);
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));
    assert!(f.r.node().snapshot_source().is_none() && f.r.node().snapshot_source_meta().is_none());
    let on_disk = f.ck.read(20, u64::MAX).unwrap();

    elect(&mut f, 2);
    let term = f.r.node().term();
    assert!(term >= 2);
    assert_eq!(f.r.applied(), 20, "term-start entry committed without B");

    // B holds 1..=5 only: it rejects A's probe; the log below 20 is compacted.
    let prev = f
        .sent
        .iter()
        .rev()
        .find_map(|m| match m.body {
            MsgBody::Append { prev_index, .. } if m.to == 2 => Some(prev_index),
            _ => None,
        })
        .expect("no append to B");
    let mark = f.sent.len();
    f.step(msg(
        2,
        term,
        MsgBody::AppendResp {
            reject: true,
            index: prev,
            hint: 5,
        },
    ));
    f.pump();
    let hb = f.r.config().node.heartbeat_ticks;
    for _ in 0..4 {
        if !chunks_to(f.sent_since(mark), 2).is_empty() {
            break;
        }
        for _ in 0..hb {
            f.r.tick();
        }
        f.pump();
        f.step(msg(2, term, MsgBody::HeartbeatResp { ctx: 0 }));
        f.pump();
    }
    let src = f.r.node().snapshot_source().cloned();
    assert_eq!(
        src.as_ref().map(|b| b.index),
        Some(20),
        "no transfer source re-encoded at S"
    );
    let chunks = chunks_to(f.sent_since(mark), 2);
    assert!(!chunks.is_empty(), "nothing streamed to B");
    let wire = reassemble(&chunks, 20);
    assert!(wire.len() as u64 <= cap, "streamed over the cap");
    let (wm, _, _) = decode_snapshot_meta(&wire).unwrap();
    assert_eq!((wm.index, wm.min_replay_lsn), (20, 0));
    assert!(!wm.requires_reset && !wm.authoritative_membership);
    // The recovery snapshot on disk is untouched.
    assert_eq!(f.ck.read(20, u64::MAX).unwrap(), on_disk);
    assert_eq!(f.r.stats().snapshot_failures, 0);

    // B installs it and acknowledges; then it takes the term-start entry: commit moves.
    f.step(msg(
        2,
        term,
        MsgBody::SnapshotResp {
            index: 20,
            next_offset: wire.len() as u64,
            reject: false,
        },
    ));
    f.pump();
    let last = f.r.node().log().last_index();
    assert!(last > 20);
    f.step(msg(
        2,
        term,
        MsgBody::AppendResp {
            reject: false,
            index: last,
            hint: 0,
        },
    ));
    f.pump();
    assert_eq!(f.r.node().commit(), last, "commit index stuck at S");
    assert_eq!(f.r.applied(), last);
}

// ---------------------------------------------------------------------- P2-5

fn deliver(net: &mut Net, m: Message) -> Vec<Message> {
    let to = m.to;
    let n = net.node(to);
    n.step(m);
    let (mut msgs, jobs) = n.take_ready();
    for j in jobs {
        n.on_persisted(j.seq, j.last());
    }
    msgs.extend(n.take_ready().0);
    msgs
}

/// Delivers `msgs` and everything they cause, until quiet.
fn flood(net: &mut Net, msgs: Vec<Message>) {
    let mut q: VecDeque<Message> = msgs.into();
    let mut budget = 10_000;
    while let Some(m) = q.pop_front() {
        budget -= 1;
        assert!(budget > 0, "message storm");
        if net.nodes.contains_key(&m.to) {
            q.extend(deliver(net, m));
        }
    }
}

/// Five voters, `3`, `4`, `5` offline: the leader holds `matched(2) = 20`, `commit = 10`.
/// `2` restarts (commit hint `0`) with its log `1..=keep`.
fn lagging_commit(keep: u64) -> Net {
    let membership = Membership::with_voters(&[1, 2, 3, 4, 5]);
    let state = NodeState {
        membership: membership.clone(),
        ..NodeState::default()
    };
    let mut net = Net {
        nodes: (1..=5)
            .map(|id| (id, RaftNode::new(Net::cfg(id), state.clone())))
            .collect(),
    };
    for _ in 0..100 {
        if net.node(1).is_leader() {
            break;
        }
        net.node(1).tick();
        net.pump();
    }
    assert!(net.node(1).is_leader());
    let start = net.node(1).log().last_index();
    net.propose(10 - start);
    for id in [3, 4, 5] {
        net.nodes.remove(&id);
    }
    net.propose(10);
    assert_eq!(net.node(1).commit(), 10);
    assert_eq!(net.node(1).match_index(2), Some(20));
    let b = net.nodes.remove(&2).unwrap();
    let mut log = RaftLog::new(0, 0);
    for i in 1..=keep {
        log.push(b.log().entry(i).unwrap().clone());
    }
    let reopened = RaftNode::new(
        Net::cfg(2),
        NodeState {
            hard_state: HardState {
                commit: 0,
                lineage_id: 0,
                ..b.hard_state()
            },
            log,
            membership,
            pending_reset: None,
            watermark: b.watermark(),
        },
    );
    net.nodes.insert(2, reopened);
    net
}

/// One heartbeat from the leader to `2`; returns `2`'s rejection of its commit index.
fn heartbeat_rejection(net: &mut Net) -> Message {
    let hb = net.node(1).config().heartbeat_ticks;
    let mut out = Vec::new();
    for _ in 0..hb {
        net.node(1).tick();
        out.extend(net.node(1).take_ready().0);
    }
    let beat = out
        .into_iter()
        .find(|m| m.to == 2 && matches!(m.body, MsgBody::Heartbeat { commit: 10, .. }))
        .expect("no heartbeat at commit 10");
    deliver(net, beat)
        .into_iter()
        .find(|m| {
            matches!(
                m.body,
                MsgBody::AppendResp {
                    reject: true,
                    index: 10,
                    ..
                }
            )
        })
        .expect("follower did not ask for verification")
}

fn verify_probes(msgs: &[Message]) -> Vec<u64> {
    msgs.iter()
        .filter_map(|m| match m.body {
            MsgBody::Append {
                prev_index,
                ref entries,
                ..
            } if m.to == 2 && entries.is_empty() => Some(prev_index),
            _ => None,
        })
        .collect()
}

/// Two copies of the heartbeat rejection at `10` reach the leader before the follower
/// saw the verification `Append`: the probe goes out at the match index `20`, so the
/// duplicate never passes for a failed verification and the healthy window (`matched =
/// 20`) is never rewound; the follower accepts the probe and commits `1..=10`.
#[test]
fn p2_5_duplicate_heartbeat_rejection_never_rewinds_a_healthy_match() {
    let mut net = lagging_commit(20);
    let rej = heartbeat_rejection(&mut net);
    let mut probes = Vec::new();
    for copy in [rej.clone(), rej] {
        probes.extend(deliver(&mut net, copy));
        assert_eq!(
            net.node(1).match_index(2),
            Some(20),
            "duplicate rewound match"
        );
        assert_eq!(net.node(1).progress(2).unwrap().state, "replicate");
    }
    assert_eq!(
        verify_probes(&probes),
        vec![20, 20],
        "probe not at the match index"
    );
    for p in probes {
        for answer in deliver(&mut net, p) {
            assert!(
                matches!(
                    answer.body,
                    MsgBody::AppendResp {
                        reject: false,
                        index: 20,
                        ..
                    }
                ),
                "{answer:?}"
            );
            let out = deliver(&mut net, answer);
            flood(&mut net, out);
        }
    }
    assert_eq!(net.node(1).match_index(2), Some(20));
    assert_eq!(net.node(2).commit(), 10);
    net.pump();
    assert_eq!(net.node(1).match_index(2), Some(20));
    assert_eq!(net.node(1).progress(2).unwrap().state, "replicate");
}

/// The follower genuinely lost `16..=20`: the probe at the match index is rejected at
/// `20`, which rewinds the match to what it holds (`15`); the leader repairs it and the
/// match is back at `20`.
#[test]
fn p2_5_failed_verification_probe_rewinds_and_repairs() {
    let mut net = lagging_commit(15);
    let rej = heartbeat_rejection(&mut net);
    let probe = deliver(&mut net, rej);
    assert_eq!(verify_probes(&probe), vec![20]);
    let answers: Vec<Message> = probe
        .into_iter()
        .flat_map(|p| deliver(&mut net, p))
        .collect();
    let nack = answers
        .into_iter()
        .find(|m| matches!(m.body, MsgBody::AppendResp { reject: true, .. }))
        .expect("follower accepted a probe beyond its log");
    assert!(matches!(
        nack.body,
        MsgBody::AppendResp {
            index: 20,
            hint: 15,
            ..
        }
    ));
    let repair = deliver(&mut net, nack);
    assert_eq!(
        net.node(1).match_index(2),
        Some(15),
        "genuine loss not rewound"
    );
    assert_eq!(net.node(1).progress(2).unwrap().state, "probe");
    flood(&mut net, repair);
    assert_eq!(net.node(1).match_index(2), Some(20), "never repaired");
    assert_eq!(net.node(2).log().last_index(), 20);
    assert_eq!(net.node(2).commit(), 10);
}
