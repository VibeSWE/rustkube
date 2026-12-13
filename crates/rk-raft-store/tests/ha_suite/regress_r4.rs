//! Regression tests, one (or more) per finding of the Astra 6.2 R4 review of
//! `rk-raft-store-ha`: `P1-1` … `P1-3` (membership / WAL ring safety) and `P2-4` …
//! `P2-6` (snapshot wire form, transfer sources, heartbeat verification).
//!
//! Follower tests reuse the hand-driven [`Rig`] of [`crate::regress_r2`]; `P2-4` / `P2-5`
//! run it as a sole-voter leader streaming to a learner; `P1-1` drives a joiner (`4`)
//! opened by hand; `P2-6` drives bare [`RaftNode`]s against each other.

use std::collections::BTreeMap;

use bytes::Bytes;
use rk_raft_store::ha::log::{HaEntry, RaftLog};
use rk_raft_store::ha::msg::{Message, MsgBody, SnapshotChunk};
use rk_raft_store::ha::node::{HardState, NodeConfig, NodeState, RaftNode, Role};
use rk_raft_store::ha::persist::WalWriter;
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::decode_snapshot_meta;
use rk_raft_store::ha::{ConfChange, HaConfig, Membership, Replica, Request};
use rk_raft_store::{CheckpointStore, EntryKind, Proposal};
use rk_store_api::{StoreError, TxnRequest};

use crate::regress_r2::{
    Rig, append, latest_floor, max_acked, msg, noisy, noops, put_entry, rig_cfg,
    snapshot_requires_reset,
};
use crate::sim::{CLUSTER, Disk, SimCkpts};

// ---------------------------------------------------------------------- helpers

fn key_of(index: u64) -> String {
    format!("/k/{index:08}")
}

fn has_key(r: &Replica, key: &str) -> bool {
    r.mvcc().get_sync(key.as_bytes(), None).unwrap().0.is_some()
}

/// A hand-driven replica with its own disk (any id).
struct Solo {
    r: Replica,
    w: WalWriter<Disk>,
    ck: SimCkpts,
    sent: Vec<Message>,
    responses: Vec<(ReqId, Response)>,
}

impl Solo {
    fn pump(&mut self) {
        for _ in 0..64 {
            let ready = self.r.advance(&mut self.ck);
            let busy = !ready.messages.is_empty() || !ready.persist.is_empty();
            self.sent.extend(ready.messages);
            self.responses.extend(ready.responses);
            if let Some(f) = ready.wal_floor {
                self.w.advance_floor(f).unwrap();
            }
            for job in ready.persist {
                let done = self.w.persist(&job, &mut self.ck).unwrap();
                self.r.on_persisted(done);
            }
            if let Some(t) = ready.snapshot {
                let run = t.run(&mut self.ck);
                self.r.on_snapshot_done(run);
            }
            if !busy {
                return;
            }
        }
    }

    fn step(&mut self, from: u64, term: u64, body: MsgBody) {
        let to = self.r.node().id();
        self.r.step(Message {
            cluster_id: CLUSTER,
            from,
            to,
            term,
            lineage_id: 0,
            body,
        });
    }
}

/// Replica `1` as the sole voter (and so the leader) of a fresh cluster.
fn solo_leader(tune: impl FnOnce(&mut HaConfig)) -> Rig {
    let mut f = Rig::new(rig_cfg(|c| {
        c.initial_voters = vec![1];
        tune(c);
    }));
    f.pump();
    assert!(f.r.node().is_leader());
    f
}

fn submit(f: &mut Rig, id: ReqId, req: Request) {
    f.r.submit(id, req);
    f.pump();
}

fn put(f: &mut Rig, id: ReqId, key: String, value: Bytes) {
    submit(
        f,
        id,
        Request::Propose(Proposal::Txn(TxnRequest::put(key, value))),
    );
}

/// Adds learner `2` (which holds nothing) and rejects the leader's first probe, so the
/// leader needs a snapshot for it.
fn lagging_learner(f: &mut Rig) {
    submit(
        f,
        9_000,
        Request::Conf {
            change: ConfChange::AddLearner(2),
            force: false,
        },
    );
    assert!(f.r.node().membership().is_learner(2));
    let prev = f
        .sent
        .iter()
        .rev()
        .find_map(|m| match m.body {
            MsgBody::Append { prev_index, .. } if m.to == 2 => Some(prev_index),
            _ => None,
        })
        .expect("no probe to the learner");
    let term = f.r.node().term();
    f.step(msg(
        2,
        term,
        MsgBody::AppendResp {
            reject: true,
            index: prev,
            hint: 0,
        },
    ));
    f.pump();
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

/// Reassembles the stream of snapshot `index` (checking the whole-blob CRC).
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

// ---------------------------------------------------------------------- P1-1

/// Node `4` boots as an uninitialized joiner (`initial_voters = []`, no snapshot): it
/// never campaigns, commits or votes until a full-membership `RC` record arrives from
/// the cluster leader, after which it becomes a normal voter of `{1, 2, 3, 4}`.
#[test]
fn p1_1_uninitialized_joiner_never_campaigns_or_votes_until_full_membership() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let mut cfg = HaConfig::new(CLUSTER, 4, &[]);
    cfg.node.boot_nonce = 0x4;
    cfg.max_entry_bytes = 16 << 10;
    let (r, w) = Replica::open(cfg, disk, &mut ck).unwrap();
    let mut n = Solo {
        r,
        w,
        ck,
        sent: Vec::new(),
        responses: Vec::new(),
    };
    n.pump();
    assert_eq!(n.r.applied(), 0);
    assert!(n.r.node().membership().voters().is_empty());
    assert!(!n.r.node().is_leader(), "self-elected on open");

    // Never campaigns, never commits alone.
    for _ in 0..500 {
        n.r.tick();
        n.pump();
    }
    assert_eq!(n.r.node().role(), Role::Follower);
    assert_eq!(n.r.node().stats().elections, 0);
    assert_eq!((n.r.node().term(), n.r.node().commit()), (0, 0));
    n.r.submit(
        1,
        Request::Propose(Proposal::Txn(TxnRequest::put("/x", "y"))),
    );
    n.pump();
    assert!(
        matches!(
            n.responses.as_slice(),
            [(1, Response::Proposal(Err(StoreError::Transient(_))))]
        ),
        "{:?}",
        n.responses
    );

    // Never grants votes while non-voting.
    for pre in [true, false] {
        let mark = n.sent.len();
        n.step(
            1,
            2,
            MsgBody::Vote {
                pre,
                force: false,
                last_index: 3,
                last_term: 1,
            },
        );
        n.pump();
        let granted = n.sent[mark..].iter().find_map(|m| match m.body {
            MsgBody::VoteResp { pre: p, granted } if m.to == 1 && p == pre => Some(granted),
            _ => None,
        });
        assert_eq!(granted, Some(false), "pre = {pre}");
    }

    // Leader 1 replicates entries including a full-membership RC record: 4 becomes a
    // voter of `{1, 2, 3, 4}` with learner `5`.
    let full = Membership::with_voters(&[1, 2, 3, 4])
        .apply(ConfChange::AddLearner(5))
        .unwrap();
    let term = n.r.node().term().max(2);
    let mut entries = noops(term, 1..=3);
    entries.push(HaEntry::conf(term, 4, ConfChange::AddLearner(5), &full));
    n.step(
        1,
        term,
        MsgBody::Append {
            prev_index: 0,
            prev_term: 0,
            commit: 4,
            entries,
        },
    );
    n.pump();
    assert_eq!(n.r.applied(), 4);
    assert_eq!(n.r.node().membership().voters(), &[1, 2, 3, 4][..]);
    assert_eq!(n.r.node().membership().learners(), &[5][..]);

    // A normal voter now: campaigns when the leader goes silent (never winning alone:
    // quorum 3) and grants a vote to an up-to-date voter candidate.
    for _ in 0..200 {
        n.r.tick();
        n.pump();
    }
    assert!(n.r.node().stats().elections > 0, "never campaigned");
    assert!(!n.r.node().is_leader());
    let mark = n.sent.len();
    n.step(
        2,
        n.r.node().term() + 1,
        MsgBody::Vote {
            pre: false,
            force: false,
            last_index: 4,
            last_term: term,
        },
    );
    n.pump();
    assert!(
        n.sent[mark..].iter().any(|m| matches!(
            m.body,
            MsgBody::VoteResp {
                pre: false,
                granted: true
            }
        ) && m.to == 2),
        "voter refused an up-to-date voter candidate"
    );
}

// ---------------------------------------------------------------------- P1-2

/// The follower's ring is full of an old uncommitted term-1 suffix `51..`; a term-2
/// leader sends a committed replacement from 51. The replacement cannot be written and
/// no ordinary snapshot may cover the overwrite: the follower takes a synchronous fenced
/// reset snapshot, frees the ring, persists the replacement and converges — and a crash
/// never resurrects the old suffix.
#[test]
fn p1_2_full_ring_with_a_committed_overwrite_recovers_via_a_fenced_reset_snapshot() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 50, noops(1, 1..=50)));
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
    assert!(!f.queue.is_empty());
    let old_tip = last;

    // Term 2 replaces 51.. (committed through 52) — no snapshot is sent.
    let rev0 = f.r.mvcc().current_revision().get();
    let repl: Vec<HaEntry> = (51..=54)
        .map(|i| put_entry(2, i, rev0 + i - 50, 1 << 10))
        .collect();
    let mark = f.sent.len();
    f.step(append(3, 2, (50, 1), 52, repl));
    f.pump();
    assert_eq!(
        f.r.latest_snapshot().map(|b| b.index),
        Some(52),
        "no fenced reset snapshot"
    );
    assert!(snapshot_requires_reset(&mut f));
    assert!(
        f.queue.is_empty(),
        "the replacement is still stuck behind the ring"
    );
    assert_eq!(f.r.node().persisted(), 54);
    assert!(!f.r.node().reset_outstanding());
    assert!(!f.r.node().stale_suffix_outstanding());
    assert_eq!(max_acked(f.sent_since(mark)), 54);
    assert!(has_key(&f.r, &key_of(51)) && has_key(&f.r, &key_of(52)));

    // Converges.
    let es: Vec<HaEntry> = (55..=56)
        .map(|i| put_entry(2, i, rev0 + i - 50, 1 << 10))
        .collect();
    f.step(append(3, 2, (54, 2), 56, es));
    f.pump();
    assert_eq!((f.r.applied(), f.r.node().persisted()), (56, 56));

    // A crash replays the term-2 history only.
    f.crash();
    assert_eq!(f.log_end(), (56, 2));
    assert_eq!(f.r.node().log().snapshot_index(), 52);
    for i in 53..=56 {
        assert_eq!(f.r.node().log().term(i), Some(2));
    }
    assert_eq!(f.r.node().log().term(old_tip), None);
    assert_eq!(f.r.applied(), 56);
    assert!(!has_key(&f.r, &key_of(old_tip)), "old suffix resurrected");
}

// ---------------------------------------------------------------------- P1-3

/// The ring fills with uncommitted entries (no snapshot possible), the replica restarts
/// (`jobs` = one synthetic span ending at `K`), and the next `Append` commits `K` while
/// carrying a write that hits `RingFull`. The local snapshot at `K` must release the whole
/// recovered span, so the write lands.
#[test]
fn p1_3_snapshot_at_the_recovered_tip_releases_the_whole_recovered_wal() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    let rev0 = f.r.mvcc().current_revision().get();
    let mut last = 0;
    while f.ring_full == 0 {
        let es: Vec<HaEntry> = (1..=2)
            .map(|k| put_entry(1, last + k, rev0 + last + k, 8 << 10))
            .collect();
        f.step(append(2, 1, (last, if last == 0 { 0 } else { 1 }), 0, es));
        last += 2;
        f.pump();
        assert!(last < 400, "ring never filled");
    }
    assert_eq!(f.r.applied(), 0);
    f.crash(); // the stuck job is lost
    let k = f.r.node().log().last_index();
    let wal_last = f.wal.wal().durable_index();
    assert!(f.r.latest_snapshot().is_none());

    // Commit K, plus a write the full ring cannot take.
    let es: Vec<HaEntry> = (1..=2)
        .map(|j| put_entry(1, k + j, rev0 + k + j, 8 << 10))
        .collect();
    let mark = f.sent.len();
    f.step(append(2, 1, (k, 1), k, es));
    f.pump();
    assert!(f.ring_full >= 2, "the write did not hit RingFull");
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(k));
    let floor = latest_floor(&mut f);
    assert!(
        floor >= wal_last,
        "floor {floor} keeps the recovered span (end {wal_last})"
    );
    assert!(
        f.queue.is_empty(),
        "the write wedged behind the recovered WAL"
    );
    assert_eq!(f.r.node().persisted(), k + 2);
    assert_eq!(max_acked(f.sent_since(mark)), k + 2);

    f.crash();
    assert_eq!(f.log_end(), (k + 2, 1));
    assert_eq!(f.r.node().log().snapshot_index(), k);
}

// ---------------------------------------------------------------------- P2-4

/// A local snapshot records a nonzero replay floor (flag bit 1) in its file; streaming it
/// to a peer sends the wire form: flag bit 1 clear, no `min_replay_lsn`.
#[test]
fn p2_4_streamed_snapshots_never_carry_the_local_replay_floor() {
    let mut f = solo_leader(|_| {});
    for i in 0..10 {
        put(&mut f, i, format!("/p/{i}"), Bytes::from_static(b"v"));
    }
    f.r.request_snapshot();
    f.pump();
    let index = f.r.latest_snapshot().unwrap().index;
    let file = f.ck.read(index, u64::MAX).unwrap();
    let (on_disk, _, _) = decode_snapshot_meta(&file).unwrap();
    assert!(
        on_disk.min_replay_lsn > 0,
        "local snapshot without a replay floor"
    );
    assert_eq!(file[6] & 2, 2);
    assert_eq!(f.r.min_replay_lsn(), on_disk.min_replay_lsn);

    let mark = f.sent.len();
    lagging_learner(&mut f);
    let chunks = chunks_to(f.sent_since(mark), 2);
    assert!(!chunks.is_empty(), "no snapshot streamed");
    let wire = reassemble(&chunks, index);
    // Only the lineage (flag bit 2) travels; the local-only bits 1 and 3 never do.
    assert_eq!(wire[6..8], [4, 0], "local flag bits sent on the wire");
    let (m, _, _) = decode_snapshot_meta(&wire).unwrap();
    assert_eq!((m.index, m.min_replay_lsn), (index, 0));
}

// ---------------------------------------------------------------------- P2-5

/// A legacy snapshot over the (lowered) publication cap recovers but is never streamed;
/// once a smaller snapshot exists, the lagging learner gets it — and a transfer whose
/// chunk is rejected switches to the newest snapshot instead of looping on a stale one.
#[test]
fn p2_5_oversized_legacy_snapshot_never_pins_outbound_transfers() {
    let mut f = solo_leader(|_| {});
    for i in 0..20u64 {
        put(&mut f, i, format!("/b/{i:04}"), noisy(i, 8 << 10));
    }
    f.r.request_snapshot();
    f.pump();
    let big = f.r.latest_snapshot().unwrap().index;
    let cap = 64u64 << 10;
    assert!(f.r.latest_snapshot().unwrap().wire_len > cap);

    f.cfg.max_snapshot_file_bytes = cap;
    f.cfg.node.max_snapshot_bytes = cap;
    f.reopen().unwrap();
    f.pump();
    assert!(f.r.node().is_leader());
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(big));
    assert!(
        f.r.node().snapshot_source().is_none() && f.r.node().snapshot_source_meta().is_none(),
        "oversized legacy snapshot registered as a send source"
    );

    // The learner needs a snapshot: the oversized one is never streamed (the fresh one
    // it triggers is still over the cap and fails, once).
    let mark = f.sent.len();
    lagging_learner(&mut f);
    for _ in 0..20 {
        f.r.tick();
        f.pump();
    }
    assert!(
        chunks_to(f.sent_since(mark), 2).is_empty(),
        "oversized blob streamed"
    );
    let failures = f.r.stats().snapshot_failures;
    assert_eq!(failures, 1, "the triggered snapshot is retried in a loop");

    // Shrink the state and publish a small snapshot (the learner's pending request may
    // already publish — and start streaming — one as soon as the state fits the cap).
    for i in 0..20u64 {
        submit(
            &mut f,
            100 + i,
            Request::Propose(Proposal::Txn(TxnRequest::delete(
                format!("/b/{i:04}"),
                None,
            ))),
        );
    }
    let head = f.r.mvcc().current_revision();
    submit(&mut f, 200, Request::Propose(Proposal::Compact(head)));
    f.r.request_snapshot();
    f.pump();
    let small = f.r.latest_snapshot().unwrap();
    assert!(small.index > big && small.wire_len <= cap);
    assert_eq!(
        f.r.node().snapshot_source_meta().map(|b| b.index),
        Some(small.index)
    );

    // Whatever stream is under way restarts with the newest snapshot on a rejection;
    // with none, the learner's next heartbeat answer starts it.
    let term = f.r.node().term();
    let inflight = chunks_to(&f.sent, 2).last().map(|c| c.index);
    let mark = f.sent.len();
    match inflight {
        Some(i) if i < small.index => f.step(msg(
            2,
            term,
            MsgBody::SnapshotResp {
                index: i,
                next_offset: 0,
                reject: true,
            },
        )),
        _ => f.step(msg(2, term, MsgBody::HeartbeatResp { ctx: 0 })),
    }
    f.pump();
    let chunks = chunks_to(f.sent_since(mark), 2);
    assert!(!chunks.is_empty() && chunks.iter().all(|c| c.index == small.index));

    // A newer snapshot is published mid-transfer; the learner rejects a chunk of the old
    // one: the stream restarts with the newest.
    put(&mut f, 300, "/c/1".into(), Bytes::from_static(b"v"));
    f.r.request_snapshot();
    f.pump();
    let newer = f.r.latest_snapshot().unwrap();
    assert!(newer.index > small.index);
    let mark = f.sent.len();
    f.step(msg(
        2,
        term,
        MsgBody::SnapshotResp {
            index: small.index,
            next_offset: 0,
            reject: true,
        },
    ));
    f.pump();
    let chunks = chunks_to(f.sent_since(mark), 2);
    assert!(
        !chunks.is_empty() && chunks.iter().all(|c| c.index == newer.index),
        "stale snapshot re-streamed: {:?}",
        chunks.iter().map(|c| c.index).collect::<Vec<_>>()
    );
    let total = reassemble(&chunks, newer.index).len() as u64;
    f.step(msg(
        2,
        term,
        MsgBody::SnapshotResp {
            index: newer.index,
            next_offset: total,
            reject: false,
        },
    ));
    f.pump();
    assert!(f.r.node().progress(2).unwrap().matched >= newer.index);
    assert_ne!(f.r.node().progress(2).unwrap().state, "snapshot");
    assert!(
        chunks_to(&f.sent, 2).iter().all(|c| c.index != big),
        "oversized blob streamed"
    );
}

// ---------------------------------------------------------------------- P2-6

/// Bare consensus cores; every persist job completes at once; messages to absent nodes
/// are dropped.
pub(crate) struct Net {
    pub(crate) nodes: BTreeMap<u64, RaftNode>,
}

impl Net {
    pub(crate) fn cfg(id: u64) -> NodeConfig {
        let mut c = NodeConfig::new(CLUSTER, id);
        c.boot_nonce = id;
        c.check_quorum = false;
        c
    }

    pub(crate) fn pump(&mut self) {
        for _ in 0..10_000 {
            let mut out: Vec<Message> = Vec::new();
            for n in self.nodes.values_mut() {
                let (msgs, jobs) = n.take_ready();
                out.extend(msgs);
                for j in jobs {
                    n.on_persisted(j.seq, j.last());
                }
                let (msgs, _) = n.take_ready();
                out.extend(msgs);
            }
            if out.is_empty() {
                return;
            }
            for m in out {
                if let Some(n) = self.nodes.get_mut(&m.to) {
                    n.step(m);
                }
            }
        }
        panic!("message storm");
    }

    pub(crate) fn node(&mut self, id: u64) -> &mut RaftNode {
        self.nodes.get_mut(&id).unwrap()
    }

    pub(crate) fn propose(&mut self, n: u64) {
        let a = self.node(1);
        for _ in 0..n {
            let (term, index) = a.next_entry_pos();
            a.append(HaEntry::store(term, index, EntryKind::Noop).unwrap())
                .unwrap();
        }
        self.pump();
    }
}

/// Five voters; `3`, `4`, `5` go offline after entry 10 commits, so the leader holds
/// `matched(2) = last = 20` with `commit = 10`. Follower `2` restarts with `1..=20` and a
/// commit hint of `0` (nothing applied, nothing verified) and only heartbeats arrive: its
/// rejection at the heartbeat's commit `10` is below the match index, yet the leader must
/// answer it with a verification `Append` so `2` commits `1..=10` on the next round trip.
#[test]
fn p2_6_heartbeat_verification_below_the_match_index_is_answered() {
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
    assert_eq!(net.node(1).commit(), 10);
    for id in [3, 4, 5] {
        net.nodes.remove(&id);
    }
    net.propose(10);
    assert_eq!(net.node(1).commit(), 10);
    assert_eq!(net.node(1).match_index(2), Some(20));
    assert_eq!(net.node(1).progress(2).unwrap().state, "replicate");

    // 2 restarts: full log, commit hint 0.
    let b = net.nodes.remove(&2).unwrap();
    let mut log = RaftLog::new(0, 0);
    for i in 1..=20 {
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
    assert_eq!(reopened.commit(), 0);
    net.nodes.insert(2, reopened);

    // Heartbeats only (no new writes).
    let hb = net.node(1).config().heartbeat_ticks;
    for _ in 0..hb {
        net.node(1).tick();
        net.pump();
    }
    assert_eq!(
        net.node(2).commit(),
        10,
        "committed prefix never verified / applied"
    );
    assert!(net.node(2).committed_entry(10).is_some());
    assert_eq!(net.node(1).match_index(2), Some(20), "match rewound");
    assert_eq!(net.node(1).progress(2).unwrap().state, "replicate");

    // A stale Append rejection below the match index is still ignored.
    let term = net.node(1).term();
    net.node(1).step(Message {
        cluster_id: CLUSTER,
        from: 2,
        to: 1,
        term,
        lineage_id: 0,
        body: MsgBody::AppendResp {
            reject: true,
            index: 5,
            hint: 4,
        },
    });
    assert_eq!(net.node(1).match_index(2), Some(20));
    assert_eq!(net.node(1).progress(2).unwrap().state, "replicate");
}

// ---------------------------------------------------------------------- open race

/// A sole voter is leader as soon as `Replica::open` returns; a write submitted before the
/// first `advance` waits for the term-start entry and must not be failed by the stale
/// "leader unknown" event of its own boot campaign.
#[test]
fn sole_voter_write_before_the_first_advance_is_not_refused() {
    let cfg = rig_cfg(|c| c.initial_voters = vec![1]);
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    let (r, w) = Replica::open(cfg, disk, &mut ck).unwrap();
    assert!(r.node().is_leader());
    let mut n = Solo {
        r,
        w,
        ck,
        sent: Vec::new(),
        responses: Vec::new(),
    };
    n.r.submit(
        1,
        Request::Propose(Proposal::Txn(TxnRequest::put("/x", "y"))),
    );
    n.pump();
    assert!(
        matches!(n.responses.as_slice(), [(1, Response::Proposal(Ok(_)))]),
        "{:?}",
        n.responses
    );
}
