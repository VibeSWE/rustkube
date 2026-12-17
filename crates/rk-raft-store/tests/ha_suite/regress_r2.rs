//! Regression tests, one (or more) per finding of the Astra 6.2 R2 review of
//! `rk-raft-store-ha`: `P1-1` … `P1-7` (consensus / WAL / snapshot safety) and `P2-8`,
//! `P2-9`.
//!
//! Most drive a single follower [`Replica`] by hand ([`Rig`]): leader traffic is
//! injected as messages, every WAL job goes through the production durable protocol
//! ([`WalWriter::persist`]: sidecar → WAL → watermark → report) unless a test crashes
//! before it, and a "crash" simply drops the replica and its writer and reopens both
//! from the surviving disk + snapshot store.

use std::collections::VecDeque;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_mvcc_cacher::MvccCacher;
use rk_raft_store::ha::log::HaEntry;
use rk_raft_store::ha::msg::{Message, MsgBody, SnapshotChunk};
use rk_raft_store::ha::node::{
    DEFAULT_MAX_SNAPSHOT_BYTES, HardState, LogMark, NodeConfig, PersistJob, Role,
};
use rk_raft_store::ha::persist::{
    PersistFailure, ReplayBase, WalWriter, load_hard_state, superseded_jobs,
};
use rk_raft_store::ha::replica::{ReqId, Response};
use rk_raft_store::ha::snapshot::{HaSnapMeta, decode_snapshot_meta, encode_snapshot};
use rk_raft_store::ha::{
    ConfChange, HaConfig, HaRaftStore, HaStoreConfig, Membership, RaftTransport, Replica, Request,
};
use rk_raft_store::{CheckpointStore, EntryKind, Proposal, PutEntry};
use rk_store_api::{KvStore, Revision, TxnRequest};
use rk_wal::ChainBreakPolicy;

use crate::sim::{CLUSTER, Cluster, ClusterSpec, Disk, SimCkpts};

// ---------------------------------------------------------------------- rig

/// Replica `1` of the voters `{1, 2, 3}` (or as configured), driven by hand.
pub(crate) struct Rig {
    pub(crate) cfg: HaConfig,
    pub(crate) disk: Disk,
    pub(crate) ck: SimCkpts,
    pub(crate) r: Replica,
    pub(crate) wal: WalWriter<Disk>,
    /// Jobs handed out by the replica, not yet durable (in order).
    pub(crate) queue: VecDeque<PersistJob>,
    /// Every message the replica sent.
    pub(crate) sent: Vec<Message>,
    /// `RingFull` reports so far.
    pub(crate) ring_full: u64,
}

pub(crate) fn rig_cfg(tune: impl FnOnce(&mut HaConfig)) -> HaConfig {
    let mut cfg = HaConfig::new(CLUSTER, 1, &[1, 2, 3]);
    cfg.node.boot_nonce = 0xB007;
    cfg.max_entry_bytes = 16 << 10;
    cfg.checkpoint_every_entries = 0;
    cfg.log_retain_entries = 4;
    tune(&mut cfg);
    cfg
}

impl Rig {
    /// A 240 KiB WAL ring (`4 × 64 KiB` segments).
    pub(crate) fn new(cfg: HaConfig) -> Self {
        let disk = Disk::new(64 << 10, 4);
        let mut ck = SimCkpts::default();
        let (r, wal) = Replica::open(cfg.clone(), disk.clone(), &mut ck).unwrap();
        Rig {
            cfg,
            disk,
            ck,
            r,
            wal,
            queue: VecDeque::new(),
            sent: Vec::new(),
            ring_full: 0,
        }
    }

    /// The replica a power cut right now would recover (on copies: `self` goes on).
    pub(crate) fn crash_image(&self) -> Replica {
        let mut ck = SimCkpts {
            inner: self.ck.inner.clone(),
            ..SimCkpts::default()
        };
        Replica::open(self.cfg.clone(), self.disk.fork(), &mut ck)
            .unwrap()
            .0
    }

    /// Power cut: every job not yet durable is lost; reopen from disk + snapshots.
    pub(crate) fn crash(&mut self) {
        self.reopen().unwrap();
    }

    pub(crate) fn reopen(&mut self) -> rk_raft_store::Result<()> {
        self.queue.clear();
        let (r, wal) = Replica::open(self.cfg.clone(), self.disk.clone(), &mut self.ck)?;
        self.r = r;
        self.wal = wal;
        Ok(())
    }

    pub(crate) fn step(&mut self, m: Message) {
        self.r.step(m);
    }

    /// One `advance`: sends recorded, floor applied (before new jobs, like production),
    /// jobs queued, a snapshot task run inline. Nothing is written.
    pub(crate) fn advance(&mut self) -> bool {
        let ready = self.r.advance(&mut self.ck);
        let busy = !ready.messages.is_empty() || !ready.persist.is_empty();
        self.sent.extend(ready.messages);
        if let Some(f) = ready.wal_floor {
            self.wal.advance_floor(f).unwrap();
        }
        self.queue.extend(ready.persist);
        let snap = ready.snapshot.is_some();
        if let Some(task) = ready.snapshot {
            let run = task.run(&mut self.ck);
            self.r.on_snapshot_done(run);
        }
        busy || snap
    }

    /// Writes queued jobs in order until the ring is full; `true` when one was written.
    /// Jobs a queued reset marker supersedes are dropped first, like the production
    /// writer ([`superseded_jobs`]).
    pub(crate) fn write(&mut self) -> bool {
        let mut wrote = false;
        let superseded = superseded_jobs(self.queue.iter());
        self.queue.drain(..superseded);
        while let Some(job) = self.queue.front() {
            match self.wal.persist(job, &mut self.ck) {
                Ok(done) => {
                    self.r.on_persisted(done);
                    self.queue.pop_front();
                    wrote = true;
                }
                Err(PersistFailure::RingFull) => {
                    self.ring_full += 1;
                    self.r.on_ring_full();
                    break;
                }
                Err(PersistFailure::Fatal(e)) => panic!("fatal WAL failure: {e}"),
            }
        }
        wrote
    }

    /// Advances and writes until quiescent (or the ring stays full).
    pub(crate) fn pump(&mut self) {
        for _ in 0..64 {
            let a = self.advance();
            let w = self.write();
            if !a && !w {
                return;
            }
        }
    }

    pub(crate) fn log_end(&self) -> (u64, u64) {
        let l = self.r.node().log();
        (l.last_index(), l.last_term())
    }

    /// Messages sent since `from` (an index into `sent`).
    pub(crate) fn sent_since(&self, from: usize) -> &[Message] {
        &self.sent[from..]
    }
}

/// Cluster lineage of the rig's `[1, 2, 3]` bootstrap: every fixture snapshot carries
/// it (an HA wire snapshot without a lineage is refused since R16).
pub(crate) fn rig_lineage() -> u64 {
    rk_raft_store::ha::lineage::fresh(CLUSTER, &[1, 2, 3])
}

pub(crate) fn msg(from: u64, term: u64, body: MsgBody) -> Message {
    Message {
        cluster_id: CLUSTER,
        from,
        to: 1,
        term,
        lineage_id: 0,
        body,
    }
}

pub(crate) fn append(
    from: u64,
    term: u64,
    prev: (u64, u64),
    commit: u64,
    entries: Vec<HaEntry>,
) -> Message {
    msg(
        from,
        term,
        MsgBody::Append {
            prev_index: prev.0,
            prev_term: prev.1,
            commit,
            entries,
        },
    )
}

pub(crate) fn noops(term: u64, range: std::ops::RangeInclusive<u64>) -> Vec<HaEntry> {
    range
        .map(|i| HaEntry::store(term, i, EntryKind::Noop).unwrap())
        .collect()
}

/// ~`len` bytes that zstd cannot shrink much.
pub(crate) fn noisy(i: u64, len: usize) -> Bytes {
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

/// A `Put` of a fresh key at revision `rev` (exactly what a leader would replicate when
/// `rev - 1` is the applied head).
pub(crate) fn put_entry(term: u64, index: u64, rev: u64, len: usize) -> HaEntry {
    HaEntry::store(
        term,
        index,
        EntryKind::Put(PutEntry {
            key: Bytes::from(format!("/k/{index:08}")),
            value: noisy(index, len),
            create_rev: Revision(rev),
            mod_rev: Revision(rev),
            version: 1,
            lease_ttl_secs: None,
        }),
    )
    .unwrap()
}

pub(crate) fn append_resps(sent: &[Message]) -> Vec<(bool, u64)> {
    sent.iter()
        .filter_map(|m| match m.body {
            MsgBody::AppendResp { reject, index, .. } => Some((reject, index)),
            _ => None,
        })
        .collect()
}

pub(crate) fn max_acked(sent: &[Message]) -> u64 {
    append_resps(sent)
        .into_iter()
        .filter(|&(reject, _)| !reject)
        .map(|(_, i)| i)
        .max()
        .unwrap_or(0)
}

pub(crate) fn snapshot_acked(sent: &[Message], index: u64) -> bool {
    sent.iter().any(
        |m| matches!(m.body, MsgBody::SnapshotResp { index: i, reject: false, .. } if i == index),
    )
}

/// A complete snapshot `(index, term)` of `state`'s keyspace, as one chunk from `from`.
pub(crate) fn snapshot_msg(from: u64, term: u64, index: u64, state: &Replica) -> Message {
    let m = state.mvcc();
    let meta = HaSnapMeta {
        cluster_id: CLUSTER,
        index,
        term,
        wal_floor: 0,
        membership: Membership::with_voters(&[1, 2, 3]),
        requires_reset: false,
        min_replay_lsn: 0,
        authoritative_membership: false,
        lineage_id: rig_lineage(),
    };
    let snap = m.snapshot();
    let blob = encode_snapshot(
        &meta,
        m.current_revision(),
        m.compacted_revision(),
        &snap,
        1,
    )
    .unwrap();
    snapshot_chunk(from, term, &blob.bytes)
}

pub(crate) fn empty_snapshot_msg(from: u64, term: u64, index: u64) -> Message {
    let m = MvccCacher::new();
    let meta = HaSnapMeta {
        cluster_id: CLUSTER,
        index,
        term,
        wal_floor: 0,
        membership: Membership::with_voters(&[1, 2, 3]),
        requires_reset: false,
        min_replay_lsn: 0,
        authoritative_membership: false,
        lineage_id: rig_lineage(),
    };
    let snap = m.snapshot();
    let blob = encode_snapshot(
        &meta,
        KvStore::current_revision(&m),
        KvStore::compacted_revision(&m),
        &snap,
        1,
    )
    .unwrap();
    snapshot_chunk(from, term, &blob.bytes)
}

pub(crate) fn snapshot_chunk(from: u64, term: u64, bytes: &Bytes) -> Message {
    let (meta, _, _) = decode_snapshot_meta(bytes).unwrap();
    msg(
        from,
        term,
        MsgBody::Snapshot(SnapshotChunk {
            index: meta.index,
            term: meta.term,
            total_len: bytes.len() as u64,
            total_crc: rk_wal::crc32c(bytes),
            offset: 0,
            data: bytes.clone(),
        }),
    )
}

pub(crate) fn vote_req(from: u64, term: u64, last: (u64, u64), pre: bool) -> Message {
    msg(
        from,
        term,
        MsgBody::Vote {
            pre,
            force: false,
            last_index: last.0,
            last_term: last.1,
        },
    )
}

pub(crate) fn vote_granted(sent: &[Message], to: u64, pre: bool) -> Option<bool> {
    sent.iter().find_map(|m| match m.body {
        MsgBody::VoteResp { pre: p, granted } if m.to == to && p == pre => Some(granted),
        _ => None,
    })
}

pub(crate) fn latest_floor(f: &mut Rig) -> u64 {
    let idx = f.r.latest_snapshot().unwrap().index;
    let raw = f.ck.read(idx, u64::MAX).unwrap();
    decode_snapshot_meta(&raw).unwrap().0.wal_floor
}

// ---------------------------------------------------------------------- P1-1

/// The follower durably holds `1..=120` of term 1; a term-2 leader replaces `51..=100`
/// in memory only, then installs a snapshot at `(100, 2)`. The in-memory log matches the
/// snapshot, but the WAL still holds the old `101..=120`: a crash before the
/// replacement / reset marker reaches the disk must recover exactly `(100, 2)` and never
/// re-attach the old suffix.
#[test]
fn p1_1_installed_snapshot_never_reattaches_a_conflicting_durable_suffix() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 0, noops(1, 1..=120)));
    f.pump();
    assert_eq!(f.r.node().persisted(), 120);

    // Term 2: the replacement 51..=100 stays in memory (its jobs are never written).
    f.step(append(3, 2, (50, 1), 0, noops(2, 51..=100)));
    f.advance();
    assert_eq!(f.log_end(), (100, 2));
    assert_eq!(f.r.node().persisted(), 50);
    let snap = snapshot_msg(3, 2, 100, &f.r);
    f.step(snap);
    f.advance();
    assert_eq!(f.r.stats().snapshots_installed, 1);
    assert!(f.r.node().reset_outstanding());

    f.crash(); // before any of it is durable
    let log = f.r.node().log();
    assert_eq!(
        (log.snapshot_index(), log.last_index(), log.last_term()),
        (100, 100, 2),
        "the old term-1 suffix 101..=120 was re-attached to the snapshot"
    );
    assert!(log.is_empty());
    assert!(
        f.r.node().reset_outstanding(),
        "the reset marker is still owed"
    );

    // The reset marker goes first; new entries above the snapshot replay after it.
    f.step(append(3, 2, (100, 2), 0, noops(2, 101..=105)));
    f.pump();
    assert!(!f.r.node().reset_outstanding());
    f.crash();
    assert_eq!(f.log_end(), (105, 2));
    assert_eq!(f.r.node().log().term(101), Some(2));
}

/// A locally generated snapshot never covers entries beyond the durable log (applied
/// entries whose WAL jobs are still pending) — only a full ring may force one, and then
/// the WAL above it holds nothing but the current history.
#[test]
fn p1_1_local_snapshot_never_covers_unpersisted_entries() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 10, noops(1, 1..=12)));
    f.r.request_snapshot();
    f.advance();
    assert_eq!((f.r.applied(), f.r.node().persisted()), (10, 0));
    assert!(
        f.r.latest_snapshot().is_none(),
        "snapshot of entries that are not durable"
    );
    f.write();
    f.advance();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(10));
    assert!(!snapshot_requires_reset(&mut f));

    // Ring full while applied > persisted: the only way out is a snapshot at `applied`.
    f.step(append(2, 1, (12, 1), 20, noops(1, 13..=22)));
    f.advance();
    assert_eq!((f.r.applied(), f.r.node().persisted()), (20, 12));
    f.r.on_ring_full();
    f.advance();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));
    // No overwrite outstanding: the WAL above it is the current history only.
    assert!(!snapshot_requires_reset(&mut f));
    let early = f.crash_image();
    assert_eq!(early.node().log().snapshot_index(), 20);
    f.pump();
    assert_eq!(f.r.node().persisted(), 22);
    assert_eq!(max_acked(&f.sent), 22);
    f.crash();
    assert_eq!(f.log_end(), (22, 1));
}

/// While a leader overwrite is not durable yet, the WAL may still replay the old
/// conflicting suffix above a local snapshot at the commit index. Since Astra 6.2 R3
/// (P1-4) a background snapshot never carries `requires_reset` for it: the old suffix
/// only ever replays as a whole, consistent older history (never mixed with the new
/// one, which a lost overwrite simply never reached), and the entries the overwrite
/// writes count — and are acknowledged — as soon as they are durable, with no reset
/// marker a crash could lose them behind.
#[test]
fn p1_1_local_snapshot_with_an_outstanding_overwrite_never_needs_a_reset_barrier() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 20, noops(1, 1..=30)));
    f.pump();
    assert_eq!((f.r.applied(), f.r.node().persisted()), (20, 30));
    // Term 2 overwrites 21.. in memory only.
    f.step(append(3, 2, (20, 1), 20, noops(2, 21..=25)));
    f.advance();
    assert!(f.r.node().stale_suffix_outstanding());
    let stuck = f.queue.len();
    f.r.request_snapshot();
    f.advance();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(20));
    assert!(!snapshot_requires_reset(&mut f));
    assert!(!f.r.node().reset_outstanding());
    // A crash now recovers the older history as a whole: snapshot 20 + term-1 21..=30.
    let early = f.crash_image();
    let log = early.node().log();
    assert_eq!(
        (log.snapshot_index(), log.last_index(), log.last_term()),
        (20, 30, 1)
    );
    // The overwrite jobs complete: they count (and are acknowledged) at once.
    let mark = f.sent.len();
    for _ in 0..stuck {
        let job = f.queue.pop_front().unwrap();
        let done = f.wal.persist(&job, &mut f.ck).unwrap();
        f.r.on_persisted(done);
    }
    f.advance();
    assert!(!f.r.node().stale_suffix_outstanding());
    assert_eq!(f.r.node().persisted(), 25);
    assert_eq!(max_acked(f.sent_since(mark)), 25);
    f.crash();
    assert_eq!(f.log_end(), (25, 2));
    assert_eq!(f.r.node().log().snapshot_index(), 20);
}

pub(crate) fn snapshot_requires_reset(f: &mut Rig) -> bool {
    let idx = f.r.latest_snapshot().unwrap().index;
    let raw = f.ck.read(idx, u64::MAX).unwrap();
    decode_snapshot_meta(&raw).unwrap().0.requires_reset
}

// ---------------------------------------------------------------------- P1-2

/// Replica 1 (B) and 2 (A) durably hold entry 11 of term 1 and B acknowledged it; C (3)
/// is behind. `TruncateToPrefix` drops B's WAL tail on restart: B still refuses C's vote
/// in term 2 (and never campaigns itself while behind), grants A's, and A heals it.
#[test]
fn p1_2_truncated_voter_never_elects_a_leader_missing_an_acknowledged_entry() {
    let mut b = Rig::new(rig_cfg(|c| {
        c.chain_break = ChainBreakPolicy::TruncateToPrefix;
    }));
    b.step(append(2, 1, (0, 0), 0, noops(1, 1..=10)));
    b.pump();
    let before = b.disk.store().images().to_vec();
    b.step(append(2, 1, (10, 1), 0, noops(1, 11..=11)));
    b.pump();
    assert_eq!(max_acked(&b.sent), 11);
    assert_eq!(
        load_hard_state(&mut b.ck).unwrap().watermark,
        LogMark::at(11, 1),
        "watermark durable before the ack"
    );

    // Tear exactly the records of the last job (its bytes differ from `before`).
    {
        let mut st = b.disk.store();
        let mut torn = 0;
        for (slot, old) in before.iter().enumerate() {
            let img = st.image_mut(slot as u32).unwrap();
            if let Some(first) = img.iter().zip(old).position(|(a, b)| a != b) {
                for byte in img.iter_mut().skip(first) {
                    *byte ^= 0x5A;
                }
                torn += 1;
            }
        }
        assert!(torn > 0);
    }
    b.crash();
    assert_eq!(b.log_end(), (10, 1), "the tail was truncated");
    assert!(b.r.node().behind_watermark());

    // B never campaigns while behind its watermark.
    let mark = b.sent.len();
    for _ in 0..200 {
        b.r.tick();
        b.advance();
    }
    assert_eq!(b.r.node().role(), Role::Follower);
    assert!(
        !b.sent_since(mark)
            .iter()
            .any(|m| matches!(m.body, MsgBody::Vote { .. })),
        "campaigned with a log behind its watermark"
    );

    // C (behind entry 11) asks for B's vote in term 2: refused (pre-vote and vote).
    let mark = b.sent.len();
    b.step(vote_req(3, 2, (10, 1), true));
    b.step(vote_req(3, 2, (10, 1), false));
    b.pump();
    let sent = b.sent_since(mark).to_vec();
    assert_eq!(vote_granted(&sent, 3, true), Some(false), "{sent:?}");
    assert_eq!(vote_granted(&sent, 3, false), Some(false), "{sent:?}");

    // A (holding entry 11) wins B's vote in term 3 and heals it.
    let mark = b.sent.len();
    b.step(vote_req(2, 3, (11, 1), false));
    b.pump();
    let sent = b.sent_since(mark).to_vec();
    assert_eq!(vote_granted(&sent, 2, false), Some(true), "{sent:?}");
    b.step(append(2, 3, (10, 1), 0, {
        let mut e = noops(1, 11..=11);
        e.extend(noops(3, 12..=12));
        e
    }));
    b.pump();
    assert_eq!(b.log_end(), (12, 3));
    assert!(!b.r.node().behind_watermark());
    assert_eq!(max_acked(&b.sent), 12);
    b.crash();
    assert_eq!(b.log_end(), (12, 3));
    assert_eq!(b.r.node().watermark(), LogMark::at(12, 3));
}

// ---------------------------------------------------------------------- P1-3

/// The snapshot file became visible but the directory `fsync` failed: the replica must
/// halt instead of treating it as a rejected transfer — otherwise it keeps acknowledging
/// entries without a reset marker, and recovery (picking the visible snapshot) drops
/// them.
#[test]
fn p1_3_ambiguous_snapshot_publish_halts_the_replica() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    f.step(append(2, 1, (0, 0), 0, noops(1, 1..=5)));
    f.pump();
    assert_eq!(max_acked(&f.sent), 5);

    f.ck.ambiguous_publish = true;
    f.step(empty_snapshot_msg(2, 1, 50));
    f.pump();
    assert!(
        f.r.is_poisoned(),
        "post-rename publish failure must be fatal"
    );
    assert!(!snapshot_acked(&f.sent, 50));

    // The leader keeps replicating: nothing more is acknowledged.
    let mark = f.sent.len();
    f.step(append(2, 1, (5, 1), 0, noops(1, 6..=10)));
    f.pump();
    assert!(
        append_resps(f.sent_since(mark)).is_empty(),
        "acknowledged entries after an ambiguous publish: {:?}",
        append_resps(f.sent_since(mark))
    );
    assert_eq!(f.wal.wal().durable_index(), {
        f.write();
        f.wal.wal().durable_index()
    });

    // Restart: the visible snapshot wins, its marker is written first, and the
    // replica serves again.
    f.ck.ambiguous_publish = false;
    f.crash();
    assert!(!f.r.is_poisoned());
    assert_eq!(f.r.node().log().snapshot_index(), 50);
    assert!(f.r.node().reset_outstanding());
    f.step(append(2, 1, (50, 1), 0, noops(1, 51..=52)));
    f.pump();
    assert_eq!(max_acked(&f.sent), 52);
    f.crash();
    assert_eq!(f.log_end(), (52, 1));
}

// ---------------------------------------------------------------------- P1-4

/// A snapshot store the test keeps a handle to while the production store owns it.
#[derive(Clone, Debug, Default)]
struct SharedCkpts(Arc<std::sync::Mutex<SimCkpts>>);

impl CheckpointStore for SharedCkpts {
    fn bind(&mut self, owner: u64) {
        self.0.lock().unwrap().bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        self.0.lock().unwrap().bound_owner()
    }
    fn list(&mut self) -> std::io::Result<Vec<u64>> {
        self.0.lock().unwrap().list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
        self.0.lock().unwrap().read(index, max_len)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
        self.0.lock().unwrap().publish(index, bytes)
    }
    fn remove(&mut self, index: u64) -> std::io::Result<()> {
        self.0.lock().unwrap().remove(index)
    }
    fn supports_mark_slots(&self) -> bool {
        self.0.lock().unwrap().supports_mark_slots()
    }
    fn read_mark_slots(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.0.lock().unwrap().read_mark_slots()
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> std::io::Result<()> {
        self.0.lock().unwrap().write_mark_slot(slot, bytes)
    }
    fn mark_writer(&self) -> Option<Arc<dyn rk_raft_store::checkpoint::MarkSlotWriter>> {
        self.0.lock().unwrap().mark_writer()
    }
}

#[derive(Debug)]
struct NoPeers;

impl RaftTransport for NoPeers {
    fn send(&self, _msg: Message) {}
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

fn block_on_until<F: Future>(f: F, deadline: Instant) -> Option<F::Output> {
    let mut f = pin!(f);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return Some(v);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::park_timeout(Duration::from_millis(20));
    }
}

/// Production store, two retained snapshots, 240 KiB ring, snapshots only on demand: a
/// burst of ~1.6 MiB must never stall. The writer re-reports `RingFull` on every retry
/// and a snapshot published while the ring is full releases the floor to the newest
/// snapshot (not to the older retained one).
#[test]
fn p1_4_production_wal_writer_never_stalls_on_ring_full() {
    let mut ha = HaConfig::new(CLUSTER, 1, &[1]);
    ha.max_entry_bytes = 16 << 10;
    ha.checkpoint_every_entries = 0;
    ha.retain_snapshots = 2;
    ha.log_retain_entries = 4;
    ha.proposal_timeout_ticks = 100_000;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(5);
    let disk = Disk::new(64 << 10, 4);
    let ck = SharedCkpts::default();
    let ha = cfg.ha.clone();
    let store = HaRaftStore::open(cfg, disk.clone(), ck.clone(), |_inbound| Ok(NoPeers)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while store.status().unwrap().role != Role::Leader {
        assert!(Instant::now() < deadline, "no leader");
        thread::sleep(Duration::from_millis(5));
    }
    let n = 200u64;
    let writes: Vec<_> = (0..n)
        .map(|i| store.txn(TxnRequest::put(format!("/burst/{i}"), noisy(i, 8 << 10))))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(60);
    for (i, w) in writes.into_iter().enumerate() {
        match block_on_until(w, deadline) {
            Some(Ok(_)) => {}
            Some(Err(e)) => panic!("write {i}: {e:?}"),
            None => panic!(
                "write {i} of {n} stalled: {:?}",
                store.status().map(|s| (s.commit, s.applied, s.stats))
            ),
        }
    }
    let st = store.status().unwrap();
    assert!(st.stats.snapshots_published >= 2, "{st:?}");
    assert!(!st.poisoned);
    store.shutdown();
    drop(store);
    // ~1.6 MiB went through the 240 KiB ring, and it recovers everything.
    let mut ck = ck;
    let (r, w) = Replica::open(ha, disk, &mut ck).unwrap();
    assert!(w.wal().compacted_index() > 0 && w.wal().first_index() > 1);
    assert_eq!(r.applied(), st.applied);
    let (e, _) = r
        .mvcc()
        .get_sync(format!("/burst/{}", n - 1).as_bytes(), None)
        .unwrap();
    assert_eq!(e.unwrap().value, noisy(n - 1, 8 << 10));
}

/// The same burst with the two-slot mark file on (design C): the monotone mark path
/// recovers everything too.
#[test]
fn p1_4_marks_production_wal_writer_never_stalls_on_ring_full() {
    let mut ha = HaConfig::new(CLUSTER, 1, &[1]);
    ha.max_entry_bytes = 16 << 10;
    ha.checkpoint_every_entries = 0;
    ha.retain_snapshots = 2;
    ha.log_retain_entries = 4;
    ha.proposal_timeout_ticks = 100_000;
    ha.mark_slots_from_start = true;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(5);
    let disk = Disk::new(64 << 10, 4);
    let ck = SharedCkpts::default();
    ck.0.lock().unwrap().marks = true;
    let ha = cfg.ha.clone();
    let store = HaRaftStore::open(cfg, disk.clone(), ck.clone(), |_inbound| Ok(NoPeers)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while store.status().unwrap().role != Role::Leader {
        assert!(Instant::now() < deadline, "no leader");
        thread::sleep(Duration::from_millis(5));
    }
    let n = 200u64;
    let writes: Vec<_> = (0..n)
        .map(|i| store.txn(TxnRequest::put(format!("/burst/{i}"), noisy(i, 8 << 10))))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(60);
    for (i, w) in writes.into_iter().enumerate() {
        match block_on_until(w, deadline) {
            Some(Ok(_)) => {}
            Some(Err(e)) => panic!("write {i}: {e:?}"),
            None => panic!(
                "write {i} of {n} stalled: {:?}",
                store.status().map(|s| (s.commit, s.applied, s.stats))
            ),
        }
    }
    let st = store.status().unwrap();
    assert!(st.stats.snapshots_published >= 2, "{st:?}");
    assert!(!st.poisoned);
    store.shutdown();
    drop(store);
    // ~1.6 MiB went through the 240 KiB ring, and it recovers everything.
    let mut ck = ck;
    assert!(
        ck.read_mark_slots().unwrap().is_some(),
        "mark slots must be exercised"
    );
    let (r, w) = Replica::open(ha, disk, &mut ck).unwrap();
    assert!(w.wal().compacted_index() > 0 && w.wal().first_index() > 1);
    assert_eq!(r.applied(), st.applied);
    let (e, _) = r
        .mvcc()
        .get_sync(format!("/burst/{}", n - 1).as_bytes(), None)
        .unwrap();
    assert_eq!(e.unwrap().value, noisy(n - 1, 8 << 10));
}

/// Graceful shutdown with a full 4-slot WAL ring and a pending `HardState::commit` hint:
/// the final commit-hint flush frees the ring with a snapshot (or fenced reset marker)
/// and waits until the hint is durable, so a clean reopen recovers every acknowledged
/// entry immediately.
#[test]
fn p1_4_shutdown_flushes_commit_hint_when_ring_is_full() {
    let mut ha = HaConfig::new(CLUSTER, 1, &[1]);
    ha.max_entry_bytes = 16 << 10;
    ha.checkpoint_every_entries = 0;
    ha.retain_snapshots = 2;
    ha.log_retain_entries = 4;
    ha.proposal_timeout_ticks = 100_000;
    ha.mark_slots_from_start = true;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(5);
    let disk = Disk::new(64 << 10, 4);
    let ck = SharedCkpts::default();
    ck.0.lock().unwrap().marks = true;
    let ha = cfg.ha.clone();
    let store = HaRaftStore::open(cfg, disk.clone(), ck.clone(), |_inbound| Ok(NoPeers)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while store.status().unwrap().role != Role::Leader {
        assert!(Instant::now() < deadline, "no leader");
        thread::sleep(Duration::from_millis(5));
    }
    // The leader's 1-block term-start Noop plus 19 sequential 8 KiB writes (3-block
    // frames: 4 in the first slot, then 5 per slot) fill all 4 slots cleanly without any
    // snapshot; the last commit advances `commit` with no new job, leaving a pending
    // commit hint right at shutdown.
    let n = 19u64;
    for i in 0..n {
        let w = store.txn(TxnRequest::put(format!("/full/{i}"), noisy(i, 8 << 10)));
        match block_on_until(w, deadline) {
            Some(Ok(_)) => {}
            Some(Err(e)) => panic!("write {i}: {e:?}"),
            None => panic!(
                "write {i} stalled: {:?}",
                store.status().map(|s| (s.commit, s.applied, s.stats))
            ),
        }
    }
    let st = store.status().unwrap();
    assert!(!st.poisoned);
    assert_eq!(
        st.stats.snapshots_published, 0,
        "ring should fill without snapshot"
    );
    store.shutdown();
    drop(store);
    let mut ck = ck;
    assert!(
        ck.read_mark_slots().unwrap().is_some(),
        "mark slots must be exercised"
    );
    let (r, w) = Replica::open(ha, disk, &mut ck).unwrap();
    assert!(
        w.wal().compacted_index() > 0,
        "shutdown flush never freed the full ring"
    );
    assert_eq!(r.applied(), st.applied);
    let (e, _) = r
        .mvcc()
        .get_sync(format!("/full/{}", n - 1).as_bytes(), None)
        .unwrap();
    assert_eq!(e.unwrap().value, noisy(n - 1, 8 << 10));
}

/// A shutdown with a broken (failing-publish) checkpoint store while the ring is full
/// completes promptly instead of hanging in snapshot retry/backoff.
#[test]
fn p1_4_shutdown_with_broken_ckpts_on_full_ring_does_not_hang() {
    let mut ha = HaConfig::new(CLUSTER, 1, &[1]);
    ha.max_entry_bytes = 16 << 10;
    ha.checkpoint_every_entries = 0;
    ha.retain_snapshots = 2;
    ha.log_retain_entries = 4;
    ha.proposal_timeout_ticks = 100_000;
    ha.mark_slots_from_start = true;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(5);
    let disk = Disk::new(64 << 10, 4);
    let ck = SharedCkpts::default();
    ck.0.lock().unwrap().marks = true;
    let store = HaRaftStore::open(cfg, disk, ck.clone(), |_inbound| Ok(NoPeers)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while store.status().unwrap().role != Role::Leader {
        assert!(Instant::now() < deadline, "no leader");
        thread::sleep(Duration::from_millis(5));
    }
    let n = 19u64;
    for i in 0..n {
        let w = store.txn(TxnRequest::put(format!("/full/{i}"), noisy(i, 8 << 10)));
        match block_on_until(w, deadline) {
            Some(Ok(_)) => {}
            Some(Err(e)) => panic!("write {i}: {e:?}"),
            None => panic!("write {i} stalled: {:?}", store.status()),
        }
    }
    assert_eq!(store.status().unwrap().stats.snapshots_published, 0);
    ck.0.lock().unwrap().fail_publish = true;
    let started = Instant::now();
    store.shutdown();
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown hung with failing checkpoints: {:?}",
        started.elapsed()
    );
}

// ---------------------------------------------------------------------- P1-5

fn burst_ring(cfg: &mut HaConfig) {
    cfg.max_entry_bytes = 16 << 10;
    cfg.proposal_timeout_ticks = 50_000;
    cfg.checkpoint_every_entries = 0;
    cfg.log_retain_entries = 4;
}

/// Three voters with a 240 KiB WAL ring and the default 512 KiB `max_append_bytes`: a
/// 400 KiB+ burst used to travel as one `Append` that filled every follower's ring while
/// it withheld its acknowledgement until the last job — nothing could commit, nothing
/// could be snapshotted. `Append`s are now bounded by the ring and followers acknowledge
/// each durable prefix, so the whole burst commits.
#[test]
fn p1_5_three_voter_burst_on_a_small_ring_commits_everything() {
    let mut spec = ClusterSpec::new(&[1, 2, 3], 0x9205);
    spec.tune = burst_ring;
    spec.disk = (64 << 10, 4);
    let mut c = Cluster::new(&spec);
    let leader = c.wait_leader(5_000);
    assert_eq!(
        c.replica(leader).unwrap().config().node.max_append_bytes,
        60 << 10,
        "max_append_bytes is bounded by a quarter of the ring"
    );
    let burst = 60u64; // 60 × 8 KiB = 480 KiB > the whole ring
    for i in 0..burst {
        let req = Request::Propose(Proposal::Txn(TxnRequest::put(
            format!("/burst/{i}"),
            noisy(i, 8 << 10),
        )));
        assert!(c.submit(leader, 1_000 + i, req));
    }
    let answered = c.run_until(30_000, |c| c.responses.len() as u64 >= burst);
    assert!(
        answered,
        "{} of {burst} answered (deadlock)\n    {}",
        c.responses.len(),
        c.describe()
    );
    for (_, id, resp) in &c.responses {
        assert!(matches!(resp, Response::Proposal(Ok(_))), "{id}: {resp:?}");
    }
    assert!(c.run_until(10_000, Cluster::converged), "{}", c.describe());
    for id in [1, 2, 3] {
        let w = c.nodes[&id].wal.as_ref().unwrap().wal();
        assert!(
            w.compacted_index() > 0,
            "replica {id} never recycled its ring"
        );
    }
    c.flush_history();
    assert!(
        c.violations.is_empty() && c.history.disagreements.is_empty(),
        "{:?} {:?}",
        c.violations,
        c.history.disagreements
    );
}

/// A follower acknowledges each durable job of a split `Append` as it completes, never
/// beyond what the leader verified.
#[test]
fn p1_5_follower_acknowledges_each_durable_prefix() {
    let mut f = Rig::new(rig_cfg(|c| c.node.max_persist_bytes = 16 << 10));
    let rev0 = f.r.mvcc().current_revision().get();
    let entries: Vec<HaEntry> = (1..=8)
        .map(|i| put_entry(1, i, rev0 + i, 12 << 10))
        .collect();
    f.step(append(2, 1, (0, 0), 0, entries));
    f.advance();
    assert!(f.queue.len() >= 4, "split into several jobs");
    let mut acks = Vec::new();
    while let Some(job) = f.queue.pop_front() {
        let done = f.wal.persist(&job, &mut f.ck).unwrap();
        f.r.on_persisted(done);
        f.advance();
        acks.push(max_acked(&f.sent));
    }
    assert!(
        acks.windows(2).all(|w| w[0] < w[1]) && acks.first().copied() < Some(8),
        "acknowledged only at the end: {acks:?}"
    );
    assert_eq!(acks.last(), Some(&8));
}

// ---------------------------------------------------------------------- P1-6

/// After a restart `jobs` holds one synthetic span; a newer snapshot installed before
/// any WAL job completes must keep (at least) the previous snapshot's WAL floor, or the
/// next open fails on a WAL whose prefix was already recycled.
#[test]
fn p1_6_installed_snapshot_after_restart_never_lowers_the_wal_floor() {
    let mut f = Rig::new(rig_cfg(|c| c.retain_snapshots = 1));
    let mut last = 0;
    for _ in 0..40 {
        let rev0 = f.r.mvcc().current_revision().get();
        let es: Vec<HaEntry> = (1..=4)
            .map(|k| put_entry(1, last + k, rev0 + k, 8 << 10))
            .collect();
        f.step(append(
            2,
            1,
            (last, if last == 0 { 0 } else { 1 }),
            last + 4,
            es,
        ));
        last += 4;
        f.pump();
        assert_eq!(f.r.applied(), last);
        f.r.request_snapshot();
        f.pump();
    }
    assert!(f.wal.wal().first_index() > 1, "the ring was recycled");
    let floor = latest_floor(&mut f);
    assert!(floor > 0);

    f.crash();
    assert_eq!(f.r.applied(), last);
    // A newer snapshot arrives before any WAL job completes.
    let s2 = last + 100;
    let snap = snapshot_msg(2, 1, s2, &f.r);
    f.step(snap);
    f.advance();
    assert_eq!(f.r.latest_snapshot().map(|b| b.index), Some(s2));
    let floor2 = latest_floor(&mut f);
    assert!(
        floor2 >= floor,
        "WAL floor regressed from {floor} to {floor2}"
    );
    f.pump();
    assert!(snapshot_acked(&f.sent, s2));
    f.reopen().expect("reopen after the install");
    assert_eq!(f.r.node().log().snapshot_index(), s2);
    // And once more after new entries.
    f.step(append(2, 1, (s2, 1), 0, noops(1, s2 + 1..=s2 + 3)));
    f.pump();
    f.reopen().expect("second reopen");
    assert_eq!(f.log_end(), (s2 + 3, 1));
}

// ---------------------------------------------------------------------- P1-7

/// A follower whose ring is full installs a snapshot covering its completed jobs: the
/// install hands the new WAL floor to the writer at once (ahead of the reset marker's
/// job), so the marker is written and the snapshot acknowledged.
#[test]
fn p1_7_snapshot_install_on_a_full_ring_releases_the_floor_first() {
    let mut f = Rig::new(rig_cfg(|_| {}));
    let mut last = 0;
    while f.ring_full == 0 {
        let es: Vec<HaEntry> = (1..=2)
            .map(|k| put_entry(1, last + k, 1, 8 << 10))
            .collect();
        f.step(append(2, 1, (last, if last == 0 { 0 } else { 1 }), 0, es));
        last += 2;
        f.pump();
        assert!(last < 400, "ring never filled");
    }
    assert!(!f.queue.is_empty(), "a job is stuck on the full ring");
    let s = last + 1_000;
    f.step(empty_snapshot_msg(2, 1, s));
    let ready = f.r.advance(&mut f.ck);
    let floor = ready.wal_floor.expect("install must push its WAL floor");
    assert!(floor > 0);
    f.sent.extend(ready.messages);
    f.wal.advance_floor(floor).unwrap();
    f.queue.extend(ready.persist);
    f.pump();
    assert!(f.queue.is_empty(), "the reset marker was never written");
    assert!(snapshot_acked(&f.sent, s), "snapshot never acknowledged");
    f.crash();
    assert_eq!(f.log_end(), (s, 1));
    assert!(!f.r.node().reset_outstanding());
}

// ---------------------------------------------------------------------- P2-8

/// The publication cap comes from the same default as the receivers' cap, and a replica
/// never publishes a snapshot over its own receiver cap.
#[test]
fn p2_8_snapshot_publication_cap_matches_the_receiver_cap() {
    let d = HaConfig::new(CLUSTER, 1, &[1]);
    assert_eq!(d.max_snapshot_file_bytes, DEFAULT_MAX_SNAPSHOT_BYTES);
    assert_eq!(d.node.max_snapshot_bytes, DEFAULT_MAX_SNAPSHOT_BYTES);
    assert_eq!(
        NodeConfig::new(CLUSTER, 2).max_snapshot_bytes,
        d.max_snapshot_file_bytes
    );

    let mut spec = ClusterSpec::new(&[1], 0x9208);
    spec.tune = |cfg| {
        cfg.checkpoint_every_entries = 0;
        cfg.node.max_snapshot_bytes = 4096; // receivers configured like this refuse more
    };
    let mut c = Cluster::new(&spec);
    let leader = c.wait_leader(2_000);
    let r = c.replica(leader).unwrap();
    assert_eq!(r.snapshot_limits().max_file, 4096);
    let mut ids: ReqId = 0;
    for i in 0..20u64 {
        ids += 1;
        let req = Request::Propose(Proposal::Txn(TxnRequest::put(
            format!("/big/{i}"),
            noisy(i, 1024),
        )));
        let resp = crate::sim::call(&mut c, leader, req, &mut ids, 3_000);
        assert!(matches!(resp, Some(Response::Proposal(Ok(_)))), "{resp:?}");
    }
    c.replica_mut(leader).unwrap().request_snapshot();
    c.run(50);
    let st = c.replica(leader).unwrap().stats();
    assert!(st.snapshot_failures >= 1, "{st:?}");
    assert_eq!(st.snapshots_published, 0, "published over the receiver cap");
}

// ---------------------------------------------------------------------- P2-9

/// Full-membership `RC` entries replay cleanly on open and restore the exact membership.
#[test]
fn p2_9_full_membership_records_replay_on_open() {
    let disk = Disk::new(64 << 10, 4);
    let mut ck = SimCkpts::default();
    {
        let (mut w, _) = WalWriter::open(
            disk.clone(),
            0,
            ChainBreakPolicy::Refuse,
            ReplayBase::default(),
        )
        .unwrap();
        let m1 = Membership::with_voters(&[1, 2, 3])
            .apply(ConfChange::AddLearner(4))
            .unwrap();
        let m2 = m1.apply(ConfChange::PromoteLearner(4)).unwrap();
        let m3 = m2.apply(ConfChange::AddLearner(5)).unwrap();
        let mut entries = noops(1, 1..=1);
        entries.push(HaEntry::conf(1, 2, ConfChange::AddLearner(4), &m1));
        entries.extend(noops(1, 3..=3));
        entries.push(HaEntry::conf(1, 4, ConfChange::PromoteLearner(4), &m2));
        entries.push(HaEntry::conf(1, 5, ConfChange::AddLearner(5), &m3));
        let job = PersistJob {
            seq: 1,
            reset: None,
            entries,
            hard_state: HardState {
                term: 1,
                vote: 1,
                commit: 5,
                lineage_id: 0,
            },
            watermark: LogMark::at(5, 1),
        };
        w.persist(&job, &mut ck).unwrap();
    }
    let cfg = rig_cfg(|_| {});
    let (r, _) = Replica::open(cfg, disk, &mut ck).unwrap();
    assert_eq!(r.applied(), 5);
    let m = r.node().membership();
    assert_eq!(m.voters(), &[1, 2, 3, 4][..], "{m:?}");
    assert_eq!(m.learners(), &[5][..], "{m:?}");
}

// ---------------------------------------------------------- etcd-shim R2 P1-1 / P3-1

/// The whole-store head fence (`BatchTxnRequest::expect_head`) is evaluated by the HA
/// leader against its tentative head: a batch fenced on a snapshot that a later write
/// already superseded applies nothing (the etcd shim then re-evaluates its `Txn`
/// compares / `DeleteRange` scan), a batch fenced on the current head commits at
/// exactly `head + 1`, and `raft_indices()` never reports `applied > commit`.
#[test]
fn ha_batch_head_fence_rejects_a_superseded_snapshot() {
    use rk_store_api::{BatchOp, BatchTxnRequest, StoreError};

    let mut ha = HaConfig::new(CLUSTER, 1, &[1]);
    ha.max_entry_bytes = 16 << 10;
    ha.checkpoint_every_entries = 0;
    ha.proposal_timeout_ticks = 100_000;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(5);
    let store = HaRaftStore::open(cfg, Disk::new(256 << 10, 4), SharedCkpts::default(), |_| {
        Ok(NoPeers)
    })
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while store.status().unwrap().role != rk_raft_store::ha::Role::Leader {
        assert!(Instant::now() < deadline, "no leader");
        thread::sleep(Duration::from_millis(5));
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    let snapshot = block_on_until(store.read_index(), deadline)
        .unwrap()
        .unwrap();
    // A concurrent writer commits `x = 1` after the snapshot was read.
    block_on_until(store.txn(TxnRequest::put("/x", "1")), deadline)
        .unwrap()
        .unwrap();
    let head = store.current_revision();
    assert_eq!(head, Revision(snapshot.get() + 1));
    // `if x = 0 then put y` evaluated at `snapshot` must not commit.
    let stale =
        BatchTxnRequest::new(vec![BatchOp::put("/y", "from-stale-txn")]).with_expect_head(snapshot);
    assert_eq!(
        block_on_until(store.batch_txn(stale), deadline).unwrap(),
        Err(StoreError::Conflict {
            current: Some(head)
        })
    );
    assert_eq!(store.current_revision(), head);
    let (y, _) = block_on_until(store.get(b"/y", None), deadline)
        .unwrap()
        .unwrap();
    assert!(y.is_none(), "a fenced batch leaked a mutation: {y:?}");
    // Fenced on the current head it commits right after it.
    let fresh = BatchTxnRequest::new(vec![BatchOp::put("/y", "ok")]).with_expect_head(head);
    let r = block_on_until(store.batch_txn(fresh), deadline)
        .unwrap()
        .unwrap();
    assert_eq!(r.rev, Revision(head.get() + 1));
    for _ in 0..200 {
        let (commit, applied) = store.raft_indices();
        assert!(applied <= commit, "applied {applied} > commit {commit}");
    }
    store.shutdown();
}
