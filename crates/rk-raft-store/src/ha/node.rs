//! [`RaftNode`]: the deterministic, Sans-I/O multi-voter consensus core.
//!
//! No clock, no thread, no socket, no disk: every input is a method call
//! ([`RaftNode::tick`], [`RaftNode::step`], [`RaftNode::append`],
//! [`RaftNode::read_index`], [`RaftNode::on_persisted`], …) and every effect is an
//! output ([`RaftNode::take_ready`] messages + one [`PersistJob`], [`NodeEvent`]s). The
//! exact same core therefore runs under `rk-dst`'s `SimNetwork` / `SimClock` and over
//! real TCP + mTLS with a real `rk-wal` writer thread.
//!
//! ## Safety-relevant rules
//! * **Durable before vote / ack:** a granted vote, a candidate's vote requests and a
//!   follower's `AppendResp` / `SnapshotResp` are released only once the persist job
//!   that makes the vote, term or entries durable completed ([`RaftNode::on_persisted`]);
//!   a deferred reply whose term went stale is dropped.
//! * **Parallel leader write:** the leader's `Append`s leave in the same `take_ready`
//!   that hands its own entries to the WAL writer; the leader's own match index is its
//!   *durable* index, so the commit index is the quorum-th largest durable index — one
//!   stalled disk (follower **or** leader) never stalls a healthy majority.
//! * **Commit only in term** (Raft §5.4.2) and **pre-vote + check-quorum** (a
//!   partitioned node rejoining never disrupts a healthy leader).
//! * **ReadIndex:** reads are confirmed by a quorum heartbeat round issued *after* the
//!   read arrived, only once the leader committed an entry of its own term. A
//!   follower's forwarded request is named by `(boot_nonce, ctx)`: a delayed answer to a
//!   previous incarnation of the follower (whose `ctx` counter restarted) never
//!   satisfies a read of the current one.
//! * **Write-forwarding frames never touch consensus state:** `Forward` /
//!   `ForwardResp` are screened (voter sender, this incarnation's nonce) and handed to
//!   the state-machine layer *before* any term comparison: they never step the term,
//!   change the known leader, reset an election timer or answer on Raft's behalf.
//! * **Bounded WAL jobs:** [`RaftNode::take_ready`] splits pending entries into jobs of
//!   at most [`NodeConfig::max_persist_bytes`] so no group commit can outgrow the WAL ring;
//!   a reply that must wait for durability waits for the *last* job of the split, but a
//!   follower also acknowledges every durable prefix of a split `Append` as each job
//!   completes (never beyond what the current leader verified), so the leader commits —
//!   and every replica can snapshot and recycle its ring — while a large `Append` is
//!   still being written.
//! * **Durable log watermark:** every [`PersistJob`] carries the [`LogMark`] of the log
//!   end it makes durable; the writer publishes it into the hard-state sidecar after the
//!   job is durable and before [`RaftNode::on_persisted`] releases any acknowledgement.
//!   A replica whose WAL lost acknowledged entries (`TruncateToPrefix`) recovers that
//!   watermark: it grants no vote to a candidate behind it and never campaigns while its
//!   own log is behind it, until a leader re-replicates the lost suffix. The watermark
//!   **never decreases** in `(term, index)` order: a legitimate overwrite or snapshot
//!   superseding an acknowledged entry always comes from a higher term, so it raises the
//!   watermark, while a same-term partial repair (a shorter log, a snapshot below it)
//!   leaves it in place until the replica catches up again.
//! * **Verified commit:** a follower only lets a `Heartbeat` advance its commit index
//!   over entries an `Append` / snapshot of the current leader verified this term
//!   (`verified`, `0` after every boot and leader change); a heartbeat beyond that asks
//!   the leader for an `Append` instead (a rejection at the heartbeat's commit index), so
//!   a restarted follower never applies an obsolete recovered suffix.
//! * **Match rewind:** a fresh rejection at or above a follower's match index (it lost or
//!   replaced acknowledged entries) lowers the leader's view of the match to what the
//!   follower still holds, so the leader can always repair it.
//! * **Held snapshot:** a snapshot of entries the log already holds advances the commit
//!   index instead of replacing the log, so no acknowledged entry depends on a reset
//!   marker that is not written yet; it is confirmed once those entries are durable.
//! * **Snapshot rebase:** a snapshot whose WAL suffix only counts after its reset marker
//!   ([`RaftNode::install_snapshot`], [`RaftNode::rebase_on_snapshot`]) rewrites every kept
//!   entry above it after the marker; jobs cut before the marker never advance the
//!   persisted index, and replies waiting on them wait for the marker job instead.
//! * **Textbook Raft voting and §4.1 membership:** a replica's active membership
//!   always reflects the latest `"RC"` entry present in its snapshot + log (applied
//!   immediately on log append/replay and rolled back cleanly if an uncommitted suffix
//!   is truncated). Only a voter in its active membership campaigns, and candidates tally
//!   votes strictly from their own active voters; any replica that has joined a cluster
//!   (non-empty voter set, whether voter or learner) evaluates `(Pre)Vote` requests using
//!   standard Raft leader-lease, term, durable-vote and up-to-date log/watermark rules so
//!   partial delivery of a promotion entry cannot deadlock elections. A leader removed by
//!   a membership change continues driving commit using `C_new` and steps down once that
//!   entry is committed (Raft §4.2.2). An uninitialized joiner (empty voter set) never
//!   campaigns or votes until a full-membership log entry or snapshot from the cluster
//!   leader arrives.
//! * **Heartbeat verification:** a follower's rejection of a heartbeat's commit index
//!   below its match index is answered with an empty verification `Append` at the
//!   **match index** (a stale `Append` rejection is not): a restarted follower applies
//!   the committed prefix on the next round trip, even with no new writes, and since the
//!   probe's index differs from the heartbeat's, a duplicated heartbeat rejection never
//!   passes for a failed verification (only the probe's own rejection rewinds the match).
//! * **Lineage fencing:** every message carries the sender's cluster lineage
//!   ([`crate::ha::lineage`]); [`RaftNode::step`] drops any message whose nonzero lineage
//!   differs from this replica's nonzero lineage before stepping a term, voting, or
//!   accepting `Append` / `Heartbeat` / `InstallSnapshot` / `ReadIndexResp` traffic. An
//!   unassigned joining learner ([`RaftNode::may_adopt_lineage`]: no lineage, not a
//!   voter, nothing committed, no snapshot) adopts the lineage of the first same-term
//!   `Append` / `InstallSnapshot` it accepts — an established voter never does; the
//!   adoption is part of the hard state, so the sidecar holds it before any
//!   acknowledgement leaves.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;

use crate::codec::EntryKind;
use crate::ha::conf::{ConfChange, MAX_MEMBERS, Membership, NodeId};
use crate::ha::log::{HaEntry, HaPayload, RaftLog};
use crate::ha::msg::{Message, MsgBody, SnapshotChunk};
use crate::ha::observe::{MAX_PENDING_TRANSITIONS, RoleTransition, TransitionReason};
use crate::ha::snapshot::{SnapshotBlob, SnapshotInfo};

/// Default bound on one snapshot, shared by the receiver ([`NodeConfig::max_snapshot_bytes`])
/// and the publisher ([`crate::ha::HaConfig::max_snapshot_file_bytes`]): a replica never
/// publishes (and so never streams) a snapshot a default-configured peer would refuse.
pub const DEFAULT_MAX_SNAPSHOT_BYTES: u64 = 1 << 30;

/// Consensus tuning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeConfig {
    /// Cluster identity: messages of another cluster are dropped.
    pub cluster_id: u64,
    /// This replica.
    pub id: NodeId,
    /// Base election timeout in ticks (randomized in `[n, 2n)`).
    pub election_ticks: u32,
    /// Heartbeat interval in ticks.
    pub heartbeat_ticks: u32,
    /// In-flight `Append` messages per follower (pipelining window).
    pub max_inflight: usize,
    /// Entries per `Append`.
    pub max_append_entries: usize,
    /// Soft byte bound per `Append` ([`crate::ha::Replica::open`] clamps it to a quarter
    /// of the WAL ring, like [`Self::max_persist_bytes`], so one `Append` never outgrows a
    /// follower's ring).
    pub max_append_bytes: usize,
    /// Snapshot transfer chunk size.
    pub snapshot_chunk_bytes: usize,
    /// Largest snapshot a follower accepts (also caps what this replica publishes, see
    /// [`DEFAULT_MAX_SNAPSHOT_BYTES`]).
    pub max_snapshot_bytes: u64,
    /// Pre-vote round before every election.
    pub pre_vote: bool,
    /// Leader steps down without a quorum of recent contact; voters honour a lease.
    pub check_quorum: bool,
    /// Serve linearizable leader reads in 0 network RTTs while the monotonic-clock
    /// leader lease (backed by [`Self::check_quorum`]) is valid and `applied >= commit`.
    /// Falls back to coalesced `ReadIndex` when expired or lagging. Default: `true`.
    pub lease_read: bool,
    /// ReadIndex requests fail after this many ticks.
    pub read_timeout_ticks: u32,
    /// Seed of the election-timeout jitter.
    pub seed: u64,
    /// Per-boot nonce naming this incarnation's forwarded ReadIndex requests (`0`:
    /// [`crate::ha::Replica::open`] draws a fresh random one; simulations pass a
    /// deterministic, per-restart value).
    pub boot_nonce: u64,
    /// Largest entry payload of one [`PersistJob`] (`0`: unbounded).
    /// [`crate::ha::Replica::open`] clamps it to a quarter of the WAL ring.
    pub max_persist_bytes: usize,
}

impl NodeConfig {
    /// Defaults for replica `id` of cluster `cluster_id`.
    #[must_use]
    pub fn new(cluster_id: u64, id: NodeId) -> Self {
        NodeConfig {
            cluster_id,
            id,
            election_ticks: 10,
            heartbeat_ticks: 2,
            max_inflight: 64,
            max_append_entries: 512,
            max_append_bytes: 512 << 10,
            snapshot_chunk_bytes: 256 << 10,
            max_snapshot_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
            pre_vote: true,
            check_quorum: true,
            // Disabled by default: Raft LeaseRead requires persistent follower-side
            // restart fencing and bounded clock-rate skew across members. Coalesced
            // ReadIndex (`ReadBatch`) is strictly linearizable and enabled by default.
            lease_read: false,
            read_timeout_ticks: 30,
            seed: 0x5eed,
            boot_nonce: 0,
            max_persist_bytes: 0,
        }
    }
}

/// A log position ordered like Raft's "up-to-date" rule: by term, then by index.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogMark {
    /// Term of the entry.
    pub term: u64,
    /// Index of the entry.
    pub index: u64,
}

impl LogMark {
    /// The mark of `(index, term)`.
    #[must_use]
    pub const fn at(index: u64, term: u64) -> Self {
        LogMark { term, index }
    }
}

/// Raft's durable `(term, vote, commit)` plus the replica's cluster lineage.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HardState {
    /// Current term.
    pub term: u64,
    /// Vote granted in `term` (`0` = none).
    pub vote: NodeId,
    /// Commit index hint (never above the entries written with or before it).
    pub commit: u64,
    /// Cluster lineage ([`crate::ha::lineage`]; `0`: unassigned). Durable in the
    /// hard-state sidecar (published before any WAL job carrying it), never in the WAL's
    /// `"HS"` records: a WAL record decodes with `0` and recovery takes the sidecar's.
    pub lineage_id: u64,
}

/// Role of a replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Follows a leader (or waits for one).
    Follower,
    /// Pre-vote round (term unchanged).
    PreCandidate,
    /// Election round.
    Candidate,
    /// Leader of the current term.
    Leader,
}

impl Role {
    /// Stable `snake_case` label (`role=<label>` in log lines).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Follower => "follower",
            Self::PreCandidate => "pre_candidate",
            Self::Candidate => "candidate",
            Self::Leader => "leader",
        }
    }
}

/// `(role, term, leader)` plus the vote / activity tally, captured before a transition
/// ([`RaftNode::note_transition`]).
#[derive(Clone, Copy)]
struct StateMark {
    role: Role,
    term: u64,
    leader: NodeId,
    votes: u32,
    quorum: u32,
}

/// One ordered unit of durable work for the WAL writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PersistJob {
    /// Monotonic job sequence number (jobs complete strictly in order).
    pub seq: u64,
    /// Snapshot reset marker `(index, term)`: the log restarts after it.
    pub reset: Option<(u64, u64)>,
    /// Entries to append (overwrite semantics on replay).
    pub entries: Vec<HaEntry>,
    /// Hard state, written last.
    pub hard_state: HardState,
    /// Durable log watermark the writer publishes (sidecar) once this job is durable and
    /// before reporting it ([`crate::ha::persist::WalWriter::persist`]): the highest log
    /// end (in `(term, index)` order) this replica made durable — never lowered.
    pub watermark: LogMark,
}

impl PersistJob {
    /// `(index, term)` of the last entry (or reset marker) the job writes.
    #[must_use]
    pub fn last(&self) -> Option<(u64, u64)> {
        self.entries
            .last()
            .map(|e| (e.index, e.term))
            .or(self.reset)
    }
}

/// Something the state-machine layer must react to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NodeEvent {
    /// A local ReadIndex request is confirmed at `index`.
    ReadReady {
        /// Request id given to [`RaftNode::read_index`].
        ctx: u64,
        /// Read index (wait until applied `>=` it).
        index: u64,
    },
    /// A local ReadIndex request failed (no leader / leadership lost / timeout).
    ReadFailed {
        /// Request id.
        ctx: u64,
    },
    /// A complete, CRC-verified snapshot arrived: install it, then call
    /// [`RaftNode::install_snapshot`] (or [`RaftNode::reject_snapshot`]).
    SnapshotReceived {
        /// Snapshot index.
        index: u64,
        /// Snapshot term.
        term: u64,
        /// Whole blob.
        data: Bytes,
    },
    /// The known leader or role changed.
    LeaderChanged {
        /// New leader (`0` = unknown).
        leader: NodeId,
        /// Term.
        term: u64,
    },
    /// A voter forwarded a client write to this replica (an empty `data` is a
    /// capability probe), addressed to the leader of `term`. Only the state-machine
    /// layer decides whether it may stage it; the answer leaves through
    /// `RaftNode::send_forward_resp`.
    Forwarded {
        /// Origin replica (a voter of the active membership).
        from: NodeId,
        /// The term whose leader the origin addressed (the frame's term).
        term: u64,
        /// Origin-local request id.
        ctx: u64,
        /// Origin per-boot nonce (echoed).
        boot: u64,
        /// Encoded proposal.
        data: Bytes,
    },
    /// A forwarded write of THIS incarnation was answered.
    ForwardAnswered {
        /// Answering replica.
        from: NodeId,
        /// Request id given to `RaftNode::send_forward`.
        ctx: u64,
        /// Applied index the outcome covers.
        index: u64,
        /// Encoded outcome (empty: probe acknowledgement).
        data: Bytes,
    },
}

/// Leader view of one peer's replication ([`RaftNode::progress`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeerProgress {
    /// Highest index known durable on the peer.
    pub matched: u64,
    /// Next index to send.
    pub next: u64,
    /// `probe`, `replicate` or `snapshot`.
    pub state: &'static str,
    /// `Append`s in flight (replicate window).
    pub inflight: usize,
    /// A probe is outstanding.
    pub paused: bool,
    /// Snapshot transfer `(acked, sent)` bytes.
    pub snapshot_sent: Option<(u64, u64)>,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeStats {
    /// Messages dropped for a foreign cluster ID.
    pub foreign_cluster: u64,
    /// Messages dropped for a wrong destination.
    pub misrouted: u64,
    /// Elections started.
    pub elections: u64,
    /// Snapshot chunks sent.
    pub snapshot_chunks_sent: u64,
    /// Snapshots completely received.
    pub snapshots_received: u64,
    /// Messages dropped for a foreign cluster lineage ([`crate::ha::lineage`]).
    pub foreign_lineage: u64,
    /// `(sender, lineage)` of the last message dropped for a foreign lineage.
    pub last_foreign_lineage: (NodeId, u64),
    /// ReadIndex rounds confirmed.
    pub reads_confirmed: u64,
    /// Linearizable reads served directly from a valid leader lease (0 network RTTs).
    pub lease_reads: u64,
    /// Coalesced ReadIndex heartbeat rounds broadcast by this leader.
    pub read_batches_sent: u64,
    /// Write-forwarding frames dropped before reaching the state machine (sender not a
    /// voter of the active membership, or an answer to another incarnation).
    pub forwards_dropped: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PState {
    Probe,
    Replicate,
    Snapshot,
}

#[derive(Debug)]
struct SnapSend {
    blob: Arc<SnapshotBlob>,
    acked: u64,
    sent: u64,
    idle: u32,
    /// Offset already fast-retransmitted on a duplicate ACK, cleared on
    /// progress, reset, or idle timeout so out-of-order in-flight chunks do
    /// not trigger repeated full-window replays.
    dup_retransmitted: Option<u64>,
}

impl SnapSend {
    /// Switches to `src` when it is a newer snapshot than the one being streamed; the
    /// stream restarts from offset 0 then (the receiver starts a new reassembly).
    fn refresh(&mut self, src: Option<&Arc<SnapshotBlob>>) {
        if let Some(src) = src.filter(|s| s.index > self.blob.index) {
            self.blob = Arc::clone(src);
            self.acked = 0;
            self.sent = 0;
            self.dup_retransmitted = None;
        }
    }
}

/// Deferred reply waiting for "everything written so far": resolved to the sequence
/// number of the last job [`RaftNode::take_ready`] cuts.
const AFTER_CUT: u64 = u64::MAX;

#[derive(Debug)]
struct Progress {
    matched: u64,
    next: u64,
    state: PState,
    /// In-flight `Append` entries: `(last_index, sent_at_ms)`.
    inflight: VecDeque<(u64, u64)>,
    probe_sent: bool,
    /// Highest leader-clock `sent_ms` of a current-term `Heartbeat` that
    /// this peer has acknowledged (for opt-in monotonic leader `LeaseRead`).
    lease_ack_ms: Option<u64>,
    recent_active: bool,
    /// `recent_active` of the previous check-quorum window.
    was_active: bool,
    snap: Option<SnapSend>,
    /// Commit index the last heartbeat carried (`min(matched, commit)`): a rejection at
    /// exactly this index below the match index asks for log verification.
    hb_commit: u64,
    /// Index of an outstanding verification `Append` — the match index when it was sent,
    /// strictly above [`Self::hb_commit`] — so only the follower's rejection of the probe
    /// itself (never a duplicated heartbeat rejection) is a genuine mismatch.
    verify_sent: Option<u64>,
    /// Heartbeat rounds answered while the replicate window stayed full without
    /// progress (lost `Append`s / a follower restart): the window is reset after two.
    stuck_rounds: u32,
    stuck_match: u64,
    /// Waiting for `Replica` to load the wire snapshot blob on demand from disk.
    snap_pending: bool,
}

impl Progress {
    fn new(next: u64) -> Self {
        Progress {
            matched: 0,
            next,
            state: PState::Probe,
            inflight: VecDeque::new(),
            probe_sent: false,
            lease_ack_ms: None,
            recent_active: false,
            was_active: false,
            snap: None,
            hb_commit: 0,
            verify_sent: None,
            stuck_rounds: 0,
            stuck_match: 0,
            snap_pending: false,
        }
    }

    fn become_probe(&mut self, next: u64) {
        self.state = PState::Probe;
        self.next = next.max(self.matched + 1);
        self.inflight.clear();
        self.probe_sent = false;
        self.snap = None;
        self.verify_sent = None;
        self.stuck_rounds = 0;
        self.snap_pending = false;
    }
}

/// Coalesced ReadIndex heartbeat round shared by all reads queued in the same tick.
#[derive(Debug)]
struct ReadBatch {
    seq: u64,
    index: u64,
    waiters: Vec<(NodeId, u64, u64)>,
    /// Voter bitmask (bit `i` = `self.membership.voters()[i]`; `MAX_MEMBERS == 64`).
    acks: u64,
    age: u32,
}

#[derive(Debug)]
struct Assembly {
    index: u64,
    term: u64,
    total: u64,
    crc: u32,
    buf: Vec<u8>,
}

/// The consensus core (see the module docs).
#[derive(Debug)]
pub struct RaftNode {
    cfg: NodeConfig,
    term: u64,
    vote: NodeId,
    /// Cluster lineage ([`crate::ha::lineage`]; `0`: unassigned until adopted).
    lineage: u64,
    role: Role,
    leader: NodeId,
    log: RaftLog,
    commit: u64,
    applied: u64,
    /// Membership at `self.log.snapshot_index()`.
    base_membership: Membership,
    /// Every `"RC"` membership entry currently in `self.log` (`index > snapshot_index`),
    /// strictly increasing in `index`.
    conf_log: VecDeque<(u64, Membership)>,
    /// Active membership (Raft §4.1): latest entry in `conf_log`, else `base_membership`.
    membership: Membership,
    /// Monotonic generation bumped on every membership change (for `HaDriver` WAL v3 cache).
    membership_gen: u64,
    pending_conf_index: u64,
    persisted: u64,
    unwritten: Vec<HaEntry>,
    reset_pending: Option<(u64, u64)>,
    hs_written: HardState,
    issued_seq: u64,
    done_seq: u64,
    /// Nondecreasing WAL sequence, with any uncut replies at the back. A slow WAL
    /// can accumulate thousands of replies across many ReadIndex rounds.
    deferred: VecDeque<(u64, Message)>,
    msgs: Vec<Message>,
    events: Vec<NodeEvent>,
    /// First job sequence that may advance [`Self::persisted`]: jobs cut before a
    /// snapshot reset marker are ignored on replay.
    reset_barrier: u64,
    /// Durable log watermark ([`LogMark`]); see the module docs.
    watermark: LogMark,
    /// Follower: highest index known to match the current leader's log (this term).
    verified: u64,
    /// Follower: highest index acknowledged incrementally to the current leader.
    acked: u64,
    /// Last index the WAL replays to once every job handed to the writer is durable
    /// (overwrite semantics: the last entry — or reset marker — of the newest cut job).
    /// A truncation above it drops nothing the WAL could replay.
    cut_hi: u64,
    /// A leader overwrite truncated entries the WAL may hold from this index on, and the
    /// replacement is not durable yet: the WAL may replay that conflicting suffix.
    stale_from: Option<u64>,
    /// The job whose completion overwrites [`Self::stale_from`] on replay.
    stale_seq: Option<u64>,
    /// Lowest [`Self::stale_from`] since the WAL last had no stale suffix (a newer
    /// overwrite replaces `stale_from`, but an older one may still be in flight).
    stale_low: Option<u64>,
    election_elapsed: u32,
    heartbeat_elapsed: u32,
    randomized: u32,
    rng: u64,
    /// The current pre-vote round is the first after an election timeout: only then
    /// does [`Self::yields_pre_vote`] apply its tie-break (F-076).
    pre_vote_first_round: bool,
    votes: BTreeMap<NodeId, bool>,
    progress: BTreeMap<NodeId, Progress>,
    term_start: u64,
    need_broadcast: bool,
    reads: VecDeque<ReadBatch>,
    /// `true` when at least one new `ReadBatch` was queued this tick and needs a single
    /// coalesced `broadcast_heartbeat` in [`Self::take_ready`].
    pending_read_broadcast: bool,
    waiting_reads: Vec<(NodeId, u64, u64)>,
    read_seq: u64,
    /// Monotonic clock milliseconds supplied by [`Self::set_now_ms`].
    now_ms: u64,
    /// Tick period in milliseconds supplied by [`Self::set_tick_ms`] (`0` disables LeaseRead).
    tick_ms: u64,
    /// Conservative monotonic deadline (`now_ms < until`) during which the leader is
    /// guaranteed to hold an uncontested quorum lease (`None` when invalid/expired).
    lease_until_ms: Option<u64>,
    /// Recent `(heartbeat_ctx, sent_at_ms)` timestamps for mapping `HeartbeatResp` back
    /// to its send time (bounded to 32 entries).
    hb_sent: VecDeque<(u64, u64)>,
    follower_reads: BTreeMap<u64, u32>,
    transfer: Option<(NodeId, u32)>,
    /// Term in which `TimeoutNow` was sent; bans opt-in lease reads for the
    /// remainder of that leadership term so a delayed `TimeoutNow` cannot
    /// bypass follower election protection while a reacquired lease is active.
    transfer_sent_term: u64,
    inbound: Option<Assembly>,
    installing: Option<(NodeId, u64, u64)>,
    /// Lightweight metadata of the newest eligible on-disk snapshot send source.
    snap_meta: Option<SnapshotInfo>,
    /// Loaded wire snapshot bytes (populated only while a peer is actively receiving a
    /// snapshot, or for an unbacked transfer-only re-encode).
    snap_src: Option<Arc<SnapshotBlob>>,
    /// `true` when `snap_src` is an in-memory transfer-only re-encode not backed by disk.
    snap_src_unbacked: bool,
    /// `true` when one or more peers need the wire snapshot loaded from disk.
    snap_load_needed: bool,
    /// A peer needs a snapshot but no eligible send source exists.
    snapshot_wanted: bool,
    stats: NodeStats,
    /// Ticks since the last recorded [`RoleTransition`].
    state_ticks: u64,
    /// Ticks since the last leader contact ([`RoleTransition::idle_ticks`]).
    contact_ticks: u64,
    /// Recorded transitions not yet drained ([`RaftNode::pop_transition`]); bounded by
    /// [`MAX_PENDING_TRANSITIONS`] (oldest dropped).
    transitions: VecDeque<RoleTransition>,
}

/// What recovery restored for a replica.
#[derive(Clone, Debug, Default)]
pub struct NodeState {
    /// Durable hard state.
    pub hard_state: HardState,
    /// Log window (entries all durable).
    pub log: RaftLog,
    /// Membership at the log's snapshot index.
    pub membership: Membership,
    /// The snapshot `(index, term)` was installed from a leader but its WAL reset marker
    /// never became durable: it is written before anything else.
    pub pending_reset: Option<(u64, u64)>,
    /// Durable log watermark recovered from the hard-state sidecar.
    pub watermark: LogMark,
}

impl RaftNode {
    /// A replica restored from `state` (applied = the snapshot index).
    #[must_use]
    pub fn new(cfg: NodeConfig, state: NodeState) -> Self {
        let NodeState {
            hard_state,
            log,
            membership,
            pending_reset,
            watermark,
        } = state;
        let snap = log.snapshot_index();
        // A snapshot can be durable before the term it arrived in: the replica then recovers
        // in the term of the snapshot's last entry, in which it cannot have voted yet.
        let (term, vote) = if log.last_term() > hard_state.term {
            (log.last_term(), 0)
        } else {
            (hard_state.term, hard_state.vote)
        };
        let commit = hard_state.commit.clamp(snap, log.last_index());
        let persisted_at_open = log.last_index();
        let mut conf_log = VecDeque::new();
        for idx in log.first_index()..=log.last_index() {
            if let Some(e) = log.entry(idx) {
                if e.raw.get(..2) == Some(b"RC".as_slice()) {
                    if let Ok(HaPayload::Conf { change, membership }) = e.payload() {
                        if membership.reflects(change) {
                            conf_log.push_back((e.index, membership));
                        }
                    }
                }
            }
        }
        let active_membership = conf_log
            .back()
            .map_or_else(|| membership.clone(), |(_, m)| m.clone());
        let pending_conf_index = conf_log.back().map_or(0, |&(i, _)| i);
        let mut n = RaftNode {
            cfg,
            term,
            vote,
            lineage: hard_state.lineage_id,
            role: Role::Follower,
            leader: 0,
            persisted: log.last_index(),
            log,
            commit,
            applied: snap,
            base_membership: membership,
            conf_log,
            membership: active_membership,
            membership_gen: 1,
            pending_conf_index,
            unwritten: Vec::new(),
            reset_barrier: u64::from(pending_reset.is_some()),
            reset_pending: pending_reset,
            watermark,
            verified: 0,
            acked: 0,
            cut_hi: persisted_at_open,
            stale_from: None,
            stale_seq: None,
            stale_low: None,
            hs_written: hard_state,
            issued_seq: 0,
            done_seq: 0,
            deferred: VecDeque::new(),
            msgs: Vec::new(),
            events: Vec::new(),
            election_elapsed: 0,
            heartbeat_elapsed: 0,
            randomized: cfg.election_ticks.max(1),
            rng: cfg.seed ^ cfg.id.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ cfg.cluster_id,
            pre_vote_first_round: false,
            votes: BTreeMap::new(),
            progress: BTreeMap::new(),
            term_start: 0,
            need_broadcast: false,
            reads: VecDeque::new(),
            pending_read_broadcast: false,
            waiting_reads: Vec::new(),
            read_seq: 0,
            now_ms: 0,
            tick_ms: 0,
            lease_until_ms: None,
            hb_sent: VecDeque::new(),
            follower_reads: BTreeMap::new(),
            transfer: None,
            transfer_sent_term: 0,
            inbound: None,
            installing: None,
            snap_meta: None,
            snap_src: None,
            snap_src_unbacked: false,
            snap_load_needed: false,
            snapshot_wanted: false,
            stats: NodeStats::default(),
            state_ticks: 0,
            contact_ticks: 0,
            transitions: VecDeque::new(),
        };
        n.randomize();
        n
    }

    // ------------------------------------------------------------------ accessors

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &NodeConfig {
        &self.cfg
    }

    /// This replica.
    #[must_use]
    pub fn id(&self) -> NodeId {
        self.cfg.id
    }

    /// Monotonic generation bumped on every membership change.
    #[must_use]
    pub fn membership_gen(&self) -> u64 {
        self.membership_gen
    }

    /// Updates the monotonic clock timestamp (milliseconds) used for leader [`LeaseRead`].
    pub fn set_now_ms(&mut self, now_ms: u64) {
        self.now_ms = self.now_ms.max(now_ms);
    }

    /// Configures the logical tick period (milliseconds) used to derive the conservative
    /// leader lease window (`0` disables `LeaseRead`).
    pub fn set_tick_ms(&mut self, tick_ms: u64) {
        self.tick_ms = tick_ms;
        if tick_ms == 0 {
            self.invalidate_lease();
        }
    }

    /// Conservative leader lease duration in milliseconds: accounts for one full tick of
    /// follower timer quantization plus a 25% clock-drift / scheduling margin so the
    /// leader's lease always expires before any quorum of followers can time out.
    #[must_use]
    pub fn lease_duration_ms(&self) -> u64 {
        if self.tick_ms == 0
            || !self.cfg.check_quorum
            || !self.cfg.lease_read
            || self.cfg.election_ticks < 2
        {
            return 0;
        }
        let base =
            u64::from(self.cfg.election_ticks.saturating_sub(1)).saturating_mul(self.tick_ms);
        (base / 4).saturating_mul(3)
    }

    /// `true` when this leader holds a valid monotonic-clock quorum lease and its local
    /// state machine has applied up to `commit` (linearizable 0-RTT reads are safe).
    #[must_use]
    pub fn has_valid_lease(&self) -> bool {
        self.is_leader()
            && self.cfg.check_quorum
            && self.cfg.lease_read
            && self.tick_ms > 0
            && self.membership.is_voter(self.cfg.id)
            && self.commit >= self.term_start
            && self.applied >= self.commit
            && self.transfer.is_none()
            && self.transfer_sent_term != self.term
            && self.latest_conf_index() <= self.commit
            && self.lease_until_ms.is_some_and(|until| self.now_ms < until)
    }

    fn invalidate_lease(&mut self) {
        self.lease_until_ms = None;
        self.hb_sent.clear();
        for p in self.progress.values_mut() {
            p.lease_ack_ms = None;
        }
    }

    fn record_hb_sent(&mut self, ctx: u64) {
        if self.tick_ms == 0 {
            return;
        }
        if self.hb_sent.back().is_some_and(|&(c, _)| c == ctx) {
            // Keep the earliest send time for duplicate ctx if any.
            return;
        }
        if self.hb_sent.len() >= 32 {
            self.hb_sent.pop_front();
        }
        self.hb_sent.push_back((ctx, self.now_ms));
    }

    fn lookup_hb_sent(&self, ctx: u64) -> Option<u64> {
        self.hb_sent
            .iter()
            .rev()
            .find(|&&(c, _)| c == ctx)
            .map(|&(_, ms)| ms)
    }

    fn refresh_lease(&mut self) {
        if !self.is_leader()
            || !self.cfg.check_quorum
            || !self.cfg.lease_read
            || !self.membership.is_voter(self.cfg.id)
            || self.transfer.is_some()
            || self.latest_conf_index() > self.commit
        {
            self.lease_until_ms = None;
            return;
        }
        let dur = self.lease_duration_ms();
        if dur == 0 {
            self.lease_until_ms = None;
            return;
        }
        let q = self.membership.quorum();
        if q == 0 {
            self.lease_until_ms = None;
            return;
        }
        let mut acks = [0u64; MAX_MEMBERS];
        let mut n = 0usize;
        for &v in self.membership.voters() {
            let ms = if v == self.cfg.id {
                Some(self.now_ms)
            } else {
                self.progress.get(&v).and_then(|p| p.lease_ack_ms)
            };
            if let (Some(ts), Some(slot)) = (ms, acks.get_mut(n)) {
                *slot = ts;
                n += 1;
            }
        }
        if n < q {
            return;
        }
        let slice = acks.get_mut(..n).unwrap_or_default();
        slice.sort_unstable_by(|a, b| b.cmp(a));
        if let Some(&q_ms) = slice.get(q - 1) {
            let candidate = q_ms.saturating_add(dur);
            self.lease_until_ms = Some(
                self.lease_until_ms
                    .map_or(candidate, |cur| cur.max(candidate)),
            );
        }
    }

    /// Current term.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.term
    }

    /// Current role.
    #[must_use]
    pub fn role(&self) -> Role {
        self.role
    }

    /// Known leader (`0` = none).
    #[must_use]
    pub fn leader(&self) -> NodeId {
        self.leader
    }

    /// `true` when leader.
    #[must_use]
    pub fn is_leader(&self) -> bool {
        self.role == Role::Leader
    }

    /// Commit index.
    #[must_use]
    pub fn commit(&self) -> u64 {
        self.commit
    }

    /// Applied index (as reported by [`Self::set_applied`]).
    #[must_use]
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// Highest locally durable index.
    #[must_use]
    pub fn persisted(&self) -> u64 {
        self.persisted
    }

    /// The durable log watermark (see the module docs).
    #[must_use]
    pub fn watermark(&self) -> LogMark {
        self.watermark
    }

    /// `(last_term, last_index)` of the log.
    #[must_use]
    pub fn last_mark(&self) -> LogMark {
        LogMark::at(self.log.last_index(), self.log.last_term())
    }

    /// The log is behind the durable watermark (it lost acknowledged entries): no
    /// campaign until a leader re-replicates them.
    #[must_use]
    pub fn behind_watermark(&self) -> bool {
        self.last_mark() < self.watermark
    }

    /// A snapshot reset marker is queued or not yet durable.
    #[must_use]
    pub fn reset_outstanding(&self) -> bool {
        self.reset_pending.is_some() || self.done_seq < self.reset_barrier
    }

    /// A leader overwrite truncated entries the WAL may already hold and the replacement
    /// is not durable yet: a replay could still produce the old, conflicting suffix.
    #[must_use]
    pub fn stale_suffix_outstanding(&self) -> bool {
        self.stale_from.is_some()
    }

    /// The lowest index of a WAL suffix a not-yet-durable leader overwrite superseded
    /// (see [`Self::stale_suffix_outstanding`]).
    #[must_use]
    pub fn stale_suffix_from(&self) -> Option<u64> {
        self.stale_low
    }

    /// The log window.
    #[must_use]
    pub fn log(&self) -> &RaftLog {
        &self.log
    }

    /// Active membership (latest `"RC"` entry in snapshot + log, Raft §4.1).
    #[must_use]
    pub fn membership(&self) -> &Membership {
        &self.membership
    }

    /// Membership as of `index` (`index >= log.snapshot_index()`): used when publishing a
    /// snapshot at `applied` so uncommitted `"RC"` entries above `applied` are never
    /// persisted as part of the snapshot.
    #[must_use]
    pub fn membership_at(&self, index: u64) -> Membership {
        for &(i, ref m) in self.conf_log.iter().rev() {
            if i <= index {
                return m.clone();
            }
        }
        self.base_membership.clone()
    }

    /// Cluster lineage ([`crate::ha::lineage`]; `0`: unassigned).
    #[must_use]
    pub fn lineage_id(&self) -> u64 {
        self.lineage
    }

    fn latest_conf_index(&self) -> u64 {
        self.conf_log.back().map_or(0, |&(i, _)| i)
    }

    fn recompute_membership(&mut self) {
        self.membership = self
            .conf_log
            .back()
            .map_or_else(|| self.base_membership.clone(), |(_, m)| m.clone());
        self.membership_gen = self.membership_gen.wrapping_add(1);
    }

    fn record_conf_entry(&mut self, e: &HaEntry) -> bool {
        if e.raw.get(..2) != Some(b"RC".as_slice()) {
            return false;
        }
        if let Ok(HaPayload::Conf { change, membership }) = e.payload() {
            if membership.reflects(change) {
                self.conf_log.push_back((e.index, membership.clone()));
                self.membership = membership;
                self.membership_gen = self.membership_gen.wrapping_add(1);
                return true;
            }
        }
        false
    }

    /// Leader: a peer needs a snapshot but there is no eligible send source (taken: the
    /// state-machine layer should publish a fresh local snapshot).
    pub fn take_snapshot_wanted(&mut self) -> bool {
        core::mem::take(&mut self.snapshot_wanted)
    }

    /// The snapshot currently loaded in RAM for active outbound transfers (`None` when idle).
    #[must_use]
    pub fn snapshot_source(&self) -> Option<&Arc<SnapshotBlob>> {
        self.snap_src.as_ref()
    }

    /// Lightweight metadata of the newest eligible snapshot send source (`None`: none
    /// eligible — e.g. oversized legacy or empty-voter snapshot). Present even when the
    /// compressed bytes are not loaded in RAM.
    #[must_use]
    pub fn snapshot_source_meta(&self) -> Option<SnapshotInfo> {
        self.snap_meta
    }

    /// `true` when at least one peer is currently in `PState::Snapshot`.
    #[must_use]
    pub fn has_active_snapshot_sends(&self) -> bool {
        self.progress.values().any(|p| p.state == PState::Snapshot)
    }

    /// `true` when one or more peers need the wire snapshot blob loaded on demand.
    #[must_use]
    pub fn needs_snapshot_source(&self) -> bool {
        self.snap_load_needed
    }

    /// Index of the leader's term-start `Noop` (leader only).
    #[must_use]
    pub fn term_start(&self) -> u64 {
        self.term_start
    }

    /// Leader whose term-start entry is committed and that is not transferring.
    #[must_use]
    pub fn can_propose(&self) -> bool {
        self.is_leader() && self.transfer.is_none() && self.commit >= self.term_start
    }

    /// A membership change is proposed but not yet applied.
    #[must_use]
    pub fn conf_change_pending(&self) -> bool {
        self.pending_conf_index > self.applied || self.latest_conf_index() > self.applied
    }

    /// Leader view of `id`'s durable match index.
    #[must_use]
    pub fn match_index(&self, id: NodeId) -> Option<u64> {
        if id == self.cfg.id {
            return Some(self.persisted);
        }
        self.progress.get(&id).map(|p| p.matched)
    }

    /// Leader view of peer `id`'s replication (`None` when not leading / unknown).
    #[must_use]
    pub fn progress(&self, id: NodeId) -> Option<PeerProgress> {
        let p = self.progress.get(&id)?;
        Some(PeerProgress {
            matched: p.matched,
            next: p.next,
            state: match p.state {
                PState::Probe => "probe",
                PState::Replicate => "replicate",
                PState::Snapshot => "snapshot",
            },
            inflight: p.inflight.len(),
            paused: p.probe_sent,
            snapshot_sent: p.snap.as_ref().map(|s| (s.acked, s.sent)),
        })
    }

    /// `true` while a received snapshot is being installed (appends are ignored).
    #[must_use]
    pub fn installing_snapshot(&self) -> bool {
        self.installing.is_some()
    }

    /// Leader view: `id` was heard from within the last check-quorum window.
    #[must_use]
    pub fn recently_active(&self, id: NodeId) -> bool {
        id == self.cfg.id || self.progress.get(&id).is_some_and(|p| p.recent_active)
    }

    /// Leader view: `id` was heard from within the current or the previous check-quorum
    /// window (a membership decision must not depend on where in the window it lands).
    #[must_use]
    pub fn reachable(&self, id: NodeId) -> bool {
        id == self.cfg.id
            || self
                .progress
                .get(&id)
                .is_some_and(|p| p.recent_active || p.was_active)
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> NodeStats {
        self.stats
    }

    /// Current hard state.
    #[must_use]
    pub fn hard_state(&self) -> HardState {
        HardState {
            term: self.term,
            vote: self.vote,
            commit: self.commit,
            lineage_id: self.lineage,
        }
    }

    /// The committed entry at `index` if it is held in memory.
    #[must_use]
    pub fn committed_entry(&self, index: u64) -> Option<&HaEntry> {
        if index > self.commit {
            return None;
        }
        self.log.entry(index)
    }

    // ------------------------------------------------------------------ inputs

    /// Registers lightweight metadata of an eligible on-disk snapshot send source without
    /// pinning its compressed bytes in RAM.
    pub fn set_snapshot_meta(&mut self, info: SnapshotInfo) {
        if self.snap_meta.is_none_or(|m| m.index <= info.index) {
            self.snap_meta = Some(info);
            self.snap_src_unbacked = false;
            if self.snap_src.as_ref().is_some_and(|b| b.index < info.index)
                && !self.has_active_snapshot_sends()
            {
                self.snap_src = None;
            }
        }
    }

    /// Clears the registered on-disk snapshot metadata (e.g. if the file could not be
    /// reloaded on demand so a fresh snapshot must be built).
    pub(crate) fn clear_snapshot_meta(&mut self) {
        self.snap_meta = None;
        self.snap_load_needed = false;
        for p in self.progress.values_mut() {
            p.snap_pending = false;
        }
    }

    /// Snapshot leaders stream to followers behind the compacted log.
    pub fn set_snapshot_source(&mut self, blob: Arc<SnapshotBlob>) {
        self.provide_snapshot_source(blob, false);
    }

    /// Supplies a wire snapshot blob (either loaded on demand from disk with
    /// `backed_by_disk = true`, or a transfer-only re-encode with `backed_by_disk = false`)
    /// and starts/refreshes any pending peer snapshot transfers.
    pub(crate) fn provide_snapshot_source(
        &mut self,
        blob: Arc<SnapshotBlob>,
        backed_by_disk: bool,
    ) {
        let info = SnapshotInfo::from_wire_blob(&blob);
        if self.snap_meta.is_none_or(|m| m.index <= info.index) {
            self.snap_meta = Some(info);
        }
        if self.snap_src.as_ref().is_none_or(|s| s.index <= blob.index) {
            self.snap_src = Some(blob);
            self.snap_src_unbacked = !backed_by_disk;
        }
        self.snap_load_needed = false;
        let mut ready = [0u64; MAX_MEMBERS];
        let mut n = 0usize;
        for (&id, pr) in &mut self.progress {
            if pr.snap_pending {
                pr.snap_pending = false;
                if let Some(slot) = ready.get_mut(n) {
                    *slot = id;
                    n += 1;
                }
            }
        }
        let Some(src) = self.snap_src.clone() else {
            return;
        };
        for &id in ready.get(..n).unwrap_or_default() {
            if let Some(pr) = self.progress.get_mut(&id) {
                if let Some(s) = pr.snap.as_mut() {
                    s.refresh(Some(&src));
                } else {
                    pr.state = PState::Snapshot;
                    pr.inflight.clear();
                    pr.snap = Some(SnapSend {
                        blob: Arc::clone(&src),
                        acked: 0,
                        sent: 0,
                        idle: 0,
                        dup_retransmitted: None,
                    });
                }
            }
            self.pump_snapshot(id);
        }
    }

    /// Drops the in-RAM snapshot blob once no peer is actively receiving a snapshot (an
    /// unbacked transfer-only re-encode is kept while leading until its transfer finishes
    /// or leadership is lost).
    pub(crate) fn clear_idle_snapshot_source(&mut self) {
        if self.has_active_snapshot_sends() || self.snap_load_needed {
            return;
        }
        if !self.snap_src_unbacked || !self.is_leader() {
            self.snap_src = None;
            self.snap_src_unbacked = false;
        }
    }

    /// The state machine applied everything up to `index`.
    pub fn set_applied(&mut self, index: u64) {
        self.applied = self.applied.max(index.min(self.commit));
    }

    /// Forgets log entries up to `index` (covered by a durable snapshot).
    pub fn compact_log(&mut self, index: u64) {
        let index = index.min(self.applied);
        if let Some(t) = self.log.term(index) {
            while self.conf_log.front().is_some_and(|&(i, _)| i <= index) {
                if let Some((_, m)) = self.conf_log.pop_front() {
                    self.base_membership = m;
                }
            }
            self.log.compact_to(index, t);
        }
    }

    /// The `(term, index)` the next appended entry must carry (leader).
    #[must_use]
    pub fn next_entry_pos(&self) -> (u64, u64) {
        (self.term, self.log.last_index() + 1)
    }

    /// Leader: appends one locally built entry (its `(term, index)` must be
    /// [`Self::next_entry_pos`]); replication starts on the next [`Self::take_ready`].
    pub fn append(&mut self, e: HaEntry) -> Result<u64, &'static str> {
        if !self.is_leader() {
            return Err("not the raft leader");
        }
        if (e.term, e.index) != self.next_entry_pos() {
            return Err("entry position does not match the log");
        }
        let index = e.index;
        if matches!(e.raw.get(..2), Some(b"RC")) {
            let Ok(HaPayload::Conf { change, membership }) = e.payload() else {
                return Err("invalid membership entry");
            };
            if !membership.reflects(change) {
                return Err("invalid membership entry");
            }
            // Raft §4.1 preconditions enforced at the consensus core boundary:
            // 1. Leader must have committed an entry in its current term (§5.4.2).
            // 2. At most one uncommitted configuration change in the log at a time.
            // 3. The new configuration must be the valid single-step transition from
            //    the current active membership.
            if self.commit < self.term_start {
                return Err("leader has not committed an entry in its current term");
            }
            if self.latest_conf_index() > self.commit {
                return Err("a membership change is already in progress");
            }
            if self.membership.apply(change).ok().as_ref() != Some(&membership) {
                return Err("membership does not match single-step change");
            }
            self.pending_conf_index = index;
            self.log.push(e.clone());
            self.unwritten.push(e);
            self.conf_log.push_back((index, membership.clone()));
            self.adopt_leader_membership(membership);
            self.need_broadcast = true;
            return Ok(index);
        }
        self.log.push(e.clone());
        self.unwritten.push(e);
        self.need_broadcast = true;
        Ok(index)
    }

    /// Logical clock tick.
    pub fn tick(&mut self) {
        self.age_reads();
        self.state_ticks = self.state_ticks.saturating_add(1);
        self.contact_ticks = self.contact_ticks.saturating_add(1);
        if self.is_leader() {
            self.tick_leader();
        } else {
            self.election_elapsed = self.election_elapsed.saturating_add(1);
            if self.promotable() && self.election_elapsed >= self.randomized {
                self.election_elapsed = 0;
                let reason = if self.role == Role::PreCandidate {
                    TransitionReason::PreVoteRetry
                } else {
                    TransitionReason::ElectionTimeout
                };
                self.campaign(self.cfg.pre_vote, false, reason);
            }
        }
    }

    fn tick_leader(&mut self) {
        self.heartbeat_elapsed += 1;
        self.election_elapsed += 1;
        if self.election_elapsed >= self.cfg.election_ticks {
            self.election_elapsed = 0;
            if let Some((_, age)) = &mut self.transfer {
                *age += 1;
                if *age >= 2 {
                    self.transfer = None;
                }
            }
            if self.cfg.check_quorum && !self.quorum_active() {
                let term = self.term;
                self.become_follower(term, 0, TransitionReason::CheckQuorumLost);
                return;
            }
            self.contact_ticks = 0;
            for p in self.progress.values_mut() {
                p.was_active = core::mem::take(&mut p.recent_active);
            }
        }
        self.tick_snapshots();
        if self.heartbeat_elapsed >= self.cfg.heartbeat_ticks {
            self.heartbeat_elapsed = 0;
            self.read_seq += 1;
            let seq = self.read_seq;
            self.broadcast_heartbeat(seq);
        }
    }

    fn promotable(&self) -> bool {
        self.membership.is_voter(self.cfg.id)
            && self.installing.is_none()
            && !self.behind_watermark()
    }

    fn quorum_active(&self) -> bool {
        let active = self
            .membership
            .voters()
            .iter()
            .filter(|&&v| self.recently_active(v))
            .count();
        active >= self.membership.quorum()
    }

    fn randomize(&mut self) {
        self.randomize_from(self.cfg.election_ticks);
    }

    /// Next timer in `[base, 2 * base)` ticks.
    fn randomize_from(&mut self, base: u32) {
        // xorshift64*: deterministic jitter per (seed, id, cluster).
        let mut x = self.rng | 1;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        let r = x.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33;
        let base = u64::from(base.max(1));
        let jitter = r % base;
        self.randomized = u32::try_from(base + jitter).unwrap_or(u32::MAX);
    }

    /// Base of the F-053 pre-vote retry timer: `max(2 * heartbeat, election / 4)` ticks,
    /// at most one election timeout (`[5, 10)` ticks = 0.5-1 s at the HA defaults).
    ///
    /// A pre-vote round only starts after a whole randomized election timeout without
    /// leader contact, but its messages can still go unanswered: a voter whose own
    /// clock lags by a tick is inside its leader lease and drops it, a frame is lost,
    /// or a concurrent lower-ID pre-candidate denies it ([`Self::yields_pre_vote`]).
    /// Waiting another full `[election, 2 * election)` for the retry pushed leader
    /// failover past the 5 s release budget. A pre-vote changes no term and every voter
    /// still in its lease ignores it, so retrying it sooner cannot disrupt a live leader
    /// (the F-027 fsync-stall window, `election_ticks`, still governs the first attempt
    /// and every real, term-bumping election).
    #[must_use]
    pub fn pre_vote_retry_ticks(&self) -> u32 {
        let e = self.cfg.election_ticks.max(1);
        (2 * self.cfg.heartbeat_ticks).max(e / 4).clamp(1, e)
    }

    // ------------------------------------------------------------------ outputs

    /// Messages to send now and the persist jobs to hand to the WAL writer, in order
    /// (each at most [`NodeConfig::max_persist_bytes`] of entries).
    pub fn take_ready(&mut self) -> (Vec<Message>, Vec<PersistJob>) {
        if self.need_broadcast {
            self.need_broadcast = false;
            if self.is_leader() {
                self.broadcast_append(false);
            }
        }
        if self.pending_read_broadcast {
            self.pending_read_broadcast = false;
            if self.is_leader() && !self.reads.is_empty() {
                self.stats.read_batches_sent += 1;
                let seq = self.read_seq;
                self.broadcast_heartbeat(seq);
            }
        }
        let mut jobs = Vec::new();
        while let Some(job) = self.cut_job() {
            jobs.push(job);
        }
        // Bind only the new suffix to the last job of the split. Already bound
        // replies must cost nothing on subsequent polls while the WAL is busy.
        for (need, _) in self.deferred.iter_mut().rev() {
            if *need != AFTER_CUT {
                break;
            }
            *need = self.issued_seq;
        }
        self.release_deferred();
        (core::mem::take(&mut self.msgs), jobs)
    }

    /// Pending events (reads, snapshots, leadership).
    pub fn take_events(&mut self) -> Vec<NodeEvent> {
        core::mem::take(&mut self.events)
    }

    fn hs_changed(&self) -> bool {
        self.hs_written.term != self.term
            || self.hs_written.vote != self.vote
            || self.hs_written.lineage_id != self.lineage
    }

    fn cut_job(&mut self) -> Option<PersistJob> {
        // `commit` is a non-safety-critical hint (`ha/durability.rs`); never cut a
        // standalone 0-entry HardState-only job solely because `commit` moved while idle.
        // The latest `commit` piggybacks on the next real entry/reset/hard-state job.
        if self.unwritten.is_empty() && self.reset_pending.is_none() && !self.hs_changed() {
            return None;
        }
        self.issued_seq += 1;
        let entries = self.take_job_entries();
        let reset = self.reset_pending.take();
        let written = entries
            .last()
            .map(|e| e.index)
            .or(reset.map(|r| r.0))
            .unwrap_or(0)
            .max(self.persisted);
        let hard_state = HardState {
            term: self.term,
            vote: self.vote,
            commit: self.commit.min(written),
            lineage_id: self.lineage,
        };
        self.hs_written = hard_state;
        if let Some(from) = self.stale_from {
            // The first job that rewrites at or below the truncation point (or resets the
            // log) overwrites the stale suffix on replay once it is durable.
            let overwrites = reset.is_some() || entries.first().is_some_and(|e| e.index <= from);
            if self.stale_seq.is_none() && overwrites {
                self.stale_seq = Some(self.issued_seq);
            }
        }
        if let Some(i) = entries.last().map(|e| e.index).or(reset.map(|r| r.0)) {
            self.cut_hi = i;
        }
        let mut job = PersistJob {
            seq: self.issued_seq,
            reset,
            entries,
            hard_state,
            watermark: self.watermark,
        };
        if let Some((i, t)) = job.last() {
            self.watermark = self.watermark.max(LogMark::at(i, t));
            job.watermark = self.watermark;
        }
        Some(job)
    }

    /// Cuts a single `HardState`-only job on graceful shutdown if `commit` has advanced
    /// past the last persisted `HardState::commit` hint, so a clean reopen replays up to
    /// the last committed index immediately without waiting for a new leader heartbeat.
    pub fn flush_commit_hint(&mut self) -> Option<PersistJob> {
        let target = self.commit.min(self.persisted);
        if target <= self.hs_written.commit {
            return None;
        }
        self.issued_seq += 1;
        let hard_state = HardState {
            term: self.term,
            vote: self.vote,
            commit: target,
            lineage_id: self.lineage,
        };
        self.hs_written = hard_state;
        Some(PersistJob {
            seq: self.issued_seq,
            reset: None,
            entries: Vec::new(),
            hard_state,
            watermark: self.watermark,
        })
    }

    /// Cuts a job carrying a queued snapshot reset marker (and any unwritten entries
    /// above it), only when a reset marker is actually pending. Used by the graceful
    /// shutdown flush after a fenced reset snapshot; never cuts unrelated entries.
    pub(crate) fn take_reset_job(&mut self) -> Option<PersistJob> {
        self.reset_pending?;
        self.cut_job()
    }

    /// The longest prefix of `unwritten` within [`NodeConfig::max_persist_bytes`]
    /// (always at least one entry).
    fn take_job_entries(&mut self) -> Vec<HaEntry> {
        let cap = self.cfg.max_persist_bytes;
        if cap == 0 {
            return core::mem::take(&mut self.unwritten);
        }
        let mut bytes = 0usize;
        let mut n = 0usize;
        for e in &self.unwritten {
            if n > 0 && bytes.saturating_add(e.len()) > cap {
                break;
            }
            bytes = bytes.saturating_add(e.len());
            n += 1;
        }
        let rest = self.unwritten.split_off(n.min(self.unwritten.len()));
        core::mem::replace(&mut self.unwritten, rest)
    }

    /// Sequence a reply must wait for to only leave once the current state is durable
    /// ([`AFTER_CUT`]: the last job of the next [`Self::take_ready`]). Once a reply
    /// awaits the cut, keep all subsequent replies behind the same barrier.
    fn durable_seq(&self) -> u64 {
        if !self.unwritten.is_empty()
            || self.reset_pending.is_some()
            || self.hs_changed()
            || self
                .deferred
                .back()
                .is_some_and(|&(need, _)| need == AFTER_CUT)
        {
            AFTER_CUT
        } else {
            self.issued_seq
        }
    }

    /// Pop only the durable prefix. Removing replies one by one from the front of
    /// a flat vector made a partial WAL completion quadratic in the backlog.
    fn release_deferred(&mut self) {
        while self
            .deferred
            .front()
            .is_some_and(|&(need, _)| need <= self.done_seq)
        {
            let Some((_, m)) = self.deferred.pop_front() else {
                break;
            };
            if m.term == self.term || matches!(m.body, MsgBody::VoteResp { pre: true, .. }) {
                self.msgs.push(m);
            }
        }
    }

    fn send_after_persist(&mut self, m: Message) {
        let need = self.durable_seq();
        if need <= self.done_seq {
            self.msgs.push(m);
            return;
        }
        // ReadIndex heartbeats can trigger repeated probes of the same unflushed
        // entry, and a leader resends an unanswered snapshot. One identical cumulative ack
        // covers them all. Only coalesce while queued on the same WAL job, so a retry after
        // delivery gets a fresh ack.
        if matches!(
            m.body,
            MsgBody::AppendResp { reject: false, .. } | MsgBody::SnapshotResp { reject: false, .. }
        ) && self
            .deferred
            .back()
            .is_some_and(|(seq, last)| *seq == need && *last == m)
        {
            return;
        }
        self.deferred.push_back((need, m));
    }

    /// The writer finished job `seq`, whose last written entry was `last` (call only once
    /// the job's watermark is durable too).
    pub fn on_persisted(&mut self, seq: u64, last: Option<(u64, u64)>) {
        self.done_seq = self.done_seq.max(seq);
        if self.stale_seq.is_some_and(|q| seq >= q) {
            self.stale_from = None;
            self.stale_seq = None;
            self.stale_low = None;
        }
        if let Some((i, t)) = last {
            // A job cut before a snapshot reset marker is ignored on replay: it never
            // makes anything durable.
            if seq >= self.reset_barrier && self.log.term(i) == Some(t) {
                self.persisted = self.persisted.max(i);
            }
        }
        self.release_deferred();
        self.ack_durable_prefix();
        if self.is_leader() && self.maybe_commit() {
            self.broadcast_append(true);
            self.maybe_step_down_removed_leader();
        }
    }

    /// Follower: acknowledges the durable prefix the current leader verified as soon as a
    /// job completes, instead of only after the last job of a split `Append`: the leader
    /// commits the prefix and every replica can snapshot and recycle its WAL ring while
    /// the rest is still being written (no multi-voter burst deadlock on a small ring).
    fn ack_durable_prefix(&mut self) {
        if self.role != Role::Follower || self.leader == 0 || self.installing.is_some() {
            return;
        }
        let ack = self.persisted.min(self.verified);
        if ack <= self.acked {
            return;
        }
        self.acked = ack;
        let body = MsgBody::AppendResp {
            reject: false,
            index: ack,
            hint: 0,
        };
        self.send(self.leader, self.term, body);
    }

    // ------------------------------------------------------------------ messages

    fn send(&mut self, to: NodeId, term: u64, body: MsgBody) {
        self.msgs.push(Message {
            cluster_id: self.cfg.cluster_id,
            from: self.cfg.id,
            to,
            term,
            lineage_id: self.lineage,
            body,
        });
    }

    fn msg(&self, to: NodeId, term: u64, body: MsgBody) -> Message {
        Message {
            cluster_id: self.cfg.cluster_id,
            from: self.cfg.id,
            to,
            term,
            lineage_id: self.lineage,
            body,
        }
    }

    fn in_lease(&self) -> bool {
        self.cfg.check_quorum && self.leader != 0 && self.election_elapsed < self.cfg.election_ticks
    }

    /// Feeds one peer message.
    pub fn step(&mut self, m: Message) {
        if m.cluster_id != self.cfg.cluster_id {
            self.stats.foreign_cluster += 1;
            return;
        }
        if m.to != self.cfg.id || m.from == 0 || m.from == self.cfg.id {
            self.stats.misrouted += 1;
            return;
        }
        // Lineage fence: another history sharing our cluster ID (e.g. a fresh quorum
        // bootstrapped over an upgraded founder's ID) never steps our term, wins our
        // vote, or replaces our log / state machine.
        if crate::ha::lineage::conflicts(self.lineage, m.lineage_id) {
            self.stats.foreign_lineage += 1;
            self.stats.last_foreign_lineage = (m.from, m.lineage_id);
            return;
        }
        if matches!(
            m.body,
            MsgBody::Forward { .. } | MsgBody::ForwardResp { .. }
        ) {
            self.step_forwarding(m);
            return;
        }
        if m.term > self.term {
            if !self.step_higher_term(&m) {
                return;
            }
        } else if m.term < self.term {
            self.step_lower_term(&m);
            return;
        }
        self.dispatch(m);
    }

    /// `false`: drop the message.
    fn step_higher_term(&mut self, m: &Message) -> bool {
        match m.body {
            MsgBody::Vote { pre, force, .. } => {
                if !force && self.in_lease() {
                    return false;
                }
                if !pre {
                    self.become_follower(m.term, 0, TransitionReason::HigherTermVote);
                }
            }
            MsgBody::VoteResp {
                pre: true,
                granted: true,
            } => {}
            MsgBody::Append { .. } | MsgBody::Heartbeat { .. } | MsgBody::Snapshot(_) => {
                self.become_follower(m.term, m.from, TransitionReason::HigherTermLeader);
            }
            _ => self.become_follower(m.term, 0, TransitionReason::HigherTermRpc),
        }
        true
    }

    fn step_lower_term(&mut self, m: &Message) {
        match m.body {
            MsgBody::Append { .. } | MsgBody::Heartbeat { .. } | MsgBody::Snapshot(_) => {
                // A deposed leader: our higher term makes it step down.
                let body = MsgBody::AppendResp {
                    reject: true,
                    index: 0,
                    hint: 0,
                };
                self.send(m.from, self.term, body);
            }
            MsgBody::Vote { pre: true, .. } => {
                let body = MsgBody::VoteResp {
                    pre: true,
                    granted: false,
                };
                self.send(m.from, self.term, body);
            }
            _ => {}
        }
    }

    fn dispatch(&mut self, m: Message) {
        let from = m.from;
        let term = m.term;
        match m.body {
            MsgBody::Vote {
                pre,
                last_index,
                last_term,
                ..
            } => {
                self.handle_vote(from, term, pre, LogMark::at(last_index, last_term));
            }
            MsgBody::VoteResp { pre, granted } => self.handle_vote_resp(from, term, pre, granted),
            MsgBody::Append {
                prev_index,
                prev_term,
                commit,
                entries,
            } => {
                let _ = self.adopt_lineage(m.lineage_id);
                self.follow(from);
                self.handle_append(from, prev_index, prev_term, commit, entries);
            }
            MsgBody::Heartbeat { commit, ctx } => {
                self.follow(from);
                self.heartbeat_commit(from, commit);
                self.send(from, self.term, MsgBody::HeartbeatResp { ctx });
            }
            MsgBody::Snapshot(c) => {
                let _ = self.adopt_lineage(m.lineage_id);
                self.follow(from);
                if m.lineage_id == self.lineage {
                    self.commit_held_snapshot(&c);
                }
                self.handle_snapshot(from, &c);
            }
            MsgBody::AppendResp {
                reject,
                index,
                hint,
            } => self.handle_append_resp(from, reject, index, hint),
            MsgBody::HeartbeatResp { ctx } => self.handle_heartbeat_resp(from, ctx),
            MsgBody::SnapshotResp {
                index,
                next_offset,
                reject,
            } => self.handle_snapshot_resp(from, index, next_offset, reject),
            MsgBody::ReadIndex { ctx, boot } => self.handle_read_request(from, ctx, boot),
            MsgBody::ReadIndexResp {
                ctx,
                boot,
                index,
                ok,
            } => {
                // `boot` names this incarnation: a delayed answer to a request of a previous
                // one (same `ctx`, counter restarted) must never satisfy a fresh read.
                if boot == self.cfg.boot_nonce && self.follower_reads.remove(&ctx).is_some() {
                    self.events.push(if ok {
                        NodeEvent::ReadReady { ctx, index }
                    } else {
                        NodeEvent::ReadFailed { ctx }
                    });
                }
            }
            MsgBody::TimeoutNow => {
                if self.promotable() && !self.is_leader() {
                    self.campaign(false, true, TransitionReason::TransferTimeoutNow);
                }
            }
            // Screened in `step_forwarding` before any term logic; never dispatched.
            MsgBody::Forward { .. } | MsgBody::ForwardResp { .. } => {}
        }
    }

    /// Write-forwarding frames, screened before any term comparison so they can never
    /// step the term, change the known leader or reset an election timer: a `Forward`
    /// only from a **voter** of the active membership (never a learner or a removed
    /// member), a `ForwardResp` only from a voter and only for this incarnation's boot
    /// nonce. The state-machine layer then checks the request it answers is outstanding.
    fn step_forwarding(&mut self, m: Message) {
        let from = m.from;
        if !self.membership.is_voter(from) {
            self.stats.forwards_dropped += 1;
            return;
        }
        match m.body {
            MsgBody::Forward { ctx, boot, data } => self.events.push(NodeEvent::Forwarded {
                from,
                term: m.term,
                ctx,
                boot,
                data,
            }),
            MsgBody::ForwardResp {
                ctx,
                boot,
                index,
                data,
            } => {
                // `boot` names this incarnation: an answer to a previous one (same
                // `ctx`, counter restarted) never resolves a fresh request.
                if boot == self.cfg.boot_nonce {
                    self.events.push(NodeEvent::ForwardAnswered {
                        from,
                        ctx,
                        index,
                        data,
                    });
                } else {
                    self.stats.forwards_dropped += 1;
                }
            }
            _ => {}
        }
    }

    /// `true` only for an unassigned joining learner: no lineage yet, not a voter of its
    /// active membership, nothing committed and no snapshot. An established voter (or
    /// any replica with committed state) can never take a foreign lineage, whatever a
    /// peer claims — every voter carries its lineage from bootstrap, upgrade or the
    /// `Append` / `InstallSnapshot` that first fed it as a learner.
    #[must_use]
    pub fn may_adopt_lineage(&self) -> bool {
        self.lineage == 0
            && !self.membership.is_voter(self.cfg.id)
            && self.commit == 0
            && self.log.snapshot_index() == 0
    }

    /// An unassigned joining learner ([`Self::may_adopt_lineage`]) adopts the lineage of
    /// the current leader's first `Append` / `InstallSnapshot`; anything else is a no-op.
    /// The change is part of the hard state, so the next job publishes it in the sidecar
    /// before any reply that waits on it leaves. Returns whether it was adopted.
    pub(crate) fn adopt_lineage(&mut self, lineage: u64) -> bool {
        if lineage == 0 || !self.may_adopt_lineage() {
            return false;
        }
        self.lineage = lineage;
        true
    }

    /// Same-term leader traffic: (re)acknowledge `from` as leader.
    fn follow(&mut self, from: NodeId) {
        if self.role != Role::Follower || self.leader != from {
            let term = self.term;
            self.become_follower(term, from, TransitionReason::LeaderDiscovered);
        }
        self.election_elapsed = 0;
        self.contact_ticks = 0;
    }

    fn commit_to(&mut self, index: u64) {
        if index > self.commit {
            self.commit = index;
        }
    }

    /// Follower: a heartbeat carries no log-matching check, so it only advances the commit
    /// index over entries the current leader verified ([`Self::verified`]). A recovered log
    /// (e.g. an obsolete suffix a `TruncateToPrefix` brought back) is never verified until
    /// an `Append` checks it: a heartbeat committing beyond `verified` makes the follower
    /// reject at that index instead, and the leader re-probes from there.
    fn heartbeat_commit(&mut self, from: NodeId, commit: u64) {
        // Freeze commit advancement while an asynchronous snapshot install is
        // in flight so the event loop cannot apply a suffix above the snapshot
        // and then have install completion regress `self.applied` back to `S`.
        if self.installing.is_some() {
            return;
        }
        let bound = self.verified.min(self.log.last_index());
        self.commit_to(commit.min(bound));
        if commit > self.commit {
            let body = MsgBody::AppendResp {
                reject: true,
                index: commit,
                hint: self.log.last_index().min(commit - 1),
            };
            self.send(from, self.term, body);
        }
    }

    /// Follower: highest index known to match the current leader's log this term (`0`
    /// after a boot or a leader change).
    #[must_use]
    pub fn verified(&self) -> u64 {
        self.verified
    }

    // ------------------------------------------------------------------ elections

    fn campaign(&mut self, pre: bool, force: bool, reason: TransitionReason) {
        let before = self.state_mark();
        self.stats.elections += 1;
        self.votes.clear();
        self.votes.insert(self.cfg.id, true);
        self.leader = 0;
        self.election_elapsed = 0;
        self.pre_vote_first_round = pre && reason == TransitionReason::ElectionTimeout;
        if pre {
            // An unanswered pre-vote round retries soon (F-053); see
            // `pre_vote_retry_ticks`.
            self.randomize_from(self.pre_vote_retry_ticks());
        } else {
            self.randomize();
        }
        let target = if pre {
            self.role = Role::PreCandidate;
            self.term + 1
        } else {
            self.fail_reads();
            self.term += 1;
            self.vote = self.cfg.id;
            self.role = Role::Candidate;
            self.term
        };
        self.events.push(NodeEvent::LeaderChanged {
            leader: 0,
            term: self.term,
        });
        // Every campaign is an election event, even a repeated pre-vote round.
        self.note_transition(before, reason, true);
        if self.tally() {
            return;
        }
        let (last_index, last_term) = (self.log.last_index(), self.log.last_term());
        let me = self.cfg.id;
        let voters: Vec<NodeId> = self.membership.voters().to_vec();
        for v in voters.into_iter().filter(|&v| v != me) {
            let body = MsgBody::Vote {
                pre,
                force,
                last_index,
                last_term,
            };
            let m = self.msg(v, target, body);
            if pre {
                self.msgs.push(m);
            } else {
                // Our own vote must be durable before it can help elect us.
                self.send_after_persist(m);
            }
        }
    }

    /// Counts votes; `true` when the round finished (won or lost).
    fn tally(&mut self) -> bool {
        let voters = self.membership.voters();
        let granted = voters
            .iter()
            .filter(|v| self.votes.get(v) == Some(&true))
            .count();
        let rejected = voters
            .iter()
            .filter(|v| self.votes.get(v) == Some(&false))
            .count();
        let q = self.membership.quorum();
        if q > 0 && granted >= q {
            if self.role == Role::PreCandidate {
                self.campaign(false, false, TransitionReason::PreVoteWon);
            } else {
                self.become_leader();
            }
            return true;
        }
        if q > 0 && rejected >= q {
            let term = self.term;
            self.become_follower(term, 0, TransitionReason::VoteRejected);
            return true;
        }
        false
    }

    /// F-053 pre-vote tie-break: `false` when this replica is itself pre-campaigning for
    /// the same target term (`term == self.term + 1`) and `from` must not be granted.
    ///
    /// A pre-vote records nothing, so two replicas whose election timers fire together
    /// (equal randomized timeouts, e.g. both survivors of a leader crash) would grant
    /// each other's pre-vote, both start the real election of the same term, vote for
    /// themselves and split it: the next attempt waits a whole re-randomized election
    /// timeout (2-4 s at the HA default), pushing failover past the release budget. A
    /// pre-candidate therefore yields a *concurrent* pre-vote only to a strictly more
    /// up-to-date log or, on an equal log, to the lower replica ID, so at most one of
    /// the concurrent pre-candidates collects the others' grants.
    ///
    /// Safety is untouched (a pre-vote never changes a term or a vote). Liveness: the
    /// rule applies only during this replica's FIRST pre-vote round for that exact term
    /// (the one an election timeout started, where lockstep timers collide); a denied
    /// pre-candidate stays in its round (one rejection is no quorum) and follows the
    /// winner's real `Vote`. Should the winner's own pre-vote have gone unanswered (a
    /// voter still inside its leader lease drops it), the winner retries within
    /// [`Self::pre_vote_retry_ticks`], not a whole election timeout.
    ///
    /// F-076: retry rounds grant without the tie-break. Applied in every round, a lower
    /// ID that can never reach a quorum itself (e.g. five voters, two dead, a broken
    /// link between the other two survivors, or persistent one-way loss) denied the one
    /// replica that could, forever. Retry timers are independently jittered, so two
    /// retry rounds colliding into a split is rare and costs one election timeout, after
    /// which the re-campaign is a first round again.
    fn yields_pre_vote(&self, from: NodeId, term: u64, mark: LogMark) -> bool {
        !self.pre_vote_first_round
            || self.role != Role::PreCandidate
            || term != self.term + 1
            || mark > self.last_mark()
            || from < self.cfg.id
    }

    fn handle_vote(&mut self, from: NodeId, term: u64, pre: bool, mark: LogMark) {
        // At least as up-to-date as the log *and* as the durable watermark: a log that lost
        // acknowledged entries (TruncateToPrefix) never elects a leader missing them.
        let up_to_date = mark >= self.last_mark() && mark >= self.watermark;
        // Standard textbook Raft (§4.1 / §5.2): any replica that has joined a cluster
        // (non-empty voter set, whether voter or learner) evaluates `(Pre)Vote` using
        // leader-lease (checked in `step_higher_term`), term, durable-vote and up-to-date
        // log/watermark rules, so partial delivery of a promotion entry cannot deadlock
        // elections. Completely uninitialized joiners (empty voter set) never vote;
        // campaigning and vote tallying remain strictly restricted to active voters.
        let joined = !self.membership.voters().is_empty();
        let can_vote = if pre {
            (term > self.term || (self.leader == 0 && (self.vote == 0 || self.vote == from)))
                && self.yields_pre_vote(from, term, mark)
        } else {
            self.vote == from || (self.vote == 0 && self.leader == 0)
        };
        if joined && can_vote && up_to_date {
            if pre {
                let body = MsgBody::VoteResp { pre, granted: true };
                self.send(from, term, body);
            } else {
                self.vote = from;
                self.election_elapsed = 0;
                let m = self.msg(from, self.term, MsgBody::VoteResp { pre, granted: true });
                self.send_after_persist(m);
            }
        } else {
            let body = MsgBody::VoteResp {
                pre,
                granted: false,
            };
            self.send(from, self.term, body);
        }
    }

    fn handle_vote_resp(&mut self, from: NodeId, term: u64, pre: bool, granted: bool) {
        let mine = match self.role {
            Role::PreCandidate => pre && term == self.term + 1,
            Role::Candidate => !pre && term == self.term,
            _ => false,
        };
        if !(mine || (self.role == Role::PreCandidate && pre && !granted && term == self.term)) {
            return;
        }
        self.votes.insert(from, granted);
        self.tally();
    }

    fn become_follower(&mut self, term: u64, leader: NodeId, reason: TransitionReason) {
        let before = self.state_mark();
        let was_leader = self.is_leader();
        let term_changed = term > self.term;
        if term > self.term {
            self.term = term;
            self.vote = 0;
        }
        if was_leader || self.role != Role::Follower || self.leader != leader {
            self.fail_reads();
        }
        let changed = self.leader != leader || self.role != Role::Follower;
        if changed || term_changed {
            self.verified = 0;
            self.acked = 0;
        }
        self.role = Role::Follower;
        self.leader = leader;
        self.election_elapsed = 0;
        self.transfer = None;
        self.invalidate_lease();
        self.pending_read_broadcast = false;
        self.progress.clear();
        self.snap_load_needed = false;
        self.votes.clear();
        self.randomize();
        if changed {
            self.events.push(NodeEvent::LeaderChanged {
                leader,
                term: self.term,
            });
        }
        self.note_transition(before, reason, false);
    }

    fn become_leader(&mut self) {
        let before = self.state_mark();
        self.role = Role::Leader;
        self.leader = self.cfg.id;
        self.heartbeat_elapsed = 0;
        self.election_elapsed = 0;
        self.transfer = None;
        self.invalidate_lease();
        self.pending_read_broadcast = false;
        let next = self.log.last_index() + 1;
        self.progress.clear();
        let members: Vec<NodeId> = self.membership.members().collect();
        for id in members.into_iter().filter(|&id| id != self.cfg.id) {
            let mut p = Progress::new(next);
            p.recent_active = true;
            self.progress.insert(id, p);
        }
        // Term-start entry: commits every earlier-term entry (Raft §5.4.2) and gates
        // proposals, conf changes and ReadIndex until committed.
        let (term, index) = self.next_entry_pos();
        if let Ok(noop) = HaEntry::store(term, index, EntryKind::Noop) {
            self.log.push(noop.clone());
            self.unwritten.push(noop);
        }
        self.term_start = index;
        self.pending_conf_index = index;
        self.events.push(NodeEvent::LeaderChanged {
            leader: self.cfg.id,
            term: self.term,
        });
        self.note_transition(before, TransitionReason::QuorumWon, false);
        self.contact_ticks = 0;
        if self.maybe_commit() {
            self.process_waiting_reads();
        }
        self.broadcast_append(true);
        self.maybe_step_down_removed_leader();
    }

    // ------------------------------------------------------------------ replication

    fn broadcast_append(&mut self, allow_empty: bool) {
        let mut peers = [0u64; MAX_MEMBERS];
        let mut n = 0usize;
        for &id in self.progress.keys() {
            if let Some(slot) = peers.get_mut(n) {
                *slot = id;
                n += 1;
            }
        }
        for &p in peers.get(..n).unwrap_or_default() {
            self.send_append(p, allow_empty);
        }
    }

    fn send_append(&mut self, to: NodeId, allow_empty: bool) {
        let last = self.log.last_index();
        let (max_e, max_b, max_inflight) = (
            self.cfg.max_append_entries.max(1),
            self.cfg.max_append_bytes,
            self.cfg.max_inflight.max(1),
        );
        let Some(pr) = self.progress.get(&to) else {
            return;
        };
        match pr.state {
            PState::Snapshot => return,
            PState::Probe if pr.probe_sent => return,
            PState::Replicate if pr.inflight.len() >= max_inflight => return,
            _ => {}
        }
        let next = pr.next;
        let prev = next - 1;
        let Some(prev_term) = self.log.term(prev) else {
            self.start_snapshot(to);
            return;
        };
        let entries = if next <= last {
            self.log.entries_from(next, max_e, max_b)
        } else {
            Vec::new()
        };
        if entries.is_empty() && !allow_empty && pr.state == PState::Replicate {
            return;
        }
        let commit = self.commit;
        let sent_last = entries.last().map(|e| e.index);
        let sent_ms = self.now_ms;
        if let Some(pr) = self.progress.get_mut(&to) {
            match (pr.state, sent_last) {
                (PState::Replicate, Some(l)) => {
                    pr.next = l + 1;
                    pr.inflight.push_back((l, sent_ms));
                }
                (PState::Probe, _) => {
                    pr.probe_sent = true;
                }
                _ => {}
            }
        }
        let body = MsgBody::Append {
            prev_index: prev,
            prev_term,
            commit,
            entries,
        };
        self.send(to, self.term, body);
    }

    /// Leader: an empty `Append` at `index` (the follower's match index, see
    /// [`Self::handle_append_resp`]): the follower verifies its log there and may then
    /// commit up to it, whatever its replication state (no progress bookkeeping: it
    /// carries no entries). Its rejection is answered at exactly `index`.
    fn send_verify_probe(&mut self, to: NodeId, index: u64) {
        let Some(prev_term) = self.log.term(index) else {
            // Compacted: the regular probe / snapshot path repairs the follower.
            return;
        };
        let body = MsgBody::Append {
            prev_index: index,
            prev_term,
            commit: self.commit,
            entries: Vec::new(),
        };
        self.send(to, self.term, body);
    }

    fn handle_append(
        &mut self,
        from: NodeId,
        mut prev: u64,
        mut prev_term: u64,
        commit: u64,
        mut entries: Vec<HaEntry>,
    ) {
        if self.installing.is_some() {
            return;
        }
        if prev < self.commit {
            // Everything up to our commit index already matches the leader: keep only
            // the suffix above it (dropping it would strand the leader's window).
            let c = self.commit;
            entries.retain(|e| e.index > c);
            self.verified = self.verified.max(c);
            match self.log.term(c) {
                Some(t) if !entries.is_empty() => (prev, prev_term) = (c, t),
                _ => {
                    let m = self.msg(
                        from,
                        self.term,
                        MsgBody::AppendResp {
                            reject: false,
                            index: c,
                            hint: 0,
                        },
                    );
                    self.send_after_persist(m);
                    return;
                }
            }
        }
        if self.log.term(prev) != Some(prev_term) {
            let hint = self.log.last_index().min(prev.saturating_sub(1));
            let body = MsgBody::AppendResp {
                reject: true,
                index: prev,
                hint,
            };
            self.send(from, self.term, body);
            return;
        }
        let last_new = prev + u64::try_from(entries.len()).unwrap_or(u64::MAX);
        let matching = entries
            .iter()
            .take_while(|e| self.log.term(e.index) == Some(e.term))
            .count();
        let mut fresh = entries.into_iter().skip(matching);
        if let Some(first) = fresh.next() {
            if first.index <= self.commit {
                // Never rewrite a committed entry (impossible from a correct leader).
                return;
            }
            self.truncate_from(first.index);
            self.record_conf_entry(&first);
            self.log.push(first.clone());
            self.unwritten.push(first);
            for e in fresh {
                self.record_conf_entry(&e);
                self.log.push(e.clone());
                self.unwritten.push(e);
            }
        }
        self.commit_to(commit.min(last_new));
        // Our log now matches the leader's up to `last_new`: every durable prefix of it
        // may be acknowledged as soon as it is durable.
        self.verified = self.verified.max(last_new);
        let m = self.msg(
            from,
            self.term,
            MsgBody::AppendResp {
                reject: false,
                index: last_new,
                hint: 0,
            },
        );
        self.send_after_persist(m);
        self.ack_durable_prefix();
    }

    /// Leader-directed overwrite: drops every entry at or above `index`. The dropped
    /// suffix conflicts with the leader's log (it is uncommitted). The durable watermark
    /// stays: the replacement comes from a higher term, so it raises the watermark as soon
    /// as it is cut (see the module docs).
    fn truncate_from(&mut self, index: u64) {
        if index <= self.log.last_index() {
            let keep = index - 1;
            self.log.truncate_from(index);
            self.persisted = self.persisted.min(keep);
            let before = self.conf_log.len();
            self.conf_log.retain(|&(i, _)| i < index);
            if self.conf_log.len() != before {
                self.recompute_membership();
            }
        }
        if index <= self.cut_hi {
            // The WAL may hold the dropped entries until the replacement is durable. A
            // replacement job already cut covers everything below `index`; a newer one
            // must now cover `index` too.
            self.stale_from = Some(match (self.stale_from, self.stale_seq) {
                (Some(s), None) => s.min(index),
                _ => index,
            });
            self.stale_seq = None;
            self.stale_low = Some(self.stale_low.map_or(index, |l| l.min(index)));
        }
        self.verified = self.verified.min(index - 1);
        self.acked = self.acked.min(index - 1);
        self.unwritten.retain(|e| e.index < index);
    }

    fn handle_append_resp(&mut self, from: NodeId, reject: bool, index: u64, hint: u64) {
        if !self.is_leader() {
            return;
        }
        let Some(pr) = self.progress.get_mut(&from) else {
            return;
        };
        pr.recent_active = true;
        if reject {
            // Only a rejection of the outstanding probe, or (replicating) one at or above
            // the match index, is fresh: a delayed rejection of an older `Append` never
            // rewinds a healthy pipeline.
            let fresh = match pr.state {
                PState::Probe => index + 1 == pr.next,
                PState::Replicate => index >= pr.matched,
                PState::Snapshot => false,
            };
            // Below the match index, only the rejection of our own verification
            // `Append` is a genuine mismatch; a rejection at the commit index the last
            // heartbeat carried asks for that verification (a restarted follower whose
            // recovered log is unverified); anything else is a stale `Append` rejection.
            //
            // The verification `Append` probes the **match index** itself, which is
            // strictly above the heartbeat's commit index (`hb_commit < matched`): its
            // rejection carries `index == matched` while every (duplicated, delayed)
            // copy of the heartbeat rejection carries `index == hb_commit`, so a
            // duplicate can never pass for a failed verification and rewind a follower
            // that still holds every acknowledged entry. A follower that does hold
            // `matched` accepts the probe (and verifies — and commits — up to it).
            let verify_failed = !fresh && pr.verify_sent == Some(index);
            let verify_asked = !fresh
                && !verify_failed
                && pr.state != PState::Snapshot
                && index > 0
                && index == pr.hb_commit
                && index < pr.matched;
            if verify_asked {
                let at = pr.matched;
                pr.verify_sent = Some(at);
                self.send_verify_probe(from, at);
                return;
            }
            if fresh || verify_failed {
                // `hint` is the follower's last index: below the match index (or a
                // rejection *at* it), the follower lost or replaced entries it
                // acknowledged (restart, `TruncateToPrefix`). Rewind the match so the
                // probe can reach what it still holds — never raising it, so no commit
                // ever counts more than before.
                pr.matched = pr.matched.min(hint).min(index.saturating_sub(1));
                pr.become_probe(index.min(hint + 1));
                self.send_append(from, true);
            }
            return;
        }
        if pr.verify_sent.is_some_and(|v| index >= v) {
            pr.verify_sent = None;
        }
        let mut progressed = false;
        if index > pr.matched {
            pr.matched = index;
            pr.next = pr.next.max(index + 1);
            progressed = true;
        }
        while let Some(&(hi, _sent_ms)) = pr.inflight.front() {
            if hi <= index {
                pr.inflight.pop_front();
            } else {
                break;
            }
        }
        pr.inflight.retain(|&(i, _)| i > index);
        if pr.state == PState::Probe {
            pr.probe_sent = false;
            if progressed {
                pr.state = PState::Replicate;
            }
        }
        let caught_up = pr.matched >= self.log.last_index();
        if progressed && self.maybe_commit() {
            self.broadcast_append(true);
            self.maybe_step_down_removed_leader();
            if !self.is_leader() {
                return;
            }
        }
        if let Some((target, _)) = self.transfer {
            if target == from && caught_up {
                self.transfer_sent_term = self.term;
                self.invalidate_lease();
                self.send(from, self.term, MsgBody::TimeoutNow);
            }
        }
        self.send_append(from, false);
    }

    /// Advances the commit index to the quorum-th largest **durable** index.
    fn maybe_commit(&mut self) -> bool {
        let q = self.membership.quorum();
        if q == 0 {
            return false;
        }
        let mut m = [0u64; MAX_MEMBERS];
        let mut n = 0usize;
        for &v in self.membership.voters() {
            if let Some(slot) = m.get_mut(n) {
                *slot = self.match_index(v).unwrap_or(0);
                n += 1;
            }
        }
        let slice = m.get_mut(..n).unwrap_or_default();
        slice.sort_unstable_by(|a, b| b.cmp(a));
        let Some(&candidate) = slice.get(q - 1) else {
            return false;
        };
        if candidate > self.commit && self.log.term(candidate) == Some(self.term) {
            let first_in_term = self.commit < self.term_start;
            self.commit = candidate;
            if first_in_term && self.commit >= self.term_start {
                self.process_waiting_reads();
            }
            return true;
        }
        false
    }

    // ------------------------------------------------------------------ heartbeats / reads

    fn broadcast_heartbeat(&mut self, ctx: u64) {
        self.record_hb_sent(ctx);
        let commit = self.commit;
        let mut peers = [(0u64, 0u64); MAX_MEMBERS];
        let mut n = 0usize;
        for (&id, p) in &mut self.progress {
            p.hb_commit = p.matched.min(commit);
            if let Some(slot) = peers.get_mut(n) {
                *slot = (id, p.hb_commit);
                n += 1;
            }
        }
        for &(id, hb_commit) in peers.get(..n).unwrap_or_default() {
            let body = MsgBody::Heartbeat {
                commit: hb_commit,
                ctx,
            };
            self.send(id, self.term, body);
        }
    }

    fn handle_heartbeat_resp(&mut self, from: NodeId, ctx: u64) {
        if !self.is_leader() {
            return;
        }
        let last = self.log.last_index();
        let hb_sent_ms = self.lookup_hb_sent(ctx);
        let Some(pr) = self.progress.get_mut(&from) else {
            return;
        };
        pr.recent_active = true;
        if let Some(ms) = hb_sent_ms {
            pr.lease_ack_ms = Some(pr.lease_ack_ms.map_or(ms, |a| a.max(ms)));
        }
        let lagging = pr.matched < last && pr.state != PState::Snapshot;
        if pr.state == PState::Probe {
            pr.probe_sent = false;
        }
        if pr.state == PState::Replicate && !pr.inflight.is_empty() {
            // The follower answers heartbeats but acknowledges none of the in-flight
            // `Append`s: they (or their acks) were lost, e.g. across a follower
            // restart. Re-probe from the last match (fast when the window is full).
            if pr.matched == pr.stuck_match {
                pr.stuck_rounds += 1;
            } else {
                pr.stuck_match = pr.matched;
                pr.stuck_rounds = 0;
            }
            let full = pr.inflight.len() >= self.cfg.max_inflight.max(1);
            let patience = if full {
                2
            } else {
                (self.cfg.election_ticks / self.cfg.heartbeat_ticks.max(1)).max(3)
            };
            if pr.stuck_rounds >= patience {
                let next = pr.matched + 1;
                pr.become_probe(next);
            }
        }
        if hb_sent_ms.is_some() {
            self.refresh_lease();
        }
        if lagging {
            self.send_append(from, false);
        }
        if let Ok(bit) = self.membership.voters().binary_search(&from) {
            if bit < u64::BITS as usize {
                let mask = 1u64 << bit;
                for r in self.reads.iter_mut().filter(|r| r.seq <= ctx) {
                    r.acks |= mask;
                }
                self.confirm_reads();
            }
        }
    }

    fn confirm_reads(&mut self) {
        let q = self.membership.quorum();
        while let Some(r) = self.reads.front() {
            let self_vote = usize::from(self.membership.is_voter(self.cfg.id));
            let acks = usize::try_from(r.acks.count_ones()).unwrap_or(usize::MAX);
            if acks + self_vote < q {
                break;
            }
            let Some(batch) = self.reads.pop_front() else {
                break;
            };
            self.stats.reads_confirmed = self
                .stats
                .reads_confirmed
                .saturating_add(batch.waiters.len() as u64);
            for (origin, ctx, boot) in batch.waiters {
                self.answer_read(origin, ctx, boot, batch.index, true);
            }
        }
    }

    fn answer_read(&mut self, origin: NodeId, ctx: u64, boot: u64, index: u64, ok: bool) {
        if origin == self.cfg.id {
            self.events.push(if ok {
                NodeEvent::ReadReady { ctx, index }
            } else {
                NodeEvent::ReadFailed { ctx }
            });
        } else {
            let body = MsgBody::ReadIndexResp {
                ctx,
                boot,
                index,
                ok,
            };
            self.send(origin, self.term, body);
        }
    }

    /// Starts a linearizable read barrier; the answer is a [`NodeEvent::ReadReady`] /
    /// [`NodeEvent::ReadFailed`] with the same `ctx`.
    pub fn read_index(&mut self, ctx: u64) {
        let boot = self.cfg.boot_nonce;
        if self.is_leader() {
            self.handle_read_request(self.cfg.id, ctx, boot);
        } else if self.leader != 0 {
            self.follower_reads.insert(ctx, 0);
            let leader = self.leader;
            self.send(leader, self.term, MsgBody::ReadIndex { ctx, boot });
        } else {
            self.events.push(NodeEvent::ReadFailed { ctx });
        }
    }

    fn handle_read_request(&mut self, origin: NodeId, ctx: u64, boot: u64) {
        if !self.is_leader() {
            self.answer_read(origin, ctx, boot, 0, false);
            return;
        }
        if self.commit < self.term_start {
            self.waiting_reads.push((origin, ctx, boot));
            return;
        }
        // Fast path: serve linearizable reads in 0 network RTTs while the monotonic
        // leader lease is valid and local apply has caught up to commit.
        if self.has_valid_lease() {
            self.stats.lease_reads += 1;
            self.stats.reads_confirmed += 1;
            self.answer_read(origin, ctx, boot, self.commit, true);
            return;
        }
        if self.membership.quorum() <= 1 {
            self.stats.reads_confirmed += 1;
            self.answer_read(origin, ctx, boot, self.commit, true);
            return;
        }
        // Coalesce concurrent reads queued before `take_ready()` into one `ReadBatch`
        // and one `broadcast_heartbeat`.
        if self.pending_read_broadcast {
            if let Some(back) = self.reads.back_mut() {
                back.index = back.index.max(self.commit);
                back.waiters.push((origin, ctx, boot));
                return;
            }
        }
        self.read_seq += 1;
        let seq = self.read_seq;
        self.reads.push_back(ReadBatch {
            seq,
            index: self.commit,
            waiters: vec![(origin, ctx, boot)],
            acks: 0,
            age: 0,
        });
        self.pending_read_broadcast = true;
    }

    fn process_waiting_reads(&mut self) {
        for (origin, ctx, boot) in core::mem::take(&mut self.waiting_reads) {
            self.handle_read_request(origin, ctx, boot);
        }
    }

    fn fail_reads(&mut self) {
        self.pending_read_broadcast = false;
        let mut failed: Vec<(NodeId, u64, u64)> = Vec::new();
        for batch in self.reads.drain(..) {
            failed.extend(batch.waiters);
        }
        failed.append(&mut self.waiting_reads);
        for (origin, ctx, boot) in failed {
            self.answer_read(origin, ctx, boot, 0, false);
        }
        for ctx in core::mem::take(&mut self.follower_reads).into_keys() {
            self.events.push(NodeEvent::ReadFailed { ctx });
        }
    }

    fn age_reads(&mut self) {
        let limit = self.cfg.read_timeout_ticks.max(1);
        for r in &mut self.reads {
            r.age += 1;
        }
        while self.reads.front().is_some_and(|r| r.age >= limit) {
            if let Some(batch) = self.reads.pop_front() {
                for (origin, ctx, boot) in batch.waiters {
                    self.answer_read(origin, ctx, boot, 0, false);
                }
            }
        }
        let mut expired = Vec::new();
        for (&ctx, age) in &mut self.follower_reads {
            *age += 1;
            if *age >= limit {
                expired.push(ctx);
            }
        }
        for ctx in expired {
            self.follower_reads.remove(&ctx);
            self.events.push(NodeEvent::ReadFailed { ctx });
        }
    }

    // ------------------------------------------------------------------ membership / transfer

    /// Notifies the consensus core that a committed membership change was applied.
    ///
    /// Active membership already tracks the latest `"RC"` entry in snapshot + log
    /// immediately on log append (Raft §4.1), so applying an older committed entry never
    /// overwrites a newer entry in the log; this only triggers leader self-removal
    /// step-down (Raft §4.2.2) if not already performed at commit.
    pub fn apply_conf(&mut self, _change: ConfChange, _membership: Membership) {
        self.maybe_step_down_removed_leader();
    }

    fn adopt_leader_membership(&mut self, membership: Membership) {
        if !self.reads.is_empty() {
            let old_voters = self.membership.voters();
            let new_voters = membership.voters();
            for r in &mut self.reads {
                let mut remapped = 0u64;
                for (old_idx, &id) in old_voters.iter().enumerate() {
                    if old_idx < u64::BITS as usize && (r.acks & (1u64 << old_idx)) != 0 {
                        if let Ok(new_idx) = new_voters.binary_search(&id) {
                            if new_idx < u64::BITS as usize {
                                remapped |= 1u64 << new_idx;
                            }
                        }
                    }
                }
                r.acks = remapped;
            }
        }
        self.membership = membership;
        self.membership_gen = self.membership_gen.wrapping_add(1);
        // Any membership change invalidates the leader lease until a quorum of the new
        // configuration confirms contact.
        self.invalidate_lease();
        if !self.is_leader() {
            return;
        }
        let next_index = self.log.last_index() + 1;
        let members: Vec<NodeId> = self.membership.members().collect();
        self.progress.retain(|id, _| members.contains(id));
        for id in members.into_iter().filter(|&id| id != self.cfg.id) {
            self.progress.entry(id).or_insert_with(|| {
                let mut p = Progress::new(next_index);
                p.recent_active = true;
                p
            });
        }
        // Raft §4.2.2: a leader removed by an uncommitted conf change keeps leading and
        // driving commit using C_new until the conf entry is committed.
        if self.maybe_commit() {
            self.broadcast_append(true);
            self.maybe_step_down_removed_leader();
        }
        self.need_broadcast = true;
    }

    /// Raft §4.2.2: steps down once a config change removing this leader is committed.
    fn maybe_step_down_removed_leader(&mut self) {
        if self.is_leader()
            && !self.membership.is_voter(self.cfg.id)
            && self.latest_conf_index() <= self.commit
        {
            let term = self.term;
            self.become_follower(term, 0, TransitionReason::RemovedFromConfig);
        }
    }

    /// Leader: hands leadership to the voter `target` once it is caught up.
    pub fn transfer_leader(&mut self, target: NodeId) -> Result<(), &'static str> {
        if !self.is_leader() {
            return Err("not the raft leader");
        }
        if target == self.cfg.id {
            return Ok(());
        }
        if !self.membership.is_voter(target) {
            return Err("transfer target is not a voter");
        }
        self.transfer = Some((target, 0));
        // Leadership transfer issues `TimeoutNow` (which bypasses follower leases via a
        // forced vote): immediately invalidate the leader lease.
        self.invalidate_lease();
        if self.match_index(target) == Some(self.log.last_index()) {
            self.transfer_sent_term = self.term;
            self.send(target, self.term, MsgBody::TimeoutNow);
        } else {
            self.send_append(target, true);
        }
        Ok(())
    }

    /// A leadership transfer is in progress.
    #[must_use]
    pub fn transferring(&self) -> Option<NodeId> {
        self.transfer.map(|(t, _)| t)
    }

    /// Leader: the best voter to hand leadership to for a graceful stop — a reachable
    /// voter (heard from within the last two check-quorum windows) with the highest
    /// match index, ties broken by the lowest id. `None` when not the leader or no
    /// other voter is reachable.
    #[must_use]
    pub fn best_transfer_target(&self) -> Option<NodeId> {
        if !self.is_leader() {
            return None;
        }
        self.membership
            .voters()
            .iter()
            .copied()
            .filter(|&v| v != self.cfg.id && self.reachable(v))
            .max_by_key(|&v| (self.match_index(v).unwrap_or(0), core::cmp::Reverse(v)))
    }

    /// Sends a forwarded client write (`data` empty: a capability probe) to `to`,
    /// addressed to the leader of the current term (returned), named by
    /// `(ctx, boot_nonce)`.
    pub(crate) fn send_forward(&mut self, to: NodeId, ctx: u64, data: Bytes) -> u64 {
        let boot = self.cfg.boot_nonce;
        self.send(to, self.term, MsgBody::Forward { ctx, boot, data });
        self.term
    }

    /// Answers a forwarded write of `to`'s incarnation `boot`.
    pub(crate) fn send_forward_resp(
        &mut self,
        to: NodeId,
        (ctx, boot): (u64, u64),
        index: u64,
        data: Bytes,
    ) {
        let body = MsgBody::ForwardResp {
            ctx,
            boot,
            index,
            data,
        };
        self.send(to, self.term, body);
    }

    // ------------------------------------------------------------------ snapshots

    fn start_snapshot(&mut self, to: NodeId) {
        let fresh_blob = self
            .snap_src
            .as_ref()
            .filter(|b| self.snap_meta.is_none_or(|m| b.index >= m.index))
            .cloned();
        let Some(blob) = fresh_blob else {
            if self.snap_meta.is_some() {
                if let Some(pr) = self.progress.get_mut(&to) {
                    pr.snap_pending = true;
                    self.snap_load_needed = true;
                }
            } else {
                self.snapshot_wanted = true;
            }
            return;
        };
        let Some(pr) = self.progress.get_mut(&to) else {
            return;
        };
        pr.state = PState::Snapshot;
        pr.snap_pending = false;
        pr.inflight.clear();
        pr.snap = Some(SnapSend {
            blob,
            acked: 0,
            sent: 0,
            idle: 0,
            dup_retransmitted: None,
        });
        self.pump_snapshot(to);
    }

    fn pump_snapshot(&mut self, to: NodeId) {
        /// Number of snapshot chunks allowed in flight per peer (8 × 256 KiB = 2 MiB window).
        const SNAPSHOT_WINDOW_CHUNKS: usize = 8;
        let chunk = self.cfg.snapshot_chunk_bytes.max(1);
        let chunk_u64 = u64::try_from(chunk).unwrap_or(u64::MAX);
        let mut out: [Option<SnapshotChunk>; SNAPSHOT_WINDOW_CHUNKS] =
            core::array::from_fn(|_| None);
        let mut out_len = 0usize;
        if let Some(s) = self.progress.get_mut(&to).and_then(|p| p.snap.as_mut()) {
            let total = u64::try_from(s.blob.bytes.len()).unwrap_or(u64::MAX);
            while s.sent < total
                && s.sent
                    < s.acked
                        .saturating_add((SNAPSHOT_WINDOW_CHUNKS as u64) * chunk_u64)
                && out_len < out.len()
            {
                let lo = usize::try_from(s.sent).unwrap_or(usize::MAX);
                let hi = lo.saturating_add(chunk).min(s.blob.bytes.len());
                let data = if lo <= hi {
                    // PERF-ALLOW(bytes-slice-retention): transient outbound snapshot chunk
                    // slice; dropped as soon as the sender flushes the frame and the
                    // on-demand snapshot source is released once no peer is in Snapshot.
                    s.blob.bytes.slice(lo..hi)
                } else {
                    Bytes::new()
                };
                if let Some(slot) = out.get_mut(out_len) {
                    *slot = Some(SnapshotChunk {
                        index: s.blob.index,
                        term: s.blob.term,
                        total_len: total,
                        total_crc: s.blob.crc,
                        offset: s.sent,
                        data,
                    });
                    out_len += 1;
                }
                s.sent = u64::try_from(hi).unwrap_or(u64::MAX);
                s.idle = 0;
            }
        }
        for c in out.into_iter().flatten() {
            self.stats.snapshot_chunks_sent += 1;
            self.send(to, self.term, MsgBody::Snapshot(c));
        }
    }

    fn tick_snapshots(&mut self) {
        let limit = self.cfg.election_ticks.max(1);
        let mut resend = [0u64; MAX_MEMBERS];
        let mut n = 0usize;
        let src = self.snap_src.as_ref();
        let meta = self.snap_meta;
        for (&id, p) in &mut self.progress {
            if let Some(s) = p.snap.as_mut() {
                s.idle += 1;
                if s.idle >= limit {
                    s.sent = s.acked;
                    s.idle = 0;
                    s.dup_retransmitted = None;
                    let newer_on_disk = meta.is_some_and(|m| m.index > s.blob.index)
                        && src.is_none_or(|b| b.index < meta.map_or(0, |m| m.index));
                    if newer_on_disk {
                        p.snap_pending = true;
                        self.snap_load_needed = true;
                    } else {
                        s.refresh(src);
                        if let Some(slot) = resend.get_mut(n) {
                            *slot = id;
                            n += 1;
                        }
                    }
                }
            }
        }
        for &id in resend.get(..n).unwrap_or_default() {
            self.pump_snapshot(id);
        }
    }

    fn handle_snapshot_resp(&mut self, from: NodeId, index: u64, next: u64, reject: bool) {
        if !self.is_leader() {
            return;
        }
        let Some(pr) = self.progress.get_mut(&from) else {
            return;
        };
        pr.recent_active = true;
        let Some(s) = pr.snap.as_mut().filter(|s| s.blob.index == index) else {
            return;
        };
        let total = u64::try_from(s.blob.bytes.len()).unwrap_or(u64::MAX);
        if reject {
            s.acked = 0;
            s.sent = 0;
            s.dup_retransmitted = None;
            // Restart from the newest eligible snapshot, never keep re-streaming a stale
            // (e.g. oversized) blob the receiver refuses.
            let newer_on_disk = self.snap_meta.is_some_and(|m| m.index > s.blob.index)
                && self
                    .snap_src
                    .as_ref()
                    .is_none_or(|b| b.index < self.snap_meta.map_or(0, |m| m.index));
            if newer_on_disk {
                pr.snap_pending = true;
                self.snap_load_needed = true;
                return;
            }
            s.refresh(self.snap_src.as_ref());
        } else if next >= total {
            pr.matched = pr.matched.max(index);
            pr.become_probe(index + 1);
            self.send_append(from, true);
            return;
        } else if next < s.acked {
            // The receiver holds less than it acknowledged before (it restarted and lost
            // its partial buffer): rewind the stream to what it really has.
            s.acked = next;
            s.sent = next;
            s.dup_retransmitted = None;
        } else if next == s.acked && next < s.sent {
            // Deduplicate fast retransmits at the same acknowledged offset so
            // subsequent out-of-order chunks in the window do not trigger
            // repeated full-window replays before progress or idle timeout.
            if s.dup_retransmitted != Some(next) {
                s.dup_retransmitted = Some(next);
                s.sent = next;
            }
        } else {
            // Advancing partial acknowledgement: preserve the send high-water mark
            // so already in-flight chunks are not needlessly retransmitted.
            s.acked = next;
            s.dup_retransmitted = None;
        }
        self.pump_snapshot(from);
    }

    /// A snapshot whose last entry is in our log only proves that entry committed (Log
    /// Matching: the prefixes are equal). Installing it instead would void the WAL suffix
    /// above it until the reset marker is durable, and with it entries the leader counts:
    /// acknowledged before, or by a write that completes while the install is pending. A
    /// crash in between would lose them. When the log does not hold the entry, no entry
    /// above it can have been acknowledged to this leader, so an install is safe.
    fn commit_held_snapshot(&mut self, c: &SnapshotChunk) {
        if self.installing.is_none()
            && c.index > self.commit
            && self.log.term(c.index) == Some(c.term)
        {
            self.verified = self.verified.max(c.index);
            self.commit_to(c.index);
            self.inbound = None;
        }
    }

    fn handle_snapshot(&mut self, from: NodeId, c: &SnapshotChunk) {
        let done = |n: &mut Self, next: u64, reject: bool| {
            let body = MsgBody::SnapshotResp {
                index: c.index,
                next_offset: next,
                reject,
            };
            n.send(from, n.term, body);
        };
        if self.installing.is_some() {
            return;
        }
        if c.index <= self.commit {
            // The leader takes this for "holds everything up to `index`": our commit index
            // may be ahead of our own disk.
            let body = MsgBody::SnapshotResp {
                index: c.index,
                next_offset: c.total_len,
                reject: false,
            };
            let m = self.msg(from, self.term, body);
            self.send_after_persist(m);
            return;
        }
        if c.total_len > self.cfg.max_snapshot_bytes {
            done(self, 0, true);
            return;
        }
        let Ok(total_usize) = usize::try_from(c.total_len) else {
            done(self, 0, true);
            return;
        };
        let same = |a: &Assembly| {
            (a.index, a.term, a.total, a.crc) == (c.index, c.term, c.total_len, c.total_crc)
        };
        // A duplicated first chunk never discards a reassembly already under way.
        if c.offset == 0
            && !self
                .inbound
                .as_ref()
                .is_some_and(|a| same(a) && !a.buf.is_empty())
        {
            // Pre-size cleanly without blindly committing hundreds of MiB on a tiny
            // malformed chunk; subsequent growth caps `reserve_exact` at `total_usize`
            // so `Assembly::buf` never doubles past `total_len`.
            let init_cap = if total_usize <= c.data.len().saturating_mul(16).max(1 << 20) {
                total_usize
            } else {
                c.data.len().max(64 * 1024).min(total_usize)
            };
            self.inbound = Some(Assembly {
                index: c.index,
                term: c.term,
                total: c.total_len,
                crc: c.total_crc,
                buf: Vec::with_capacity(init_cap),
            });
        }
        let Some(a) = self.inbound.as_mut().filter(|a| same(a)) else {
            // No reassembly of this snapshot (e.g. this replica restarted mid-transfer and
            // lost its buffer): make the sender restart the stream from offset 0.
            done(self, 0, true);
            return;
        };
        let have = u64::try_from(a.buf.len()).unwrap_or(u64::MAX);
        if c.offset != have {
            done(self, have, false);
            return;
        }
        let need = a.buf.len().saturating_add(c.data.len());
        if need > total_usize {
            self.inbound = None;
            done(self, 0, true);
            return;
        }
        if need > a.buf.capacity() {
            let mut target = a
                .buf
                .capacity()
                .saturating_mul(2)
                .max(need)
                .min(total_usize);
            if target.saturating_mul(2) >= total_usize {
                target = total_usize;
            }
            a.buf.reserve_exact(target.saturating_sub(a.buf.len()));
        }
        a.buf.extend_from_slice(&c.data);
        let have = u64::try_from(a.buf.len()).unwrap_or(u64::MAX);
        if have < a.total {
            done(self, have, false);
            return;
        }
        let ok = have == a.total && rk_wal::crc32c(&a.buf) == a.crc;
        let Some(a) = self.inbound.take() else {
            return;
        };
        if !ok {
            done(self, 0, true);
            return;
        }
        self.stats.snapshots_received += 1;
        self.installing = Some((from, a.index, a.total));
        self.events.push(NodeEvent::SnapshotReceived {
            index: a.index,
            term: a.term,
            data: Bytes::from(a.buf),
        });
    }

    /// The received snapshot `(index, term)` was verified, restored and published
    /// durably: reset the log after it and acknowledge once the reset is durable.
    pub fn install_snapshot(&mut self, index: u64, term: u64, membership: Membership) {
        let Some((from, idx, total)) = self.installing.take() else {
            return;
        };
        if idx != index {
            return;
        }
        // Always rebase behind a reset marker: the in-memory log may match `(index, term)`
        // while the WAL still holds an older, conflicting suffix (the replacement was not
        // durable yet), so an installed snapshot never trusts the durable suffix.
        self.rebase_on_snapshot(index, term);
        self.base_membership = membership;
        self.conf_log.retain(|&(i, _)| i > index);
        self.recompute_membership();
        self.verified = self.verified.max(index);
        self.commit = self.commit.max(index);
        self.applied = self.applied.max(index);
        let m = self.msg(
            from,
            self.term,
            MsgBody::SnapshotResp {
                index,
                next_offset: total,
                reject: false,
            },
        );
        self.send_after_persist(m);
    }

    /// The durable snapshot `(index, term)` was published with
    /// [`crate::ha::snapshot::HaSnapMeta::requires_reset`]: the WAL suffix above it only
    /// counts after its reset marker. Queues that marker (first in the next job), keeps
    /// the entries above `index` that extend it and rewrites them after the marker
    /// (a conflicting log is discarded), never counts a job cut before the marker as
    /// durable, and holds every reply that waited on such a job until the marker job.
    pub fn rebase_on_snapshot(&mut self, index: u64, term: u64) {
        if self.log.term(index) == Some(term) {
            while self.conf_log.front().is_some_and(|&(i, _)| i <= index) {
                if let Some((_, m)) = self.conf_log.pop_front() {
                    self.base_membership = m;
                }
            }
            self.log.compact_to(index, term);
            self.unwritten = self.log.entries_from(index + 1, usize::MAX, usize::MAX);
        } else {
            // Our log conflicts with the (committed) snapshot or ends before it: nothing
            // above `index` survives, and none of it was committed. The watermark stays
            // (a same-term snapshot below it is a partial repair; a conflicting suffix is
            // superseded by a higher term, raising it with the reset marker's job).
            self.log.reset(index, term);
            self.conf_log.clear();
            self.recompute_membership();
            self.unwritten.clear();
            self.verified = self.verified.min(index);
            self.acked = self.acked.min(index);
        }
        self.reset_pending = Some((index, term));
        self.reset_barrier = self.issued_seq + 1;
        self.persisted = index;
        for (need, _) in &mut self.deferred {
            *need = AFTER_CUT;
        }
    }

    /// The received snapshot failed verification: the leader restarts the transfer.
    pub fn reject_snapshot(&mut self) {
        if let Some((from, index, _)) = self.installing.take() {
            let body = MsgBody::SnapshotResp {
                index,
                next_offset: 0,
                reject: true,
            };
            self.send(from, self.term, body);
        }
    }

    /// Campaigns immediately when this replica is the only voter (single-node boot).
    pub fn campaign_if_sole_voter(&mut self) {
        if !self.is_leader()
            && self.membership.voters() == [self.cfg.id].as_slice()
            && self.promotable()
        {
            self.campaign(false, false, TransitionReason::SoleVoter);
        }
    }

    // ------------------------------------------------------------------ observability

    /// Pops the oldest recorded [`RoleTransition`] (cold path: one per election event).
    pub fn pop_transition(&mut self) -> Option<RoleTransition> {
        self.transitions.pop_front()
    }

    /// The current `(role, term, leader)` with its vote tally (a (pre-)candidate) or its
    /// recently active voters (a leader).
    fn state_mark(&self) -> StateMark {
        let voters = self.membership.voters();
        let votes = match self.role {
            Role::Follower => 0,
            Role::PreCandidate | Role::Candidate => voters
                .iter()
                .filter(|v| self.votes.get(v) == Some(&true))
                .count(),
            Role::Leader => voters.iter().filter(|&&v| self.recently_active(v)).count(),
        };
        let quorum = if self.role == Role::Follower {
            0
        } else {
            self.membership.quorum()
        };
        StateMark {
            role: self.role,
            term: self.term,
            leader: self.leader,
            votes: u32::try_from(votes).unwrap_or(u32::MAX),
            quorum: u32::try_from(quorum).unwrap_or(u32::MAX),
        }
    }

    /// Records a transition from `before` when the role, term or leader changed (or
    /// `always`: a campaign start).
    fn note_transition(&mut self, before: StateMark, reason: TransitionReason, always: bool) {
        let changed =
            before.role != self.role || before.term != self.term || before.leader != self.leader;
        if !(changed || always) {
            return;
        }
        if self.transitions.len() >= MAX_PENDING_TRANSITIONS {
            let _oldest = self.transitions.pop_front();
        }
        self.transitions.push_back(RoleTransition {
            node_id: self.cfg.id,
            old_role: before.role,
            new_role: self.role,
            old_term: before.term,
            new_term: self.term,
            old_leader: before.leader,
            new_leader: self.leader,
            reason,
            elapsed_ticks: self.state_ticks,
            idle_ticks: self.contact_ticks,
            votes: before.votes,
            quorum: before.quorum,
            last_index: self.log.last_index(),
            commit: self.commit,
        });
        self.state_ticks = 0;
    }
}

#[cfg(test)]
mod deferred_tests;

#[cfg(test)]
mod lease_and_read_tests {
    #![allow(clippy::unwrap_used, clippy::panic)]

    use super::*;
    use crate::ha::conf::ConfChange;

    fn make_three_node_cluster(tick_ms: u64) -> [RaftNode; 3] {
        let m = Membership::bootstrap(&[1, 2, 3]).unwrap();
        [1u64, 2, 3].map(|id| {
            let mut cfg = NodeConfig::new(7, id);
            cfg.election_ticks = 10;
            cfg.heartbeat_ticks = 2;
            cfg.pre_vote = false;
            cfg.check_quorum = true;
            cfg.lease_read = true;
            let mut n = RaftNode::new(
                cfg,
                NodeState {
                    hard_state: HardState::default(),
                    log: RaftLog::new(0, 0),
                    membership: m.clone(),
                    pending_reset: None,
                    watermark: LogMark::default(),
                },
            );
            n.set_tick_ms(tick_ms);
            n
        })
    }

    /// Delivers messages, persists all jobs immediately, and advances `applied` to `commit`.
    fn settle(nodes: &mut [RaftNode; 3], now_ms: u64, apply: bool) {
        for n in nodes.iter_mut() {
            n.set_now_ms(now_ms);
        }
        for _ in 0..16 {
            let mut msgs = Vec::new();
            let mut any = false;
            for n in nodes.iter_mut() {
                let (m, jobs) = n.take_ready();
                if !m.is_empty() || !jobs.is_empty() {
                    any = true;
                }
                for j in jobs {
                    n.on_persisted(j.seq, j.last());
                }
                if apply && n.applied() < n.commit() {
                    n.set_applied(n.commit());
                }
                msgs.extend(m);
            }
            for m in msgs {
                let idx = usize::try_from(m.to - 1).unwrap();
                if let Some(dst) = nodes.get_mut(idx) {
                    dst.step(m);
                }
            }
            if !any {
                break;
            }
        }
    }

    fn elect_leader(nodes: &mut [RaftNode; 3], now_ms: u64) -> usize {
        for _ in 0..30 {
            nodes[0].tick();
            settle(nodes, now_ms, true);
            if let Some(i) = nodes.iter().position(RaftNode::is_leader) {
                return i;
            }
        }
        panic!("no leader elected");
    }

    #[test]
    fn concurrent_read_index_coalesces_into_one_heartbeat_round() {
        // tick_ms = 0 disables LeaseRead so all reads go through ReadIndex.
        let mut nodes = make_three_node_cluster(0);
        let l = elect_leader(&mut nodes, 0);
        // Drain any events from election.
        let _ = nodes[l].take_events();

        // Issue 10 concurrent reads in the same tick before `take_ready()`.
        for ctx in 1..=10u64 {
            nodes[l].read_index(ctx);
        }
        let (msgs, _) = nodes[l].take_ready();
        let hbs: Vec<&Message> = msgs
            .iter()
            .filter(|m| matches!(m.body, MsgBody::Heartbeat { .. }))
            .collect();
        // Exactly ONE heartbeat per peer (2 peers), NOT 10 * 2 = 20!
        assert_eq!(hbs.len(), 2, "expected 1 coalesced heartbeat per peer");
        assert_eq!(nodes[l].stats().read_batches_sent, 1);

        // One follower replies -> quorum reached -> all 10 reads confirmed at once.
        let hb = hbs[0].clone();
        let peer_idx = usize::try_from(hb.to - 1).unwrap();
        nodes[peer_idx].step(hb);
        let (resp, _) = nodes[peer_idx].take_ready();
        for m in resp {
            nodes[l].step(m);
        }
        let events = nodes[l].take_events();
        let ready: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                NodeEvent::ReadReady { ctx, .. } => Some(*ctx),
                _ => None,
            })
            .collect();
        assert_eq!(ready, (1..=10).collect::<Vec<_>>());
        assert_eq!(nodes[l].stats().reads_confirmed, 10);
    }

    #[test]
    fn leader_lease_read_serves_zero_rtt_and_invalidates_on_lag_expiry_conf_and_stepdown() {
        let tick_ms = 100u64;
        let mut nodes = make_three_node_cluster(tick_ms);
        let l = elect_leader(&mut nodes, 1_000);
        let _ = nodes[l].take_events();

        // Establish quorum contact via one heartbeat round at t = 1_000.
        for _ in 0..nodes[l].config().heartbeat_ticks {
            nodes[l].tick();
        }
        settle(&mut nodes, 1_000, true);
        assert!(
            nodes[l].has_valid_lease(),
            "lease must be active after quorum ack"
        );

        // 1. Valid lease -> 0 network RTTs, immediate ReadReady, zero Heartbeat messages.
        nodes[l].set_now_ms(1_200);
        nodes[l].read_index(42);
        let (msgs, _) = nodes[l].take_ready();
        assert!(
            !msgs
                .iter()
                .any(|m| matches!(m.body, MsgBody::Heartbeat { .. })),
            "LeaseRead must not send Heartbeat messages"
        );
        let evs = nodes[l].take_events();
        assert!(
            evs.iter()
                .any(|e| matches!(e, NodeEvent::ReadReady { ctx: 42, .. }))
        );
        assert_eq!(nodes[l].stats().lease_reads, 1);

        // 2. If `applied < commit`, LeaseRead MUST fall back to coalesced ReadIndex.
        let commit = nodes[l].commit();
        nodes[l].applied = commit.saturating_sub(1);
        assert!(!nodes[l].has_valid_lease());
        nodes[l].read_index(43);
        let (msgs, _) = nodes[l].take_ready();
        assert!(
            msgs.iter()
                .any(|m| matches!(m.body, MsgBody::Heartbeat { .. })),
            "lagging applied < commit must fall back to ReadIndex"
        );
        // Restore applied and settle the pending read.
        nodes[l].set_applied(commit);
        for m in msgs {
            let idx = usize::try_from(m.to - 1).unwrap();
            nodes[idx].step(m);
        }
        settle(&mut nodes, 1_200, true);
        let _ = nodes[l].take_events();

        // 3. Partition / clock expiry: once `now_ms >= lease_until_ms`, lease expires and
        // falls back to ReadIndex (which cannot confirm while partitioned).
        let dur = nodes[l].lease_duration_ms();
        assert!(dur > 0 && dur < 10 * tick_ms);
        nodes[l].set_now_ms(1_200 + dur + 1);
        assert!(
            !nodes[l].has_valid_lease(),
            "lease must expire after conservative window"
        );
        nodes[l].read_index(44);
        let (msgs, _) = nodes[l].take_ready();
        assert!(
            msgs.iter()
                .any(|m| matches!(m.body, MsgBody::Heartbeat { .. })),
            "expired lease must fall back to ReadIndex"
        );
        // Drop the heartbeats (partitioned) -> no ReadReady!
        assert!(nodes[l].take_events().is_empty());

        // Re-establish lease at t = 3_000.
        nodes[l].set_now_ms(3_000);
        for _ in 0..nodes[l].config().heartbeat_ticks {
            nodes[l].tick();
        }
        settle(&mut nodes, 3_000, true);
        assert!(nodes[l].has_valid_lease());

        // 4. Membership / config change immediately invalidates lease.
        let change = ConfChange::AddLearner(4);
        let next_m = nodes[l].membership().apply(change).unwrap();
        let (term, idx) = nodes[l].next_entry_pos();
        let conf_entry = HaEntry::conf(term, idx, change, &next_m);
        nodes[l].append(conf_entry).unwrap();
        assert!(
            !nodes[l].has_valid_lease(),
            "config change must invalidate leader lease immediately"
        );
        settle(&mut nodes, 3_100, true);
        // Re-establish lease after config change commits.
        nodes[l].set_now_ms(3_200);
        for _ in 0..nodes[l].config().heartbeat_ticks {
            nodes[l].tick();
        }
        settle(&mut nodes, 3_200, true);
        assert!(nodes[l].has_valid_lease());

        // 5. Leadership transfer (`TimeoutNow`) permanently bans lease for the rest of this term
        // even after transfer expires and heartbeats continue.
        let peer_id = if nodes[l].id() == 1 { 2 } else { 1 };
        nodes[l].transfer_leader(peer_id).unwrap();
        assert!(
            !nodes[l].has_valid_lease(),
            "leadership transfer must invalidate leader lease immediately"
        );
        let _ = nodes[l].take_ready();
        nodes[l].transfer = None;
        nodes[l].set_now_ms(3_300);
        for _ in 0..nodes[l].config().heartbeat_ticks {
            nodes[l].tick();
        }
        settle(&mut nodes, 3_300, true);
        assert!(
            !nodes[l].has_valid_lease(),
            "after TimeoutNow, leader lease must stay disabled for the remainder of the term"
        );

        // 6. Step-down (higher term) immediately invalidates lease.
        let higher_term = nodes[l].term() + 1;
        nodes[l].step(Message {
            cluster_id: 7,
            from: peer_id,
            to: nodes[l].id(),
            term: higher_term,
            lineage_id: 0,
            body: MsgBody::Heartbeat { commit: 0, ctx: 1 },
        });
        assert!(!nodes[l].is_leader());
        assert!(!nodes[l].has_valid_lease());
    }
}
