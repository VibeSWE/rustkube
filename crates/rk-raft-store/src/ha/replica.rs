//! [`Replica`]: one HA replica's deterministic state machine — [`RaftNode`] consensus,
//! `rk-mvcc-cacher` apply, leader-side pre-evaluation, linearizable reads, snapshots
//! and membership requests. Still Sans-I/O: the WAL writer, the checkpoint
//! thread / simulated disk, the transport and the clock are the driver's business
//! ([`crate::ha::driver::HaDriver`]).
//!
//! ## Writes
//! The leader evaluates every proposal against its **pipelined tentative state** (the
//! applied MVCC snapshot plus an overlay of its own not-yet-applied entries), exactly as
//! the single-voter store does per round (shared `put_entry` / `plan_batch` /
//! `apply_entry`). Only a leader whose term-start entry is *applied* evaluates, so the
//! overlay never misses an earlier-term entry. A successful write is answered when its
//! entry is applied with the term it was proposed in; an entry overwritten by another
//! leader answers a retryable `503` (it can never commit), a proposal whose fate is
//! unknown at timeout answers `504`.
//!
//! ## Write forwarding ([`HaConfig::forward_writes`])
//! A non-leader hands a write to the leader of its current term over the peer
//! transport ([`crate::ha::MsgBody::Forward`]) instead of answering `503`, once that
//! leader acknowledged a capability probe (a leader that never answers — e.g. an older
//! binary during a rolling upgrade — keeps the plain `503`). The leader stages it like
//! any local proposal; the follower answers only once its own state machine applied the
//! index the leader's answer covers. Fail-closed rules:
//!
//! * every forward is addressed to the leader of one term (the frame's term) and named
//!   by `(origin, boot nonce, ctx)`. While it leads a term, a leader records every frame
//!   of that term it accepts (per origin incarnation, never evicting an incarnation in
//!   the term): each is staged at most once, a duplicate is dropped unanswered, and a
//!   frame of a term this process does not hold the record of (another term, or a term
//!   it led before a restart) is dropped unanswered — never staged, never refused;
//! * the origin re-routes a write **only** on a refusal certificate
//!   ([`fwd::Reply::Refused`]) for exactly the `(leader, term)` that attempt was sent
//!   to, issued from that record (accepted, never staged — or staged and overwritten in
//!   the log — and every later copy is dropped). Any other answer is definite, and a
//!   lost, late or mismatched one is `504` (unknown outcome), never a retry;
//! * a refusal parks the queue only for the `(leader, term)` it certifies, so a delayed
//!   refusal never stalls writes to a later term of the same replica;
//! * only voters forward and are served (never a learner or a removed member); a
//!   forwarded write is never forwarded again;
//! * held forwards (queued + in flight) are bounded in count and bytes
//!   (`MAX_FWD_PENDING*`): a full budget is a retryable `503`; a queued write whose
//!   client went away is dropped before it is ever sent
//!   ([`Replica::cancel_queued_forward`]);
//! * a forward whose leader lost leadership before answering is `504` after two
//!   election timeouts (not the whole proposal timeout) unless that leader answers;
//! * a write never sent (no leader, or one that refused it in the current term) is a
//!   retryable `503` at timeout; the leader's own writes waiting out a leadership
//!   transfer follow the new leader the same way, so a graceful stop
//!   ([`HaConfig::forward_writes`] + [`TRANSFER_TO_BEST`]) drops no write.
//!
//! ## Reads and non-mutating outcomes
//! `Read` requests and every outcome that *reads* tentative state (CAS `Conflict`,
//! `NotFound`, no-op batch / compaction) are linearizable: they wait for a ReadIndex
//! quorum round and for `applied >= max(read_index, last own entry they depended on)`,
//! and fail if that entry ends up committed with another term.
//!
//! ## Consensus-only mutation
//! The state machine is only ever changed by applying committed entries: callers get a
//! read-only [`MvccView`] ([`Replica::mvcc`]); the writable cacher and the shared reader
//! slot stay crate-private.
//!
//! ## Membership safety
//! A learner is promoted only after it acknowledged replication to the current leader
//! (`match > 0`), was heard from within the last check-quorum window and lags the commit
//! index by at most [`HaConfig::promote_max_lag`]: an unreachable, never-contacted learner
//! can never become a voter and freeze a healthy 1- or 2-voter cluster.
//!
//! Every HA membership log entry carries the complete `(voters, learners)` configuration,
//! and every HA snapshot on disk sets [`HaSnapMeta::authoritative_membership`] with the
//! complete membership. Recovery on [`Replica::open`] has four clean cases:
//!
//! * **Fresh store (no snapshot, empty WAL):** initializes membership from
//!   [`HaConfig::initial_voters`] (validated `<= MAX_MEMBERS`). An uninitialized joiner
//!   (`initial_voters` empty or omitting `self.id`) is not a voter and never campaigns or
//!   grants votes until a full-membership log entry or snapshot from the cluster leader
//!   arrives.
//! * **Single-node upgrade:** either a checkpoint without
//!   [`HaSnapMeta::authoritative_membership`] and with empty `(voters, learners)`
//!   (including a raw `rk-raft-store-single` `"RKCK"` checkpoint), or a WAL-only pre-HA
//!   single-node store (no snapshot, no HA hard-state, non-empty WAL) is permitted
//!   **only** when `initial_voters == [self.id]`, promoting that founder into a 1-voter
//!   HA cluster and recovering its pre-HA single-node WAL prefix as committed; any other
//!   `initial_voters` fails closed before writing any HA state.
//! * **Uncertified non-empty checkpoint:** any checkpoint lacking
//!   [`HaSnapMeta::authoritative_membership`] with non-empty `voters` or `learners` fails
//!   closed with [`ErrorKind::CheckpointCorrupt`].
//! * **Authoritative HA checkpoint:** [`HaSnapMeta::authoritative_membership`] is set;
//!   the snapshot's committed `(voters, learners)` is trusted directly regardless of
//!   [`HaConfig::initial_voters`]. If `voters` is empty (e.g. a pre-join snapshot), the
//!   replica stays non-voting until a full-membership log entry or snapshot arrives.
//!
//! ## Cluster lineage
//! Every replica carries a cluster lineage ([`crate::ha::lineage`]) restored from its
//! hard-state sidecar or newest authoritative snapshot (both nonzero and different: the
//! open fails closed). With none persisted it is derived once: [`lineage::fresh`] of
//! `initial_voters` for a member of a fresh bootstrap, [`lineage::upgrade`] of the
//! upgrade commit index for a single-node upgrade (written into the authoritative
//! upgrade snapshot), `0` for a joining learner (adopted from its first leader). A
//! store without a snapshot whose persisted lineage is not [`lineage::fresh`] of
//! `initial_voters ∋ self.id` fails closed ([`ErrorKind::InvalidConfig`]): its log
//! belongs to another membership. The sidecar lineage is also the durable proof of HA
//! origin: a store with one is never treated as an un-upgraded pre-HA WAL, even when its
//! first HA group commit was torn before its `"HS"` record.
//!
//! ## Snapshot transfer sources
//! Only snapshots within this replica's publication cap ([`Replica::snapshot_limits`])
//! are streamed to peers, always in wire form ([`wire_blob`]: the local replay floor
//! never leaves the replica). A legacy snapshot recovered over the cap is never a send
//! source; a peer that needs a snapshot then triggers a fresh local one — when nothing
//! was applied since, a transfer-only re-encode of the same index with the current
//! compression and cap (a transfer-only task), which never touches the disk.
//!
//! ## Snapshot failures
//! A deterministic failure (over the size limits) is not retried automatically at the same
//! applied index — neither on a peer's request nor on a full ring's repeated `RingFull`
//! reports (which would otherwise re-encode the same oversized state on every report). A
//! transient one (an I/O error such as `ENOSPC`) only backs automatic retries off (peer
//! requests, the periodic trigger, a full ring's fenced reset) for a bounded, doubling
//! number of ticks, and re-arms the failed attempt itself: once the backoff expires it is
//! re-issued even on an idle cluster (issuing it had already consumed the trigger, e.g.
//! the periodic entry count). Neither ever suppresses an explicit
//! [`Replica::request_snapshot`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, PoisonError, RwLock};

use bytes::Bytes;
use rk_mvcc_cacher::{
    CommittedEntry, CountedPage, LabelSelector, MvccCacher, MvccConfig, MvccWatch,
    SecondaryIndexConfig, Selected, Snapshot,
};
use rk_store_api::{
    BatchOpResult, BatchTxnRequest, BatchTxnResponse, ExpectRev, KvEntry, KvStore, Revision,
    StoreError, TxnOutcome, TxnRequest, TxnReturnFlags, WriteOp,
};
use rk_wal::{BlockStore, ChainBreakPolicy, RecoveryReport};

use crate::checkpoint::{CheckpointStager, CheckpointStore, is_ambiguous_publish};
use crate::codec::{BatchMutation, EntryKind};
use crate::error::{ErrorKind, Result, codec_err, err, io_err};
use crate::ha::conf::{ConfChange, Membership, NodeId};
use crate::ha::fwd;
use crate::ha::lineage;
use crate::ha::log::{HaEntry, HaPayload};
use crate::ha::msg::{MAX_MESSAGE_BYTES, Message};
use crate::ha::node::{
    DEFAULT_MAX_SNAPSHOT_BYTES, NodeConfig, NodeEvent, NodeState, PersistJob, RaftNode,
};
use crate::ha::persist::{
    HARD_STATE_INDEX, LogRuns, PersistDone, Recovered, ReplayBase, Sidecar, WalSpan, WalWriter,
    load_hard_state, wal_spans_floor,
};
use crate::ha::snapshot::{
    HaSnapMeta, RunOutcome, SnapshotBlob, SnapshotInfo, SnapshotLimits, SnapshotRun, SnapshotTask,
    carries_local_membership_flags, decode_snapshot, decode_snapshot_meta,
    encode_bounded_with_ttls, publish_blob, publish_blob_unlocked, rewrite_local_meta,
    rewrite_min_replay_lsn, rewrite_wal_floor, scan_snapshots_streaming, wire_blob,
    wire_blob_from_vec,
};
use crate::raft::{
    Applied, Tentative, apply_entry, kv_of, next_instance_id, outcome_to_proposal_result,
    plan_batch, put_entry, to_committed_entry,
};
use crate::ttl::{MAX_TTL_EXPIRE_BATCH, TtlIndex};
use crate::{Proposal, ProposalOutcome, ProposalResult};

/// `503` answered by a replica that is not the leader.
pub const NOT_LEADER: StoreError = StoreError::Transient(fwd::NOT_LEADER_MSG);

/// [`Request::Transfer`] target meaning "the best caught-up reachable voter"
/// ([`RaftNode::best_transfer_target`]): a graceful stop of the leader.
pub const TRANSFER_TO_BEST: NodeId = 0;

/// `503` of a forwarded write no leader accepted before the proposal timeout (never
/// sent, so definitely not applied).
const NO_LEADER_TIMEOUT: StoreError =
    StoreError::Transient("no raft leader accepted the forwarded write (timeout)");
/// Ticks a capability probe waits for its acknowledgement before the leader of that
/// term is treated as not forwarding-capable (plain `503`).
const FWD_PROBE_TICKS: u32 = 10;
/// Ticks before a leader that never acknowledged a probe is probed again.
const FWD_REPROBE_TICKS: u32 = 50;
/// Request ids of forwarded writes a leader serves: disjoint from driver ids (which
/// count up from 1 and never reach the top bit).
const REMOTE_ID_BIT: ReqId = 1 << 63;
/// Largest forwarded payload (leaves headroom for the frame header in one message).
const MAX_FORWARD_BYTES: usize = MAX_MESSAGE_BYTES - 4096;

/// Ceiling of the automatic entry limit ([`HaConfig::max_entry_bytes`] `0`): one
/// [`rk_store_api::MAX_OBJECT_BYTES`] (1.5 MiB) object plus 512 KiB of Raft / MVCC / batch
/// envelope, so no write the API accepts can reach the entry limit. Headroom below it:
/// one `rk-wal` record (4 MiB frame cap) and one forwarded proposal or reply carrying the
/// object twice (`prev` + `current`) within one transport message (8 MiB).
pub const DEFAULT_MAX_ENTRY_BYTES: usize = 2 << 20;
const _: () = assert!(DEFAULT_MAX_ENTRY_BYTES >= rk_store_api::MAX_OBJECT_BYTES + (256 << 10));
const _: () = assert!(DEFAULT_MAX_ENTRY_BYTES + 4096 <= rk_wal::MAX_FRAME_BYTES);
const _: () = assert!(2 * DEFAULT_MAX_ENTRY_BYTES <= MAX_FORWARD_BYTES);
/// `413` of a write whose entry is over [`HaConfig::max_entry_bytes`] (never applied).
const TOO_LARGE: StoreError = StoreError::EntityTooLarge;

/// Largest log entry every `rk-wal` reader persists: one record in one legacy
/// ([`rk_wal::LEGACY_MAX_FRAME_BYTES`]) frame. A longer entry is written into a WAL
/// format-v3 segment, which a pre-v3 release can neither append nor open.
pub const LEGACY_WAL_ENTRY_BYTES: usize = rk_wal::LEGACY_MAX_FRAME_BYTES
    - rk_wal::frame::FRAME_HEADER_LEN
    - rk_wal::frame::RECORD_PREFIX_LEN;
/// `503` of a write whose entry is over [`LEGACY_WAL_ENTRY_BYTES`] while a configured
/// member has not advertised WAL v3 ([`Replica::set_wal_v3_capable`]): replicating it
/// would stop that member's replica (F-022). Never applied; retryable once every member
/// runs a v3-capable release.
const NEEDS_WAL_V3: StoreError = StoreError::Transient(fwd::NEEDS_WAL_V3_MSG);

/// Forward `ctx`s remembered per origin incarnation (reordering tolerance; anything
/// below the window is dropped as a possible duplicate).
const SEEN_WINDOW: usize = 1024;
/// Origin incarnations (boot nonces) a leader records per origin per led term. The
/// record of a term never evicts one, so a frame of an incarnation that did not fit is
/// refused (not re-routable) every time it arrives in that term.
const MAX_ORIGIN_BOOTS: usize = 16;
/// Forwarded writes an origin holds (queued + in flight) at once.
const MAX_FWD_PENDING: usize = 4096;
/// Encoded bytes of the forwarded writes an origin holds at once.
const MAX_FWD_PENDING_BYTES: usize = 64 << 20;
/// `503` of a write refused for the forwarding budget (never queued or sent).
const FWD_BUDGET_FULL: StoreError = StoreError::Transient("raft write forwarding queue full");
/// `503` of a queued forward whose client went away (never sent).
const FWD_CANCELLED: StoreError = StoreError::Transient("forwarded write cancelled");

const fn is_remote(id: ReqId) -> bool {
    id & REMOTE_ID_BIT != 0
}

/// Whether a forwarded write's answer of `reply` encoded bytes may be retained (until
/// the local apply it waits for) beside `held_bytes` other held bytes
/// ([`MAX_FWD_PENDING_BYTES`]).
const fn retained_reply_fits(held_bytes: usize, reply: usize) -> bool {
    held_bytes.saturating_add(reply) <= MAX_FWD_PENDING_BYTES
}

/// Whether the forwarding budget admits one more held write of `len` encoded bytes
/// beside `held` writes of `held_bytes` bytes ([`MAX_FWD_PENDING`],
/// [`MAX_FWD_PENDING_BYTES`]).
const fn fwd_budget_admits(held: usize, held_bytes: usize, len: usize) -> bool {
    held < MAX_FWD_PENDING && held_bytes.saturating_add(len) <= MAX_FWD_PENDING_BYTES
}

/// Largest snapshot file [`Replica::open`] reads back, whatever
/// [`HaConfig::max_snapshot_file_bytes`] says: the cap of earlier releases, so a snapshot
/// published before the upgrade (up to 8 GiB) still recovers. New publications and
/// transfers stay bounded by [`HaConfig::max_snapshot_file_bytes`].
pub const MAX_RECOVERY_SNAPSHOT_BYTES: u64 = 8 << 30;

/// F-098: what a replica opened on a seeded data dir (`restore --ha-seed`) must recover:
/// an authoritative snapshot of the seeded lineage at or above the archived head. Its
/// absence (empty media) or another lineage (a foreign copy) is refused before the WAL
/// is opened, so a seeded voter never falls back to genesis or serves another history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedFence {
    /// The seeded lineage (`lineage::seeded`).
    pub lineage: u64,
    /// The archive's head revision.
    pub min_rev: u64,
}

/// Replica configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaConfig {
    /// Consensus tuning (cluster ID, replica ID, timers, windows).
    pub node: NodeConfig,
    /// Voters of a brand-new cluster (ignored once an authoritative HA snapshot exists;
    /// for upgrading an empty-membership single-node checkpoint, must be `[self.id]`).
    /// A replica that joins an existing cluster as a learner passes an empty set.
    pub initial_voters: Vec<NodeId>,
    /// `rk-mvcc-cacher` configuration.
    pub mvcc: MvccConfig,
    /// Largest encoded log entry accepted (must fit one `rk-wal` record and a quarter of
    /// the WAL ring). `0` (the default) is automatic: the largest the WAL geometry allows,
    /// capped at [`DEFAULT_MAX_ENTRY_BYTES`] (2 MiB: a 1.5 MiB object + envelope), resolved
    /// at [`Replica::open`]. A larger write answers `413` ([`StoreError::EntityTooLarge`]).
    pub max_entry_bytes: usize,
    /// Snapshot after this many applied entries (`0`: only on demand / byte cap).
    pub checkpoint_every_entries: u64,
    /// Snapshot after this many applied log payload bytes (`0`: only entry count / on demand).
    pub checkpoint_every_bytes: u64,
    /// Entries kept in memory below the newest snapshot (followers lagging less than
    /// this catch up from the log instead of a snapshot).
    pub log_retain_entries: u64,
    /// Payload bytes kept in memory below the newest snapshot (`0`: only entry count).
    /// Always retains a small entry floor (`min(64, log_retain_entries)`) even when
    /// entries are large.
    pub log_retain_bytes: u64,
    /// Snapshots kept on disk (`>= 1`).
    pub retain_snapshots: usize,
    /// Unresolved proposals answer `504` after this many ticks.
    pub proposal_timeout_ticks: u32,
    /// A learner is promoted only when it acknowledged replication, was recently heard
    /// from, and is at most this many entries behind the commit index.
    pub promote_max_lag: u64,
    /// zstd level of snapshots.
    pub zstd_level: i32,
    /// Largest snapshot file published or installed from a peer. Defaults to
    /// [`DEFAULT_MAX_SNAPSHOT_BYTES`], the receivers' default
    /// [`NodeConfig::max_snapshot_bytes`]; publication is further capped by this
    /// replica's own `node.max_snapshot_bytes`, so it never publishes a snapshot that a
    /// peer configured like itself would refuse. Recovery reads up to the larger of this
    /// and [`MAX_RECOVERY_SNAPSHOT_BYTES`].
    pub max_snapshot_file_bytes: u64,
    /// Largest decompressed snapshot accepted.
    pub max_snapshot_raw_bytes: u64,
    /// `rk-wal` chain-break policy at open (HA: keep the valid prefix).
    pub chain_break: ChainBreakPolicy,
    /// A non-leader forwards client writes to the leader of its term instead of
    /// answering `503` (see the module docs). Serving forwarded writes as the leader is
    /// always on; this only controls originating them.
    pub forward_writes: bool,
    /// Use design-C mark slots from the first watermark on (the explicit format
    /// transition of `persist`'s module docs). Default `true`: mark-capable stores use
    /// in-place `hard-state.marks` slots (1 `pwrite` + `fdatasync`, 0 directory fsyncs)
    /// from the first watermark on; slotless stores keep `"HL"` sidecars unchanged and
    /// existing `"HL"` on-disk clusters upgrade seamlessly on their next watermark write.
    pub mark_slots_from_start: bool,
    /// F-098: set for a seeded data dir (see [`SeedFence`]); `None` otherwise.
    pub seed_fence: Option<SeedFence>,
    /// Optional `rk-meta-soa` secondary label index maintained in sync with the MVCC
    /// state machine (`None`: disabled).
    pub secondary_index: Option<SecondaryIndexConfig>,
}

impl HaConfig {
    /// Defaults for replica `id` of `cluster_id` bootstrapping with `voters`.
    #[must_use]
    pub fn new(cluster_id: u64, id: NodeId, voters: &[NodeId]) -> Self {
        HaConfig {
            node: NodeConfig::new(cluster_id, id),
            initial_voters: voters.to_vec(),
            mvcc: MvccConfig::default(),
            max_entry_bytes: 0,
            checkpoint_every_entries: 16_384,
            checkpoint_every_bytes: 64 * 1024 * 1024,
            log_retain_entries: 4096,
            log_retain_bytes: 32 * 1024 * 1024,
            retain_snapshots: 2,
            proposal_timeout_ticks: 100,
            promote_max_lag: 1024,
            zstd_level: 1,
            max_snapshot_file_bytes: DEFAULT_MAX_SNAPSHOT_BYTES,
            max_snapshot_raw_bytes: 8 << 30,
            chain_break: ChainBreakPolicy::TruncateToPrefix,
            forward_writes: false,
            // Preserve the F-050 reversible downgrade boundary for existing "HL"
            // deployments; mark slots still activate on the first WAL v3 entry or
            // when explicitly opted in for fresh clusters.
            mark_slots_from_start: false,
            seed_fence: None,
            secondary_index: None,
        }
    }

    fn validated(self) -> Result<Self> {
        if self.node.id == 0
            || self.node.election_ticks <= self.node.heartbeat_ticks
            || self.node.heartbeat_ticks == 0
            || self.retain_snapshots == 0
            || (self.max_entry_bytes != 0 && self.max_entry_bytes < 64)
            || self.proposal_timeout_ticks == 0
        {
            return Err(err(ErrorKind::InvalidConfig, "invalid HaConfig"));
        }
        Ok(self)
    }

    /// The entry limit this config takes on a WAL whose record limit and ring payload are
    /// `(max_record, ring)`: the explicit [`Self::max_entry_bytes`], or for `0` (automatic)
    /// the largest entry the WAL accepts (one record; a quarter of the ring minus one block,
    /// see `validate_wal_limits`) capped at [`DEFAULT_MAX_ENTRY_BYTES`].
    #[must_use]
    pub fn effective_max_entry_bytes(&self, (max_record, ring): (u64, u64)) -> usize {
        if self.max_entry_bytes != 0 {
            return self.max_entry_bytes;
        }
        let fit = max_record.min((ring / 4).saturating_sub(4096));
        usize::try_from(fit)
            .unwrap_or(usize::MAX)
            .min(DEFAULT_MAX_ENTRY_BYTES)
    }
}

/// Request id chosen by the driver (echoed in its [`Response`]).
pub type ReqId = u64;

/// A client request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A write (leader only).
    Propose(Proposal),
    /// Linearizable read barrier (any replica; followers ask the leader).
    Read,
    /// Single-step membership change (leader only).
    Conf {
        /// The change.
        change: ConfChange,
        /// Skip the "healthy quorum after removal" safety check.
        force: bool,
    },
    /// Leadership transfer to a caught-up voter (leader only).
    Transfer(NodeId),
}

/// The answer to a [`Request`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Response {
    /// Answer to [`Request::Propose`].
    Proposal(ProposalOutcome),
    /// Answer to [`Request::Read`]: a revision covering every write acknowledged before
    /// the request (the local state machine already applied it).
    Read(core::result::Result<Revision, StoreError>),
    /// Answer to [`Request::Conf`]: the membership once applied.
    Conf(core::result::Result<Membership, StoreError>),
    /// Answer to [`Request::Transfer`]: the new leader.
    Transfer(core::result::Result<NodeId, StoreError>),
}

/// Off-loop task to load the newest local snapshot and convert it to wire form for
/// streaming to a lagging peer.
#[derive(Clone, Debug)]
pub struct SnapshotLoadTask {
    index: u64,
    read_limit: u64,
    max_wire_bytes: u64,
    owner: u64,
}

/// Result of running a [`SnapshotLoadTask`].
#[derive(Debug)]
pub struct SnapshotLoadResult {
    index: u64,
    blob: Option<Arc<SnapshotBlob>>,
}

impl SnapshotLoadTask {
    /// Reads the snapshot under `ckpts`, releases the mutex, and validates + converts it
    /// to wire form outside the lock.
    pub(crate) fn run<C: CheckpointStore>(self, ckpts: &std::sync::Mutex<C>) -> SnapshotLoadResult {
        let raw = {
            let mut store = ckpts.lock().unwrap_or_else(PoisonError::into_inner);
            if store.bound_owner() != self.owner {
                return SnapshotLoadResult {
                    index: self.index,
                    blob: None,
                };
            }
            store.read(self.index, self.read_limit).ok()
        };
        let blob = raw
            .and_then(|bytes| wire_blob_from_vec(bytes).ok())
            .filter(|w| u64::try_from(w.bytes.len()).unwrap_or(u64::MAX) <= self.max_wire_bytes)
            .map(Arc::new);
        SnapshotLoadResult {
            index: self.index,
            blob,
        }
    }
}

/// Off-loop task to decode, restore into a fresh `MvccCacher`, re-seal and durably
/// publish a snapshot received from the leader.
#[derive(Debug)]
pub struct SnapshotInstallTask {
    index: u64,
    term: u64,
    data: Bytes,
    cluster_id: u64,
    own_lineage: u64,
    may_adopt_lineage: bool,
    max_snapshot_raw_bytes: u64,
    max_snapshot_file_bytes: u64,
    mvcc_cfg: MvccConfig,
    secondary_index: Option<SecondaryIndexConfig>,
    now_ms: u64,
    floor: u64,
    gate: Arc<AtomicU64>,
    owner: u64,
}

pub(crate) enum SnapshotInstallOutcome {
    Installed {
        index: u64,
        term: u64,
        lineage_id: u64,
        membership: Membership,
        mvcc: MvccCacher,
        ttls: TtlIndex,
        compacted_rev: Revision,
        floor: u64,
        info: SnapshotInfo,
    },
    Rejected,
    AmbiguousPublish,
}

/// Result of running a [`SnapshotInstallTask`].
pub struct SnapshotInstallResult(pub(crate) SnapshotInstallOutcome);

impl core::fmt::Debug for SnapshotInstallResult {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.0 {
            SnapshotInstallOutcome::Installed { index, term, .. } => f
                .debug_struct("SnapshotInstallResult::Installed")
                .field("index", index)
                .field("term", term)
                .finish(),
            SnapshotInstallOutcome::Rejected => f.write_str("SnapshotInstallResult::Rejected"),
            SnapshotInstallOutcome::AmbiguousPublish => {
                f.write_str("SnapshotInstallResult::AmbiguousPublish")
            }
        }
    }
}

struct PreparedInstall {
    lineage_id: u64,
    membership: Membership,
    mvcc: MvccCacher,
    ttls: TtlIndex,
    compacted_rev: Revision,
    blob: SnapshotBlob,
    info: SnapshotInfo,
}

#[allow(clippy::too_many_arguments)]
fn prepare_snapshot_install(
    index: u64,
    term: u64,
    data: &Bytes,
    cluster_id: u64,
    own_lineage: u64,
    may_adopt_lineage: bool,
    max_snapshot_raw_bytes: u64,
    max_snapshot_file_bytes: u64,
    mvcc_cfg: MvccConfig,
    secondary_index: Option<SecondaryIndexConfig>,
    now_ms: u64,
    floor: u64,
) -> Option<PreparedInstall> {
    let (meta, ck) = decode_snapshot(data, max_snapshot_raw_bytes)
        .ok()
        .filter(|(m, _)| {
            // The wire form never carries a local-only membership bit: only this
            // replica decides what it persists as authoritative. Every wire
            // snapshot carries its (mandatory) lineage; one of another history never
            // replaces ours, and only an unassigned joining learner takes one on.
            m.cluster_id == cluster_id
                && m.index == index
                && m.term == term
                && !m.membership.voters().is_empty()
                && !carries_local_membership_flags(data)
                && m.lineage_id != 0
                && (m.lineage_id == own_lineage || (own_lineage == 0 && may_adopt_lineage))
        })?;
    let mut ttls = TtlIndex::new();
    ttls.restore_from_checkpoint(&ck, now_ms);
    let builder = MvccCacher::builder().config(mvcc_cfg);
    let builder = match secondary_index {
        Some(idx) => builder.index_config(idx),
        None => builder,
    };
    let mvcc = builder.restore(ck.meta.current_rev, ck.entries).ok()?;
    let lineage_id = meta.lineage_id;
    let bytes = rewrite_wal_floor(data, floor, true, true, lineage_id).ok()?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_snapshot_file_bytes {
        return None;
    }
    let blob = SnapshotBlob {
        index,
        term,
        crc: rk_wal::crc32c(&bytes),
        bytes,
    };
    let info = SnapshotInfo {
        index,
        term,
        // Installed snapshot has `min_replay_lsn == 0`, so local and wire lengths match.
        wire_len: u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX),
        streamable: !meta.membership.voters().is_empty() && lineage_id != 0,
    };
    Some(PreparedInstall {
        lineage_id,
        membership: meta.membership,
        mvcc,
        ttls,
        compacted_rev: ck.meta.compacted_rev,
        blob,
        info,
    })
}

impl SnapshotInstallTask {
    /// Decodes, restores the B+tree and secondary index, re-seals, and durably publishes
    /// the snapshot completely off the event loop (and `.tmp` write + `sync_all()` outside
    /// `ckpts`'s mutex when `stager` is available).
    pub(crate) fn run<C: CheckpointStore>(
        self,
        ckpts: &std::sync::Mutex<C>,
        stager: Option<&dyn CheckpointStager>,
    ) -> SnapshotInstallResult {
        let Some(prep) = prepare_snapshot_install(
            self.index,
            self.term,
            &self.data,
            self.cluster_id,
            self.own_lineage,
            self.may_adopt_lineage,
            self.max_snapshot_raw_bytes,
            self.max_snapshot_file_bytes,
            self.mvcc_cfg,
            self.secondary_index,
            self.now_ms,
            self.floor,
        ) else {
            return SnapshotInstallResult(SnapshotInstallOutcome::Rejected);
        };
        let outcome =
            match publish_blob_unlocked(ckpts, stager, &self.gate, self.owner, &prep.blob, &[]) {
                Ok(Some(())) => SnapshotInstallOutcome::Installed {
                    index: self.index,
                    term: self.term,
                    lineage_id: prep.lineage_id,
                    membership: prep.membership,
                    mvcc: prep.mvcc,
                    ttls: prep.ttls,
                    compacted_rev: prep.compacted_rev,
                    floor: self.floor,
                    info: prep.info,
                },
                Err(e) if e.io().is_some_and(is_ambiguous_publish) => {
                    SnapshotInstallOutcome::AmbiguousPublish
                }
                _ => SnapshotInstallOutcome::Rejected,
            };
        SnapshotInstallResult(outcome)
    }
}

/// Everything the driver must act on after [`Replica::advance`].
#[derive(Debug, Default)]
pub struct HaReady {
    /// Send now (the leader's appends leave **before** its own WAL write completes).
    pub messages: Vec<Message>,
    /// Hand to the WAL writer, in order (each bounded to fit the WAL ring; persist each
    /// job's hard-state sidecar first, see [`WalWriter::persist_hard_state`]).
    pub persist: Vec<PersistJob>,
    /// Run off the event loop, then report through [`Replica::on_snapshot_done`].
    pub snapshot: Option<SnapshotTask>,
    /// Off-loop leader snapshot read + wire conversion, reported through
    /// [`Replica::on_snapshot_loaded`] (populated when async snapshot I/O is enabled).
    pub snap_load: Option<SnapshotLoadTask>,
    /// Off-loop follower snapshot decode, restore and publish, reported through
    /// [`Replica::on_snapshot_installed`] (populated when async snapshot I/O is enabled).
    pub snap_install: Option<SnapshotInstallTask>,
    /// Let the WAL writer recycle records up to this index.
    pub wal_floor: Option<u64>,
    /// Answers.
    pub responses: Vec<(ReqId, Response)>,
}

/// Counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplicaStats {
    /// Consensus counters.
    pub node: crate::ha::node::NodeStats,
    /// Entries applied.
    pub applied_entries: u64,
    /// Snapshots published by this replica.
    pub snapshots_published: u64,
    /// Snapshots installed from a leader.
    pub snapshots_installed: u64,
    /// Proposals answered `504` at timeout.
    pub proposal_timeouts: u64,
    /// Snapshot tasks that failed (e.g. over the size limits: nothing published).
    pub snapshot_failures: u64,
    /// Client writes this replica forwarded to a leader.
    pub writes_forwarded: u64,
    /// Forwarded writes this replica staged as the leader.
    pub forwards_served: u64,
    /// Forwarded writes re-routed on a refusal certificate.
    pub forwards_rerouted: u64,
    /// Forward frames this replica dropped as the leader (duplicates, or frames of a
    /// term it holds no record of).
    pub forwards_dropped: u64,
    /// Writes refused for the forwarding budget or cancelled before being sent.
    pub forwards_shed: u64,
    /// Local linearizable read barriers that failed for lack of a confirmed leader
    /// (no leader known, leadership lost, or the ReadIndex round failed / timed out).
    pub read_barriers_failed: u64,
}

#[derive(Debug)]
enum PendingKind {
    Write(TxnReturnFlags, CheckSlots, Option<EntryKind>),
    Conf,
}

/// Input positions of a batch's compare-only [`WriteOp::Check`] ops: they never reach
/// the durable entry ([`plan_batch`]), so the proposer re-inserts their results into the
/// applied response ([`BatchTxnResponse::with_check_results`]) — one result per input
/// op for every caller of [`Replica::submit`].
#[derive(Debug, Default)]
struct CheckSlots {
    at: Vec<usize>,
    n_ops: usize,
}

impl CheckSlots {
    fn of(p: &Proposal) -> Self {
        match p {
            Proposal::Batch(req) => CheckSlots {
                at: req.check_positions(),
                n_ops: req.ops.len(),
            },
            Proposal::Txn(_) | Proposal::Compact(_) => CheckSlots::default(),
        }
    }

    fn align(&self, r: ProposalResult) -> ProposalResult {
        match r {
            ProposalResult::Batch(b) if !self.at.is_empty() => {
                ProposalResult::Batch(b.with_check_results(&self.at, self.n_ops))
            }
            other => other,
        }
    }
}

#[derive(Debug)]
struct Pending {
    id: ReqId,
    term: u64,
    kind: PendingKind,
    age: u32,
}

/// A client write held for forwarding, encoded once ([`fwd::encode_proposal`]).
#[derive(Debug)]
struct FwdItem {
    id: ReqId,
    enc: Bytes,
    age: u32,
    /// Re-queued during this [`Replica::advance`] (re-routed after a refusal, or a
    /// deposed leader's own write): not dispatched before the next one, so the driver
    /// re-checks first whether its client is still there
    /// ([`Replica::cancel_queued_forward`]).
    parked: bool,
}

/// A write forwarded to `to` as the leader of `term`, waiting for its answer and then
/// for the local apply of the index that answer covers.
#[derive(Debug)]
struct FwdWait {
    item: FwdItem,
    to: NodeId,
    /// The term the attempt was addressed to (a refusal must certify exactly it).
    term: u64,
    answer: Option<(u64, ProposalOutcome)>,
    /// Bytes charged to the forwarding budget: the encoded request until answered,
    /// then the retained answer (its encoded size) until resolved.
    charged: usize,
}

/// A forwarded write this leader serves under a remote-tagged id.
#[derive(Clone, Copy, Debug)]
struct RemoteReq {
    from: NodeId,
    ctx: u64,
    boot: u64,
    /// The term the frame was addressed to (and staged in).
    term: u64,
}

/// Leader side: the forward `ctx`s accepted from one origin incarnation, as a sliding
/// window — a duplicated delivery is never accepted twice, a reordered one still is
/// (anything at or below `floor` is dropped: possibly accepted, evicted since).
#[derive(Debug, Default)]
struct SeenCtx {
    floor: u64,
    recent: BTreeSet<u64>,
}

impl SeenCtx {
    fn accept(&mut self, ctx: u64) -> bool {
        if ctx <= self.floor || !self.recent.insert(ctx) {
            return false;
        }
        if self.recent.len() > SEEN_WINDOW {
            if let Some(oldest) = self.recent.pop_first() {
                self.floor = self.floor.max(oldest);
            }
        }
        true
    }
}

/// Leader side: every forward frame of `term` this process accepted while leading it,
/// per origin and origin incarnation (see the module docs). Replaced only by the record
/// of a higher term this process leads.
#[derive(Debug)]
struct LedTerm {
    term: u64,
    origins: BTreeMap<NodeId, BTreeMap<u64, SeenCtx>>,
}

/// What a leader's record says about one forward frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admit {
    /// First delivery: stage it (or refuse it with a certificate).
    Fresh,
    /// A duplicate, an evicted `ctx`, or a term without a record: drop unanswered.
    Drop,
    /// An origin incarnation over [`MAX_ORIGIN_BOOTS`]: refused, never re-routable.
    OverLimit,
}

/// Forwarding capability of one `(leader, term)` (anything else is `Unknown`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FwdCap {
    Unknown,
    Probing {
        leader: NodeId,
        term: u64,
        ctx: u64,
        age: u32,
    },
    Capable {
        leader: NodeId,
        term: u64,
    },
    Incapable {
        leader: NodeId,
        term: u64,
        age: u32,
    },
}

#[derive(Debug)]
struct ReadWait {
    id: ReqId,
    need_index: u64,
    need_term: u64,
    confirmed: Option<u64>,
    outcome: Option<ProposalOutcome>,
    age: u32,
}

struct Tent {
    t: Tentative,
    term: u64,
    last_index: u64,
    key_index: BTreeMap<Bytes, u64>,
    by_index: VecDeque<(u64, Vec<Bytes>)>,
}

impl core::fmt::Debug for Tent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Tent")
            .field("term", &self.term)
            .field("last_index", &self.last_index)
            .field("rev", &self.t.rev)
            .finish_non_exhaustive()
    }
}

/// Shared, swappable state-machine handle (a snapshot install replaces the cacher).
pub(crate) type MvccSlot = Arc<RwLock<MvccCacher>>;

/// Read-only view of a replica's state machine (writes only go through consensus).
///
/// ```
/// fn head(r: &rk_raft_store::ha::Replica) -> u64 {
///     r.mvcc().current_revision().get()
/// }
/// ```
///
/// Mutating the state machine (or closing its watches) outside consensus does not
/// compile, nor does reaching the swappable slot:
///
/// ```compile_fail,E0599
/// fn close(r: &rk_raft_store::ha::Replica) {
///     r.mvcc().close_watches();
/// }
/// ```
///
/// ```compile_fail,E0624
/// fn slot(r: &rk_raft_store::ha::Replica) {
///     let _ = r.mvcc_slot();
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct MvccView<'a>(&'a MvccCacher);

impl MvccView<'_> {
    /// Newest applied revision.
    #[must_use]
    pub fn current_revision(&self) -> Revision {
        KvStore::current_revision(self.0)
    }

    /// Compaction floor of the applied state.
    #[must_use]
    pub fn compacted_revision(&self) -> Revision {
        KvStore::compacted_revision(self.0)
    }

    /// Point read (latest or at `at`).
    pub fn get_sync(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> core::result::Result<(Option<KvEntry>, Revision), StoreError> {
        self.0.get_sync(key, at)
    }

    /// Range read.
    pub fn list_page_counted(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> core::result::Result<CountedPage, StoreError> {
        self.0.list_page_counted(prefix, start_after, limit, at)
    }

    /// Watch from `from_rev`.
    pub fn subscribe(
        &self,
        prefix: &[u8],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        KvStore::subscribe(self.0, prefix, from_rev)
    }

    /// Pinned snapshot of the applied keyspace.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.0.snapshot()
    }

    /// Queries a configured secondary label index. Returns `None` when no index is
    /// configured for `resource_prefix` or `sel` cannot be satisfied by the index.
    #[must_use]
    pub fn select(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> Option<Selected> {
        self.0.select(resource_prefix, namespace, sel)
    }
}

/// A fresh per-boot nonce for forwarded ReadIndex requests (OS-seeded `RandomState`
/// keys mixed with the wall clock and the process id; never `0`).
fn fresh_boot_nonce() -> u64 {
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(wall);
    h.write_u32(std::process::id());
    h.finish() | 1
}

/// One replica (see the module docs).
#[derive(Debug)]
pub struct Replica {
    cfg: HaConfig,
    node: RaftNode,
    mvcc: MvccCacher,
    slot: MvccSlot,
    applied: u64,
    compacted_rev: Revision,
    tent: Option<Tent>,
    proposals: BTreeMap<u64, Pending>,
    waiting: VecDeque<(ReqId, Request, u32)>,
    reads: BTreeMap<u64, ReadWait>,
    next_ctx: u64,
    transfers: Vec<(ReqId, NodeId, u32)>,
    /// Writes to forward once a capable leader is known.
    fwd_queue: VecDeque<FwdItem>,
    /// Forwarded writes by forward `ctx`.
    fwd_inflight: BTreeMap<u64, FwdWait>,
    /// Last forward / probe `ctx` (strictly increasing for this boot nonce).
    fwd_ctx: u64,
    /// Forwarding capability of the current leader.
    fwd_cap: FwdCap,
    /// `(leader, term)` certified a refusal of a write sent to it in that term: nothing
    /// more is sent to it until the leader or term changes (no ping-pong).
    fwd_refused: Option<(NodeId, u64)>,
    /// Encoded bytes of `fwd_queue` + `fwd_inflight` (bounded by
    /// [`MAX_FWD_PENDING_BYTES`]).
    fwd_held_bytes: usize,
    /// Leader side: forwarded writes being served, by remote-tagged id.
    remote: BTreeMap<ReqId, RemoteReq>,
    /// Leader side: the record of the forward frames of the newest term this process
    /// led.
    led: Option<LedTerm>,
    next_remote: u64,
    latest: Option<SnapshotInfo>,
    retained: BTreeMap<u64, u64>,
    snap_in_flight: bool,
    gate: Arc<AtomicU64>,
    jobs: VecDeque<WalSpan>,
    responses: Vec<(ReqId, Response)>,
    floor_out: Option<u64>,
    /// WAL floor of the newest snapshot (recovered or published): no later snapshot ever
    /// publishes a lower one, even when `jobs` restarted after a reopen.
    min_wal_floor: u64,
    /// The WAL writer reported `RingFull` and no job completed since.
    ring_full: bool,
    /// Highest WAL floor handed to the writer: an unchanged floor is never re-sent, so a
    /// writer blocked on a full ring is not woken for nothing.
    last_sent_wal_floor: u64,
    /// Where the log runs of the durable WAL start ([`LogRuns`]): the replay floor of a
    /// local snapshot.
    runs: LogRuns,
    /// Replay floor of the newest local snapshot (recovered or published): a later one
    /// never records a lower one.
    min_replay_lsn: u64,
    since_snapshot: u64,
    since_snapshot_bytes: u64,
    /// A snapshot is due regardless of [`Self::snap_failed_at`] (an explicit request) or
    /// already gated by it (a peer's request).
    force_snapshot: bool,
    /// The WAL ring is full: snapshot so the floor can advance — but, unlike an explicit
    /// request, never again at an index whose attempt failed deterministically
    /// ([`Self::snap_failed_at`]): the writer re-reports `RingFull` on every retry.
    ring_full_snapshot: bool,
    /// The last automatic snapshot failed transiently: re-issue it once the backoff
    /// expired (its trigger — the periodic count, a full ring, a request — was consumed
    /// when it was issued, so an idle cluster would otherwise never retry it).
    pending_retry_snapshot: bool,
    /// Index of the snapshot task in flight (or last issued).
    snap_task_at: u64,
    /// Index of the newest snapshot attempt that failed deterministically (over the size
    /// limits): neither a peer's snapshot request nor a full ring retries it until
    /// something new was applied (an explicit request still does).
    snap_failed_at: u64,
    /// Ticks automatic snapshot retries still wait after a transient (I/O) failure.
    snap_retry_wait: u32,
    /// Next transient-failure backoff, in ticks (doubles up to [`Self::snap_backoff_max`],
    /// back to the base after a success).
    snap_backoff: u32,
    /// [`Self::request_snapshot`] was called: never held back by a failure.
    explicit_snapshot: bool,
    /// A peer needs a snapshot and no eligible send source exists.
    transfer_wanted: bool,
    poisoned: bool,
    /// Why the replica stopped ([`Self::poison_with`]).
    poison_reason: Option<String>,
    /// Configured members (other than this replica) that have not advertised WAL v3 on
    /// their current connection; non-empty refuses entries over [`LEGACY_WAL_ENTRY_BYTES`].
    wal_v3_missing: Vec<NodeId>,
    ttls: TtlIndex,
    now_ms: u64,
    clock_initialized: bool,
    expiry_in_flight: Option<(u64, u64)>,
    stats: ReplicaStats,
    /// Process-unique instance id: the snapshot store is bound to it, every
    /// [`SnapshotTask`] carries it and [`Self::on_snapshot_done`] checks it.
    owner: u64,
    /// When `true` (production `HaRaftStore`), leader snapshot wire loading and follower
    /// snapshot decode/restore/publish are emitted in [`HaReady`] to run off the event
    /// loop so consensus heartbeats/elections never stall on snapshot I/O.
    async_snapshot_io: bool,
    snap_load_in_flight: Option<u64>,
    snap_load_out: Option<SnapshotLoadTask>,
    install_in_flight: Option<(u64, u64)>,
    snap_install_out: Option<SnapshotInstallTask>,
}

/// Provenance of the snapshot state loaded before WAL replay.
enum BaseOrigin {
    /// Authoritative HA checkpoint carrying trusted committed membership.
    Authoritative(Membership),
    /// Uncertified empty-membership checkpoint (raw `RKCK` or single-node `RKHS`).
    SingleNodeSnapshot,
    /// No snapshot on disk.
    NoSnapshot,
}

/// What [`Replica::open`] restores before replaying the WAL.
struct Base {
    at: (u64, u64),
    requires_reset: bool,
    min_replay_lsn: u64,
    sidecar: Sidecar,
    owner: u64,
    origin: BaseOrigin,
    membership: Membership,
    mvcc: MvccCacher,
    ttls: TtlIndex,
    compacted_rev: Revision,
    snap: Option<SnapshotInfo>,
    retained: BTreeMap<u64, u64>,
    /// Genuinely corrupt (CRC/magic/structure) checkpoints skipped during `scan_snapshots`;
    /// removed only once the WAL open, replay and config checks have all succeeded.
    skipped: Vec<u64>,
    wal_floor: u64,
    published_upgrade_snapshot: bool,
    /// Persisted lineage (sidecar or authoritative snapshot), then the resolved one.
    lineage_id: u64,
}

/// `true` when `rep` indicates any non-zero WAL segment header, record, or chain break on
/// media (so a damaged WAL ring with an empty surviving prefix never qualifies as fresh).
fn wal_has_non_fresh_media(rep: &RecoveryReport) -> bool {
    rep.segments > 0 || rep.chain_break() || rep.records > 0
}

impl Replica {
    /// Recovers a replica: newest valid snapshot → pre-open validation (without mutating
    /// WAL segments on rejected opens) → HA WAL replay (raised to the hard-state sidecar)
    /// → authoritative upgrade snapshot on single-node upgrade → sidecar watermark →
    /// re-apply the committed prefix. Binds `ckpts` to the new replica instance.
    /// Returns the replica and its WAL writer.
    pub fn open<S: BlockStore>(
        mut cfg: HaConfig,
        mut wal_store: S,
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<(Self, WalWriter<S>)> {
        // Validate WAL geometry & entry limits BEFORE anything else: an `InvalidConfig`
        // rejection never removes a corrupt snapshot file (`restore_base`), runs
        // destructive WAL recovery or scrubs orphan segments.
        let limits = WalWriter::<S>::limits_for_geometry(wal_store.geometry())?;
        cfg.max_entry_bytes = cfg.effective_max_entry_bytes(limits);
        Self::validate_wal_limits(&cfg, limits)?;
        let (cfg, mut base) = Self::restore_base(cfg, ckpts)?;
        let replay = ReplayBase {
            at: base.at,
            requires_reset: base.requires_reset,
            sidecar: base.sidecar,
            min_replay_lsn: base.min_replay_lsn,
        };
        Self::probe_pre_ha_wal_before_open(&cfg, &base, &mut wal_store, replay)?;
        let (mut writer, mut rec) =
            WalWriter::open(wal_store, base.wal_floor, cfg.chain_break, replay)?;
        let limits = (writer.max_record_len(), writer.ring_bytes());
        if let Some(floor) = Self::prepare_post_replay(&cfg, &mut base, &mut rec, limits, ckpts)? {
            writer.advance_floor(floor)?;
        }
        if cfg.mark_slots_from_start {
            writer.enable_mark_slots();
        }
        writer.adopt_recovered_tip(&mut rec, ckpts)?;
        let base = Self::clamp_replay_floor(&cfg, base, writer.wal().durable_index(), ckpts)?;
        let r = Self::assemble(cfg, base, rec, limits)?;
        ckpts.bind(r.owner);
        Ok((r, writer))
    }

    /// Non-generic post-replay validation, single-node upgrade snapshot publication
    /// (BEFORE any sidecar watermark is written), and stale snapshot `wal_floor` refresh.
    /// Returns `Some(wal_floor)` when the WAL compaction floor should advance.
    fn prepare_post_replay(
        cfg: &HaConfig,
        base: &mut Base,
        rec: &mut Recovered,
        limits: (u64, u64),
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<Option<u64>> {
        let needs_upgrade_snapshot = Self::finalize_base(cfg, base, rec)?;
        Self::validate_wal_limits(cfg, limits)?;
        ckpts
            .sweep_tmp()
            .map_err(|e| io_err("sweep stale .tmp", e))?;
        for &bad in &base.skipped {
            drop(ckpts.remove(bad));
        }
        base.skipped.clear();
        if needs_upgrade_snapshot {
            let floor = Self::publish_single_node_upgrade_snapshot(cfg, base, rec, ckpts)?;
            return Ok(Some(floor));
        }
        Self::raise_snapshot_wal_floor(cfg, base, rec, ckpts)
    }

    /// `true` when `rec` reflects un-upgraded pre-HA single-node WAL state. Durable HA
    /// origin evidence — a sidecar lineage (published before the replica's first HA WAL
    /// frame, see [`crate::ha::persist`]) or any HA-only WAL record — rules it out, so a
    /// genuine HA replica whose first group commit was torn after an entry frame (no
    /// `"HS"` record yet) is never mistaken for a legacy WAL. Without it:
    /// - any WAL entries (whether or not a lineage-free `"HL"` sidecar with a nonzero
    ///   `(term, vote)` exists), OR
    /// - a non-fresh / damaged WAL ring (e.g. corrupt first frame with intact later
    ///   segment, or corrupt header), whatever the lineage-free sidecar says.
    fn is_unupgraded_legacy_wal(base: &Base, rec: &Recovered) -> bool {
        let has_ha_origin = base.sidecar.lineage_id != 0 || rec.saw_hard_state || rec.saw_ha_only;
        if has_ha_origin {
            return false;
        }
        let has_wal_entries = !rec.log.is_empty() || rec.wal_last > 0;
        has_wal_entries || wal_has_non_fresh_media(&rec.recovery)
    }

    /// Read-only pre-open check for a WAL-only pre-HA single-node store: when no
    /// snapshot exists and `initial_voters != [self.id]`, inspect the WAL without
    /// mutating or scrubbing it and fail closed if it holds pre-HA entries or damaged
    /// pre-HA media (regardless of whether a sidecar was written).
    fn probe_pre_ha_wal_before_open<S: BlockStore>(
        cfg: &HaConfig,
        base: &Base,
        wal_store: &mut S,
        replay: ReplayBase,
    ) -> Result<()> {
        if !matches!(base.origin, BaseOrigin::NoSnapshot)
            || cfg.initial_voters.as_slice() == [cfg.node.id]
        {
            return Ok(());
        }
        let rec = WalWriter::probe_read_only(wal_store, base.wal_floor, cfg.chain_break, replay)?;
        if Self::is_unupgraded_legacy_wal(base, &rec) {
            return Err(err(
                ErrorKind::InvalidConfig,
                "single-node WAL upgrade requires initial_voters == [self.id]",
            ));
        }
        Ok(())
    }

    /// Non-generic half of [`Self::open`]: loads the newest valid snapshot (or genesis)
    /// and validates known checkpoint / bootstrap restrictions prior to WAL open.
    fn restore_base(cfg: HaConfig, ckpts: &mut dyn CheckpointStore) -> Result<(HaConfig, Base)> {
        let mut cfg = cfg.validated()?;
        if cfg.node.boot_nonce == 0 {
            cfg.node.boot_nonce = fresh_boot_nonce();
        }
        let sidecar = load_hard_state(ckpts)?;
        // Pre-upgrade snapshots (up to the legacy cap) always recover; only new
        // publications and transfers obey `max_snapshot_file_bytes`.
        let loaded = scan_snapshots_streaming(
            ckpts,
            cfg.node.cluster_id,
            cfg.max_snapshot_file_bytes.max(MAX_RECOVERY_SNAPSHOT_BYTES),
            cfg.max_snapshot_raw_bytes,
        )?;
        // Only the newest verified snapshot's floor: an older (obsolete) snapshot whose
        // removal failed must never pull the floor below what the WAL already recycled.
        let wal_floor = loaded.retained.values().copied().max().unwrap_or(0);
        let owner = next_instance_id();
        let base = match loaded.latest {
            Some((meta, ck, snap_info)) => {
                let snap_lineage = if meta.authoritative_membership {
                    meta.lineage_id
                } else {
                    0
                };
                let lineage_id = Self::persisted_lineage(snap_lineage, sidecar.lineage_id)?;
                let (origin, snap) = if meta.authoritative_membership {
                    (BaseOrigin::Authoritative(meta.membership), Some(snap_info))
                } else if meta.membership.voters().is_empty()
                    && meta.membership.learners().is_empty()
                {
                    // Validate single-node checkpoint upgrade BEFORE opening `WalWriter`
                    // so an invalid `initial_voters` never mutates or scrubs the WAL.
                    if cfg.initial_voters.as_slice() != [cfg.node.id] {
                        return Err(err(
                            ErrorKind::InvalidConfig,
                            "single-node checkpoint upgrade requires initial_voters == [self.id]",
                        ));
                    }
                    (BaseOrigin::SingleNodeSnapshot, None)
                } else {
                    // Uncertified checkpoint carrying non-empty membership: fail closed.
                    return Err(err(
                        ErrorKind::CheckpointCorrupt,
                        "checkpoint lacks authoritative membership",
                    ));
                };
                let mut ttls = TtlIndex::new();
                ttls.restore_from_checkpoint(&ck, 0);
                Base {
                    at: (meta.index, meta.term),
                    requires_reset: meta.requires_reset,
                    min_replay_lsn: meta.min_replay_lsn,
                    sidecar,
                    owner,
                    origin,
                    membership: Membership::default(),
                    mvcc: {
                        let builder = MvccCacher::builder().config(cfg.mvcc);
                        let builder = match cfg.secondary_index.clone() {
                            Some(idx) => builder.index_config(idx),
                            None => builder,
                        };
                        builder
                            .restore(ck.meta.current_rev, ck.entries)
                            .map_err(|_bad| {
                                err(ErrorKind::CheckpointCorrupt, "snapshot refused by restore")
                            })?
                    },
                    ttls,
                    compacted_rev: ck.meta.compacted_rev,
                    snap,
                    retained: loaded.retained,
                    skipped: loaded.skipped,
                    wal_floor,
                    published_upgrade_snapshot: false,
                    lineage_id,
                }
            }
            None => {
                // Without an authoritative snapshot, recovery consumes `initial_voters`:
                // enforce `MAX_MEMBERS` before touching the WAL.
                Membership::bootstrap(&cfg.initial_voters)
                    .map_err(|msg| err(ErrorKind::InvalidConfig, msg))?;
                if sidecar.lineage_id != 0 {
                    // A persisted lineage proves HA origin (never a legacy upgrade): a
                    // founding member's `initial_voters` must reproduce it — checked
                    // before the WAL is opened, so a mismatch mutates nothing.
                    Self::bootstrap_lineage(&cfg, sidecar.lineage_id)?;
                }
                let mvcc = {
                    let builder = MvccCacher::builder().config(cfg.mvcc);
                    let builder = match cfg.secondary_index.clone() {
                        Some(idx) => builder.index_config(idx),
                        None => builder,
                    };
                    builder.build()
                };
                Base {
                    at: (0, 0),
                    requires_reset: false,
                    min_replay_lsn: 0,
                    sidecar,
                    owner,
                    origin: BaseOrigin::NoSnapshot,
                    membership: Membership::default(),
                    compacted_rev: mvcc.compacted_revision(),
                    mvcc,
                    ttls: TtlIndex::new(),
                    snap: None,
                    retained: loaded.retained,
                    skipped: loaded.skipped,
                    wal_floor,
                    published_upgrade_snapshot: false,
                    lineage_id: sidecar.lineage_id,
                }
            }
        };
        if let Some(fence) = cfg.seed_fence {
            Self::check_seed_fence(fence, &base)?;
        }
        Ok((cfg, base))
    }

    /// F-098: [`SeedFence`] against the recovered base (before the WAL is opened).
    fn check_seed_fence(fence: SeedFence, base: &Base) -> Result<()> {
        if !matches!(base.origin, BaseOrigin::Authoritative(_)) {
            return Err(err(
                ErrorKind::CheckpointCorrupt,
                "seeded HA data dir holds no authoritative snapshot (incomplete copy or \
                 empty media): refusing to start an empty history",
            ));
        }
        if base.lineage_id != fence.lineage {
            return Err(err(
                ErrorKind::InvalidConfig,
                "seeded HA data dir holds a snapshot of another lineage than its seed \
                 record (a foreign copy)",
            ));
        }
        if base.mvcc.current_revision().get() < fence.min_rev {
            return Err(err(
                ErrorKind::CheckpointCorrupt,
                "seeded HA data dir's snapshot is older than the archived head",
            ));
        }
        Ok(())
    }

    /// The lineage persisted by the newest authoritative snapshot and / or the sidecar.
    /// Both assigned and different: the files belong to different histories — fail
    /// closed rather than pick one.
    fn persisted_lineage(snapshot: u64, sidecar: u64) -> Result<u64> {
        if lineage::conflicts(snapshot, sidecar) {
            return Err(err(
                ErrorKind::InvalidConfig,
                "snapshot and hard-state sidecar disagree on the cluster lineage",
            ));
        }
        Ok(snapshot.max(sidecar))
    }

    /// Resolves the lineage of a store without a snapshot that is not a pre-HA upgrade:
    /// the persisted one (which must be the fresh bootstrap of `initial_voters` when
    /// `self.id` is one of them), else the fresh bootstrap lineage of a founding member,
    /// else unassigned (a joining learner adopts its leader's).
    fn bootstrap_lineage(cfg: &HaConfig, persisted: u64) -> Result<u64> {
        let founder = cfg.initial_voters.contains(&cfg.node.id);
        let fresh = lineage::fresh(cfg.node.cluster_id, &cfg.initial_voters);
        match persisted {
            0 if founder => Ok(fresh),
            0 => Ok(0),
            l if founder && l != fresh => Err(err(
                ErrorKind::InvalidConfig,
                "initial_voters do not match the persisted cluster lineage",
            )),
            l => Ok(l),
        }
    }

    /// Finalizes recovered base membership and pre-HA single-node commit index after
    /// WAL replay (and before any durable sidecar/snapshot mutation). Returns `true` when
    /// recovery detected a pre-HA single-node store that must persist an authoritative HA
    /// snapshot before publishing any sidecar.
    fn finalize_base(cfg: &HaConfig, base: &mut Base, rec: &mut Recovered) -> Result<bool> {
        let pre_ha_wal = !rec.saw_hard_state && !rec.saw_ha_only;
        match &base.origin {
            BaseOrigin::Authoritative(m) => {
                // Authoritative HA checkpoint: trust committed `(voters, learners)`
                // directly regardless of `initial_voters`.
                base.membership = m.clone();
                Ok(false)
            }
            BaseOrigin::SingleNodeSnapshot => {
                // Single-node `rk-raft-store-single` checkpoint upgrade: permitted
                // ONLY when `initial_voters == [self.id]`.
                if cfg.initial_voters.as_slice() != [cfg.node.id] {
                    return Err(err(
                        ErrorKind::InvalidConfig,
                        "single-node checkpoint upgrade requires initial_voters == [self.id]",
                    ));
                }
                base.membership = Membership::with_voters(&[cfg.node.id]);
                // Pre-HA single-node WAL entries above the checkpoint were already
                // durably committed on this single node: recover the full prefix as
                // committed so open applies it and publishes the authoritative snapshot.
                if pre_ha_wal {
                    rec.hard_state.commit = rec.hard_state.commit.max(rec.log.last_index());
                }
                Ok(true)
            }
            BaseOrigin::NoSnapshot => {
                if Self::is_unupgraded_legacy_wal(base, rec) {
                    // Un-upgraded pre-HA single-node WAL (whether or not a nonzero
                    // sidecar was persisted before the first HA WAL write, or a damaged
                    // legacy WAL with an empty surviving prefix): enforce the singleton
                    // guard and never bootstrap fresh multi-voter membership over it.
                    if cfg.initial_voters.as_slice() != [cfg.node.id] {
                        return Err(err(
                            ErrorKind::InvalidConfig,
                            "single-node WAL upgrade requires initial_voters == [self.id]",
                        ));
                    }
                    base.membership = Membership::with_voters(&[cfg.node.id]);
                    if !rec.log.is_empty() || rec.wal_last > 0 {
                        rec.hard_state.commit = rec.hard_state.commit.max(rec.log.last_index());
                        Ok(true)
                    } else {
                        // Damaged legacy media with nothing to upgrade: a fresh 1-voter
                        // bootstrap of `[self.id]`.
                        base.lineage_id = Self::bootstrap_lineage(cfg, base.lineage_id)?;
                        Ok(false)
                    }
                } else {
                    base.lineage_id = Self::bootstrap_lineage(cfg, base.lineage_id)?;
                    base.membership = Membership::bootstrap(&cfg.initial_voters)
                        .map_err(|msg| err(ErrorKind::InvalidConfig, msg))?;
                    Ok(false)
                }
            }
        }
    }

    fn validate_wal_limits(cfg: &HaConfig, (max_record, ring): (u64, u64)) -> Result<()> {
        if cfg.max_entry_bytes < 64 {
            return Err(err(
                ErrorKind::InvalidConfig,
                "WAL geometry too small for any log entry (max_entry_bytes < 64)",
            ));
        }
        let max_entry = u64::try_from(cfg.max_entry_bytes).unwrap_or(u64::MAX);
        if max_entry > max_record {
            return Err(err(
                ErrorKind::InvalidConfig,
                "max_entry_bytes over the WAL record limit",
            ));
        }
        // Every persist job fits a quarter of the ring, so a burst of proposals can never
        // build one group commit the ring cannot take (RingFull forever). One `Append`
        // is bounded the same way: a follower splits it into jobs and acknowledges each
        // durable prefix, but a single message larger than a follower's ring would still
        // pin uncommitted entries it cannot snapshot.
        let job_cap = ring / 4;
        if max_entry.saturating_add(4096) > job_cap {
            return Err(err(
                ErrorKind::InvalidConfig,
                "max_entry_bytes over a quarter of the WAL ring",
            ));
        }
        Ok(())
    }

    /// Applies the recovered committed prefix on a single-node pre-HA upgrade and
    /// durably publishes an authoritative HA snapshot (`voters = {self.id}`,
    /// `authoritative_membership = true`) at that boundary BEFORE any hard-state sidecar
    /// is written. Returns the new WAL compaction floor.
    fn publish_single_node_upgrade_snapshot(
        cfg: &HaConfig,
        base: &mut Base,
        rec: &mut Recovered,
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<u64> {
        let target = rec.hard_state.commit.clamp(base.at.0, rec.log.last_index());
        let flags = TxnReturnFlags {
            return_prev: false,
            return_current: false,
        };
        for idx in (base.at.0 + 1)..=target {
            let Some(e) = rec.log.entry(idx) else {
                return Err(err(
                    ErrorKind::Replay,
                    "missing log entry during single-node upgrade",
                ));
            };
            match e.payload() {
                Ok(HaPayload::Store(kind)) => match apply_entry(&base.mvcc, &kind, flags) {
                    Ok(Applied::Result(_)) => {
                        base.ttls.apply_kind(&kind, 0);
                        if let EntryKind::Compact { compacted_rev } = kind {
                            base.compacted_rev = base.compacted_rev.max(compacted_rev);
                        }
                    }
                    Ok(Applied::Noop) => {}
                    Err(_diverged) => {
                        return Err(err(
                            ErrorKind::Replay,
                            "state-machine divergence during single-node upgrade",
                        ));
                    }
                },
                Ok(HaPayload::Conf { change, membership }) => {
                    if !membership.reflects(change) {
                        return Err(err(
                            ErrorKind::EntryCorrupt,
                            "invalid membership entry during single-node upgrade",
                        ));
                    }
                    base.membership = membership;
                }
                Err(ce) => {
                    return Err(codec_err(
                        ErrorKind::EntryCorrupt,
                        "decode entry during single-node upgrade",
                        ce,
                    ));
                }
            }
        }
        let term = rec.log.term(target).unwrap_or(base.at.1);
        let wal_floor = wal_spans_floor(&rec.wal_spans, target).max(base.wal_floor);
        let min_replay_lsn = rec.runs.min_replay_lsn(target).max(base.min_replay_lsn);
        // The founder's new 1-voter history: distinct from any fresh bootstrap over the
        // same cluster ID (kept if a lineage was already persisted).
        if base.lineage_id == 0 {
            base.lineage_id = lineage::upgrade(cfg.node.cluster_id, cfg.node.id, target);
        }
        let meta = HaSnapMeta {
            cluster_id: cfg.node.cluster_id,
            index: target,
            term,
            wal_floor,
            membership: base.membership.clone(),
            requires_reset: false,
            min_replay_lsn,
            authoritative_membership: true,
            lineage_id: base.lineage_id,
        };
        let snap_limits = SnapshotLimits {
            max_raw: cfg.max_snapshot_raw_bytes,
            max_file: cfg.max_snapshot_file_bytes.min(cfg.node.max_snapshot_bytes),
        };
        let upgrade_ttls = base.ttls.snapshot_ttls();
        let blob = encode_bounded_with_ttls(
            &meta,
            KvStore::current_revision(&base.mvcc),
            base.compacted_rev,
            &base.mvcc.snapshot(),
            upgrade_ttls.as_deref(),
            cfg.zstd_level,
            snap_limits,
        )?;
        let snap_info =
            SnapshotInfo::from_local(&meta, u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX));
        ckpts
            .publish(target, &blob.bytes)
            .map_err(|e| io_err("publish single-node upgrade snapshot", e))?;
        drop(blob);
        if let Ok(all) = ckpts.list() {
            for old in all {
                if old != HARD_STATE_INDEX && old < target {
                    drop(ckpts.remove(old));
                }
            }
        }
        base.at = (target, term);
        base.origin = BaseOrigin::Authoritative(base.membership.clone());
        base.min_replay_lsn = min_replay_lsn;
        base.snap = Some(snap_info);
        base.wal_floor = wal_floor;
        base.retained.clear();
        base.retained.insert(target, wal_floor);
        base.published_upgrade_snapshot = true;
        rec.log.compact_to(target, term);
        rec.runs.prune(target);
        while rec.wal_spans.len() > 1
            && rec
                .wal_spans
                .front()
                .is_some_and(|s| s.wal_last <= wal_floor)
        {
            rec.wal_spans.pop_front();
        }
        Ok(wal_floor)
    }

    /// When replay proves a strictly higher safe WAL floor for an existing authoritative
    /// snapshot at `base.at.0` than the stale coarse `wal_floor` stored in its header
    /// (e.g. `wal_floor == 0` on a full ring with uncommitted `N+1`), durably reseals
    /// and republishes the snapshot metadata with the raised floor (without
    /// recompressing) so `rk-wal` can recycle superseded segments immediately instead of
    /// staying wedged at `applied == newest`.
    fn raise_snapshot_wal_floor(
        cfg: &HaConfig,
        base: &mut Base,
        rec: &mut Recovered,
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<Option<u64>> {
        let Some(snap) = base.snap else {
            return Ok(None);
        };
        let proved = wal_spans_floor(&rec.wal_spans, base.at.0);
        if proved <= base.wal_floor {
            return Ok(None);
        }
        let index = snap.index;
        // If the reset marker of a `requires_reset` snapshot was already replayed
        // (`pending_reset` is `None`), advancing `wal_floor` to `proved` may recycle
        // that marker's segment: clear `requires_reset` so the next open skips `<= proved`
        // directly instead of waiting for a recycled marker.
        let requires_reset = base.requires_reset && rec.pending_reset.is_some();
        let limit = cfg.max_snapshot_file_bytes.max(MAX_RECOVERY_SNAPSHOT_BYTES);
        let raw = ckpts
            .read(index, limit)
            .map_err(|e| io_err("read snapshot to raise wal_floor", e))?;
        let bytes = rewrite_local_meta(&raw, proved, requires_reset, base.min_replay_lsn)
            .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "reseal snapshot wal_floor", e))?;
        drop(raw);
        ckpts
            .publish(index, &bytes)
            .map_err(|e| io_err("publish raised snapshot wal_floor", e))?;
        let wire_len = u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_sub(if base.min_replay_lsn > 0 { 8 } else { 0 });
        base.snap = Some(SnapshotInfo { wire_len, ..snap });
        base.wal_floor = proved;
        base.requires_reset = requires_reset;
        base.retained.insert(index, proved);
        while rec.wal_spans.len() > 1 && rec.wal_spans.front().is_some_and(|s| s.wal_last <= proved)
        {
            rec.wal_spans.pop_front();
        }
        Ok(Some(proved))
    }

    /// A `TruncateToPrefix` that cut the WAL below the recovered snapshot's replay floor
    /// makes `rk-wal` hand out the dropped record indexes again: the floor is lowered to
    /// the next record index (everything below it is the superseded history it skipped)
    /// and re-published durably before anything new is written, so the next replay never
    /// skips the new records.
    fn clamp_replay_floor(
        cfg: &HaConfig,
        mut base: Base,
        durable: u64,
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<Base> {
        let next = durable + 1;
        let Some(snap) = base.snap.filter(|_| base.min_replay_lsn > next) else {
            return Ok(base);
        };
        let limit = cfg.max_snapshot_file_bytes.max(MAX_RECOVERY_SNAPSHOT_BYTES);
        let raw = ckpts
            .read(snap.index, limit)
            .map_err(|e| io_err("read snapshot to clamp replay floor", e))?;
        let bytes = rewrite_min_replay_lsn(&raw, next)
            .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "reseal snapshot", e))?;
        drop(raw);
        ckpts
            .publish(snap.index, &bytes)
            .map_err(|e| io_err("publish snapshot replay floor", e))?;
        let wire_len = u64::try_from(bytes.len())
            .unwrap_or(u64::MAX)
            .saturating_sub(if next > 0 { 8 } else { 0 });
        base.snap = Some(SnapshotInfo { wire_len, ..snap });
        base.min_replay_lsn = next;
        Ok(base)
    }

    /// Non-generic half of [`Self::open`]: snapshot + replayed log → live replica.
    /// `(max_record, ring)`: the WAL's record limit and ring payload bytes.
    fn assemble(
        mut cfg: HaConfig,
        base: Base,
        rec: Recovered,
        (max_record, ring): (u64, u64),
    ) -> Result<Self> {
        Self::validate_wal_limits(&cfg, (max_record, ring))?;
        let job_cap = usize::try_from(ring / 4).unwrap_or(usize::MAX);
        cfg.node.max_persist_bytes = match cfg.node.max_persist_bytes {
            0 => job_cap,
            n => n.clamp(cfg.max_entry_bytes, job_cap),
        };
        // Never below one entry (`entries_from` always ships at least one anyway).
        cfg.node.max_append_bytes = cfg
            .node
            .max_append_bytes
            .min(job_cap)
            .max(cfg.max_entry_bytes);
        let last = rec.log.last_index();
        let jobs = if rec.wal_spans.is_empty() {
            VecDeque::from([WalSpan {
                wal_last: rec.wal_last,
                max_raft: last,
            }])
        } else {
            rec.wal_spans
        };
        let snap_backoff = cfg.node.heartbeat_ticks.max(1);
        let mut hard_state = rec.hard_state;
        hard_state.lineage_id = base.lineage_id;
        let node = RaftNode::new(
            cfg.node,
            NodeState {
                hard_state,
                log: rec.log,
                membership: base.membership,
                pending_reset: rec.pending_reset,
                watermark: rec.watermark,
            },
        );
        let mut stats = ReplicaStats::default();
        if base.published_upgrade_snapshot {
            stats.snapshots_published = 1;
        }
        let mut r = Replica {
            slot: Arc::new(RwLock::new(base.mvcc.clone())),
            mvcc: base.mvcc,
            node,
            applied: base.at.0,
            compacted_rev: base.compacted_rev,
            tent: None,
            proposals: BTreeMap::new(),
            waiting: VecDeque::new(),
            reads: BTreeMap::new(),
            next_ctx: 0,
            transfers: Vec::new(),
            fwd_queue: VecDeque::new(),
            fwd_inflight: BTreeMap::new(),
            fwd_ctx: 0,
            fwd_cap: FwdCap::Unknown,
            fwd_refused: None,
            fwd_held_bytes: 0,
            remote: BTreeMap::new(),
            led: None,
            next_remote: 0,
            latest: None,
            retained: base.retained,
            snap_in_flight: false,
            gate: Arc::new(AtomicU64::new(base.at.0)),
            jobs,
            responses: Vec::new(),
            floor_out: None,
            min_wal_floor: base.wal_floor,
            ring_full: false,
            last_sent_wal_floor: base.wal_floor,
            runs: rec.runs,
            min_replay_lsn: base.min_replay_lsn,
            since_snapshot: 0,
            since_snapshot_bytes: 0,
            force_snapshot: false,
            ring_full_snapshot: false,
            pending_retry_snapshot: false,
            snap_task_at: 0,
            snap_failed_at: 0,
            snap_retry_wait: 0,
            snap_backoff,
            explicit_snapshot: false,
            transfer_wanted: false,
            poisoned: false,
            poison_reason: None,
            wal_v3_missing: Vec::new(),
            ttls: base.ttls,
            now_ms: 0,
            clock_initialized: false,
            expiry_in_flight: None,
            stats,
            owner: base.owner,
            async_snapshot_io: false,
            snap_load_in_flight: None,
            snap_load_out: None,
            install_in_flight: None,
            snap_install_out: None,
            cfg,
        };
        if let Some(snap) = base.snap {
            // A snapshot over the publication cap still recovers, but is never
            // streamed: a receiver configured like this replica would refuse it forever.
            r.adopt_send_source(snap);
        }
        r.apply_committed();
        r.node.campaign_if_sole_voter();
        Ok(r)
    }

    // ------------------------------------------------------------------ accessors

    /// Consensus core (read-only).
    #[must_use]
    pub fn node(&self) -> &RaftNode {
        &self.node
    }

    /// Read-only view of the live state machine.
    #[must_use]
    pub fn mvcc(&self) -> MvccView<'_> {
        MvccView(&self.mvcc)
    }

    /// The writable state machine (crate-internal: shutdown closes its watches).
    pub(crate) fn mvcc_internal(&self) -> &MvccCacher {
        &self.mvcc
    }

    /// Shared handle readers use (replaced in place by a snapshot install).
    pub(crate) fn mvcc_slot(&self) -> MvccSlot {
        Arc::clone(&self.slot)
    }

    /// Replaces the state machine with `mvcc` (a snapshot install), closing every watch
    /// cursor of the old one **strictly before** the replacement becomes visible.
    ///
    /// The order is load-bearing. Readers (`HaRaftStore`: progress barriers, periodic
    /// progress, new watches) reach the state machine only through the slot. Were the
    /// replacement published first, a progress request could read the snapshot
    /// revision `S` from it while an old watcher drained its still-open (empty) old
    /// cursor and acknowledged `CaughtUp`, queueing a bookmark at `S` ahead of the
    /// `Unavailable` reset: clientv3 would then resume at `S + 1` and skip every write
    /// the snapshot covers. Here each old cursor's `closed` flag is stored (`Release`,
    /// under its slot mutex) before the slot's write lock is taken, and the write
    /// lock's release happens-before every later read lock: any thread that observes
    /// the replacement (any revision of it) observes every old cursor closed, so its
    /// barrier flush fails with `503` (`Unavailable`) instead of acknowledging a
    /// bookmark. A reader still holding the old handle sees only old revisions (whose
    /// bookmarks stay truthful) and a closed store (`subscribe` is refused).
    fn publish_replacement(&mut self, mvcc: MvccCacher) {
        self.mvcc.close_watches();
        let old = core::mem::replace(&mut self.mvcc, mvcc);
        *self.slot.write().unwrap_or_else(PoisonError::into_inner) = self.mvcc.clone();
        drop(old);
    }

    /// Applied index.
    #[must_use]
    pub fn applied(&self) -> u64 {
        self.applied
    }

    /// Replicated compaction floor.
    #[must_use]
    pub fn compacted_rev(&self) -> Revision {
        self.compacted_rev
    }

    /// Captures the replica's local applied MVCC state, compaction floor, active TTLs,
    /// and Raft provenance `(cluster_id, lineage_id, node_id, term, applied_index,
    /// membership)` atomically in one event-loop turn.
    ///
    /// Fails closed if the replica is poisoned or its applied log term is unavailable.
    pub(crate) fn capture_applied(&self) -> core::result::Result<super::store::HaCapture, StoreError> {
        if self.poisoned {
            return Err(StoreError::Transient("replica is poisoned"));
        }
        let term = if self.applied == 0 {
            0
        } else {
            self.node.log().term(self.applied).ok_or(StoreError::Transient(
                "applied log index missing from Raft log",
            ))?
        };
        let capture = crate::StoreCapture {
            snapshot: self.mvcc.snapshot(),
            compacted_rev: self.compacted_rev,
            ttls: self.ttls.snapshot_ttls(),
        };
        Ok(super::store::HaCapture {
            capture,
            cluster_id: self.cfg.node.cluster_id,
            lineage_id: self.node.lineage_id(),
            node_id: self.node.id(),
            term,
            applied_index: self.applied,
            membership: self.node.membership_at(self.applied),
            linearizable: false,
        })
    }

    /// Lightweight metadata of the newest snapshot (published or installed). The
    /// compressed bytes are not retained in RAM when no peer is actively receiving a
    /// snapshot; call [`Self::load_latest_wire_snapshot`] when wire bytes are needed.
    #[must_use]
    pub fn latest_snapshot(&self) -> Option<SnapshotInfo> {
        self.latest
    }

    /// Loads the newest snapshot from `ckpts` on demand and converts it to wire form in
    /// place ([`wire_blob_from_vec`]). Returns `Ok(None)` when no snapshot exists or it
    /// is not streamable.
    pub fn load_latest_wire_snapshot(
        &self,
        ckpts: &mut dyn CheckpointStore,
    ) -> Result<Option<Arc<SnapshotBlob>>> {
        let Some(info) = self.latest.filter(|l| l.streamable) else {
            return Ok(None);
        };
        let limit = self
            .cfg
            .max_snapshot_file_bytes
            .max(MAX_RECOVERY_SNAPSHOT_BYTES);
        let raw = ckpts
            .read(info.index, limit)
            .map_err(|e| io_err("read snapshot for wire transfer", e))?;
        let wire = wire_blob_from_vec(raw)
            .map_err(|e| codec_err(ErrorKind::CheckpointCorrupt, "wire snapshot", e))?;
        Ok(Some(Arc::new(wire)))
    }

    /// Replay floor of the newest local snapshot (recovered or issued; never sent).
    #[must_use]
    pub fn min_replay_lsn(&self) -> u64 {
        self.min_replay_lsn
    }

    /// `true` after a fatal error: the replica stopped participating.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Why the replica stopped (`None` while it runs).
    #[must_use]
    pub fn poison_reason(&self) -> Option<&str> {
        self.poison_reason.as_deref()
    }

    /// Configured members that have not advertised WAL v3 (see
    /// [`Self::set_wal_v3_capable`]); entries over [`LEGACY_WAL_ENTRY_BYTES`] are refused
    /// while it is non-empty.
    #[must_use]
    pub fn wal_v3_missing(&self) -> &[NodeId] {
        &self.wal_v3_missing
    }

    /// Records which configured members (voters and learners, this replica excluded)
    /// `capable` reports as persisting WAL format-v3 segments (the transport's
    /// per-connection advertisement, [`crate::ha::driver::RaftTransport::peer_wal_v3`]).
    pub fn set_wal_v3_capable(&mut self, capable: impl Fn(NodeId) -> bool) {
        let me = self.node.id();
        self.wal_v3_missing.clear();
        for id in self.node.membership().members() {
            if id != me && !capable(id) {
                self.wal_v3_missing.push(id);
            }
        }
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> ReplicaStats {
        ReplicaStats {
            node: self.node.stats(),
            ..self.stats
        }
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &HaConfig {
        &self.cfg
    }

    /// [`ReplicaStats::read_barriers_failed`] without copying every counter.
    #[must_use]
    pub fn read_barriers_failed(&self) -> u64 {
        self.stats.read_barriers_failed
    }

    /// Pops the oldest unreported role / term / leader transition of the consensus core
    /// ([`RaftNode::pop_transition`]).
    pub fn pop_transition(&mut self) -> Option<crate::ha::observe::RoleTransition> {
        self.node.pop_transition()
    }

    // ------------------------------------------------------------------ inputs

    /// Logical clock tick.
    pub fn tick(&mut self) {
        if self.poisoned {
            return;
        }
        self.node.tick();
        self.snap_retry_wait = self.snap_retry_wait.saturating_sub(1);
        self.age_requests();
        self.age_forwards();
    }

    /// One peer message.
    pub fn step(&mut self, m: Message) {
        if !self.poisoned {
            self.node.step(m);
        }
    }

    /// The writer finished a job (and published its watermark).
    pub fn on_persisted(&mut self, done: PersistDone) {
        self.ring_full = false;
        self.runs.job(&done);
        self.jobs.push_back(WalSpan {
            wal_last: done.wal_last,
            max_raft: done.max_raft,
        });
        self.node.on_persisted(done.seq, done.last);
    }

    /// The WAL ring is full (the writer re-reports it on every retry while blocked):
    /// snapshot as soon as possible so the floor can advance — unless the attempt at the
    /// current applied index already failed deterministically (over the size limits):
    /// re-encoding the same state cannot succeed, so the trigger waits for `applied` to
    /// advance (an explicit [`Self::request_snapshot`] still runs at once).
    ///
    /// While the ring is full the older retained snapshots stop pinning the WAL floor:
    /// only the newest keeps its records (here, and whenever a snapshot is published
    /// while the ring is full, [`Self::on_snapshot_done`]), otherwise the ring could stay
    /// full forever. Recovery only ever replays from the newest snapshot.
    pub fn on_ring_full(&mut self) {
        self.ring_full = true;
        self.ring_full_snapshot = true;
        self.release_to_newest();
    }

    /// Drops every retained snapshot but the newest and releases the WAL up to its floor.
    fn release_to_newest(&mut self) {
        let Some((&newest, &floor)) = self.retained.last_key_value() else {
            return;
        };
        if self.retained.len() > 1 {
            self.retained.retain(|&i, _| i == newest);
        }
        self.release_floor(floor);
    }

    fn release_floor(&mut self, floor: u64) {
        self.min_wal_floor = self.min_wal_floor.max(floor);
        if floor > self.last_sent_wal_floor {
            self.last_sent_wal_floor = floor;
            self.floor_out = Some(floor);
        }
        while self.jobs.len() > 1 && self.jobs.front().is_some_and(|j| j.wal_last <= floor) {
            self.jobs.pop_front();
        }
    }

    /// [`Self::poison`] recording why (reported by [`Self::poison_reason`]; the first
    /// reason wins).
    pub fn poison_with(&mut self, why: String) {
        if !self.poisoned {
            self.poison_reason = Some(why);
        }
        self.poison();
    }

    /// A fatal persistence / state-machine failure: stop participating, fail closed.
    pub fn poison(&mut self) {
        if self.poisoned {
            return;
        }
        self.poisoned = true;
        if self.poison_reason.is_none() {
            self.poison_reason = Some("stopped after a fatal error".to_owned());
        }
        self.mvcc.close_watches();
        for (_, p) in core::mem::take(&mut self.proposals) {
            self.responses
                .push((p.id, Response::Proposal(Err(StoreError::UncertainWrite))));
        }
        self.fail_queued(&StoreError::Transient(
            "replica stopped after a fatal error",
        ));
    }

    /// Requests a snapshot (and log compaction) at the next [`Self::advance`]. An
    /// explicit request is never held back by an earlier failure (see the module docs).
    pub fn request_snapshot(&mut self) {
        self.force_snapshot = true;
        self.explicit_snapshot = true;
    }

    /// Largest transient-failure backoff, in ticks.
    fn snap_backoff_max(&self) -> u32 {
        self.cfg.node.election_ticks.max(1).saturating_mul(8)
    }

    /// Bookkeeping of a failed snapshot attempt at `index`: a transient (I/O) failure
    /// backs automatic retries off; a deterministic one is not retried at `index`.
    fn snapshot_failed(&mut self, e: &crate::error::Error, index: u64) {
        self.stats.snapshot_failures += 1;
        if e.io().is_some() {
            self.pending_retry_snapshot = true;
            self.snap_retry_wait = self.snap_backoff;
            self.snap_backoff = self
                .snap_backoff
                .saturating_mul(2)
                .min(self.snap_backoff_max());
        } else {
            self.snap_failed_at = self.snap_failed_at.max(index);
        }
    }

    fn snapshot_succeeded(&mut self) {
        self.snap_retry_wait = 0;
        self.snap_backoff = self.cfg.node.heartbeat_ticks.max(1);
    }

    /// A background snapshot finished. Only a run of a task this replica instance
    /// issued is adopted (a result of another instance is ignored).
    ///
    /// A failure after the snapshot may have become visible
    /// ([`crate::checkpoint::AmbiguousPublish`]) halts the replica: recovery may pick that
    /// snapshot, whose WAL suffix may need a reset marker this run never queued.
    pub fn on_snapshot_done(&mut self, res: Result<SnapshotRun>) {
        self.snap_in_flight = false;
        let (info, floor) = match res {
            Ok(SnapshotRun(RunOutcome::Published { info, floor, owner }))
                if owner == self.owner =>
            {
                (info, floor)
            }
            Ok(SnapshotRun(RunOutcome::Encoded { blob, owner })) if owner == self.owner => {
                self.snapshot_succeeded();
                self.adopt_transfer_source(&blob);
                return;
            }
            Ok(_) => return,
            Err(e) => {
                self.snapshot_failed(&e, self.snap_task_at);
                if e.io().is_some_and(is_ambiguous_publish) {
                    self.poison();
                }
                return;
            }
        };
        self.snapshot_succeeded();
        if self.latest.is_some_and(|l| {
            l.index > info.index || (l.index == info.index && floor <= self.min_wal_floor)
        }) {
            // An installed snapshot overtook it (or a same-index publish did not raise
            // the WAL floor); nothing to adopt.
            return;
        }
        // Never a reset barrier here: entries above the snapshot may have been
        // acknowledged while it was built, and a reset marker queued now would make a
        // crash before it lose them ([`Self::maybe_snapshot`]).
        self.stats.snapshots_published += 1;
        self.retained.insert(info.index, floor);
        let keep = self.cfg.retain_snapshots;
        while self.retained.len() > keep {
            self.retained.pop_first();
        }
        self.adopt_snapshot(info);
    }

    fn adopt_snapshot(&mut self, info: SnapshotInfo) {
        self.runs.prune(info.index);
        let trim_entries = info.index.saturating_sub(self.cfg.log_retain_entries);
        let trim_bytes = if self.cfg.log_retain_bytes > 0 {
            let min_entries = 64u64.min(self.cfg.log_retain_entries);
            self.node.log().compact_index_for_bytes(
                info.index,
                self.cfg.log_retain_bytes,
                min_entries,
            )
        } else {
            0
        };
        self.node.compact_log(trim_entries.max(trim_bytes));
        self.adopt_send_source(info);
        if self.ring_full {
            // A full ring cannot wait for the older retained snapshot to age out.
            self.release_to_newest();
        } else if let Some(&floor) = self.retained.values().min() {
            self.release_floor(floor);
        }
    }

    /// Registers `info` as the newest snapshot and — when streamable and within the
    /// publication cap — as the on-demand source of outbound transfers (bytes stay on
    /// disk until a peer actually enters `PState::Snapshot`).
    fn adopt_send_source(&mut self, info: SnapshotInfo) {
        self.latest = Some(info);
        if info.streamable && info.wire_len <= self.snapshot_limits().max_file {
            self.node.set_snapshot_meta(info);
        }
    }

    /// A transfer-only re-encode of the newest snapshot's index finished: the send source
    /// (the on-disk snapshot, the WAL floor and [`Self::latest_snapshot`] stay as they are).
    fn adopt_transfer_source(&mut self, blob: &Arc<SnapshotBlob>) {
        let Ok(wire) = wire_blob(blob) else {
            return;
        };
        let len = u64::try_from(wire.bytes.len()).unwrap_or(u64::MAX);
        if len <= self.snapshot_limits().max_file {
            self.node.provide_snapshot_source(wire, false);
        }
    }

    /// A client request; the answer arrives in a later [`HaReady::responses`].
    pub fn submit(&mut self, id: ReqId, req: Request) {
        if self.poisoned {
            self.respond_err(
                id,
                &req,
                StoreError::Transient("replica stopped after a fatal error"),
            );
            return;
        }
        match req {
            Request::Read => self.read_barrier(id, None, (0, 0)),
            Request::Transfer(target) => self.transfer(id, target),
            Request::Propose(p) if !self.node.is_leader() => self.route_write(id, &p, 0, false),
            req @ (Request::Propose(_) | Request::Conf { .. }) => {
                if !self.node.is_leader() {
                    self.respond_err(id, &req, NOT_LEADER);
                } else if self.leader_ready() {
                    self.dispatch_write(id, req);
                } else {
                    self.waiting.push_back((id, req, 0));
                }
            }
        }
    }

    fn transfer(&mut self, id: ReqId, target: NodeId) {
        let target = if target == TRANSFER_TO_BEST {
            match self.node.best_transfer_target() {
                Some(t) => t,
                None => {
                    let why = if self.node.is_leader() {
                        "no reachable voter to hand leadership to"
                    } else {
                        "not the raft leader"
                    };
                    let resp = Response::Transfer(Err(StoreError::Transient(why)));
                    self.responses.push((id, resp));
                    return;
                }
            }
        } else {
            target
        };
        match self.node.transfer_leader(target) {
            Err(why) => self
                .responses
                .push((id, Response::Transfer(Err(StoreError::Transient(why))))),
            Ok(()) if target == self.node.id() => {
                self.responses.push((id, Response::Transfer(Ok(target))));
            }
            Ok(()) => self.transfers.push((id, target, 0)),
        }
    }

    /// Updates the monotonic clock sample used for TTL expiry and leader `LeaseRead`
    /// (driven by [`crate::ha::HaDriver`]).
    pub(crate) fn set_now_ms(&mut self, now_ms: u64) {
        if !self.clock_initialized {
            self.clock_initialized = true;
            self.ttls.shift_deadlines(now_ms);
        }
        self.now_ms = self.now_ms.max(now_ms);
        self.node.set_now_ms(self.now_ms);
    }

    /// Configures the logical tick period (ms) on the consensus core for leader `LeaseRead`.
    pub(crate) fn set_tick_ms(&mut self, tick_ms: u64) {
        self.node.set_tick_ms(tick_ms);
    }

    /// Flushes a final `HardState::commit` hint job on graceful shutdown if `commit`
    /// moved past the last written hard state (steady-state operation piggybacks
    /// `commit` on entry/hard-state jobs to avoid idle fsync amplification). Applies
    /// committed state and clears any transient snapshot retry backoff for the flush.
    pub(crate) fn flush_commit_hint(&mut self) -> Option<PersistJob> {
        if self.poisoned {
            return None;
        }
        self.apply_committed();
        if self.poisoned {
            return None;
        }
        self.snap_retry_wait = 0;
        self.node.flush_commit_hint()
    }

    /// Takes any WAL floor queued since the last poll.
    pub(crate) fn take_wal_floor(&mut self) -> Option<u64> {
        self.floor_out.take()
    }

    /// `true` while the WAL writer is blocked on a full ring.
    pub(crate) fn is_ring_full(&self) -> bool {
        self.ring_full
    }

    /// One shutdown-time ring-freeing step on `RingFull`: returns `(floor, reset_jobs,
    /// snapshot, in_progress)`.
    pub(crate) fn shutdown_ring_step(
        &mut self,
        ckpts: &mut dyn CheckpointStore,
    ) -> (Option<u64>, Vec<PersistJob>, Option<SnapshotTask>, bool) {
        if !self.poisoned {
            self.apply_committed();
        }
        if self.poisoned {
            return (None, Vec::new(), None, false);
        }
        let snapshot = self.maybe_snapshot(ckpts);
        let floor = self.floor_out.take();
        let jobs = self.node.take_reset_job().into_iter().collect();
        let in_progress = self.snap_in_flight || self.install_in_flight.is_some();
        (floor, jobs, snapshot, in_progress)
    }

    /// Enables or disables off-loop snapshot wire loading and follower install
    /// (enabled by [`crate::ha::HaRaftStore`]; defaults to `false` for synchronous
    /// simulation tests).
    pub(crate) fn set_async_snapshot_io(&mut self, on: bool) {
        self.async_snapshot_io = on;
    }

    /// An off-loop [`SnapshotLoadTask`] finished.
    pub fn on_snapshot_loaded(&mut self, res: SnapshotLoadResult) {
        if self.snap_load_in_flight == Some(res.index) {
            self.snap_load_in_flight = None;
        }
        if self.poisoned {
            return;
        }
        if self.latest.is_none_or(|l| l.index != res.index) || !self.node.needs_snapshot_source() {
            return;
        }
        match res.blob {
            Some(wire) => self.node.provide_snapshot_source(wire, true),
            None => {
                self.node.clear_snapshot_meta();
                if self.applied > self.snap_failed_at {
                    self.force_snapshot = true;
                    self.transfer_wanted = true;
                }
            }
        }
    }

    /// An off-loop [`SnapshotInstallTask`] finished.
    pub fn on_snapshot_installed(&mut self, res: SnapshotInstallResult) {
        self.install_in_flight = None;
        if self.poisoned {
            return;
        }
        match res.0 {
            SnapshotInstallOutcome::Installed {
                index,
                term,
                lineage_id,
                membership,
                mvcc,
                ttls,
                compacted_rev,
                floor,
                info,
            } => {
                self.apply_installed(
                    index,
                    term,
                    lineage_id,
                    membership,
                    mvcc,
                    ttls,
                    compacted_rev,
                    floor,
                    info,
                );
            }
            SnapshotInstallOutcome::AmbiguousPublish => {
                self.node.reject_snapshot();
                self.poison();
            }
            SnapshotInstallOutcome::Rejected => {
                self.node.reject_snapshot();
            }
        }
    }

    /// Processes everything pending and returns the effects to carry out.
    pub fn advance(&mut self, ckpts: &mut dyn CheckpointStore) -> HaReady {
        if !self.poisoned {
            if self.node.take_snapshot_wanted() && self.applied > self.snap_failed_at {
                // A peer needs a snapshot and none is eligible to stream (e.g. only a
                // legacy one over the cap): publish a fresh one — or, with nothing applied
                // since the newest, re-encode that one for transfer ([`Self::maybe_snapshot`]).
                self.force_snapshot = true;
                self.transfer_wanted = true;
            }
            // Writes re-queued by the previous advance were visible to the driver's
            // abandonment check since: dispatchable now.
            for item in &mut self.fwd_queue {
                item.parked = false;
            }
            loop {
                let events = self.node.take_events();
                let had = !events.is_empty();
                for ev in events {
                    self.handle_event(ev, ckpts);
                }
                let before = self.applied;
                self.apply_committed();
                if !had && before == self.applied {
                    break;
                }
            }
            self.pump_forwards();
            self.process_waiting();
            self.maybe_expire_ttls();
            self.resolve_reads();
            self.resolve_forwards();
        }
        let snapshot = if self.poisoned {
            None
        } else {
            self.maybe_snapshot(ckpts)
        };
        if !self.poisoned {
            self.answer_remote();
            if self.node.needs_snapshot_source() {
                if self.async_snapshot_io {
                    match self.latest.filter(|l| l.streamable) {
                        Some(info) => {
                            if self.snap_load_in_flight != Some(info.index) {
                                self.snap_load_in_flight = Some(info.index);
                                self.snap_load_out = Some(SnapshotLoadTask {
                                    index: info.index,
                                    read_limit: self
                                        .cfg
                                        .max_snapshot_file_bytes
                                        .max(MAX_RECOVERY_SNAPSHOT_BYTES),
                                    max_wire_bytes: self.snapshot_limits().max_file,
                                    owner: self.owner,
                                });
                            }
                        }
                        None => {
                            self.node.clear_snapshot_meta();
                            if self.applied > self.snap_failed_at {
                                self.force_snapshot = true;
                                self.transfer_wanted = true;
                            }
                        }
                    }
                } else {
                    let loaded = self
                        .load_latest_wire_snapshot(ckpts)
                        .ok()
                        .flatten()
                        .filter(|w| {
                            u64::try_from(w.bytes.len()).unwrap_or(u64::MAX)
                                <= self.snapshot_limits().max_file
                        });
                    match loaded {
                        Some(wire) => self.node.provide_snapshot_source(wire, true),
                        None => {
                            self.node.clear_snapshot_meta();
                            if self.applied > self.snap_failed_at {
                                self.force_snapshot = true;
                                self.transfer_wanted = true;
                            }
                        }
                    }
                }
            }
            self.node.clear_idle_snapshot_source();
        }
        let (messages, persist) = if self.poisoned {
            (Vec::new(), Vec::new())
        } else {
            self.node.take_ready()
        };
        HaReady {
            messages,
            persist,
            snapshot,
            snap_load: self.snap_load_out.take(),
            snap_install: self.snap_install_out.take(),
            wal_floor: self.floor_out.take(),
            responses: core::mem::take(&mut self.responses),
        }
    }

    // ------------------------------------------------------------------ helpers

    fn respond_err(&mut self, id: ReqId, req: &Request, e: StoreError) {
        let r = match req {
            Request::Propose(_) => Response::Proposal(Err(e)),
            Request::Read => Response::Read(Err(e)),
            Request::Conf { .. } => Response::Conf(Err(e)),
            Request::Transfer(_) => Response::Transfer(Err(e)),
        };
        self.responses.push((id, r));
    }

    fn fail_queued(&mut self, e: &StoreError) {
        for (id, req, _) in core::mem::take(&mut self.waiting) {
            self.respond_err(id, &req, e.clone());
        }
        for (_, r) in core::mem::take(&mut self.reads) {
            let resp = if r.outcome.is_some() {
                Response::Proposal(Err(e.clone()))
            } else {
                Response::Read(Err(e.clone()))
            };
            self.responses.push((r.id, resp));
        }
        for (id, _, _) in core::mem::take(&mut self.transfers) {
            self.responses
                .push((id, Response::Transfer(Err(e.clone()))));
        }
        for item in core::mem::take(&mut self.fwd_queue) {
            self.responses
                .push((item.id, Response::Proposal(Err(e.clone()))));
        }
        // Sent: the leader may still commit them.
        for (_, w) in core::mem::take(&mut self.fwd_inflight) {
            self.responses.push((
                w.item.id,
                Response::Proposal(Err(StoreError::UncertainWrite)),
            ));
        }
        self.fwd_held_bytes = 0;
    }

    fn leader_ready(&self) -> bool {
        self.node.can_propose() && self.applied >= self.node.term_start()
    }

    fn age_requests(&mut self) {
        let limit = self.cfg.proposal_timeout_ticks;
        let mut expired = Vec::new();
        for (&index, p) in &mut self.proposals {
            p.age += 1;
            if p.age >= limit {
                expired.push(index);
            }
        }
        for index in expired {
            if let Some(p) = self.proposals.remove(&index) {
                self.stats.proposal_timeouts += 1;
                let resp = match p.kind {
                    PendingKind::Write(..) => Response::Proposal(Err(StoreError::UncertainWrite)),
                    PendingKind::Conf => Response::Conf(Err(StoreError::UncertainWrite)),
                };
                self.responses.push((p.id, resp));
            }
        }
        let responses = &mut self.responses;
        self.waiting.retain_mut(|(id, req, age)| {
            if *age + 1 >= limit {
                let e = StoreError::Transient("leader not ready (timeout)");
                let r = match req {
                    Request::Propose(_) => Response::Proposal(Err(e)),
                    Request::Read => Response::Read(Err(e)),
                    Request::Conf { .. } => Response::Conf(Err(e)),
                    Request::Transfer(_) => Response::Transfer(Err(e)),
                };
                responses.push((*id, r));
                false
            } else {
                *age += 1;
                true
            }
        });
        let mut stale = Vec::new();
        for (&ctx, r) in &mut self.reads {
            r.age += 1;
            if r.age >= limit {
                stale.push(ctx);
            }
        }
        for ctx in stale {
            self.fail_read(ctx, "linearizable read timed out");
        }
        let responses = &mut self.responses;
        self.transfers.retain_mut(|(id, _target, age)| {
            if *age + 1 >= limit {
                responses.push((
                    *id,
                    Response::Transfer(Err(StoreError::Transient("leadership transfer timed out"))),
                ));
                false
            } else {
                *age += 1;
                true
            }
        });
    }

    fn process_waiting(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        if !self.node.is_leader() {
            self.reroute_waiting();
            return;
        }
        if !self.leader_ready() {
            return;
        }
        for (id, req, _) in core::mem::take(&mut self.waiting) {
            self.dispatch_write(id, req);
        }
    }

    /// Leadership is gone: writes queued for it follow the new leader
    /// ([`Self::route_write`]); membership changes answer `503`.
    fn reroute_waiting(&mut self) {
        for (id, req, age) in core::mem::take(&mut self.waiting) {
            match req {
                Request::Propose(p) => self.route_write(id, &p, age, true),
                other => self.respond_err(id, &other, NOT_LEADER),
            }
        }
    }

    fn dispatch_write(&mut self, id: ReqId, req: Request) {
        match req {
            Request::Propose(p) => self.stage(id, &p),
            Request::Conf { change, force } => self.propose_conf(id, change, force),
            other => self.respond_err(id, &other, StoreError::Transient("not a write")),
        }
    }

    // ------------------------------------------------------------------ forwarding

    /// A write this replica cannot stage (not the leader): queued for the leader when
    /// [`HaConfig::forward_writes`] allows it (this replica a voter, the write within
    /// the forwarding budget), else `503`. A forwarded write is never forwarded again:
    /// its origin re-routes it.
    fn route_write(&mut self, id: ReqId, p: &Proposal, age: u32, parked: bool) {
        if !self.cfg.forward_writes
            || is_remote(id)
            || !self.node.membership().is_voter(self.node.id())
        {
            self.responses
                .push((id, Response::Proposal(Err(NOT_LEADER))));
            return;
        }
        let mut buf = Vec::new();
        if fwd::encode_proposal(p, &mut buf).is_err() || buf.len() > MAX_FORWARD_BYTES {
            // Deterministic and never sent (definitely not applied): `413`, never `503`.
            self.responses
                .push((id, Response::Proposal(Err(TOO_LARGE))));
            return;
        }
        if !fwd_budget_admits(self.fwd_held(), self.fwd_held_bytes, buf.len()) {
            self.stats.forwards_shed += 1;
            self.responses
                .push((id, Response::Proposal(Err(FWD_BUDGET_FULL))));
            return;
        }
        self.fwd_held_bytes += buf.len();
        self.fwd_queue.push_back(FwdItem {
            id,
            enc: Bytes::from(buf),
            age,
            parked,
        });
    }

    /// Forwarded writes held (queued + in flight).
    fn fwd_held(&self) -> usize {
        self.fwd_queue.len() + self.fwd_inflight.len()
    }

    /// Releases the budget an item held (its encoded bytes).
    fn fwd_release(&mut self, enc: &Bytes) {
        self.fwd_held_bytes = self.fwd_held_bytes.saturating_sub(enc.len());
    }

    /// Ids of the writes queued for forwarding and not sent yet (the driver cancels
    /// the ones whose client went away, [`Self::cancel_queued_forward`]).
    pub fn queued_forwards(&self) -> impl Iterator<Item = ReqId> + '_ {
        self.fwd_queue.iter().map(|i| i.id)
    }

    /// Drops a queued forwarded write (its client went away) — one never sent, or one
    /// re-queued after a refusal certificate (never staged): it is not dispatched, its
    /// budget is released and it is answered `503`. `false` when `id` is not queued
    /// (in flight, answered, or never forwarded). Re-queued writes stay parked until
    /// the next [`Self::advance`], so the driver always gets to check first.
    pub fn cancel_queued_forward(&mut self, id: ReqId) -> bool {
        let Some(pos) = self.fwd_queue.iter().position(|i| i.id == id) else {
            return false;
        };
        let Some(item) = self.fwd_queue.remove(pos) else {
            return false;
        };
        self.fwd_release(&item.enc);
        self.stats.forwards_shed += 1;
        self.responses
            .push((id, Response::Proposal(Err(FWD_CANCELLED))));
        true
    }

    /// The capability known for `(leader, term)` (`Unknown` for any other pair).
    fn cap(&self, leader: NodeId, term: u64) -> FwdCap {
        match self.fwd_cap {
            FwdCap::Probing {
                leader: l, term: t, ..
            }
            | FwdCap::Capable { leader: l, term: t }
            | FwdCap::Incapable {
                leader: l, term: t, ..
            } if l == leader && t == term => self.fwd_cap,
            _ => FwdCap::Unknown,
        }
    }

    /// Probes the current leader once per term (an empty `Forward`).
    fn maybe_probe(&mut self) {
        let (leader, term) = (self.node.leader(), self.node.term());
        if !self.cfg.forward_writes
            || self.node.is_leader()
            || leader == 0
            || leader == self.node.id()
            || self.cap(leader, term) != FwdCap::Unknown
        {
            return;
        }
        self.fwd_ctx += 1;
        let ctx = self.fwd_ctx;
        let term = self.node.send_forward(leader, ctx, Bytes::new());
        self.fwd_cap = FwdCap::Probing {
            leader,
            term,
            ctx,
            age: 0,
        };
    }

    fn pump_forwards(&mut self) {
        if self.fwd_queue.is_empty() {
            return;
        }
        if self.node.is_leader() {
            // Became the leader meanwhile: stage locally, in arrival order (never sent,
            // so nothing else can stage them); parked ones on the next advance.
            for item in self.take_dispatchable() {
                self.fwd_release(&item.enc);
                match fwd::decode_proposal(&item.enc) {
                    Ok(p) => self
                        .waiting
                        .push_back((item.id, Request::Propose(p), item.age)),
                    Err(_) => {
                        let e = StoreError::Transient(fwd::GENERIC_TRANSIENT);
                        self.responses.push((item.id, Response::Proposal(Err(e))));
                    }
                }
            }
            return;
        }
        let (leader, term) = (self.node.leader(), self.node.term());
        if leader == 0 || leader == self.node.id() || self.fwd_refused == Some((leader, term)) {
            return;
        }
        self.maybe_probe();
        match self.cap(leader, term) {
            FwdCap::Capable { .. } => {
                for item in self.take_dispatchable() {
                    self.send_forward_write(leader, item);
                }
            }
            FwdCap::Incapable { .. } => {
                for item in core::mem::take(&mut self.fwd_queue) {
                    self.fwd_release(&item.enc);
                    self.responses
                        .push((item.id, Response::Proposal(Err(NOT_LEADER))));
                }
            }
            FwdCap::Unknown | FwdCap::Probing { .. } => {}
        }
    }

    /// Takes the queued writes that may be dispatched now (in order), leaving the
    /// parked ones queued.
    fn take_dispatchable(&mut self) -> Vec<FwdItem> {
        let (ready, parked): (Vec<_>, Vec<_>) = core::mem::take(&mut self.fwd_queue)
            .into_iter()
            .partition(|i| !i.parked);
        self.fwd_queue = parked.into();
        ready
    }

    /// Sends a held write to `leader` as the leader of this replica's current term (the
    /// frame's term, recorded: only a refusal certificate of exactly it re-routes).
    fn send_forward_write(&mut self, leader: NodeId, item: FwdItem) {
        self.fwd_ctx += 1;
        let ctx = self.fwd_ctx;
        let term = self.node.send_forward(leader, ctx, item.enc.clone());
        self.stats.writes_forwarded += 1;
        let charged = item.enc.len();
        self.fwd_inflight.insert(
            ctx,
            FwdWait {
                item,
                to: leader,
                term,
                answer: None,
                charged,
            },
        );
    }

    /// Origin side: the leader answered `ctx` (an answer to nothing outstanding, or
    /// from another replica than the one the attempt went to, is ignored).
    fn forward_answered(&mut self, from: NodeId, ctx: u64, index: u64, data: &[u8]) {
        if let FwdCap::Probing {
            leader,
            term,
            ctx: probe,
            ..
        } = self.fwd_cap
        {
            if probe == ctx && leader == from && data.is_empty() {
                self.fwd_cap = FwdCap::Capable { leader, term };
                return;
            }
        }
        let Some(w) = self.fwd_inflight.get(&ctx) else {
            self.stats.forwards_dropped += 1;
            return;
        };
        if w.to != from || w.answer.is_some() {
            self.stats.forwards_dropped += 1;
            return;
        }
        let sent_term = w.term;
        let outcome = match fwd::decode_reply(data) {
            Ok(fwd::Reply::Refused { term }) if term == sent_term => {
                // Certified by the leader of exactly the term this attempt addressed:
                // never staged, and every later copy of the frame is dropped there.
                // Hand it to the current leader, never back to that `(leader, term)`.
                self.fwd_refused = Some((from, sent_term));
                if let Some(w) = self.fwd_inflight.remove(&ctx) {
                    self.stats.forwards_rerouted += 1;
                    // Still charged its encoded bytes (`charged == enc.len()`).
                    let mut item = w.item;
                    item.parked = true;
                    self.fwd_queue.push_back(item);
                }
                return;
            }
            Ok(fwd::Reply::Outcome(o)) => match o {
                // Never a re-route proof as plain text, and no longer a definite
                // "not applied" either: the outcome is unknown.
                Err(ref e) if fwd::is_refusal(e) => Err(StoreError::UncertainWrite),
                o => o,
            },
            // A certificate of another term, or an undecodable answer, says nothing
            // about this attempt: unknown outcome.
            Ok(fwd::Reply::Refused { .. }) | Err(_) => Err(StoreError::UncertainWrite),
        };
        // The request bytes are no longer needed; the retained answer is charged instead
        // until the waiter resolves — only within the budget.
        let charged = self.fwd_inflight.get(&ctx).map_or(0, |w| w.charged);
        let without = self.fwd_held_bytes.saturating_sub(charged);
        if !retained_reply_fits(without, data.len()) {
            // Retaining it would exceed the budget: release the request, keep nothing,
            // and answer unknown (`504`) — never a retry.
            if let Some(w) = self.fwd_inflight.remove(&ctx) {
                self.fwd_held_bytes = without;
                self.stats.forwards_shed += 1;
                self.responses.push((
                    w.item.id,
                    Response::Proposal(Err(StoreError::UncertainWrite)),
                ));
            }
            return;
        }
        if let Some(w) = self.fwd_inflight.get_mut(&ctx) {
            drop(core::mem::take(&mut w.item.enc));
            w.charged = data.len();
            w.answer = Some((index, outcome));
            self.fwd_held_bytes = without.saturating_add(data.len());
        }
    }

    /// Origin side: answers every forwarded write whose covering index is applied here.
    fn resolve_forwards(&mut self) {
        let applied = self.applied;
        let done: Vec<u64> = self
            .fwd_inflight
            .iter()
            .filter(|(_, w)| w.answer.as_ref().is_some_and(|(i, _)| *i <= applied))
            .map(|(&c, _)| c)
            .collect();
        for ctx in done {
            if let Some(w) = self.fwd_inflight.remove(&ctx) {
                self.fwd_held_bytes = self.fwd_held_bytes.saturating_sub(w.charged);
                if let Some((_, o)) = w.answer {
                    self.responses.push((w.item.id, Response::Proposal(o)));
                }
            }
        }
    }

    /// Leader side: what the record of led terms says about a frame of `term`, creating
    /// the record of `term` when this replica leads it (see the module docs).
    fn admit_forward(&mut self, from: NodeId, term: u64, (ctx, boot): (u64, u64)) -> Admit {
        if self.node.is_leader()
            && self.node.term() == term
            && self.led.as_ref().is_none_or(|l| l.term < term)
        {
            self.led = Some(LedTerm {
                term,
                origins: BTreeMap::new(),
            });
        }
        let Some(led) = self.led.as_mut().filter(|l| l.term == term) else {
            // Not a term this process holds the record of: never staged, never refused.
            return Admit::Drop;
        };
        let boots = led.origins.entry(from).or_default();
        if !boots.contains_key(&boot) && boots.len() >= MAX_ORIGIN_BOOTS {
            return Admit::OverLimit;
        }
        if boots.entry(boot).or_default().accept(ctx) {
            Admit::Fresh
        } else {
            Admit::Drop
        }
    }

    /// Leader side: stages a member's forwarded write under a remote-tagged id (or
    /// acknowledges a capability probe). Each `(origin, boot, ctx)` of a led term is
    /// staged at most once; a frame accepted while no longer leading its term is
    /// refused with a certificate.
    fn serve_forward(&mut self, from: NodeId, term: u64, (ctx, boot): (u64, u64), data: &[u8]) {
        match self.admit_forward(from, term, (ctx, boot)) {
            Admit::Drop => {
                self.stats.forwards_dropped += 1;
                return;
            }
            Admit::OverLimit => {
                if !data.is_empty() {
                    let e = Err(StoreError::Transient(fwd::ORIGIN_LIMIT_MSG));
                    let reply = fwd::encode_reply(&e, MAX_FORWARD_BYTES);
                    self.node.send_forward_resp(from, (ctx, boot), 0, reply);
                }
                return;
            }
            Admit::Fresh => {}
        }
        let leading = self.node.is_leader() && self.node.term() == term;
        if data.is_empty() {
            if leading {
                self.node
                    .send_forward_resp(from, (ctx, boot), 0, Bytes::new());
            }
            return;
        }
        if !leading {
            self.node
                .send_forward_resp(from, (ctx, boot), 0, fwd::refused_reply(term));
            return;
        }
        self.next_remote += 1;
        let id = REMOTE_ID_BIT | self.next_remote;
        self.remote.insert(
            id,
            RemoteReq {
                from,
                ctx,
                boot,
                term,
            },
        );
        match fwd::decode_proposal(data) {
            Ok(p) => {
                self.stats.forwards_served += 1;
                self.submit(id, Request::Propose(p));
            }
            Err(_malformed) => {
                let e = StoreError::Transient(fwd::MALFORMED);
                self.responses.push((id, Response::Proposal(Err(e))));
            }
        }
    }

    /// Leader side: turns every answer to a forwarded write into its `ForwardResp`
    /// (covering the current applied index); local answers stay for the driver. A
    /// "not the leader" (never staged) or "overwritten by another term" (never
    /// committed) answer becomes the refusal certificate of the frame's term.
    fn answer_remote(&mut self) {
        if self.remote.is_empty() {
            return;
        }
        let applied = self.applied;
        let mut local = Vec::with_capacity(self.responses.len());
        for (id, resp) in core::mem::take(&mut self.responses) {
            let Some(r) = self.remote.remove(&id) else {
                local.push((id, resp));
                continue;
            };
            let outcome = match resp {
                Response::Proposal(o) => o,
                _ => Err(StoreError::Transient(fwd::GENERIC_TRANSIENT)),
            };
            let data = match outcome {
                Err(ref e) if fwd::is_refusal(e) => fwd::refused_reply(r.term),
                ref o => fwd::encode_reply(o, MAX_FORWARD_BYTES),
            };
            self.node
                .send_forward_resp(r.from, (r.ctx, r.boot), applied, data);
        }
        self.responses = local;
    }

    /// The leader a forward went to is no longer the leader: a deposed but live one
    /// still answers promptly (often a refusal certificate), but a forward to a crashed
    /// one turns into `504` after two election timeouts instead of the whole proposal
    /// timeout.
    fn expedite_orphaned_forwards(&mut self, leader: NodeId) {
        let grace = self.cfg.node.election_ticks.saturating_mul(2);
        let floor = self.cfg.proposal_timeout_ticks.saturating_sub(grace);
        for w in self.fwd_inflight.values_mut() {
            if w.to != leader && w.answer.is_none() {
                w.item.age = w.item.age.max(floor);
            }
        }
    }

    fn age_forwards(&mut self) {
        let limit = self.cfg.proposal_timeout_ticks;
        let fwd_held_bytes = &mut self.fwd_held_bytes;
        let responses = &mut self.responses;
        self.fwd_queue.retain_mut(|item| {
            if item.age + 1 >= limit {
                *fwd_held_bytes = fwd_held_bytes.saturating_sub(item.enc.len());
                responses.push((item.id, Response::Proposal(Err(NO_LEADER_TIMEOUT))));
                false
            } else {
                item.age += 1;
                true
            }
        });
        let mut expired = Vec::new();
        for (&ctx, w) in &mut self.fwd_inflight {
            w.item.age += 1;
            if w.item.age >= limit {
                expired.push(ctx);
            }
        }
        for ctx in expired {
            if let Some(w) = self.fwd_inflight.remove(&ctx) {
                self.fwd_held_bytes = self.fwd_held_bytes.saturating_sub(w.charged);
                self.stats.proposal_timeouts += 1;
                self.responses.push((
                    w.item.id,
                    Response::Proposal(Err(StoreError::UncertainWrite)),
                ));
            }
        }
        self.fwd_cap = match self.fwd_cap {
            FwdCap::Probing {
                leader, term, age, ..
            } if age + 1 >= FWD_PROBE_TICKS => FwdCap::Incapable {
                leader,
                term,
                age: 0,
            },
            FwdCap::Probing {
                leader,
                term,
                ctx,
                age,
            } => FwdCap::Probing {
                leader,
                term,
                ctx,
                age: age + 1,
            },
            FwdCap::Incapable { age, .. } if age + 1 >= FWD_REPROBE_TICKS => FwdCap::Unknown,
            FwdCap::Incapable { leader, term, age } => FwdCap::Incapable {
                leader,
                term,
                age: age + 1,
            },
            c @ (FwdCap::Unknown | FwdCap::Capable { .. }) => c,
        };
    }

    // ------------------------------------------------------------------ events

    fn handle_event(&mut self, ev: NodeEvent, ckpts: &mut dyn CheckpointStore) {
        match ev {
            NodeEvent::ReadReady { ctx, index } => {
                if let Some(r) = self.reads.get_mut(&ctx) {
                    r.confirmed = Some(index);
                }
            }
            NodeEvent::ReadFailed { ctx } => {
                if self.reads.contains_key(&ctx) {
                    self.stats.read_barriers_failed += 1;
                }
                self.fail_read(
                    ctx,
                    "linearizable read barrier failed (no confirmed leader)",
                );
            }
            NodeEvent::LeaderChanged { leader, .. } => {
                self.expedite_orphaned_forwards(leader);
                if leader != self.node.id() {
                    self.tent = None;
                    self.expiry_in_flight = None;
                    // Events are drained late: a stale "leader unknown" event (e.g. the boot
                    // campaign of a sole voter, leader before `open` returned) never fails
                    // writes queued to the leader this replica is now.
                    if !self.node.is_leader() {
                        self.reroute_waiting();
                        self.maybe_probe();
                    }
                }
                let (done, rest): (Vec<_>, Vec<_>) = core::mem::take(&mut self.transfers)
                    .into_iter()
                    .partition(|&(_, _target, _)| leader != 0 && leader != self.node.id());
                self.transfers = rest;
                for (id, target, _) in done {
                    let r = if leader == target {
                        Ok(leader)
                    } else {
                        Err(StoreError::Transient("leadership moved to another replica"))
                    };
                    self.responses.push((id, Response::Transfer(r)));
                }
            }
            NodeEvent::SnapshotReceived { index, term, data } => {
                if self.async_snapshot_io {
                    self.install_in_flight = Some((index, term));
                    self.snap_install_out = Some(SnapshotInstallTask {
                        index,
                        term,
                        data,
                        cluster_id: self.cfg.node.cluster_id,
                        own_lineage: self.node.lineage_id(),
                        may_adopt_lineage: self.node.may_adopt_lineage(),
                        max_snapshot_raw_bytes: self.cfg.max_snapshot_raw_bytes,
                        max_snapshot_file_bytes: self.cfg.max_snapshot_file_bytes,
                        mvcc_cfg: self.cfg.mvcc,
                        secondary_index: self.cfg.secondary_index.clone(),
                        now_ms: self.now_ms,
                        floor: self.completed_wal_floor(),
                        gate: Arc::clone(&self.gate),
                        owner: self.owner,
                    });
                } else {
                    self.install(index, term, &data, ckpts);
                }
            }
            NodeEvent::Forwarded {
                from,
                term,
                ctx,
                boot,
                data,
            } => self.serve_forward(from, term, (ctx, boot), &data),
            NodeEvent::ForwardAnswered {
                from,
                ctx,
                index,
                data,
            } => self.forward_answered(from, ctx, index, &data),
        }
    }

    fn fail_read(&mut self, ctx: u64, why: &'static str) {
        if let Some(r) = self.reads.remove(&ctx) {
            let e = StoreError::Transient(why);
            let resp = if r.outcome.is_some() {
                Response::Proposal(Err(e))
            } else {
                Response::Read(Err(e))
            };
            self.responses.push((r.id, resp));
        }
    }

    // ------------------------------------------------------------------ apply

    #[allow(clippy::too_many_lines)]
    fn apply_committed(&mut self) {
        const MAX_APPLY_BATCH: usize = 256;
        struct BatchItem {
            index: u64,
            term: u64,
            raw_len: usize,
            kind: EntryKind,
            pending: Option<Pending>,
        }
        struct SingleItem {
            index: u64,
            term: u64,
            raw_len: usize,
            pending: Option<Pending>,
            payload: core::result::Result<HaPayload, crate::codec::CodecError>,
        }
        let mut batch_entries: Vec<CommittedEntry> = Vec::new();
        let mut batch_items: Vec<BatchItem> = Vec::new();

        while self.applied < self.node.commit() && !self.poisoned {
            batch_entries.clear();
            batch_items.clear();
            let mut cursor = self.applied + 1;
            let commit = self.node.commit();
            let mut single: Option<SingleItem> = None;

            while cursor <= commit && batch_entries.len() < MAX_APPLY_BATCH {
                let Some(e) = self.node.committed_entry(cursor) else {
                    break;
                };
                let term = e.term;
                let raw_len = e.len();
                let mut pending = self.proposals.remove(&cursor);
                let cached_kind =
                    pending
                        .as_mut()
                        .filter(|p| p.term == term)
                        .and_then(|p| match &mut p.kind {
                            PendingKind::Write(_, _, cached) => cached.take(),
                            PendingKind::Conf => None,
                        });
                let payload = match cached_kind {
                    Some(kind) => Ok(HaPayload::Store(kind)),
                    None => e.payload(),
                };
                match payload {
                    Ok(HaPayload::Store(kind)) => {
                        let flags =
                            match pending.as_ref().filter(|p| p.term == term).map(|p| &p.kind) {
                                Some(PendingKind::Write(f, _, _)) => *f,
                                _ => TxnReturnFlags {
                                    return_prev: false,
                                    return_current: false,
                                },
                            };
                        if let Some(ce) = to_committed_entry(&kind, flags) {
                            batch_entries.push(ce);
                            batch_items.push(BatchItem {
                                index: cursor,
                                term,
                                raw_len,
                                kind,
                                pending,
                            });
                            cursor += 1;
                            continue;
                        }
                        single = Some(SingleItem {
                            index: cursor,
                            term,
                            raw_len,
                            pending,
                            payload: Ok(HaPayload::Store(kind)),
                        });
                        break;
                    }
                    other => {
                        single = Some(SingleItem {
                            index: cursor,
                            term,
                            raw_len,
                            pending,
                            payload: other,
                        });
                        break;
                    }
                }
            }

            if !batch_entries.is_empty() {
                let outcomes = match self
                    .mvcc
                    .apply_committed_batch(core::mem::take(&mut batch_entries))
                {
                    Ok(o) => o,
                    Err(_diverged) => {
                        for item in batch_items.drain(..) {
                            if let Some(p) = item.pending {
                                self.proposals.insert(item.index, p);
                            }
                        }
                        if let Some(SingleItem {
                            index: idx,
                            pending: Some(p),
                            ..
                        }) = single.take()
                        {
                            self.proposals.insert(idx, p);
                        }
                        self.poison();
                        return;
                    }
                };
                for (item, outcome) in batch_items.drain(..).zip(outcomes) {
                    self.ttls.apply_kind(&item.kind, self.now_ms);
                    let r = outcome_to_proposal_result(outcome);
                    let aligned = match item
                        .pending
                        .as_ref()
                        .filter(|p| p.term == item.term)
                        .map(|p| &p.kind)
                    {
                        Some(PendingKind::Write(_, c, _)) => c.align(r),
                        _ => r,
                    };
                    self.finish_applied_entry(
                        item.index,
                        item.term,
                        item.raw_len,
                        item.pending,
                        Some(Response::Proposal(Ok(aligned))),
                    );
                }
            }

            let Some(SingleItem {
                index,
                term,
                raw_len,
                pending,
                payload,
            }) = single
            else {
                if cursor == self.applied + 1 {
                    break;
                }
                continue;
            };
            let result = match payload {
                Ok(HaPayload::Store(kind)) => {
                    let (flags, checks) =
                        match pending.as_ref().filter(|p| p.term == term).map(|p| &p.kind) {
                            Some(PendingKind::Write(f, c, _)) => (*f, Some(c)),
                            _ => (
                                TxnReturnFlags {
                                    return_prev: false,
                                    return_current: false,
                                },
                                None,
                            ),
                        };
                    match apply_entry(&self.mvcc, &kind, flags) {
                        Ok(Applied::Result(r)) => {
                            self.ttls.apply_kind(&kind, self.now_ms);
                            if let EntryKind::Compact { compacted_rev } = kind {
                                self.compacted_rev = self.compacted_rev.max(compacted_rev);
                            }
                            let r = match checks {
                                Some(c) => c.align(r),
                                None => r,
                            };
                            Some(Response::Proposal(Ok(r)))
                        }
                        Ok(Applied::Noop) => None,
                        Err(_diverged) => {
                            if let Some(p) = pending {
                                self.proposals.insert(index, p);
                            }
                            self.poison();
                            return;
                        }
                    }
                }
                Ok(HaPayload::Conf { change, membership }) => {
                    self.node.apply_conf(change, membership.clone());
                    Some(Response::Conf(Ok(membership)))
                }
                Err(_corrupt) => {
                    if let Some(p) = pending {
                        self.proposals.insert(index, p);
                    }
                    self.poison();
                    return;
                }
            };
            self.finish_applied_entry(index, term, raw_len, pending, result);
        }
        self.expire_tent();
    }

    fn finish_applied_entry(
        &mut self,
        index: u64,
        term: u64,
        raw_len: usize,
        pending: Option<Pending>,
        result: Option<Response>,
    ) {
        self.applied = index;
        if self
            .expiry_in_flight
            .is_some_and(|(idx, t)| index >= idx || term != t)
        {
            self.expiry_in_flight = None;
        }
        self.node.set_applied(index);
        self.since_snapshot += 1;
        self.since_snapshot_bytes = self
            .since_snapshot_bytes
            .saturating_add(u64::try_from(raw_len).unwrap_or(u64::MAX));
        self.stats.applied_entries += 1;
        self.answer_applied(index, term, pending, result);
    }

    fn answer_applied(
        &mut self,
        index: u64,
        term: u64,
        pending: Option<Pending>,
        result: Option<Response>,
    ) {
        if let Some(p) = pending {
            let resp = if p.term == term {
                result.unwrap_or(Response::Proposal(Err(StoreError::UncertainWrite)))
            } else {
                let e = StoreError::Transient(fwd::LEADERSHIP_CHANGED_MSG);
                match p.kind {
                    PendingKind::Write(..) => Response::Proposal(Err(e)),
                    PendingKind::Conf => Response::Conf(Err(e)),
                }
            };
            self.responses.push((p.id, resp));
        }
        let broken: Vec<u64> = self
            .reads
            .iter()
            .filter(|(_, r)| r.need_index == index && r.need_term != term)
            .map(|(&c, _)| c)
            .collect();
        for ctx in broken {
            self.fail_read(ctx, "evaluated against an entry that did not commit");
        }
    }

    fn resolve_reads(&mut self) {
        let applied = self.applied;
        let ready: Vec<u64> = self
            .reads
            .iter()
            .filter(|(_, r)| {
                r.confirmed
                    .is_some_and(|ri| applied >= ri.max(r.need_index))
            })
            .map(|(&c, _)| c)
            .collect();
        let rev = KvStore::current_revision(&self.mvcc);
        for ctx in ready {
            if let Some(r) = self.reads.remove(&ctx) {
                let resp = match r.outcome {
                    Some(o) => Response::Proposal(o),
                    None => Response::Read(Ok(rev)),
                };
                self.responses.push((r.id, resp));
            }
        }
    }

    fn read_barrier(&mut self, id: ReqId, outcome: Option<ProposalOutcome>, need: (u64, u64)) {
        self.next_ctx += 1;
        let ctx = self.next_ctx;
        self.reads.insert(
            ctx,
            ReadWait {
                id,
                need_index: need.0,
                need_term: need.1,
                confirmed: None,
                outcome,
                age: 0,
            },
        );
        self.node.read_index(ctx);
    }

    // ------------------------------------------------------------------ leader staging

    fn take_tent(&mut self) -> Tent {
        let term = self.node.term();
        let snap = self.mvcc.snapshot();
        match self.tent.take() {
            Some(mut t) if t.term == term => {
                t.t.snap = snap;
                t
            }
            _ => {
                let rev = snap.revision().get();
                let floor = self.compacted_rev.get();
                let live = KvStore::compacted_revision(&self.mvcc).get().max(floor);
                Tent {
                    t: Tentative {
                        snap,
                        overlay: BTreeMap::new(),
                        rev,
                        floor,
                        live_floor: live,
                        next_index: 0,
                        dirty: false,
                    },
                    term,
                    last_index: 0,
                    key_index: BTreeMap::new(),
                    by_index: VecDeque::new(),
                }
            }
        }
    }

    fn expire_tent(&mut self) {
        let applied = self.applied;
        let Some(tent) = self.tent.as_mut() else {
            return;
        };
        while tent.by_index.front().is_some_and(|(i, _)| *i <= applied) {
            let Some((i, keys)) = tent.by_index.pop_front() else {
                break;
            };
            for k in keys {
                if tent.key_index.get(&k) == Some(&i) {
                    tent.key_index.remove(&k);
                    tent.t.overlay.remove(&k);
                }
            }
        }
    }

    /// Answers a non-mutating outcome linearizably (see the module docs).
    fn early(&mut self, id: ReqId, tent: &Tent, outcome: ProposalOutcome) {
        let dep = if tent.last_index > self.applied {
            (tent.last_index, tent.term)
        } else {
            (0, 0)
        };
        self.read_barrier(id, Some(outcome), dep);
    }

    fn stage(&mut self, id: ReqId, p: &Proposal) {
        let mut tent = self.take_tent();
        let planned = match p {
            Proposal::Txn(req) => plan_txn(&tent.t, req),
            Proposal::Batch(req) => plan_batch_req(&tent.t, req),
            Proposal::Compact(rev) => plan_compact(&tent.t, *rev),
        };
        match planned {
            Plan::Final(o) => self.responses.push((id, Response::Proposal(o))),
            Plan::Read(o) => self.early(id, &tent, o),
            Plan::Write {
                kind,
                rev,
                changes,
                floor,
                flags,
            } => {
                let checks = CheckSlots::of(p);
                self.append_write(id, &mut tent, kind, rev, changes, floor, (flags, checks));
            }
        }
        self.tent = Some(tent);
    }

    /// Leader-driven, bounded, replicated TTL expiry sweep.
    ///
    /// Only the confirmed Raft leader proposes expiry deletions (at most
    /// [`MAX_TTL_EXPIRE_BATCH`] keys per Raft entry, and at most one expiry
    /// batch in flight at a time); followers never sweep and only apply the
    /// replicated delete entries so state machines never diverge.
    fn maybe_expire_ttls(&mut self) {
        if !self.leader_ready() {
            return;
        }
        if let Some((idx, term)) = self.expiry_in_flight {
            if term == self.node.term() && self.applied < idx {
                return;
            }
            self.expiry_in_flight = None;
        }
        if !self.ttls.has_due(self.now_ms) {
            return;
        }
        let due = self.ttls.collect_due(self.now_ms, MAX_TTL_EXPIRE_BATCH);
        if due.is_empty() {
            return;
        }
        let mut tent = self.take_tent();
        // Expiry batches stay small (<= 256 KiB of keys) whatever the entry limit.
        let max_bytes = (self.cfg.max_entry_bytes / 2).clamp(1024, 256 << 10);
        let mut keys = Vec::with_capacity(due.len());
        let mut approx_bytes = 64usize;
        for (key, mod_rev) in due {
            let live = tent
                .t
                .get(key.as_ref())
                .is_some_and(|e| e.mod_rev == mod_rev);
            if !live {
                continue;
            }
            let cost = key.len().saturating_add(16);
            if !keys.is_empty() && approx_bytes.saturating_add(cost) > max_bytes {
                break;
            }
            approx_bytes = approx_bytes.saturating_add(cost);
            keys.push(key);
        }
        if keys.is_empty() {
            self.tent = Some(tent);
            return;
        }
        let Some(rev) = tent.t.next_rev() else {
            self.tent = Some(tent);
            return;
        };
        let kind = if keys.len() == 1 {
            let Some(key) = keys.first().cloned() else {
                self.tent = Some(tent);
                return;
            };
            EntryKind::Delete {
                key,
                mod_rev: Revision(rev),
            }
        } else {
            EntryKind::Batch {
                rev: Revision(rev),
                ops: keys
                    .iter()
                    .map(|k| BatchMutation::Delete { key: k.clone() })
                    .collect(),
            }
        };
        let (term, index) = self.node.next_entry_pos();
        let Ok(entry) = HaEntry::store(term, index, kind) else {
            self.tent = Some(tent);
            return;
        };
        if entry.len() > self.cfg.max_entry_bytes || self.node.append(entry).is_err() {
            self.tent = Some(tent);
            return;
        }
        tent.t.rev = rev;
        tent.last_index = index;
        for k in &keys {
            tent.key_index.insert(k.clone(), index);
            tent.t.overlay.insert(k.clone(), None);
        }
        tent.by_index.push_back((index, keys));
        self.expiry_in_flight = Some((index, term));
        self.tent = Some(tent);
    }

    #[allow(clippy::too_many_arguments)]
    fn append_write(
        &mut self,
        id: ReqId,
        tent: &mut Tent,
        kind: EntryKind,
        rev: Option<u64>,
        changes: Vec<(Bytes, Option<rk_store_api::KvEntry>)>,
        floor: Option<u64>,
        (flags, checks): (TxnReturnFlags, CheckSlots),
    ) {
        let (term, index) = self.node.next_entry_pos();
        let entry = match HaEntry::store_ref(term, index, &kind) {
            Ok(e) if e.len() <= self.cfg.max_entry_bytes => e,
            _ => {
                self.responses
                    .push((id, Response::Proposal(Err(TOO_LARGE))));
                return;
            }
        };
        if entry.len() > LEGACY_WAL_ENTRY_BYTES && !self.wal_v3_missing.is_empty() {
            self.responses
                .push((id, Response::Proposal(Err(NEEDS_WAL_V3))));
            return;
        }
        if let Err(why) = self.node.append(entry) {
            self.responses
                .push((id, Response::Proposal(Err(StoreError::Transient(why)))));
            return;
        }
        if let Some(r) = rev {
            tent.t.rev = r;
        }
        if let Some(f) = floor {
            tent.t.floor = f;
            tent.t.live_floor = tent.t.live_floor.max(f);
        }
        tent.last_index = index;
        let mut keys = Vec::with_capacity(changes.len());
        for (k, v) in changes {
            tent.key_index.insert(k.clone(), index);
            tent.t.overlay.insert(k.clone(), v);
            keys.push(k);
        }
        tent.by_index.push_back((index, keys));
        self.proposals.insert(
            index,
            Pending {
                id,
                term,
                kind: PendingKind::Write(flags, checks, Some(kind)),
                age: 0,
            },
        );
    }

    fn propose_conf(&mut self, id: ReqId, change: ConfChange, force: bool) {
        let refuse = |r: &mut Self, why: &'static str| {
            r.responses
                .push((id, Response::Conf(Err(StoreError::Transient(why)))));
        };
        if self.node.conf_change_pending() {
            return refuse(self, "a membership change is already in progress");
        }
        let next = match self.node.membership().apply(change) {
            Ok(n) => n,
            Err(why) => return refuse(self, why),
        };
        match change {
            ConfChange::PromoteLearner(n) => {
                let matched = self.node.match_index(n).unwrap_or(0);
                if matched == 0 || !self.node.reachable(n) {
                    return refuse(
                        self,
                        "learner has not acknowledged replication (unreachable)",
                    );
                }
                if self.node.commit().saturating_sub(matched) > self.cfg.promote_max_lag {
                    return refuse(self, "learner is not caught up");
                }
            }
            ConfChange::RemoveMember(n) => {
                if n == self.node.id() {
                    return refuse(self, "transfer leadership before removing the leader");
                }
                let healthy = next
                    .voters()
                    .iter()
                    .filter(|&&v| self.node.recently_active(v))
                    .count();
                if !force && healthy < next.quorum() {
                    return refuse(self, "removal would leave no healthy quorum (use force)");
                }
            }
            ConfChange::AddLearner(_) => {}
        }
        let (term, index) = self.node.next_entry_pos();
        if let Err(why) = self.node.append(HaEntry::conf(term, index, change, &next)) {
            return refuse(self, why);
        }
        self.proposals.insert(
            index,
            Pending {
                id,
                term,
                kind: PendingKind::Conf,
                age: 0,
            },
        );
    }

    // ------------------------------------------------------------------ snapshots

    /// WAL floor a snapshot at `index` permits: the longest prefix of completed jobs
    /// that only wrote entries `<= index`, and never below the newest snapshot's floor
    /// (after a reopen `jobs` restarts with one synthetic span: a newer snapshot must not
    /// publish floor `0` over a WAL whose prefix was already recycled).
    fn floor_for(&self, index: u64) -> u64 {
        self.jobs_floor(index).max(self.min_wal_floor)
    }

    /// A completed job whose entries are all `<= index` is superseded by the snapshot —
    /// including the newest one (after a restart: the synthetic span covering the whole
    /// recovered WAL, which a snapshot at its last index must release or a full ring
    /// wedges forever). Its hard-state record is not needed: `(term, vote)` live in the
    /// sidecar, and the commit hint is clamped to the snapshot on replay.
    fn jobs_floor(&self, index: u64) -> u64 {
        wal_spans_floor(&self.jobs, index)
    }

    /// The whole completed WAL (a reset snapshot's floor: replay ignores every record
    /// before its marker).
    fn completed_wal_floor(&self) -> u64 {
        self.jobs
            .back()
            .map_or(0, |j| j.wal_last)
            .max(self.min_wal_floor)
    }

    fn maybe_snapshot(&mut self, ckpts: &mut dyn CheckpointStore) -> Option<SnapshotTask> {
        if self.snap_in_flight || self.install_in_flight.is_some() {
            return None;
        }
        let every = self.cfg.checkpoint_every_entries;
        let every_bytes = self.cfg.checkpoint_every_bytes;
        // A full ring never re-encodes an index whose attempt failed deterministically.
        let ring_due = self.ring_full_snapshot
            && (self.explicit_snapshot || self.applied > self.snap_failed_at);
        let due = self.force_snapshot
            || ring_due
            || self.pending_retry_snapshot
            || (every > 0 && self.since_snapshot >= every)
            || (every_bytes > 0 && self.since_snapshot_bytes >= every_bytes);
        let newest = self.latest.map_or(0, |b| b.index);
        if !due {
            return None;
        }
        if self.snap_retry_wait > 0 && !self.explicit_snapshot {
            // A transient failure backs automatic retries off (the request stays pending
            // and runs once the backoff expired, even on an idle cluster).
            return None;
        }
        let floor_refresh = ring_due
            && self.applied > 0
            && self.applied == newest
            && self.floor_for(self.applied) > self.min_wal_floor
            && !self.node.reset_outstanding();
        if floor_refresh {
            self.refresh_snapshot_floor(newest, ckpts);
            return None;
        }
        if self.applied == 0 || self.applied <= newest {
            // Nothing new to cover: a forced request is already satisfied — unless a peer
            // needs a snapshot and the newest is no send source (over the publication
            // cap): then re-encode it, once, for transfer only.
            let resend = self.transfer_wanted
                && self.applied > 0
                && self.applied == newest
                && self
                    .node
                    .snapshot_source_meta()
                    .is_none_or(|s| s.index < newest);
            self.clear_snapshot_triggers();
            return if resend { self.transfer_task() } else { None };
        }
        // A background snapshot is never `requires_reset` (a reset barrier queued when it
        // completes could discard entries acknowledged while it was built). It covers the
        // durable log only (`applied <= persisted`) — except to free a full ring, which
        // nothing else can (the stuck job holds the entries `persisted` waits for), and
        // then only while no overwrite at or below it, nor a reset marker, is outstanding:
        // every WAL record above it is then either the current history (in-flight jobs)
        // or a superseded run below its replay floor. `min_replay_lsn` is the WAL record where the run
        // holding `applied` starts: replay skips every earlier entry, so a
        // `TruncateToPrefix` that drops a durable overwrite never re-attaches the
        // pre-overwrite suffix to the snapshot.
        // (An overwrite above `applied` is harmless: losing it replays an older history
        // that agrees with the snapshot up to its index.)
        let ahead = self.applied > self.node.persisted();
        let conflict = self.node.reset_outstanding()
            || self
                .node
                .stale_suffix_from()
                .is_some_and(|from| from <= self.applied);
        if ahead && (!self.ring_full || conflict) {
            if self.ring_full && conflict {
                // A committed overwrite above `persisted` is stuck behind the full ring
                // (and an ordinary snapshot would intersect it): break the deadlock with a
                // synchronous, fenced reset snapshot.
                self.fenced_reset_snapshot(ckpts);
            }
            return None;
        }
        let term = self.node.log().term(self.applied)?;
        let min_replay_lsn = self
            .runs
            .min_replay_lsn(self.applied)
            .max(self.min_replay_lsn);
        self.min_replay_lsn = min_replay_lsn;
        self.clear_snapshot_triggers();
        self.since_snapshot = 0;
        self.since_snapshot_bytes = 0;
        self.snap_in_flight = true;
        self.snap_task_at = self.applied;
        let keep_n = self.cfg.retain_snapshots.saturating_sub(1);
        let keep: Vec<u64> = self.retained.keys().rev().take(keep_n).copied().collect();
        Some(SnapshotTask {
            meta: HaSnapMeta {
                cluster_id: self.cfg.node.cluster_id,
                index: self.applied,
                term,
                wal_floor: self.floor_for(self.applied),
                membership: self.node.membership_at(self.applied),
                requires_reset: false,
                min_replay_lsn,
                authoritative_membership: true,
                lineage_id: self.node.lineage_id(),
            },
            current_rev: KvStore::current_revision(&self.mvcc),
            compacted_rev: self.compacted_rev,
            snapshot: self.mvcc.snapshot(),
            ttls: self.ttls.snapshot_ttls(),
            level: self.cfg.zstd_level,
            keep,
            gate: Arc::clone(&self.gate),
            limits: self.snapshot_limits(),
            owner: self.owner,
            transfer_only: false,
        })
    }

    /// A full ring at `applied == newest` whose completed jobs now prove a higher WAL
    /// floor: re-seals the newest *local* snapshot file — header and payload CRC verified,
    /// payload reused, never re-encoded under today's publication cap — with that floor
    /// ([`rewrite_local_meta`]) and publishes it durably, then hands the floor to the
    /// writer. A replica that legally recovered a snapshot above the cap therefore raises
    /// its floor and unwedges instead of latching a deterministic encode failure.
    ///
    /// Its reset marker is durable (`!reset_outstanding()`), so the reseal is never
    /// `requires_reset`; its replay floor is the start of the run holding `index`
    /// exactly as for an ordinary snapshot at `index`.
    fn refresh_snapshot_floor(&mut self, index: u64, ckpts: &mut dyn CheckpointStore) {
        self.clear_snapshot_triggers();
        if ckpts.bound_owner() != self.owner {
            return;
        }
        let floor = self.floor_for(index);
        let min_replay_lsn = self.runs.min_replay_lsn(index).max(self.min_replay_lsn);
        let limit = self
            .cfg
            .max_snapshot_file_bytes
            .max(MAX_RECOVERY_SNAPSHOT_BYTES);
        let bytes = match ckpts.read(index, limit) {
            Ok(b) => b,
            Err(e) => {
                self.snapshot_failed(&io_err("read snapshot for a WAL floor refresh", e), index);
                return;
            }
        };
        let cluster = self.cfg.node.cluster_id;
        let resealed = decode_snapshot_meta(&bytes)
            .ok()
            .filter(|(m, _, _)| {
                m.index == index && m.cluster_id == cluster && m.authoritative_membership
            })
            .and_then(|_| rewrite_local_meta(&bytes, floor, false, min_replay_lsn).ok());
        let Some(resealed) = resealed else {
            let e = err(
                ErrorKind::CheckpointCorrupt,
                "snapshot refused by a floor refresh",
            );
            self.snapshot_failed(&e, index);
            return;
        };
        if let Err(e) = ckpts.publish(index, &resealed) {
            // Atomic rename: the old or the resealed file is on disk, both valid.
            self.snapshot_failed(&io_err("publish snapshot WAL floor refresh", e), index);
            return;
        }
        self.snapshot_succeeded();
        self.min_replay_lsn = min_replay_lsn;
        self.retained.insert(index, floor);
        self.release_to_newest();
    }

    /// Every pending snapshot trigger is consumed (a task was issued for it, or nothing is
    /// left to cover). The periodic count is reset by the callers that cover `applied`.
    fn clear_snapshot_triggers(&mut self) {
        self.force_snapshot = false;
        self.explicit_snapshot = false;
        self.transfer_wanted = false;
        self.ring_full_snapshot = false;
        self.pending_retry_snapshot = false;
    }

    /// Re-encodes the state at `applied` (== the newest snapshot's index, which is no send
    /// source) with the current compression and publication cap, as a send source only:
    /// nothing is published, so the recovery snapshot, its reset requirement and the WAL
    /// floor stay untouched. A re-encode that still exceeds the cap fails
    /// deterministically and is not retried until something new is applied.
    fn transfer_task(&mut self) -> Option<SnapshotTask> {
        let index = self.applied;
        let term = self.node.log().term(index)?;
        self.snap_in_flight = true;
        self.snap_task_at = index;
        Some(SnapshotTask {
            meta: HaSnapMeta {
                cluster_id: self.cfg.node.cluster_id,
                index,
                term,
                // Never read: a receiver re-seals the snapshot with its own WAL floor.
                wal_floor: 0,
                membership: self.node.membership_at(index),
                requires_reset: false,
                min_replay_lsn: 0,
                authoritative_membership: true,
                lineage_id: self.node.lineage_id(),
            },
            current_rev: KvStore::current_revision(&self.mvcc),
            compacted_rev: self.compacted_rev,
            snapshot: self.mvcc.snapshot(),
            ttls: self.ttls.snapshot_ttls(),
            level: self.cfg.zstd_level,
            keep: Vec::new(),
            gate: Arc::clone(&self.gate),
            limits: self.snapshot_limits(),
            owner: self.owner,
            transfer_only: true,
        })
    }

    /// The ring is full and a committed leader overwrite above `persisted` is stuck behind
    /// it (the old suffix fills the ring), so no background snapshot may cover `applied`.
    /// Publishes, synchronously, a `requires_reset` snapshot at `applied` with the whole
    /// completed WAL as its floor and rebases the log behind its reset marker — exactly
    /// the path of [`Self::install`]: every reply waiting on a job cut before the marker
    /// (and so every acknowledgement above the snapshot) waits for the marker job, the
    /// writer drops the superseded pre-reset jobs ahead of it, and the released floor
    /// frees the ring for it. Nothing can be acknowledged between publish and rebase (no
    /// background build), so no acknowledged entry depends on records the marker voids:
    /// every acknowledged entry is `<= persisted < applied` and covered by the snapshot.
    fn fenced_reset_snapshot(&mut self, ckpts: &mut dyn CheckpointStore) {
        let index = self.applied;
        if self.node.is_leader()
            || self.node.installing_snapshot()
            || (index <= self.snap_failed_at && !self.explicit_snapshot)
            || ckpts.bound_owner() != self.owner
        {
            return;
        }
        let Some(term) = self.node.log().term(index) else {
            return;
        };
        self.explicit_snapshot = false;
        let floor = self.completed_wal_floor();
        let meta = HaSnapMeta {
            cluster_id: self.cfg.node.cluster_id,
            index,
            term,
            wal_floor: floor,
            membership: self.node.membership_at(index),
            requires_reset: true,
            min_replay_lsn: 0,
            authoritative_membership: true,
            lineage_id: self.node.lineage_id(),
        };
        let snap_ttls = self.ttls.snapshot_ttls();
        let built = encode_bounded_with_ttls(
            &meta,
            KvStore::current_revision(&self.mvcc),
            self.compacted_rev,
            &self.mvcc.snapshot(),
            snap_ttls.as_deref(),
            self.cfg.zstd_level,
            self.snapshot_limits(),
        );
        let blob = match built {
            Ok(b) => b,
            Err(e) => {
                self.snapshot_failed(&e, index);
                return;
            }
        };
        let snap_info =
            SnapshotInfo::from_local(&meta, u64::try_from(blob.bytes.len()).unwrap_or(u64::MAX));
        match publish_blob(ckpts, &self.gate, &blob, &[]) {
            Ok(Some(())) => {}
            Ok(None) => return,
            Err(e) => {
                // Transient (e.g. `ENOSPC` before the rename): retried after a bounded
                // backoff, never latched at this index (the follower would stay wedged).
                self.snapshot_failed(&e, index);
                if e.io().is_some_and(is_ambiguous_publish) {
                    // Recovery may pick it while its reset marker is never written.
                    self.poison();
                }
                return;
            }
        }
        drop(blob);
        self.clear_snapshot_triggers();
        self.since_snapshot = 0;
        self.since_snapshot_bytes = 0;
        self.snapshot_succeeded();
        self.stats.snapshots_published += 1;
        self.retained.clear();
        self.retained.insert(index, floor);
        // Floor first (handed to the writer ahead of the marker job), then the rebase.
        self.release_floor(floor);
        self.node.rebase_on_snapshot(index, term);
        self.runs.prune(index);
        self.adopt_send_source(snap_info);
    }

    /// Publication limits: never a snapshot recovery would refuse to read, nor one this
    /// replica's receiver cap (and so a like-configured peer) would refuse to accept.
    #[must_use]
    pub fn snapshot_limits(&self) -> SnapshotLimits {
        SnapshotLimits {
            max_raw: self.cfg.max_snapshot_raw_bytes,
            max_file: self
                .cfg
                .max_snapshot_file_bytes
                .min(self.cfg.node.max_snapshot_bytes),
        }
    }

    fn install(&mut self, index: u64, term: u64, data: &Bytes, ckpts: &mut dyn CheckpointStore) {
        let floor = self.completed_wal_floor();
        let Some(prep) = prepare_snapshot_install(
            index,
            term,
            data,
            self.cfg.node.cluster_id,
            self.node.lineage_id(),
            self.node.may_adopt_lineage(),
            self.cfg.max_snapshot_raw_bytes,
            self.cfg.max_snapshot_file_bytes,
            self.cfg.mvcc,
            self.cfg.secondary_index.clone(),
            self.now_ms,
            floor,
        ) else {
            self.node.reject_snapshot();
            return;
        };
        if ckpts.bound_owner() != self.owner {
            // Recovery would refuse it: never publish it.
            self.node.reject_snapshot();
            return;
        }
        // Durable before acknowledged. Published before the log reset marker is written:
        // `requires_reset` keeps a crash in between from replaying the old suffix.
        match publish_blob(ckpts, &self.gate, &prep.blob, &[]) {
            Ok(Some(())) => {}
            Err(e) if e.io().is_some_and(is_ambiguous_publish) => {
                // The snapshot may be what the next open recovers, and its reset marker
                // would never be written: halt (no ack, no vote, no append) until a
                // restart recovers from whatever the disk holds.
                self.node.reject_snapshot();
                self.poison();
                return;
            }
            _ => {
                self.node.reject_snapshot();
                return;
            }
        }
        drop(prep.blob);
        self.apply_installed(
            index,
            term,
            prep.lineage_id,
            prep.membership,
            prep.mvcc,
            prep.ttls,
            prep.compacted_rev,
            floor,
            prep.info,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_installed(
        &mut self,
        index: u64,
        term: u64,
        lineage_id: u64,
        membership: Membership,
        mvcc: MvccCacher,
        ttls: TtlIndex,
        compacted_rev: Revision,
        floor: u64,
        installed_info: SnapshotInfo,
    ) {
        self.publish_replacement(mvcc);
        self.ttls = ttls;
        self.expiry_in_flight = None;
        self.applied = index;
        self.compacted_rev = compacted_rev;
        self.tent = None;
        self.since_snapshot = 0;
        self.since_snapshot_bytes = 0;
        self.stats.snapshots_installed += 1;
        let covered: Vec<u64> = self.proposals.range(..=index).map(|(&i, _)| i).collect();
        for i in covered {
            if let Some(p) = self.proposals.remove(&i) {
                let resp = match p.kind {
                    PendingKind::Write(..) => Response::Proposal(Err(StoreError::UncertainWrite)),
                    PendingKind::Conf => Response::Conf(Err(StoreError::UncertainWrite)),
                };
                self.responses.push((p.id, resp));
            }
        }
        let dependent: Vec<u64> = self
            .reads
            .iter()
            .filter(|(_, r)| r.need_index > 0)
            .map(|(&c, _)| c)
            .collect();
        for ctx in dependent {
            self.fail_read(ctx, "state replaced by a snapshot");
        }
        self.retained.clear();
        self.retained.insert(index, floor);
        // Hand the floor to the WAL writer now: `advance` returns it ahead of the reset
        // marker's job, so a full ring frees space before the marker needs it.
        self.release_floor(floor);
        let _ = self.node.adopt_lineage(lineage_id);
        debug_assert_eq!(self.node.lineage_id(), lineage_id);
        self.node.install_snapshot(index, term, membership);
        self.adopt_send_source(installed_info);
    }
}

/// Outcome of evaluating one proposal against the tentative state.
enum Plan {
    /// Final now (no state read: e.g. revision space exhausted, invalid input).
    Final(ProposalOutcome),
    /// Read tentative state: answer through a linearizable read barrier.
    Read(ProposalOutcome),
    /// Append this entry.
    Write {
        kind: EntryKind,
        rev: Option<u64>,
        changes: Vec<(Bytes, Option<rk_store_api::KvEntry>)>,
        floor: Option<u64>,
        flags: TxnReturnFlags,
    },
}

fn plan_txn(t: &Tentative, req: &TxnRequest) -> Plan {
    if req.op.is_check() {
        return Plan::Final(Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN)));
    }
    let prev = t.get(&req.key).cloned();
    let holds = match req.expect {
        ExpectRev::Any => true,
        ExpectRev::Absent => prev.is_none(),
        ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
    };
    if !holds {
        return Plan::Read(Ok(ProposalResult::Txn(TxnOutcome::Conflict {
            rev: Revision(t.rev),
            current: prev,
        })));
    }
    if matches!(req.op, WriteOp::Delete) && prev.is_none() {
        return Plan::Read(Err(StoreError::NotFound));
    }
    let Some(rev) = t.next_rev() else {
        return Plan::Final(Err(StoreError::Transient("revision space exhausted")));
    };
    let (kind, cur) = match &req.op {
        WriteOp::Put {
            value,
            ttl_secs,
            rv_offset,
        } => match put_entry(&req.key, value, *ttl_secs, *rv_offset, prev.as_ref(), rev) {
            Ok(p) => {
                let cur = kv_of(&p);
                (EntryKind::Put(p), Some(cur))
            }
            Err(e) => return Plan::Final(Err(e)),
        },
        WriteOp::Delete | WriteOp::Check => (
            EntryKind::Delete {
                key: req.key.clone(),
                mod_rev: Revision(rev),
            },
            None,
        ),
    };
    Plan::Write {
        kind,
        rev: Some(rev),
        changes: vec![(req.key.clone(), cur)],
        floor: None,
        flags: req.return_flags,
    }
}

/// Exactly the single-voter `stage_batch`: the [`BatchTxnRequest::expect_head`] fence
/// and every per-op [`rk_store_api::BatchOp::expect`]
/// is evaluated against the **pre-batch** tentative state before anything is staged (and
/// before the no-op fast path); the first failing one aborts the whole batch with
/// `Conflict { current }` — no entry, no revision bump. A failed precondition *reads*
/// tentative state, so it is answered linearizably ([`Plan::Read`]).
fn plan_batch_req(t: &Tentative, req: &BatchTxnRequest) -> Plan {
    // Whole-store head fence against the leader's tentative head (every entry already
    // proposed, committed or not): a fenced batch is ordered immediately after the
    // snapshot its caller read, or not at all. A mismatch reads tentative state, so it
    // is answered linearizably like any failed precondition.
    if let Err(e) = req.check_head(Revision(t.rev)) {
        return Plan::Read(Err(e));
    }
    for op in &req.ops {
        if let Err(e) = op.expect.check(t.get(&op.key).map(|e| e.mod_rev)) {
            return Plan::Read(Err(e));
        }
    }
    let mutates = req.ops.iter().any(|op| match op.op {
        WriteOp::Put { .. } => true,
        WriteOp::Delete => t.get(&op.key).is_some(),
        WriteOp::Check => false,
    });
    if !mutates {
        let results = req
            .ops
            .iter()
            .map(|_| BatchOpResult {
                mutated: false,
                prev: None,
                current: None,
            })
            .collect();
        return Plan::Read(Ok(ProposalResult::Batch(BatchTxnResponse {
            rev: Revision(t.rev),
            mutated: false,
            results,
        })));
    }
    let Some(rev) = t.next_rev() else {
        return Plan::Final(Err(StoreError::Transient("revision space exhausted")));
    };
    match plan_batch(t, &req.ops, rev) {
        Ok((ops, changes)) => Plan::Write {
            kind: EntryKind::Batch {
                rev: Revision(rev),
                ops,
            },
            rev: Some(rev),
            changes,
            floor: None,
            flags: req.return_flags,
        },
        Err(e) => Plan::Final(Err(e)),
    }
}

fn plan_compact(t: &Tentative, rev: Revision) -> Plan {
    let target = rev.get().min(t.rev);
    if target <= t.floor {
        return Plan::Read(Ok(ProposalResult::Compact(Revision(t.live_floor))));
    }
    Plan::Write {
        kind: EntryKind::Compact {
            compacted_rev: Revision(target),
        },
        rev: None,
        changes: Vec::new(),
        floor: Some(target),
        flags: TxnReturnFlags::default(),
    }
}

#[cfg(test)]
mod snapshot_swap_tests {
    //! A snapshot install's state-machine swap against watchers of the old one (Astra
    //! 6.2 R3 sign-off P1 of `test-etcd-robustness-k8s`).
    #![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

    use std::sync::Mutex;
    use std::task::{Context, Poll, Wake, Waker};

    use rk_store_api::WatchCursor;
    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::checkpoint::MemCheckpointStore;
    use crate::ha::msg::{MsgBody, SnapshotChunk};
    use crate::ha::snapshot::encode_snapshot;

    const CLUSTER: u64 = 0x5_4a90;

    /// Parked on an old watch cursor: `close_watches` wakes it synchronously, on the
    /// replica's thread, at the instant that cursor is closed. It then does what a
    /// stream-wide `ProgressRequest` (or a periodic progress tick) does first — read
    /// the barrier revision from the published state machine — and records it
    /// (`None`: the slot is write-locked, i.e. nothing newer is visible yet).
    struct ProgressProbe {
        slot: MvccSlot,
        barriers: Mutex<Vec<Option<u64>>>,
    }

    impl Wake for ProgressProbe {
        fn wake(self: Arc<Self>) {
            let barrier = match self.slot.try_read() {
                Ok(m) => Some(m.watch_notified_revision().get()),
                Err(std::sync::TryLockError::Poisoned(p)) => {
                    Some(p.into_inner().watch_notified_revision().get())
                }
                Err(std::sync::TryLockError::WouldBlock) => None,
            };
            self.barriers.lock().unwrap().push(barrier);
        }
    }

    fn pump(r: &mut Replica, w: &mut WalWriter<MemStore>, ck: &mut MemCheckpointStore) {
        for _ in 0..16 {
            let ready = r.advance(ck);
            if let Some(f) = ready.wal_floor {
                w.advance_floor(f).unwrap();
            }
            let busy =
                !ready.persist.is_empty() || ready.snapshot.is_some() || !ready.messages.is_empty();
            for job in &ready.persist {
                let done = w.persist(job, ck).unwrap();
                r.on_persisted(done);
            }
            if let Some(t) = ready.snapshot {
                let run = t.run(ck);
                r.on_snapshot_done(run);
            }
            if !busy {
                return;
            }
        }
    }

    /// The old state machine's watch cursors are closed **strictly before** the
    /// replacement is published: at the instant an old cursor is closed, the slot every
    /// reader (progress requests, periodic progress, new watches) goes through still
    /// holds the old state machine, so no reader can see the snapshot revision `S`
    /// while an old cursor is open. Publishing first (the R3 bug) lets a progress
    /// request read `S` while an old watcher drains its still-open empty cursor and
    /// acknowledges `CaughtUp`, queueing a bookmark at `S` before `Unavailable`
    /// (clientv3 then resumes at `S + 1`, skipping the writes the snapshot covers):
    /// this probe then reads `S` and the test fails. Afterwards every old cursor fails
    /// with a retryable `503` (`Unavailable` on the etcd stream), never `CaughtUp`.
    #[test]
    fn snapshot_install_closes_old_watches_before_publishing_the_replacement() {
        let mut cfg = HaConfig::new(CLUSTER, 4, &[1, 2, 3]);
        cfg.node.boot_nonce = 1;
        cfg.max_entry_bytes = 8 << 10;
        let wal = MemStore::new(Geometry {
            segment_len: 64 << 10,
            slots: 4,
        })
        .unwrap();
        let mut ck = MemCheckpointStore::default();
        let (mut r, mut w) = Replica::open(cfg, wal, &mut ck).unwrap();
        pump(&mut r, &mut w, &mut ck);

        // An old watcher, parked (empty queue) with the probe as its waker.
        let slot = r.mvcc_slot();
        let old_barrier = slot.read().unwrap().watch_notified_revision().get();
        let mut old = r
            .mvcc()
            .subscribe(b"/s/", r.mvcc().current_revision())
            .unwrap();
        let probe = Arc::new(ProgressProbe {
            slot: Arc::clone(&slot),
            barriers: Mutex::new(Vec::new()),
        });
        let waker = Waker::from(Arc::clone(&probe));
        assert!(
            old.poll_event(&mut Context::from_waker(&waker))
                .is_pending()
        );
        assert!(!old.is_closed());

        // The leader's snapshot covers writes this member never applied.
        let src = MvccCacher::new();
        for i in 0..5 {
            src.txn_sync(TxnRequest::put(format!("/s/{i}"), "v"))
                .unwrap();
        }
        let meta = HaSnapMeta {
            cluster_id: CLUSTER,
            index: 8,
            term: 2,
            wal_floor: 0,
            membership: Membership::with_voters(&[1, 2, 3]),
            requires_reset: false,
            min_replay_lsn: 0,
            authoritative_membership: false,
            lineage_id: lineage::fresh(CLUSTER, &[1, 2, 3]),
        };
        let bytes = encode_snapshot(
            &meta,
            KvStore::current_revision(&src),
            KvStore::compacted_revision(&src),
            &src.snapshot(),
            1,
        )
        .unwrap()
        .bytes;
        r.step(Message {
            cluster_id: CLUSTER,
            from: 1,
            to: 4,
            term: 2,
            lineage_id: 0,
            body: MsgBody::Snapshot(SnapshotChunk {
                index: 8,
                term: 2,
                total_len: u64::try_from(bytes.len()).unwrap(),
                total_crc: rk_wal::crc32c(&bytes),
                offset: 0,
                data: bytes.clone(),
            }),
        });
        pump(&mut r, &mut w, &mut ck);
        assert_eq!(r.stats().snapshots_installed, 1, "snapshot not installed");
        assert_eq!(r.applied(), 8);

        // The replacement is published, at a revision covering the skipped writes.
        let s = slot.read().unwrap().watch_notified_revision().get();
        assert_eq!(s, KvStore::current_revision(&src).get());
        assert!(
            s > old_barrier,
            "S = {s} must cover writes past {old_barrier}"
        );

        // At the instant the old cursor was closed, no reader could see `S`.
        let barriers = probe.barriers.lock().unwrap().clone();
        assert!(!barriers.is_empty(), "the old cursor was never closed");
        for b in &barriers {
            assert!(
                b.is_none_or(|b| b < s),
                "a progress request saw the snapshot revision {s} while an old watch \
                 cursor was still open (barriers seen at close: {barriers:?})"
            );
        }

        // The old cursor fails closed (retryable 503 -> `Unavailable`), never caught up.
        assert!(old.is_closed());
        assert!(matches!(old.try_next(), Err(StoreError::Transient(_))));
        assert!(matches!(
            old.poll_event(&mut Context::from_waker(&waker)),
            Poll::Ready(Err(StoreError::Transient(_)))
        ));
        // New watches attach to the replacement.
        let fresh = r.mvcc().subscribe(b"/s/", Revision(s)).unwrap();
        assert!(!fresh.is_closed());
    }
}

#[cfg(test)]
mod forward_budget_tests {
    //! The origin's forwarding budget and the cancellation of never-sent forwards
    //! (Astra R1 P1 of `three-node-ha`).
    #![allow(clippy::unwrap_used, clippy::panic, clippy::expect_used)]

    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::checkpoint::MemCheckpointStore;

    fn follower(id: NodeId) -> (Replica, MemCheckpointStore) {
        let mut cfg = HaConfig::new(0x5_4a91, id, &[1, 2, 3]);
        cfg.node.boot_nonce = 7;
        cfg.forward_writes = true;
        // A 64 KiB WAL segment admits entries up to 8 KiB (`Replica::open` refuses
        // the 512 KiB default).
        cfg.max_entry_bytes = 8 << 10;
        let wal = MemStore::new(Geometry {
            segment_len: 64 << 10,
            slots: 4,
        })
        .unwrap();
        let mut ck = MemCheckpointStore::default();
        let (r, _w) = Replica::open(cfg, wal, &mut ck).unwrap();
        (r, ck)
    }

    fn put(i: usize) -> Request {
        Request::Propose(Proposal::Txn(TxnRequest::put(format!("/b/{i}"), "v")))
    }

    fn answers(r: &mut Replica, ck: &mut MemCheckpointStore) -> Vec<(ReqId, Response)> {
        r.advance(ck).responses
    }

    #[test]
    fn budget_bounds_count_and_bytes() {
        assert!(fwd_budget_admits(0, 0, MAX_FWD_PENDING_BYTES));
        assert!(!fwd_budget_admits(0, 1, MAX_FWD_PENDING_BYTES));
        assert!(!fwd_budget_admits(MAX_FWD_PENDING, 0, 1));
        assert!(fwd_budget_admits(MAX_FWD_PENDING - 1, 0, 1));
        assert!(!fwd_budget_admits(0, usize::MAX, 1));
    }

    #[test]
    fn writes_beyond_the_count_budget_are_refused_retryably() {
        let (mut r, mut ck) = follower(2);
        for i in 0..MAX_FWD_PENDING {
            r.submit(i as ReqId + 1, put(i));
        }
        assert_eq!(r.queued_forwards().count(), MAX_FWD_PENDING);
        let held = r.fwd_held_bytes;
        assert!(held > 0);
        r.submit(9_999_999, put(0));
        let out = answers(&mut r, &mut ck);
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(
            out.first().map(|(id, resp)| (*id, resp.clone())),
            Some((9_999_999, Response::Proposal(Err(FWD_BUDGET_FULL))))
        );
        assert_eq!(r.fwd_held_bytes, held);
        assert_eq!(r.stats().forwards_shed, 1);
    }

    #[test]
    fn writes_beyond_the_byte_budget_are_refused_retryably() {
        let (mut r, mut ck) = follower(2);
        r.submit(1, put(1));
        let one = r.fwd_held_bytes;
        // Simulate held bytes right below the cap: the next write does not fit.
        r.fwd_held_bytes = MAX_FWD_PENDING_BYTES - one + 1;
        r.submit(2, put(2));
        let out = answers(&mut r, &mut ck);
        assert!(
            out.iter()
                .any(|(id, resp)| *id == 2 && *resp == Response::Proposal(Err(FWD_BUDGET_FULL))),
            "{out:?}"
        );
        assert_eq!(r.queued_forwards().collect::<Vec<_>>(), vec![1]);
    }

    #[test]
    fn cancelling_a_queued_forward_never_sends_it_and_frees_its_budget() {
        let (mut r, mut ck) = follower(3);
        r.submit(1, put(1));
        r.submit(2, put(2));
        let both = r.fwd_held_bytes;
        assert!(r.cancel_queued_forward(1));
        assert!(!r.cancel_queued_forward(1), "cancelled once");
        assert!(!r.cancel_queued_forward(42), "never queued");
        assert_eq!(r.queued_forwards().collect::<Vec<_>>(), vec![2]);
        assert!(r.fwd_held_bytes < both && r.fwd_held_bytes > 0);
        let out = answers(&mut r, &mut ck);
        assert!(
            out.iter()
                .any(|(id, resp)| *id == 1 && *resp == Response::Proposal(Err(FWD_CANCELLED))),
            "{out:?}"
        );
        assert!(out.iter().all(|(id, _)| *id != 2));
        assert!(r.cancel_queued_forward(2));
        assert_eq!(r.fwd_held_bytes, 0);
    }

    #[test]
    fn a_requeued_write_waits_one_advance_for_the_abandonment_check() {
        let (mut r, mut ck) = follower(2);
        r.submit(1, put(1));
        r.fwd_queue.front_mut().unwrap().parked = true;
        let held = r.fwd_held_bytes;
        // Parked: nothing dispatches it in this advance (`take_dispatchable`).
        assert!(r.take_dispatchable().is_empty());
        assert_eq!(r.queued_forwards().collect::<Vec<_>>(), vec![1]);
        // The driver sees it queued and cancels it before it is ever dispatched.
        assert!(r.cancel_queued_forward(1));
        assert_eq!(r.fwd_held_bytes, 0);
        assert!(held > 0);
        let out = answers(&mut r, &mut ck);
        assert!(
            out.iter()
                .any(|(id, resp)| *id == 1 && *resp == Response::Proposal(Err(FWD_CANCELLED))),
            "{out:?}"
        );
        // An unparked write is dispatchable; `advance` unparks the rest.
        r.submit(2, put(2));
        r.fwd_queue.front_mut().unwrap().parked = true;
        let _ = answers(&mut r, &mut ck);
        assert!(r.fwd_queue.iter().all(|i| !i.parked));
        assert_eq!(r.take_dispatchable().len(), 1);
    }

    #[test]
    fn a_retained_answer_is_charged_until_its_waiter_resolves() {
        let (mut r, _ck) = follower(2);
        r.submit(1, put(1));
        let item = r.fwd_queue.pop_front().unwrap();
        let req_len = item.enc.len();
        assert_eq!(r.fwd_held_bytes, req_len);
        r.fwd_inflight.insert(
            9,
            FwdWait {
                item,
                to: 1,
                term: 0,
                answer: None,
                charged: req_len,
            },
        );
        let reply = fwd::encode_reply(
            &Err(StoreError::Transient(fwd::GENERIC_TRANSIENT)),
            MAX_FORWARD_BYTES,
        );
        // Not yet applied locally (index far ahead): the answer is retained.
        r.forward_answered(1, 9, u64::MAX, &reply);
        assert_eq!(r.fwd_held_bytes, reply.len());
        assert_eq!(r.fwd_inflight.get(&9).map(|w| w.charged), Some(reply.len()));
        assert!(
            r.fwd_inflight
                .get(&9)
                .is_some_and(|w| w.item.enc.is_empty())
        );
        // Resolving the waiter releases the charge.
        r.fwd_inflight
            .get_mut(&9)
            .unwrap()
            .answer
            .as_mut()
            .unwrap()
            .0 = 0;
        r.resolve_forwards();
        assert!(r.fwd_inflight.is_empty());
        assert_eq!(r.fwd_held_bytes, 0);
    }

    #[test]
    fn a_retained_answer_over_the_budget_is_unknown_and_never_retained() {
        let (mut r, mut ck) = follower(2);
        r.submit(1, put(1));
        let item = r.fwd_queue.pop_front().unwrap();
        let req_len = item.enc.len();
        r.fwd_inflight.insert(
            9,
            FwdWait {
                item,
                to: 1,
                term: 0,
                answer: None,
                charged: req_len,
            },
        );
        let reply = fwd::encode_reply(
            &Err(StoreError::Transient(fwd::GENERIC_TRANSIENT)),
            MAX_FORWARD_BYTES,
        );
        // Other held bytes leave less room than the answer needs.
        let others = MAX_FWD_PENDING_BYTES - reply.len() + 1;
        r.fwd_held_bytes = others + req_len;
        r.forward_answered(1, 9, u64::MAX, &reply);
        assert!(r.fwd_inflight.is_empty(), "never retained");
        assert_eq!(r.fwd_held_bytes, others, "request bytes released");
        assert!(r.fwd_held_bytes <= MAX_FWD_PENDING_BYTES);
        let out = answers(&mut r, &mut ck);
        assert!(
            out.iter().any(|(id, resp)| *id == 1
                && *resp == Response::Proposal(Err(StoreError::UncertainWrite))),
            "{out:?}"
        );
        assert!(retained_reply_fits(0, MAX_FWD_PENDING_BYTES));
        assert!(!retained_reply_fits(1, MAX_FWD_PENDING_BYTES));
        assert!(!retained_reply_fits(usize::MAX, 1));
    }

    #[test]
    fn a_learner_or_non_member_never_forwards() {
        let (mut r, mut ck) = follower(4);
        r.submit(1, put(1));
        assert_eq!(r.queued_forwards().count(), 0);
        let out = answers(&mut r, &mut ck);
        assert!(
            out.iter()
                .any(|(id, resp)| *id == 1 && *resp == Response::Proposal(Err(NOT_LEADER))),
            "{out:?}"
        );
    }

    #[test]
    fn the_led_term_record_admits_each_frame_once_and_bounds_incarnations() {
        let (mut r, _ck) = follower(2);
        // Not leading any term: every frame is dropped unanswered.
        assert_eq!(r.admit_forward(1, 0, (1, 1)), Admit::Drop);
        r.led = Some(LedTerm {
            term: 5,
            origins: BTreeMap::new(),
        });
        assert_eq!(r.admit_forward(1, 5, (1, 1)), Admit::Fresh);
        assert_eq!(r.admit_forward(1, 5, (1, 1)), Admit::Drop, "duplicate");
        assert_eq!(r.admit_forward(1, 4, (2, 1)), Admit::Drop, "older term");
        assert_eq!(r.admit_forward(1, 6, (2, 1)), Admit::Drop, "term not led");
        for boot in 2..=MAX_ORIGIN_BOOTS as u64 {
            assert_eq!(r.admit_forward(1, 5, (1, boot)), Admit::Fresh);
        }
        let over = MAX_ORIGIN_BOOTS as u64 + 1;
        assert_eq!(r.admit_forward(1, 5, (1, over)), Admit::OverLimit);
        assert_eq!(
            r.admit_forward(1, 5, (1, over)),
            Admit::OverLimit,
            "never admitted later"
        );
        // The first incarnation is never evicted: its old frame stays a duplicate.
        assert_eq!(r.admit_forward(1, 5, (1, 1)), Admit::Drop);
        // Another origin has its own budget.
        assert_eq!(r.admit_forward(3, 5, (1, over)), Admit::Fresh);
    }
}
