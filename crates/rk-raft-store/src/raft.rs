//! [`RaftCore`]: the synchronous, single-owner, single-voter state machine.
//!
//! Every method runs on the caller's thread and is deterministic given its inputs, so
//! the deterministic-simulation suite drives it directly; [`crate::RaftStore`] runs the
//! very same core on a dedicated writer thread.
//!
//! ## Write round (one group commit)
//! 1. [`RaftCore::stage`] pre-evaluates every proposal **sequentially** against the
//!    tentative state (applied MVCC snapshot + this round's earlier writes, Track 01
//!    §2.1). A failed CAS / `NotFound` / no-op compaction writes nothing and burns no
//!    revision. If no earlier proposal of the round was staged its outcome is final
//!    immediately ([`Slot::early`]); otherwise it depended on not-yet-durable state
//!    and is only released once that state is durable.
//! 2. [`RaftCore::commit_staged`] writes all staged entries in **one** `rk-wal` batch
//!    (consecutive indexes, one durable write per frame).
//! 3. Only after the WAL acknowledged durability are the entries applied to
//!    `rk-mvcc-cacher` (and so published to readers and watchers), each one verified
//!    against the revision / version recorded in its entry.
//! 4. A WAL failure applies **nothing**: a poisoning I/O error fails every proposal
//!    waiting on that commit — staged entries *and* outcomes evaluated against their
//!    tentative state — with `UncertainWrite` (`504`; bytes may be on media and
//!    resurface after restart, never before) and refuses further writes until reopen;
//!    `RingFull` wrote nothing and is returned to the caller, which checkpoints and
//!    re-stages. A round that does not fit even a relieved ring commits its largest
//!    fitting prefix (in order) and continues with the suffix ([`RaftCore::propose`]).
//!
//! ## Checkpoint publication
//! Background jobs ([`CheckpointJob::run`] on another thread) and inline `RingFull`
//! checkpoints publish through the same ordered gate: a per-instance high-water mark of
//! the newest durable checkpoint, checked under exclusive access to the
//! [`CheckpointStore`] right before the write. A job older than an already published
//! checkpoint is dropped ([`CheckpointRun::Superseded`]) and never lands on disk below
//! a WAL floor a newer checkpoint already advanced. The gate is seeded at open from the
//! newest **verified** checkpoint only (a corrupt `.chk` name never raises it). A job
//! publishes only through the [`CheckpointStore`] handle bound to its own core at open
//! ([`CheckpointStore::bind`]); only a published job mints the opaque
//! [`CheckpointDone`] token; [`RaftCore::finish_checkpoint`] accepts tokens of its own
//! instance only and never raises the WAL floor past the token's index.
//!
//! ## Open
//! Load the newest valid checkpoint into a fresh `rk-mvcc-cacher`, open `rk-wal` with
//! the retained-checkpoint floor, replay every durable entry above the checkpoint
//! (contiguous index, non-decreasing term, exact revisions), then start a new term with a
//! durable `Noop`.

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::{Bytes, BytesMut};
use rk_mvcc_cacher::{
    CommittedBatchOp, CommittedEntry, CommittedOutcome, CommittedPut, CountedPage, MAX_KEY_VERSION,
    MvccCacher, MvccConfig, MvccStats, MvccWatch, SecondaryIndexConfig, Snapshot, WatchOptions,
};
use rk_store_api::{
    BatchOp, BatchOpResult, BatchTxnRequest, BatchTxnResponse, ExpectRev, INITIAL_REVISION,
    KvEntry, KvStore, MAX_REVISION, Revision, StoreError, TxnOutcome, TxnRequest, TxnReturnFlags,
    WriteOp,
};
use rk_wal::{
    BatchBuf, BlockStore, ChainBreakPolicy, EngineOptions, RecordRef, RecoveryReport, WalEngine,
    WalErrorKind, WalRecordKind,
};

use crate::checkpoint::{
    CHECKPOINT_HEADER_LEN, Checkpoint, CheckpointMeta, CheckpointStore,
    DEFAULT_MAX_CHECKPOINT_BYTES, encode_checkpoint_stream, load_latest,
};
use crate::codec::{BatchMutation, EntryKind, LogEntry, PutEntry};
use crate::error::{Error, ErrorKind, Result, codec_err, err, io_err, wal_err};
use crate::ttl::{MAX_TTL_EXPIRE_BATCH, TtlIndex, TtlUpdate, into_committed_entry};

/// Store tuning knobs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaftConfig {
    /// `rk-mvcc-cacher` configuration (history ring, watch queues, pins).
    pub mvcc: MvccConfig,
    /// Start a periodic checkpoint once this many entries were applied since the last
    /// one (`0` disables periodic checkpoints; `RingFull` still forces one).
    pub checkpoint_every_entries: u64,
    /// Checkpoints kept on disk (`>= 1`). The WAL never recycles a record that any of
    /// them needs, so a corrupt newest checkpoint falls back to an older one.
    pub retain_checkpoints: usize,
    /// Threaded store: maximum proposals drained into one group commit.
    pub max_batch: usize,
    /// Threaded store: bounded request queue capacity (full queue = `503`).
    pub queue_capacity: usize,
    /// Threaded store: stack size of the writer and checkpoint threads.
    pub thread_stack_bytes: usize,
    /// What `rk-wal` does on a chain break / corrupt segment header at open. The
    /// single-voter default refuses and touches nothing (operator decides);
    /// `TruncateToPrefix` keeps the valid prefix, which after a power cut during a
    /// segment activation holds every acknowledged entry.
    pub chain_break: ChainBreakPolicy,
    /// Largest checkpoint file accepted. A larger checkpoint is never published, and a
    /// larger file on disk is skipped at open **without being read into memory** (a
    /// huge corrupt or sparse file falls back to an older checkpoint instead of OOM).
    pub max_checkpoint_bytes: u64,
    /// Threaded store: pending [`crate::RaftStore::checkpoint`] requests beyond this are
    /// refused with a retryable `503` (no unbounded waiter growth).
    pub max_checkpoint_waiters: usize,
    /// **Strict, non-destructive checkpoint recovery** (default `false`). Normally an
    /// open skips a published checkpoint it cannot read or verify (falling back to an
    /// older one, or to an empty store) and then prunes it. With this set, an open whose
    /// **newest** published checkpoint fails to read (`EIO`, `EACCES`, vanished, …),
    /// exceeds [`Self::max_checkpoint_bytes`] or fails verification — or that finds no
    /// checkpoint at all — fails with [`ErrorKind::CheckpointIo`] **before** anything
    /// is touched: no checkpoint is pruned or unlinked, the WAL is not opened, no
    /// term-start `Noop` is written (Astra 6.2 R4 P1-1). For stores whose state must
    /// come from a checkpoint (a restored data dir, a cold save of one), where silently
    /// starting below it would lose the restored keyspace.
    pub strict_checkpoint_recovery: bool,
    /// With [`Self::strict_checkpoint_recovery`]: the exact checkpoint index the open
    /// must load as the **newest** one (`None`: whichever is newest). A caller that
    /// preflighted checkpoint `N` passes `Some(N)`; if `N` vanished (or a newer one
    /// appeared) since, the open fails before syncing or pruning any checkpoint, opening
    /// the WAL or writing a term-start `Noop` — never falling back to an older checkpoint
    /// that also verifies (Astra 6.2 R5 P1-1).
    pub required_checkpoint_index: Option<u64>,
}

impl Default for RaftConfig {
    fn default() -> Self {
        RaftConfig {
            mvcc: MvccConfig::default(),
            checkpoint_every_entries: 16_384,
            retain_checkpoints: 2,
            max_batch: 256,
            queue_capacity: 4096,
            thread_stack_bytes: 512 * 1024,
            chain_break: ChainBreakPolicy::Refuse,
            max_checkpoint_bytes: DEFAULT_MAX_CHECKPOINT_BYTES,
            max_checkpoint_waiters: 64,
            strict_checkpoint_recovery: false,
            required_checkpoint_index: None,
        }
    }
}

impl RaftConfig {
    /// Pairs this `Copy` [`RaftConfig`] with a shareable [`SecondaryIndexConfig`] for
    /// [`crate::RaftStore::open_with_options`] / [`crate::RaftStore::open_linux_with_options`].
    #[must_use]
    pub fn with_secondary_index(self, secondary_index: SecondaryIndexConfig) -> RaftOpenOptions {
        RaftOpenOptions {
            config: self,
            secondary_index: Some(secondary_index),
        }
    }

    fn validated(self) -> Result<Self> {
        if self.retain_checkpoints == 0
            || self.max_batch == 0
            || self.queue_capacity == 0
            || self.thread_stack_bytes < 64 * 1024
            || self.max_checkpoint_bytes < (CHECKPOINT_HEADER_LEN as u64) + 4
            || self.max_checkpoint_waiters == 0
        {
            return Err(err(ErrorKind::InvalidConfig, "invalid RaftConfig"));
        }
        Ok(self)
    }
}

/// A write proposed to the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Proposal {
    /// Single-key conditional transaction.
    Txn(TxnRequest),
    /// Atomic multi-key batch at one revision.
    Batch(BatchTxnRequest),
    /// Replicated compaction to `min(rev, head)`.
    Compact(Revision),
}

/// The successful result of a [`Proposal`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProposalResult {
    /// Result of [`Proposal::Txn`].
    Txn(TxnOutcome),
    /// Result of [`Proposal::Batch`].
    Batch(BatchTxnResponse),
    /// New compaction floor for [`Proposal::Compact`].
    Compact(Revision),
}

/// Final answer to a proposal.
pub type ProposalOutcome = core::result::Result<ProposalResult, StoreError>;

/// One proposal of a write round and, once known, its outcome.
#[derive(Clone, Debug)]
pub struct Slot {
    /// The proposal.
    pub proposal: Proposal,
    /// `Some` once final. Slots already answered are skipped by [`RaftCore::stage`].
    pub outcome: Option<ProposalOutcome>,
    /// `true` when `outcome` was final at staging time (it read only durable, applied
    /// state) and may be released before the round's WAL write.
    pub early: bool,
}

impl Slot {
    /// An unanswered slot.
    #[must_use]
    pub fn new(proposal: Proposal) -> Self {
        Slot {
            proposal,
            outcome: None,
            early: false,
        }
    }
}

/// Result of [`RaftCore::commit_staged`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Round {
    /// Every slot now holds its outcome.
    Done,
    /// The WAL ring is full: nothing was written or applied, staged slots are still
    /// unanswered. Checkpoint (to raise the WAL floor), then [`RaftCore::stage`] again.
    RingFull,
}

/// What [`RaftCore::open`] found.
#[derive(Clone, Debug)]
pub struct OpenReport {
    /// Index of the checkpoint the state was restored from.
    pub checkpoint_index: Option<u64>,
    /// Published checkpoints skipped as unreadable / corrupt (newest first).
    pub skipped_checkpoints: Vec<u64>,
    /// WAL compaction floor used at open (oldest checkpoint on disk, capped at the
    /// restored one).
    pub wal_floor: u64,
    /// Entries replayed from the WAL.
    pub replayed_entries: u64,
    /// Index of the last replayed entry (or the checkpoint index when none).
    pub last_replayed_index: u64,
    /// The new term started by this open.
    pub term: u64,
    /// What `rk-wal` recovery found.
    pub wal: RecoveryReport,
    /// What the production block store found and chose at open: filesystem, NOCOW
    /// status, the selected sync mode and, when it ran, the full start-up probe.
    /// `Some` only from [`crate::RaftStore::open_linux`] /
    /// [`crate::RaftStore::open_linux_pinned`]; `None` for every other block store.
    pub wal_store: Option<rk_wal::StoreReport>,
}

/// Process-unique [`RaftCore`] instance ids (`0` is never minted).
static NEXT_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// A fresh process-unique instance id (shared with the HA replicas; never `0`).
pub(crate) fn next_instance_id() -> u64 {
    NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed)
}

/// Ordered checkpoint-publication gate shared by one [`RaftCore`] and every job it
/// begins (background or inline).
#[derive(Debug)]
struct PublishGate {
    /// The owning core's instance id, stamped into every [`CheckpointDone`].
    instance_id: u64,
    /// Index of the newest **verified** checkpoint known durable on disk (seeded at open
    /// from the newest checkpoint that decoded and passed its CRC — never from a skipped
    /// file name). Read and raised only while the job holds exclusive (`&mut`) access to
    /// the bound [`CheckpointStore`], so the check and the publish it guards are atomic
    /// with respect to every other job.
    high_water: AtomicU64,
    /// Checkpoint files open could not verify (skipped as corrupt / unreadable, or stale
    /// and never read) **and** failed to remove (sorted). Retention never counts them
    /// toward `retain`: only the just-published checkpoint and older *verified* ones
    /// (verified at open, or published by this core) do. An index leaves the set once a
    /// job of this core durably publishes (replaces) it: the file is then verified, so
    /// a later job's retention keeps it instead of pruning it as unverified.
    unverified: Mutex<Vec<u64>>,
}

impl PublishGate {
    fn new(instance_id: u64, high_water: u64, unverified: Vec<u64>) -> Self {
        PublishGate {
            instance_id,
            high_water: AtomicU64::new(high_water),
            unverified: Mutex::new(unverified),
        }
    }

    fn is_unverified(&self, index: u64) -> bool {
        let set = self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        set.binary_search(&index).is_ok()
    }

    /// `index` was just durably published by a job of this core: no longer unverified.
    fn mark_verified(&self, index: u64) {
        let mut set = self
            .unverified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Ok(at) = set.binary_search(&index) {
            set.remove(at);
        }
    }
}

#[derive(Debug)]
struct CheckpointJobInner {
    meta: CheckpointMeta,
    snapshot: Arc<Snapshot>,
    ttls: Option<Arc<BTreeMap<Bytes, u32>>>,
    gate: Arc<PublishGate>,
    retain: u32,
    max_bytes: u64,
}

/// A pinned, immutable checkpoint to serialize off the writer thread.
#[derive(Debug)]
pub struct CheckpointJob(Box<CheckpointJobInner>);

/// Opaque proof that a checkpoint is durable on disk. Minted **only** by
/// [`CheckpointJob::run`] after the publish succeeded, bound to the [`RaftCore`]
/// instance that began the job; [`RaftCore::finish_checkpoint`] refuses foreign tokens
/// and never raises the WAL floor beyond [`Self::index`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointDone {
    pub(crate) store_instance_id: u64,
    pub(crate) applied_index: u64,
    pub(crate) floor: u64,
    pub(crate) bytes: u64,
    pub(crate) pruned: u32,
}

impl CheckpointDone {
    /// Applied index the checkpoint covers.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.applied_index
    }

    /// Safe WAL compaction floor: the oldest checkpoint still retained (`<= index`).
    #[must_use]
    pub fn floor(&self) -> u64 {
        self.floor
    }

    /// Encoded size in bytes.
    #[must_use]
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Older checkpoints removed.
    #[must_use]
    pub fn pruned(&self) -> u32 {
        self.pruned
    }
}

/// Open options pairing a [`RaftConfig`] with an optional `rk-meta-soa` secondary label
/// index (keeping [`RaftConfig`] `Copy + Eq`).
#[derive(Clone, Debug, Default)]
pub struct RaftOpenOptions {
    /// Core store tuning knobs.
    pub config: RaftConfig,
    /// Optional secondary label index maintained atomically with every commit and restored
    /// from checkpoints on open.
    pub secondary_index: Option<SecondaryIndexConfig>,
}

impl From<RaftConfig> for RaftOpenOptions {
    fn from(config: RaftConfig) -> Self {
        Self {
            config,
            secondary_index: None,
        }
    }
}

/// Result of [`CheckpointJob::run`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointRun {
    /// The checkpoint is durable; hand the token to [`RaftCore::finish_checkpoint`].
    Published(CheckpointDone),
    /// A newer checkpoint (this index) was already published: nothing was written or
    /// pruned. The newer checkpoint covers everything this job would have.
    Superseded(u64),
}

// +24 B: the F-075 history budget (`MvccConfig` min age + hard caps); read once per open.
// +24 B: the F-106 retained-snapshot / watch-buffer / WatchList-cursor budgets (3 x usize).
const _: () = assert!(core::mem::size_of::<RaftConfig>() <= 176);
const _: () = assert!(core::mem::size_of::<CheckpointDone>() <= 40);
const _: () = assert!(core::mem::size_of::<CheckpointRun>() <= 48);
const _: () = assert!(core::mem::size_of::<CheckpointJob>() <= 64);
const _: () = assert!(core::mem::size_of::<Slot>() <= 384);

impl CheckpointJob {
    /// Applied index this job covers.
    #[must_use]
    pub fn index(&self) -> u64 {
        self.0.meta.applied_index
    }

    /// Serializes the pinned snapshot, publishes it atomically and durably, then prunes
    /// older checkpoints down to `retain`. Runs on any thread; touches no store state,
    /// so writers never stall on it.
    ///
    /// **Retention never prunes what it acknowledges:** the checkpoint at
    /// [`Self::index`] is always kept, together with at most `retain - 1` *verified*
    /// checkpoints strictly older than it; only entries strictly below [`Self::index`]
    /// are ever removed. A file named **above** it is never valid (a valid newer one
    /// would have made this job [`CheckpointRun::Superseded`]) — e.g. a corrupt `.chk`
    /// whose removal failed at open — so it is neither counted toward `retain` nor
    /// touched, and can never push the just-published checkpoint out of the window.
    ///
    /// **Ordered:** right before the write, under the exclusive `store` borrow, a job
    /// older than the newest checkpoint its core already published returns
    /// [`CheckpointRun::Superseded`] and touches nothing — an older background job can
    /// never land behind a newer inline checkpoint that already advanced the WAL floor.
    ///
    /// **Bound:** `store` must be the handle its core was opened with
    /// ([`CheckpointStore::bind`]); any other handle is refused with
    /// [`ErrorKind::ForeignCheckpoint`] before anything is written, so a job can never
    /// publish into another core's directory and mint a token its own core accepts.
    pub fn run(self, store: &mut dyn CheckpointStore) -> Result<CheckpointRun> {
        let inner = self.0;
        if store.bound_owner() != inner.gate.instance_id {
            return Err(err(
                ErrorKind::ForeignCheckpoint,
                "checkpoint job run against a store its core is not bound to",
            ));
        }
        let index = inner.meta.applied_index;
        let newest = inner.gate.high_water.load(Ordering::Acquire);
        if index < newest {
            return Ok(CheckpointRun::Superseded(newest));
        }
        // Re-check right before the write (still under the exclusive store borrow).
        let newest = inner.gate.high_water.load(Ordering::Acquire);
        if index < newest {
            return Ok(CheckpointRun::Superseded(newest));
        }
        // Stream directly to the checkpoint store's temp file (256 KiB BufWriter +
        // incremental CRC32C) without building a giant doubling Vec<u8> in RAM.
        let bytes = store
            .publish_stream(index, &mut |w| {
                encode_checkpoint_stream(
                    &inner.meta,
                    &inner.snapshot,
                    inner.ttls.as_deref(),
                    inner.max_bytes,
                    w,
                )
            })
            .map_err(|e| io_err("publish checkpoint", e))?;
        inner.gate.high_water.fetch_max(index, Ordering::AcqRel);
        // A corrupt file open could not remove at `index` was just replaced by this
        // valid checkpoint: retention of later jobs must count (and keep) it.
        inner.gate.mark_verified(index);
        let mut all = store.list().map_err(|e| io_err("list checkpoints", e))?;
        all.sort_unstable_by(|a, b| b.cmp(a));
        all.dedup();
        let keep = usize::try_from(inner.retain.max(1)).unwrap_or(usize::MAX);
        // `index` itself is always retained and counts as the first kept checkpoint.
        let mut kept = 1usize;
        let mut floor = index;
        let mut pruned = 0u32;
        // Strictly older entries only (`all` is descending): `index` and anything named
        // above it are never counted toward `retain` nor removed.
        for &old in all.iter().filter(|&&i| i < index) {
            if kept < keep && !inner.gate.is_unverified(old) {
                kept += 1;
                floor = floor.min(old);
                continue;
            }
            // A checkpoint that refuses removal stays on disk, so the floor must keep
            // covering it (floor invariant, see `checkpoint`).
            if store.remove(old).is_ok() {
                pruned = pruned.saturating_add(1);
            } else {
                floor = floor.min(old);
            }
        }
        Ok(CheckpointRun::Published(CheckpointDone {
            store_instance_id: inner.gate.instance_id,
            applied_index: index,
            floor: floor.min(index),
            bytes,
            pruned,
        }))
    }
}

/// Read-only view of the applied state machine: reads, snapshots, watches and stats.
///
/// Deliberately exposes **no** mutating method (`txn_sync`, `batch_txn_sync`,
/// `compact_sync`, …): every mutation must go through a durable WAL record, so no
/// caller of [`RaftCore::mvcc`] / [`crate::RaftStore::mvcc`] can bypass the log.
#[derive(Clone, Copy, Debug)]
pub struct ReadOnlyMvcc<'a>(&'a MvccCacher);

impl<'a> ReadOnlyMvcc<'a> {
    pub(crate) fn new(mvcc: &'a MvccCacher) -> Self {
        ReadOnlyMvcc(mvcc)
    }

    /// Head revision.
    #[must_use]
    pub fn current_revision(&self) -> Revision {
        KvStore::current_revision(self.0)
    }

    /// Live compaction floor (explicit compactions and the restore floor).
    #[must_use]
    pub fn compacted_revision(&self) -> Revision {
        KvStore::compacted_revision(self.0)
    }

    /// The latest published snapshot.
    #[must_use]
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.0.snapshot()
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> MvccStats {
        self.0.stats()
    }

    /// Effective configuration.
    #[must_use]
    pub fn config(&self) -> MvccConfig {
        self.0.config()
    }

    /// Point read at `at` (head when `None`).
    pub fn get_sync(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> core::result::Result<(Option<KvEntry>, Revision), StoreError> {
        self.0.get_sync(key, at)
    }

    /// Paginated prefix read with the total count.
    pub fn list_page_counted(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> core::result::Result<CountedPage, StoreError> {
        self.0.list_page_counted(prefix, start_after, limit, at)
    }

    /// Watch `prefix` for events after `from_rev`.
    pub fn subscribe(
        &self,
        prefix: &[u8],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        KvStore::subscribe(self.0, prefix, from_rev)
    }

    /// [`Self::subscribe`] with explicit options.
    pub fn subscribe_with(
        &self,
        prefix: &[u8],
        from_rev: Revision,
        opts: WatchOptions,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.0.subscribe_with(prefix, from_rev, opts)
    }

    /// `sendInitialEvents=true` WatchList over `prefix`.
    pub fn watch_list(&self, prefix: &[u8]) -> core::result::Result<MvccWatch, StoreError> {
        KvStore::watch_list(self.0, prefix)
    }
}

/// Replicated compaction floor of a store that never committed a `Compact` entry
/// ([`RaftCore::compacted_rev`], [`crate::RaftStore::compacted_rev`]). Strictly below
/// [`INITIAL_REVISION`], the live floor of an empty store, so an explicit compaction
/// at the empty-store revision is distinguishable from none at all.
pub const NEVER_COMPACTED: Revision = Revision(0);
const _: () = assert!(NEVER_COMPACTED.get() < INITIAL_REVISION);

/// The single-voter store core over an `rk-wal` engine on block store `S`.
#[derive(Debug)]
pub struct RaftCore<S: BlockStore> {
    wal: WalEngine<S>,
    mvcc: MvccCacher,
    cfg: RaftConfig,
    term: u64,
    applied_index: u64,
    /// The explicit, *replicated* compaction floor: the highest `Compact` entry ever
    /// committed (checkpoint meta + replay + apply). Distinct from the cacher's live
    /// floor, which after a checkpoint restore also includes the implicit restore floor:
    /// a `compact(target)` above this floor is always logged, so falling back to an
    /// older checkpoint + replay still reproduces every acknowledged compaction.
    ///
    /// [`NEVER_COMPACTED`] until the first `Compact` entry: "never compacted" is kept
    /// distinct from "compacted at [`INITIAL_REVISION`]", so an explicit compaction at
    /// the empty-store revision (the store's initial live floor) is still logged and
    /// survives a WAL-only reopen.
    replicated_compacted_rev: Revision,
    /// Lock-free mirror of `replicated_compacted_rev` for [`crate::RaftStore`] readers.
    compacted_pub: Arc<AtomicU64>,
    checkpoint_index: u64,
    gate: Arc<PublishGate>,
    since_checkpoint: u64,
    poisoned: bool,
    ttls: TtlIndex,
    now_ms: u64,
    clock_initialized: bool,
    batch: BatchBuf,
    staged: Vec<Staged>,
    /// Reusable per-round scratch for [`Self::apply_round`] (avoids per-round `Vec` allocs).
    apply_entries: Vec<CommittedEntry>,
    apply_meta: Vec<(usize, TtlUpdate)>,
    apply_outcomes: Vec<CommittedOutcome>,
}

#[derive(Debug)]
struct Staged {
    slot: usize,
    plan: Plan,
}

#[derive(Debug)]
enum Plan {
    /// Apply this durable entry, answering with `flags`.
    Apply(EntryKind, TxnReturnFlags),
    /// An outcome that read tentative state: released only if the round commits.
    Deferred(ProposalOutcome),
}

/// Tentative state of one write round (also the HA leader's pipelined overlay).
pub(crate) struct Tentative {
    pub(crate) snap: Arc<Snapshot>,
    pub(crate) overlay: BTreeMap<Bytes, Option<KvEntry>>,
    pub(crate) rev: u64,
    /// Tentative replicated compaction floor.
    pub(crate) floor: u64,
    /// Tentative live compaction floor (what a no-op `compact` answers).
    pub(crate) live_floor: u64,
    pub(crate) next_index: u64,
    pub(crate) dirty: bool,
}

impl Tentative {
    pub(crate) fn get(&self, key: &[u8]) -> Option<&KvEntry> {
        match self.overlay.get(key) {
            Some(v) => v.as_ref(),
            None => self.snap.get(key).map(|e| &**e),
        }
    }

    pub(crate) fn next_rev(&self) -> Option<u64> {
        (self.rev < MAX_REVISION).then_some(self.rev + 1)
    }
}

/// [`RaftConfig::strict_checkpoint_recovery`]: the newest published checkpoint must be
/// the one that loaded (`skipped` is newest first; nothing skipped below the loaded one
/// matters — it is older). Runs before any checkpoint is pruned or the WAL is opened.
fn strict_newest_loaded(
    loaded: &crate::checkpoint::LoadedCheckpoints,
    required: Option<u64>,
) -> Result<()> {
    let loaded_index = loaded.latest.as_ref().map(|c| c.meta.applied_index);
    if let Some(want) = required.filter(|&want| loaded_index != Some(want)) {
        return Err(strict_refusal(format!(
            "newest loadable checkpoint is {loaded_index:?}, but the preflighted checkpoint {want} is required"
        )));
    }
    match (loaded_index, loaded.skipped.first()) {
        (None, None) => Err(strict_refusal(
            "no published checkpoint to recover from".to_owned(),
        )),
        (None, Some(&newest)) => Err(strict_refusal(format!(
            "newest published checkpoint {newest} could not be read or verified and no other loaded"
        ))),
        (Some(got), Some(&newest)) if newest > got => Err(strict_refusal(format!(
            "newest published checkpoint {newest} could not be read or verified (would fall back to {got})"
        ))),
        _ => Ok(()),
    }
}

#[cold]
#[inline(never)]
fn strict_refusal(why: String) -> Error {
    io_err(
        "strict checkpoint recovery: refusing to open before pruning any checkpoint or writing the WAL",
        std::io::Error::other(why),
    )
}

impl<S: BlockStore> RaftCore<S> {
    /// Recovers the store: newest valid checkpoint → `rk-wal` open → replay → new term.
    ///
    /// Binds `ckpts` to the new instance ([`CheckpointStore::bind`]): every later
    /// checkpoint of this core must go through that very handle. The binding happens
    /// only once every recovery step that can be refused (checkpoint load + sync, WAL
    /// open / `flock` / recovery, replay) succeeded, and the previous owner is restored
    /// if the term-start noop then fails: a failed open never steals the handle from
    /// the live core it is bound to.
    pub fn open(
        wal_store: S,
        ckpts: &mut dyn CheckpointStore,
        cfg: RaftConfig,
    ) -> Result<(Self, OpenReport)> {
        Self::open_with_options(wal_store, ckpts, RaftOpenOptions::from(cfg))
    }

    /// [`Self::open`] with explicit [`RaftOpenOptions`] (e.g. an `rk-meta-soa` secondary
    /// label index).
    pub fn open_with_options(
        wal_store: S,
        ckpts: &mut dyn CheckpointStore,
        open_opts: RaftOpenOptions,
    ) -> Result<(Self, OpenReport)> {
        let cfg = open_opts.config.validated()?;
        let secondary_index = open_opts.secondary_index;
        let instance_id = NEXT_INSTANCE.fetch_add(1, Ordering::Relaxed);
        let loaded =
            load_latest(ckpts, cfg.retain_checkpoints, cfg.max_checkpoint_bytes).map_err(|e| {
                if cfg.strict_checkpoint_recovery && e.kind() == ErrorKind::CheckpointIo {
                    strict_refusal(e.to_string())
                } else {
                    e
                }
            })?;
        if cfg.strict_checkpoint_recovery {
            strict_newest_loaded(&loaded, cfg.required_checkpoint_index)?;
        }
        // A `.chk` renamed into place right before a crash may be visible without its
        // directory entry being durable: make it durable before it becomes the floor.
        ckpts
            .sync()
            .map_err(|e| io_err("sync checkpoint store", e))?;
        // The newest *verified* checkpoint: it alone seeds the publication gate. A
        // corrupt / unreadable `.chk` (possibly named above the WAL head) is skipped and
        // must never make every later checkpoint look `Superseded`.
        let base_index = loaded.latest.as_ref().map_or(0, |c| c.meta.applied_index);
        // Floor invariant (see `checkpoint`): every checkpoint file on disk is at or above
        // the WAL floor, so their minimum (capped at the restored one) is always servable.
        let floor = loaded
            .retained_valid
            .iter()
            .chain(&loaded.skipped)
            .chain(&loaded.stale)
            .copied()
            .fold(base_index, u64::min);
        let mut base = restore_base(cfg.mvcc, secondary_index, loaded.latest)?;
        let opts = EngineOptions {
            chain_break: cfg.chain_break,
            compacted_index: floor,
        };
        let (wal, replayed, last, replayed_term, replayed_compacted) =
            open_and_replay_wal(wal_store, opts, &mut base)?;
        let mut core = RaftCore {
            wal,
            mvcc: base.mvcc,
            cfg,
            term: replayed_term,
            applied_index: last,
            replicated_compacted_rev: replayed_compacted,
            compacted_pub: Arc::new(AtomicU64::new(replayed_compacted.get())),
            checkpoint_index: base.index,
            gate: Arc::new(PublishGate::new(instance_id, base_index, Vec::new())),
            since_checkpoint: 0,
            poisoned: false,
            ttls: base.ttls,
            now_ms: 0,
            clock_initialized: false,
            batch: BatchBuf::new(),
            staged: Vec::new(),
            apply_entries: Vec::new(),
            apply_meta: Vec::new(),
            apply_outcomes: Vec::new(),
        };
        // Only now that the WAL accepted (its exclusive lock is held) and replayed is
        // the handle bound: a refused open never touched the live owner's binding.
        let mut bound = BindGuard::bind(ckpts, instance_id);
        // Sweep any crash-left `.tmp` files only after checkpoint + WAL format checks
        // succeeded under the store lock.
        bound
            .ckpts
            .sweep_tmp()
            .map_err(|e| io_err("sweep stale .tmp", e))?;
        // Drop corrupt checkpoints and those older than the retained window. One that
        // refuses removal stays at or above `floor`, keeping the invariant, and is
        // remembered as unverified so retention never counts it toward `retain`.
        let mut unverified: Vec<u64> = loaded
            .skipped
            .iter()
            .chain(&loaded.stale)
            .copied()
            .filter(|&old| bound.ckpts.remove(old).is_err())
            .collect();
        unverified.sort_unstable();
        unverified.dedup();
        // No job of this core exists yet: install the final gate.
        core.gate = Arc::new(PublishGate::new(instance_id, base_index, unverified));
        core.term = core.term.saturating_add(1);
        core.append_noop(&mut *bound.ckpts)?;
        // Open succeeded: the new binding stays.
        bound.disarm();
        core.mvcc.record_initialized();
        let report = OpenReport {
            checkpoint_index: (base.index > 0).then_some(base.index),
            skipped_checkpoints: loaded.skipped,
            wal_floor: floor,
            replayed_entries: replayed,
            last_replayed_index: base.index + replayed,
            term: core.term,
            wal: *core.wal.recovery(),
            wal_store: None,
        };
        Ok((core, report))
    }

    /// Durably starts the current term with a `Noop` (forcing a checkpoint on `RingFull`).
    fn append_noop(&mut self, ckpts: &mut dyn CheckpointStore) -> Result<()> {
        for _ in 0..3 {
            self.batch.clear();
            let entry = LogEntry {
                term: self.term,
                index: self.wal.next_index(),
                kind: EntryKind::Noop,
            };
            let max_len = usize::try_from(self.wal.max_record_len()).unwrap_or(usize::MAX);
            let pushed = self
                .batch
                .push_with(WalRecordKind::Entry, max_len, |buf| entry.encode_into(buf))
                .map_err(|e| codec_err(ErrorKind::EntryCorrupt, "encode noop", e))?;
            if !pushed {
                return Err(err(ErrorKind::EntryCorrupt, "noop over the record limit"));
            }
            match self.wal.commit(&self.batch) {
                Ok(info) => {
                    self.applied_index = info.last_index;
                    self.since_checkpoint = self.since_checkpoint.saturating_add(1);
                    return Ok(());
                }
                Err(e) if e.kind() == WalErrorKind::RingFull && !self.wal.is_poisoned() => {
                    self.checkpoint_sync_retaining(ckpts, 1)?;
                }
                Err(e) => return Err(wal_err("append term-start noop", e)),
            }
        }
        Err(err(
            ErrorKind::Wal,
            "WAL ring stays full after checkpointing",
        ))
    }

    // ------------------------------------------------------------------ accessors

    /// Read-only view of the applied state machine (reads, snapshots, watches, stats).
    /// Never a mutable handle: every mutation must go through the WAL.
    #[must_use]
    pub fn mvcc(&self) -> ReadOnlyMvcc<'_> {
        ReadOnlyMvcc::new(&self.mvcc)
    }

    /// Shared handle for the threaded front-end (crate-internal: never handed out).
    pub(crate) fn mvcc_handle(&self) -> &MvccCacher {
        &self.mvcc
    }

    /// Process-unique id of this instance (stamped into its [`CheckpointDone`] tokens).
    #[must_use]
    pub fn instance_id(&self) -> u64 {
        self.gate.instance_id
    }

    /// Current term.
    #[must_use]
    pub fn term(&self) -> u64 {
        self.term
    }

    /// Last applied (and durable) log index.
    #[must_use]
    pub fn applied_index(&self) -> u64 {
        self.applied_index
    }

    /// Index the next entry will get.
    #[must_use]
    pub fn next_index(&self) -> u64 {
        self.wal.next_index()
    }

    /// Highest index `rk-wal` reports durable (can exceed [`Self::applied_index`] only
    /// after a partial, poisoning write).
    #[must_use]
    pub fn wal_durable_index(&self) -> u64 {
        self.wal.durable_index()
    }

    /// Current WAL compaction floor.
    #[must_use]
    pub fn wal_compacted_index(&self) -> u64 {
        self.wal.compacted_index()
    }

    /// Explicit (replicated) compaction floor: the highest committed `Compact` entry,
    /// or [`NEVER_COMPACTED`] when no `Compact` was ever committed.
    #[must_use]
    pub fn compacted_rev(&self) -> Revision {
        self.replicated_compacted_rev
    }

    /// Shared mirror of [`Self::compacted_rev`] (updated on every apply and replay).
    pub(crate) fn compacted_rev_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.compacted_pub)
    }

    fn set_replicated_compacted(&mut self, rev: Revision) {
        self.replicated_compacted_rev = rev;
        self.compacted_pub.store(rev.get(), Ordering::Release);
    }

    /// Newest durable checkpoint index (`0` when none).
    #[must_use]
    pub fn checkpoint_index(&self) -> u64 {
        self.checkpoint_index
    }

    /// `true` after a WAL I/O failure: writes are refused until reopen.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &RaftConfig {
        &self.cfg
    }

    /// Engine access (inspection / tests).
    #[must_use]
    pub fn wal(&self) -> &WalEngine<S> {
        &self.wal
    }

    /// `true` while [`Self::prepare_wal_step`] has work to do.
    #[must_use]
    pub fn wal_needs_prepare(&self) -> bool {
        !self.poisoned && self.wal.needs_prepare()
    }

    /// One bounded step of WAL next-slot preparation ([`WalEngine::prepare_step`]: at most
    /// one durable 1 MiB clearing write), for the writer's idle time; `false` once nothing is
    /// left. A store error poisons the store exactly like a failed commit write (every later
    /// write is refused until reopen).
    pub fn prepare_wal_step(&mut self) -> bool {
        match self.wal.prepare_step() {
            Ok(more) => more,
            // No waiter to hand the error to: fail-stop, like a commit that failed in flight.
            Err(_wal_failure) => {
                self.poisoned = true;
                false
            }
        }
    }

    // ------------------------------------------------------------------ writes

    /// Pre-evaluates every unanswered slot against the tentative state and stages the
    /// valid ones into this round's WAL batch (see the module docs).
    pub fn stage(&mut self, slots: &mut [Slot]) {
        self.staged.clear();
        self.batch.clear();
        let snap = self.mvcc.snapshot();
        let replicated = self.replicated_compacted_rev.get();
        let mut t = Tentative {
            rev: snap.revision().get(),
            snap,
            overlay: BTreeMap::new(),
            floor: replicated,
            live_floor: self.mvcc.compacted_revision().get().max(replicated),
            next_index: self.wal.next_index(),
            dirty: false,
        };
        for (i, slot) in slots.iter_mut().enumerate() {
            if slot.outcome.is_some() {
                continue;
            }
            let early = if self.poisoned {
                Some(Err(StoreError::Transient(
                    "store poisoned by a WAL failure; reopen",
                )))
            } else {
                match &slot.proposal {
                    Proposal::Txn(req) => self.stage_txn(&mut t, i, req),
                    Proposal::Batch(req) => self.stage_batch(&mut t, i, req),
                    Proposal::Compact(rev) => self.stage_compact(&mut t, i, *rev),
                }
            };
            if let Some(outcome) = early {
                if t.dirty {
                    self.staged.push(Staged {
                        slot: i,
                        plan: Plan::Deferred(outcome),
                    });
                } else {
                    slot.outcome = Some(outcome);
                    slot.early = true;
                }
            }
        }
    }

    fn stage_txn(
        &mut self,
        t: &mut Tentative,
        slot: usize,
        req: &TxnRequest,
    ) -> Option<ProposalOutcome> {
        if req.op.is_check() {
            return Some(Err(StoreError::Transient(rk_store_api::CHECK_IN_TXN)));
        }
        let prev = t.get(&req.key).cloned();
        let holds = match req.expect {
            ExpectRev::Any => true,
            ExpectRev::Absent => prev.is_none(),
            ExpectRev::Exact(r) => prev.as_ref().is_some_and(|p| p.mod_rev == r),
        };
        if !holds {
            return Some(Ok(ProposalResult::Txn(TxnOutcome::Conflict {
                rev: Revision(t.rev),
                current: prev,
            })));
        }
        if matches!(req.op, WriteOp::Delete) && prev.is_none() {
            return Some(Err(StoreError::NotFound));
        }
        let Some(rev) = t.next_rev() else {
            return Some(Err(StoreError::Transient("revision space exhausted")));
        };
        let (kind, cur) = match &req.op {
            WriteOp::Put {
                value,
                ttl_secs,
                rv_offset,
            } => {
                let p = match put_entry(&req.key, value, *ttl_secs, *rv_offset, prev.as_ref(), rev)
                {
                    Ok(p) => p,
                    Err(e) => return Some(Err(e)),
                };
                let cur = kv_of(&p);
                (EntryKind::Put(p), Some(cur))
            }
            WriteOp::Delete | WriteOp::Check => (
                EntryKind::Delete {
                    key: req.key.clone(),
                    mod_rev: Revision(rev),
                },
                None,
            ),
        };
        let kind = match self.push_entry(t, kind) {
            Ok(k) => k,
            Err(e) => return Some(Err(e)),
        };
        t.rev = rev;
        t.overlay.insert(req.key.clone(), cur);
        self.staged.push(Staged {
            slot,
            plan: Plan::Apply(kind, req.return_flags),
        });
        None
    }

    fn stage_batch(
        &mut self,
        t: &mut Tentative,
        slot: usize,
        req: &BatchTxnRequest,
    ) -> Option<ProposalOutcome> {
        // Leader pre-evaluates the head fence and every per-op precondition against
        // the tentative pre-batch state; the log entry itself stays precondition-free.
        if let Err(e) = req.check_head(Revision(t.rev)) {
            return Some(Err(e));
        }
        for op in &req.ops {
            if let Err(e) = op.expect.check(t.get(&op.key).map(|e| e.mod_rev)) {
                return Some(Err(e));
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
            return Some(Ok(ProposalResult::Batch(BatchTxnResponse {
                rev: Revision(t.rev),
                mutated: false,
                results,
            })));
        }
        let Some(rev) = t.next_rev() else {
            return Some(Err(StoreError::Transient("revision space exhausted")));
        };
        let (ops, changes) = match plan_batch(t, &req.ops, rev) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let kind = EntryKind::Batch {
            rev: Revision(rev),
            ops,
        };
        let kind = match self.push_entry(t, kind) {
            Ok(k) => k,
            Err(e) => return Some(Err(e)),
        };
        t.rev = rev;
        t.overlay.extend(changes);
        self.staged.push(Staged {
            slot,
            plan: Plan::Apply(kind, req.return_flags),
        });
        None
    }

    fn stage_compact(
        &mut self,
        t: &mut Tentative,
        slot: usize,
        rev: Revision,
    ) -> Option<ProposalOutcome> {
        let target = rev.get().min(t.rev);
        // Compare against the *replicated* floor, never the live one: after restoring
        // checkpoint B the live floor is B's head, but a fallback to an older checkpoint
        // A + replay must still reproduce this acknowledged compaction. A fresh store's
        // replicated floor is `NEVER_COMPACTED` (below its live floor `INITIAL_REVISION`),
        // so `compact(INITIAL_REVISION)` is logged too: an acknowledged compaction at
        // the empty-store revision must survive a WAL-only reopen. Targets below the
        // revision space carry no information and are answered without an entry.
        if target < INITIAL_REVISION || target <= t.floor {
            return Some(Ok(ProposalResult::Compact(Revision(t.live_floor))));
        }
        let kind = EntryKind::Compact {
            compacted_rev: Revision(target),
        };
        let kind = match self.push_entry(t, kind) {
            Ok(k) => k,
            Err(e) => return Some(Err(e)),
        };
        t.floor = target;
        t.live_floor = t.live_floor.max(target);
        self.staged.push(Staged {
            slot,
            plan: Plan::Apply(kind, TxnReturnFlags::default()),
        });
        None
    }

    /// Encodes `kind` at the next tentative index directly into the round's WAL batch.
    fn push_entry(
        &mut self,
        t: &mut Tentative,
        kind: EntryKind,
    ) -> core::result::Result<EntryKind, StoreError> {
        let entry = LogEntry {
            term: self.term,
            index: t.next_index,
            kind,
        };
        // Over the WAL record limit: deterministic, never applied, never retryable (`413`).
        let too_large = StoreError::EntityTooLarge;
        let max_len = usize::try_from(self.wal.max_record_len()).unwrap_or(usize::MAX);
        match self
            .batch
            .push_with(WalRecordKind::Entry, max_len, |buf| entry.encode_into(buf))
        {
            Ok(true) => {}
            Ok(false) | Err(_) => return Err(too_large),
        }
        t.next_index += 1;
        t.dirty = true;
        Ok(entry.kind)
    }

    /// Commits the staged batch (one `rk-wal` write), applies it, answers every slot.
    pub fn commit_staged(&mut self, slots: &mut [Slot]) -> Round {
        if self.batch.is_empty() {
            self.finish_round(slots, None);
            return Round::Done;
        }
        let first = self.wal.next_index();
        match self.wal.commit(&self.batch) {
            Ok(info) => {
                debug_assert_eq!(info.first_index, first, "single writer owns the indexes");
                self.apply_round(slots, info.last_index);
                Round::Done
            }
            Err(e) if e.kind() == WalErrorKind::RingFull && !self.wal.is_poisoned() => {
                self.staged.clear();
                self.batch.clear();
                Round::RingFull
            }
            Err(e) => {
                let uncertain = self.wal.is_poisoned() || e.kind().is_sticky();
                let fail = if uncertain {
                    self.poisoned = true;
                    // Bytes may be on media: every waiter of this commit is uncertain.
                    StoreError::UncertainWrite
                } else {
                    e.to_store_error()
                };
                self.finish_round(slots, Some(&fail));
                Round::Done
            }
        }
    }

    fn apply_round(&mut self, slots: &mut [Slot], last_index: u64) {
        let mut staged = core::mem::take(&mut self.staged);
        let mut batch_entries = core::mem::take(&mut self.apply_entries);
        let mut batch_meta = core::mem::take(&mut self.apply_meta);
        let mut batch_outcomes = core::mem::take(&mut self.apply_outcomes);
        batch_entries.clear();
        batch_meta.clear();
        batch_outcomes.clear();
        let mut count = 0u64;
        let mut track_ttl = !self.ttls.is_empty();

        let flush_batch = |mvcc: &MvccCacher,
                           ttls: &mut TtlIndex,
                           now_ms: u64,
                           poisoned: &mut bool,
                           slots: &mut [Slot],
                           batch_entries: &mut Vec<CommittedEntry>,
                           batch_meta: &mut Vec<(usize, TtlUpdate)>,
                           batch_outcomes: &mut Vec<CommittedOutcome>| {
            if batch_entries.is_empty() {
                return;
            }
            match mvcc.apply_committed_batch_into(batch_entries, batch_outcomes) {
                Ok(()) => {
                    for ((slot, ttl_upd), outcome) in
                        batch_meta.drain(..).zip(batch_outcomes.drain(..))
                    {
                        ttls.apply_update(ttl_upd, now_ms);
                        let res = outcome_to_proposal_result(outcome);
                        if let Some(s) = slots.get_mut(slot) {
                            s.outcome = Some(align_check_results(&s.proposal, Ok(res)));
                        }
                    }
                }
                Err(_diverged) => {
                    *poisoned = true;
                    batch_entries.clear();
                    batch_outcomes.clear();
                    for (slot, _) in batch_meta.drain(..) {
                        if let Some(s) = slots.get_mut(slot) {
                            s.outcome = Some(Err(StoreError::UncertainWrite));
                        }
                    }
                }
            }
        };

        for Staged { slot, plan } in staged.drain(..) {
            match plan {
                Plan::Deferred(o) => {
                    if let Some(s) = slots.get_mut(slot) {
                        s.outcome = Some(align_check_results(&s.proposal, o));
                    }
                }
                Plan::Apply(kind, flags) => {
                    count += 1;
                    match into_committed_entry(kind, flags, track_ttl) {
                        Ok((ce, ttl_upd, sets_ttl)) => {
                            track_ttl |= sets_ttl;
                            batch_entries.push(ce);
                            batch_meta.push((slot, ttl_upd));
                        }
                        Err(kind) => {
                            flush_batch(
                                &self.mvcc,
                                &mut self.ttls,
                                self.now_ms,
                                &mut self.poisoned,
                                slots,
                                &mut batch_entries,
                                &mut batch_meta,
                                &mut batch_outcomes,
                            );
                            let outcome = if self.poisoned {
                                Err(StoreError::UncertainWrite)
                            } else {
                                match apply_entry(&self.mvcc, &kind, flags) {
                                    Ok(Applied::Result(r)) => {
                                        self.ttls.apply_kind(&kind, self.now_ms);
                                        if let EntryKind::Compact { compacted_rev } = kind {
                                            self.set_replicated_compacted(
                                                self.replicated_compacted_rev.max(compacted_rev),
                                            );
                                        }
                                        Ok(r)
                                    }
                                    Ok(Applied::Noop) => Err(StoreError::UncertainWrite),
                                    Err(_diverged) => {
                                        self.poisoned = true;
                                        Err(StoreError::UncertainWrite)
                                    }
                                }
                            };
                            if let Some(s) = slots.get_mut(slot) {
                                s.outcome = Some(align_check_results(&s.proposal, outcome));
                            }
                        }
                    }
                }
            }
        }
        flush_batch(
            &self.mvcc,
            &mut self.ttls,
            self.now_ms,
            &mut self.poisoned,
            slots,
            &mut batch_entries,
            &mut batch_meta,
            &mut batch_outcomes,
        );
        self.staged = staged;
        self.apply_entries = batch_entries;
        self.apply_meta = batch_meta;
        self.apply_outcomes = batch_outcomes;
        self.applied_index = last_index;
        self.since_checkpoint = self.since_checkpoint.saturating_add(count);
        self.clear_round_buffers();
    }

    /// Clears the round's WAL batch and apply scratch buffers, dropping oversized
    /// capacity (`> 1 MiB` for WAL batch, `> 64 KiB` for apply scratch `Vec`s)
    /// so an idle store never retains burst allocations (template 4).
    fn clear_round_buffers(&mut self) {
        const APPLY_SCRATCH_MAX_BYTES: usize = 64 * 1024;
        self.batch.clear();
        if self.batch.capacity() > rk_wal::LEGACY_MAX_FRAME_BYTES {
            self.batch = BatchBuf::new();
        }
        self.staged.clear();
        if self.staged.capacity() * core::mem::size_of::<Staged>() > APPLY_SCRATCH_MAX_BYTES {
            self.staged = Vec::new();
        }
        self.apply_entries.clear();
        if self.apply_entries.capacity() * core::mem::size_of::<CommittedEntry>()
            > APPLY_SCRATCH_MAX_BYTES
        {
            self.apply_entries = Vec::new();
        }
        self.apply_meta.clear();
        if self.apply_meta.capacity() * core::mem::size_of::<(usize, TtlUpdate)>()
            > APPLY_SCRATCH_MAX_BYTES
        {
            self.apply_meta = Vec::new();
        }
        self.apply_outcomes.clear();
        if self.apply_outcomes.capacity() * core::mem::size_of::<CommittedOutcome>()
            > APPLY_SCRATCH_MAX_BYTES
        {
            self.apply_outcomes = Vec::new();
        }
    }

    /// Answers every staged slot without applying: `fail` for entries (or `Done` for an
    /// empty batch). An outcome that read the failed tentative state gets the same
    /// `UncertainWrite` when the commit may have reached media (its tentative premise
    /// may resurface after restart), else a retryable `Transient`.
    fn finish_round(&mut self, slots: &mut [Slot], fail: Option<&StoreError>) {
        for Staged { slot, plan } in self.staged.drain(..) {
            let outcome = match (plan, fail) {
                (Plan::Deferred(o), None) => o,
                (Plan::Deferred(_), Some(StoreError::UncertainWrite)) => {
                    Err(StoreError::UncertainWrite)
                }
                (Plan::Deferred(_), Some(_)) => Err(StoreError::Transient(
                    "evaluated against a failed write round",
                )),
                (Plan::Apply(..), Some(f)) => Err(f.clone()),
                (Plan::Apply(..), None) => Err(StoreError::Transient("unstaged entry")),
            };
            if let Some(s) = slots.get_mut(slot) {
                s.outcome = Some(outcome);
            }
        }
        self.clear_round_buffers();
    }

    /// Runs rounds until every slot is answered, checkpointing into `ckpts` whenever the
    /// WAL ring is full (synchronous driver: tests, DST, tools). See [`Self::drive`].
    pub fn propose(&mut self, slots: &mut [Slot], ckpts: &mut dyn CheckpointStore) {
        self.drive(
            slots,
            &mut |core: &mut Self, retain: usize| {
                core.checkpoint_sync_retaining(ckpts, retain).is_ok()
            },
            &mut |_: usize, _: &[Slot], _: bool| {},
        );
    }

    /// Answers every slot of `slots`, in order, through as many group commits as needed.
    ///
    /// On `RingFull` it first `relieve`s the ring (an inline checkpoint keeping the
    /// configured retention, then keeping only the newest so the WAL floor reaches the
    /// applied index). If the window **still** does not fit, it commits the largest
    /// fitting prefix (halving the window) and continues with the suffix, staged against
    /// the state the prefix produced — never retrying an oversized group as a whole. A
    /// single entry that fits no relieved ring, or a failed relief, answers the rest
    /// `Transient("WAL ring full")`. `release(offset, window, poisoned)` runs after each
    /// staging so the threaded writer can release early outcomes of `slots[offset..]`
    /// before the WAL write (`poisoned`: [`Self::is_poisoned`], so it can fence readers
    /// before answering anyone).
    pub(crate) fn drive(
        &mut self,
        slots: &mut [Slot],
        relieve: &mut dyn FnMut(&mut Self, usize) -> bool,
        release: &mut dyn FnMut(usize, &[Slot], bool),
    ) {
        let len = slots.len();
        let mut start = 0usize;
        let mut end = len;
        let mut reliefs = 0u32;
        while start < len {
            let Some(window) = slots.get_mut(start..end) else {
                break;
            };
            self.stage(window);
            release(start, window, self.poisoned);
            if self.commit_staged(window) == Round::Done {
                start = end;
                end = len;
                reliefs = 0;
                continue;
            }
            if reliefs < 2 {
                let retain = if reliefs == 0 {
                    self.cfg.retain_checkpoints
                } else {
                    1
                };
                reliefs += 1;
                if !relieve(self, retain) {
                    break;
                }
            } else if end - start > 1 {
                // The ring is as relieved as it gets: commit a fitting prefix first.
                end = start + (end - start) / 2;
            } else {
                if let Some(s) = slots.get_mut(start) {
                    s.outcome = Some(Err(StoreError::Transient("WAL ring full")));
                }
                start += 1;
                end = len;
            }
        }
        for s in slots.iter_mut().filter(|s| s.outcome.is_none()) {
            s.outcome = Some(Err(StoreError::Transient("WAL ring full")));
        }
    }

    /// Updates the monotonic clock sample used for TTL tracking.
    pub(crate) fn set_now_ms(&mut self, now_ms: u64) {
        if !self.clock_initialized {
            self.clock_initialized = true;
            self.ttls.shift_deadlines(now_ms);
        }
        self.now_ms = self.now_ms.max(now_ms);
    }

    /// Captures the live `key -> ttl_secs` map (`None` when empty) for consistent snapshots.
    #[must_use]
    pub(crate) fn snapshot_ttls(&self) -> Option<Arc<std::collections::BTreeMap<Bytes, u32>>> {
        self.ttls.snapshot_ttls()
    }

    /// Earliest TTL expiry deadline in monotonic milliseconds (`None` if poisoned or empty).
    #[must_use]
    pub(crate) fn next_ttl_deadline_ms(&self) -> Option<u64> {
        if self.poisoned {
            return None;
        }
        self.ttls.next_deadline_ms()
    }

    /// Builds at most one bounded deletion proposal for expired TTL keys at `now_ms`.
    pub(crate) fn build_expiry_proposal(&mut self, now_ms: u64) -> Option<Proposal> {
        self.now_ms = now_ms;
        if self.poisoned || !self.ttls.has_due(now_ms) {
            return None;
        }
        let due = self.ttls.collect_due(now_ms, MAX_TTL_EXPIRE_BATCH);
        if due.is_empty() {
            return None;
        }
        let snap = self.mvcc.snapshot();
        let max_bytes = usize::try_from(self.wal.max_record_len() / 2)
            .unwrap_or(64 << 10)
            .max(1024);
        let mut ops = Vec::with_capacity(due.len());
        let mut approx_bytes = 64usize;
        for (key, mod_rev) in due {
            let live = snap.get(key.as_ref()).is_some_and(|e| e.mod_rev == mod_rev);
            if !live {
                self.ttls.on_delete(key.as_ref());
                continue;
            }
            let cost = key.len().saturating_add(16);
            if !ops.is_empty() && approx_bytes.saturating_add(cost) > max_bytes {
                break;
            }
            approx_bytes = approx_bytes.saturating_add(cost);
            ops.push(BatchOp {
                key,
                op: WriteOp::Delete,
                expect: ExpectRev::Exact(mod_rev),
            });
        }
        if ops.is_empty() {
            return None;
        }
        if ops.len() == 1 {
            let op = ops.pop()?;
            return Some(Proposal::Txn(TxnRequest {
                key: op.key,
                expect: op.expect,
                op: WriteOp::Delete,
                return_flags: TxnReturnFlags::default(),
            }));
        }
        Some(Proposal::Batch(BatchTxnRequest {
            ops,
            return_flags: TxnReturnFlags::default(),
            expect_head: None,
        }))
    }

    // ------------------------------------------------------------------ checkpoints

    /// `true` when the periodic checkpoint threshold was reached.
    #[must_use]
    pub fn checkpoint_due(&self) -> bool {
        self.cfg.checkpoint_every_entries > 0
            && self.since_checkpoint >= self.cfg.checkpoint_every_entries
    }

    /// Pins the applied state (an `Arc` snapshot, O(1)) for serialization elsewhere.
    #[must_use]
    pub fn begin_checkpoint(&mut self) -> CheckpointJob {
        self.begin_checkpoint_retaining(self.cfg.retain_checkpoints)
    }

    fn begin_checkpoint_retaining(&mut self, retain: usize) -> CheckpointJob {
        self.since_checkpoint = 0;
        let snapshot = self.mvcc.snapshot();
        CheckpointJob(Box::new(CheckpointJobInner {
            meta: CheckpointMeta {
                term: self.term,
                applied_index: self.applied_index,
                current_rev: snapshot.revision(),
                compacted_rev: self.replicated_compacted_rev,
            },
            snapshot,
            ttls: self.ttls.snapshot_ttls(),
            gate: Arc::clone(&self.gate),
            retain: u32::try_from(retain).unwrap_or(u32::MAX),
            max_bytes: self.cfg.max_checkpoint_bytes,
        }))
    }

    /// Records a durable checkpoint and raises the WAL compaction floor to the oldest
    /// retained checkpoint, so `rk-wal` may recycle segments below it.
    ///
    /// Accepts only tokens minted by a job of **this** instance
    /// ([`ErrorKind::ForeignCheckpoint`] otherwise, nothing changed) and never raises
    /// the floor past the token's own index or the durable index; a token older than a
    /// floor already advanced is harmless (`rk-wal` ignores lower floors).
    pub fn finish_checkpoint(&mut self, done: CheckpointDone) -> Result<()> {
        if done.store_instance_id != self.gate.instance_id {
            return Err(err(
                ErrorKind::ForeignCheckpoint,
                "checkpoint token minted by another store instance",
            ));
        }
        self.checkpoint_index = self.checkpoint_index.max(done.applied_index);
        let floor = done
            .floor
            .min(done.applied_index)
            .min(self.wal.durable_index());
        self.wal
            .advance_compacted_index(floor)
            .map_err(|e| wal_err("advance WAL compaction floor", e))
    }

    /// [`Self::begin_checkpoint`] + [`CheckpointJob::run`] + [`Self::finish_checkpoint`].
    pub fn checkpoint_sync(&mut self, ckpts: &mut dyn CheckpointStore) -> Result<CheckpointDone> {
        self.checkpoint_sync_retaining(ckpts, self.cfg.retain_checkpoints)
    }

    /// [`Self::checkpoint_sync`] keeping only `retain` checkpoints (`RingFull` relief).
    /// Fails ([`ErrorKind::CheckpointIo`]) if a newer checkpoint than the applied index
    /// was somehow already published (only possible through a job begun elsewhere).
    pub fn checkpoint_sync_retaining(
        &mut self,
        ckpts: &mut dyn CheckpointStore,
        retain: usize,
    ) -> Result<CheckpointDone> {
        match self.begin_checkpoint_retaining(retain).run(ckpts)? {
            CheckpointRun::Published(done) => {
                self.finish_checkpoint(done)?;
                Ok(done)
            }
            CheckpointRun::Superseded(_) => Err(err(
                ErrorKind::CheckpointIo,
                "inline checkpoint superseded by a newer one",
            )),
        }
    }
}

/// Temporarily binds a [`CheckpointStore`] to an opening core. Unless
/// [`Self::disarm`]ed once the open succeeded, `Drop` restores the previous owner — on
/// an `Err` return **and** on a panic unwinding out of the term-start noop (e.g. a
/// panicking [`BlockStore::write_durable`]), so a failed open never leaves the live
/// core's handle rebound.
struct BindGuard<'a> {
    ckpts: &'a mut dyn CheckpointStore,
    prev_owner: u64,
    armed: bool,
}

impl<'a> BindGuard<'a> {
    fn bind(ckpts: &'a mut dyn CheckpointStore, owner: u64) -> Self {
        let prev_owner = ckpts.bound_owner();
        let guard = BindGuard {
            ckpts,
            prev_owner,
            armed: true,
        };
        guard.ckpts.bind(owner);
        guard
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BindGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.ckpts.bind(self.prev_owner);
        }
    }
}

/// Restored starting point of an open.
struct Base {
    mvcc: MvccCacher,
    ttls: TtlIndex,
    index: u64,
    term: u64,
    compacted_rev: Revision,
}

fn restore_base(
    cfg: MvccConfig,
    secondary_index: Option<SecondaryIndexConfig>,
    latest: Option<Checkpoint>,
) -> Result<Base> {
    let mut builder = MvccCacher::builder().config(cfg);
    if let Some(ix) = secondary_index {
        builder = builder.index_config(ix);
    }
    let Some(c) = latest else {
        let mvcc = builder.build();
        return Ok(Base {
            compacted_rev: NEVER_COMPACTED,
            mvcc,
            ttls: TtlIndex::new(),
            index: 0,
            term: 0,
        });
    };
    let mut ttls = TtlIndex::new();
    ttls.restore_from_checkpoint(&c, 0);
    let mvcc = builder
        .restore(c.meta.current_rev, c.entries)
        .map_err(|_rejected| {
            err(
                ErrorKind::CheckpointCorrupt,
                "checkpoint rejected by restore",
            )
        })?;
    Ok(Base {
        mvcc,
        ttls,
        index: c.meta.applied_index,
        term: c.meta.term,
        compacted_rev: c.meta.compacted_rev,
    })
}

/// Maximum committed entries applied in one [`MvccCacher::apply_committed_batch`] call
/// during single-node WAL replay.
const MAX_REPLAY_BATCH: usize = 256;

struct ReplayState<'a> {
    expect: u64,
    term: u64,
    compacted: Revision,
    ttls: &'a mut TtlIndex,
    now_ms: u64,
    batch: Vec<CommittedEntry>,
    failure: Option<Error>,
}

impl ReplayState<'_> {
    fn flush_batch(&mut self, mvcc: &MvccCacher) -> Result<()> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let batch = core::mem::take(&mut self.batch);
        mvcc.apply_committed_batch(batch)
            .map_err(|_diverged| diverged())?;
        Ok(())
    }
}

/// Opens `wal_store` in a single pass, validating all live and orphan records for
/// unsupported formats and applying every durable entry above `base.index` in batches.
fn open_and_replay_wal<S: BlockStore>(
    wal_store: S,
    opts: EngineOptions,
    base: &mut Base,
) -> Result<(WalEngine<S>, u64, u64, u64, Revision)> {
    let mut replay_st = ReplayState {
        expect: base.index.saturating_add(1),
        term: base.term,
        compacted: base.compacted_rev,
        ttls: &mut base.ttls,
        now_ms: 0,
        batch: Vec::new(),
        failure: None,
    };
    let mut format_err: Option<Error> = None;
    let wal = WalEngine::open_checked_and_replay(wal_store, opts, |rec, live| {
        if !live || rec.index <= base.index || replay_st.failure.is_some() {
            return match check_single_entry_format(rec) {
                Ok(()) => ControlFlow::Continue(()),
                Err(e) => {
                    format_err = Some(e);
                    ControlFlow::Break(())
                }
            };
        }
        match replay_record(&base.mvcc, &mut replay_st, rec) {
            Ok(()) => {
                replay_st.expect += 1;
                ControlFlow::Continue(())
            }
            Err(e) if e.kind() == ErrorKind::UnsupportedFormat => {
                format_err = Some(e);
                ControlFlow::Break(())
            }
            Err(e) => {
                replay_st.failure = Some(e);
                ControlFlow::Continue(())
            }
        }
    })
    .map_err(|e| wal_err("open WAL", e))?;
    let Some(wal) = wal else {
        return Err(format_err
            .unwrap_or_else(|| err(ErrorKind::UnsupportedFormat, "unsupported WAL entry format")));
    };
    if base.index > wal.durable_index() {
        return Err(err(
            ErrorKind::Replay,
            "WAL ends below the checkpoint index",
        ));
    }
    if let Some(e) = replay_st.failure {
        return Err(e);
    }
    replay_st.flush_batch(&base.mvcc)?;
    let last = replay_st.expect - 1;
    let term = replay_st.term;
    let compacted = replay_st.compacted;
    drop(replay_st);
    if last != wal.durable_index().max(base.index) {
        return Err(err(
            ErrorKind::Replay,
            "replay stopped before the durable index",
        ));
    }
    Ok((wal, last - base.index, last, term, compacted))
}

/// Pre-scrub format check run under the store lock before `rk-wal` prepares or scrubs
/// any slot: surfaces CRC-valid future `RE` entries as [`ErrorKind::UnsupportedFormat`]
/// with zero writes and zero key/value allocations.
fn check_single_entry_format(rec: RecordRef<'_>) -> Result<()> {
    if rec.kind != WalRecordKind::Entry {
        return Ok(());
    }
    match LogEntry::header(rec.data) {
        Err(e) if e.is_unsupported_format() => Err(codec_err(
            ErrorKind::UnsupportedFormat,
            "log entry was written in another on-disk format (a newer RustKube); refusing \
             to start before any record is written: run the newer binary again",
            e,
        )),
        _ => Ok(()),
    }
}

fn replay_record(mvcc: &MvccCacher, st: &mut ReplayState<'_>, rec: RecordRef<'_>) -> Result<()> {
    if rec.kind != WalRecordKind::Entry {
        return Err(err(ErrorKind::Replay, "unexpected WAL record kind"));
    }
    let entry = LogEntry::decode(rec.data).map_err(|e| {
        if e.is_unsupported_format() {
            codec_err(
                ErrorKind::UnsupportedFormat,
                "log entry was written in another on-disk format (a newer RustKube); refusing \
                 to start before any record is written: run the newer binary again",
                e,
            )
        } else {
            codec_err(ErrorKind::EntryCorrupt, "decode log entry", e)
        }
    })?;
    if entry.index != rec.index || entry.index != st.expect {
        return Err(err(ErrorKind::Replay, "log index not contiguous"));
    }
    if entry.term < st.term {
        return Err(err(ErrorKind::Replay, "log term regressed"));
    }
    st.term = entry.term;
    let flags = TxnReturnFlags {
        return_prev: false,
        return_current: false,
    };
    if let Some(ce) = to_committed_entry(&entry.kind, flags) {
        st.ttls.apply_kind(&entry.kind, st.now_ms);
        st.batch.push(ce);
        if st.batch.len() >= MAX_REPLAY_BATCH {
            st.flush_batch(mvcc)?;
        }
    } else {
        st.flush_batch(mvcc)?;
        apply_entry(mvcc, &entry.kind, flags)?;
        st.ttls.apply_kind(&entry.kind, st.now_ms);
        if let EntryKind::Compact { compacted_rev } = entry.kind {
            st.compacted = st.compacted.max(compacted_rev);
        }
    }
    Ok(())
}

pub(crate) enum Applied {
    Noop,
    Result(ProposalResult),
}

/// Converts a store mutation [`EntryKind`] into a [`CommittedEntry`] for
/// [`MvccCacher::apply_committed_batch`]. Returns `None` for `Noop` and `Compact`.
pub(crate) fn to_committed_entry(
    kind: &EntryKind,
    flags: TxnReturnFlags,
) -> Option<CommittedEntry> {
    match kind {
        EntryKind::Put(p) => Some(CommittedEntry::Put {
            put: CommittedPut {
                key: p.key.clone(),
                value: p.value.clone(),
                create_rev: p.create_rev,
                mod_rev: p.mod_rev,
                version: p.version,
            },
            flags,
        }),
        EntryKind::Delete { key, mod_rev } => Some(CommittedEntry::Delete {
            key: key.clone(),
            mod_rev: *mod_rev,
            flags,
        }),
        EntryKind::Batch { rev, ops } => Some(CommittedEntry::Batch {
            rev: *rev,
            ops: ops
                .iter()
                .map(|op| match op {
                    BatchMutation::Put(p) => CommittedBatchOp::Put(CommittedPut {
                        key: p.key.clone(),
                        value: p.value.clone(),
                        create_rev: p.create_rev,
                        mod_rev: p.mod_rev,
                        version: p.version,
                    }),
                    BatchMutation::Delete { key } => CommittedBatchOp::Delete { key: key.clone() },
                })
                .collect(),
            flags,
        }),
        EntryKind::Noop | EntryKind::Compact { .. } => None,
    }
}

pub(crate) fn outcome_to_proposal_result(outcome: CommittedOutcome) -> ProposalResult {
    match outcome {
        CommittedOutcome::Txn(t) => ProposalResult::Txn(t),
        CommittedOutcome::Batch(b) => ProposalResult::Batch(b),
    }
}

/// Applies one durable entry to the state machine and verifies the result against the
/// entry (exact revision, `create_rev`, `version`): a mismatch is [`ErrorKind::Diverged`].
///
/// Uses [`MvccCacher::apply_committed_batch`] so metadata verification runs in-place
/// without cloning `current` when `!flags.return_current`.
pub(crate) fn apply_entry(
    mvcc: &MvccCacher,
    kind: &EntryKind,
    flags: TxnReturnFlags,
) -> Result<Applied> {
    if let Some(ce) = to_committed_entry(kind, flags) {
        let mut out = mvcc
            .apply_committed_batch(vec![ce])
            .map_err(|_diverged| diverged())?;
        let Some(first) = out.pop() else {
            return Err(diverged());
        };
        return Ok(Applied::Result(outcome_to_proposal_result(first)));
    }
    match kind {
        EntryKind::Noop => Ok(Applied::Noop),
        EntryKind::Compact { compacted_rev } => {
            let floor = mvcc.compact_sync(*compacted_rev);
            Ok(Applied::Result(ProposalResult::Compact(floor)))
        }
        EntryKind::Put(_) | EntryKind::Delete { .. } | EntryKind::Batch { .. } => Err(diverged()),
    }
}

#[cold]
#[inline(never)]
fn diverged() -> Error {
    err(
        ErrorKind::Diverged,
        "applied revision / version differs from the durable entry",
    )
}

/// Overlay changes of one planned batch, in op order.
pub(crate) type BatchChanges = Vec<(Bytes, Option<KvEntry>)>;
/// A planned batch: the entry's ops plus its overlay changes.
pub(crate) type BatchPlan = (Vec<BatchMutation>, BatchChanges);

/// Plans a mutating batch against the tentative state, sequentially: returns the
/// entry's ops and the resulting overlay changes (nothing is changed on error).
pub(crate) fn plan_batch(
    t: &Tentative,
    ops: &[BatchOp],
    rev: u64,
) -> core::result::Result<BatchPlan, StoreError> {
    let mut out = Vec::with_capacity(ops.len());
    let mut changes: BatchChanges = Vec::new();
    // A reverse scan is cheap for small requests. For large requests, track
    // the latest change per key to avoid quadratic work on distinct puts.
    // Borrow keys from the request and keep both outputs in operation order.
    // With size-optimized code the tree still costs more at 128 distinct
    // puts, but wins by 512. Keep common short batches on the scan path.
    const LINEAR_LIMIT: usize = 256;
    // Repeated writes to one key always hit the last change. For distinct
    // keys this check normally stops at the second operation.
    let use_index = ops.len() > LINEAR_LIMIT
        && ops
            .split_first()
            .is_some_and(|(first, rest)| rest.iter().any(|op| op.key != first.key));
    let mut latest = use_index.then(BTreeMap::<&[u8], usize>::new);
    for op in ops {
        let previous = || {
            let changed = match &latest {
                Some(index) => index.get(op.key.as_ref()).and_then(|&i| changes.get(i)),
                None => changes.iter().rev().find(|(k, _)| *k == op.key),
            };
            // A tombstone masks the tentative value, even on a second delete.
            match changed {
                Some((_, value)) => value.as_ref(),
                None => t.get(&op.key),
            }
        };
        let next = changes.len();
        match &op.op {
            WriteOp::Put {
                value,
                ttl_secs,
                rv_offset,
            } => {
                let p = put_entry(&op.key, value, *ttl_secs, *rv_offset, previous(), rev)?;
                changes.push((op.key.clone(), Some(kv_of(&p))));
                out.push(BatchMutation::Put(p));
            }
            WriteOp::Delete => {
                if previous().is_some() {
                    changes.push((op.key.clone(), None));
                }
                out.push(BatchMutation::Delete {
                    key: op.key.clone(),
                });
            }
            // Compare-only: its precondition was evaluated by the leader
            // before planning; the durable entry never carries it (the
            // proposer re-inserts its result,
            // `BatchTxnResponse::with_check_results`).
            WriteOp::Check => continue,
        }
        if let Some(index) = &mut latest {
            if changes.len() > next {
                index.insert(op.key.as_ref(), next);
            }
        }
    }
    Ok((out, changes))
}

/// The applied outcome of `proposal` with one result per input op: compare-only
/// [`WriteOp::Check`]s never reach the durable entry ([`plan_batch`]), so their
/// (`mutated: false`) results are re-inserted at their input positions here — at the
/// proposer ([`RaftCore::propose`], the threaded writer, the HA replica) — keeping
/// [`BatchTxnResponse`]'s one-result-per-op contract for every caller.
pub(crate) fn align_check_results(
    proposal: &Proposal,
    outcome: ProposalOutcome,
) -> ProposalOutcome {
    match (proposal, outcome) {
        // Applied mutations and read-only batches normally arrive aligned.
        // Only scan the proposal when some compare-only slots are missing.
        (Proposal::Batch(req), Ok(ProposalResult::Batch(resp)))
            if resp.results.len() < req.ops.len() =>
        {
            let checks = req.check_positions();
            Ok(ProposalResult::Batch(
                resp.with_check_results(&checks, req.ops.len()),
            ))
        }
        (_, other) => other,
    }
}

/// The exact post-image of a put at `rev` over `prev`.
pub(crate) fn put_entry(
    key: &Bytes,
    value: &Bytes,
    ttl: Option<u32>,
    rv_offset: Option<u32>,
    prev: Option<&KvEntry>,
    rev: u64,
) -> core::result::Result<PutEntry, StoreError> {
    let rev = Revision(rev);
    let version = match prev {
        None => 1,
        // Exactly what `rk-mvcc-cacher` would refuse at apply (one shared ceiling,
        // [`MAX_KEY_VERSION`], also enforced by checkpoint decode and restore): fail
        // cleanly here, before anything is logged, instead of writing an entry that
        // could never apply or never recover.
        Some(p) => p
            .version
            .checked_add(1)
            .filter(|&v| v <= MAX_KEY_VERSION)
            .ok_or(StoreError::Transient("key version space exhausted"))?,
    };
    Ok(PutEntry {
        key: key.clone(),
        value: patch_rv(value, rev, rv_offset)?,
        create_rev: prev.map_or(rev, |p| p.create_rev),
        mod_rev: rev,
        version,
        lease_ttl_secs: ttl,
    })
}

pub(crate) fn kv_of(p: &PutEntry) -> KvEntry {
    KvEntry {
        key: p.key.clone(),
        value: p.value.clone(),
        create_rev: p.create_rev,
        mod_rev: p.mod_rev,
        version: p.version,
    }
}

/// Stamps the 13-digit `resourceVersion` at `rv_offset` (ADR-013) into a copy of
/// `value`, exactly as `rk-mvcc-cacher` would, so the log records the final bytes.
fn patch_rv(
    value: &Bytes,
    rev: Revision,
    rv_offset: Option<u32>,
) -> core::result::Result<Bytes, StoreError> {
    let Some(off) = rv_offset else {
        return Ok(value.clone());
    };
    let invalid = StoreError::Transient("invalid rv_offset");
    let off = usize::try_from(off).ok().ok_or_else(|| invalid.clone())?;
    let mut buf = BytesMut::from(value.as_ref());
    if rev.patch_fixed_ascii(&mut buf, off).is_err() {
        return Err(invalid);
    }
    Ok(buf.freeze())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    use std::cell::Cell;
    use std::rc::Rc;

    use rk_store_api::INITIAL_REVISION;
    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::checkpoint::{MemCheckpointStore, encode_checkpoint};

    fn mem(segment_len: u64, slots: u32) -> MemStore {
        MemStore::new(Geometry { segment_len, slots }).unwrap()
    }

    fn cfg(retain: usize) -> RaftConfig {
        RaftConfig {
            checkpoint_every_entries: 0,
            retain_checkpoints: retain,
            ..RaftConfig::default()
        }
    }

    fn put<S: BlockStore>(
        core: &mut RaftCore<S>,
        ck: &mut dyn CheckpointStore,
        k: &str,
        v: &[u8],
    ) -> Revision {
        let mut slots = vec![Slot::new(Proposal::Txn(TxnRequest::put(
            k.to_owned(),
            v.to_vec(),
        )))];
        core.propose(&mut slots, ck);
        match slots[0].outcome.take() {
            Some(Ok(ProposalResult::Txn(TxnOutcome::Committed { rev, .. }))) => rev,
            other => panic!("{other:?}"),
        }
    }

    fn compact<S: BlockStore>(
        core: &mut RaftCore<S>,
        ck: &mut dyn CheckpointStore,
        rev: Revision,
    ) -> Revision {
        let mut slots = vec![Slot::new(Proposal::Compact(rev))];
        core.propose(&mut slots, ck);
        match slots[0].outcome.take() {
            Some(Ok(ProposalResult::Compact(r))) => r,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn stale_background_checkpoint_never_lands_behind_a_newer_inline_one() {
        let mut wal = mem(16 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        for i in 0..5 {
            put(&mut core, &mut ck, &format!("/a/{i}"), b"1");
        }
        // Background job A pinned, but delayed (still queued on the checkpoint thread).
        let job_a = core.begin_checkpoint();
        for i in 0..5 {
            put(&mut core, &mut ck, &format!("/b/{i}"), b"2");
        }
        // Inline (RingFull-style) checkpoint B publishes first and advances the floor.
        let b = core.checkpoint_sync_retaining(&mut ck, 1).unwrap();
        assert!(b.index() > job_a.index());
        assert_eq!(core.wal_compacted_index(), b.index());
        // The older job is dropped cleanly: nothing written, nothing pruned.
        assert_eq!(
            job_a.run(&mut ck).unwrap(),
            CheckpointRun::Superseded(b.index())
        );
        assert_eq!(ck.list().unwrap(), vec![b.index()]);
        let rev = core.mvcc().current_revision();
        drop(core);
        let (core, report) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        assert_eq!(report.checkpoint_index, Some(b.index()));
        assert_eq!(core.mvcc().current_revision(), rev);
    }

    #[test]
    fn foreign_checkpoint_token_is_refused() {
        let (mut w1, mut w2) = (mem(64 * 1024, 4), mem(64 * 1024, 4));
        let (mut c1, mut c2) = (MemCheckpointStore::default(), MemCheckpointStore::default());
        let (mut core1, _) = RaftCore::open(&mut w1, &mut c1, cfg(2)).unwrap();
        let (mut core2, _) = RaftCore::open(&mut w2, &mut c2, cfg(2)).unwrap();
        assert_ne!(core1.instance_id(), core2.instance_id());
        for i in 0..4 {
            put(&mut core1, &mut c1, &format!("/x/{i}"), b"v");
        }
        let done = core1.checkpoint_sync(&mut c1).unwrap();
        let floor = core2.wal_compacted_index();
        let e = core2.finish_checkpoint(done).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ForeignCheckpoint);
        assert_eq!(core2.wal_compacted_index(), floor);
        assert_eq!(core2.checkpoint_index(), 0);
        // Its own token is accepted (idempotently).
        core1.finish_checkpoint(done).unwrap();
        assert!(core1.wal_compacted_index() <= done.index());
    }

    #[test]
    fn explicit_compaction_survives_fallback_from_newest_to_older_checkpoint() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let mut revs = Vec::new();
        let (a, b) = {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            for i in 0..5 {
                revs.push(put(&mut core, &mut ck, &format!("/c/{i}"), b"1"));
            }
            let a = core.checkpoint_sync(&mut ck).unwrap().index();
            for i in 5..8 {
                revs.push(put(&mut core, &mut ck, &format!("/c/{i}"), b"1"));
            }
            let b = core.checkpoint_sync(&mut ck).unwrap().index();
            (a, b)
        };
        // Restored from B: the live floor is B's head (implicit restore floor), the
        // replicated floor is still the initial one.
        let target = revs[5];
        {
            let (mut core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            assert_eq!(report.checkpoint_index, Some(b));
            assert!(core.mvcc().compacted_revision() >= revs[7]);
            assert_eq!(core.compacted_rev(), NEVER_COMPACTED);
            let next = core.next_index();
            let floor = compact(&mut core, &mut ck, target);
            assert!(floor >= target);
            // Logged although the live floor already covered it.
            assert_eq!(core.next_index(), next + 1, "a Compact entry was written");
            assert_eq!(core.compacted_rev(), target);
            // A repeat at or below the replicated floor writes nothing.
            compact(&mut core, &mut ck, target);
            assert_eq!(core.next_index(), next + 1);
        }
        // B rots: fall back to A + WAL replay, which must reproduce the compaction.
        let raw = ck.bytes_mut(b).unwrap();
        raw[20] ^= 0x10;
        let (core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, Some(a));
        assert_eq!(report.skipped_checkpoints, vec![b]);
        assert!(core.mvcc().compacted_revision() >= target);
        assert_eq!(core.compacted_rev(), target);
        assert!(matches!(
            core.mvcc().get_sync(b"/c/0", Some(revs[4])),
            Err(StoreError::Compacted { .. })
        ));
    }

    /// An acknowledged `compact(INITIAL_REVISION)` — the empty-store revision, equal to a
    /// fresh store's live floor (what `rk-etcd-shim` issues for etcd `Compact(2)` right
    /// after the first write) — is logged and survives a WAL-only reopen, so it stays
    /// distinguishable from "never compacted".
    #[test]
    fn compaction_at_initial_floor_is_logged_and_survives_wal_only_reopen() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let initial = Revision(INITIAL_REVISION);
        {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            assert_eq!(core.compacted_rev(), NEVER_COMPACTED);
            let first = put(&mut core, &mut ck, "/k", b"1");
            assert_eq!(first, Revision(INITIAL_REVISION + 1));
            assert_eq!(core.mvcc().compacted_revision(), initial);
            // Below the revision space: answered, nothing logged.
            let next = core.next_index();
            assert_eq!(compact(&mut core, &mut ck, Revision(1)), initial);
            assert_eq!(core.next_index(), next);
            assert_eq!(core.compacted_rev(), NEVER_COMPACTED);
            // At the live floor: logged although it does not move the live floor.
            assert_eq!(compact(&mut core, &mut ck, initial), initial);
            assert_eq!(core.next_index(), next + 1, "a Compact entry was written");
            assert_eq!(core.compacted_rev(), initial);
            assert_eq!(
                core.compacted_rev_handle().load(Ordering::Acquire),
                INITIAL_REVISION
            );
            // A repeat writes nothing.
            compact(&mut core, &mut ck, initial);
            assert_eq!(core.next_index(), next + 1);
        }
        assert!(ck.list().unwrap().is_empty(), "WAL-only: no checkpoint");
        let (core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, None);
        assert_eq!(core.compacted_rev(), initial);
        assert_eq!(
            core.compacted_rev_handle().load(Ordering::Acquire),
            INITIAL_REVISION
        );
        assert_eq!(
            core.mvcc().current_revision(),
            Revision(INITIAL_REVISION + 1)
        );
        drop(core);
        // A reopen of a never-compacted store still reports `NEVER_COMPACTED`.
        let mut wal2 = mem(64 * 1024, 4);
        let mut ck2 = MemCheckpointStore::default();
        {
            let (mut core, _) = RaftCore::open(&mut wal2, &mut ck2, cfg(2)).unwrap();
            put(&mut core, &mut ck2, "/k", b"1");
        }
        let (core, _) = RaftCore::open(&mut wal2, &mut ck2, cfg(2)).unwrap();
        assert_eq!(core.compacted_rev(), NEVER_COMPACTED);
    }

    /// `MemStore` whose durable writes fail with `EIO` once armed.
    struct Flaky<'a> {
        inner: &'a mut MemStore,
        fail: Rc<Cell<bool>>,
    }

    impl BlockStore for Flaky<'_> {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            if self.fail.get() {
                return Err(rk_wal::error::err(WalErrorKind::Io, "injected EIO"));
            }
            self.inner.write_durable(slot, offset, data)
        }
    }

    #[test]
    fn eio_fails_every_waiter_of_the_commit_with_uncertain_write() {
        let mut wal = mem(64 * 1024, 4);
        let fail = Rc::new(Cell::new(false));
        let mut ck = MemCheckpointStore::default();
        let flaky = Flaky {
            inner: &mut wal,
            fail: Rc::clone(&fail),
        };
        let (mut core, _) = RaftCore::open(flaky, &mut ck, cfg(2)).unwrap();
        let prior = put(&mut core, &mut ck, "/e/0", b"0");
        fail.set(true);
        let mut slots = vec![
            // Read only durable state: answered early, before the WAL write.
            Slot::new(Proposal::Txn(TxnRequest::create("/e/0", "dup"))),
            Slot::new(Proposal::Txn(TxnRequest::put("/e/1", "1"))),
            // Conflicts with the tentative put above: waits on the same WAL commit.
            Slot::new(Proposal::Txn(TxnRequest::create("/e/1", "2"))),
            Slot::new(Proposal::Txn(TxnRequest::delete("/e/missing", None))),
        ];
        core.propose(&mut slots, &mut ck);
        assert!(matches!(
            slots[0].outcome,
            Some(Ok(ProposalResult::Txn(TxnOutcome::Conflict { .. })))
        ));
        assert!(slots[0].early);
        for s in &slots[1..] {
            assert_eq!(s.outcome, Some(Err(StoreError::UncertainWrite)), "{s:?}");
        }
        assert!(core.is_poisoned());
        assert_eq!(core.mvcc().current_revision(), prior, "nothing applied");
    }

    #[test]
    fn oversized_round_commits_its_largest_fitting_prefixes_in_order() {
        // 3 x 16 KiB ring: 48 proposals of ~1.5 KiB can never share one WAL write.
        let mut wal = mem(16 * 1024, 3);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        let base = core.mvcc().current_revision().get();
        let mut slots: Vec<Slot> = (0..48u32)
            .map(|i| {
                Slot::new(Proposal::Txn(TxnRequest::put(
                    format!("/o/{}", i % 5),
                    vec![b'x'; 1500],
                )))
            })
            .collect();
        core.propose(&mut slots, &mut ck);
        for (i, s) in slots.iter().enumerate() {
            match &s.outcome {
                Some(Ok(ProposalResult::Txn(TxnOutcome::Committed { rev, .. }))) => {
                    assert_eq!(rev.get(), base + 1 + i as u64, "in order, dense");
                }
                other => panic!("slot {i}: {other:?}"),
            }
        }
        assert!(core.wal().stats().ring_full > 0);
        let snap = core.mvcc().snapshot();
        assert_eq!(snap.get(b"/o/0").unwrap().version, 10);
    }

    #[test]
    fn max_version_entry_is_refused_past_the_ceiling_and_checkpoints_and_recovers() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let head = Revision(INITIAL_REVISION + 3);
        let entry = KvEntry {
            key: Bytes::from_static(b"/v"),
            value: Bytes::from_static(b"x"),
            create_rev: Revision(INITIAL_REVISION + 1),
            mod_rev: head,
            version: MAX_KEY_VERSION - 1,
        };
        let meta = CheckpointMeta {
            term: 1,
            applied_index: 0,
            current_rev: head,
            compacted_rev: Revision(INITIAL_REVISION),
        };
        let mut raw = Vec::new();
        encode_checkpoint(&meta, &mut [entry].iter(), &mut raw).unwrap();
        ck.publish(0, &raw).unwrap();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        put(&mut core, &mut ck, "/v", b"y");
        assert_eq!(
            core.mvcc().snapshot().get(b"/v").unwrap().version,
            MAX_KEY_VERSION
        );
        let next = core.next_index();
        let rev = core.mvcc().current_revision();
        let mut slots = vec![Slot::new(Proposal::Txn(TxnRequest::put("/v", "z")))];
        core.propose(&mut slots, &mut ck);
        assert!(matches!(
            slots[0].outcome,
            Some(Err(StoreError::Transient(_)))
        ));
        assert_eq!(core.next_index(), next, "nothing logged");
        assert_eq!(core.mvcc().current_revision(), rev, "no revision burnt");
        assert!(!core.is_poisoned());
        // The committed max-version entry checkpoints, and both recovery paths (from
        // that checkpoint, and from the older one + WAL replay) accept it.
        let done = core.checkpoint_sync(&mut ck).unwrap();
        drop(core);
        let (core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, Some(done.index()));
        assert_eq!(
            core.mvcc().snapshot().get(b"/v").unwrap().version,
            MAX_KEY_VERSION
        );
        assert_eq!(core.mvcc().current_revision(), rev);
        drop(core);
        ck.bytes_mut(done.index()).unwrap()[20] ^= 0x01;
        let (core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.skipped_checkpoints, vec![done.index()]);
        assert_eq!(
            core.mvcc().snapshot().get(b"/v").unwrap().version,
            MAX_KEY_VERSION
        );
    }

    #[test]
    fn corrupt_checkpoint_above_wal_head_never_poisons_the_publish_gate() {
        // 3 x 16 KiB ring: RingFull relief needs a working inline checkpoint.
        let mut wal = mem(16 * 1024, 3);
        let mut ck = MemCheckpointStore::default();
        {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            put(&mut core, &mut ck, "/g/0", b"0");
        }
        // Garbage named far above the WAL head (bit rot / a foreign file).
        let bogus = 1_000_000;
        ck.publish(bogus, b"not a checkpoint").unwrap();
        let (mut core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.skipped_checkpoints, vec![bogus]);
        assert!(core.wal_durable_index() < bogus);
        // A checkpoint below the bogus index still publishes (not `Superseded`).
        let done = core.checkpoint_sync(&mut ck).unwrap();
        assert!(done.index() < bogus);
        assert_eq!(core.checkpoint_index(), done.index());
        // And ring relief keeps working: far more data than the ring holds commits.
        for i in 0..64u32 {
            put(&mut core, &mut ck, &format!("/g/{}", i % 7), &[b'x'; 1500]);
        }
        assert!(core.wal().stats().ring_full > 0);
        assert!(core.checkpoint_index() > done.index());
        assert!(!ck.list().unwrap().contains(&bogus));
    }

    /// Checkpoint store whose `remove` of the `sticky` indexes always fails (a
    /// read-only / immutable file the pruner cannot unlink).
    struct StickyCkpts {
        inner: MemCheckpointStore,
        sticky: Vec<u64>,
    }

    impl CheckpointStore for StickyCkpts {
        fn bind(&mut self, owner: u64) {
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.publish(index, bytes)
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            if self.sticky.contains(&index) {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            self.inner.remove(index)
        }
    }

    /// Checkpoint store whose `read` of the `broken` indexes fails with a real `EIO`
    /// (and which records every `remove`).
    #[derive(Default)]
    struct EioCkpts {
        inner: MemCheckpointStore,
        broken: Vec<u64>,
        removed: Vec<u64>,
    }

    impl CheckpointStore for EioCkpts {
        fn bind(&mut self, owner: u64) {
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            if self.broken.contains(&index) {
                return Err(std::io::Error::from_raw_os_error(5));
            }
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.publish(index, bytes)
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            self.removed.push(index);
            self.inner.remove(index)
        }
    }

    /// Astra 6.2 R4 P1-1: with `strict_checkpoint_recovery`, a transient `EIO` on the
    /// newest checkpoint fails the open **before** any checkpoint is pruned and before
    /// the WAL gets a term-start `Noop`; the default (lenient) open keeps skipping it.
    #[test]
    fn strict_recovery_fails_before_pruning_or_writing_the_wal() {
        let strict = RaftConfig {
            strict_checkpoint_recovery: true,
            ..cfg(2)
        };
        let mut wal = mem(16 * 1024, 4);
        let mut ck = EioCkpts::default();
        let durable = {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            put(&mut core, &mut ck, "/s/0", b"0");
            core.checkpoint_sync(&mut ck).unwrap();
            put(&mut core, &mut ck, "/s/1", b"1");
            core.wal_durable_index()
        };
        let newest = ck.inner.list().unwrap().into_iter().max().unwrap();
        ck.broken = vec![newest];
        ck.removed.clear();
        let e = RaftCore::open(&mut wal, &mut ck, strict).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert!(ck.removed.is_empty(), "nothing pruned: {:?}", ck.removed);
        assert!(ck.inner.list().unwrap().contains(&newest));
        // The transient error clears: the strict open loads it and replays exactly the
        // entries that were durable before — the refused open wrote no `Noop`.
        ck.broken.clear();
        let (core, report) = RaftCore::open(&mut wal, &mut ck, strict).unwrap();
        assert_eq!(report.checkpoint_index, Some(newest));
        assert_eq!(report.last_replayed_index, durable);
        assert!(report.skipped_checkpoints.is_empty());
        drop(core);
        // Lenient default: a read error (`EIO`) still refuses open without pruning so an
        // uninspected (potentially future-format) checkpoint is never deleted; genuine CRC
        // corruption is still skipped via older checkpoint + WAL replay.
        ck.broken = vec![newest];
        ck.removed.clear();
        let e = RaftCore::open(&mut wal, &mut ck, cfg(2)).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert!(
            ck.removed.is_empty(),
            "EIO must not prune: {:?}",
            ck.removed
        );
        assert!(ck.inner.list().unwrap().contains(&newest));
        ck.broken.clear();
        ck.inner.bytes_mut(newest).unwrap()[10] ^= 0x01;
        let (_core, lenient) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(lenient.skipped_checkpoints, vec![newest]);
        // No checkpoint at all: a strict open refuses before creating anything.
        let mut fresh = mem(16 * 1024, 4);
        let mut none = MemCheckpointStore::default();
        let e = RaftCore::open(&mut fresh, &mut none, strict).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(fresh.writes(), 0, "WAL untouched");
    }

    /// Astra 6.2 R5 P1-1: the preflighted checkpoint vanished while an older valid one
    /// remains — `required_checkpoint_index` refuses before the WAL is written or the
    /// older checkpoint is touched (never a silent fall back to it).
    #[test]
    fn required_checkpoint_index_refuses_an_older_fallback() {
        let mut wal = mem(16 * 1024, 4);
        let mut ck = EioCkpts::default();
        {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            put(&mut core, &mut ck, "/r/0", b"0");
            core.checkpoint_sync(&mut ck).unwrap();
            put(&mut core, &mut ck, "/r/1", b"1");
            core.checkpoint_sync(&mut ck).unwrap();
        }
        let mut idx = ck.inner.list().unwrap();
        idx.sort_unstable();
        let (older, newest) = (idx[idx.len() - 2], idx[idx.len() - 1]);
        ck.inner.remove(newest).unwrap();
        ck.removed.clear();
        let writes = wal.writes();
        let pinned = RaftConfig {
            strict_checkpoint_recovery: true,
            required_checkpoint_index: Some(newest),
            ..cfg(2)
        };
        let e = RaftCore::open(&mut wal, &mut ck, pinned).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(wal.writes(), writes, "no term-start Noop written");
        assert!(ck.removed.is_empty(), "nothing pruned: {:?}", ck.removed);
        assert!(ck.inner.list().unwrap().contains(&older), "older untouched");
    }

    #[test]
    fn pruning_never_deletes_the_checkpoint_it_just_published() {
        // 3 x 16 KiB ring: RingFull relief (`retain = 1`) must recycle the WAL.
        let mut wal = mem(16 * 1024, 3);
        let bogus = 1_000_000;
        let mut ck = StickyCkpts {
            inner: MemCheckpointStore::default(),
            sticky: vec![bogus],
        };
        {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
            put(&mut core, &mut ck, "/r/0", b"0");
        }
        // A corrupt `.chk` named far above the WAL head that open cannot remove.
        ck.inner.publish(bogus, b"not a checkpoint").unwrap();
        let (mut core, report) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        assert_eq!(report.skipped_checkpoints, vec![bogus]);
        assert!(
            ck.list().unwrap().contains(&bogus),
            "removal failed: still listed"
        );
        // Inline `retain = 1`: the just-published checkpoint survives its own pruning.
        let done = core.checkpoint_sync_retaining(&mut ck, 1).unwrap();
        assert!(done.index() < bogus);
        let listed = ck.list().unwrap();
        assert!(
            listed.contains(&done.index()),
            "acknowledged checkpoint pruned: {listed:?}"
        );
        assert!(
            listed.contains(&bogus),
            "never touches entries above the published one"
        );
        assert_eq!(core.wal_compacted_index(), done.index());
        // RingFull relief (`retain = 1`) over and over: every acknowledged checkpoint
        // stays on disk while the WAL floor advances to it and segments recycle.
        for i in 0..96u32 {
            put(&mut core, &mut ck, &format!("/r/{}", i % 7), &[b'x'; 1500]);
            let at = core.checkpoint_index();
            assert!(
                ck.list().unwrap().contains(&at),
                "relief checkpoint {at} pruned"
            );
            assert!(core.wal_compacted_index() <= at);
        }
        assert!(core.wal().stats().ring_full > 0);
        let last = core.checkpoint_index();
        assert!(last > done.index());
        assert!(core.wal_compacted_index() > done.index(), "WAL recycled");
        let rev = core.mvcc().current_revision();
        let value = core.mvcc().snapshot().get(b"/r/0").unwrap().value.clone();
        drop(core);
        // Recovery after the WAL recycled: restored from the newest acknowledged
        // checkpoint, the corrupt one skipped again.
        let (core, report) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        assert_eq!(report.checkpoint_index, Some(last));
        assert_eq!(report.skipped_checkpoints, vec![bogus]);
        assert_eq!(core.mvcc().current_revision(), rev);
        assert_eq!(core.mvcc().snapshot().get(b"/r/0").unwrap().value, value);
    }

    #[test]
    fn retention_counts_only_verified_checkpoints() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = StickyCkpts {
            inner: MemCheckpointStore::default(),
            sticky: Vec::new(),
        };
        let (a, b) = {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            put(&mut core, &mut ck, "/q/0", b"0");
            let a = core.checkpoint_sync(&mut ck).unwrap().index();
            put(&mut core, &mut ck, "/q/1", b"1");
            let b = core.checkpoint_sync(&mut ck).unwrap().index();
            (a, b)
        };
        // B rots and cannot be removed: A is the only verified fallback.
        ck.inner.bytes_mut(b).unwrap()[20] ^= 0x10;
        ck.sticky.push(b);
        let (mut core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, Some(a));
        assert_eq!(report.skipped_checkpoints, vec![b]);
        put(&mut core, &mut ck, "/q/2", b"2");
        let c = core.checkpoint_sync(&mut ck).unwrap();
        // `retain = 2` = C + the newest *verified* older one (A), never corrupt B.
        let listed = ck.list().unwrap();
        assert!(
            listed.contains(&c.index()) && listed.contains(&a),
            "{listed:?}"
        );
        assert_eq!(
            c.floor(),
            a,
            "floor covers A (and the undeletable B above it)"
        );
    }

    #[test]
    fn checkpoint_republished_over_an_unverified_file_counts_as_verified() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = StickyCkpts {
            inner: MemCheckpointStore::default(),
            sticky: Vec::new(),
        };
        let n = {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            put(&mut core, &mut ck, "/n/0", b"0");
            // Reopen adds a noop, then two puts reach `n`.
            core.next_index() + 2
        };
        // Garbage at `n` (above the WAL head) that open cannot remove: unverified.
        ck.inner.publish(n, b"not a checkpoint").unwrap();
        ck.sticky.push(n);
        let (mut core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.skipped_checkpoints, vec![n]);
        while core.next_index() <= n {
            let key = format!("/n/{}", core.next_index());
            put(&mut core, &mut ck, &key, b"1");
        }
        // A valid checkpoint now replaces the corrupt file at `n`.
        let at_n = core.checkpoint_sync(&mut ck).unwrap();
        assert_eq!(at_n.index(), n);
        ck.sticky.clear();
        put(&mut core, &mut ck, "/n/next", b"2");
        let next = core.checkpoint_sync(&mut ck).unwrap();
        assert_eq!(next.index(), n + 1);
        // `retain = 2` = N + 1 and the (now verified) N: never pruned as unverified.
        let listed = ck.list().unwrap();
        assert_eq!(listed, vec![n, n + 1], "repaired checkpoint pruned");
        assert_eq!(next.floor(), n);
        drop(core);
        // N + 1 rots: recovery falls back to the repaired N + WAL replay.
        ck.inner.bytes_mut(n + 1).unwrap()[20] ^= 0x10;
        let (_core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, Some(n));
    }

    /// WAL store whose durable writes **panic** once armed.
    struct PanicWal {
        inner: MemStore,
        armed: Rc<Cell<bool>>,
    }

    impl BlockStore for PanicWal {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            if self.armed.get() {
                panic!("injected WAL device panic during the term-start noop");
            }
            self.inner.write_durable(slot, offset, data)
        }
    }

    /// Checkpoint handle recording every `bind` it receives.
    struct BindLog<'a> {
        inner: &'a mut MemCheckpointStore,
        binds: Vec<u64>,
    }

    impl CheckpointStore for BindLog<'_> {
        fn bind(&mut self, owner: u64) {
            self.binds.push(owner);
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            self.inner.publish(index, bytes)
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            self.inner.remove(index)
        }
    }

    #[test]
    fn panicking_open_restores_the_checkpoint_handle_binding() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        put(&mut core, &mut ck, "/b/0", b"0");
        let owner = core.instance_id();
        assert_eq!(ck.bound_owner(), owner);
        // A second open sharing the handle recovers fine, binds, then its device
        // panics in `write_durable` while appending the term-start noop.
        let armed = Rc::new(Cell::new(false));
        let other = {
            let mut inner = mem(64 * 1024, 4);
            let mut scratch = MemCheckpointStore::default();
            drop(RaftCore::open(&mut inner, &mut scratch, cfg(2)).unwrap());
            PanicWal {
                inner,
                armed: Rc::clone(&armed),
            }
        };
        armed.set(true);
        let mut log = BindLog {
            inner: &mut ck,
            binds: Vec::new(),
        };
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(RaftCore::open(other, &mut log, cfg(2)));
        }));
        assert!(unwound.is_err(), "the noop write panicked");
        // Bound to the opening core (recovery succeeded), then restored by the unwind.
        assert_eq!(log.binds.len(), 2, "{:?}", log.binds);
        assert_ne!(log.binds[0], owner);
        assert_eq!(log.binds[1], owner);
        assert_eq!(ck.bound_owner(), owner, "binding restored on unwind");
        // The live core still checkpoints through its handle.
        let done = core.checkpoint_sync(&mut ck).unwrap();
        assert_eq!(core.checkpoint_index(), done.index());
    }

    #[test]
    fn panicking_bind_restores_previous_owner_on_unwind() {
        /// Checkpoint store that assigns the new owner and panics once before returning.
        struct PanicOnceBind<'a> {
            inner: &'a mut MemCheckpointStore,
            panic_next: bool,
        }
        impl CheckpointStore for PanicOnceBind<'_> {
            fn bind(&mut self, owner: u64) {
                self.inner.bind(owner);
                if self.panic_next {
                    self.panic_next = false;
                    panic!("injected panic after owner assignment in bind");
                }
            }
            fn bound_owner(&self) -> u64 {
                self.inner.bound_owner()
            }
            fn list(&mut self) -> std::io::Result<Vec<u64>> {
                self.inner.list()
            }
            fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
                self.inner.read(index, max_len)
            }
            fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
                self.inner.publish(index, bytes)
            }
            fn remove(&mut self, index: u64) -> std::io::Result<()> {
                self.inner.remove(index)
            }
        }

        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        let owner = core.instance_id();
        put(&mut core, &mut ck, "/b/0", b"v");
        let mut panic_ck = PanicOnceBind {
            inner: &mut ck,
            panic_next: true,
        };
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(RaftCore::open(mem(64 * 1024, 4), &mut panic_ck, cfg(2)));
        }));
        assert!(unwound.is_err(), "bind panicked after recording new owner");
        assert_eq!(ck.bound_owner(), owner, "unwind restored previous owner");
        let done = core.checkpoint_sync(&mut ck).unwrap();
        assert_eq!(core.checkpoint_index(), done.index());
    }

    /// WAL store whose every read fails: `WalEngine::open` (recovery) is refused.
    struct UnreadableWal(MemStore);

    impl BlockStore for UnreadableWal {
        fn geometry(&self) -> Geometry {
            self.0.geometry()
        }
        fn read_at(&mut self, _: u32, _: u64, _: &mut [u8]) -> rk_wal::Result<()> {
            Err(rk_wal::error::err(WalErrorKind::Io, "injected read EIO"))
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            self.0.write_durable(slot, offset, data)
        }
    }

    #[test]
    fn failed_open_never_steals_the_checkpoint_handle_from_the_live_core() {
        let mut wal = mem(16 * 1024, 3);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        put(&mut core, &mut ck, "/s/0", b"0");
        assert_eq!(ck.bound_owner(), core.instance_id());
        // A second open sharing the handle fails in WAL recovery (stand-in for a
        // contended `flock` or a corrupt WAL).
        assert!(RaftCore::open(UnreadableWal(mem(16 * 1024, 3)), &mut ck, cfg(1)).is_err());
        assert_eq!(ck.bound_owner(), core.instance_id(), "binding untouched");
        // The live core still checkpoints, inline and through RingFull relief.
        let done = core.checkpoint_sync(&mut ck).unwrap();
        assert_eq!(core.checkpoint_index(), done.index());
        for i in 0..64u32 {
            put(&mut core, &mut ck, &format!("/s/{}", i % 5), &[b'y'; 1500]);
        }
        assert!(core.wal().stats().ring_full > 0);
        assert!(core.checkpoint_index() > done.index());
    }

    #[test]
    fn checkpoint_job_never_publishes_into_another_cores_store() {
        let (mut w1, mut w2) = (mem(64 * 1024, 4), mem(64 * 1024, 4));
        let (mut c1, mut c2) = (MemCheckpointStore::default(), MemCheckpointStore::default());
        let (mut core1, _) = RaftCore::open(&mut w1, &mut c1, cfg(2)).unwrap();
        let (_core2, _) = RaftCore::open(&mut w2, &mut c2, cfg(2)).unwrap();
        for i in 0..4 {
            put(&mut core1, &mut c1, &format!("/j/{i}"), b"v");
        }
        let before = c2.list().unwrap();
        let e = core1.begin_checkpoint().run(&mut c2).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ForeignCheckpoint);
        assert_eq!(c2.list().unwrap(), before, "nothing published into B");
        // An unbound handle (e.g. a copy of A's own store) is refused the same way.
        let mut copy = c1.clone();
        let e = core1.begin_checkpoint().run(&mut copy).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ForeignCheckpoint);
        // Its own bound handle works.
        assert!(matches!(
            core1.begin_checkpoint().run(&mut c1).unwrap(),
            CheckpointRun::Published(_)
        ));
    }

    /// Legacy v1 empty-store checkpoints (`version = 1`, `current_rev == INITIAL_REVISION`,
    /// `compacted_rev == INITIAL_REVISION`) normalize to `NEVER_COMPACTED`, while a current
    /// v2 checkpoint taken after an explicit `Compact(INITIAL_REVISION)` on a fresh store
    /// preserves `compacted_rev == INITIAL_REVISION` verbatim across reopen.
    #[test]
    fn legacy_v1_empty_checkpoint_normalizes_while_v2_explicit_initial_compact_persists() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let initial = Revision(INITIAL_REVISION);
        let (term, applied_index) = {
            let (core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            assert_eq!(core.mvcc().current_revision(), initial);
            assert_eq!(core.compacted_rev(), NEVER_COMPACTED);
            (core.term(), core.applied_index())
        };
        let legacy_meta = CheckpointMeta {
            term,
            applied_index,
            current_rev: initial,
            compacted_rev: initial,
        };
        let mut raw = Vec::new();
        encode_checkpoint(&legacy_meta, &mut std::iter::empty(), &mut raw).unwrap();
        // Rewrite header version to legacy v1 and recompute trailing CRC32C.
        assert_eq!(
            u16::from_le_bytes([raw[4], raw[5]]),
            crate::CHECKPOINT_VERSION_V2
        );
        raw[4..6].copy_from_slice(&crate::CHECKPOINT_VERSION_V1.to_le_bytes());
        let body_len = raw.len() - 4;
        let crc = rk_wal::crc32c(&raw[..body_len]);
        raw[body_len..].copy_from_slice(&crc.to_le_bytes());
        ck.publish(applied_index, &raw).unwrap();

        let (mut core, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, Some(applied_index));
        assert_eq!(core.mvcc().current_revision(), initial);
        assert_eq!(core.compacted_rev(), NEVER_COMPACTED);
        assert_eq!(
            core.compacted_rev_handle().load(Ordering::Acquire),
            NEVER_COMPACTED.get()
        );

        // Now explicitly compact a fresh empty store at `INITIAL_REVISION`, write a v2
        // checkpoint, and reopen: `compacted_rev` MUST remain `INITIAL_REVISION`.
        assert_eq!(compact(&mut core, &mut ck, initial), initial);
        assert_eq!(core.mvcc().current_revision(), initial);
        assert_eq!(core.compacted_rev(), initial);
        let done = core.checkpoint_sync(&mut ck).unwrap();
        drop(core);

        let (reopened, report) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
        assert_eq!(report.checkpoint_index, Some(done.index()));
        assert_eq!(reopened.mvcc().current_revision(), initial);
        assert_eq!(reopened.compacted_rev(), initial);
        assert_eq!(
            reopened.compacted_rev_handle().load(Ordering::Acquire),
            INITIAL_REVISION
        );
    }

    #[test]
    fn oversized_checkpoint_is_never_published() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let small = RaftConfig {
            max_checkpoint_bytes: 128,
            ..cfg(2)
        };
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, small).unwrap();
        put(&mut core, &mut ck, "/big", &[7u8; 512]);
        let e = core.checkpoint_sync(&mut ck).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo);
        assert!(ck.list().unwrap().is_empty());
    }

    /// `RaftCore::propose` answers a batch with one result per input op: the
    /// compare-only `Check` (planned away from the durable entry) keeps its position.
    #[test]
    fn propose_answers_check_ops_at_their_input_positions() {
        let mut wal = mem(16 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        let a = put(&mut core, &mut ck, "/c/a", b"a");
        let req = BatchTxnRequest::new(vec![
            BatchOp::check("/c/a", ExpectRev::Exact(a)),
            BatchOp::put("/c/b", "b"),
        ])
        .with_return_flags(TxnReturnFlags {
            return_prev: false,
            return_current: true,
        });
        let mut slots = vec![Slot::new(Proposal::Batch(req))];
        core.propose(&mut slots, &mut ck);
        let Some(Ok(ProposalResult::Batch(resp))) = slots[0].outcome.take() else {
            panic!("{:?}", slots[0].outcome);
        };
        assert_eq!(resp.results.len(), 2, "{resp:?}");
        assert!(!resp.results[0].mutated, "{resp:?}");
        assert!(resp.results[0].current.is_none(), "{resp:?}");
        assert!(resp.results[1].mutated, "{resp:?}");
        let b = resp.results[1].current.as_ref().unwrap();
        assert_eq!(b.key.as_ref(), b"/c/b");
        assert_eq!(b.mod_rev, resp.rev);
        // Trailing and repeated checks too.
        let req = BatchTxnRequest::new(vec![
            BatchOp::put("/c/b", "b2"),
            BatchOp::check("/c/a", ExpectRev::Exact(a)),
            BatchOp::check("/c/missing", ExpectRev::Absent),
        ]);
        let mut slots = vec![Slot::new(Proposal::Batch(req))];
        core.propose(&mut slots, &mut ck);
        let Some(Ok(ProposalResult::Batch(resp))) = slots[0].outcome.take() else {
            panic!("{:?}", slots[0].outcome);
        };
        let mutated: Vec<bool> = resp.results.iter().map(|r| r.mutated).collect();
        assert_eq!(mutated, [true, false, false], "{resp:?}");
    }

    #[test]
    fn batch_index_matches_sequential_planning_across_tombstones_and_checks() {
        let mut wal = mem(16 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        let base = put(&mut core, &mut ck, "/seed", b"seed");
        let mut t = Tentative {
            snap: core.mvcc.snapshot(),
            overlay: BTreeMap::new(),
            rev: base.get(),
            floor: 0,
            live_floor: 0,
            next_index: 1,
            dirty: false,
        };
        let rev = t.next_rev().unwrap();
        let mut ops: Vec<_> = (0..512)
            .map(|i| BatchOp::put(format!("/key/{i}"), "value"))
            .collect();
        ops.extend([
            BatchOp::delete("/seed"),
            BatchOp::delete("/seed"),
            BatchOp::check("/key/0", ExpectRev::Absent),
            BatchOp::put("/key/0", "second"),
            BatchOp::put("/seed", "recreated"),
            BatchOp::delete("/key/511"),
            BatchOp::put("/key/511", "again"),
            BatchOp::delete("/absent"),
        ]);
        let indexed = plan_batch(&t, &ops, rev).unwrap();
        assert!(t.overlay.is_empty());
        // Single-op plans use the linear path. Feed each change into the
        // tentative overlay before the next op, at the same batch revision.
        let mut expected = (Vec::new(), Vec::new());
        for op in &ops {
            let (entry, changes) = plan_batch(&t, std::slice::from_ref(op), rev).unwrap();
            t.overlay.extend(changes.iter().cloned());
            expected.0.extend(entry);
            expected.1.extend(changes);
        }
        assert_eq!(indexed, expected);
    }

    /// R4 review `P1-8`: a 16,384-op batch (1 put + 16,383 checks, then
    /// interleaved puts/checks) is re-aligned exactly by `apply_round` in one
    /// forward pass; the checks never reach the durable entry (the WAL only
    /// carries the planned mutations).
    #[test]
    fn propose_aligns_huge_check_batches_in_linear_time() {
        const N: usize = 16_384;
        let mut wal = mem(16 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
        let a = put(&mut core, &mut ck, "/c/a", b"a");
        let started = std::time::Instant::now();
        let mut ops: Vec<BatchOp> = (0..N / 2)
            .map(|_| BatchOp::check("/c/a", ExpectRev::Exact(a)))
            .collect();
        ops.push(BatchOp::put("/c/b", "b"));
        ops.extend((N / 2 + 1..N).map(|_| BatchOp::check("/c/a", ExpectRev::Exact(a))));
        let req = BatchTxnRequest::new(ops).with_return_flags(TxnReturnFlags {
            return_prev: false,
            return_current: true,
        });
        let mut slots = vec![Slot::new(Proposal::Batch(req))];
        core.propose(&mut slots, &mut ck);
        let Some(Ok(ProposalResult::Batch(resp))) = slots[0].outcome.take() else {
            panic!("{:?}", slots[0].outcome);
        };
        assert_eq!(resp.results.len(), N);
        for (i, r) in resp.results.iter().enumerate() {
            assert_eq!(r.mutated, i == N / 2, "slot {i}");
            assert_eq!(r.current.is_some(), i == N / 2, "slot {i}");
        }
        assert_eq!(
            resp.results[N / 2].current.as_ref().unwrap().key.as_ref(),
            b"/c/b"
        );

        // Interleaved: every 512th op is a put of a distinct key (the durable
        // entry carries only those 32 puts).
        let ops: Vec<BatchOp> = (0..N)
            .map(|i| {
                if i % 512 == 3 {
                    BatchOp::put(format!("/c/k{i}"), "v")
                } else {
                    BatchOp::check("/c/a", ExpectRev::Exact(a))
                }
            })
            .collect();
        let mut slots = vec![Slot::new(Proposal::Batch(BatchTxnRequest::new(ops)))];
        core.propose(&mut slots, &mut ck);
        let Some(Ok(ProposalResult::Batch(resp))) = slots[0].outcome.take() else {
            panic!("{:?}", slots[0].outcome);
        };
        assert_eq!(resp.results.len(), N);
        let ok = resp
            .results
            .iter()
            .enumerate()
            .all(|(i, r)| r.mutated == (i % 512 == 3));
        assert!(ok);
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_secs(5),
            "aligning {N}-op batches took {took:?}"
        );
    }

    /// Blocker 1 regression (single-voter): with `retain_checkpoints = 1`, a valid newer
    /// checkpoint and an older CRC-valid v3 checkpoint above `max_checkpoint_bytes` — or
    /// an older checkpoint returning a read error (`EIO`) — must refuse open and leave
    /// every checkpoint file intact and the WAL untouched.
    #[test]
    fn open_refuses_oversize_v3_or_unreadable_stale_checkpoint_and_preserves_all_files() {
        let mut wal = mem(64 * 1024, 4);
        let mut ck = MemCheckpointStore::default();
        let (old_idx, new_idx) = {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(2)).unwrap();
            put(&mut core, &mut ck, "/big", &[b'x'; 512]);
            let old_idx = core.checkpoint_sync(&mut ck).unwrap().index();
            // Delete the large key so the newer checkpoint is much smaller than the older one.
            let mut del = vec![Slot::new(Proposal::Txn(TxnRequest::delete("/big", None)))];
            core.propose(&mut del, &mut ck);
            let new_idx = core.checkpoint_sync(&mut ck).unwrap().index();
            (old_idx, new_idx)
        };
        assert!(new_idx > old_idx);
        let old_raw = ck.read(old_idx, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
        let new_raw = ck.read(new_idx, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap();
        assert!(old_raw.len() > new_raw.len() + 256);

        // Turn the older (large) checkpoint into a CRC-valid v3 checkpoint.
        let mut old_v3 = old_raw;
        old_v3[4..6].copy_from_slice(&3u16.to_le_bytes());
        let body = old_v3.len() - 4;
        let crc = rk_wal::crc32c(&old_v3[..body]);
        old_v3[body..].copy_from_slice(&crc.to_le_bytes());
        ck.publish(old_idx, &old_v3).unwrap();

        let cap = u64::try_from(new_raw.len() + 64).unwrap();
        let before_writes = wal.writes();
        let tight = RaftConfig {
            retain_checkpoints: 1,
            max_checkpoint_bytes: cap,
            ..cfg(1)
        };
        let e = RaftCore::open(&mut wal, &mut ck, tight).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert_eq!(wal.writes(), before_writes, "WAL untouched");
        let mut files = ck.list().unwrap();
        files.sort_unstable();
        assert_eq!(files, vec![old_idx, new_idx], "every checkpoint survives");
        assert_eq!(
            ck.read(old_idx, DEFAULT_MAX_CHECKPOINT_BYTES).unwrap(),
            old_v3
        );

        // Read error (`EIO`) on the older checkpoint outside `retain_checkpoints = 1` also
        // refuses open without pruning or writing the WAL.
        let mut eio = EioCkpts {
            inner: ck,
            broken: vec![old_idx],
            removed: Vec::new(),
        };
        let e = RaftCore::open(&mut wal, &mut eio, cfg(1)).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::CheckpointIo, "{e}");
        assert!(eio.removed.is_empty(), "nothing pruned: {:?}", eio.removed);
        assert_eq!(wal.writes(), before_writes, "WAL untouched on EIO");
        let mut files = eio.inner.list().unwrap();
        files.sort_unstable();
        assert_eq!(files, vec![old_idx, new_idx]);
    }

    /// Blocker 3 regression (single-voter): under `TruncateToPrefix`, when the surviving
    /// WAL prefix contains a CRC-valid future `RE` entry while another slot has a corrupt
    /// header, open must detect `UnsupportedFormat` before preparing or scrubbing the WAL
    /// (zero writes, every slot byte-identical).
    #[test]
    fn open_under_truncate_to_prefix_detects_future_entry_before_scrubbing() {
        let mut wal = mem(2 * 4096, 4);
        let mut ck = MemCheckpointStore::default();
        {
            let (mut core, _) = RaftCore::open(&mut wal, &mut ck, cfg(1)).unwrap();
            put(&mut core, &mut ck, "/a", b"1");
            put(&mut core, &mut ck, "/b", b"2");
        }
        // Replace slot 0's record (index 1, epoch 1, seq 1) with a CRC-valid future RE v2
        // entry, and corrupt slot 1's header so `TruncateToPrefix` would otherwise scrub it.
        let mut future_re = Vec::new();
        LogEntry {
            term: 1,
            index: 1,
            kind: EntryKind::Noop,
        }
        .encode_into(&mut future_re)
        .unwrap();
        future_re[2] = 2;
        let body = future_re.len() - 4;
        let ecrc = rk_wal::crc32c(&future_re[..body]);
        future_re[body..].copy_from_slice(&ecrc.to_le_bytes());

        let mut batch = BatchBuf::new();
        assert!(batch.push(WalRecordKind::Entry, &future_re));
        let mut frame = vec![0u8; rk_wal::frame::BLOCK];
        rk_wal::frame::encode_frame(&mut frame, 1, 1, 1, 1, batch.as_bytes()).unwrap();
        wal.image_mut(0).unwrap()[rk_wal::frame::BLOCK..2 * rk_wal::frame::BLOCK]
            .copy_from_slice(&frame);
        wal.image_mut(1).unwrap()[9] ^= 1;

        let before_images = wal.images().to_vec();
        let before_writes = wal.writes();
        let trunc = RaftConfig {
            chain_break: ChainBreakPolicy::TruncateToPrefix,
            ..cfg(1)
        };
        let e = RaftCore::open(&mut wal, &mut ck, trunc).err().unwrap();
        assert_eq!(e.kind(), ErrorKind::UnsupportedFormat, "{e}");
        assert_eq!(
            wal.writes(),
            before_writes,
            "zero WAL writes before refusal"
        );
        assert_eq!(
            wal.images(),
            before_images.as_slice(),
            "damaged slot must not be scrubbed"
        );
    }
}
