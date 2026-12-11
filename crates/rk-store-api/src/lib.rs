//! # `rk-store-api` — Tier 0 storage contract
//!
//! The zero-box, bytes-only storage contract shared by the RustKube store
//! (`rk-wal` + `rk-mvcc` + `rk-raft-store`, ADR-001/ADR-013), the API server and the
//! deterministic simulation harness (`rk-dst`).
//!
//! Design rules (Track 01 §2.3):
//! * **No `#[async_trait]`, no `Box<dyn Future>`.** Async methods return
//!   `impl Future + Send` (RPITIT); backends are selected by static enum dispatch.
//! * **No async-runtime lock-in.** Nothing here depends on Tokio; watch cursors are
//!   plain `poll_*` state machines.
//! * **Bytes only.** Values are opaque canonical `k8s\0` Protobuf / JSON [`Bytes`]; the
//!   store never parses objects. `resourceVersion` is stamped out-of-band from
//!   [`KvEntry::mod_rev`].
//! * **Fixed-width revisions (ADR-013).** Revisions start at [`INITIAL_REVISION`]
//!   (`10^12`) so every `resourceVersion` is exactly 13 ASCII digits and can be
//!   patched in place inside an encoded buffer without changing its length.

#![warn(missing_docs)]
#![deny(clippy::indexing_slicing)]
#![deny(clippy::redundant_clone)]

use core::fmt;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;

pub use bytes::Bytes;

pub mod compaction;

/// First revision of every RustKube store: `10^12` (13 ASCII digits, ADR-013).
///
/// An empty store reports `current_revision() == INITIAL_REVISION`; the first
/// committed write gets `INITIAL_REVISION + 1`.
pub const INITIAL_REVISION: u64 = 1_000_000_000_000;

/// Largest revision that still fits in [`REVISION_DIGITS`] ASCII digits.
pub const MAX_REVISION: u64 = 9_999_999_999_999;

/// Fixed width of the decimal `resourceVersion` encoding.
pub const REVISION_DIGITS: usize = 13;

/// A cluster-wide, monotonically increasing MVCC revision (`resourceVersion`).
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug)]
pub struct Revision(pub u64);

impl Revision {
    /// The genesis revision of an empty store.
    pub const INITIAL: Revision = Revision(INITIAL_REVISION);
    /// The largest representable fixed-width revision.
    pub const MAX: Revision = Revision(MAX_REVISION);

    /// Raw value.
    #[inline]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The next revision, or `None` once the 13-digit space is exhausted.
    #[inline]
    pub const fn next(self) -> Option<Revision> {
        if self.0 >= MAX_REVISION {
            None
        } else {
            Some(Revision(self.0 + 1))
        }
    }

    /// `true` when the revision renders as exactly [`REVISION_DIGITS`] digits.
    #[inline]
    pub const fn is_fixed_width(self) -> bool {
        self.0 >= INITIAL_REVISION && self.0 <= MAX_REVISION
    }

    /// Encode as exactly 13 ASCII digits (the on-wire `resourceVersion`).
    ///
    /// Uses a 200-byte two-digit lookup table (6 divisions instead of 13).
    pub fn to_fixed_ascii(self) -> Result<[u8; REVISION_DIGITS], RevisionError> {
        const TWO_DIGITS: &[u8; 200] = b"\
0001020304050607080910111213141516171819\
2021222324252627282930313233343536373839\
4041424344454647484950515253545556575859\
6061626364656667686970717273747576777879\
8081828384858687888990919293949596979899";

        if !self.is_fixed_width() {
            return Err(RevisionError::OutOfRange(self.0));
        }
        let mut out = [b'0'; REVISION_DIGITS];
        let mut v = self.0;
        let [first, tail @ ..] = &mut out;
        for dst in tail.chunks_exact_mut(2).rev() {
            let rem = (v % 100) as usize * 2;
            v /= 100;
            if let Some(pair) = TWO_DIGITS.get(rem..rem + 2) {
                dst.copy_from_slice(pair);
            }
        }
        *first = b'0' + v as u8;
        Ok(out)
    }

    /// Stamp this 13-digit ASCII `resourceVersion` in place at `offset..offset + 13`
    /// inside an already-encoded canonical Protobuf/JSON buffer (ADR-013).
    pub fn patch_fixed_ascii(self, buf: &mut [u8], offset: usize) -> Result<(), RevisionError> {
        let end = offset
            .checked_add(REVISION_DIGITS)
            .ok_or(RevisionError::BadWidth(0))?;
        let Some(dst) = buf.get_mut(offset..end) else {
            return Err(RevisionError::BadWidth(buf.len().saturating_sub(offset)));
        };
        let digits = self.to_fixed_ascii()?;
        dst.copy_from_slice(&digits);
        Ok(())
    }

    /// Parse a 13-digit ASCII `resourceVersion`.
    pub fn parse_fixed(raw: &[u8]) -> Result<Revision, RevisionError> {
        if raw.len() != REVISION_DIGITS {
            return Err(RevisionError::BadWidth(raw.len()));
        }
        let mut v: u64 = 0;
        for &b in raw {
            if !b.is_ascii_digit() {
                return Err(RevisionError::NotDigit(b));
            }
            v = v * 10 + u64::from(b - b'0');
        }
        let rev = Revision(v);
        if rev.is_fixed_width() {
            Ok(rev)
        } else {
            Err(RevisionError::OutOfRange(v))
        }
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Errors from fixed-width revision encoding / parsing.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RevisionError {
    /// Input was not exactly 13 bytes long.
    BadWidth(usize),
    /// Input contained a non-digit byte.
    NotDigit(u8),
    /// Value is outside `[10^12, 10^13)`.
    OutOfRange(u64),
}

impl fmt::Display for RevisionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RevisionError::BadWidth(n) => {
                write!(f, "revision must be {REVISION_DIGITS} digits, got {n}")
            }
            RevisionError::NotDigit(b) => write!(f, "revision contains non-digit byte 0x{b:02x}"),
            RevisionError::OutOfRange(v) => write!(f, "revision {v} outside fixed-width range"),
        }
    }
}

impl std::error::Error for RevisionError {}

/// Compare-and-swap precondition on a single key.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ExpectRev {
    /// Unconditional.
    Any,
    /// Key must not exist (Kubernetes `create`).
    Absent,
    /// Key must exist with exactly this `mod_rev` (`metadata.resourceVersion` precondition).
    Exact(Revision),
}

/// Controls which optional values [`TxnOutcome::Committed`] materializes.
///
/// Skipping `prev` on normal `PUT`/`Create` avoids decompressing or reading a
/// cold-tier previous value when the caller does not inspect `prev_kv` (ADR-021).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TxnReturnFlags {
    /// Materialize `prev` in `TxnOutcome::Committed`.
    pub return_prev: bool,
    /// Materialize `current` in `TxnOutcome::Committed`.
    pub return_current: bool,
}

impl Default for TxnReturnFlags {
    fn default() -> Self {
        TxnReturnFlags {
            return_prev: true,
            return_current: true,
        }
    }
}

/// The mutation applied when the precondition holds.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WriteOp {
    /// Store `value` (opaque canonical bytes).
    Put {
        /// Canonical encoded object.
        value: Bytes,
        /// Optional TTL (Events); expiry is leader-proposed, never local wall clock.
        ttl_secs: Option<u32>,
        /// Optional byte offset of the 13-digit fixed-width `resourceVersion` slot
        /// inside `value` for zero-parse in-place leader stamping (ADR-013).
        rv_offset: Option<u32>,
    },
    /// Delete the key.
    Delete,
    /// Compare only (etcd `Compare` without a mutation): inside a
    /// [`BatchTxnRequest`] the op's [`BatchOp::expect`] is evaluated with the
    /// other preconditions against the pre-batch snapshot and the key is never
    /// touched (its result is `mutated: false`; a batch of checks and no-op
    /// deletes does not advance the revision). It lets one batch be fenced on
    /// the exact `mod_rev` of a key it does not write. A single-key
    /// [`TxnRequest`] refuses it with [`StoreError::Transient`]
    /// ([`CHECK_IN_TXN`]) without evaluating anything.
    Check,
}

/// [`StoreError::Transient`] message of a [`WriteOp::Check`] sent as a
/// single-key [`TxnRequest`].
pub const CHECK_IN_TXN: &str = "WriteOp::Check is only valid inside batch_txn";

/// [`StoreError::Transient`] message of a watch cursor terminated because its
/// bounded live queue overflowed while its resume revision is still retained
/// in history (upstream `cache_watcher.go:186`: close the watcher instead of
/// synthesizing a stale-history `410` so the client reconnects from its last
/// delivered RV without relisting).
pub const WATCH_OVERFLOWED: &str = "watch closed: slow consumer overflow";

impl WriteOp {
    /// Whether this op is a compare-only [`WriteOp::Check`].
    #[inline]
    #[must_use]
    pub const fn is_check(&self) -> bool {
        matches!(self, WriteOp::Check)
    }
}

/// A single-key conditional transaction (leader pre-evaluated, Track 01 §2.1).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TxnRequest {
    /// Storage key, e.g. `/registry/pods/default/web-0`.
    pub key: Bytes,
    /// Precondition.
    pub expect: ExpectRev,
    /// Mutation.
    pub op: WriteOp,
    /// Which values (`prev`/`current`) the caller needs materialized on commit.
    pub return_flags: TxnReturnFlags,
}

impl TxnRequest {
    /// Kubernetes `create`: put iff absent.
    pub fn create(key: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        TxnRequest {
            key: key.into(),
            expect: ExpectRev::Absent,
            op: WriteOp::Put {
                value: value.into(),
                ttl_secs: None,
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        }
    }

    /// Kubernetes `update` with a `resourceVersion` precondition.
    pub fn update(key: impl Into<Bytes>, expect: Revision, value: impl Into<Bytes>) -> Self {
        TxnRequest {
            key: key.into(),
            expect: ExpectRev::Exact(expect),
            op: WriteOp::Put {
                value: value.into(),
                ttl_secs: None,
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        }
    }

    /// Unconditional put.
    pub fn put(key: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        TxnRequest {
            key: key.into(),
            expect: ExpectRev::Any,
            op: WriteOp::Put {
                value: value.into(),
                ttl_secs: None,
                rv_offset: None,
            },
            return_flags: TxnReturnFlags::default(),
        }
    }

    /// Delete, optionally with a `resourceVersion` precondition.
    pub fn delete(key: impl Into<Bytes>, expect: Option<Revision>) -> Self {
        TxnRequest {
            key: key.into(),
            expect: expect.map_or(ExpectRev::Any, ExpectRev::Exact),
            op: WriteOp::Delete,
            return_flags: TxnReturnFlags::default(),
        }
    }

    /// Attach the byte offset of the 13-digit `resourceVersion` slot inside `Put::value`.
    pub fn with_rv_offset(mut self, offset: u32) -> Self {
        if let WriteOp::Put { rv_offset, .. } = &mut self.op {
            *rv_offset = Some(offset);
        }
        self
    }

    /// Configure whether `prev`/`current` must be materialized in `TxnOutcome::Committed`.
    pub fn with_return_flags(mut self, flags: TxnReturnFlags) -> Self {
        self.return_flags = flags;
        self
    }
}

/// One stored key/value version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KvEntry {
    /// Storage key.
    pub key: Bytes,
    /// Opaque value bytes.
    pub value: Bytes,
    /// Revision at which this key was (last) created; immutable across updates.
    pub create_rev: Revision,
    /// Revision of the last modification (`metadata.resourceVersion`).
    pub mod_rev: Revision,
    /// Number of modifications since creation (1 on create).
    pub version: u64,
}

/// Result of a [`TxnRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TxnOutcome {
    /// Precondition held; mutation committed at `rev`.
    Committed {
        /// The commit revision.
        rev: Revision,
        /// Value before the write (`prev_kv`).
        prev: Option<KvEntry>,
        /// Value after the write (`None` for deletes).
        current: Option<KvEntry>,
    },
    /// Precondition failed (HTTP `409`); the current value is returned so callers
    /// avoid an extra read round-trip.
    Conflict {
        /// Store revision at evaluation time.
        rev: Revision,
        /// Current value of the key, if any.
        current: Option<KvEntry>,
    },
}

impl TxnOutcome {
    /// Commit revision if committed.
    pub fn committed_rev(&self) -> Option<Revision> {
        match self {
            TxnOutcome::Committed { rev, .. } => Some(*rev),
            TxnOutcome::Conflict { .. } => None,
        }
    }
}

/// One mutation inside an atomic multi-key [`BatchTxnRequest`].
///
/// `expect` is a per-op compare-and-swap precondition. Every `expect` in a batch
/// is evaluated atomically against the **pre-batch** snapshot, before any
/// mutation is staged (and before the "every op is a no-op" fast path). If any
/// precondition fails, the whole batch applies zero mutations, the revision
/// does not advance, and `batch_txn` returns
/// `Err(StoreError::Conflict { current })` with `current` set to the first
/// failing key's pre-batch `mod_rev` (`None` when absent).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchOp {
    /// Storage key.
    pub key: Bytes,
    /// Mutation to apply (`Put` or `Delete`).
    pub op: WriteOp,
    /// Precondition on this key's pre-batch state ([`ExpectRev::Any`] by default).
    pub expect: ExpectRev,
}

impl ExpectRev {
    /// Evaluate this precondition against a key's current `mod_rev` (`None` = absent).
    ///
    /// Returns `Err(StoreError::Conflict { current })` when the precondition fails.
    #[inline]
    pub fn check(self, current: Option<Revision>) -> Result<(), StoreError> {
        let ok = match self {
            ExpectRev::Any => true,
            ExpectRev::Absent => current.is_none(),
            ExpectRev::Exact(r) => current == Some(r),
        };
        if ok {
            Ok(())
        } else {
            Err(StoreError::Conflict { current })
        }
    }
}

impl BatchOp {
    /// Unconditional put operation inside a batch.
    pub fn put(key: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        BatchOp {
            key: key.into(),
            op: WriteOp::Put {
                value: value.into(),
                ttl_secs: None,
                rv_offset: None,
            },
            expect: ExpectRev::Any,
        }
    }

    /// Delete operation inside a batch (deleting an absent key is a no-op).
    pub fn delete(key: impl Into<Bytes>) -> Self {
        BatchOp {
            key: key.into(),
            op: WriteOp::Delete,
            expect: ExpectRev::Any,
        }
    }

    /// Compare-only operation ([`WriteOp::Check`]): the batch commits only
    /// while `key` satisfies `expect`; the key itself is never written.
    pub fn check(key: impl Into<Bytes>, expect: ExpectRev) -> Self {
        BatchOp {
            key: key.into(),
            op: WriteOp::Check,
            expect,
        }
    }

    /// Attach a per-op precondition evaluated against the pre-batch snapshot.
    pub fn with_expect(mut self, expect: ExpectRev) -> Self {
        self.expect = expect;
        self
    }

    /// Attach the byte offset of the 13-digit `resourceVersion` slot inside `Put::value`.
    pub fn with_rv_offset(mut self, offset: u32) -> Self {
        if let WriteOp::Put { rv_offset, .. } = &mut self.op {
            *rv_offset = Some(offset);
        }
        self
    }
}

/// Atomic multi-key batch transaction committing all mutations at ONE single
/// MVCC revision (`head + 1`).
///
/// If `ops` is empty or every operation is a no-op (e.g. deletes of absent
/// keys), the store revision does not advance and [`BatchTxnResponse::mutated`]
/// is `false`. On any validation or transient error, zero mutations are applied.
///
/// Per-op [`BatchOp::expect`] preconditions are all evaluated against the
/// pre-batch snapshot before any mutation (and before the no-op fast path).
/// The first failing precondition aborts the whole batch with
/// `Err(StoreError::Conflict { current })`: zero mutations, no revision bump.
/// When a key appears more than once in `ops`, each occurrence's `expect` is
/// still checked against the pre-batch snapshot (not against earlier ops).
///
/// [`Self::expect_head`] is a whole-store revision fence: when `Some(h)`, the batch
/// applies only if the store's pre-batch head revision (in a replicated store: the
/// leader's tentative head, i.e. including every entry proposed before it) is exactly
/// `h`; otherwise it fails with `Err(StoreError::Conflict { current: Some(head) })`
/// before any per-op precondition or the no-op fast path, applying zero mutations.
/// A caller that evaluated arbitrary reads (multi-key compares, range scans) at
/// snapshot `h` thereby commits strictly serializably at `h + 1`: no write it did
/// not observe can be ordered between its reads and its mutations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchTxnRequest {
    /// Ordered mutations to apply atomically at a single revision.
    pub ops: Vec<BatchOp>,
    /// Which values (`prev`/`current`) to materialize per operation.
    pub return_flags: TxnReturnFlags,
    /// Optional whole-store head-revision fence (see the type docs).
    pub expect_head: Option<Revision>,
}

impl BatchTxnRequest {
    /// Construct a batch request with default return flags and no head fence.
    pub fn new(ops: Vec<BatchOp>) -> Self {
        BatchTxnRequest {
            ops,
            return_flags: TxnReturnFlags::default(),
            expect_head: None,
        }
    }

    /// Fence the batch on the store's pre-batch head revision (see the type docs).
    pub fn with_expect_head(mut self, head: Revision) -> Self {
        self.expect_head = Some(head);
        self
    }

    /// Evaluate [`Self::expect_head`] against the store's pre-batch `head`.
    ///
    /// Returns `Err(StoreError::Conflict { current: Some(head) })` when fenced on a
    /// different revision.
    #[inline]
    pub fn check_head(&self, head: Revision) -> Result<(), StoreError> {
        match self.expect_head {
            Some(h) if h != head => Err(StoreError::Conflict {
                current: Some(head),
            }),
            _ => Ok(()),
        }
    }

    /// Configure whether `prev`/`current` must be materialized per operation.
    pub fn with_return_flags(mut self, flags: TxnReturnFlags) -> Self {
        self.return_flags = flags;
        self
    }

    /// Indices of the compare-only ([`WriteOp::Check`]) ops (empty, without
    /// allocating, when there are none).
    #[must_use]
    pub fn check_positions(&self) -> Vec<usize> {
        let mut positions = Vec::new();
        for (i, o) in self.ops.iter().enumerate() {
            if o.op.is_check() {
                positions.push(i);
            }
        }
        positions
    }
}

impl BatchTxnResponse {
    /// For stores whose commit path yields one result per **mutating** op
    /// (checks are planned away): re-inserts a `mutated: false` result at
    /// every compare-only position `checks` (from
    /// [`BatchTxnRequest::check_positions`]) so the response again has one
    /// result per input op. A response that already has `n_ops` results is
    /// returned unchanged.
    ///
    /// `O(n_ops)`: `checks` is strictly ascending (as
    /// [`BatchTxnRequest::check_positions`] yields it) and is consumed by a
    /// single forward cursor merged with the planned results — never searched
    /// per output slot. An unsorted / duplicated slice is normalized first
    /// (`O(k log k)`), so the alignment never depends on the caller's order.
    #[must_use]
    pub fn with_check_results(mut self, checks: &[usize], n_ops: usize) -> Self {
        if checks.is_empty() || self.results.len() >= n_ops {
            return self;
        }
        if !checks.windows(2).all(|w| matches!(w, [a, b] if a < b)) {
            let mut sorted = checks.to_vec();
            sorted.sort_unstable();
            sorted.dedup();
            return self.with_check_results(&sorted, n_ops);
        }
        let mut planned = core::mem::take(&mut self.results).into_iter();
        let mut checks = checks.iter().copied().peekable();
        let mut out = Vec::with_capacity(n_ops);
        for i in 0..n_ops {
            if checks.next_if_eq(&i).is_some() {
                out.push(BatchOpResult {
                    mutated: false,
                    prev: None,
                    current: None,
                });
            } else if let Some(r) = planned.next() {
                out.push(r);
            }
        }
        self.results = out;
        self
    }
}

/// Per-operation outcome inside a [`BatchTxnResponse`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchOpResult {
    /// `true` when this operation mutated the keyspace (`Put`, or `Delete` of a live key).
    pub mutated: bool,
    /// Value before this operation (populated when `return_prev` is `true`).
    ///
    /// Shared (`Arc`), not inline: stores hand out the `Arc<KvEntry>` they
    /// already hold for the superseded version (a refcount bump, no copy), and
    /// the result shrinks from 184 B to 104 B.
    pub prev: Option<Arc<KvEntry>>,
    /// Value after this operation (populated when `return_current` is `true`; `None` for deletes).
    pub current: Option<KvEntry>,
}

/// Result of an atomic [`BatchTxnRequest`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BatchTxnResponse {
    /// Commit revision when `mutated` is `true`, or the unchanged head revision otherwise.
    pub rev: Revision,
    /// `true` when at least one operation mutated the keyspace (advancing the revision by 1).
    pub mutated: bool,
    /// One result per input [`BatchOp`], in input order.
    pub results: Vec<BatchOpResult>,
}

/// Starting cursor bound for [`KvStore::list_page_opts`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ListBound<'a> {
    /// Start at the beginning of `prefix` (`key >= prefix`).
    Prefix,
    /// Inclusive seek (`key >= start`), matching upstream `btreeStore.OrderedListPrefix`
    /// (`staging/src/k8s.io/apiserver/pkg/storage/cacher/store/store_btree.go:264`).
    /// For a NUL-terminated continue cursor (`<last_key>\0`), `key >= <last_key>\0`
    /// excludes `<last_key>` and includes every key strictly after it; for a clean
    /// cursor (`<key>`), it includes `<key>` itself.
    From(&'a [u8]),
    /// Exclusive seek (`key > start`), matching [`KvStore::list_page`]'s `start_after`.
    After(&'a [u8]),
}

/// Options for [`KvStore::list_page_opts`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct ListPageOpts<'a> {
    /// Lower key bound inside `prefix`.
    pub bound: ListBound<'a>,
    /// Maximum number of entries to return (`0` = unbounded).
    pub limit: usize,
    /// Snapshot revision to read at (`None` = current head).
    pub at: Option<Revision>,
    /// Require an active continuation lease for `at` (returning
    /// [`StoreError::Compacted`] when the lease was evicted, expired, unpinned,
    /// or compacted).
    ///
    /// Upstream requires an exact pinned snapshot/lease only for positive-RV
    /// continuations (`continueRV > 0`); negative-RV (`rv < 0`) inconsistent
    /// continuations and fresh lists never require a lease
    /// (`staging/src/k8s.io/apiserver/pkg/storage/cacher/watch_cache.go:428-438`).
    pub require_lease: bool,
}

/// One page of an atomic, revision-pinned range read.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ListPage {
    /// Entries in ascending key order.
    pub entries: Vec<KvEntry>,
    /// The snapshot revision the page was read at (the list `resourceVersion`).
    pub rev: Revision,
    /// `Some(last_key)` when more entries remain; pass back as `start_after`
    /// together with `at = Some(rev)` to continue at the same snapshot.
    pub continue_after: Option<Bytes>,
    /// Exact number of remaining live keys in the prefix strictly after the
    /// last entry of this page at `rev`, computed from the same snapshot with
    /// no second read (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:843`).
    pub remaining_item_count: Option<u64>,
}

/// A change notification. `Modified`/`Deleted` always carry `prev` so the API layer
/// can synthesize selector-transition `ADDED`/`DELETED` events (Track 01 §3.5).
///
/// `Modified::prev` is a shared `Arc<KvEntry>`: the store's history already keeps
/// the superseded version behind an `Arc`, so materializing an event per watcher
/// is one refcount bump instead of an inline 88 B copy, and the event shrinks from
/// 184 B to 104 B. `Deleted::prev` stays inline (that variant already fits in the
/// `Modified` footprint, so sharing it would not shrink the event).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WatchEvent {
    /// Key created.
    Added {
        /// New value.
        entry: KvEntry,
    },
    /// Key updated.
    Modified {
        /// New value.
        entry: KvEntry,
        /// Previous value (shared; see the type docs).
        prev: Arc<KvEntry>,
    },
    /// Key deleted at `rev`.
    Deleted {
        /// Last value before deletion.
        prev: KvEntry,
        /// Deletion revision.
        rev: Revision,
    },
    /// Progress notification: all events `<= rev` have been delivered.
    Bookmark {
        /// Revision the watcher is caught up to.
        rev: Revision,
        /// `true` for the `k8s.io/initial-events-end` bookmark terminating the
        /// `sendInitialEvents=true` (WatchList) snapshot.
        initial_events_end: bool,
    },
}

impl WatchEvent {
    /// Revision of the event.
    pub fn rev(&self) -> Revision {
        match self {
            WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => entry.mod_rev,
            WatchEvent::Deleted { rev, .. } | WatchEvent::Bookmark { rev, .. } => *rev,
        }
    }

    /// Key of the event (`None` for bookmarks).
    pub fn key(&self) -> Option<&Bytes> {
        match self {
            WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => Some(&entry.key),
            WatchEvent::Deleted { prev, .. } => Some(&prev.key),
            WatchEvent::Bookmark { .. } => None,
        }
    }

    /// Kubernetes watch event type string.
    pub fn type_str(&self) -> &'static str {
        match self {
            WatchEvent::Added { .. } => "ADDED",
            WatchEvent::Modified { .. } => "MODIFIED",
            WatchEvent::Deleted { .. } => "DELETED",
            WatchEvent::Bookmark { .. } => "BOOKMARK",
        }
    }
}

/// Storage errors with their Kubernetes HTTP mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StoreError {
    /// Optimistic-concurrency failure surfaced as an error (`409 Conflict`).
    Conflict {
        /// Current `mod_rev` of the key, if it exists.
        current: Option<Revision>,
    },
    /// Requested revision is below the compaction floor (`410 Gone`, reason `Expired`).
    Compacted {
        /// Revision the caller asked for.
        requested: Revision,
        /// Current compaction floor.
        compacted: Revision,
    },
    /// Key does not exist (`404 NotFound`).
    NotFound,
    /// Retryable failure that definitely did **not** mutate state (`503`).
    Transient(&'static str),
    /// The write may or may not have committed (`504 Timeout`). Callers must
    /// resolve the ambiguity by re-reading; it is never an acknowledgement.
    UncertainWrite,
    /// The request is over the storage size limit (`413 RequestEntityTooLarge`, etcd
    /// `request is too large`): an object above [`MAX_OBJECT_BYTES`], or a log entry over
    /// the replicated log / WAL record limit. Deterministic and definitely **not**
    /// applied; never retryable (unlike [`Self::Transient`]).
    EntityTooLarge,
}

const _: () = assert!(core::mem::size_of::<StoreError>() <= 24);

/// Largest stored object (`key + value` of one put): etcd's default `--max-request-bytes`
/// (1.5 MiB), the effective Kubernetes object size limit. Above it a write fails with
/// [`StoreError::EntityTooLarge`] (`413`). Every store layer below keeps explicit
/// headroom for its own envelope (Raft entry <= 2 MiB, WAL record <= 4 MiB), so no write
/// within this limit can hit a lower layer's cap.
pub const MAX_OBJECT_BYTES: usize = 1_572_864;

/// Bytes `op` on `key` stores (`key + value` for a put, `0` otherwise).
#[inline]
#[must_use]
pub fn stored_object_bytes(key: &[u8], op: &WriteOp) -> usize {
    match op {
        WriteOp::Put { value, .. } => key.len().saturating_add(value.len()),
        WriteOp::Delete | WriteOp::Check => 0,
    }
}

/// [`StoreError::EntityTooLarge`] when one put of `req` stores more than
/// [`MAX_OBJECT_BYTES`].
#[inline]
pub fn check_txn_object_size(req: &TxnRequest) -> Result<(), StoreError> {
    if stored_object_bytes(&req.key, &req.op) > MAX_OBJECT_BYTES {
        return Err(StoreError::EntityTooLarge);
    }
    Ok(())
}

/// [`StoreError::EntityTooLarge`] when any put of `req` stores more than
/// [`MAX_OBJECT_BYTES`] (the limit is per object, as for one etcd request per object).
#[inline]
pub fn check_batch_object_size(req: &BatchTxnRequest) -> Result<(), StoreError> {
    let over = |o: &BatchOp| stored_object_bytes(&o.key, &o.op) > MAX_OBJECT_BYTES;
    if req.ops.iter().any(over) {
        return Err(StoreError::EntityTooLarge);
    }
    Ok(())
}

impl StoreError {
    /// HTTP status code the API server returns for this error.
    pub fn http_status(&self) -> u16 {
        match self {
            StoreError::Conflict { .. } => 409,
            StoreError::Compacted { .. } => 410,
            StoreError::NotFound => 404,
            StoreError::Transient(_) => 503,
            StoreError::UncertainWrite => 504,
            StoreError::EntityTooLarge => 413,
        }
    }

    /// `metav1.StatusReason` string.
    pub fn reason(&self) -> &'static str {
        match self {
            StoreError::Conflict { .. } => "Conflict",
            StoreError::Compacted { .. } => "Expired",
            StoreError::NotFound => "NotFound",
            StoreError::Transient(_) => "ServiceUnavailable",
            StoreError::UncertainWrite => "Timeout",
            StoreError::EntityTooLarge => "RequestEntityTooLarge",
        }
    }

    /// `true` when a retry is safe without re-reading.
    pub fn is_retryable(&self) -> bool {
        matches!(self, StoreError::Transient(_))
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::Conflict { current } => write!(f, "conflict (current={current:?})"),
            StoreError::Compacted {
                requested,
                compacted,
            } => {
                write!(
                    f,
                    "required revision {requested} has been compacted (floor {compacted})"
                )
            }
            StoreError::NotFound => f.write_str("not found"),
            StoreError::Transient(why) => write!(f, "transient: {why}"),
            StoreError::UncertainWrite => f.write_str("write outcome uncertain"),
            StoreError::EntityTooLarge => f.write_str("request is too large"),
        }
    }
}

impl std::error::Error for StoreError {}

// Hot-path layout guards: these values cross every store call and every watch
// event, so a future field addition that bloats them fails the build instead of
// silently costing memory and copies.
const _: () = assert!(core::mem::size_of::<Revision>() == 8);
const _: () = assert!(core::mem::size_of::<TxnReturnFlags>() <= 2);
const _: () = assert!(core::mem::size_of::<ExpectRev>() <= 16);
const _: () = assert!(core::mem::size_of::<StoreError>() <= 24);
// Two `Bytes` (4 words each) + three `u64`s.
const _: () = assert!(core::mem::size_of::<KvEntry>() <= 88); // was 88 B (unchanged)
// Largest variant `Modified` = 88 B entry + 8 B `Arc` = 96 B, + 8 B tag (no
// 3-value niche in it). Was 184 B: two inline `KvEntry` (176 B) + tag.
const _: () = assert!(core::mem::size_of::<WatchEvent>() <= 104); // was 184 B
// `Option<Arc<_>>` 8 B (null niche) + `Option<KvEntry>` 88 B + `bool`, padded.
// Was 184 B: two inline `Option<KvEntry>` (176 B) + `bool`, padded.
const _: () = assert!(core::mem::size_of::<BatchOpResult>() <= 104); // was 184 B

/// Time source. Monotonic time drives every safety decision (Lease validity, write
/// gates, timeouts); wall time is for display (`renewTime`) and may jump (NTP).
pub trait Clock: Send + Sync {
    /// Nanoseconds on a monotonic clock that never goes backwards.
    fn now_monotonic_ns(&self) -> u64;
    /// Nanoseconds since the Unix epoch; may jump forwards or backwards.
    fn now_wall_ns(&self) -> u64;
}

/// A pull-based watch stream. Implementations are runtime-agnostic state machines.
pub trait WatchCursor: Send {
    /// Poll for the next event. Returns `Ready(Err(Compacted))` once the cursor has
    /// fallen behind the compaction floor (`410 Gone`); the watcher must relist.
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>>;

    /// End-of-revision signal: `true` while the event most recently returned by
    /// [`Self::poll_event`] is followed by at least one more event of the **same**
    /// revision for this cursor (an atomic multi-key batch still being
    /// delivered); `false` once that event completes its revision.
    ///
    /// Consumers that must act on whole revisions (coalescing a batch, or
    /// resolving several keys of one logical object) buffer events until this
    /// returns `false`, and must not report progress through a revision before
    /// then. The default claims every event completes its revision; a cursor
    /// that can split one revision across polls (any cursor over
    /// [`KvStore::batch_txn`] history) must override it.
    fn rev_has_more(&self) -> bool {
        false
    }

    /// `true` once the store closed this cursor (e.g. an HA member replaced its state
    /// machine on a snapshot install): every further poll fails with a retryable
    /// [`StoreError::Transient`], and the cursor's history is no longer authoritative.
    /// A consumer about to acknowledge progress **without** polling (e.g. it already
    /// holds an event above the progress target) must check this first and fail
    /// instead: a progress notification at a revision read from the replacement state
    /// could otherwise cover writes this cursor never delivered. The default (never
    /// closed by the store) suits cursors that end only through `poll_event` errors;
    /// wrappers must forward it.
    fn is_closed(&self) -> bool {
        false
    }

    /// Highest revision `<= store_progress` that this cursor explicitly
    /// confirms drained: every event at or below that revision has already been
    /// returned by [`Self::poll_event`] (or skipped by the cursor's floor),
    /// with no buffered or queued event remaining at or below it.
    ///
    /// Callers sample `store_progress` from [`KvStore::watch_progress_revision`]
    /// **before** polling the cursor to `Poll::Pending`, then query this method
    /// before advancing an idle progress bookmark.
    ///
    /// Returns `None` by default (event-only progress): a generic or buffering
    /// cursor that can hold an undelivered event across `Poll::Pending` cannot
    /// prove it has drained through `store_progress`, so idle bookmarks must
    /// not advance past delivered events. Cursors that maintain an exact
    /// empty-queue drain watermark (such as `MvccWatch`) override this;
    /// transparent wrappers that preserve the invariant forward it (returning
    /// `None` whenever they hold a retained/undelivered event).
    fn confirmed_progress(&self, store_progress: Revision) -> Option<Revision> {
        let _ = store_progress;
        None
    }

    /// Non-blocking pull: `Ok(None)` when caught up.
    fn try_next(&mut self) -> Result<Option<WatchEvent>, StoreError> {
        let mut cx = Context::from_waker(Waker::noop());
        match self.poll_event(&mut cx) {
            Poll::Ready(r) => r.map(Some),
            Poll::Pending => Ok(None),
        }
    }

    /// Non-blocking batch pull: drains up to `max_events` ready events into `out`
    /// without blocking, amortizing cursor/lock overhead across bursts.
    fn try_next_batch(
        &mut self,
        out: &mut Vec<WatchEvent>,
        max_events: usize,
    ) -> Result<usize, StoreError> {
        let mut count = 0;
        let mut cx = Context::from_waker(Waker::noop());
        while count < max_events {
            match self.poll_event(&mut cx) {
                Poll::Ready(Ok(ev)) => {
                    out.push(ev);
                    count += 1;
                }
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        Ok(count)
    }

    /// Future resolving to the next event.
    fn next_event(&mut self) -> NextEvent<'_, Self>
    where
        Self: Sized,
    {
        NextEvent { cursor: self }
    }
}

/// Future returned by [`WatchCursor::next_event`].
#[derive(Debug)]
pub struct NextEvent<'a, W: ?Sized> {
    cursor: &'a mut W,
}

impl<W: WatchCursor + ?Sized> Future for NextEvent<'_, W> {
    type Output = Result<WatchEvent, StoreError>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.get_mut().cursor.poll_event(cx)
    }
}

/// The zero-box, bytes-only storage trait (Track 01 §2.3).
pub trait KvStore: Send + Sync + 'static {
    /// Watch cursor type (static dispatch).
    type Watch: WatchCursor;

    /// Latest committed revision.
    ///
    /// Coherent with reads: a latest read (`get` / `list_page` with `at = None`)
    /// that returned revision `R` happens-before any later call returning `>= R`.
    fn current_revision(&self) -> Revision;

    /// Highest revision `R` whose events have already been fanned out to every
    /// registered watch cursor (`<= current_revision()` when sampled together).
    ///
    /// A watch progress notification (etcd `progress_notify`, Kubernetes
    /// `BOOKMARK`) may advertise `R` only once every event at `<= R` is queued in
    /// the watcher's cursor; stores that publish a new head before fanning its
    /// events out override this. The default is [`Self::current_revision`], correct
    /// for stores whose fan-out completes before the head is published.
    fn watch_progress_revision(&self) -> Revision {
        self.current_revision()
    }

    /// Compaction floor: reads/watches at revisions below this fail with `410`.
    fn compacted_revision(&self) -> Revision;

    /// Durable (replicated) compaction floor: the highest compaction this store
    /// is guaranteed to reproduce after any crash recovery path.
    ///
    /// It can lag [`Self::compacted_revision`]: a Raft store restored from a newer
    /// checkpoint raises its live floor to the checkpoint head without logging a
    /// `Compact` entry, so a fallback to an older checkpoint + WAL replay would make
    /// those revisions readable again. Periodic compactors
    /// ([`compaction::run_compaction_loop`]) plan against this floor and keep
    /// proposing `compact(rev)` until it covers every aged revision. Raft stores
    /// return their replicated floor (`0` = never compacted); wrappers forward it.
    /// The default (the live floor) is correct for stores without such a split.
    fn durable_compacted_revision(&self) -> Revision {
        self.compacted_revision()
    }

    /// Linearizable read barrier (Raft `ReadIndex`): returns a revision at least as
    /// new as every write acknowledged before the call.
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send;

    /// Point read at `at` (or latest). Returns the entry and the read revision.
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send;

    /// Atomic, revision-pinned, paginated range read of `prefix`.
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send;

    /// Atomic, revision-pinned, paginated range read of `prefix` with explicit
    /// cursor bound (`From` inclusive vs `After` exclusive) and lease-enforcement
    /// control (`require_lease`).
    ///
    /// Production stores override this to honor [`ListBound::From`] and
    /// `require_lease = false` natively; the default delegates to
    /// [`Self::list_page`] for lightweight test wrappers.
    fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let start_after = match opts.bound {
            ListBound::Prefix => None,
            ListBound::After(s) => Some(s),
            ListBound::From(s) => s.strip_suffix(b"\0").or_else(|| (s != prefix).then_some(s)),
        };
        self.list_page(prefix, start_after, opts.limit, opts.at)
    }

    /// Single-key conditional transaction.
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send;

    /// Atomic multi-key batch transaction committing all mutations at ONE single revision.
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send;

    /// Advance the compaction floor to `rev` (a replicated entry in the real store).
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send;

    /// Watch `prefix` for events with revision `> from_rev`.
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError>;

    /// `sendInitialEvents=true` WatchList: synthetic `Added` for every live key at a
    /// consistent snapshot, one `Bookmark { initial_events_end: true }`, then live events.
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError>;

    /// [`Self::subscribe`] over the union of `prefixes` as ONE revision-ordered
    /// stream (same-revision events of every prefix arrive together).
    ///
    /// The default subscribes to the prefixes' [`longest_common_prefix`], so it may
    /// also deliver keys under none of them: callers filter by key. An exact
    /// implementation registers each prefix with the store and never delivers (nor
    /// charges the watcher's bounded queue for) a key outside them.
    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.subscribe(longest_common_prefix(prefixes), from_rev)
    }

    /// [`Self::watch_list`] over the union of `prefixes`: the initial snapshot
    /// streams in ascending key order across all prefixes, then live events as in
    /// [`Self::subscribe_prefixes`]. The default (common-prefix) implementation may
    /// include keys under none of `prefixes`; callers filter by key.
    fn watch_list_prefixes(&self, prefixes: &[&[u8]]) -> Result<Self::Watch, StoreError> {
        self.watch_list(longest_common_prefix(prefixes))
    }

    /// Like [`Self::subscribe_prefixes`], except when `from_rev > current_revision()`
    /// the store registers at the current head while applying `from_rev` as a
    /// skip floor before queue accounting so writes `<= from_rev` never charge
    /// or overflow the bounded watch queue.
    ///
    /// Required (no clamping default) so wrapper stores (e.g. revision
    /// translators, encryption layers, Raft proxies) explicitly forward or
    /// translate the future floor instead of silently clamping to head.
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError>;
}

/// Longest byte prefix shared by every element of `prefixes` (empty for none).
pub fn longest_common_prefix<'a>(prefixes: &[&'a [u8]]) -> &'a [u8] {
    let Some((first, rest)) = prefixes.split_first() else {
        return &[];
    };
    let mut n = first.len();
    for p in rest {
        n = common_prefix_len(first, p, n.min(p.len()));
        if n == 0 {
            break;
        }
    }
    first.get(..n).unwrap_or_default()
}

/// Length of the common prefix of `a` and `b`, at most `limit` bytes.
///
/// Compares one 8-byte word at a time and locates the first differing byte from
/// the XOR's trailing zeros, so a long shared prefix costs `limit / 8` word
/// compares instead of `limit` byte compares.
#[inline]
fn common_prefix_len(a: &[u8], b: &[u8], limit: usize) -> usize {
    let mut i = 0;
    while i + 8 <= limit {
        let (Some(wa), Some(wb)) = (a.get(i..i + 8), b.get(i..i + 8)) else {
            break;
        };
        let (Ok(wa), Ok(wb)) = (<[u8; 8]>::try_from(wa), <[u8; 8]>::try_from(wb)) else {
            break;
        };
        let diff = u64::from_le_bytes(wa) ^ u64::from_le_bytes(wb);
        if diff != 0 {
            // Little-endian load on every target: slice byte `k` occupies bits
            // `8k..8k + 8`, so `trailing_zeros / 8` is the first differing index.
            return i + (diff.trailing_zeros() as usize >> 3);
        }
        i += 8;
    }
    while i < limit {
        let (Some(x), Some(y)) = (a.get(i), b.get(i)) else {
            break;
        };
        if x != y {
            break;
        }
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Crate-perf round 2, item 14 (measurement probe): in-memory size of the
    /// values every watch delivery and every batch reply moves by value.
    /// `KvEntry` is two `Bytes` (32 B each) plus three `u64`s.
    #[test]
    #[allow(clippy::absurd_extreme_comparisons)] // `usize::MAX` budgets until the owner pins them
    fn store_value_layout_probe() {
        const KV_ENTRY_SIZE_BUDGET: usize = usize::MAX; // owner pins after measuring
        const WATCH_EVENT_SIZE_BUDGET: usize = usize::MAX; // owner pins after measuring
        const BATCH_OP_RESULT_SIZE_BUDGET: usize = usize::MAX; // owner pins after measuring
        let kv = core::mem::size_of::<KvEntry>();
        let ev = core::mem::size_of::<WatchEvent>();
        let br = core::mem::size_of::<BatchOpResult>();
        assert!(kv <= KV_ENTRY_SIZE_BUDGET, "KV_ENTRY_SIZE measured {kv}");
        assert!(
            ev <= WATCH_EVENT_SIZE_BUDGET,
            "WATCH_EVENT_SIZE measured {ev}"
        );
        assert!(
            br <= BATCH_OP_RESULT_SIZE_BUDGET,
            "BATCH_OP_RESULT_SIZE measured {br}"
        );
    }

    #[test]
    fn revision_fixed_width_roundtrip() {
        let r = Revision::INITIAL;
        let ascii = r.to_fixed_ascii().unwrap();
        assert_eq!(&ascii, b"1000000000000");
        assert_eq!(Revision::parse_fixed(&ascii).unwrap(), r);
        assert_eq!(Revision::MAX.next(), None);
        assert_eq!(
            Revision(42).to_fixed_ascii(),
            Err(RevisionError::OutOfRange(42))
        );
        assert_eq!(
            Revision::parse_fixed(b"123"),
            Err(RevisionError::BadWidth(3))
        );
        assert_eq!(r.to_string().len(), REVISION_DIGITS);
    }

    #[test]
    fn longest_common_prefix_of_prefix_sets() {
        let p: [&[u8]; 2] = [
            b"/registry/events/ns/",
            b"/registry/events.k8s.io/events/ns/",
        ];
        assert_eq!(longest_common_prefix(&p), b"/registry/events");
        assert_eq!(longest_common_prefix(&[b"/a/b/".as_slice()]), b"/a/b/");
        assert_eq!(longest_common_prefix(&[b"/a/".as_slice(), b"/a/b"]), b"/a/");
        assert_eq!(longest_common_prefix(&[]), b"");
    }

    /// The word-wise scan must agree with the byte-wise definition for every
    /// length (including the 8-byte window edges) and any number of prefixes.
    #[test]
    fn longest_common_prefix_matches_bytewise_definition() {
        fn reference<'a>(prefixes: &[&'a [u8]]) -> &'a [u8] {
            let Some((first, rest)) = prefixes.split_first() else {
                return &[];
            };
            let n = rest.iter().fold(first.len(), |n, p| {
                first
                    .iter()
                    .zip(p.iter())
                    .take(n)
                    .take_while(|(a, b)| a == b)
                    .count()
            });
            first.get(..n).unwrap_or_default()
        }

        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..20_000 {
            let n_prefixes = (next() % 5) as usize + 1;
            let mut owned: Vec<Vec<u8>> = Vec::with_capacity(n_prefixes);
            for _ in 0..n_prefixes {
                let len = (next() % 33) as usize;
                let mut v = Vec::with_capacity(len);
                for _ in 0..len {
                    v.push(b'a' + (next() % 3) as u8);
                }
                owned.push(v);
            }
            let prefixes: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
            assert_eq!(longest_common_prefix(&prefixes), reference(&prefixes));
        }
    }

    /// Release-only benchmark: word-wise scan vs the old byte-wise scan.
    /// `cargo test --release -p rk-store-api -- --ignored --nocapture lcp_bench`
    #[test]
    #[ignore = "benchmark, run explicitly in release"]
    fn lcp_bench() {
        use std::hint::black_box;
        use std::time::Instant;

        fn bytewise(prefixes: &[&[u8]]) -> usize {
            let Some((first, rest)) = prefixes.split_first() else {
                return 0;
            };
            rest.iter().fold(first.len(), |n, p| {
                first
                    .iter()
                    .zip(p.iter())
                    .take(n)
                    .take_while(|(a, b)| a == b)
                    .count()
            })
        }
        fn median(xs: &mut [f64]) -> f64 {
            xs.sort_by(f64::total_cmp);
            xs.get(xs.len() / 2).copied().unwrap_or(f64::NAN)
        }

        for (len, shared, iters) in [(64usize, 60usize, 200_000u32), (4096, 4095, 5_000)] {
            let a = vec![b'k'; len];
            let mut b = a.clone();
            if let Some(c) = b.get_mut(shared) {
                *c = b'x';
            }
            let prefixes: [&[u8]; 2] = [&a, &b];
            let mut old = Vec::new();
            let mut new = Vec::new();
            for _ in 0..7 {
                let t = Instant::now();
                let mut acc = 0usize;
                for _ in 0..iters {
                    acc = acc.wrapping_add(bytewise(black_box(&prefixes)));
                }
                black_box(acc);
                old.push(t.elapsed().as_secs_f64() * 1e9 / f64::from(iters));
                let t = Instant::now();
                let mut acc = 0usize;
                for _ in 0..iters {
                    acc = acc.wrapping_add(longest_common_prefix(black_box(&prefixes)).len());
                }
                black_box(acc);
                new.push(t.elapsed().as_secs_f64() * 1e9 / f64::from(iters));
            }
            println!(
                "lcp len={len} shared={shared}: bytewise {:.1} ns/call, wordwise {:.1} ns/call",
                median(&mut old),
                median(&mut new)
            );
        }
    }

    #[test]
    fn error_http_mapping() {
        assert_eq!(StoreError::NotFound.http_status(), 404);
        assert_eq!(StoreError::Conflict { current: None }.http_status(), 409);
        let gone = StoreError::Compacted {
            requested: Revision(1),
            compacted: Revision(2),
        };
        assert_eq!((gone.http_status(), gone.reason()), (410, "Expired"));
        assert!(StoreError::Transient("x").is_retryable());
        assert!(!StoreError::UncertainWrite.is_retryable());
        let big = StoreError::EntityTooLarge;
        assert_eq!(big.http_status(), 413);
        assert_eq!(big.reason(), "RequestEntityTooLarge");
        assert!(!big.is_retryable());
    }

    #[test]
    fn object_size_limit_is_the_etcd_request_limit_per_put() {
        assert_eq!(MAX_OBJECT_BYTES, 1536 * 1024);
        let key = &b"/registry/secrets/default/helm"[..];
        let fits = vec![0u8; MAX_OBJECT_BYTES - key.len()];
        let over = vec![0u8; MAX_OBJECT_BYTES - key.len() + 1];
        let ok = TxnRequest::create(key, fits.clone());
        assert_eq!(check_txn_object_size(&ok), Ok(()));
        let too_big = TxnRequest::create(key, over.clone());
        let e = check_txn_object_size(&too_big);
        assert_eq!(e, Err(StoreError::EntityTooLarge));
        let del = TxnRequest::delete(key, None);
        assert_eq!(check_txn_object_size(&del), Ok(()));
        // Per object: two objects just under the limit in one batch are each fine.
        let two = BatchTxnRequest::new(vec![
            BatchOp::put(key, fits.clone()),
            BatchOp::put(&b"/registry/secrets/default/b"[..], fits),
            BatchOp::delete(key),
        ]);
        assert_eq!(check_batch_object_size(&two), Ok(()));
        let one_over = BatchTxnRequest::new(vec![BatchOp::delete(key), BatchOp::put(key, over)]);
        let e = check_batch_object_size(&one_over);
        assert_eq!(e, Err(StoreError::EntityTooLarge));
    }

    #[test]
    fn check_results_are_reinserted_in_input_order() {
        let req = BatchTxnRequest::new(vec![
            BatchOp::check(&b"/crd"[..], ExpectRev::Exact(Revision(7))),
            BatchOp::put(&b"/a"[..], &b"1"[..]),
            BatchOp::check(&b"/b"[..], ExpectRev::Absent),
            BatchOp::delete(&b"/c"[..]),
        ]);
        let checks = req.check_positions();
        assert_eq!(checks, [0, 2]);
        assert!(req.ops[0].op.is_check() && !req.ops[1].op.is_check());
        assert!(BatchTxnRequest::new(vec![]).check_positions().is_empty());
        let r = |m: bool| BatchOpResult {
            mutated: m,
            prev: None,
            current: None,
        };
        let planned = BatchTxnResponse {
            rev: Revision(8),
            mutated: true,
            results: vec![r(true), r(false)],
        };
        let full = planned.with_check_results(&checks, 4);
        let got: Vec<bool> = full.results.iter().map(|x| x.mutated).collect();
        assert_eq!(got, [false, true, false, false]);
        // Already complete (the no-op fast path answers every op): unchanged.
        let same = full.clone().with_check_results(&checks, 4);
        assert_eq!(same, full);
        // Unsorted / duplicated positions are normalized, never misaligned.
        let planned = BatchTxnResponse {
            rev: Revision(8),
            mutated: true,
            results: vec![r(true), r(false)],
        };
        let full = planned.with_check_results(&[2, 0, 2], 4);
        let got: Vec<bool> = full.results.iter().map(|x| x.mutated).collect();
        assert_eq!(got, [false, true, false, false]);
    }

    /// R4 review `P1-8`: alignment is one forward pass — a 32,768-op batch
    /// (1 put + 32,767 checks, and alternating put/check) re-aligns exactly
    /// and in linear time (the old per-slot `contains` scan was `O(N^2)`:
    /// ~0.5 G comparisons here, seconds in debug builds).
    #[test]
    fn check_results_alignment_is_linear_for_huge_batches() {
        const N: usize = 32_768;
        let r = |m: bool| BatchOpResult {
            mutated: m,
            prev: None,
            current: None,
        };
        let started = std::time::Instant::now();
        // 1 put (last) + N-1 checks.
        let checks: Vec<usize> = (0..N - 1).collect();
        let full = BatchTxnResponse {
            rev: Revision(9),
            mutated: true,
            results: vec![r(true)],
        }
        .with_check_results(&checks, N);
        assert_eq!(full.results.len(), N);
        assert!(full.results[..N - 1].iter().all(|x| !x.mutated));
        assert!(full.results[N - 1].mutated);
        // Alternating check/put: every odd slot is a planned result.
        let ops: Vec<BatchOp> = (0..N)
            .map(|i| {
                if i % 2 == 0 {
                    BatchOp::check(&b"/crd"[..], ExpectRev::Absent)
                } else {
                    BatchOp::put(&b"/a"[..], &b"1"[..])
                }
            })
            .collect();
        let req = BatchTxnRequest::new(ops);
        let checks = req.check_positions();
        assert_eq!(checks.len(), N / 2);
        let full = BatchTxnResponse {
            rev: Revision(9),
            mutated: true,
            results: (0..N / 2).map(|_| r(true)).collect(),
        }
        .with_check_results(&checks, N);
        let ok = full
            .results
            .iter()
            .enumerate()
            .all(|(i, x)| x.mutated == (i % 2 == 1));
        assert!(ok && full.results.len() == N);
        let took = started.elapsed();
        assert!(
            took < std::time::Duration::from_millis(500),
            "alignment of {N} ops took {took:?}"
        );
    }

    // Mutation-testing survivors (cargo-mutants, .github/workflows/mutants.yml):
    // the CAS / fencing / revision contracts every store implementation relies on.

    fn entry(key: &'static [u8], rev: u64) -> KvEntry {
        KvEntry {
            key: Bytes::from_static(key),
            value: Bytes::new(),
            create_rev: Revision(rev),
            mod_rev: Revision(rev),
            version: 1,
        }
    }

    #[test]
    fn expect_rev_is_a_real_compare_and_swap() {
        let r = Revision(INITIAL_REVISION + 5);
        let other = Revision(INITIAL_REVISION + 6);
        assert_eq!(ExpectRev::Any.check(None), Ok(()));
        assert_eq!(ExpectRev::Any.check(Some(r)), Ok(()));
        assert_eq!(ExpectRev::Absent.check(None), Ok(()));
        assert_eq!(
            ExpectRev::Absent.check(Some(r)),
            Err(StoreError::Conflict { current: Some(r) })
        );
        assert_eq!(ExpectRev::Exact(r).check(Some(r)), Ok(()));
        assert_eq!(
            ExpectRev::Exact(r).check(Some(other)),
            Err(StoreError::Conflict {
                current: Some(other)
            })
        );
        assert_eq!(
            ExpectRev::Exact(r).check(None),
            Err(StoreError::Conflict { current: None })
        );
    }

    #[test]
    fn batch_head_fence() {
        let head = Revision(INITIAL_REVISION + 9);
        let stale = Revision(INITIAL_REVISION + 8);
        assert_eq!(BatchTxnRequest::new(Vec::new()).check_head(head), Ok(()));
        assert_eq!(
            BatchTxnRequest::new(Vec::new())
                .with_expect_head(head)
                .check_head(head),
            Ok(())
        );
        assert_eq!(
            BatchTxnRequest::new(Vec::new())
                .with_expect_head(stale)
                .check_head(head),
            Err(StoreError::Conflict {
                current: Some(head)
            })
        );
    }

    #[test]
    fn revision_successor_and_ascii_encoding() {
        assert_eq!(
            Revision::INITIAL.next(),
            Some(Revision(INITIAL_REVISION + 1))
        );
        assert_eq!(Revision(MAX_REVISION - 1).next(), Some(Revision::MAX));
        assert_eq!(Revision::MAX.next(), None);
        for v in [
            INITIAL_REVISION,
            1_234_567_890_123,
            9_087_654_321_098,
            MAX_REVISION,
        ] {
            let ascii = Revision(v).to_fixed_ascii().unwrap();
            assert_eq!(ascii.as_slice(), v.to_string().as_bytes());
            assert_eq!(Revision::parse_fixed(&ascii), Ok(Revision(v)));
        }
        let mut buf = *b"rv=_____________;";
        Revision(1_234_567_890_123)
            .patch_fixed_ascii(&mut buf, 3)
            .unwrap();
        assert_eq!(&buf, b"rv=1234567890123;");
        assert!(
            Revision(1_234_567_890_123)
                .patch_fixed_ascii(&mut buf, 5)
                .is_err()
        );
        assert!(Revision(7).patch_fixed_ascii(&mut buf, 3).is_err());
    }

    #[test]
    fn txn_outcome_and_watch_event_accessors() {
        let r = Revision(INITIAL_REVISION + 3);
        let committed = TxnOutcome::Committed {
            rev: r,
            prev: None,
            current: None,
        };
        assert_eq!(committed.committed_rev(), Some(r));
        assert_eq!(
            TxnOutcome::Conflict {
                rev: r,
                current: None
            }
            .committed_rev(),
            None
        );

        let e = entry(b"/a", INITIAL_REVISION + 3);
        let added = WatchEvent::Added { entry: e.clone() };
        let modified = WatchEvent::Modified {
            entry: e.clone(),
            prev: Arc::new(entry(b"/a", INITIAL_REVISION + 1)),
        };
        let deleted = WatchEvent::Deleted {
            prev: entry(b"/d", INITIAL_REVISION + 1),
            rev: r,
        };
        let bookmark = WatchEvent::Bookmark {
            rev: r,
            initial_events_end: false,
        };
        assert_eq!(added.key().map(|k| &k[..]), Some(&b"/a"[..]));
        assert_eq!(modified.key().map(|k| &k[..]), Some(&b"/a"[..]));
        assert_eq!(deleted.key().map(|k| &k[..]), Some(&b"/d"[..]));
        assert_eq!(bookmark.key(), None);
        let types: Vec<_> = [&added, &modified, &deleted, &bookmark]
            .iter()
            .map(|e| e.type_str())
            .collect();
        assert_eq!(types, ["ADDED", "MODIFIED", "DELETED", "BOOKMARK"]);
    }

    /// A cursor over a fixed queue: `Pending` once drained.
    struct QueueCursor(std::collections::VecDeque<Result<WatchEvent, StoreError>>);

    impl WatchCursor for QueueCursor {
        fn poll_event(&mut self, _cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
            self.0.pop_front().map_or(Poll::Pending, Poll::Ready)
        }
    }

    fn bookmark(offset: u64) -> Result<WatchEvent, StoreError> {
        Ok(WatchEvent::Bookmark {
            rev: Revision(INITIAL_REVISION + offset),
            initial_events_end: false,
        })
    }

    #[test]
    fn watch_cursor_defaults_and_batch_pull() {
        let mut c = QueueCursor((1..=5).map(bookmark).collect());
        // Conservative defaults: whole revisions, never closed, no drain proof.
        assert!(!c.rev_has_more());
        assert!(!c.is_closed());
        assert_eq!(c.confirmed_progress(Revision::MAX), None);

        assert_eq!(
            c.try_next().unwrap().map(|e| e.rev()),
            Some(Revision(INITIAL_REVISION + 1))
        );
        let mut out = Vec::new();
        assert_eq!(c.try_next_batch(&mut out, 2).unwrap(), 2);
        assert_eq!(out.len(), 2);
        assert_eq!(c.try_next_batch(&mut out, 0).unwrap(), 0);
        assert_eq!(
            c.try_next_batch(&mut out, 10).unwrap(),
            2,
            "stops at Pending"
        );
        let revs: Vec<u64> = out
            .iter()
            .map(|e| e.rev().get() - INITIAL_REVISION)
            .collect();
        assert_eq!(revs, [2, 3, 4, 5]);
        assert_eq!(c.try_next().unwrap(), None);

        let mut failing = QueueCursor([bookmark(1), Err(StoreError::Transient("gone"))].into());
        let mut out = Vec::new();
        assert_eq!(
            failing.try_next_batch(&mut out, 10),
            Err(StoreError::Transient("gone"))
        );
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn common_prefix_never_exceeds_the_limit() {
        let a = b"abcdefghijklmnopqrstuvwxyz";
        let mut b = *a;
        b[5] = b'X';
        assert_eq!(common_prefix_len(a, &b, 3), 3);
        assert_eq!(common_prefix_len(a, &b, 26), 5);
        let mut c = *a;
        c[13] = b'X';
        assert_eq!(common_prefix_len(a, &c, 26), 13);
        assert_eq!(common_prefix_len(a, &c, 10), 10);
        assert_eq!(common_prefix_len(a, a, 26), 26);
    }
}
