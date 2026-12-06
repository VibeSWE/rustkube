//! Upstream Kubernetes / etcd Porcupine `KvModel` (`correctness.Model` port).
//!
//! Models linearizable Kubernetes CRUD + optimistic-concurrency CAS + MVCC
//! `resourceVersion` / `resourceVersionMatch` semantics over a collection of
//! keyed objects (e.g. `core/v1` `ConfigMap`s):
//!
//! * **`Create`**: succeeds iff key is absent and returned `rv > state.rev`;
//!   returns `AlreadyExists` (`409`) iff key is present.
//! * **`Get`**:
//!   * `GetRvMode::Quorum` (`resourceVersion=""`): strictly linearizable
//!     against the current live state (and any prior watch-confirmed cluster RV).
//!   * `GetRvMode::Any` (`resourceVersion="0"`): watch-cache read allowed
//!     to observe any consistent historical snapshot `<= state.rev` (returning
//!     `UnknownReason::PreEpochHistory` only if explainable exclusively via
//!     unmodeled pre-epoch state).
//! * **`List`**:
//!   * `ListRvMode::Quorum` (`resourceVersion=""`): strictly linearizable;
//!     requires `list_rv >= state.rev` and exact live-map equality.
//!   * `ListRvMode::Any` (`resourceVersion="0"`): consistent snapshot at
//!     `list_rv` with interval-consistent revision tightening.
//!   * `ListRvMode::NotOlderThan(min_rv)`: requires `list_rv >= min_rv` and a
//!     consistent snapshot at `list_rv`.
//!   * `ListRvMode::Exact(target_rv)`: requires `list_rv == target_rv` and a
//!     consistent historical snapshot at `target_rv` (tightening hidden
//!     untimestamped `Delete` revision intervals `[rev_lo, rev_hi]` across all
//!     observations in the branch), or `410 Gone` / `TooLarge`.
//! * **`Update` (CAS)**: succeeds iff key exists with `cur.rv == expected_rv`
//!   and returned `rv > state.rev`; returns `Conflict` (`409`) iff key exists
//!   with a different RV (or was removed by an overlapping concurrent `Delete`
//!   race); returns `NotFound` (`404`) iff key is absent.
//! * **`Delete`**: succeeds iff key exists (and matches optional
//!   `precondition_rv` + returned pre-delete RV/value), removing the key and
//!   advancing `state.rev`; returns `NotFound` (`404`) iff absent; returns
//!   `Conflict` (`409`) iff `precondition_rv` mismatched (or overlapping
//!   concurrent `Delete` race).
//! * **`Unknown` outcomes** (e.g. `CommittedThenError` / `500` / `503` /
//!   timeout / leader failover): non-deterministic transition allowing both
//!   uncommitted and committed branches, with extended late-commit horizon
//!   (`effective_return = u64::MAX`) unless tightened/forced by a watch stream
//!   observing the commit at `t_recv`.
//! * **Joint global RV monotonicity**: all keys share one global revision
//!   timeline (never partitioned independently across keys).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::porcupine::{Model, Operation, UnknownReason, WitnessStep};
use crate::watch_validator::{WatchEventKind, WatchStreamRecord};

/// Live object value + modification `resourceVersion`.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct LiveEntry {
    /// Object payload (e.g. `ConfigMap.data["v"]`).
    pub value: String,
    /// Parsed `metadata.resourceVersion`.
    pub rv: u64,
}

/// Consistency level for a Kubernetes `Get` request.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum GetRvMode {
    /// Linearizable quorum read (`resourceVersion=""`).
    Quorum,
    /// Watch-cache / any-revision read (`resourceVersion="0"`).
    Any,
}

/// Consistency / `resourceVersionMatch` mode for a Kubernetes `List` request.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum ListRvMode {
    /// Linearizable quorum list (`resourceVersion=""`).
    Quorum,
    /// Watch-cache list (`resourceVersion="0"`).
    Any,
    /// `resourceVersion=<min_rv>&resourceVersionMatch=NotOlderThan`.
    NotOlderThan(u64),
    /// `resourceVersion=<target_rv>&resourceVersionMatch=Exact`.
    Exact(u64),
}

/// Request input recorded for a Kubernetes CRUD/List operation.
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum KvInput {
    /// `POST` create of a new object.
    Create {
        /// Object name within the namespace.
        key: String,
        /// Unique payload value written into the object.
        value: String,
    },
    /// `GET` of a single object.
    Get {
        /// Object name within the namespace.
        key: String,
        /// Quorum vs `resourceVersion=0`.
        mode: GetRvMode,
    },
    /// `GET` collection list.
    List {
        /// `resourceVersion` / `resourceVersionMatch` mode.
        mode: ListRvMode,
    },
    /// `PUT` optimistic-concurrency CAS update requiring `expected_rv`.
    Update {
        /// Object name within the namespace.
        key: String,
        /// Required `metadata.resourceVersion`.
        expected_rv: u64,
        /// New unique payload value.
        value: String,
    },
    /// `DELETE` of a single object, optionally guarded by `preconditions.resourceVersion`.
    Delete {
        /// Object name within the namespace.
        key: String,
        /// Optional `DeleteOptions.preconditions.resourceVersion`.
        precondition_rv: Option<u64>,
    },
}

impl KvInput {
    /// Key targeted by this operation, or `None` for multi-key `List`.
    #[must_use]
    pub fn key(&self) -> Option<&str> {
        match self {
            Self::Create { key, .. }
            | Self::Get { key, .. }
            | Self::Update { key, .. }
            | Self::Delete { key, .. } => Some(key.as_str()),
            Self::List { .. } => None,
        }
    }
}

/// Observed HTTP/API response for a [`KvInput`].
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum KvOutput {
    /// `Create` succeeded (`201 Created`).
    Created {
        /// Assigned `metadata.resourceVersion`.
        rv: u64,
    },
    /// `Create` rejected because the object already exists (`409 AlreadyExists`).
    AlreadyExists,
    /// `Get` succeeded (`200 OK`).
    Found {
        /// Observed payload value.
        value: String,
        /// Observed `metadata.resourceVersion`.
        rv: u64,
    },
    /// `Get` / `Update` / `Delete` found no live object (`404 NotFound`).
    NotFound,
    /// `List` succeeded (`200 OK`).
    ListOk {
        /// Collection `ListMeta.resourceVersion`.
        list_rv: u64,
        /// Key -> `(value, object_rv)` for all scoped objects in the response.
        items: BTreeMap<String, LiveEntry>,
    },
    /// `Update` succeeded (`200 OK`).
    Updated {
        /// New `metadata.resourceVersion`.
        rv: u64,
    },
    /// `Update` or preconditioned `Delete` failed optimistic concurrency check (`409 Conflict`).
    Conflict,
    /// `Delete` succeeded (`200 OK`).
    Deleted {
        /// Pre-delete `metadata.resourceVersion` returned in the deleted object, if present.
        prev_rv: Option<u64>,
        /// Pre-delete payload value returned in the deleted object, if present.
        prev_value: Option<String>,
    },
    /// Read/List rejected because the requested revision was compacted (`410 Gone`).
    Expired,
    /// Read/List rejected because the requested revision is ahead of the server (`504`/`400`).
    TooLarge,
    /// Definite non-mutating transient read failure (`500`/`503`/timeout on `Get`/`List`).
    ReadError {
        /// Short diagnostic message.
        detail: String,
    },
    /// Server violated API protocol invariants (e.g. duplicate object names in a
    /// single `List` response). Always rejected as non-linearizable.
    ProtocolError {
        /// Short diagnostic message.
        detail: String,
    },
    /// Ambiguous outcome on a mutating request (`CommittedThenError`, `500`/`503`/timeout):
    /// the write may or may not have committed.
    Unknown {
        /// Short diagnostic message.
        detail: String,
    },
}

/// One snapshot in the chronological state history with a constrained commit
/// revision interval `[rev_lo, rev_hi]`.
///
/// Exact commits (e.g. `Created`, `Updated`, watch-pinned `Deleted`, baseline)
/// have `rev_lo == rev_hi`. Untimestamped `Delete`s and unhinted `Unknown`
/// writes start with `[prev.rev_lo + 1, u64::MAX]` and are tightened
/// consistently across all subsequent mutations and historical reads in a branch.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SnapshotEntry {
    /// Minimum possible commit revision for this snapshot.
    pub rev_lo: u64,
    /// Maximum possible commit revision for this snapshot.
    pub rev_hi: u64,
    /// Live object map active once this snapshot committed.
    pub live: Arc<BTreeMap<String, LiveEntry>>,
}

/// Per-conflict witness accounting of contending same-incarnation commits for
/// a tracked `Delete(precondition_rv: None) -> Conflict` operation.
///
/// Exact commits (already proven `> tc.min_existing_rv`) increment `exact`.
/// Hidden-interval commits spanning `tc.min_existing_rv` are tracked by their
/// chronological snapshot index in `pending_snaps` so pinning/tightening a
/// hidden commit to `<= tc.min_existing_rv` revokes its credit and consuming
/// hidden credit tightens the snapshot chain's `rev_lo` to `> tc.min_existing_rv`
/// (R8 P0-1).
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct RetryConflictCredit {
    /// Count of commits already guaranteed strictly above `tc.min_existing_rv`.
    pub exact: usize,
    /// Chronological snapshot indices of hidden-interval commits that may
    /// still commit above `tc.min_existing_rv` (at most `budget - exact`
    /// most-recent indices).
    pub pending_snaps: Vec<usize>,
}

/// Sequential state of [`KvModel`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct KvState {
    /// Current live objects (`key -> LiveEntry`).
    pub live: BTreeMap<String, LiveEntry>,
    /// Minimum current cluster revision.
    pub rev: u64,
    /// Chronological historical snapshots with constrained revision intervals
    /// (populated when `track_snapshots` is enabled).
    pub snapshots: Arc<Vec<SnapshotEntry>>,
    /// Maps a currently-absent key to `(op.id, latest_ns)` of the tracked
    /// `Delete` operation that most recently removed it in this branch
    /// (populated only when the history contains a potential concurrent
    /// delete-vs-conflict race). `latest_ns` is the latest instant at which
    /// that removal can still have taken effect given every operation
    /// linearized since: the minimum of the effective returns of the Delete
    /// and of all operations ordered after it, rounded down to the invocation
    /// time of a conflicting request that could still use it.
    pub last_delete_op_by_key: BTreeMap<String, (usize, u64)>,
    /// Largest watch-observed commit RV this branch has attributed to a
    /// linearized operation. Observed commits are attributed in RV order, one
    /// operation each, and none may be skipped.
    pub observed_upto: u64,
    /// Lower bound of the RV at which each key was most recently deleted in
    /// this branch (populated only when the history carries UID-guarded
    /// requests, see [`KvModel::with_incarnation_guards`]).
    pub removed_floor: BTreeMap<String, u64>,
    /// Unresolved commit RV intervals `(rv_lo, rv_hi, snap_idx)` for live keys
    /// created or updated by an unhinted `Unknown` mutation whose true server RV
    /// may be constrained later by a CAS precondition, `Get`, `Delete`, or `List`.
    pub pending_rv_bounds: BTreeMap<String, (u64, u64, Option<usize>)>,
    /// Per-conflict witness accounting of distinct same-incarnation
    /// `Update`/`Delete` commits inside a tracked
    /// `Delete(precondition_rv: None) -> Conflict` operation's interval, capped
    /// at `delete_retry_budget`. Empty whenever no such conflict can reach the
    /// retry budget.
    pub retry_conflict_commits: BTreeMap<usize, RetryConflictCredit>,
    /// Whether this branch relied on unmodeled pre-epoch historical state.
    pub pre_epoch_unverified: bool,
}

/// Propagates strict monotonic revision invariants (`rev(j) < rev(j+1)`) across
/// `chain` and returns `false` if any snapshot interval becomes empty (`lo > hi`).
fn propagate_snapshot_bounds(chain: &mut [SnapshotEntry]) -> bool {
    if chain.is_empty() {
        return true;
    }
    for i in 1..chain.len() {
        let prev_lo = chain[i - 1].rev_lo;
        let min_lo = prev_lo.saturating_add(1);
        if chain[i].rev_lo < min_lo {
            chain[i].rev_lo = min_lo;
        }
        if chain[i].rev_lo > chain[i].rev_hi {
            return false;
        }
    }
    for i in (0..chain.len().saturating_sub(1)).rev() {
        let next_hi = chain[i + 1].rev_hi;
        if next_hi == 0 {
            return false;
        }
        let max_hi = next_hi - 1;
        if chain[i].rev_hi > max_hi {
            chain[i].rev_hi = max_hi;
        }
        if chain[i].rev_lo > chain[i].rev_hi {
            return false;
        }
    }
    chain[0].rev_lo <= chain[0].rev_hi
}

/// Rewrites the placeholder RV `old_rv` that snapshots `si..` carry for a
/// pending `key` (still holding `value`) to `new_rv`.
fn rewrite_placeholder_rv(
    chain: &mut [SnapshotEntry],
    si: usize,
    key: &str,
    old_rv: u64,
    value: &str,
    new_rv: u64,
) {
    for snap in chain.iter_mut().skip(si) {
        if snap
            .live
            .get(key)
            .is_some_and(|e| e.rv == old_rv && e.value == value)
        {
            let mut updated = (*snap.live).clone();
            updated.insert(
                key.to_owned(),
                LiveEntry {
                    value: value.to_owned(),
                    rv: new_rv,
                },
            );
            snap.live = Arc::new(updated);
        } else {
            break;
        }
    }
}

/// Index of the snapshot that introduced the entry `chain[j].live[key]` (the
/// earliest snapshot of the unbroken run ending at `j` carrying that exact entry).
fn introducing_snapshot(chain: &[SnapshotEntry], j: usize, key: &str) -> usize {
    let entry = chain.get(j).and_then(|s| s.live.get(key));
    let mut i = j;
    while i > 0 && chain.get(i - 1).and_then(|s| s.live.get(key)) == entry {
        i -= 1;
    }
    i
}

/// Rewrites every entry introduced by a mutation snapshot (index
/// `>= first_mutation_idx`) whose RV lies below that snapshot's `rev_lo`.
///
/// A mutation snapshot commits exactly one write, so the entry it introduces
/// carries that snapshot's commit RV. A hidden write's entry holds the lower
/// bound of its commit interval as a placeholder; once the interval's floor
/// rises, the placeholder rises with it (R9 P0-1), including for keys that are
/// no longer in `pending_rv_bounds` (removed or overwritten since).
fn resync_hidden_placeholders(
    chain: &mut [SnapshotEntry],
    live: &mut BTreeMap<String, LiveEntry>,
    first_mutation_idx: usize,
) {
    let mut stale: Vec<(usize, String, LiveEntry, u64)> = Vec::new();
    for i in first_mutation_idx.max(1)..chain.len() {
        let (Some(prev), Some(cur)) = (chain.get(i - 1), chain.get(i)) else {
            continue;
        };
        for (key, entry) in cur.live.as_ref() {
            if entry.rv < cur.rev_lo && prev.live.get(key) != Some(entry) {
                stale.push((i, key.clone(), entry.clone(), cur.rev_lo));
            }
        }
    }
    for (i, key, old, new_rv) in stale {
        // Revisions strictly increase, so a tail entry equal to `old` is the
        // same run that `i` introduced.
        let reaches_tail = chain.last().is_some_and(|s| s.live.get(&key) == Some(&old));
        rewrite_placeholder_rv(chain, i, &key, old.rv, &old.value, new_rv);
        if reaches_tail && live.get(&key) == Some(&old) {
            live.insert(
                key,
                LiveEntry {
                    value: old.value,
                    rv: new_rv,
                },
            );
        }
    }
}

impl KvState {
    /// Returns the permissible `[rv_lo, rv_hi]` range for a currently-live key.
    fn key_rv_bounds(&self, key: &str, cur_rv: u64) -> (u64, u64) {
        self.pending_rv_bounds
            .get(key)
            .map_or((cur_rv, cur_rv), |&(lo, hi, _)| (lo, hi))
    }

    /// Tightens all pending live keys' upper bounds strictly below `next_commit_hi`
    /// before committing a subsequent mutation.
    fn tighten_pending_hi_before_commit(&mut self, next_commit_hi: u64) -> bool {
        if self.pending_rv_bounds.is_empty() || next_commit_hi == u64::MAX {
            return true;
        }
        if next_commit_hi == 0 {
            return false;
        }
        let max_prev = next_commit_hi - 1;
        for (lo, hi, _) in self.pending_rv_bounds.values_mut() {
            *hi = (*hi).min(max_prev);
            if *lo > *hi {
                return false;
            }
        }
        true
    }

    /// Pins a pending key's unknown commit RV to `exact_rv`, updating `live`,
    /// `rev`, and (when enabled) the snapshot chain consistently.
    fn pin_pending_key(
        &mut self,
        key: &str,
        exact_rv: u64,
        track_snapshots: bool,
        first_mutation_idx: usize,
    ) -> bool {
        let Some((lo, hi, snap_idx)) = self.pending_rv_bounds.remove(key) else {
            return self.live.get(key).is_some_and(|e| e.rv == exact_rv);
        };
        if exact_rv < lo || exact_rv > hi {
            return false;
        }
        let old_val = if let Some(entry) = self.live.get_mut(key) {
            let v = entry.value.clone();
            entry.rv = exact_rv;
            v
        } else {
            return false;
        };
        self.rev = self.rev.max(exact_rv);
        if track_snapshots {
            if let Some(si) = snap_idx {
                let mut chain = (*self.snapshots).clone();
                if let Some(target_snap) = chain.get_mut(si) {
                    target_snap.rev_lo = target_snap.rev_lo.max(exact_rv);
                    target_snap.rev_hi = target_snap.rev_hi.min(exact_rv);
                    if target_snap.rev_lo > target_snap.rev_hi {
                        return false;
                    }
                }
                rewrite_placeholder_rv(&mut chain, si, key, lo, &old_val, exact_rv);
                if !self.apply_snapshot_chain(chain, first_mutation_idx) {
                    return false;
                }
            }
        }
        true
    }

    /// Narrows a pending key's unknown commit RV to `[new_lo, new_hi]` (a
    /// sub-interval of its current bounds), updating `live`, `rev`, and the
    /// snapshot chain consistently. Returns `false` if the narrowed interval
    /// contradicts another constraint of this branch.
    fn restrict_pending_key(
        &mut self,
        key: &str,
        new_lo: u64,
        new_hi: u64,
        track_snapshots: bool,
        first_mutation_idx: usize,
    ) -> bool {
        if new_lo > new_hi {
            return false;
        }
        if new_lo == new_hi {
            return self.pin_pending_key(key, new_lo, track_snapshots, first_mutation_idx);
        }
        let Some(&(lo, hi, snap_idx)) = self.pending_rv_bounds.get(key) else {
            return false;
        };
        if new_lo < lo || new_hi > hi {
            return false;
        }
        let Some(entry) = self.live.get_mut(key) else {
            return false;
        };
        let old_val = entry.value.clone();
        entry.rv = new_lo;
        self.rev = self.rev.max(new_lo);
        self.pending_rv_bounds
            .insert(key.to_owned(), (new_lo, new_hi, snap_idx));
        if track_snapshots {
            if let Some(si) = snap_idx {
                let mut chain = (*self.snapshots).clone();
                if let Some(target_snap) = chain.get_mut(si) {
                    target_snap.rev_lo = target_snap.rev_lo.max(new_lo);
                    target_snap.rev_hi = target_snap.rev_hi.min(new_hi);
                    if target_snap.rev_lo > target_snap.rev_hi {
                        return false;
                    }
                }
                if new_lo != lo {
                    rewrite_placeholder_rv(&mut chain, si, key, lo, &old_val, new_lo);
                }
                if !self.apply_snapshot_chain(chain, first_mutation_idx) {
                    return false;
                }
            }
        }
        true
    }

    /// Appends a mutation snapshot at `[rev_lo, rev_hi]` and propagates bounds
    /// backward. Returns `Some(snap_idx)` (or `Some(None)` when snapshot tracking
    /// is disabled) on success, or `None` if this revision violates prior constraints.
    fn push_mutation_snapshot(
        &mut self,
        rev_lo: u64,
        rev_hi: u64,
        track_snapshots: bool,
    ) -> Option<Option<usize>> {
        if rev_lo > rev_hi {
            return None;
        }
        if !track_snapshots {
            return Some(None);
        }
        let mut chain = (*self.snapshots).clone();
        let idx = chain.len();
        chain.push(SnapshotEntry {
            rev_lo,
            rev_hi,
            live: Arc::new(self.live.clone()),
        });
        if !propagate_snapshot_bounds(&mut chain) {
            return None;
        }
        if let Some(last) = chain.last() {
            self.rev = self.rev.max(last.rev_lo);
        }
        self.snapshots = Arc::new(chain);
        Some(Some(idx))
    }

    /// Raises `snapshots[snap_idx].rev_lo` to at least `min_rv`, propagates
    /// strict monotonic revision bounds across the snapshot chain, and
    /// synchronizes `pending_rv_bounds`, `live`, `rev`, and every historical
    /// hidden-write placeholder accordingly (R8 P0-1, R9 P0-1).
    ///
    /// `first_mutation_idx` is the index of the first snapshot produced by a
    /// modeled mutation (every earlier one is an exact baseline snapshot).
    fn enforce_snapshot_min_rv(
        &mut self,
        snap_idx: usize,
        min_rv: u64,
        first_mutation_idx: usize,
    ) -> bool {
        self.tighten_snapshot_bounds(snap_idx, min_rv, u64::MAX, first_mutation_idx)
    }

    /// Propagates strict monotonic revision bounds across `chain` and
    /// synchronizes `pending_rv_bounds`, `live`, `rev`, and every historical
    /// hidden-write placeholder (R8 P0-1, R9 P0-1, R10 P0-1).
    fn apply_snapshot_chain(
        &mut self,
        mut chain: Vec<SnapshotEntry>,
        first_mutation_idx: usize,
    ) -> bool {
        if !propagate_snapshot_bounds(&mut chain) {
            return false;
        }
        let mut newly_pinned = Vec::new();
        for (key, (p_lo, p_hi, si_opt)) in &mut self.pending_rv_bounds {
            if let Some(si) = *si_opt {
                if let Some(snap) = chain.get(si) {
                    let new_lo = (*p_lo).max(snap.rev_lo);
                    let new_hi = (*p_hi).min(snap.rev_hi);
                    if new_lo > new_hi {
                        return false;
                    }
                    if new_lo != *p_lo {
                        if let Some(entry) = self.live.get_mut(key) {
                            let val = entry.value.clone();
                            rewrite_placeholder_rv(&mut chain, si, key, *p_lo, &val, new_lo);
                            entry.rv = new_lo;
                        }
                        *p_lo = new_lo;
                    }
                    *p_hi = new_hi;
                    if *p_lo == *p_hi {
                        newly_pinned.push(key.clone());
                    }
                }
            }
        }
        for key in newly_pinned {
            self.pending_rv_bounds.remove(&key);
        }
        // R9 P0-1 / R10 P0-1: a hidden write whose key is no longer pending
        // (e.g. an unguarded Delete dropped it) still owns the placeholder RV
        // its snapshots carry; it must follow the tightened commit bound too.
        resync_hidden_placeholders(&mut chain, &mut self.live, first_mutation_idx);
        if let Some(last) = chain.last() {
            self.rev = self.rev.max(last.rev_lo);
        }
        self.snapshots = Arc::new(chain);
        true
    }

    /// Narrows `snapshots[snap_idx]` to `[min_rv, max_rv]` (intersected with
    /// its current bounds) and resynchronizes the branch (see
    /// [`Self::enforce_snapshot_min_rv`]).
    fn tighten_snapshot_bounds(
        &mut self,
        snap_idx: usize,
        min_rv: u64,
        max_rv: u64,
        first_mutation_idx: usize,
    ) -> bool {
        let mut chain = (*self.snapshots).clone();
        let Some(target) = chain.get_mut(snap_idx) else {
            return false;
        };
        if target.rev_lo < min_rv {
            target.rev_lo = min_rv;
        }
        if target.rev_hi > max_rv {
            target.rev_hi = max_rv;
        }
        if target.rev_lo > target.rev_hi {
            return false;
        }
        self.apply_snapshot_chain(chain, first_mutation_idx)
    }

    /// Tightens the latest snapshot's upper bound to `<= observed_rv` (e.g. on
    /// a quorum `List` proving all prior mutations committed by `observed_rv`).
    fn cap_latest_snapshot_hi(
        &mut self,
        observed_rv: u64,
        track_snapshots: bool,
        first_mutation_idx: usize,
    ) -> bool {
        if !track_snapshots {
            return observed_rv >= self.rev;
        }
        let mut chain = (*self.snapshots).clone();
        if let Some(last) = chain.last_mut() {
            if observed_rv < last.rev_lo {
                return false;
            }
            last.rev_hi = last.rev_hi.min(observed_rv);
            if !self.apply_snapshot_chain(chain, first_mutation_idx) {
                return false;
            }
            self.rev = self.rev.max(observed_rv);
        }
        true
    }

    /// Verifies that `chain[snap_idx]` matches every entry in `items`,
    /// enforcing each item's introducing-snapshot RV bounds (`[rev_lo, rev_hi]`
    /// for mutation snapshots, exact RV for baseline snapshots) and collecting
    /// any unpinned introducing snapshots that must be pinned to `obs.rv`
    /// (R10 P0-1).
    fn collect_snapshot_item_pins(
        chain: &[SnapshotEntry],
        snap_idx: usize,
        items: &BTreeMap<String, LiveEntry>,
        first_mutation: usize,
    ) -> Option<Vec<(usize, u64)>> {
        let snap = chain.get(snap_idx)?;
        if snap.live.len() != items.len() {
            return None;
        }
        let mut pins = Vec::new();
        for (key, obs) in items {
            let snap_entry = snap.live.get(key)?;
            if snap_entry.value != obs.value {
                return None;
            }
            let si = introducing_snapshot(chain, snap_idx, key);
            let intro = chain.get(si)?;
            if si < first_mutation {
                if snap_entry.rv != obs.rv {
                    return None;
                }
            } else {
                if obs.rv < intro.rev_lo || obs.rv > intro.rev_hi {
                    return None;
                }
                if intro.rev_lo != intro.rev_hi {
                    pins.push((si, obs.rv));
                }
            }
        }
        Some(pins)
    }

    /// Computes all valid successor states consistent with observing snapshot
    /// `items` at revision `target_rv`, tightening `[rev_lo, rev_hi]` intervals
    /// and resynchronizing pending/historical entries across the snapshot chain.
    fn match_snapshot_at(
        &self,
        target_rv: u64,
        items: &BTreeMap<String, LiveEntry>,
        model: &KvModel,
        out: &mut Vec<KvState>,
    ) {
        // Every object's modification RV in a snapshot at `target_rv` MUST be <= target_rv.
        if items.values().any(|e| e.rv > target_rv) {
            return;
        }

        let chain = self.snapshots.as_ref();
        if chain.is_empty() {
            if target_rv >= self.rev && self.live == *items {
                let mut next = self.clone();
                next.rev = next.rev.max(target_rv);
                out.push(next);
            }
            return;
        }

        // Pre-epoch read strictly before our earliest modeled snapshot:
        // unverifiable unless it contradicts known post-epoch writes.
        if target_rv < chain[0].rev_lo {
            let has_post_epoch_value = items.iter().any(|(k, e)| {
                e.rv > model.initial_rev
                    || model
                        .post_epoch_only_values
                        .contains(&(k.clone(), e.value.clone()))
            });
            if !has_post_epoch_value {
                let mut next = self.clone();
                next.pre_epoch_unverified = true;
                out.push(next);
            }
            return;
        }

        let first_mutation = model.first_mutation_snapshot_idx();

        // Check every modeled snapshot `i` whose live map matches `items`
        // (enforcing each item's introducing-snapshot RV bounds and pinning
        // unpinned hidden writes) and can consistently be active at `target_rv`
        // (`rev(i) <= target_rv < rev(i+1)`).
        for (i, snap) in chain.iter().enumerate() {
            if snap.rev_lo > target_rv {
                continue;
            }
            if let Some(next_snap) = chain.get(i + 1) {
                if next_snap.rev_hi <= target_rv {
                    continue;
                }
            }
            let Some(pins) = Self::collect_snapshot_item_pins(chain, i, items, first_mutation)
            else {
                continue;
            };
            let mut next_chain = chain.clone();
            next_chain[i].rev_hi = next_chain[i].rev_hi.min(target_rv);
            if let Some(next_snap) = next_chain.get_mut(i + 1) {
                next_snap.rev_lo = next_snap.rev_lo.max(target_rv.saturating_add(1));
            }
            let mut pins_ok = true;
            for (si, exact_rv) in pins {
                if let Some(intro) = next_chain.get_mut(si) {
                    intro.rev_lo = intro.rev_lo.max(exact_rv);
                    intro.rev_hi = intro.rev_hi.min(exact_rv);
                    if intro.rev_lo > intro.rev_hi {
                        pins_ok = false;
                        break;
                    }
                }
            }
            if !pins_ok {
                continue;
            }
            let mut next = self.clone();
            if !next.apply_snapshot_chain(next_chain, first_mutation) {
                continue;
            }
            if i + 1 == next.snapshots.len() {
                next.rev = next.rev.max(target_rv);
            }
            out.push(next);
        }
    }

    /// Checks whether a `Get(Any)` (`rv=0`) observation existed at some recorded snapshot.
    fn existed_in_any_snapshot(&self, key: &str, expected: Option<&LiveEntry>) -> bool {
        if self.live.get(key) == expected {
            return true;
        }
        self.snapshots
            .iter()
            .any(|snap| snap.live.get(key) == expected)
    }
}

#[derive(Clone, Debug)]
struct CoveredDeleteEvent {
    rv: u64,
    prev_rv: Option<u64>,
    prev_val: Option<String>,
}

/// A cleanly completed watch stream covering `(lo, hi]` used to constrain WGL
/// so committed mutations inside `(lo, hi]` MUST match the covered watch stream.
#[derive(Clone, Debug)]
struct CoveredWatchStream {
    lo: u64,
    hi: u64,
    value_events: HashSet<(WatchEventKind, String, String, u64)>,
    delete_events: HashMap<String, Vec<CoveredDeleteEvent>>,
}

/// What a live watch event says committed at one RV.
#[derive(Clone, Debug)]
enum ObservedEffect {
    /// `ADDED` / `MODIFIED` of `key` carrying `value`.
    Value {
        kind: WatchEventKind,
        key: String,
        value: String,
    },
    /// `DELETED` of `key`, whose last state was `prev_val` at `prev_rv`.
    Delete {
        key: String,
        prev_rv: Option<u64>,
        prev_val: Option<String>,
    },
    /// Streams disagree about this RV; no single operation explains both.
    Contradictory,
}

/// A commit some watch stream delivered as a live event at an RV above the
/// baseline. The WGL witness must attribute it to exactly one operation.
#[derive(Clone, Debug)]
struct ObservedCommit {
    effect: ObservedEffect,
    /// Earliest non-zero receipt time across streams (0 when unknown).
    min_recv_ns: u64,
}

/// The effect a candidate operation would have at its commit point.
enum CommitEffect<'a> {
    Value {
        kind: WatchEventKind,
        key: &'a str,
        value: &'a str,
    },
    /// Removal of `key`, currently holding `value` at an RV in `rv_lo..=rv_hi`.
    Delete {
        key: &'a str,
        rv_lo: u64,
        rv_hi: u64,
        value: &'a str,
    },
}

impl ObservedCommit {
    fn explained_by(&self, effect: &CommitEffect<'_>) -> bool {
        match (&self.effect, effect) {
            (
                ObservedEffect::Value { kind, key, value },
                CommitEffect::Value {
                    kind: c_kind,
                    key: c_key,
                    value: c_value,
                },
            ) => kind == c_kind && key == c_key && value == c_value,
            (
                ObservedEffect::Delete {
                    key,
                    prev_rv,
                    prev_val,
                },
                CommitEffect::Delete {
                    key: c_key,
                    rv_lo,
                    rv_hi,
                    value,
                },
            ) => {
                key == c_key
                    && prev_rv.is_none_or(|pr| pr >= *rv_lo && pr <= *rv_hi)
                    && prev_val.as_deref() == Some(*value)
            }
            _ => false,
        }
    }
}

/// Deduplicated live `DELETED` event across watch streams for 1-to-1 delete matching.
struct CollectedDeleteEvent {
    del_rv: u64,
    prev_rv: Option<u64>,
    prev_val: Option<String>,
    min_recv_ns: u64,
}

/// Metadata for a `Delete { precondition_rv: None } -> Conflict` operation
/// tracked inside [`KvState::retry_conflict_commits`] so retry exhaustion is
/// accepted ONLY when the SAME witness actually commits at least
/// `delete_retry_budget` distinct same-incarnation mutations inside its interval.
#[derive(Clone, Debug)]
struct TrackedRetryConflict {
    op_id: usize,
    key: String,
    call_ns: u64,
    return_ns: u64,
    uid_guard_rv: Option<u64>,
    /// Revision already known to exist before this Delete was invoked
    /// (from causal preconditions, watch data events, or watch bookmarks).
    /// Any commit at `rv_hi <= min_existing_rv` happened before the Delete
    /// started and cannot cause it to lose a read-then-CAS round.
    min_existing_rv: u64,
}

/// One committed mutation extracted from an accepted [`KvModel`] linearization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WitnessCommit {
    /// Operation ID in the recorded history that produced this commit.
    pub op_id: usize,
    /// Resulting watch event kind (`Added`, `Modified`, or `Deleted`).
    pub kind: WatchEventKind,
    /// Object key mutated.
    pub key: String,
    /// New payload value for `Added`/`Modified`, or removed payload value for `Deleted`.
    pub value: String,
    /// Predecessor live entry before this mutation (`None` for `Added`).
    pub prev_entry: Option<LiveEntry>,
    /// Globally propagated minimum commit RV from the witness's final snapshot chain.
    pub rev_lo: u64,
    /// Globally propagated maximum commit RV from the witness's final snapshot chain.
    pub rev_hi: u64,
    /// Operation invocation timestamp (monotonic ns).
    pub call_ns: u64,
    /// Operation completion timestamp (monotonic ns).
    pub return_ns: u64,
}

/// Replay extracted from an accepted [`KvModel`] Porcupine witness, shared with
/// [`crate::watch_validator::WatchValidator`] so watch correlation and final
/// convergence validate against the exact same linearization.
#[derive(Clone, Debug)]
pub struct KvWitness {
    /// Every mutation that committed in the witness, in linearization (global RV) order.
    pub commits: Vec<WitnessCommit>,
    /// Globally tightened chronological snapshot chain from the witness's final state.
    pub snapshots: Vec<SnapshotEntry>,
}

/// Porcupine [`Model`] for Kubernetes KV / CRUD + CAS + MVCC `resourceVersion` histories.
#[derive(Clone, Debug)]
pub struct KvModel {
    initial_rev: u64,
    initial_live: BTreeMap<String, LiveEntry>,
    /// Optional exact pre-baseline snapshots `(rv, live)` strictly `< initial_rev`
    /// (e.g. the driver's own seed creation before the baseline quorum List).
    pre_baseline_snapshots: Vec<(u64, BTreeMap<String, LiveEntry>)>,
    track_snapshots: bool,
    /// `(key, value) -> observed RVs` harvested from successful reads/watches
    /// so `Unknown` writes that actually committed can transition to their
    /// true RV. A value written more than once is seen at more than one RV,
    /// so every observed RV is kept.
    value_rv_hints: HashMap<(String, String), BTreeSet<u64>>,
    /// Number of post-baseline Create/Update operations that could commit each
    /// `(key, value)` pair (`Created`, `Updated`, or `Unknown`). When this
    /// exceeds the number of post-baseline RV hints, another write can account
    /// for existing hints and an ambiguous write retains its hidden-RV branch.
    value_writer_counts: HashMap<(String, String), usize>,
    /// `(key, prev_rv) -> delete_rv` harvested from watch `DELETED` events so
    /// `Delete` transitions can pin the exact server delete revision.
    delete_rv_hints: HashMap<(String, u64), u64>,
    /// Exact delete RV mapped by `op.id` when uniquely required by a consistent
    /// 1-to-1 matching to a watch `DELETED` event.
    delete_rv_by_op: BTreeMap<usize, u64>,
    /// Watch receipt upper-bound overrides (`op.id -> min_watch_recv_ns`).
    effective_return_overrides: BTreeMap<usize, u64>,
    /// `Unknown` Create/Update ops proven committed by a watch event (`op.id -> rv`).
    forced_commit_value_ops: BTreeMap<usize, u64>,
    /// `Unknown` Delete ops proven committed by a watch event (`op.id -> (prev_rv, del_rv)`).
    forced_commit_delete_ops: BTreeMap<usize, (u64, u64)>,
    /// Sorted prefix-max `(recv_ns, max_rv)` of live scoped watch data events
    /// (`ADDED`/`MODIFIED`/`DELETED`, `rv > initial_rev`, `recv_ns > 0`).
    /// Any strictly linearizable op invoked at `call > recv_ns` MUST observe
    /// `state.rev >= max_rv`.
    watch_data_floor: Vec<(u64, u64)>,
    /// Sorted prefix-max `(recv_ns, max_bm_rv)` of watch `BOOKMARK` events
    /// (including pre-worker WatchList `initial-events-end` bookmarks).
    /// Any mutation invoked at `call > recv_ns` MUST commit at `rv > max_bm_rv`,
    /// and any quorum `List` invoked at `call > recv_ns` MUST return `list_rv >= max_bm_rv`.
    watch_bookmark_floor: Vec<(u64, u64)>,
    /// Cleanly completed watch streams covering `(lo, hi]` used to ensure WGL
    /// never commits a mutation inside `(lo, hi]` that was omitted from a covered watch.
    covered_watches: Vec<CoveredWatchStream>,
    /// Merged inclusive `[lo_inc, hi_inc]` ranges covered by at least one stream
    /// in `covered_watches` (sorted, non-overlapping).
    merged_covered_ranges: Vec<(u64, u64)>,
    /// Maps each `Update`/`Delete -> Conflict` `op.id` to the exact set of
    /// overlapping `Delete` `op.id`s on the same key (for P2-3).
    overlapping_deletes_by_conflict: BTreeMap<usize, BTreeSet<usize>>,
    /// Set of all `Delete` `op.id`s that appear in `overlapping_deletes_by_conflict`.
    tracked_delete_ops: BTreeSet<usize>,
    /// `(key, value)` pairs produced solely by post-baseline CRUD operations
    /// (never admissible in a pre-epoch historical snapshot).
    post_epoch_only_values: HashSet<(String, String)>,
    /// Every commit above the baseline that a watch stream delivered as a
    /// live event, by RV. Each must be the commit of exactly one operation in
    /// the witness, attributed in RV order.
    observed_commits: BTreeMap<u64, ObservedCommit>,
    /// For each tracked `Delete` `op.id`: the sorted invocation times of the
    /// `Conflict` operations that list it in `overlapping_deletes_by_conflict`.
    conflict_calls_by_delete: BTreeMap<usize, Vec<u64>>,
    /// `op.id -> guard_rv` for requests that carried a UID precondition: the
    /// RV at which the client had observed the incarnation it named.
    incarnation_guards: BTreeMap<usize, u64>,
    /// `op.id -> rv` for requests whose precondition was taken from an
    /// observation at `rv` (see [`KvModel::with_observation_floors`]).
    observation_floors: BTreeMap<usize, u64>,
    /// How many times in a row the server retries a `Delete` whose
    /// read-then-CAS lost against a concurrent write before answering
    /// `409 Conflict` (0 = it never gives up).
    delete_retry_budget: usize,
    /// `Delete(precondition_rv: None) -> Conflict` operations that could
    /// potentially reach `delete_retry_budget` overlapping commits, tracked
    /// per-witness inside [`KvState::retry_conflict_commits`].
    tracked_retry_conflicts: Vec<TrackedRetryConflict>,
}

/// Number of consecutive lost read-then-CAS rounds after which the RustKube
/// API server gives up on a `DELETE` and answers `409 Conflict` although every
/// precondition of the request still holds (`MAX_RETRIES` in `rk-apiserver`'s
/// request pipeline; pinned by the `r5_p0_3_*` integration test). Stock
/// `kube-apiserver` retries such a delete without bound and never produces
/// this answer, so the default only ever widens what is accepted from a
/// server that documents a retry budget.
pub const DEFAULT_DELETE_RETRY_BUDGET: usize = 16;

impl Default for KvModel {
    fn default() -> Self {
        Self::new()
    }
}

impl KvModel {
    /// Creates an empty [`KvModel`] starting at revision 0.
    #[must_use]
    pub fn new() -> Self {
        Self {
            initial_rev: 0,
            initial_live: BTreeMap::new(),
            pre_baseline_snapshots: Vec::new(),
            track_snapshots: true,
            value_rv_hints: HashMap::new(),
            value_writer_counts: HashMap::new(),
            delete_rv_hints: HashMap::new(),
            delete_rv_by_op: BTreeMap::new(),
            effective_return_overrides: BTreeMap::new(),
            forced_commit_value_ops: BTreeMap::new(),
            forced_commit_delete_ops: BTreeMap::new(),
            watch_data_floor: Vec::new(),
            watch_bookmark_floor: Vec::new(),
            covered_watches: Vec::new(),
            merged_covered_ranges: Vec::new(),
            overlapping_deletes_by_conflict: BTreeMap::new(),
            tracked_delete_ops: BTreeSet::new(),
            post_epoch_only_values: HashSet::new(),
            observed_commits: BTreeMap::new(),
            conflict_calls_by_delete: BTreeMap::new(),
            incarnation_guards: BTreeMap::new(),
            observation_floors: BTreeMap::new(),
            delete_retry_budget: DEFAULT_DELETE_RETRY_BUDGET,
            tracked_retry_conflicts: Vec::new(),
        }
    }

    /// Creates a [`KvModel`] seeded with an initial baseline snapshot (e.g. from
    /// a quorum `List` executed prior to concurrent traffic).
    #[must_use]
    pub fn with_initial(initial_rev: u64, initial_live: BTreeMap<String, LiveEntry>) -> Self {
        Self {
            initial_rev,
            initial_live,
            ..Self::new()
        }
    }

    /// Adds known exact pre-baseline historical snapshots `(rv, live)` (with
    /// `rv < initial_rev`), e.g. the driver's own pre-baseline seed creation.
    #[must_use]
    pub fn with_pre_baseline_snapshots(
        mut self,
        mut snapshots: Vec<(u64, BTreeMap<String, LiveEntry>)>,
    ) -> Self {
        snapshots.retain(|(rv, _)| *rv < self.initial_rev);
        snapshots.sort_by_key(|(rv, _)| *rv);
        snapshots.dedup_by_key(|(rv, _)| *rv);
        self.pre_baseline_snapshots = snapshots;
        self
    }

    /// Declares which `Delete` operations carried a UID precondition
    /// (`op.id -> guard_rv`, the RV at which the client had observed the
    /// object whose UID it sent).
    ///
    /// A UID names one incarnation of a key. Such a `Delete` removes the key
    /// only while that incarnation is still the live one; once the key has
    /// been deleted after `guard_rv` (and so, if live, re-created), the only
    /// admissible outcome against the live key is `Conflict`, whatever its
    /// resourceVersion precondition.
    ///
    /// The guard is also a causal fact: the request was sent only after the
    /// client had seen the cluster at `guard_rv`, so whatever its outcome
    /// (including `NotFound`), it took effect at a cluster revision at or
    /// above `guard_rv` (see [`KvModel::with_observation_floors`]).
    #[must_use]
    pub fn with_incarnation_guards(mut self, guards: BTreeMap<usize, u64>) -> Self {
        self.incarnation_guards = guards;
        self
    }

    /// Declares, per operation (`op.id -> rv`), the resourceVersion of the
    /// observation that supplied the request's precondition.
    ///
    /// The client held a server response carrying `rv` before it invoked the
    /// operation, and revisions are assigned in commit order, so the commit
    /// at `rv` precedes every point at which the operation can take effect.
    /// The witness therefore places the operation at a cluster revision of at
    /// least `rv`, whatever it returned: no outcome of the request (success,
    /// `Conflict`, `NotFound`, or an ambiguous one) can be ordered before the
    /// write its own precondition was read from, even when the recorded
    /// intervals of the two operations overlap.
    #[must_use]
    pub fn with_observation_floors(mut self, floors: BTreeMap<usize, u64>) -> Self {
        self.observation_floors = floors;
        self
    }

    /// Sets how many consecutive lost read-then-CAS rounds make the server
    /// under test give up on a `Delete` with `409 Conflict` (see
    /// [`DEFAULT_DELETE_RETRY_BUDGET`]). `0` declares a server that never
    /// gives up: a `Conflict` for a `Delete` without a resourceVersion
    /// precondition is then accepted only when its UID precondition names an
    /// incarnation that is gone.
    #[must_use]
    pub const fn with_delete_retry_budget(mut self, budget: usize) -> Self {
        self.delete_retry_budget = budget;
        self
    }

    /// Index of the first snapshot produced by a modeled mutation: the
    /// pre-baseline snapshots and the baseline itself are all exact.
    fn first_mutation_snapshot_idx(&self) -> usize {
        self.pre_baseline_snapshots.len() + 1
    }

    /// Successors of a `Get(rv=0)` that returned `target` from a recorded
    /// snapshot of `key`.
    ///
    /// An entry introduced by a mutation snapshot carries that snapshot's
    /// commit RV, so `target.rv` must lie inside the introducing snapshot's
    /// current `[rev_lo, rev_hi]` (a hidden write's stale placeholder never
    /// matches below a tightened floor, R9 P0-1), and an unpinned introducing
    /// snapshot is pinned to `target.rv`.
    fn any_get_snapshot_successors(
        &self,
        state: &KvState,
        key: &str,
        target: &LiveEntry,
        out: &mut Vec<KvState>,
    ) {
        let chain = state.snapshots.as_ref();
        // Untracked chain (or a live map the chain does not mirror): an exact
        // live entry is its own committed RV.
        if state.live.get(key) == Some(target)
            && !state.pending_rv_bounds.contains_key(key)
            && chain.last().is_none_or(|s| *s.live != state.live)
        {
            out.push(state.clone());
            return;
        }
        if chain.is_empty() {
            return;
        }
        let first_mutation = self.first_mutation_snapshot_idx();
        let mut seen = BTreeSet::new();
        for (j, snap) in chain.iter().enumerate() {
            let Some(snap_entry) = snap.live.get(key) else {
                continue;
            };
            if snap_entry.value != target.value {
                continue;
            }
            let si = introducing_snapshot(chain, j, key);
            if !seen.insert(si) {
                continue;
            }
            let Some(intro) = chain.get(si) else {
                continue;
            };
            if si < first_mutation {
                if snap_entry.rv == target.rv {
                    out.push(state.clone());
                    return;
                }
                continue;
            }
            if intro.rev_lo == intro.rev_hi && intro.rev_lo == target.rv {
                out.push(state.clone());
                return;
            }
            if target.rv < intro.rev_lo || target.rv > intro.rev_hi {
                continue;
            }
            let mut next = state.clone();
            let pinned = if state
                .pending_rv_bounds
                .get(key)
                .is_some_and(|&(_, _, p_si)| p_si == Some(si))
            {
                next.pin_pending_key(key, target.rv, self.track_snapshots, first_mutation)
            } else {
                next.tighten_snapshot_bounds(si, target.rv, target.rv, first_mutation)
            };
            if pinned {
                out.push(next);
            }
        }
    }

    /// Cluster revision the client had already observed when it invoked
    /// `op_id`, if the driver recorded one.
    fn causal_floor(&self, op_id: usize) -> Option<u64> {
        match (
            self.incarnation_guards.get(&op_id),
            self.observation_floors.get(&op_id),
        ) {
            (Some(&a), Some(&b)) => Some(a.max(b)),
            (Some(&a), None) | (None, Some(&a)) => Some(a),
            (None, None) => None,
        }
    }

    /// Acceptance-path condition for retry-exhaustion `409 Conflict` on a
    /// `Delete` without a resourceVersion precondition (`precondition_rv: None`):
    ///
    /// Applies **iff**:
    /// 1. `self.delete_retry_budget > 0` (the server under test has a bounded
    ///    read-then-CAS retry loop, e.g. `DEFAULT_DELETE_RETRY_BUDGET = 16` for
    ///    `rk-apiserver`; `0` for stock `kube-apiserver` which retries without
    ///    bound); AND
    /// 2. The **same Porcupine witness** (`state`) has actually committed at
    ///    least `self.delete_retry_budget` distinct `Update`/`Delete` operations
    ///    on the same key inside `[op.call, op.return_]` (not merely overlapping
    ///    `Unknown` requests that took their non-commit branch or could not win
    ///    a CAS); AND
    /// 3. For a UID-guarded `Delete`, every counted commit acted on the **same
    ///    incarnation** observed at `guard_rv` (committed strictly after
    ///    `guard_rv`, before that incarnation was removed) and no operation with
    ///    `effective_return < op.call` was linearized after it.
    ///
    /// If the checker cannot finish searching for such a witness within its
    /// budget, Porcupine returns [`crate::porcupine::CheckResult::Unknown`]
    /// (inconclusive), never a pass.
    /// Consumes retry-exhaustion credit for `op_id` if and only if THIS witness
    /// has at least `self.delete_retry_budget` distinct same-incarnation
    /// commits that can all lie strictly above `tc.min_existing_rv`, tightening
    /// any relied-upon hidden snapshot's `rev_lo` to `>= tc.min_existing_rv + 1`
    /// so later operations cannot pin it below the Delete's floor (R8 P0-1).
    fn consume_retry_exhaustion(&self, state: &KvState, op_id: usize) -> Option<KvState> {
        if self.delete_retry_budget == 0 {
            return None;
        }
        let tc = self
            .tracked_retry_conflicts
            .iter()
            .find(|tc| tc.op_id == op_id)?;
        let credit = state.retry_conflict_commits.get(&op_id)?;
        let budget = self.delete_retry_budget;
        if credit.exact >= budget {
            let mut next = state.clone();
            next.retry_conflict_commits.remove(&op_id);
            return Some(next);
        }
        let need = budget - credit.exact;
        if credit.pending_snaps.len() < need {
            return None;
        }
        let threshold_snap = credit.pending_snaps[credit.pending_snaps.len() - need];
        let min_rv = tc.min_existing_rv.checked_add(1)?;
        let mut next = state.clone();
        next.retry_conflict_commits.remove(&op_id);
        if !next.enforce_snapshot_min_rv(threshold_snap, min_rv, self.first_mutation_snapshot_idx())
        {
            return None;
        }
        Some(next)
    }

    #[cfg(test)]
    fn retry_exhaustion_explains(&self, state: &KvState, op_id: usize) -> bool {
        self.consume_retry_exhaustion(state, op_id).is_some()
    }

    /// Extracts the committed-mutation timeline and final snapshot chain from an
    /// accepted [`crate::porcupine::check_operations_with_witness`] trace.
    #[must_use]
    pub fn extract_witness(
        &self,
        ops: &[Operation<KvInput, KvOutput>],
        steps: &[WitnessStep<KvState>],
    ) -> KvWitness {
        let op_by_id: BTreeMap<usize, &Operation<KvInput, KvOutput>> =
            ops.iter().map(|op| (op.id, op)).collect();
        let init_state = self.init();
        let final_snapshots: Vec<SnapshotEntry> = steps.last().map_or_else(
            || (*init_state.snapshots).clone(),
            |s| (*s.state_after.snapshots).clone(),
        );

        let mut commits = Vec::new();
        let mut prev_state = &init_state;
        for step in steps {
            let next_state = &step.state_after;
            if next_state.snapshots.len() > prev_state.snapshots.len() {
                let snap_idx = next_state.snapshots.len() - 1;
                let (rev_lo, rev_hi) = final_snapshots
                    .get(snap_idx)
                    .map_or((next_state.rev, next_state.rev), |s| (s.rev_lo, s.rev_hi));
                if let Some(op) = op_by_id.get(&step.op_id) {
                    match &op.input {
                        KvInput::Create { key, value } => {
                            commits.push(WitnessCommit {
                                op_id: op.id,
                                kind: WatchEventKind::Added,
                                key: key.clone(),
                                value: value.clone(),
                                prev_entry: None,
                                rev_lo,
                                rev_hi,
                                call_ns: op.call,
                                return_ns: op.return_,
                            });
                        }
                        KvInput::Update { key, value, .. } => {
                            commits.push(WitnessCommit {
                                op_id: op.id,
                                kind: WatchEventKind::Modified,
                                key: key.clone(),
                                value: value.clone(),
                                prev_entry: prev_state.live.get(key).cloned(),
                                rev_lo,
                                rev_hi,
                                call_ns: op.call,
                                return_ns: op.return_,
                            });
                        }
                        KvInput::Delete { key, .. } => {
                            if let Some(prev) = prev_state.live.get(key) {
                                commits.push(WitnessCommit {
                                    op_id: op.id,
                                    kind: WatchEventKind::Deleted,
                                    key: key.clone(),
                                    value: prev.value.clone(),
                                    prev_entry: Some(prev.clone()),
                                    rev_lo,
                                    rev_hi,
                                    call_ns: op.call,
                                    return_ns: op.return_,
                                });
                            }
                        }
                        KvInput::Get { .. } | KvInput::List { .. } => {}
                    }
                }
            }
            prev_state = next_state;
        }
        KvWitness {
            commits,
            snapshots: final_snapshots,
        }
    }

    /// Harvests observed RV hints, watch receipt causality bounds, forced
    /// commit decisions for watch-observed ambiguous writes, and concurrent
    /// deletion race metadata from the recorded operation history and watch
    /// streams.
    #[must_use]
    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    pub fn with_history_hints(
        mut self,
        ops: &[Operation<KvInput, KvOutput>],
        watches: &[WatchStreamRecord],
    ) -> Self {
        let mut needs_snapshots = !self.pre_baseline_snapshots.is_empty() || !watches.is_empty();

        // Values present in initial or pre-baseline snapshots.
        let mut initial_values: HashSet<(String, String)> = HashSet::new();
        for (k, e) in &self.initial_live {
            initial_values.insert((k.clone(), e.value.clone()));
        }
        for (_, snap) in &self.pre_baseline_snapshots {
            for (k, e) in snap {
                initial_values.insert((k.clone(), e.value.clone()));
            }
        }

        // 1. Harvest value RV hints and post-epoch values from ops.
        for op in ops {
            match &op.input {
                KvInput::Get {
                    mode: GetRvMode::Any,
                    ..
                }
                | KvInput::List {
                    mode: ListRvMode::Any | ListRvMode::NotOlderThan(_) | ListRvMode::Exact(_),
                } => needs_snapshots = true,
                KvInput::Create { key, value } | KvInput::Update { key, value, .. } => {
                    let pair = (key.clone(), value.clone());
                    if !initial_values.contains(&pair) {
                        self.post_epoch_only_values.insert(pair.clone());
                    }
                    if matches!(
                        op.output,
                        KvOutput::Created { .. }
                            | KvOutput::Updated { .. }
                            | KvOutput::Unknown { .. }
                    ) {
                        *self.value_writer_counts.entry(pair).or_insert(0) += 1;
                    }
                }
                _ => {}
            }
            // An ambiguous Create/Update may commit at a hidden RV that only a
            // later CAS precondition reveals. The snapshot chain is what keeps
            // several such hidden RVs mutually ordered, so always track it then.
            if matches!(
                (&op.input, &op.output),
                (
                    KvInput::Create { .. } | KvInput::Update { .. },
                    KvOutput::Unknown { .. }
                )
            ) {
                needs_snapshots = true;
            }
            match (&op.input, &op.output) {
                (KvInput::Get { key, .. }, KvOutput::Found { value, rv })
                | (
                    KvInput::Delete { key, .. },
                    KvOutput::Deleted {
                        prev_rv: Some(rv),
                        prev_value: Some(value),
                    },
                ) => {
                    self.value_rv_hints
                        .entry((key.clone(), value.clone()))
                        .or_default()
                        .insert(*rv);
                }
                (KvInput::List { .. }, KvOutput::ListOk { items, .. }) => {
                    for (k, entry) in items {
                        self.value_rv_hints
                            .entry((k.clone(), entry.value.clone()))
                            .or_default()
                            .insert(entry.rv);
                    }
                }
                _ => {}
            }
        }

        // 2. Harvest RV hints, watch receipt upper-bounds, forced commit
        //    decisions, global watch-data + bookmark RV floors, and covered
        //    watch stream windows from watch streams.
        let mut raw_receipt_floors: Vec<(u64, u64)> = Vec::new();
        let mut raw_bookmark_floors: Vec<(u64, u64)> = Vec::new();
        let mut collected_deletes_by_key: BTreeMap<String, BTreeMap<u64, CollectedDeleteEvent>> =
            BTreeMap::new();

        for stream in watches {
            let mut in_initial = stream.send_initial_events;
            let mut saw_initial_end = !stream.send_initial_events;
            let mut effective_start_rv = if stream.send_initial_events {
                0
            } else {
                stream.start_rv
            };
            let mut max_stream_rv = effective_start_rv;
            let mut cw_values: HashSet<(WatchEventKind, String, String, u64)> = HashSet::new();
            let mut cw_deletes: HashMap<String, Vec<CoveredDeleteEvent>> = HashMap::new();

            let mut last_key_rv: HashMap<String, u64> = HashMap::new();
            if !stream.send_initial_events {
                if let Some(init) = &stream.initial_state {
                    for (k, e) in init {
                        last_key_rv.insert(k.clone(), e.rv);
                    }
                }
            }
            for ev in &stream.events {
                if ev.kind == WatchEventKind::Bookmark {
                    if ev.rv > 0 && ev.recv_ns > 0 {
                        raw_bookmark_floors.push((ev.recv_ns, ev.rv));
                    }
                    if ev.initial_events_end {
                        in_initial = false;
                        saw_initial_end = true;
                        effective_start_rv = ev.rv;
                        max_stream_rv = max_stream_rv.max(ev.rv);
                    } else if !in_initial {
                        max_stream_rv = max_stream_rv.max(ev.rv);
                    }
                    continue;
                }
                if ev.kind == WatchEventKind::Error {
                    continue;
                }
                if !in_initial {
                    max_stream_rv = max_stream_rv.max(ev.rv);
                }
                match ev.kind {
                    WatchEventKind::Added | WatchEventKind::Modified => {
                        if let (Some(k), Some(v)) = (&ev.key, &ev.value) {
                            self.value_rv_hints
                                .entry((k.clone(), v.clone()))
                                .or_default()
                                .insert(ev.rv);
                            last_key_rv.insert(k.clone(), ev.rv);

                            if !in_initial {
                                cw_values.insert((ev.kind, k.clone(), v.clone(), ev.rv));
                                if ev.rv > self.initial_rev && ev.recv_ns > 0 {
                                    raw_receipt_floors.push((ev.recv_ns, ev.rv));
                                }
                                self.record_observed_commit(
                                    ev.rv,
                                    ObservedEffect::Value {
                                        kind: ev.kind,
                                        key: k.clone(),
                                        value: v.clone(),
                                    },
                                    ev.recv_ns,
                                );
                                self.bind_watch_value_event(ops, ev.kind, k, v, ev.rv, ev.recv_ns);
                            }
                        }
                    }
                    WatchEventKind::Deleted => {
                        if let Some(k) = &ev.key {
                            let prev_rv = last_key_rv
                                .remove(k)
                                .or_else(|| self.initial_live.get(k).map(|e| e.rv))
                                .or_else(|| {
                                    // The removed version is the latest one
                                    // carrying this value below the deletion.
                                    ev.value.as_ref().and_then(|v| {
                                        self.value_rv_hints
                                            .get(&(k.clone(), v.clone()))
                                            .and_then(|rvs| rvs.range(..ev.rv).next_back().copied())
                                    })
                                });
                            if let Some(pr) = prev_rv {
                                self.delete_rv_hints.entry((k.clone(), pr)).or_insert(ev.rv);
                            }
                            if !in_initial {
                                cw_deletes
                                    .entry(k.clone())
                                    .or_default()
                                    .push(CoveredDeleteEvent {
                                        rv: ev.rv,
                                        prev_rv,
                                        prev_val: ev.value.clone(),
                                    });
                                if ev.rv > self.initial_rev && ev.recv_ns > 0 {
                                    raw_receipt_floors.push((ev.recv_ns, ev.rv));
                                }
                                self.record_observed_commit(
                                    ev.rv,
                                    ObservedEffect::Delete {
                                        key: k.clone(),
                                        prev_rv,
                                        prev_val: ev.value.clone(),
                                    },
                                    ev.recv_ns,
                                );
                                let entry = collected_deletes_by_key
                                    .entry(k.clone())
                                    .or_default()
                                    .entry(ev.rv)
                                    .or_insert_with(|| CollectedDeleteEvent {
                                        del_rv: ev.rv,
                                        prev_rv,
                                        prev_val: ev.value.clone(),
                                        min_recv_ns: ev.recv_ns,
                                    });
                                if entry.prev_rv.is_none() {
                                    entry.prev_rv = prev_rv;
                                }
                                if entry.prev_val.is_none() {
                                    entry.prev_val.clone_from(&ev.value);
                                }
                                if ev.recv_ns > 0
                                    && (entry.min_recv_ns == 0 || ev.recv_ns < entry.min_recv_ns)
                                {
                                    entry.min_recv_ns = ev.recv_ns;
                                }
                            }
                        }
                    }
                    WatchEventKind::Bookmark | WatchEventKind::Error => {}
                }
            }

            // Every watch stream's ALREADY-DELIVERED prefix `(effective_start_rv, max_stream_rv]`
            // is an authoritative coverage window regardless of whether the stream
            // later timed out, expired on resume, or failed to reach the drain fence
            // (R6 finding 7): omitting a commit strictly before a later delivered
            // event is proved by the delivered prefix alone.
            if saw_initial_end && max_stream_rv > effective_start_rv {
                self.covered_watches.push(CoveredWatchStream {
                    lo: effective_start_rv,
                    hi: max_stream_rv,
                    value_events: cw_values,
                    delete_events: cw_deletes,
                });
            }
        }

        // Merge covered watch ranges into sorted non-overlapping inclusive intervals.
        let mut raw_ranges: Vec<(u64, u64)> = self
            .covered_watches
            .iter()
            .filter_map(|cw| cw.lo.checked_add(1).map(|lo_inc| (lo_inc, cw.hi)))
            .filter(|&(a, b)| a <= b)
            .collect();
        raw_ranges.sort_by_key(|&(a, b)| (a, b));
        for (a, b) in raw_ranges {
            if let Some(last) = self.merged_covered_ranges.last_mut() {
                if a <= last.1.saturating_add(1) {
                    last.1 = last.1.max(b);
                    continue;
                }
            }
            self.merged_covered_ranges.push((a, b));
        }

        // Perform 1-to-1 causal delete matching per key (P1-3): never assign an
        // earlier watch receipt to a future request, and only pin an assignment
        // when uniquely required by every consistent 1-to-1 matching!
        self.bind_watch_delete_events(ops, &collected_deletes_by_key);

        // Build sorted prefix-max tables for scoped data RVs and global bookmark RVs.
        Self::build_prefix_max_floor(raw_receipt_floors, &mut self.watch_data_floor);
        Self::build_prefix_max_floor(raw_bookmark_floors, &mut self.watch_bookmark_floor);

        // 3. Identify Update/Delete -> Conflict ops and the exact overlapping
        //    Delete op IDs on the same key (for P2-3).
        let mut deletes_by_key: HashMap<&str, Vec<(usize, u64, u64)>> = HashMap::new();
        for op in ops {
            if let KvInput::Delete { key, .. } = &op.input {
                if matches!(
                    op.output,
                    KvOutput::Deleted { .. } | KvOutput::Unknown { .. }
                ) {
                    let eff_ret = self.effective_return(op).max(op.call);
                    deletes_by_key
                        .entry(key.as_str())
                        .or_default()
                        .push((op.id, op.call, eff_ret));
                }
            }
        }
        for op in ops {
            if !matches!(op.output, KvOutput::Conflict) {
                continue;
            }
            let key = match &op.input {
                KvInput::Update { key, .. }
                | KvInput::Delete {
                    key,
                    precondition_rv: Some(_),
                } => key.as_str(),
                _ => continue,
            };
            let op_ret = op.return_.max(op.call);
            if let Some(dels) = deletes_by_key.get(key) {
                let mut overlapping = BTreeSet::new();
                for &(did, dcall, dret) in dels {
                    if did != op.id && dcall <= op_ret && op.call <= dret {
                        overlapping.insert(did);
                    }
                }
                if !overlapping.is_empty() {
                    self.tracked_delete_ops.extend(overlapping.iter().copied());
                    for &did in &overlapping {
                        self.conflict_calls_by_delete
                            .entry(did)
                            .or_default()
                            .push(op.call);
                    }
                    self.overlapping_deletes_by_conflict
                        .insert(op.id, overlapping);
                }
            }
        }
        for calls in self.conflict_calls_by_delete.values_mut() {
            calls.sort_unstable();
            calls.dedup();
        }

        // 4. Identify every `Delete` without a resourceVersion precondition that
        //    returned `Conflict` and could potentially have at least
        //    `delete_retry_budget` overlapping `Update`/`Delete` commits on the
        //    same key. Actual commit counting happens per-witness inside
        //    `KvState::retry_conflict_commits` so uncommitted `Unknown` writes
        //    (or stale CAS writes that cannot commit) never count (R6 finding 3).
        self.tracked_retry_conflicts.clear();
        if self.delete_retry_budget > 0 {
            for op in ops {
                let KvInput::Delete {
                    key,
                    precondition_rv: None,
                } = &op.input
                else {
                    continue;
                };
                if !matches!(op.output, KvOutput::Conflict) {
                    continue;
                }
                let op_ret = op.return_.max(op.call);
                let uid_guard_rv = self.incarnation_guards.get(&op.id).copied();
                let mut potential = 0usize;
                for other in ops {
                    if other.id == op.id || other.input.key() != Some(key.as_str()) {
                        continue;
                    }
                    let eff_ret = self.effective_return(other).max(other.call);
                    if other.call > op_ret || eff_ret < op.call {
                        continue;
                    }
                    if matches!(
                        (&other.input, &other.output),
                        (
                            KvInput::Update { .. },
                            KvOutput::Updated { .. } | KvOutput::Unknown { .. }
                        ) | (
                            KvInput::Delete { .. },
                            KvOutput::Deleted { .. } | KvOutput::Unknown { .. }
                        )
                    ) {
                        potential += 1;
                    }
                }
                if potential >= self.delete_retry_budget {
                    let min_existing_rv = self
                        .causal_floor(op.id)
                        .unwrap_or(0)
                        .max(self.min_watch_rev_before(op.call))
                        .max(self.min_bookmark_rev_before(op.call));
                    self.tracked_retry_conflicts.push(TrackedRetryConflict {
                        op_id: op.id,
                        key: key.clone(),
                        call_ns: op.call,
                        return_ns: op_ret,
                        uid_guard_rv,
                        min_existing_rv,
                    });
                }
            }
        }

        if !self.tracked_retry_conflicts.is_empty() {
            needs_snapshots = true;
        }

        self.track_snapshots = needs_snapshots;
        self
    }

    /// Records a live watch event at `rv` as a commit the witness must
    /// attribute to one operation (events at or below the baseline are state
    /// the model starts from, not commits of recorded operations).
    fn record_observed_commit(&mut self, rv: u64, effect: ObservedEffect, recv_ns: u64) {
        if rv <= self.initial_rev {
            return;
        }
        let Some(cur) = self.observed_commits.get_mut(&rv) else {
            self.observed_commits.insert(
                rv,
                ObservedCommit {
                    effect,
                    min_recv_ns: recv_ns,
                },
            );
            return;
        };
        if recv_ns > 0 && (cur.min_recv_ns == 0 || recv_ns < cur.min_recv_ns) {
            cur.min_recv_ns = recv_ns;
        }
        let agrees = match (&mut cur.effect, &effect) {
            (
                ObservedEffect::Value { kind, key, value },
                ObservedEffect::Value {
                    kind: o_kind,
                    key: o_key,
                    value: o_value,
                },
            ) => kind == o_kind && key == o_key && value == o_value,
            (
                ObservedEffect::Delete {
                    key,
                    prev_rv,
                    prev_val,
                },
                ObservedEffect::Delete {
                    key: o_key,
                    prev_rv: o_prev_rv,
                    prev_val: o_prev_val,
                },
            ) => {
                let same = key == o_key
                    && prev_val == o_prev_val
                    && (prev_rv.is_none() || o_prev_rv.is_none() || prev_rv == o_prev_rv);
                if same && prev_rv.is_none() {
                    *prev_rv = *o_prev_rv;
                }
                same
            }
            _ => false,
        };
        if !agrees {
            cur.effect = ObservedEffect::Contradictory;
        }
    }

    /// Smallest watch-observed commit this branch has not yet attributed.
    fn next_unconsumed_observed(&self, state: &KvState) -> Option<(u64, &ObservedCommit)> {
        self.observed_commits
            .range((
                std::ops::Bound::Excluded(state.observed_upto),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .map(|(&rv, commit)| (rv, commit))
    }

    /// Decides whether an operation with `effect` may commit at exactly `rv`
    /// and returns the branch's new `observed_upto` if so.
    ///
    /// Commit RVs only grow along a witness, so committing above an observed
    /// commit that is still unattributed would leave it without an operation
    /// for good; committing exactly at one requires being the operation the
    /// watch saw.
    fn attribute_exact_commit(
        &self,
        state: &KvState,
        rv: u64,
        call_ns: u64,
        effect: &CommitEffect<'_>,
    ) -> Option<u64> {
        if rv <= state.observed_upto {
            return None;
        }
        match self.next_unconsumed_observed(state) {
            Some((next_rv, _)) if next_rv < rv => None,
            Some((next_rv, commit)) if next_rv == rv => (commit.explained_by(effect)
                && (commit.min_recv_ns == 0 || call_ns <= commit.min_recv_ns))
                .then_some(rv),
            _ => Some(state.observed_upto),
        }
    }

    /// Intervals in which an operation may commit at an RV no watch reported:
    /// outside every covered watch window and strictly below the next
    /// observed commit this branch still has to attribute.
    fn hidden_commit_intervals(&self, state: &KvState, min_rev_lo: u64) -> Vec<(u64, u64)> {
        let mut intervals = self.uncovered_commit_intervals(min_rev_lo);
        if let Some((next_rv, _)) = self.next_unconsumed_observed(state) {
            let cap = next_rv.saturating_sub(1);
            intervals.retain_mut(|(lo, hi)| {
                *hi = (*hi).min(cap);
                *lo <= *hi
            });
        }
        intervals
    }

    /// Post-processes one successor produced by linearizing an operation
    /// whose effective return is `eff_return`; returns `false` to drop it.
    fn settle_successor(&self, next: &mut KvState, eff_return: u64) -> bool {
        // An observed commit at or below the branch's revision floor can no
        // longer be produced by any later operation.
        if self
            .observed_commits
            .range(..=next.rev)
            .next_back()
            .is_some_and(|(&rv, _)| rv > next.observed_upto)
        {
            return false;
        }
        // Everything ordered after a removal takes effect no earlier than it,
        // so the removal happened no later than each such operation returned.
        if !next.last_delete_op_by_key.is_empty() {
            next.last_delete_op_by_key.retain(|_, (did, latest)| {
                let bound = (*latest).min(eff_return);
                let usable = self.conflict_calls_by_delete.get(did).and_then(|calls| {
                    let pos = calls.partition_point(|&call| call <= bound);
                    pos.checked_sub(1).and_then(|p| calls.get(p).copied())
                });
                usable.is_some_and(|call| {
                    *latest = call;
                    true
                })
            });
        }
        // Any operation whose effective return precedes a tracked Delete
        // Conflict's invocation proves that every commit ordered before it
        // happened strictly before that Delete started, so none of those
        // earlier commits could have caused that Delete to lose a CAS round.
        self.clear_retry_conflicts_before(next, eff_return);
        true
    }

    fn clear_retry_conflicts_before(&self, next: &mut KvState, eff_return: u64) {
        if !next.retry_conflict_commits.is_empty() {
            for tc in &self.tracked_retry_conflicts {
                if eff_return < tc.call_ns {
                    next.retry_conflict_commits.remove(&tc.op_id);
                }
            }
        }
    }

    /// Records that `op_id` committed an `Update` or `Delete` on `key` in
    /// revision interval `[commit_rv_lo, commit_rv_hi]` (at snapshot index
    /// `snap_idx`) in THIS witness, updating the contending commit credit for
    /// every tracked `Delete(precondition_rv: None) -> Conflict` whose interval
    /// overlaps `[op_call, commit_eff_ret]` and (for UID-guarded deletes) whose
    /// guarded incarnation is still active at `state_before` (R8 P0-1).
    #[allow(clippy::too_many_arguments)]
    fn record_commit_for_retry_conflicts(
        &self,
        state_before: &KvState,
        next: &mut KvState,
        op_id: usize,
        op_call: u64,
        commit_eff_ret: u64,
        key: &str,
        commit_rv_lo: u64,
        commit_rv_hi: u64,
        snap_idx: Option<usize>,
    ) {
        if self.tracked_retry_conflicts.is_empty() {
            return;
        }
        let budget = self.delete_retry_budget;
        for tc in &self.tracked_retry_conflicts {
            if tc.key != key || tc.op_id == op_id {
                continue;
            }
            if op_call > tc.return_ns || commit_eff_ret < tc.call_ns {
                continue;
            }
            if commit_rv_hi <= tc.min_existing_rv {
                continue;
            }
            if tc.uid_guard_rv.is_some() && self.incarnation_replaced(state_before, tc.op_id, key) {
                continue;
            }
            let credit = next.retry_conflict_commits.entry(tc.op_id).or_default();
            if credit.exact >= budget {
                continue;
            }
            if commit_rv_lo > tc.min_existing_rv {
                credit.exact = credit.exact.saturating_add(1);
                let max_pending = budget.saturating_sub(credit.exact);
                if credit.pending_snaps.len() > max_pending {
                    let drop_n = credit.pending_snaps.len() - max_pending;
                    credit.pending_snaps.drain(..drop_n);
                }
            } else if let Some(si) = snap_idx {
                credit.pending_snaps.push(si);
                let max_pending = budget.saturating_sub(credit.exact);
                if credit.pending_snaps.len() > max_pending {
                    let drop_n = credit.pending_snaps.len() - max_pending;
                    credit.pending_snaps.drain(..drop_n);
                }
            }
        }
    }

    fn settle_successors(&self, eff_return: u64, start: usize, out: &mut Vec<KvState>) {
        let mut pos = 0usize;
        out.retain_mut(|next| {
            let idx = pos;
            pos += 1;
            idx < start || self.settle_successor(next, eff_return)
        });
    }

    /// A `Conflict` against an absent key is a delete race only if the
    /// removing `Delete` overlaps the request AND the removal can still be
    /// placed at or after the request's invocation.
    fn absent_conflict_is_delete_race(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        key: &str,
    ) -> bool {
        self.overlapping_deletes_by_conflict
            .get(&op_id)
            .is_some_and(|dels| {
                state
                    .last_delete_op_by_key
                    .get(key)
                    .is_some_and(|(did, latest)| dels.contains(did) && call_ns <= *latest)
            })
    }

    /// A CAS at `expected_rv` lost against the live `key`, so the key's RV is
    /// not `expected_rv`. When that RV is still a hidden interval the point is
    /// removed from it (splitting the branch in two when it lies inside), so
    /// the same hidden RV can never also explain a CAS success at
    /// `expected_rv`.
    fn push_cas_conflict_successors(
        &self,
        state: &KvState,
        key: &str,
        expected_rv: u64,
        out: &mut Vec<KvState>,
    ) {
        let Some(cur) = state.live.get(key) else {
            return;
        };
        let Some(&(lo, hi, _)) = state.pending_rv_bounds.get(key) else {
            if cur.rv != expected_rv {
                out.push(state.clone());
            }
            return;
        };
        if expected_rv < lo || expected_rv > hi {
            out.push(state.clone());
            return;
        }
        if expected_rv > lo {
            let mut below = state.clone();
            if below.restrict_pending_key(
                key,
                lo,
                expected_rv - 1,
                self.track_snapshots,
                self.first_mutation_snapshot_idx(),
            ) {
                out.push(below);
            }
        }
        if expected_rv < hi {
            let mut above = state.clone();
            if above.restrict_pending_key(
                key,
                expected_rv + 1,
                hi,
                self.track_snapshots,
                self.first_mutation_snapshot_idx(),
            ) {
                out.push(above);
            }
        }
    }

    /// `true` iff `op_id` carried a UID precondition naming an incarnation of
    /// `key` that this branch has deleted since the client observed it.
    fn incarnation_replaced(&self, state: &KvState, op_id: usize, key: &str) -> bool {
        self.incarnation_guards
            .get(&op_id)
            .is_some_and(|&guard_rv| {
                state
                    .removed_floor
                    .get(key)
                    .is_some_and(|&removed| removed > guard_rv)
            })
    }

    /// Pushes the successor of `base` in which `key` is written with `value`
    /// at exactly `rv`, if that commit is admissible.
    #[allow(clippy::too_many_arguments)]
    fn commit_value_exact(
        &self,
        base: &KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        kind: WatchEventKind,
        key: &str,
        value: &str,
        rv: u64,
        min_bm_rev: u64,
        out: &mut Vec<KvState>,
    ) {
        if rv <= base.rev.max(min_bm_rev) || !self.covered_value_event_ok(kind, key, value, rv) {
            return;
        }
        let Some(observed_upto) = self.attribute_exact_commit(
            base,
            rv,
            call_ns,
            &CommitEffect::Value { kind, key, value },
        ) else {
            return;
        };
        let mut next = base.clone();
        if !next.tighten_pending_hi_before_commit(rv) {
            return;
        }
        next.live.insert(
            key.to_owned(),
            LiveEntry {
                value: value.to_owned(),
                rv,
            },
        );
        next.last_delete_op_by_key.remove(key);
        next.rev = rv;
        next.observed_upto = observed_upto;
        let Some(snap_idx) = next.push_mutation_snapshot(rv, rv, self.track_snapshots) else {
            return;
        };
        let commit_eff_ret = self
            .observed_commits
            .get(&rv)
            .map(|c| c.min_recv_ns)
            .filter(|&recv_ns| recv_ns > 0)
            .map_or(eff_ret, |recv_ns| eff_ret.min(recv_ns));
        self.clear_retry_conflicts_before(&mut next, commit_eff_ret);
        if kind == WatchEventKind::Modified {
            self.record_commit_for_retry_conflicts(
                base,
                &mut next,
                op_id,
                call_ns,
                commit_eff_ret,
                key,
                rv,
                rv,
                snap_idx,
            );
        }
        out.push(next);
    }

    /// Pushes the successors of `base` in which an ambiguous write of `key`
    /// committed: at its hinted RV, at the next unattributed observed commit
    /// when that event carries the same write, or (with no hint at all) at a
    /// hidden RV.
    #[allow(clippy::too_many_arguments)]
    fn commit_ambiguous_value(
        &self,
        base: &KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        forced_rv: Option<u64>,
        kind: WatchEventKind,
        key: &str,
        value: &str,
        min_bm_rev: u64,
        out: &mut Vec<KvState>,
    ) {
        // Every RV at which a read or watch reported this exact write. A
        // value written once has one; the same value written again (after the
        // key was deleted) is reported at one RV per commit.
        let hinted: Vec<u64> = match forced_rv {
            Some(rv) => vec![rv],
            None => self
                .value_rv_hints
                .get(&(key.to_owned(), value.to_owned()))
                .map(|rvs| rvs.iter().copied().collect())
                .unwrap_or_default(),
        };
        // Try exact hinted RVs first.
        for &rv in &hinted {
            self.commit_value_exact(
                base, op_id, call_ns, eff_ret, kind, key, value, rv, min_bm_rev, out,
            );
        }
        // The next unattributed observed commit carrying this write is an RV
        // this operation may own even when no read reported it.
        if forced_rv.is_none() {
            if let Some((next_rv, commit)) = self.next_unconsumed_observed(base) {
                if !hinted.contains(&next_rv)
                    && commit.explained_by(&CommitEffect::Value { kind, key, value })
                {
                    self.commit_value_exact(
                        base, op_id, call_ns, eff_ret, kind, key, value, next_rv, min_bm_rev, out,
                    );
                }
            }
            // Keep the hidden-RV branch whenever no hint exists OR another
            // write (or initial snapshot) can account for the existing hints
            // (R7 P1-4: repeated values must not drop legal hidden commits).
            let post_baseline_hints = hinted.iter().filter(|&&rv| rv > self.initial_rev).count();
            let post_baseline_writers = self
                .value_writer_counts
                .get(&(key.to_owned(), value.to_owned()))
                .copied()
                .unwrap_or(0);
            if hinted.is_empty() || post_baseline_writers > post_baseline_hints {
                let min_next_rv = base.rev.max(min_bm_rev).saturating_add(1);
                for (iv_lo, iv_hi) in self.hidden_commit_intervals(base, min_next_rv) {
                    let mut next = base.clone();
                    if !next.tighten_pending_hi_before_commit(iv_hi) {
                        continue;
                    }
                    next.live.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.to_owned(),
                            rv: iv_lo,
                        },
                    );
                    next.last_delete_op_by_key.remove(key);
                    next.rev = iv_lo;
                    if let Some(snap_idx) =
                        next.push_mutation_snapshot(iv_lo, iv_hi, self.track_snapshots)
                    {
                        if kind == WatchEventKind::Modified {
                            self.record_commit_for_retry_conflicts(
                                base, &mut next, op_id, call_ns, eff_ret, key, iv_lo, iv_hi,
                                snap_idx,
                            );
                        }
                        if iv_lo < iv_hi {
                            next.pending_rv_bounds
                                .insert(key.to_owned(), (iv_lo, iv_hi, snap_idx));
                        }
                        out.push(next);
                    }
                }
            }
        }
    }

    /// Pushes every admissible successor of `base` in which `op_id` removes
    /// the live `key` (holding `cur_val` at an RV in `eff_lo..=eff_hi`).
    ///
    /// The removal commits either at an exact RV (the one pinned for this
    /// operation, else the next unattributed observed `DELETED` it explains)
    /// or, unless pinned, at a hidden RV. Both alternatives are kept when a
    /// `DELETED` event could belong to this or to another `Delete`.
    #[allow(clippy::too_many_arguments)]
    fn commit_delete(
        &self,
        base: &KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        key: &str,
        cur_val: &str,
        eff_lo: u64,
        eff_hi: u64,
        pinned_rv: Option<u64>,
        min_bm_rev: u64,
        out: &mut Vec<KvState>,
    ) {
        let min_del_rv = base.rev.max(min_bm_rev).saturating_add(1);
        let effect = CommitEffect::Delete {
            key,
            rv_lo: eff_lo,
            rv_hi: eff_hi,
            value: cur_val,
        };
        let exact_rv = pinned_rv.or_else(|| {
            self.next_unconsumed_observed(base)
                .filter(|(_, commit)| commit.explained_by(&effect))
                .map(|(rv, _)| rv)
        });
        if let Some(del_rv) = exact_rv {
            if del_rv >= min_del_rv
                && self.covered_delete_event_ok(key, eff_lo, eff_hi, cur_val, del_rv)
            {
                if let Some(observed_upto) =
                    self.attribute_exact_commit(base, del_rv, call_ns, &effect)
                {
                    let mut next = base.clone();
                    if next.tighten_pending_hi_before_commit(del_rv) {
                        next.observed_upto = observed_upto;
                        // A watch that delivered this removal bounds when it
                        // took effect.
                        let commit_bound_ns = self
                            .observed_commits
                            .get(&del_rv)
                            .map(|commit| commit.min_recv_ns)
                            .filter(|&recv_ns| recv_ns > 0)
                            .unwrap_or(u64::MAX);
                        self.finish_delete(
                            base,
                            next,
                            op_id,
                            call_ns,
                            eff_ret,
                            key,
                            del_rv,
                            del_rv,
                            commit_bound_ns,
                            out,
                        );
                    }
                }
            }
        }
        if pinned_rv.is_none() {
            for (iv_lo, iv_hi) in self.hidden_commit_intervals(base, min_del_rv) {
                let mut next = base.clone();
                if !next.tighten_pending_hi_before_commit(iv_hi) {
                    continue;
                }
                self.finish_delete(
                    base,
                    next,
                    op_id,
                    call_ns,
                    eff_ret,
                    key,
                    iv_lo,
                    iv_hi,
                    u64::MAX,
                    out,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_delete(
        &self,
        state_before: &KvState,
        mut next: KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        key: &str,
        rv_lo: u64,
        rv_hi: u64,
        commit_bound_ns: u64,
        out: &mut Vec<KvState>,
    ) {
        next.live.remove(key);
        if self.tracked_delete_ops.contains(&op_id) {
            next.last_delete_op_by_key
                .insert(key.to_owned(), (op_id, commit_bound_ns));
        } else {
            next.last_delete_op_by_key.remove(key);
        }
        if !self.incarnation_guards.is_empty() {
            next.removed_floor.insert(key.to_owned(), rv_lo);
        }
        next.rev = rv_lo;
        if let Some(snap_idx) = next.push_mutation_snapshot(rv_lo, rv_hi, self.track_snapshots) {
            let commit_eff_ret = if commit_bound_ns < u64::MAX {
                eff_ret.min(commit_bound_ns)
            } else {
                eff_ret
            };
            self.clear_retry_conflicts_before(&mut next, commit_eff_ret);
            self.record_commit_for_retry_conflicts(
                state_before,
                &mut next,
                op_id,
                call_ns,
                commit_eff_ret,
                key,
                rv_lo,
                rv_hi,
                snap_idx,
            );
            out.push(next);
        }
    }

    /// Resolves `key`'s pending RV interval ahead of its removal: pinned to
    /// `exact_prev` when the request or response names the removed RV,
    /// otherwise simply dropped with the key.
    fn resolve_pending_before_delete(
        &self,
        base: &mut KvState,
        key: &str,
        exact_prev: Option<u64>,
    ) -> bool {
        match exact_prev {
            Some(rv) => {
                !base.pending_rv_bounds.contains_key(key)
                    || base.pin_pending_key(
                        key,
                        rv,
                        self.track_snapshots,
                        self.first_mutation_snapshot_idx(),
                    )
            }
            None => {
                base.pending_rv_bounds.remove(key);
                true
            }
        }
    }

    fn build_prefix_max_floor(mut raw: Vec<(u64, u64)>, out: &mut Vec<(u64, u64)>) {
        raw.sort_by_key(|&(t, rv)| (t, rv));
        let mut running_max = 0u64;
        for (t, rv) in raw {
            if rv > running_max {
                running_max = rv;
                if let Some(last) = out.last_mut() {
                    if last.0 == t {
                        last.1 = running_max;
                        continue;
                    }
                }
                out.push((t, running_max));
            }
        }
    }

    fn bind_watch_value_event(
        &mut self,
        ops: &[Operation<KvInput, KvOutput>],
        kind: WatchEventKind,
        key: &str,
        value: &str,
        rv: u64,
        recv_ns: u64,
    ) {
        let mut definite_matches = Vec::new();
        let mut causal_unknown_matches = Vec::new();
        for op in ops {
            match (kind, &op.input, &op.output) {
                (
                    WatchEventKind::Added,
                    KvInput::Create { key: k, value: v },
                    KvOutput::Created { rv: r },
                )
                | (
                    WatchEventKind::Modified,
                    KvInput::Update {
                        key: k, value: v, ..
                    },
                    KvOutput::Updated { rv: r },
                ) if k == key && v == value && *r == rv => {
                    definite_matches.push(op.id);
                }
                (
                    WatchEventKind::Added,
                    KvInput::Create { key: k, value: v },
                    KvOutput::Unknown { .. },
                )
                | (
                    WatchEventKind::Modified,
                    KvInput::Update {
                        key: k, value: v, ..
                    },
                    KvOutput::Unknown { .. },
                ) if k == key && v == value && (recv_ns == 0 || op.call <= recv_ns) => {
                    causal_unknown_matches.push(op.id);
                }
                _ => {}
            }
        }

        if definite_matches.len() == 1 {
            let op_id = definite_matches[0];
            if recv_ns > 0 {
                self.effective_return_overrides
                    .entry(op_id)
                    .and_modify(|t| *t = (*t).min(recv_ns))
                    .or_insert(recv_ns);
            }
        } else if definite_matches.is_empty() && causal_unknown_matches.len() == 1 {
            let op_id = causal_unknown_matches[0];
            self.forced_commit_value_ops.insert(op_id, rv);
            if recv_ns > 0 {
                self.effective_return_overrides
                    .entry(op_id)
                    .and_modify(|t| *t = (*t).min(recv_ns))
                    .or_insert(recv_ns);
            }
        }
    }

    /// Performs per-key causal 1-to-1 bipartite matching between watch `DELETED`
    /// events and `Delete` operations, pinning an assignment ONLY when it is
    /// uniquely required by every valid matching covering all `DELETED` events
    /// and ALWAYS requiring `op.call <= recv_ns` (P1-3).
    fn bind_watch_delete_events(
        &mut self,
        ops: &[Operation<KvInput, KvOutput>],
        collected_by_key: &BTreeMap<String, BTreeMap<u64, CollectedDeleteEvent>>,
    ) {
        // Index definite write invocation times by `(key, rv)` so a definite
        // Delete returning before a predecessor version was even invoked cannot
        // match that later version's DELETED event.
        let mut pred_call_by_key_rv: HashMap<(&str, u64), u64> = HashMap::new();
        for op in ops {
            match (&op.input, &op.output) {
                (KvInput::Create { key, .. }, KvOutput::Created { rv })
                | (KvInput::Update { key, .. }, KvOutput::Updated { rv }) => {
                    pred_call_by_key_rv.insert((key.as_str(), *rv), op.call);
                }
                _ => {}
            }
        }

        for (key, ev_map) in collected_by_key {
            let events: Vec<&CollectedDeleteEvent> = ev_map.values().collect();
            if events.is_empty() {
                continue;
            }
            let del_ops: Vec<&Operation<KvInput, KvOutput>> = ops
                .iter()
                .filter(|op| {
                    matches!(&op.input, KvInput::Delete { key: k, .. } if k == key)
                        && matches!(
                            op.output,
                            KvOutput::Deleted { .. } | KvOutput::Unknown { .. }
                        )
                })
                .collect();
            if del_ops.is_empty() {
                continue;
            }

            let mut adj: Vec<Vec<usize>> = Vec::with_capacity(events.len());
            for ev in &events {
                let mut candidates = Vec::new();
                for (op_idx, op) in del_ops.iter().enumerate() {
                    // Never assign an earlier watch receipt to a future request!
                    if ev.min_recv_ns > 0 && op.call > ev.min_recv_ns {
                        continue;
                    }
                    let KvInput::Delete {
                        precondition_rv, ..
                    } = &op.input
                    else {
                        continue;
                    };
                    let pre_ok = match (precondition_rv, ev.prev_rv) {
                        (Some(pre), Some(pr)) => *pre == pr,
                        _ => true,
                    };
                    if !pre_ok {
                        continue;
                    }
                    match &op.output {
                        KvOutput::Deleted {
                            prev_rv: op_pr,
                            prev_value: op_pv,
                        } => {
                            let rv_ok = match (op_pr, ev.prev_rv) {
                                (Some(a), Some(b)) => *a == b,
                                _ => true,
                            };
                            let val_ok = match (op_pv.as_deref(), ev.prev_val.as_deref()) {
                                (Some(a), Some(b)) => a == b,
                                (Some(_), None) => false,
                                (None, _) => true,
                            };
                            let pred_time_ok = match ev.prev_rv {
                                Some(pr) if op.return_ > 0 => pred_call_by_key_rv
                                    .get(&(key.as_str(), pr))
                                    .is_none_or(|&pred_call| pred_call <= op.return_),
                                _ => true,
                            };
                            if rv_ok && val_ok && pred_time_ok {
                                candidates.push(op_idx);
                            }
                        }
                        KvOutput::Unknown { .. } => {
                            candidates.push(op_idx);
                        }
                        _ => {}
                    }
                }
                adj.push(candidates);
            }

            let Some(matching) = find_complete_bipartite_matching(&adj, del_ops.len(), None) else {
                // No consistent 1-to-1 causal matching covers all DELETED events;
                // never force an impossible assignment.
                continue;
            };

            for (ev_idx, &matched_op_idx) in matching.iter().enumerate() {
                // Pin `(ev_idx, matched_op_idx)` iff NO alternative complete
                // matching exists without that edge!
                if find_complete_bipartite_matching(
                    &adj,
                    del_ops.len(),
                    Some((ev_idx, matched_op_idx)),
                )
                .is_none()
                {
                    let ev = events[ev_idx];
                    let op = del_ops[matched_op_idx];
                    self.delete_rv_by_op.insert(op.id, ev.del_rv);
                    if matches!(op.output, KvOutput::Unknown { .. }) {
                        if let Some(pr) = ev.prev_rv {
                            self.forced_commit_delete_ops.insert(op.id, (pr, ev.del_rv));
                        }
                    }
                    if ev.min_recv_ns > 0 {
                        self.effective_return_overrides
                            .entry(op.id)
                            .and_modify(|t| *t = (*t).min(ev.min_recv_ns))
                            .or_insert(ev.min_recv_ns);
                    }
                }
            }
        }
    }

    /// Maximum scoped watch data RV observed strictly before `call_ns` (`recv_ns < call_ns`).
    fn min_watch_rev_before(&self, call_ns: u64) -> u64 {
        Self::floor_before(&self.watch_data_floor, call_ns)
    }

    /// Maximum watch bookmark RV observed strictly before `call_ns` (`recv_ns < call_ns`).
    fn min_bookmark_rev_before(&self, call_ns: u64) -> u64 {
        Self::floor_before(&self.watch_bookmark_floor, call_ns)
    }

    fn floor_before(table: &[(u64, u64)], call_ns: u64) -> u64 {
        if table.is_empty() || call_ns == 0 {
            return 0;
        }
        let pos = table.partition_point(|&(t, _)| t < call_ns);
        if pos == 0 { 0 } else { table[pos - 1].1 }
    }

    /// Returns `true` iff every cleanly covered watch whose `(lo, hi]` contains
    /// `rv` actually observed `(kind, key, value, rv)` (P1-2).
    fn covered_value_event_ok(
        &self,
        kind: WatchEventKind,
        key: &str,
        value: &str,
        rv: u64,
    ) -> bool {
        for cw in &self.covered_watches {
            if rv > cw.lo && rv <= cw.hi {
                let probe = (kind, key.to_owned(), value.to_owned(), rv);
                if !cw.value_events.contains(&probe) {
                    return false;
                }
            }
        }
        true
    }

    /// Returns `true` iff every cleanly covered watch whose `(lo, hi]` contains
    /// `del_rv` actually observed a compatible `DELETED` event for `key` at `del_rv`.
    fn covered_delete_event_ok(
        &self,
        key: &str,
        cur_rv_lo: u64,
        cur_rv_hi: u64,
        cur_val: &str,
        del_rv: u64,
    ) -> bool {
        for cw in &self.covered_watches {
            if del_rv > cw.lo && del_rv <= cw.hi {
                let matched = cw.delete_events.get(key).is_some_and(|evs| {
                    evs.iter().any(|ev| {
                        ev.rv == del_rv
                            && ev
                                .prev_rv
                                .is_none_or(|pr| pr >= cur_rv_lo && pr <= cur_rv_hi)
                            && ev.prev_val.as_deref() == Some(cur_val)
                    })
                });
                if !matched {
                    return false;
                }
            }
        }
        true
    }

    /// Returns all maximal inclusive intervals `[a, b]` within `[min_rev_lo, u64::MAX]`
    /// that are disjoint from every covered watch window `(cw.lo, cw.hi]`.
    fn uncovered_commit_intervals(&self, min_rev_lo: u64) -> Vec<(u64, u64)> {
        if self.merged_covered_ranges.is_empty() {
            return vec![(min_rev_lo, u64::MAX)];
        }
        let mut out = Vec::new();
        let mut cur = min_rev_lo;
        for &(cov_lo, cov_hi) in &self.merged_covered_ranges {
            if cov_hi < cur {
                continue;
            }
            if cov_lo > cur {
                out.push((cur, cov_lo - 1));
            }
            match cov_hi.checked_add(1) {
                Some(next_cur) => cur = next_cur,
                None => return out,
            }
        }
        out.push((cur, u64::MAX));
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn step_create(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        key: &str,
        value: &str,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        let min_bm_rev = self.min_bookmark_rev_before(call_ns);
        match output {
            KvOutput::Created { rv } => {
                if state.rev >= min_rev && !state.live.contains_key(key) {
                    self.commit_value_exact(
                        state,
                        op_id,
                        call_ns,
                        eff_ret,
                        WatchEventKind::Added,
                        key,
                        value,
                        *rv,
                        min_bm_rev,
                        out,
                    );
                }
            }
            KvOutput::AlreadyExists => {
                if state.rev >= min_rev && state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Unknown { .. } => {
                let forced_rv = self.forced_commit_value_ops.get(&op_id).copied();
                // Branch 1: did not commit (forbidden if a watch observed it commit!).
                if forced_rv.is_none() {
                    out.push(state.clone());
                }
                // Branch 2: committed (if key is currently absent). A commit
                // takes effect after the request was invoked, hence after
                // every commit a watch had already delivered by then.
                if state.rev >= min_rev && !state.live.contains_key(key) {
                    self.commit_ambiguous_value(
                        state,
                        op_id,
                        call_ns,
                        eff_ret,
                        forced_rv,
                        WatchEventKind::Added,
                        key,
                        value,
                        min_bm_rev,
                        out,
                    );
                }
            }
            _ => {}
        }
    }

    fn step_get(
        &self,
        state: &KvState,
        call_ns: u64,
        key: &str,
        mode: GetRvMode,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        let earliest_modeled_rv = state
            .snapshots
            .first()
            .map_or(self.initial_rev, |s| s.rev_lo);

        match output {
            KvOutput::Found { value, rv } => {
                let target = LiveEntry {
                    value: value.clone(),
                    rv: *rv,
                };
                match mode {
                    GetRvMode::Quorum => {
                        if state.rev >= min_rev {
                            if let Some(cur) = state.live.get(key) {
                                if cur.value == *value {
                                    if state.pending_rv_bounds.contains_key(key) {
                                        let mut next = state.clone();
                                        if next.pin_pending_key(
                                            key,
                                            *rv,
                                            self.track_snapshots,
                                            self.first_mutation_snapshot_idx(),
                                        ) {
                                            out.push(next);
                                        }
                                    } else if cur.rv == *rv {
                                        out.push(state.clone());
                                    }
                                }
                            }
                        }
                    }
                    GetRvMode::Any => {
                        let before = out.len();
                        self.any_get_snapshot_successors(state, key, &target, out);
                        let from_snapshot = out.len() > before;
                        if from_snapshot {
                            return;
                        }
                        if state.live.get(key).is_some_and(|cur| {
                            cur.value == *value && state.pending_rv_bounds.contains_key(key)
                        }) {
                            let mut next = state.clone();
                            if next.pin_pending_key(
                                key,
                                *rv,
                                self.track_snapshots,
                                self.first_mutation_snapshot_idx(),
                            ) {
                                out.push(next);
                            }
                        } else if *rv > 0
                            && *rv < earliest_modeled_rv
                            && !self
                                .post_epoch_only_values
                                .contains(&(key.to_owned(), value.clone()))
                        {
                            let mut next = state.clone();
                            next.pre_epoch_unverified = true;
                            out.push(next);
                        }
                    }
                }
            }
            KvOutput::NotFound => match mode {
                GetRvMode::Quorum => {
                    if state.rev >= min_rev && !state.live.contains_key(key) {
                        out.push(state.clone());
                    }
                }
                GetRvMode::Any => {
                    if state.existed_in_any_snapshot(key, None) {
                        out.push(state.clone());
                    } else if earliest_modeled_rv > 0 {
                        // Key existed in `initial_live`, but an `rv=0` watch-cache
                        // read may legitimately observe a pre-epoch revision before
                        // that key was created.
                        let mut next = state.clone();
                        next.pre_epoch_unverified = true;
                        out.push(next);
                    }
                }
            },
            KvOutput::ReadError { .. } | KvOutput::Expired | KvOutput::TooLarge => {
                out.push(state.clone());
            }
            _ => {}
        }
    }

    fn step_list(
        &self,
        state: &KvState,
        call_ns: u64,
        mode: ListRvMode,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        let min_bm_rev = self.min_bookmark_rev_before(call_ns);
        match output {
            KvOutput::ListOk { list_rv, items } => match mode {
                ListRvMode::Quorum => {
                    if state.rev >= min_rev
                        && *list_rv >= state.rev
                        && *list_rv >= min_rev
                        && *list_rv >= min_bm_rev
                        && items.len() == state.live.len()
                        && items.values().all(|e| e.rv <= *list_rv)
                    {
                        if state.pending_rv_bounds.is_empty() {
                            if *items == state.live {
                                let mut next = state.clone();
                                if next.cap_latest_snapshot_hi(
                                    *list_rv,
                                    self.track_snapshots,
                                    self.first_mutation_snapshot_idx(),
                                ) {
                                    next.rev = next.rev.max(*list_rv);
                                    out.push(next);
                                }
                            }
                        } else {
                            let first_mutation = self.first_mutation_snapshot_idx();
                            let mut next = state.clone();
                            let mut all_ok = true;
                            for (k, obs) in items {
                                let Some(cur) = next.live.get(k) else {
                                    all_ok = false;
                                    break;
                                };
                                if cur.value != obs.value {
                                    all_ok = false;
                                    break;
                                }
                                if next.pending_rv_bounds.contains_key(k) {
                                    if !next.pin_pending_key(
                                        k,
                                        obs.rv,
                                        self.track_snapshots,
                                        first_mutation,
                                    ) {
                                        all_ok = false;
                                        break;
                                    }
                                } else if cur.rv != obs.rv {
                                    all_ok = false;
                                    break;
                                }
                            }
                            if all_ok
                                && *list_rv >= next.rev
                                && next.cap_latest_snapshot_hi(
                                    *list_rv,
                                    self.track_snapshots,
                                    first_mutation,
                                )
                            {
                                next.rev = next.rev.max(*list_rv);
                                out.push(next);
                            }
                        }
                    }
                }
                ListRvMode::Any => {
                    state.match_snapshot_at(*list_rv, items, self, out);
                }
                ListRvMode::NotOlderThan(min_rv) => {
                    if *list_rv >= min_rv {
                        state.match_snapshot_at(*list_rv, items, self, out);
                    }
                }
                ListRvMode::Exact(target_rv) => {
                    if *list_rv == target_rv {
                        state.match_snapshot_at(target_rv, items, self, out);
                    }
                }
            },
            KvOutput::Expired | KvOutput::TooLarge => {
                if matches!(mode, ListRvMode::Exact(_) | ListRvMode::NotOlderThan(_)) {
                    out.push(state.clone());
                }
            }
            KvOutput::ReadError { .. } => {
                out.push(state.clone());
            }
            _ => {}
        }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn step_update(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        key: &str,
        expected_rv: u64,
        value: &str,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        let min_bm_rev = self.min_bookmark_rev_before(call_ns);
        match output {
            KvOutput::Updated { rv } => {
                if state.rev >= min_rev {
                    if let Some(cur) = state.live.get(key) {
                        let (lo, hi) = state.key_rv_bounds(key, cur.rv);
                        if expected_rv >= lo && expected_rv <= hi && *rv > expected_rv {
                            let mut base = state.clone();
                            if base.pending_rv_bounds.contains_key(key)
                                && !base.pin_pending_key(
                                    key,
                                    expected_rv,
                                    self.track_snapshots,
                                    self.first_mutation_snapshot_idx(),
                                )
                            {
                                return;
                            }
                            self.commit_value_exact(
                                &base,
                                op_id,
                                call_ns,
                                eff_ret,
                                WatchEventKind::Modified,
                                key,
                                value,
                                *rv,
                                min_bm_rev,
                                out,
                            );
                        }
                    }
                }
            }
            KvOutput::Conflict => {
                if state.rev >= min_rev {
                    if state.live.contains_key(key) {
                        self.push_cas_conflict_successors(state, key, expected_rv, out);
                    } else if self.absent_conflict_is_delete_race(state, op_id, call_ns, key) {
                        // Admissible ONLY when an overlapping concurrent Delete
                        // is the exact Delete that removed this key in this
                        // branch and that removal can still fall inside this
                        // request's own interval.
                        out.push(state.clone());
                    }
                }
            }
            KvOutput::NotFound => {
                if state.rev >= min_rev && !state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Unknown { .. } => {
                let forced_rv = self.forced_commit_value_ops.get(&op_id).copied();
                // Branch 1: did not commit (forbidden if watch proved commit!).
                if forced_rv.is_none() {
                    out.push(state.clone());
                }
                // Branch 2: committed iff current RV (or pending interval) admits `expected_rv`.
                if state.rev < min_rev {
                    return;
                }
                if let Some(cur) = state.live.get(key) {
                    let (lo, hi) = state.key_rv_bounds(key, cur.rv);
                    if expected_rv >= lo && expected_rv <= hi {
                        let mut base = state.clone();
                        if base.pending_rv_bounds.contains_key(key)
                            && !base.pin_pending_key(
                                key,
                                expected_rv,
                                self.track_snapshots,
                                self.first_mutation_snapshot_idx(),
                            )
                        {
                            return;
                        }
                        self.commit_ambiguous_value(
                            &base,
                            op_id,
                            call_ns,
                            eff_ret,
                            forced_rv,
                            WatchEventKind::Modified,
                            key,
                            value,
                            min_bm_rev,
                            out,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn step_delete(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        eff_ret: u64,
        key: &str,
        precondition_rv: Option<u64>,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        let min_bm_rev = self.min_bookmark_rev_before(call_ns);
        // A UID-guarded Delete never removes another incarnation of the key.
        let replaced = self.incarnation_replaced(state, op_id, key);
        match output {
            KvOutput::Deleted {
                prev_rv,
                prev_value,
            } => {
                if state.rev < min_rev || replaced {
                    return;
                }
                if let Some(cur) = state.live.get(key) {
                    let (lo, hi) = state.key_rv_bounds(key, cur.rv);
                    let pre_ok = precondition_rv.is_none_or(|exp| exp >= lo && exp <= hi);
                    let rv_ok = prev_rv.is_none_or(|r| r >= lo && r <= hi);
                    let agree_ok = match (precondition_rv, prev_rv) {
                        (Some(a), Some(b)) => a == *b,
                        _ => true,
                    };
                    let val_ok = prev_value.as_ref().is_none_or(|v| cur.value == *v);
                    if pre_ok && rv_ok && agree_ok && val_ok {
                        let mut base = state.clone();
                        let exact_prev = prev_rv.or(precondition_rv);
                        if !self.resolve_pending_before_delete(&mut base, key, exact_prev) {
                            return;
                        }
                        let (eff_lo, eff_hi) = exact_prev.map_or((lo, hi), |r| (r, r));
                        let pinned_rv = self.delete_rv_by_op.get(&op_id).copied().or_else(|| {
                            if eff_lo == eff_hi {
                                self.delete_rv_hints.get(&(key.to_owned(), eff_lo)).copied()
                            } else {
                                None
                            }
                        });
                        self.commit_delete(
                            &base, op_id, call_ns, eff_ret, key, &cur.value, eff_lo, eff_hi,
                            pinned_rv, min_bm_rev, out,
                        );
                    }
                }
            }
            KvOutput::NotFound => {
                if state.rev >= min_rev && !state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Conflict => {
                if state.rev < min_rev {
                    return;
                }
                if state.live.contains_key(key) {
                    if replaced {
                        // The UID precondition names an incarnation that is gone.
                        let mut next = state.clone();
                        next.retry_conflict_commits.remove(&op_id);
                        out.push(next);
                    } else if let Some(exp) = precondition_rv {
                        self.push_cas_conflict_successors(state, key, exp, out);
                    } else if let Some(next) = self.consume_retry_exhaustion(state, op_id) {
                        // Acceptance path (documented on `consume_retry_exhaustion`):
                        // THIS witness has actually committed >= `delete_retry_budget`
                        // distinct same-incarnation Update/Delete operations on `key`
                        // inside this Delete's interval and strictly above `min_existing_rv`.
                        out.push(next);
                    }
                } else if precondition_rv.is_some()
                    && self.absent_conflict_is_delete_race(state, op_id, call_ns, key)
                {
                    out.push(state.clone());
                } else if precondition_rv.is_none() {
                    if let Some(next) = self.consume_retry_exhaustion(state, op_id) {
                        // Final retry round lost to a concurrent Delete of the same
                        // incarnation (bringing the witness's commit count to the
                        // retry budget) so the server returned 409 before re-reading
                        // NotFound.
                        out.push(next);
                    }
                }
            }
            KvOutput::Unknown { .. } => {
                let forced = self.forced_commit_delete_ops.get(&op_id).copied();
                // Branch 1: did not commit (forbidden if watch observed DELETE!).
                if forced.is_none() {
                    out.push(state.clone());
                }
                // Branch 2: committed iff key exists and the preconditions hold.
                if state.rev < min_rev || replaced {
                    return;
                }
                if let Some(cur) = state.live.get(key) {
                    let (lo, hi) = state.key_rv_bounds(key, cur.rv);
                    let forced_pre_ok = forced.is_none_or(|(pr, _)| pr >= lo && pr <= hi);
                    let pre_ok = precondition_rv.is_none_or(|exp| exp >= lo && exp <= hi);
                    let agree_ok = match (forced, precondition_rv) {
                        (Some((pr, _)), Some(exp)) => pr == exp,
                        _ => true,
                    };
                    if forced_pre_ok && pre_ok && agree_ok {
                        let mut base = state.clone();
                        let exact_prev = forced.map(|(pr, _)| pr).or(precondition_rv);
                        if !self.resolve_pending_before_delete(&mut base, key, exact_prev) {
                            return;
                        }
                        let (eff_lo, eff_hi) = exact_prev.map_or((lo, hi), |r| (r, r));
                        let pinned_rv = forced
                            .map(|(_, drv)| drv)
                            .or_else(|| self.delete_rv_by_op.get(&op_id).copied())
                            .or_else(|| {
                                if eff_lo == eff_hi {
                                    self.delete_rv_hints.get(&(key.to_owned(), eff_lo)).copied()
                                } else {
                                    None
                                }
                            });
                        self.commit_delete(
                            &base, op_id, call_ns, eff_ret, key, &cur.value, eff_lo, eff_hi,
                            pinned_rv, min_bm_rev, out,
                        );
                    }
                }
            }
            _ => {}
        }
    }
}

/// Finds a complete 1-to-1 matching covering every left vertex `0..adj.len()`
/// into right vertices `0..right_count`, optionally forbidding one `(u, v)` edge.
fn find_complete_bipartite_matching(
    adj: &[Vec<usize>],
    right_count: usize,
    forbidden: Option<(usize, usize)>,
) -> Option<Vec<usize>> {
    let mut matched_by_right: Vec<Option<usize>> = vec![None; right_count];
    for u in 0..adj.len() {
        let mut seen = vec![false; right_count];
        if !augment_bipartite(u, adj, forbidden, &mut matched_by_right, &mut seen) {
            return None;
        }
    }
    let mut left_match = vec![usize::MAX; adj.len()];
    for (r, slot) in matched_by_right.into_iter().enumerate() {
        if let Some(u) = slot {
            left_match[u] = r;
        }
    }
    Some(left_match)
}

fn augment_bipartite(
    u: usize,
    adj: &[Vec<usize>],
    forbidden: Option<(usize, usize)>,
    matched_by_right: &mut [Option<usize>],
    seen: &mut [bool],
) -> bool {
    for &v in &adj[u] {
        if forbidden == Some((u, v)) || seen[v] {
            continue;
        }
        seen[v] = true;
        match matched_by_right[v] {
            None => {
                matched_by_right[v] = Some(u);
                return true;
            }
            Some(prev_u) => {
                if augment_bipartite(prev_u, adj, forbidden, matched_by_right, seen) {
                    matched_by_right[v] = Some(u);
                    return true;
                }
            }
        }
    }
    false
}

impl Model for KvModel {
    type State = KvState;
    type Input = KvInput;
    type Output = KvOutput;

    fn init(&self) -> KvState {
        let snapshots = if self.track_snapshots {
            let mut chain = Vec::with_capacity(self.pre_baseline_snapshots.len() + 1);
            for (rv, live) in &self.pre_baseline_snapshots {
                chain.push(SnapshotEntry {
                    rev_lo: *rv,
                    rev_hi: *rv,
                    live: Arc::new(live.clone()),
                });
            }
            chain.push(SnapshotEntry {
                rev_lo: self.initial_rev,
                rev_hi: self.initial_rev,
                live: Arc::new(self.initial_live.clone()),
            });
            Arc::new(chain)
        } else {
            Arc::new(Vec::new())
        };
        KvState {
            live: self.initial_live.clone(),
            rev: self.initial_rev,
            snapshots,
            last_delete_op_by_key: BTreeMap::new(),
            observed_upto: 0,
            removed_floor: BTreeMap::new(),
            pending_rv_bounds: BTreeMap::new(),
            retry_conflict_commits: BTreeMap::new(),
            pre_epoch_unverified: false,
        }
    }

    fn steps(&self, state: &KvState, input: &KvInput, output: &KvOutput, out: &mut Vec<KvState>) {
        let start = out.len();
        match input {
            KvInput::Create { key, value } => {
                self.step_create(state, usize::MAX, 0, u64::MAX, key, value, output, out);
            }
            KvInput::Get { key, mode } => self.step_get(state, 0, key, *mode, output, out),
            KvInput::List { mode } => self.step_list(state, 0, *mode, output, out),
            KvInput::Update {
                key,
                expected_rv,
                value,
            } => self.step_update(
                state,
                usize::MAX,
                0,
                u64::MAX,
                key,
                *expected_rv,
                value,
                output,
                out,
            ),
            KvInput::Delete {
                key,
                precondition_rv,
            } => self.step_delete(
                state,
                usize::MAX,
                0,
                u64::MAX,
                key,
                *precondition_rv,
                output,
                out,
            ),
        }
        self.settle_successors(u64::MAX, start, out);
    }

    fn steps_op(&self, state: &KvState, op: &Operation<KvInput, KvOutput>, out: &mut Vec<KvState>) {
        let start = out.len();
        let eff_ret = self.effective_return(op);
        // The client had seen the cluster at `floor` before it sent this
        // request, so the request takes effect at a revision of at least
        // `floor`. Raising the branch's revision floor first makes every
        // outcome (including `NotFound` and `Conflict`, which leave no other
        // trace) fall after the commit the precondition was read from: a
        // branch that has not linearized that commit yet can never do so
        // afterwards and dies on the operation that reported it.
        let raised;
        let state = match self.causal_floor(op.id) {
            Some(floor) if floor > state.rev => {
                let mut lifted = state.clone();
                lifted.rev = floor;
                raised = lifted;
                &raised
            }
            _ => state,
        };
        match &op.input {
            KvInput::Create { key, value } => {
                self.step_create(state, op.id, op.call, eff_ret, key, value, &op.output, out);
            }
            KvInput::Get { key, mode } => {
                self.step_get(state, op.call, key, *mode, &op.output, out);
            }
            KvInput::List { mode } => self.step_list(state, op.call, *mode, &op.output, out),
            KvInput::Update {
                key,
                expected_rv,
                value,
            } => self.step_update(
                state,
                op.id,
                op.call,
                eff_ret,
                key,
                *expected_rv,
                value,
                &op.output,
                out,
            ),
            KvInput::Delete {
                key,
                precondition_rv,
            } => self.step_delete(
                state,
                op.id,
                op.call,
                eff_ret,
                key,
                *precondition_rv,
                &op.output,
                out,
            ),
        }
        self.settle_successors(eff_ret, start, out);
    }

    fn effective_return(&self, op: &Operation<KvInput, KvOutput>) -> u64 {
        let is_unknown_write = matches!(op.output, KvOutput::Unknown { .. })
            && matches!(
                op.input,
                KvInput::Create { .. } | KvInput::Update { .. } | KvInput::Delete { .. }
            );
        if let Some(&watch_recv) = self.effective_return_overrides.get(&op.id) {
            if is_unknown_write {
                // Watch receipt proves commit happened <= watch_recv (which may be
                // after client timeout or before client return).
                watch_recv
            } else {
                // Both HTTP response and watch receipt upper-bound the commit point.
                op.return_.min(watch_recv)
            }
        } else if is_unknown_write {
            // Timed-out / indeterminate write without watch confirmation may commit
            // arbitrarily late (after client timeout) while keeping `op.return_`
            // untouched for diagnostics.
            u64::MAX
        } else {
            op.return_.max(op.call)
        }
    }

    /// A complete witness must have attributed every watch-observed commit
    /// to one of its operations.
    fn final_state_rejection(&self, state: &KvState) -> Option<String> {
        let (rv, commit) = self.next_unconsumed_observed(state)?;
        Some(format!(
            "watch-observed commit at rv={rv} ({:?}) is not the commit of any linearized operation",
            commit.effect
        ))
    }

    fn inconclusive_reason(&self, state: &KvState) -> Option<UnknownReason> {
        if state.pre_epoch_unverified {
            Some(UnknownReason::PreEpochHistory)
        } else {
            None
        }
    }

    /// Always keeps all operations in a single joint partition so global
    /// cross-key `resourceVersion` monotonicity is strictly enforced.
    fn partition(&self, ops: &[Operation<KvInput, KvOutput>]) -> Vec<Vec<usize>> {
        if ops.is_empty() {
            Vec::new()
        } else {
            vec![(0..ops.len()).collect()]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::porcupine::{CheckConfig, CheckResult, check_operations};
    use crate::watch_validator::RecordedWatchEvent;

    #[test]
    fn kv_model_accepts_valid_crud_cas_and_list_modes() {
        let mut snap2 = BTreeMap::new();
        snap2.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let mut snap3 = BTreeMap::new();
        snap3.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v2".to_owned(),
                rv: 3,
            },
        );

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 0,
                output: KvOutput::Created { rv: 2 },
                return_: 10,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 15,
                output: KvOutput::Updated { rv: 3 },
                return_: 25,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::List {
                    mode: ListRvMode::Exact(2),
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 2,
                    items: snap2.clone(),
                },
                return_: 40,
            },
            Operation {
                id: 3,
                client_id: 2,
                input: KvInput::List {
                    mode: ListRvMode::Any,
                },
                call: 45,
                output: KvOutput::ListOk {
                    list_rv: 2,
                    items: snap2,
                },
                return_: 50,
            },
            Operation {
                id: 4,
                client_id: 1,
                input: KvInput::List {
                    mode: ListRvMode::NotOlderThan(3),
                },
                call: 55,
                output: KvOutput::ListOk {
                    list_rv: 3,
                    items: snap3.clone(),
                },
                return_: 60,
            },
            Operation {
                id: 5,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 65,
                output: KvOutput::ListOk {
                    list_rv: 3,
                    items: snap3,
                },
                return_: 70,
            },
        ];

        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(res.is_linearizable(), "{res:?}");
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn kv_model_rejects_stale_quorum_read_lost_cas_and_stale_not_older_than() {
        // 1. Stale quorum Get after Update completed.
        let stale_get = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 0,
                output: KvOutput::Created { rv: 2 },
                return_: 10,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 20,
                output: KvOutput::Updated { rv: 3 },
                return_: 30,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::Get {
                    key: "k1".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                call: 40,
                output: KvOutput::Found {
                    value: "v1".to_owned(),
                    rv: 2,
                },
                return_: 50,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&stale_get, &[]);
        assert!(check_operations(&model, &stale_get, &CheckConfig::default()).is_illegal());

        // 2. Lost CAS update (stale expected_rv=2 succeeds after rv=3 committed).
        let lost_cas = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 0,
                output: KvOutput::Created { rv: 2 },
                return_: 10,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 20,
                output: KvOutput::Updated { rv: 3 },
                return_: 30,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v3-stale-cas".to_owned(),
                },
                call: 40,
                output: KvOutput::Updated { rv: 4 },
                return_: 50,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&lost_cas, &[]);
        assert!(check_operations(&model, &lost_cas, &CheckConfig::default()).is_illegal());

        // 3. Stale NotOlderThan list returning list_rv < min_rv.
        let mut snap2 = BTreeMap::new();
        snap2.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let stale_not_older = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 0,
                output: KvOutput::Created { rv: 2 },
                return_: 10,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 20,
                output: KvOutput::Updated { rv: 3 },
                return_: 30,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::List {
                    mode: ListRvMode::NotOlderThan(3),
                },
                call: 40,
                output: KvOutput::ListOk {
                    list_rv: 2,
                    items: snap2,
                },
                return_: 50,
            },
        ];
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&stale_not_older, &[]);
        assert!(check_operations(&model, &stale_not_older, &CheckConfig::default()).is_illegal());
    }

    // P1-4 reproducer: Create t=1..10, ADDED @ t=3, quorum Get t=4..5 -> NotFound => Illegal!
    #[test]
    fn p1_4_joint_watch_receipt_tightens_commit_deadline_and_rejects_stale_get() {
        for create_output in [
            KvOutput::Created { rv: 2 },
            KvOutput::Unknown {
                detail: "timeout".to_owned(),
            },
        ] {
            let ops = vec![
                Operation {
                    id: 0,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "k1".to_owned(),
                        value: "v1".to_owned(),
                    },
                    call: 1,
                    output: create_output,
                    return_: 10,
                },
                Operation {
                    id: 1,
                    client_id: 1,
                    input: KvInput::Get {
                        key: "k1".to_owned(),
                        mode: GetRvMode::Quorum,
                    },
                    call: 4,
                    output: KvOutput::NotFound,
                    return_: 5,
                },
            ];
            let watch = WatchStreamRecord {
                watch_id: 0,
                label: "w0".to_owned(),
                start_rv: 1,
                send_initial_events: false,
                allow_bookmarks: true,
                wire_format: "json".to_owned(),
                initial_state: Some(BTreeMap::new()),
                events: vec![RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 3,

                    ..Default::default()
                }],
                completed_cleanly: true,
                required_fence_rv: None,
                ..Default::default()
            };
            let model =
                KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[watch]);
            let res = check_operations(&model, &ops, &CheckConfig::default());
            assert!(
                res.is_illegal(),
                "expected Illegal when watch saw ADDED@t=3 before quorum Get@t=4..5 -> NotFound, got {res:?}"
            );
        }
    }

    // P1-7 reproducers: hidden delete commit revision interval consistency for Exact(rv).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn p1_7_hidden_delete_interval_accepts_valid_exact_and_rejects_contradictory_exact() {
        let mut snap_k1 = BTreeMap::new();
        snap_k1.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );

        // Part A: valid Exact(5) observing k1 still live after Create@2 & untimestamped Delete@9.
        let valid_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 1,
                output: KvOutput::Created { rv: 2 },
                return_: 2,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 3,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 4,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::List {
                    mode: ListRvMode::Exact(5),
                },
                call: 5,
                output: KvOutput::ListOk {
                    list_rv: 5,
                    items: snap_k1.clone(),
                },
                return_: 6,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&valid_ops, &[]);
        let res = check_operations(&model, &valid_ops, &CheckConfig::default());
        assert!(
            res.is_linearizable(),
            "valid Exact(5) after Create@2 & untimestamped Delete@9 must pass, got {res:?}"
        );

        // Part B: contradictory Exact(5) responses (one populated, one empty) after write @10 => Illegal!
        let contradictory_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 1,
                output: KvOutput::Created { rv: 2 },
                return_: 2,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 3,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 4,
            },
            Operation {
                id: 2,
                client_id: 0,
                input: KvInput::Create {
                    key: "k2".to_owned(),
                    value: "v2".to_owned(),
                },
                call: 5,
                output: KvOutput::Created { rv: 10 },
                return_: 6,
            },
            Operation {
                id: 3,
                client_id: 1,
                input: KvInput::List {
                    mode: ListRvMode::Exact(5),
                },
                call: 7,
                output: KvOutput::ListOk {
                    list_rv: 5,
                    items: snap_k1,
                },
                return_: 8,
            },
            Operation {
                id: 4,
                client_id: 2,
                input: KvInput::List {
                    mode: ListRvMode::Exact(5),
                },
                call: 9,
                output: KvOutput::ListOk {
                    list_rv: 5,
                    items: BTreeMap::new(),
                },
                return_: 10,
            },
        ];
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&contradictory_ops, &[]);
        let res = check_operations(&model, &contradictory_ops, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "contradictory Exact(5) responses must be rejected as Illegal, got {res:?}"
        );
    }

    // P1-8 reproducer: timed-out Create, quorum Get -> NotFound, then later Get -> Found PASSES!
    #[test]
    fn p1_8_late_committing_timed_out_write_is_linearizable() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "client timeout".to_owned(),
                },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Get {
                    key: "k1".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::NotFound,
                return_: 40,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Get {
                    key: "k1".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                call: 50,
                output: KvOutput::Found {
                    value: "v1".to_owned(),
                    rv: 2,
                },
                return_: 60,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            res.is_linearizable(),
            "late-committing timed-out Create must linearize after earlier NotFound, got {res:?}"
        );
        // Client timeout timestamp on Operation is preserved untouched for diagnostics.
        assert_eq!(ops[0].return_, 20);
    }

    // P1-9 reproducer: seed@9 + baseline@12 + Exact(9).
    #[test]
    fn p1_9_pre_baseline_seed_and_exact_snapshot_handling() {
        let mut seed_live = BTreeMap::new();
        seed_live.insert(
            "seed".to_owned(),
            LiveEntry {
                value: "seed-v".to_owned(),
                rv: 9,
            },
        );
        let ops = vec![Operation {
            id: 0,
            client_id: 0,
            input: KvInput::List {
                mode: ListRvMode::Exact(9),
            },
            call: 10,
            output: KvOutput::ListOk {
                list_rv: 9,
                items: seed_live.clone(),
            },
            return_: 20,
        }];

        // 1. With pre-baseline seed snapshot seeded at rv=9: strictly verified -> Linearizable!
        let seeded_model = KvModel::with_initial(12, seed_live.clone())
            .with_pre_baseline_snapshots(vec![(9, seed_live.clone())])
            .with_history_hints(&ops, &[]);
        assert!(check_operations(&seeded_model, &ops, &CheckConfig::default()).is_linearizable());

        // 2. Without pre-baseline snapshot seeded: cannot falsely declare Illegal or Linearizable -> Unknown(PreEpochHistory)!
        let unseeded_model =
            KvModel::with_initial(12, seed_live.clone()).with_history_hints(&ops, &[]);
        assert!(matches!(
            check_operations(&unseeded_model, &ops, &CheckConfig::default()),
            CheckResult::Unknown {
                reason: UnknownReason::PreEpochHistory,
                ..
            }
        ));

        // 3. Stale rv=0 Get returning NotFound for a key present in initial_live -> Unknown(PreEpochHistory), not Illegal!
        let stale_any = vec![Operation {
            id: 0,
            client_id: 0,
            input: KvInput::Get {
                key: "seed".to_owned(),
                mode: GetRvMode::Any,
            },
            call: 10,
            output: KvOutput::NotFound,
            return_: 20,
        }];
        let m3 = KvModel::with_initial(12, seed_live).with_history_hints(&stale_any, &[]);
        assert!(matches!(
            check_operations(&m3, &stale_any, &CheckConfig::default()),
            CheckResult::Unknown {
                reason: UnknownReason::PreEpochHistory,
                ..
            }
        ));
    }

    // P1-11 reproducer: Create(z)@9 followed by Create(a)@5 => REJECTED as Illegal!
    #[test]
    fn p1_11_global_rv_monotonicity_rejects_cross_key_regression() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "z".to_owned(),
                    value: "vz".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 9 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Create {
                    key: "a".to_owned(),
                    value: "va".to_owned(),
                },
                call: 30,
                output: KvOutput::Created { rv: 5 },
                return_: 40,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        assert!(
            check_operations(&model, &ops, &CheckConfig::default()).is_illegal(),
            "cross-key RV regression (z@9 then a@5) must be rejected as Illegal"
        );
    }

    // P2-3 reproducer: Update/Delete -> Conflict on never-existing key is rejected!
    #[test]
    fn p2_3_conflict_on_never_existing_key_rejected_unless_concurrent_delete() {
        let bogus_update = vec![Operation {
            id: 0,
            client_id: 0,
            input: KvInput::Update {
                key: "ghost".to_owned(),
                expected_rv: 2,
                value: "v".to_owned(),
            },
            call: 10,
            output: KvOutput::Conflict,
            return_: 20,
        }];
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&bogus_update, &[]);
        assert!(check_operations(&model, &bogus_update, &CheckConfig::default()).is_illegal());

        let bogus_delete = vec![Operation {
            id: 0,
            client_id: 0,
            input: KvInput::Delete {
                key: "ghost".to_owned(),
                precondition_rv: Some(2),
            },
            call: 10,
            output: KvOutput::Conflict,
            return_: 20,
        }];
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&bogus_delete, &[]);
        assert!(check_operations(&model, &bogus_delete, &CheckConfig::default()).is_illegal());

        // Concurrent Delete race IS allowed:
        let race_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 1,
                output: KvOutput::Created { rv: 2 },
                return_: 5,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 10,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 25,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 15,
                output: KvOutput::Conflict,
                return_: 30,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&race_ops, &[]);
        assert!(check_operations(&model, &race_ops, &CheckConfig::default()).is_linearizable());
    }

    // R3 P1-3 reproducer: Delete#1 Unknown -> DELETED @ t=6 -> recreate ->
    // Delete#2 called @ t=20 -> Status Success => BOTH WGL and WatchValidator PASS!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p1_3_delete_matching_never_assigns_earlier_receipt_to_future_request() {
        use crate::watch_validator::WatchValidator;

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 1,
                output: KvOutput::Created { rv: 2 },
                return_: 2,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 3,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 10,
            },
            Operation {
                id: 2,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v2".to_owned(),
                },
                call: 12,
                output: KvOutput::Created { rv: 4 },
                return_: 14,
            },
            Operation {
                id: 3,
                client_id: 2,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 20,
                output: KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                return_: 22,
            },
        ];

        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 2,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 6,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 4,
                    initial_events_end: false,
                    recv_ns: 13,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 5,
                    initial_events_end: false,
                    recv_ns: 21,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };

        let wv_res = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&watch),
            &ops,
            1,
            &BTreeMap::new(),
            5,
            &BTreeMap::new(),
        );
        assert!(wv_res.is_ok(), "WatchValidator MUST PASS: {wv_res:?}");

        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[watch]);
        let wgl_res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            wgl_res.is_linearizable(),
            "WGL MUST PASS without assigning t=6 to future Delete#2 called at t=20: {wgl_res:?}"
        );
    }

    // R3 P2-4 reproducer: baseline RV 1 + timed-out Create + CAS 7 -> 8 with
    // watches disabled MUST PASS!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p2_4_unknown_create_rv_constrained_by_subsequent_cas() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 1,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 2,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 7,
                    value: "v2".to_owned(),
                },
                call: 3,
                output: KvOutput::Updated { rv: 8 },
                return_: 4,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            res.is_linearizable(),
            "timed-out Create followed by CAS 7 -> 8 with watches disabled MUST PASS, got {res:?}"
        );

        // The CAS pins the hidden Create to RV 7 exactly, and historical reads
        // are then judged against that: `k1` is absent at RV 5 and present
        // (with the updated value) at RV 8, but an Exact(7) List that still
        // shows it absent contradicts the CAS and is rejected.
        let exact_list = |id: usize, rv: u64, items: BTreeMap<String, LiveEntry>| Operation {
            id,
            client_id: 2,
            input: KvInput::List {
                mode: ListRvMode::Exact(rv),
            },
            call: 10 + 2 * u64::try_from(id).unwrap_or(0),
            output: KvOutput::ListOk { list_rv: rv, items },
            return_: 11 + 2 * u64::try_from(id).unwrap_or(0),
        };
        let mut at_8 = BTreeMap::new();
        at_8.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v2".to_owned(),
                rv: 8,
            },
        );
        let mut consistent = ops.clone();
        consistent.push(exact_list(2, 5, BTreeMap::new()));
        consistent.push(exact_list(3, 8, at_8));
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&consistent, &[]);
        let res = check_operations(&model, &consistent, &CheckConfig::default());
        assert!(res.is_linearizable(), "{res:?}");

        let mut contradictory = ops.clone();
        contradictory.push(exact_list(2, 7, BTreeMap::new()));
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&contradictory, &[]);
        let res = check_operations(&model, &contradictory, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "Exact(7) without k1 contradicts CAS 7 -> 8, got {res:?}"
        );

        // A CAS on an RV the hidden Create can no longer have is still rejected:
        // another write already committed at RV 4, so `k1` (created before it
        // was observed to exist at t=4) cannot be at RV 7.
        let too_late = vec![
            ops[0].clone(),
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "dup".to_owned(),
                },
                call: 3,
                output: KvOutput::AlreadyExists,
                return_: 4,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::Create {
                    key: "k2".to_owned(),
                    value: "w".to_owned(),
                },
                call: 5,
                output: KvOutput::Created { rv: 4 },
                return_: 6,
            },
            Operation {
                id: 3,
                client_id: 1,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 7,
                    value: "v2".to_owned(),
                },
                call: 7,
                output: KvOutput::Updated { rv: 8 },
                return_: 8,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&too_late, &[]);
        let res = check_operations(&model, &too_late, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "k1 existed before k2@4 committed, so CAS on RV 7 is impossible, got {res:?}"
        );
    }

    // R3 P2-4: two hidden (timed-out) Creates stay mutually ordered. `x` was
    // observed to exist (AlreadyExists) before `y` was even invoked, so the
    // later CAS preconditions must satisfy rv(x) < rv(y).
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p2_4_two_hidden_create_rvs_stay_mutually_ordered() {
        let history = |x_rv: u64, y_rv: u64| {
            vec![
                Operation {
                    id: 0,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "x".to_owned(),
                        value: "a".to_owned(),
                    },
                    call: 1,
                    output: KvOutput::Unknown {
                        detail: "timeout".to_owned(),
                    },
                    return_: 2,
                },
                Operation {
                    id: 1,
                    client_id: 1,
                    input: KvInput::Create {
                        key: "x".to_owned(),
                        value: "b".to_owned(),
                    },
                    call: 3,
                    output: KvOutput::AlreadyExists,
                    return_: 4,
                },
                Operation {
                    id: 2,
                    client_id: 2,
                    input: KvInput::Create {
                        key: "y".to_owned(),
                        value: "c".to_owned(),
                    },
                    call: 5,
                    output: KvOutput::Unknown {
                        detail: "timeout".to_owned(),
                    },
                    return_: 6,
                },
                Operation {
                    id: 3,
                    client_id: 1,
                    input: KvInput::Update {
                        key: "y".to_owned(),
                        expected_rv: y_rv,
                        value: "d".to_owned(),
                    },
                    call: 7,
                    output: KvOutput::Updated { rv: 20 },
                    return_: 8,
                },
                Operation {
                    id: 4,
                    client_id: 1,
                    input: KvInput::Update {
                        key: "x".to_owned(),
                        expected_rv: x_rv,
                        value: "e".to_owned(),
                    },
                    call: 9,
                    output: KvOutput::Updated { rv: 21 },
                    return_: 10,
                },
            ]
        };

        let ordered = history(7, 9);
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ordered, &[]);
        let res = check_operations(&model, &ordered, &CheckConfig::default());
        assert!(res.is_linearizable(), "x@7 < y@9 must pass, got {res:?}");

        let inverted = history(7, 5);
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&inverted, &[]);
        let res = check_operations(&model, &inverted, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "y@5 cannot precede x@7 when x existed before y was invoked, got {res:?}"
        );
    }

    // R3 P2-3 regression: absent-key Conflict is rejected when ONLY a
    // non-overlapping Delete committed and the overlapping Delete did NOT commit!
    #[test]
    fn r3_p2_3_absent_conflict_requires_exact_overlapping_delete_to_have_committed() {
        // Delete#1 (t=6..8) committed BEFORE Update (t=15..30).
        // Delete#2 (t=16..20) overlaps Update, returned Unknown, and could NOT
        // have committed because key was already deleted by Delete#1!
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 1,
                output: KvOutput::Created { rv: 2 },
                return_: 5,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 6,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 8,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 16,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
            Operation {
                id: 3,
                client_id: 3,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 15,
                output: KvOutput::Conflict,
                return_: 30,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "absent-key Conflict MUST be rejected when only non-overlapping Delete#1 committed, got {res:?}"
        );
    }
    // ------------------------------------------------------------------
    // R4 regressions. Each test carries the reviewer's exact history plus a
    // nearby legal history that must stay accepted.
    // ------------------------------------------------------------------

    fn r4_op(
        id: usize,
        input: KvInput,
        call: u64,
        output: KvOutput,
        return_: u64,
    ) -> Operation<KvInput, KvOutput> {
        Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_,
        }
    }

    fn r4_unknown() -> KvOutput {
        KvOutput::Unknown {
            detail: "timeout".to_owned(),
        }
    }

    fn r4_create(key: &str, value: &str) -> KvInput {
        KvInput::Create {
            key: key.to_owned(),
            value: value.to_owned(),
        }
    }

    fn r4_update(key: &str, expected_rv: u64, value: &str) -> KvInput {
        KvInput::Update {
            key: key.to_owned(),
            expected_rv,
            value: value.to_owned(),
        }
    }

    fn r4_delete(key: &str, precondition_rv: Option<u64>) -> KvInput {
        KvInput::Delete {
            key: key.to_owned(),
            precondition_rv,
        }
    }

    fn r4_live(entries: &[(&str, &str, u64)]) -> BTreeMap<String, LiveEntry> {
        entries
            .iter()
            .map(|&(k, v, rv)| {
                (
                    k.to_owned(),
                    LiveEntry {
                        value: v.to_owned(),
                        rv,
                    },
                )
            })
            .collect()
    }

    fn r4_event(
        kind: WatchEventKind,
        key: &str,
        value: &str,
        rv: u64,
        recv_ns: u64,
    ) -> RecordedWatchEvent {
        RecordedWatchEvent {
            kind,
            key: Some(key.to_owned()),
            value: Some(value.to_owned()),
            rv,
            initial_events_end: false,
            recv_ns,
            ..Default::default()
        }
    }

    fn r4_check(
        initial_rev: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        ops: &[Operation<KvInput, KvOutput>],
        watches: &[WatchStreamRecord],
    ) -> CheckResult<KvInput, KvOutput> {
        let model = KvModel::with_initial(initial_rev, initial_live.clone())
            .with_history_hints(ops, watches);
        check_operations(&model, ops, &CheckConfig::default())
    }

    // R4 finding 2: a hidden resourceVersion cannot explain both a CAS Conflict
    // and a CAS success at the same expected RV when nothing wrote in between.
    #[test]
    fn r4_p0_2_conflict_excludes_expected_rv_from_hidden_interval() {
        let empty = BTreeMap::new();
        let prefix = || {
            vec![
                r4_op(0, r4_create("x", "a"), 1, r4_unknown(), 2),
                r4_op(1, r4_create("x", "dup"), 3, KvOutput::AlreadyExists, 4),
            ]
        };

        // Reviewer history: Update(expected 7) -> Conflict, then
        // Update(expected 7) -> Updated@8 with no write in between.
        let mut bad = prefix();
        bad.push(r4_op(2, r4_update("x", 7, "b"), 5, KvOutput::Conflict, 6));
        bad.push(r4_op(
            3,
            r4_update("x", 7, "c"),
            7,
            KvOutput::Updated { rv: 8 },
            8,
        ));
        let res = r4_check(1, &empty, &bad, &[]);
        assert!(
            res.is_illegal(),
            "Conflict@7 then success@7 with no intervening write must be rejected, got {res:?}"
        );

        // Legal: the Conflict was at a different expected RV.
        let mut ok = prefix();
        ok.push(r4_op(2, r4_update("x", 6, "b"), 5, KvOutput::Conflict, 6));
        ok.push(r4_op(
            3,
            r4_update("x", 7, "c"),
            7,
            KvOutput::Updated { rv: 8 },
            8,
        ));
        let res = r4_check(1, &empty, &ok, &[]);
        assert!(
            res.is_linearizable(),
            "Conflict@6 leaves RV 7 possible, got {res:?}"
        );

        // Legal: Conflict@7 while `x` was at RV 5; a write then moves it to 7.
        let mut ok = prefix();
        ok.push(r4_op(2, r4_update("x", 7, "b"), 5, KvOutput::Conflict, 6));
        ok.push(r4_op(
            3,
            r4_update("x", 5, "c"),
            7,
            KvOutput::Updated { rv: 7 },
            8,
        ));
        ok.push(r4_op(
            4,
            r4_update("x", 7, "d"),
            9,
            KvOutput::Updated { rv: 8 },
            10,
        ));
        let res = r4_check(1, &empty, &ok, &[]);
        assert!(
            res.is_linearizable(),
            "an intervening write may bring x to RV 7, got {res:?}"
        );

        // Same rule for a preconditioned Delete. The successful Delete answers
        // with a bare `Status` (no prior object), so nothing but the Conflict
        // tells the checker that `x` was not at RV 7: a response naming
        // `prev_rv = 7` would pin the ambiguous Create through the hint table
        // before the Conflict branch is ever consulted.
        let deleted_at_7 = KvOutput::Deleted {
            prev_rv: None,
            prev_value: None,
        };
        let mut bad = prefix();
        bad.push(r4_op(2, r4_delete("x", Some(7)), 5, KvOutput::Conflict, 6));
        bad.push(r4_op(
            3,
            r4_delete("x", Some(7)),
            7,
            deleted_at_7.clone(),
            8,
        ));
        let res = r4_check(1, &empty, &bad, &[]);
        assert!(
            res.is_illegal(),
            "Delete Conflict@7 then Delete success@7 must be rejected, got {res:?}"
        );
        let mut ok = prefix();
        ok.push(r4_op(2, r4_delete("x", Some(6)), 5, KvOutput::Conflict, 6));
        ok.push(r4_op(3, r4_delete("x", Some(7)), 7, deleted_at_7, 8));
        let res = r4_check(1, &empty, &ok, &[]);
        assert!(res.is_linearizable(), "{res:?}");

        // The exclusions accumulate: with `x` confined to RV 2..=3 (another
        // key committed at RV 4 after `x` was seen to exist), Conflicts at
        // both 2 and 3 leave no RV at all.
        let confined = |second_conflict: bool| {
            let mut ops = prefix();
            ops.push(r4_op(
                2,
                r4_create("y", "w"),
                5,
                KvOutput::Created { rv: 4 },
                6,
            ));
            ops.push(r4_op(3, r4_update("x", 2, "b"), 7, KvOutput::Conflict, 8));
            if second_conflict {
                ops.push(r4_op(4, r4_update("x", 3, "c"), 9, KvOutput::Conflict, 10));
            } else {
                ops.push(r4_op(
                    4,
                    r4_update("x", 3, "c"),
                    9,
                    KvOutput::Updated { rv: 5 },
                    10,
                ));
            }
            ops
        };
        let res = r4_check(1, &empty, &confined(true), &[]);
        assert!(res.is_illegal(), "no RV left for x in 2..=3, got {res:?}");
        let res = r4_check(1, &empty, &confined(false), &[]);
        assert!(res.is_linearizable(), "{res:?}");
    }

    // R4 finding 3: every observed DELETED event must be the commit of a
    // distinct Delete in the WGL witness; ambiguity between candidate Deletes
    // is kept as alternatives, never resolved by letting none of them commit.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r4_p0_3_observed_deletion_must_be_committed_by_a_delete_in_the_witness() {
        let initial = r4_live(&[("x", "a", 2)]);
        let watch = |events: Vec<RecordedWatchEvent>, completed_cleanly: bool| WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 2,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events,
            completed_cleanly,
            required_fence_rv: Some(4),

            ..Default::default()
        };
        let covered = watch(
            vec![
                r4_event(WatchEventKind::Deleted, "x", "a", 3, 22),
                r4_event(WatchEventKind::Added, "s", "d", 4, 24),
            ],
            true,
        );
        let history = |third: KvInput, final_items: &[(&str, &str, u64)]| {
            vec![
                r4_op(0, r4_delete("x", None), 10, r4_unknown(), 11),
                r4_op(1, r4_delete("x", None), 12, r4_unknown(), 13),
                r4_op(2, third, 14, r4_unknown(), 15),
                r4_op(3, r4_create("s", "d"), 20, KvOutput::Created { rv: 4 }, 25),
                r4_op(
                    4,
                    KvInput::List {
                        mode: ListRvMode::Quorum,
                    },
                    30,
                    KvOutput::ListOk {
                        list_rv: 5,
                        items: r4_live(final_items),
                    },
                    31,
                ),
                r4_op(
                    5,
                    KvInput::List {
                        mode: ListRvMode::Exact(4),
                    },
                    32,
                    KvOutput::Expired,
                    33,
                ),
            ]
        };

        // Reviewer history: the watch saw x deleted at RV 3, yet the final
        // List shows the Update of x@2 applied at RV 5.
        let bad = history(r4_update("x", 2, "b"), &[("x", "b", 5), ("s", "d", 4)]);
        let res = r4_check(2, &initial, &bad, std::slice::from_ref(&covered));
        assert!(
            res.is_illegal(),
            "Update of x@2 is impossible after the observed DELETED(x)@3, got {res:?}"
        );

        // Legal: same watch, but x reappears through a (re)Create.
        let ok = history(r4_create("x", "b"), &[("x", "b", 5), ("s", "d", 4)]);
        let res = r4_check(2, &initial, &ok, std::slice::from_ref(&covered));
        assert!(
            res.is_linearizable(),
            "delete@3 then re-create@5 must pass, got {res:?}"
        );

        // Legal: either ambiguous Delete may be the one the watch saw; the
        // Update then cannot commit and x stays absent.
        let ok = history(r4_update("x", 2, "b"), &[("s", "d", 4)]);
        let res = r4_check(2, &initial, &ok, std::slice::from_ref(&covered));
        assert!(
            res.is_linearizable(),
            "either Delete explains DELETED(x)@3, got {res:?}"
        );

        // An observed deletion that no recorded Delete can have produced (the
        // only Delete was invoked after the event was received) is never
        // explained by leaving it out of the witness.
        let late = vec![r4_op(0, r4_delete("x", None), 30, r4_unknown(), 31)];
        let uncovered = watch(
            vec![r4_event(WatchEventKind::Deleted, "x", "a", 3, 20)],
            false,
        );
        let res = r4_check(2, &initial, &late, std::slice::from_ref(&uncovered));
        assert!(
            res.is_illegal(),
            "DELETED(x)@3 received before the only Delete was invoked, got {res:?}"
        );
        // Legal control: the same Delete invoked before the receipt.
        let early = vec![r4_op(0, r4_delete("x", None), 10, r4_unknown(), 11)];
        let res = r4_check(2, &initial, &early, std::slice::from_ref(&uncovered));
        assert!(res.is_linearizable(), "{res:?}");
    }

    // R4 finding 4: an absent-key Conflict is a delete race only if the
    // removal can be placed inside the conflicting request's own interval.
    #[test]
    fn r4_p0_4_absent_conflict_needs_removal_inside_the_request_interval() {
        let initial = r4_live(&[("x", "a", 2)]);
        let history = |conflicting: KvInput, get_return: Option<u64>| {
            let mut ops = vec![r4_op(0, r4_delete("x", None), 10, r4_unknown(), 20)];
            if let Some(ret) = get_return {
                ops.push(r4_op(
                    1,
                    KvInput::Get {
                        key: "x".to_owned(),
                        mode: GetRvMode::Quorum,
                    },
                    30,
                    KvOutput::NotFound,
                    ret,
                ));
            }
            ops.push(r4_op(2, conflicting, 50, KvOutput::Conflict, 60));
            ops
        };

        for conflicting in [r4_update("x", 2, "b"), r4_delete("x", Some(2))] {
            // Reviewer history: the quorum GET -> NotFound completed before the
            // conflicting request was even invoked, so the delete won earlier.
            let res = r4_check(2, &initial, &history(conflicting.clone(), Some(40)), &[]);
            assert!(
                res.is_illegal(),
                "absence was observed before {conflicting:?} began, got {res:?}"
            );

            // Legal: the GET is still in flight when the request is invoked,
            // so the delete can commit inside the request's interval.
            let res = r4_check(2, &initial, &history(conflicting.clone(), Some(55)), &[]);
            assert!(
                res.is_linearizable(),
                "GET overlapping {conflicting:?} keeps the race possible, got {res:?}"
            );

            // Legal: no intervening observation at all.
            let res = r4_check(2, &initial, &history(conflicting.clone(), None), &[]);
            assert!(res.is_linearizable(), "{res:?}");
        }
    }

    // R4 finding 1 (model half): the driver puts the UID of the incarnation it
    // owned on its Deletes. Such a Delete can only ever remove that
    // incarnation; against a later one a correct server answers 409.
    #[test]
    fn r4_p0_1_uid_guarded_delete_only_removes_the_incarnation_it_named() {
        let initial = r4_live(&[("x", "a", 2)]);
        // x=a@2 is deleted @3 and recreated as x=b@4; then op 2, an
        // unconditional (no resourceVersion) Delete, returns `last`.
        let history = |last: KvOutput, then_get: Option<KvOutput>| {
            let mut ops = vec![
                r4_op(
                    0,
                    r4_delete("x", None),
                    10,
                    KvOutput::Deleted {
                        prev_rv: Some(2),
                        prev_value: Some("a".to_owned()),
                    },
                    20,
                ),
                r4_op(1, r4_create("x", "b"), 30, KvOutput::Created { rv: 4 }, 40),
                r4_op(2, r4_delete("x", None), 50, last, 60),
            ];
            if let Some(out) = then_get {
                ops.push(r4_op(
                    3,
                    KvInput::Get {
                        key: "x".to_owned(),
                        mode: GetRvMode::Quorum,
                    },
                    70,
                    out,
                    80,
                ));
            }
            ops
        };
        let check = |guard_rv: Option<u64>, ops: &[Operation<KvInput, KvOutput>]| {
            let guards: BTreeMap<usize, u64> = guard_rv.map(|rv| (2, rv)).into_iter().collect();
            let model = KvModel::with_initial(2, initial.clone())
                .with_incarnation_guards(guards)
                .with_history_hints(ops, &[]);
            check_operations(&model, ops, &CheckConfig::default())
        };
        let deleted_b = || KvOutput::Deleted {
            prev_rv: Some(4),
            prev_value: Some("b".to_owned()),
        };
        let found_b = || KvOutput::Found {
            value: "b".to_owned(),
            rv: 4,
        };

        // Guard names the incarnation seen at rv 2, which was deleted at 3:
        // the request can only be refused, never applied to x=b@4.
        let res = check(Some(2), &history(KvOutput::Conflict, None));
        assert!(res.is_linearizable(), "{res:?}");
        let res = check(Some(2), &history(deleted_b(), None));
        assert!(
            res.is_illegal(),
            "a stale UID guard cannot delete x@4: {res:?}"
        );
        // ... not even when its outcome is unknown.
        let res = check(Some(2), &history(r4_unknown(), Some(KvOutput::NotFound)));
        assert!(
            res.is_illegal(),
            "a stale UID guard cannot delete x@4: {res:?}"
        );
        let res = check(Some(2), &history(r4_unknown(), Some(found_b())));
        assert!(res.is_linearizable(), "{res:?}");

        // Guard names the live incarnation (seen at rv 4): an ordinary
        // unconditional Delete, which removes it and cannot conflict.
        let res = check(Some(4), &history(deleted_b(), None));
        assert!(res.is_linearizable(), "{res:?}");
        let res = check(Some(4), &history(KvOutput::Conflict, None));
        assert!(res.is_illegal(), "{res:?}");
        let res = check(Some(4), &history(r4_unknown(), Some(KvOutput::NotFound)));
        assert!(res.is_linearizable(), "{res:?}");

        // No guard recorded: unchanged behaviour of an unconditional Delete.
        let res = check(None, &history(deleted_b(), None));
        assert!(res.is_linearizable(), "{res:?}");
        let res = check(None, &history(KvOutput::Conflict, None));
        assert!(res.is_illegal(), "{res:?}");
    }

    // ------------------------------------------------------------------
    // R5 regressions. Each test carries the reviewer's exact history plus a
    // nearby history that must keep its verdict.
    // ------------------------------------------------------------------

    fn r5_watch(
        start_rv: u64,
        initial: &BTreeMap<String, LiveEntry>,
        events: Vec<RecordedWatchEvent>,
    ) -> WatchStreamRecord {
        WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events,
            completed_cleanly: true,
            required_fence_rv: None,
            ..Default::default()
        }
    }

    fn r5_final_list(
        id: usize,
        call: u64,
        rv: u64,
        items: &[(&str, &str, u64)],
    ) -> Operation<KvInput, KvOutput> {
        r4_op(
            id,
            KvInput::List {
                mode: ListRvMode::Quorum,
            },
            call,
            KvOutput::ListOk {
                list_rv: rv,
                items: r4_live(items),
            },
            call + 10,
        )
    }

    // R5 finding 5: a history without operations still has to explain what
    // the watch saw.
    #[test]
    fn r5_p0_5_zero_ops_cannot_explain_a_watched_commit() {
        let empty = BTreeMap::new();
        // Reviewer history: no operation at all, baseline revision 2, and a
        // live watch reports `ADDED x@3`.
        let stream = r5_watch(
            2,
            &empty,
            vec![r4_event(WatchEventKind::Added, "x", "a", 3, 50)],
        );
        let res = r4_check(2, &empty, &[], &[stream]);
        assert!(
            res.is_illegal(),
            "nobody wrote x@3, so the empty history cannot be linearizable: {res:?}"
        );

        // Nearby: no operation and a watch that saw nothing (or no watch).
        let quiet = r5_watch(2, &empty, Vec::new());
        let res = r4_check(2, &empty, &[], &[quiet]);
        assert!(res.is_linearizable(), "{res:?}");
        let res = r4_check(2, &empty, &[], &[]);
        assert!(res.is_linearizable(), "{res:?}");
    }

    // R5 finding 2: the observation a guard was taken from is a causal
    // predecessor of the guarded request, whatever that request answers.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r5_p0_2_guarded_outcome_never_precedes_the_observation_it_was_read_from() {
        let empty = BTreeMap::new();
        let created = || r4_op(0, r4_create("x", "b"), 10, KvOutput::Created { rv: 4 }, 60);
        let check = |ops: &[Operation<KvInput, KvOutput>],
                     guards: &[(usize, u64)],
                     floors: &[(usize, u64)]| {
            let model = KvModel::with_initial(3, empty.clone())
                .with_incarnation_guards(guards.iter().copied().collect())
                .with_observation_floors(floors.iter().copied().collect())
                .with_history_hints(ops, &[]);
            check_operations(&model, ops, &CheckConfig::default())
        };

        // Reviewer history. The Create publishes x@4 (and its UID) to the
        // shared state and is descheduled before its return is recorded, so
        // its interval [10, 60] covers the other worker's UID-guarded Delete
        // [20, 30], which answers NotFound. The final List still has x@4.
        let bad = vec![
            created(),
            r4_op(1, r4_delete("x", None), 20, KvOutput::NotFound, 30),
            r5_final_list(2, 100, 4, &[("x", "b", 4)]),
        ];
        let res = check(&bad, &[(1, 4)], &[]);
        assert!(
            res.is_illegal(),
            "NotFound for the incarnation the client had already seen at rv 4, \
             which is still live: {res:?}"
        );
        // Without the guard the two intervals overlap and NotFound-first is a
        // legitimate order: the rejection comes from the causal floor alone.
        let res = check(&bad, &[], &[]);
        assert!(res.is_linearizable(), "{res:?}");

        // Control: another guarded Delete removed x in between, so NotFound
        // is the right answer and the final List is empty.
        let ok = vec![
            created(),
            r4_op(
                1,
                r4_delete("x", None),
                15,
                KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                18,
            ),
            r4_op(2, r4_delete("x", None), 20, KvOutput::NotFound, 30),
            r5_final_list(3, 100, 5, &[]),
        ];
        let res = check(&ok, &[(1, 4), (2, 4)], &[]);
        assert!(res.is_linearizable(), "{res:?}");
        // ... and without that removal the same NotFound is rejected even
        // when the final List no longer proves x alive (a third, later
        // Delete removed it).
        let bad = vec![
            created(),
            r4_op(1, r4_delete("x", None), 20, KvOutput::NotFound, 30),
            r4_op(
                2,
                r4_delete("x", None),
                70,
                KvOutput::Deleted {
                    prev_rv: Some(4),
                    prev_value: Some("b".to_owned()),
                },
                80,
            ),
            r5_final_list(3, 100, 5, &[]),
        ];
        let res = check(&bad, &[(1, 4), (2, 4)], &[]);
        assert!(res.is_illegal(), "{res:?}");

        // The same holds for an Update whose expected RV was read from the
        // overlapping Create: NotFound and Conflict are both impossible while
        // x@4 is the live version, success is fine.
        for (output, legal) in [
            (KvOutput::NotFound, false),
            (KvOutput::Conflict, false),
            (KvOutput::Updated { rv: 5 }, true),
        ] {
            let final_items: &[(&str, &str, u64)] = if legal {
                &[("x", "c", 5)]
            } else {
                &[("x", "b", 4)]
            };
            let ops = vec![
                created(),
                r4_op(1, r4_update("x", 4, "c"), 20, output.clone(), 30),
                r5_final_list(2, 100, if legal { 5 } else { 4 }, final_items),
            ];
            let res = check(&ops, &[], &[(1, 4)]);
            assert_eq!(
                res.is_linearizable(),
                legal,
                "Update(expected 4) -> {output:?}: {res:?}"
            );
        }

        // A floor never rejects a request that really ran after what it
        // observed: sequential Create@4, guarded Delete, guarded NotFound.
        let ok = vec![
            r4_op(0, r4_create("x", "b"), 10, KvOutput::Created { rv: 4 }, 12),
            r4_op(
                1,
                r4_delete("x", None),
                20,
                KvOutput::Deleted {
                    prev_rv: Some(4),
                    prev_value: Some("b".to_owned()),
                },
                30,
            ),
            r4_op(2, r4_delete("x", None), 40, KvOutput::NotFound, 50),
        ];
        let res = check(&ok, &[(1, 4), (2, 4)], &[]);
        assert!(res.is_linearizable(), "{res:?}");
    }

    // R5 finding 3: a server with a bounded read-then-CAS retry loop may
    // answer 409 to a Delete whose preconditions all hold, but only after
    // losing that many rounds to overlapping writes of the same key.
    #[test]
    fn r5_p0_3_uid_only_conflict_needs_a_retry_budget_of_overlapping_writes() {
        let initial = r4_live(&[("x", "v0", 2)]);
        // One UID-guarded Delete [100, 900] answering Conflict, overlapped by
        // `updates` successful Updates of the same incarnation; the final
        // List shows the incarnation still live at the last update.
        let history = |updates: u64| {
            let mut ops = vec![r4_op(0, r4_delete("x", None), 100, KvOutput::Conflict, 900)];
            for i in 0..updates {
                ops.push(r4_op(
                    1 + usize::try_from(i).unwrap(),
                    r4_update("x", 2 + i, &format!("v{}", i + 1)),
                    110 + i * 10,
                    KvOutput::Updated { rv: 3 + i },
                    115 + i * 10,
                ));
            }
            let last = format!("v{updates}");
            ops.push(r5_final_list(
                1 + usize::try_from(updates).unwrap(),
                1_000,
                2 + updates,
                &[("x", last.as_str(), 2 + updates)],
            ));
            ops
        };
        let check = |ops: &[Operation<KvInput, KvOutput>], budget: Option<usize>| {
            let mut model =
                KvModel::with_initial(2, initial.clone()).with_incarnation_guards([(0, 2)].into());
            if let Some(budget) = budget {
                model = model.with_delete_retry_budget(budget);
            }
            let model = model.with_history_hints(ops, &[]);
            check_operations(&model, ops, &CheckConfig::default())
        };
        let budget = u64::try_from(DEFAULT_DELETE_RETRY_BUDGET).unwrap();

        // Reviewer history: every retry round lost to an overlapping Update.
        let res = check(&history(budget), None);
        assert!(
            res.is_linearizable(),
            "{budget} overlapping writes exhaust the server's retries: {res:?}"
        );
        // One write short cannot make the server give up.
        let res = check(&history(budget - 1), None);
        assert!(res.is_illegal(), "{res:?}");
        // A quiet key: the unexplained UID-only 409 stays a violation.
        let res = check(&history(0), None);
        assert!(res.is_illegal(), "{res:?}");
        // A server declared to retry without bound (stock kube-apiserver)
        // never produces this answer, however busy the key was.
        let res = check(&history(budget), Some(0));
        assert!(res.is_illegal(), "{res:?}");
        // A smaller declared budget is honoured.
        let res = check(&history(3), Some(3));
        assert!(res.is_linearizable(), "{res:?}");
        let res = check(&history(2), Some(3));
        assert!(res.is_illegal(), "{res:?}");

        // Writes that do not overlap the Delete explain nothing: the same 16
        // Updates, all finished before the Delete was sent.
        let mut ops = vec![r4_op(
            0,
            r4_delete("x", None),
            5_000,
            KvOutput::Conflict,
            5_900,
        )];
        for i in 0..budget {
            ops.push(r4_op(
                1 + usize::try_from(i).unwrap(),
                r4_update("x", 2 + i, &format!("v{}", i + 1)),
                110 + i * 10,
                KvOutput::Updated { rv: 3 + i },
                115 + i * 10,
            ));
        }
        let model = KvModel::with_initial(2, initial.clone())
            .with_incarnation_guards([(0, 2 + budget)].into())
            .with_history_hints(&ops, &[]);
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(res.is_illegal(), "{res:?}");
    }

    // R5 P2: the same value written twice is observed at two RVs; an
    // ambiguous write may own either.
    #[test]
    fn r5_p2_same_value_written_twice_keeps_both_observed_rvs() {
        let empty = BTreeMap::new();
        let get = |id: usize, call: u64, out: KvOutput| {
            r4_op(
                id,
                KvInput::Get {
                    key: "x".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                call,
                out,
                call + 5,
            )
        };
        let found = |rv: u64| KvOutput::Found {
            value: "v".to_owned(),
            rv,
        };
        let history = |second_read_rv: u64| {
            vec![
                r4_op(0, r4_create("x", "v"), 10, r4_unknown(), 20),
                get(1, 30, found(2)),
                r4_op(
                    2,
                    r4_delete("x", None),
                    40,
                    KvOutput::Deleted {
                        prev_rv: Some(2),
                        prev_value: Some("v".to_owned()),
                    },
                    50,
                ),
                r4_op(3, r4_create("x", "v"), 60, r4_unknown(), 70),
                get(4, 80, found(second_read_rv)),
            ]
        };
        // Reviewer history: create x=v ambiguously, read v@2, delete, create
        // x=v ambiguously again, read v@4. Watches are off.
        let res = r4_check(1, &empty, &history(4), &[]);
        assert!(res.is_linearizable(), "{res:?}");
        // The second read cannot see the first, deleted, version again.
        let res = r4_check(1, &empty, &history(2), &[]);
        assert!(res.is_illegal(), "{res:?}");
    }

    // R6 finding 3: 16 overlapping Unknown Updates expecting a stale RV (1)
    // cannot win any CAS against x@2, so the witness has zero commits inside
    // the UID-only Delete's interval and must reject the 409 Conflict.
    #[test]
    fn r6_p0_3_retry_exhaustion_409_rejected_when_overlapping_unknown_updates_cannot_commit() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 2,
            },
        );
        let budget = u64::try_from(DEFAULT_DELETE_RETRY_BUDGET).unwrap();
        let mut ops = vec![r4_op(0, r4_delete("x", None), 100, KvOutput::Conflict, 900)];
        for i in 0..budget {
            // Every Update expects stale RV 1 against live x@2 and returns Unknown.
            ops.push(r4_op(
                1 + usize::try_from(i).unwrap(),
                r4_update("x", 1, &format!("stale-{i}")),
                110 + i * 10,
                r4_unknown(),
                115 + i * 10,
            ));
        }
        ops.push(r4_op(
            1 + usize::try_from(budget).unwrap(),
            KvInput::List {
                mode: ListRvMode::Quorum,
            },
            1_000,
            KvOutput::ListOk {
                list_rv: 2,
                items: initial.clone(),
            },
            1_010,
        ));
        let model = KvModel::with_initial(2, initial)
            .with_incarnation_guards([(0, 2)].into())
            .with_history_hints(&ops, &[]);
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "zero-commit stale Unknown Updates must not explain retry exhaustion 409: {res:?}"
        );
    }

    // R6 finding 3 (nearest positive & temporal-reset cases):
    // (a) Ambiguous Unknown Updates that genuinely chain and commit in the
    //     witness inside [Delete.call, Delete.return_] DO explain retry 409.
    // (b) Updates whose commits are ordered strictly BEFORE an op returning
    //     before Delete.call MUST NOT be counted toward that Delete's retries.
    #[test]
    fn r6_p0_3_retry_exhaustion_counts_only_witness_commits_inside_delete_interval() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 2,
            },
        );
        // (a) Positive: 3 Unknown Updates forming a real chain 2->3->4->5 while
        // Delete [100, 900] runs with delete_retry_budget=3.
        let ops_ok = vec![
            r4_op(0, r4_delete("x", None), 100, KvOutput::Conflict, 900),
            r4_op(1, r4_update("x", 2, "v1"), 110, r4_unknown(), 120),
            r4_op(2, r4_update("x", 3, "v2"), 130, r4_unknown(), 140),
            r4_op(3, r4_update("x", 4, "v3"), 150, r4_unknown(), 160),
            r5_final_list(4, 1_000, 5, &[("x", "v3", 5)]),
        ];
        let model_ok = KvModel::with_initial(2, initial.clone())
            .with_incarnation_guards([(0, 2)].into())
            .with_delete_retry_budget(3)
            .with_history_hints(&ops_ok, &[]);
        let res_ok = check_operations(&model_ok, &ops_ok, &CheckConfig::default());
        assert!(
            res_ok.is_linearizable(),
            "3 real witness-committed Unknown Updates inside Delete's interval must explain retry 409: {res_ok:?}"
        );

        // (b) Temporal reset: 3 Updates overlap Delete [500, 900] in wall time
        // (each called at 100..600), EXCEPT a Quorum Get [400, 450] (finishing
        // strictly BEFORE Delete.call=500!) already observes v3@5, proving all
        // 3 Updates committed before Delete even started.
        let ops_early = vec![
            r4_op(0, r4_delete("x", None), 500, KvOutput::Conflict, 900),
            r4_op(
                1,
                r4_update("x", 2, "v1"),
                100,
                KvOutput::Updated { rv: 3 },
                600,
            ),
            r4_op(
                2,
                r4_update("x", 3, "v2"),
                110,
                KvOutput::Updated { rv: 4 },
                610,
            ),
            r4_op(
                3,
                r4_update("x", 4, "v3"),
                120,
                KvOutput::Updated { rv: 5 },
                620,
            ),
            r4_op(
                4,
                KvInput::Get {
                    key: "x".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                400,
                KvOutput::Found {
                    value: "v3".to_owned(),
                    rv: 5,
                },
                450,
            ),
            r5_final_list(5, 1_000, 5, &[("x", "v3", 5)]),
        ];
        let model_early = KvModel::with_initial(2, initial)
            .with_incarnation_guards([(0, 2)].into())
            .with_delete_retry_budget(3)
            .with_history_hints(&ops_early, &[]);
        let res_early = check_operations(&model_early, &ops_early, &CheckConfig::default());
        assert!(
            res_early.is_illegal(),
            "Updates already committed before Delete.call (proved by Get returning at 450 < 500) must NOT explain retry 409: {res_early:?}"
        );
    }

    // R6 finding 7 (KV half): an incomplete watch stream's delivered prefix
    // (1, 5] still proves that a Delete which returned before Create(y)@5 was
    // invoked must have appeared as DELETED x before RV 5.
    #[test]
    fn r6_p0_7_incomplete_watch_delivered_prefix_catches_missing_delete_before_later_event() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "vx".to_owned(),
                rv: 1,
            },
        );
        let ops = vec![
            r4_op(
                0,
                r4_delete("x", None),
                10,
                KvOutput::Deleted {
                    prev_rv: Some(1),
                    prev_value: Some("vx".to_owned()),
                },
                20,
            ),
            r4_op(1, r4_create("y", "vy"), 30, KvOutput::Created { rv: 5 }, 40),
        ];
        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "timed-out-watch".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("y".to_owned()),
                value: Some("vy".to_owned()),
                rv: 5,
                initial_events_end: false,
                recv_ns: 35,

                ..Default::default()
            }],
            completed_cleanly: false,
            required_fence_rv: Some(6),
            ..Default::default()
        };
        let model = KvModel::with_initial(1, initial.clone())
            .with_history_hints(&ops, std::slice::from_ref(&watch));
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "KvModel must reject a missing DELETED x before delivered ADDED y@5 even when the watch later timed out: {res:?}"
        );

        // Nearest legal case: Delete(x) overlaps Create(y)@5 so it can
        // legitimately commit at RV 6 (after the incomplete watch stopped at 5).
        let ops_overlap = vec![
            r4_op(
                0,
                r4_delete("x", None),
                10,
                KvOutput::Deleted {
                    prev_rv: Some(1),
                    prev_value: Some("vx".to_owned()),
                },
                50,
            ),
            r4_op(1, r4_create("y", "vy"), 30, KvOutput::Created { rv: 5 }, 40),
        ];
        let model_ok = KvModel::with_initial(1, initial).with_history_hints(&ops_overlap, &[watch]);
        let res_ok = check_operations(&model_ok, &ops_overlap, &CheckConfig::default());
        assert!(
            res_ok.is_linearizable(),
            "overlapping Delete committing after incomplete watch prefix (1, 5] must remain linearizable: {res_ok:?}"
        );
    }

    // R7 P0-3: With retry budget 1, two ambiguous Updates both expecting x@2
    // and writing the same value prevent either from getting a unique
    // effective_return_override. When the watch delivers MODIFIED x@3 strictly
    // BEFORE a UID-only Delete is invoked, that attributed commit MUST NOT
    // count as a lost retry round for the later Delete.
    #[test]
    fn r7_p0_3_commit_observed_before_delete_cannot_explain_409_with_duplicate_ambiguous_updates() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let ops = vec![
            r4_op(
                0,
                r4_update("x", 2, "v2"),
                10,
                KvOutput::Unknown {
                    detail: "timeout-1".to_owned(),
                },
                20,
            ),
            r4_op(
                1,
                r4_update("x", 2, "v2"),
                11,
                KvOutput::Unknown {
                    detail: "timeout-2".to_owned(),
                },
                21,
            ),
            r4_op(2, r4_delete("x", None), 50, KvOutput::Conflict, 60),
        ];
        let mut guards = BTreeMap::new();
        guards.insert(2usize, 2u64);
        let watch_before = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 2,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Modified,
                key: Some("x".to_owned()),
                value: Some("v2".to_owned()),
                rv: 3,
                initial_events_end: false,
                recv_ns: 30,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
        };
        let model = KvModel::with_initial(2, initial.clone())
            .with_incarnation_guards(guards.clone())
            .with_delete_retry_budget(1)
            .with_history_hints(&ops, std::slice::from_ref(&watch_before));
        let res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            res.is_illegal(),
            "MODIFIED x@3 observed on watch at 30ns before Delete started at 50ns must NOT explain Delete 409: {res:?}"
        );

        // Nearest legal case: MODIFIED x@3 is delivered on watch at 55ns
        // (while the UID-only Delete [50, 60] is in flight).
        let mut watch_during = watch_before;
        watch_during.events[0].recv_ns = 55;
        let model_ok = KvModel::with_initial(2, initial)
            .with_incarnation_guards(guards)
            .with_delete_retry_budget(1)
            .with_history_hints(&ops, &[watch_during]);
        let res_ok = check_operations(&model_ok, &ops, &CheckConfig::default());
        assert!(
            res_ok.is_linearizable(),
            "MODIFIED x@3 observed during Delete [50, 60] must legally explain retry exhaustion: {res_ok:?}"
        );
    }

    // R7 P1-4: A read observes x=v@2; after deletion, an ambiguous Create
    // writes x=v at hidden RV 4 (no watch covering RV 4), and a status-only
    // Delete(pre=4) proves that second incarnation existed.
    #[test]
    fn r7_p1_4_repeated_value_keeps_hidden_rv_branch_when_earlier_write_accounts_for_hint() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v".to_owned(),
                rv: 2,
            },
        );
        let ops_from_initial = vec![
            r4_op(
                0,
                KvInput::Get {
                    key: "x".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                10,
                KvOutput::Found {
                    value: "v".to_owned(),
                    rv: 2,
                },
                15,
            ),
            r4_op(
                1,
                r4_delete("x", Some(2)),
                20,
                KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v".to_owned()),
                },
                25,
            ),
            r4_op(
                2,
                r4_create("x", "v"),
                30,
                KvOutput::Unknown {
                    detail: "uncertain".to_owned(),
                },
                35,
            ),
            r4_op(
                3,
                r4_delete("x", Some(4)),
                40,
                KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                45,
            ),
        ];
        let model = KvModel::with_initial(2, initial).with_history_hints(&ops_from_initial, &[]);
        let res = check_operations(&model, &ops_from_initial, &CheckConfig::default());
        assert!(
            res.is_linearizable(),
            "repeated-value ambiguous Create at hidden RV 4 (initial_live had x=v@2) must be accepted: {res:?}"
        );

        // Also when the earlier x=v@2 came from a post-baseline definite Create.
        let ops_from_create = vec![
            r4_op(0, r4_create("x", "v"), 5, KvOutput::Created { rv: 2 }, 9),
            r4_op(
                1,
                KvInput::Get {
                    key: "x".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                10,
                KvOutput::Found {
                    value: "v".to_owned(),
                    rv: 2,
                },
                15,
            ),
            r4_op(
                2,
                r4_delete("x", Some(2)),
                20,
                KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v".to_owned()),
                },
                25,
            ),
            r4_op(
                3,
                r4_create("x", "v"),
                30,
                KvOutput::Unknown {
                    detail: "uncertain".to_owned(),
                },
                35,
            ),
            r4_op(
                4,
                r4_delete("x", Some(4)),
                40,
                KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                45,
            ),
        ];
        let model2 =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops_from_create, &[]);
        let res2 = check_operations(&model2, &ops_from_create, &CheckConfig::default());
        assert!(
            res2.is_linearizable(),
            "repeated-value ambiguous Create at hidden RV 4 (earlier Create wrote x=v@2) must be accepted: {res2:?}"
        );
    }

    // R7 P2-2: Delete retry budgets above u16::MAX (65,535) must be satisfiable
    // without saturating at u16::MAX.
    #[test]
    fn r7_p2_2_delete_retry_budget_above_u16_max_is_satisfiable() {
        let budget = usize::from(u16::MAX) + 5;
        let mut model = KvModel::new().with_delete_retry_budget(budget);
        model.tracked_retry_conflicts.push(TrackedRetryConflict {
            op_id: 999_999,
            key: "x".to_owned(),
            call_ns: 10,
            return_ns: 100,
            uid_guard_rv: None,
            min_existing_rv: 0,
        });
        let base = model.init();
        let mut next = base.clone();
        for i in 0..budget {
            let rv = (i as u64) + 2;
            model.record_commit_for_retry_conflicts(&base, &mut next, i, 20, 30, "x", rv, rv, None);
        }
        assert!(
            model.retry_exhaustion_explains(&next, 999_999),
            "retry budget {} above u16::MAX must be satisfiable without saturating",
            budget
        );
    }

    // R8 P0-1: A hidden Update must NOT keep retry credit from its interval
    // upper bound when its actual RV is pinned BEFORE the Delete's bookmark/guard floor.
    #[test]
    fn r8_p0_1_hidden_update_loses_retry_credit_when_pinned_before_delete() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 2,
            },
        );
        // Watch starting at RV 10 with bookmark 10 received at t=40 (before Delete at [50, 60]).
        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 10,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: None,
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                uid: None,
                rv: 10,
                initial_events_end: false,
                recv_ns: 40,
            }],
            completed_cleanly: true,
            required_fence_rv: None,
            ..Default::default()
        };
        let ops_bad = vec![
            r4_op(
                0,
                KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 2,
                    value: "v1".to_owned(),
                },
                10,
                KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                20,
            ),
            r4_op(1, r4_delete("x", None), 50, KvOutput::Conflict, 60),
            r4_op(
                2,
                KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 3,
                    value: "v2".to_owned(),
                },
                70,
                KvOutput::Updated { rv: 11 },
                80,
            ),
        ];
        let mut guards = BTreeMap::new();
        guards.insert(1usize, 2u64);
        let model_bad = KvModel::with_initial(2, initial.clone())
            .with_incarnation_guards(guards.clone())
            .with_delete_retry_budget(1)
            .with_history_hints(&ops_bad, std::slice::from_ref(&watch));
        let res_bad = check_operations(&model_bad, &ops_bad, &CheckConfig::default());
        assert!(
            res_bad.is_illegal(),
            "hidden Update pinned to RV 3 (<= bookmark RV 10 before Delete [50,60]) must NOT grant retry credit: {res_bad:?}"
        );

        // Nearest valid control: later Update expects RV 11 (> bookmark 10) -> RV 12,
        // so the hidden Update CAN legally commit at RV 11 during Delete [50, 60].
        let ops_ok = vec![
            ops_bad[0].clone(),
            ops_bad[1].clone(),
            r4_op(
                2,
                KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 11,
                    value: "v2".to_owned(),
                },
                70,
                KvOutput::Updated { rv: 12 },
                80,
            ),
        ];
        let model_ok = KvModel::with_initial(2, initial)
            .with_incarnation_guards(guards)
            .with_delete_retry_budget(1)
            .with_history_hints(&ops_ok, &[watch]);
        let res_ok = check_operations(&model_ok, &ops_ok, &CheckConfig::default());
        assert!(
            res_ok.is_linearizable(),
            "hidden Update pinned to RV 11 (> bookmark 10) during Delete [50,60] must be legal: {res_ok:?}"
        );
    }

    // R9 P0-1: once consuming retry credit raises a hidden Update's commit
    // floor to RV 11, the historical entry that Update introduced must follow
    // it, even after an unguarded successful Delete dropped the key from
    // `pending_rv_bounds`: a `Get(rv=0)` can no longer return it at RV 3.
    #[test]
    fn r9_p0_1_hidden_update_cannot_serve_get_any_below_tightened_post_delete_bound() {
        let initial = r4_live(&[("x", "v0", 2)]);
        // Bookmark at RV 10 received before both Deletes are invoked.
        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 10,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: None,
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                uid: None,
                rv: 10,
                initial_events_end: false,
                recv_ns: 40,
            }],
            completed_cleanly: true,
            required_fence_rv: None,
            ..Default::default()
        };
        let build = |get_rv: u64| {
            vec![
                // Hidden Update (no watch event, no CAS successor).
                r4_op(0, r4_update("x", 2, "v1"), 10, r4_unknown(), 20),
                // Unguarded successful Delete: drops `x` from pending bounds.
                r4_op(
                    1,
                    r4_delete("x", None),
                    45,
                    KvOutput::Deleted {
                        prev_rv: None,
                        prev_value: None,
                    },
                    58,
                ),
                // Retry-exhausted Delete: needs both writes above RV 10.
                r4_op(2, r4_delete("x", None), 50, KvOutput::Conflict, 60),
                // Watch-cache read of the hidden Update's value.
                r4_op(
                    3,
                    KvInput::Get {
                        key: "x".to_owned(),
                        mode: GetRvMode::Any,
                    },
                    70,
                    KvOutput::Found {
                        value: "v1".to_owned(),
                        rv: get_rv,
                    },
                    80,
                ),
                // A second writer of `v1` that can never commit keeps the
                // hidden-RV branch of op 0 alive despite the read hint.
                r4_op(4, r4_update("x", 999, "v1"), 90, r4_unknown(), 95),
            ]
        };
        let check = |ops: &[Operation<KvInput, KvOutput>]| {
            let model = KvModel::with_initial(2, initial.clone())
                .with_delete_retry_budget(2)
                .with_history_hints(ops, std::slice::from_ref(&watch));
            check_operations(&model, ops, &CheckConfig::default())
        };

        let ops_bad = build(3);
        let res_bad = check(&ops_bad);
        assert!(
            res_bad.is_illegal(),
            "hidden Update relied on for retry credit (> RV 10) must not serve Get(rv=0) at RV 3: {res_bad:?}"
        );

        // Nearest valid control: the read reports the Update at RV 11.
        let ops_ok = build(11);
        let res_ok = check(&ops_ok);
        assert!(
            res_ok.is_linearizable(),
            "hidden Update at RV 11 explains both the retry-exhausted 409 and the read: {res_ok:?}"
        );
    }

    // R10 P0-1: historical Lists (`Exact(10)` returning `old@2` and `Exact(12)`
    // returning `new@obs_rv`) must enforce each returned item's introducing-
    // snapshot RV bounds and pin/synchronize hidden entries in BOTH observation
    // orders: `new@3` is rejected in both orders while `new@11` passes.
    #[test]
    fn r10_p0_1_historical_list_rejects_write_below_proven_commit_rv_in_both_orders() {
        let initial = r4_live(&[("x", "old", 2)]);
        let build = |exact10_first: bool, new_rv: u64, with_post_delete: bool| {
            let list_10 = |id: usize, call: u64, ret: u64| {
                r4_op(
                    id,
                    KvInput::List {
                        mode: ListRvMode::Exact(10),
                    },
                    call,
                    KvOutput::ListOk {
                        list_rv: 10,
                        items: r4_live(&[("x", "old", 2)]),
                    },
                    ret,
                )
            };
            let list_12 = |id: usize, call: u64, ret: u64| {
                r4_op(
                    id,
                    KvInput::List {
                        mode: ListRvMode::Exact(12),
                    },
                    call,
                    KvOutput::ListOk {
                        list_rv: 12,
                        items: r4_live(&[("x", "new", new_rv)]),
                    },
                    ret,
                )
            };
            let mut ops = vec![
                // Ambiguous CAS update writing `new`.
                r4_op(0, r4_update("x", 2, "new"), 10, r4_unknown(), 20),
                // Second ambiguous writer of `new` with an impossible precondition
                // keeps op 0's hidden-write branch alive despite read hints.
                r4_op(1, r4_update("x", 999, "new"), 25, r4_unknown(), 30),
            ];
            let mut next_id = 2usize;
            if with_post_delete {
                ops.push(r4_op(
                    next_id,
                    r4_delete("x", None),
                    32,
                    KvOutput::Deleted {
                        prev_rv: None,
                        prev_value: None,
                    },
                    36,
                ));
                next_id += 1;
            }
            if exact10_first {
                ops.push(list_10(next_id, 40, 50));
                ops.push(list_12(next_id + 1, 60, 70));
            } else {
                ops.push(list_12(next_id, 40, 50));
                ops.push(list_10(next_id + 1, 60, 70));
            }
            ops
        };
        let check = |ops: &[Operation<KvInput, KvOutput>]| {
            let model = KvModel::with_initial(2, initial.clone()).with_history_hints(ops, &[]);
            check_operations(&model, ops, &CheckConfig::default())
        };

        for with_post_delete in [false, true] {
            for exact10_first in [true, false] {
                let order = if exact10_first {
                    "Exact(10) then Exact(12)"
                } else {
                    "Exact(12) then Exact(10)"
                };
                let ops_bad = build(exact10_first, 3, with_post_delete);
                let res_bad = check(&ops_bad);
                assert!(
                    res_bad.is_illegal(),
                    "{order} (post_delete={with_post_delete}): List Exact(10)=old@2 and Exact(12)=new@3 must be illegal: {res_bad:?}"
                );

                // Valid control: `new` committed at RV 11.
                let ops_ok = build(exact10_first, 11, with_post_delete);
                let res_ok = check(&ops_ok);
                assert!(
                    res_ok.is_linearizable(),
                    "{order} (post_delete={with_post_delete}): List Exact(10)=old@2 and Exact(12)=new@11 must be linearizable: {res_ok:?}"
                );
            }
        }
    }
}
