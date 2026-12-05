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

use crate::porcupine::{Model, Operation, UnknownReason};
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
    /// Keys deleted in this branch (tracked only when the history contains a
    /// potential concurrent delete-vs-conflict race).
    pub deleted_keys: BTreeSet<String>,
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

impl KvState {
    /// Appends a mutation snapshot at `[rev_lo, rev_hi]` and propagates bounds
    /// backward. Returns `false` if this revision violates prior constraints.
    fn push_mutation_snapshot(&mut self, rev_lo: u64, rev_hi: u64, track_snapshots: bool) -> bool {
        if !track_snapshots {
            return rev_lo <= rev_hi;
        }
        let mut chain = (*self.snapshots).clone();
        chain.push(SnapshotEntry {
            rev_lo,
            rev_hi,
            live: Arc::new(self.live.clone()),
        });
        if !propagate_snapshot_bounds(&mut chain) {
            return false;
        }
        if let Some(last) = chain.last() {
            self.rev = self.rev.max(last.rev_lo);
        }
        self.snapshots = Arc::new(chain);
        true
    }

    /// Tightens the latest snapshot's upper bound to `<= observed_rv` (e.g. on
    /// a quorum `List` proving all prior mutations committed by `observed_rv`).
    fn cap_latest_snapshot_hi(&mut self, observed_rv: u64, track_snapshots: bool) -> bool {
        if !track_snapshots {
            return observed_rv >= self.rev;
        }
        let mut chain = (*self.snapshots).clone();
        if let Some(last) = chain.last_mut() {
            if observed_rv < last.rev_lo {
                return false;
            }
            last.rev_hi = last.rev_hi.min(observed_rv);
            if !propagate_snapshot_bounds(&mut chain) {
                return false;
            }
            if let Some(tail) = chain.last() {
                self.rev = self.rev.max(tail.rev_lo).max(observed_rv);
            }
            self.snapshots = Arc::new(chain);
        }
        true
    }

    /// Computes all valid successor states consistent with observing snapshot
    /// `items` at revision `target_rv`, tightening `[rev_lo, rev_hi]` intervals
    /// consistently across the snapshot chain.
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

        // Check every modeled snapshot `i` whose live map equals `items` and can
        // consistently be active at `target_rv` (`rev(i) <= target_rv < rev(i+1)`).
        for (i, snap) in chain.iter().enumerate() {
            if *snap.live != *items {
                continue;
            }
            if snap.rev_lo > target_rv {
                continue;
            }
            if let Some(next_snap) = chain.get(i + 1) {
                if next_snap.rev_hi <= target_rv {
                    continue;
                }
            }
            let mut next_chain = chain.clone();
            next_chain[i].rev_hi = next_chain[i].rev_hi.min(target_rv);
            if let Some(next_snap) = next_chain.get_mut(i + 1) {
                next_snap.rev_lo = next_snap.rev_lo.max(target_rv.saturating_add(1));
            }
            if !propagate_snapshot_bounds(&mut next_chain) {
                continue;
            }
            let mut next = self.clone();
            if let Some(tail) = next_chain.last() {
                next.rev = next.rev.max(tail.rev_lo);
                if i + 1 == next_chain.len() {
                    next.rev = next.rev.max(target_rv);
                }
            }
            next.snapshots = Arc::new(next_chain);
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

/// Porcupine [`Model`] for Kubernetes KV / CRUD + CAS + MVCC `resourceVersion` histories.
#[derive(Clone, Debug)]
pub struct KvModel {
    initial_rev: u64,
    initial_live: BTreeMap<String, LiveEntry>,
    /// Optional exact pre-baseline snapshots `(rv, live)` strictly `< initial_rev`
    /// (e.g. the driver's own seed creation before the baseline quorum List).
    pre_baseline_snapshots: Vec<(u64, BTreeMap<String, LiveEntry>)>,
    track_snapshots: bool,
    /// `(key, unique_value) -> observed_rv` harvested from successful reads/watches
    /// so `Unknown` writes that actually committed can transition to their true RV.
    value_rv_hints: HashMap<(String, String), u64>,
    /// `(key, prev_rv) -> delete_rv` harvested from watch `DELETED` events so
    /// `Delete` transitions can pin the exact server delete revision.
    delete_rv_hints: HashMap<(String, u64), u64>,
    /// Exact delete RV mapped by `op.id` when uniquely matched to a watch `DELETED`.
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
    /// `Update`/`Delete` ops returning `Conflict` that overlap a concurrent
    /// `Delete` op on the same key (making absent-key 409 races admissible).
    ops_with_concurrent_delete: BTreeSet<usize>,
    /// `(key, value)` pairs produced solely by post-baseline CRUD operations
    /// (never admissible in a pre-epoch historical snapshot).
    post_epoch_only_values: HashSet<(String, String)>,
}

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
            delete_rv_hints: HashMap::new(),
            delete_rv_by_op: BTreeMap::new(),
            effective_return_overrides: BTreeMap::new(),
            forced_commit_value_ops: BTreeMap::new(),
            forced_commit_delete_ops: BTreeMap::new(),
            watch_data_floor: Vec::new(),
            ops_with_concurrent_delete: BTreeSet::new(),
            post_epoch_only_values: HashSet::new(),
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
        let mut needs_snapshots = !self.pre_baseline_snapshots.is_empty();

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
                        self.post_epoch_only_values.insert(pair);
                    }
                }
                _ => {}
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
                        .or_insert(*rv);
                }
                (KvInput::List { .. }, KvOutput::ListOk { items, .. }) => {
                    for (k, entry) in items {
                        self.value_rv_hints
                            .entry((k.clone(), entry.value.clone()))
                            .or_insert(entry.rv);
                    }
                }
                _ => {}
            }
        }

        // 2. Harvest RV hints, watch receipt upper-bounds, forced commit
        //    decisions, and global watch-data RV floors from watch streams.
        let mut raw_receipt_floors: Vec<(u64, u64)> = Vec::new();
        for stream in watches {
            let mut in_initial = stream.send_initial_events;
            let mut last_key_rv: HashMap<String, u64> = HashMap::new();
            if let Some(init) = &stream.initial_state {
                for (k, e) in init {
                    last_key_rv.insert(k.clone(), e.rv);
                }
            }
            for ev in &stream.events {
                if ev.kind == WatchEventKind::Bookmark {
                    if ev.initial_events_end {
                        in_initial = false;
                    }
                    continue;
                }
                if ev.kind == WatchEventKind::Error {
                    continue;
                }
                match ev.kind {
                    WatchEventKind::Added | WatchEventKind::Modified => {
                        if let (Some(k), Some(v)) = (&ev.key, &ev.value) {
                            self.value_rv_hints
                                .entry((k.clone(), v.clone()))
                                .or_insert(ev.rv);
                            last_key_rv.insert(k.clone(), ev.rv);

                            if !in_initial && ev.rv > self.initial_rev && ev.recv_ns > 0 {
                                raw_receipt_floors.push((ev.recv_ns, ev.rv));
                            }
                            self.bind_watch_value_event(ops, ev.kind, k, v, ev.rv, ev.recv_ns);
                        }
                    }
                    WatchEventKind::Deleted => {
                        if let Some(k) = &ev.key {
                            let prev_rv = last_key_rv
                                .remove(k)
                                .or_else(|| self.initial_live.get(k).map(|e| e.rv))
                                .or_else(|| {
                                    ev.value.as_ref().and_then(|v| {
                                        self.value_rv_hints.get(&(k.clone(), v.clone())).copied()
                                    })
                                });
                            if let Some(pr) = prev_rv {
                                self.delete_rv_hints.entry((k.clone(), pr)).or_insert(ev.rv);
                            }
                            if !in_initial && ev.rv > self.initial_rev && ev.recv_ns > 0 {
                                raw_receipt_floors.push((ev.recv_ns, ev.rv));
                            }
                            self.bind_watch_delete_event(
                                ops,
                                k,
                                prev_rv,
                                ev.value.as_deref(),
                                ev.rv,
                                ev.recv_ns,
                            );
                        }
                    }
                    WatchEventKind::Bookmark | WatchEventKind::Error => {}
                }
            }
        }

        // Build sorted prefix-max table of watch-confirmed data RVs by receipt time.
        raw_receipt_floors.sort_by_key(|&(t, rv)| (t, rv));
        let mut running_max = 0u64;
        for (t, rv) in raw_receipt_floors {
            if rv > running_max {
                running_max = rv;
                if let Some(last) = self.watch_data_floor.last_mut() {
                    if last.0 == t {
                        last.1 = running_max;
                        continue;
                    }
                }
                self.watch_data_floor.push((t, running_max));
            }
        }

        // 3. Identify Update/Delete -> Conflict ops that overlap a concurrent
        //    Delete op on the same key (for P2-3).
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
                let overlaps = dels
                    .iter()
                    .any(|&(did, dcall, dret)| did != op.id && dcall <= op_ret && op.call <= dret);
                if overlaps {
                    self.ops_with_concurrent_delete.insert(op.id);
                }
            }
        }

        self.track_snapshots = needs_snapshots;
        self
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
        // First try exact definite match on (kind, key, value, rv).
        let mut definite_matches = Vec::new();
        let mut unknown_matches = Vec::new();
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
                ) if k == key && v == value => {
                    unknown_matches.push(op.id);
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
        } else if definite_matches.is_empty() && unknown_matches.len() == 1 {
            let op_id = unknown_matches[0];
            self.forced_commit_value_ops.insert(op_id, rv);
            if recv_ns > 0 {
                self.effective_return_overrides
                    .entry(op_id)
                    .and_modify(|t| *t = (*t).min(recv_ns))
                    .or_insert(recv_ns);
            }
        }
    }

    fn bind_watch_delete_event(
        &mut self,
        ops: &[Operation<KvInput, KvOutput>],
        key: &str,
        prev_rv: Option<u64>,
        prev_val: Option<&str>,
        del_rv: u64,
        recv_ns: u64,
    ) {
        let mut definite_matches = Vec::new();
        let mut unknown_matches = Vec::new();
        for op in ops {
            let KvInput::Delete {
                key: k,
                precondition_rv,
            } = &op.input
            else {
                continue;
            };
            if k != key {
                continue;
            }
            let pre_ok = match (precondition_rv, prev_rv) {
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
                    let rv_ok = match (op_pr, prev_rv) {
                        (Some(a), Some(b)) => *a == b,
                        _ => true,
                    };
                    let val_ok = match (op_pv.as_deref(), prev_val) {
                        (Some(a), Some(b)) if !b.is_empty() => a == b,
                        _ => true,
                    };
                    if rv_ok && val_ok {
                        definite_matches.push(op.id);
                    }
                }
                KvOutput::Unknown { .. } => {
                    unknown_matches.push(op.id);
                }
                _ => {}
            }
        }

        if definite_matches.len() == 1 {
            let op_id = definite_matches[0];
            self.delete_rv_by_op.insert(op_id, del_rv);
            if recv_ns > 0 {
                self.effective_return_overrides
                    .entry(op_id)
                    .and_modify(|t| *t = (*t).min(recv_ns))
                    .or_insert(recv_ns);
            }
        } else if definite_matches.is_empty() && unknown_matches.len() == 1 {
            let op_id = unknown_matches[0];
            if let Some(pr) = prev_rv {
                self.forced_commit_delete_ops.insert(op_id, (pr, del_rv));
            }
            self.delete_rv_by_op.insert(op_id, del_rv);
            if recv_ns > 0 {
                self.effective_return_overrides
                    .entry(op_id)
                    .and_modify(|t| *t = (*t).min(recv_ns))
                    .or_insert(recv_ns);
            }
        }
    }

    /// Maximum scoped watch data RV observed strictly before `call_ns` (`recv_ns < call_ns`).
    fn min_watch_rev_before(&self, call_ns: u64) -> u64 {
        if self.watch_data_floor.is_empty() || call_ns == 0 {
            return 0;
        }
        let pos = self.watch_data_floor.partition_point(|&(t, _)| t < call_ns);
        if pos == 0 {
            0
        } else {
            self.watch_data_floor[pos - 1].1
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_create(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        key: &str,
        value: &str,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        match output {
            KvOutput::Created { rv } => {
                if state.rev >= min_rev && !state.live.contains_key(key) && *rv > state.rev {
                    let mut next = state.clone();
                    next.live.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.to_owned(),
                            rv: *rv,
                        },
                    );
                    next.rev = *rv;
                    if next.push_mutation_snapshot(*rv, *rv, self.track_snapshots) {
                        out.push(next);
                    }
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
                // Branch 2: committed (if key is currently absent).
                if !state.live.contains_key(key) {
                    let hint_rv = forced_rv.or_else(|| {
                        self.value_rv_hints
                            .get(&(key.to_owned(), value.to_owned()))
                            .copied()
                    });
                    if let Some(rv) = hint_rv {
                        if rv > state.rev {
                            let mut next = state.clone();
                            next.live.insert(
                                key.to_owned(),
                                LiveEntry {
                                    value: value.to_owned(),
                                    rv,
                                },
                            );
                            next.rev = rv;
                            if next.push_mutation_snapshot(rv, rv, self.track_snapshots) {
                                out.push(next);
                            }
                        }
                    } else {
                        let min_next_rv = state.rev.saturating_add(1);
                        let mut next = state.clone();
                        next.live.insert(
                            key.to_owned(),
                            LiveEntry {
                                value: value.to_owned(),
                                rv: min_next_rv,
                            },
                        );
                        next.rev = min_next_rv;
                        if next.push_mutation_snapshot(min_next_rv, u64::MAX, self.track_snapshots)
                        {
                            out.push(next);
                        }
                    }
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
                        if state.rev >= min_rev && state.live.get(key) == Some(&target) {
                            out.push(state.clone());
                        }
                    }
                    GetRvMode::Any => {
                        if state.existed_in_any_snapshot(key, Some(&target)) {
                            out.push(state.clone());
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
        match output {
            KvOutput::ListOk { list_rv, items } => match mode {
                ListRvMode::Quorum => {
                    if state.rev >= min_rev
                        && *list_rv >= state.rev
                        && *list_rv >= min_rev
                        && *items == state.live
                        && items.values().all(|e| e.rv <= *list_rv)
                    {
                        let mut next = state.clone();
                        if next.cap_latest_snapshot_hi(*list_rv, self.track_snapshots) {
                            next.rev = next.rev.max(*list_rv);
                            out.push(next);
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

    #[allow(clippy::too_many_arguments)]
    fn step_update(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        key: &str,
        expected_rv: u64,
        value: &str,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        match output {
            KvOutput::Updated { rv } => {
                if state.rev >= min_rev {
                    if let Some(cur) = state.live.get(key) {
                        if cur.rv == expected_rv && *rv > state.rev {
                            let mut next = state.clone();
                            next.live.insert(
                                key.to_owned(),
                                LiveEntry {
                                    value: value.to_owned(),
                                    rv: *rv,
                                },
                            );
                            next.rev = *rv;
                            if next.push_mutation_snapshot(*rv, *rv, self.track_snapshots) {
                                out.push(next);
                            }
                        }
                    }
                }
            }
            KvOutput::Conflict => {
                if state.rev >= min_rev {
                    match state.live.get(key) {
                        Some(cur) if cur.rv != expected_rv => {
                            out.push(state.clone());
                        }
                        None if self.ops_with_concurrent_delete.contains(&op_id)
                            && state.deleted_keys.contains(key) =>
                        {
                            // Admissible ONLY when a concurrent Delete removed
                            // the previously-live key between fetch and CAS txn.
                            out.push(state.clone());
                        }
                        _ => {}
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
                // Branch 2: committed iff current RV matches `expected_rv`.
                if let Some(cur) = state.live.get(key) {
                    if cur.rv == expected_rv {
                        let hint_rv = forced_rv.or_else(|| {
                            self.value_rv_hints
                                .get(&(key.to_owned(), value.to_owned()))
                                .copied()
                        });
                        if let Some(rv) = hint_rv {
                            if rv > state.rev {
                                let mut next = state.clone();
                                next.live.insert(
                                    key.to_owned(),
                                    LiveEntry {
                                        value: value.to_owned(),
                                        rv,
                                    },
                                );
                                next.rev = rv;
                                if next.push_mutation_snapshot(rv, rv, self.track_snapshots) {
                                    out.push(next);
                                }
                            }
                        } else {
                            let min_next_rv = state.rev.saturating_add(1);
                            let mut next = state.clone();
                            next.live.insert(
                                key.to_owned(),
                                LiveEntry {
                                    value: value.to_owned(),
                                    rv: min_next_rv,
                                },
                            );
                            next.rev = min_next_rv;
                            if next.push_mutation_snapshot(
                                min_next_rv,
                                u64::MAX,
                                self.track_snapshots,
                            ) {
                                out.push(next);
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_delete(
        &self,
        state: &KvState,
        op_id: usize,
        call_ns: u64,
        key: &str,
        precondition_rv: Option<u64>,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        let min_rev = self.min_watch_rev_before(call_ns);
        let track_del_keys = !self.ops_with_concurrent_delete.is_empty();
        match output {
            KvOutput::Deleted {
                prev_rv,
                prev_value,
            } => {
                if state.rev < min_rev {
                    return;
                }
                if let Some(cur) = state.live.get(key) {
                    let pre_ok = precondition_rv.is_none_or(|exp| cur.rv == exp);
                    let rv_ok = prev_rv.is_none_or(|r| cur.rv == r);
                    let val_ok = prev_value.as_ref().is_none_or(|v| cur.value == *v);
                    if pre_ok && rv_ok && val_ok {
                        let pinned_rv = self.delete_rv_by_op.get(&op_id).copied().or_else(|| {
                            self.delete_rv_hints.get(&(key.to_owned(), cur.rv)).copied()
                        });
                        let (rev_lo, rev_hi) = match pinned_rv {
                            Some(del_rv) if del_rv > state.rev => (del_rv, del_rv),
                            Some(_) => return,
                            None => (state.rev.saturating_add(1), u64::MAX),
                        };
                        let mut next = state.clone();
                        next.live.remove(key);
                        if track_del_keys {
                            next.deleted_keys.insert(key.to_owned());
                        }
                        next.rev = rev_lo;
                        if next.push_mutation_snapshot(rev_lo, rev_hi, self.track_snapshots) {
                            out.push(next);
                        }
                    }
                }
            }
            KvOutput::NotFound => {
                if state.rev >= min_rev && !state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Conflict => {
                if state.rev >= min_rev {
                    if let Some(exp) = precondition_rv {
                        match state.live.get(key) {
                            Some(cur) if cur.rv != exp => {
                                out.push(state.clone());
                            }
                            None if self.ops_with_concurrent_delete.contains(&op_id)
                                && state.deleted_keys.contains(key) =>
                            {
                                out.push(state.clone());
                            }
                            _ => {}
                        }
                    }
                }
            }
            KvOutput::Unknown { .. } => {
                let forced = self.forced_commit_delete_ops.get(&op_id).copied();
                // Branch 1: did not commit (forbidden if watch observed DELETE!).
                if forced.is_none() {
                    out.push(state.clone());
                }
                // Branch 2: committed iff key exists and precondition holds.
                if let Some(cur) = state.live.get(key) {
                    let forced_pre_ok = forced.is_none_or(|(pr, _)| cur.rv == pr);
                    if forced_pre_ok && precondition_rv.is_none_or(|exp| cur.rv == exp) {
                        let pinned_rv = forced
                            .map(|(_, drv)| drv)
                            .or_else(|| self.delete_rv_by_op.get(&op_id).copied())
                            .or_else(|| {
                                self.delete_rv_hints.get(&(key.to_owned(), cur.rv)).copied()
                            });
                        let (rev_lo, rev_hi) = match pinned_rv {
                            Some(del_rv) if del_rv > state.rev => (del_rv, del_rv),
                            Some(_) => return,
                            None => (state.rev.saturating_add(1), u64::MAX),
                        };
                        let mut next = state.clone();
                        next.live.remove(key);
                        if track_del_keys {
                            next.deleted_keys.insert(key.to_owned());
                        }
                        next.rev = rev_lo;
                        if next.push_mutation_snapshot(rev_lo, rev_hi, self.track_snapshots) {
                            out.push(next);
                        }
                    }
                }
            }
            _ => {}
        }
    }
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
            deleted_keys: BTreeSet::new(),
            pre_epoch_unverified: false,
        }
    }

    fn steps(&self, state: &KvState, input: &KvInput, output: &KvOutput, out: &mut Vec<KvState>) {
        match input {
            KvInput::Create { key, value } => {
                self.step_create(state, usize::MAX, 0, key, value, output, out);
            }
            KvInput::Get { key, mode } => self.step_get(state, 0, key, *mode, output, out),
            KvInput::List { mode } => self.step_list(state, 0, *mode, output, out),
            KvInput::Update {
                key,
                expected_rv,
                value,
            } => self.step_update(state, usize::MAX, 0, key, *expected_rv, value, output, out),
            KvInput::Delete {
                key,
                precondition_rv,
            } => self.step_delete(state, usize::MAX, 0, key, *precondition_rv, output, out),
        }
    }

    fn steps_op(&self, state: &KvState, op: &Operation<KvInput, KvOutput>, out: &mut Vec<KvState>) {
        match &op.input {
            KvInput::Create { key, value } => {
                self.step_create(state, op.id, op.call, key, value, &op.output, out);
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
                key,
                *precondition_rv,
                &op.output,
                out,
            ),
        }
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
                }],
                completed_cleanly: true,
                required_fence_rv: None,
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
}
