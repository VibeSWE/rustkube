//! Upstream Kubernetes / etcd Porcupine `KvModel` (`correctness.Model` port).
//!
//! Models linearizable Kubernetes CRUD + optimistic-concurrency CAS + MVCC
//! `resourceVersion` / `resourceVersionMatch` semantics over a collection of
//! keyed objects (e.g. `core/v1` `ConfigMap`s):
//!
//! * **`Create`**: succeeds iff key is absent and returned `rv > state.rev`;
//!   returns `AlreadyExists` (`409`) iff key is present.
//! * **`Get`**:
//!   * `ReadConsistency::Quorum` (`resourceVersion=""`): strictly linearizable
//!     against the current live state.
//!   * `ReadConsistency::Any` (`resourceVersion="0"`): watch-cache read allowed
//!     to observe any consistent historical snapshot `<= state.rev`.
//! * **`List`**:
//!   * `ListRvMode::Quorum` (`resourceVersion=""`): strictly linearizable;
//!     requires `list_rv >= state.rev` and exact live-map equality.
//!   * `ListRvMode::Any` (`resourceVersion="0"`): consistent snapshot at
//!     `list_rv` (either historical `<= state.rev` or current `>= state.rev`).
//!   * `ListRvMode::NotOlderThan(min_rv)`: requires `list_rv >= min_rv` and a
//!     consistent snapshot at `list_rv`.
//!   * `ListRvMode::Exact(target_rv)`: requires `list_rv == target_rv` and the
//!     exact historical snapshot at `target_rv` (or `410 Gone` / `TooLarge`).
//! * **`Update` (CAS)**: succeeds iff key exists with `cur.rv == expected_rv`
//!   and returned `rv > state.rev`; returns `Conflict` (`409`) iff key exists
//!   with a different RV; returns `NotFound` (`404`) iff key is absent.
//! * **`Delete`**: succeeds iff key exists (and matches optional
//!   `precondition_rv` + returned pre-delete RV/value), removing the key and
//!   advancing `state.rev`; returns `NotFound` (`404`) iff absent; returns
//!   `Conflict` (`409`) iff `precondition_rv` mismatched.
//! * **`Unknown` outcomes** (e.g. `CommittedThenError` / `500` / `503` /
//!   timeout / leader failover): non-deterministic transition allowing both
//!   uncommitted and committed branches, using observed `(key, value) -> rv`
//!   and watch `DELETED` RV hints harvested from the history.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::porcupine::{Model, Operation};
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
    /// Ambiguous outcome on a mutating request (`CommittedThenError`, `500`/`503`/timeout):
    /// the write may or may not have committed.
    Unknown {
        /// Short diagnostic message.
        detail: String,
    },
}

/// Persistent linked-list node of historical snapshots for cheap O(1) cloning
/// inside Porcupine DFS states.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SnapshotNode {
    /// Revision at which this snapshot became active (exact when `exact_rev` is
    /// true, or a lower bound `>= prev + 1` for an un-timestamped `Delete`).
    pub rev: u64,
    /// Whether `rev` is the exact commit revision returned by the server.
    pub exact_rev: bool,
    /// Live object map at this snapshot.
    pub live: BTreeMap<String, LiveEntry>,
    /// Previous snapshot in chronological order.
    pub prev: Option<Arc<SnapshotNode>>,
}

/// Sequential state of [`KvModel`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct KvState {
    /// Current live objects (`key -> LiveEntry`).
    pub live: BTreeMap<String, LiveEntry>,
    /// Minimum current cluster revision.
    pub rev: u64,
    /// Historical snapshots (populated when `track_snapshots` is enabled so
    /// `rv=0`, `NotOlderThan`, and `Exact` reads can validate snapshot consistency).
    pub snapshots: Option<Arc<SnapshotNode>>,
}

impl KvState {
    fn push_snapshot(&mut self, rev: u64, exact_rev: bool, track_snapshots: bool) {
        if !track_snapshots {
            return;
        }
        let prev = self.snapshots.clone();
        self.snapshots = Some(Arc::new(SnapshotNode {
            rev,
            exact_rev,
            live: self.live.clone(),
            prev,
        }));
    }

    fn collect_snapshots(&self) -> Vec<&SnapshotNode> {
        let mut chain = Vec::new();
        let mut cur = self.snapshots.as_deref();
        while let Some(node) = cur {
            chain.push(node);
            cur = node.prev.as_deref();
        }
        chain.reverse();
        chain
    }

    /// Checks whether `items` matches a consistent snapshot active at `target_rv`.
    fn matches_snapshot_at(&self, target_rv: u64, items: &BTreeMap<String, LiveEntry>) -> bool {
        if target_rv >= self.rev {
            return self.live == *items;
        }
        let chain = self.collect_snapshots();
        if chain.is_empty() {
            return false;
        }
        let pos = chain.partition_point(|n| n.rev <= target_rv);
        if pos == 0 {
            return false;
        }
        let idx = pos - 1;
        if chain[idx].live == *items {
            return true;
        }
        // If `chain[idx]` came from a Delete/Unknown whose exact commit RV wasn't
        // observed, its true commit RV lies in `[chain[idx].rev, next_rev)`, so
        // `target_rv` may still fall strictly before the commit (matching `idx - 1`).
        if !chain[idx].exact_rev && idx > 0 && chain[idx - 1].live == *items {
            return true;
        }
        false
    }

    /// Checks whether a `Get(Any)` (`rv=0`) observation existed at some recorded snapshot.
    fn existed_in_any_snapshot(&self, key: &str, expected: Option<&LiveEntry>) -> bool {
        if self.live.get(key) == expected {
            return true;
        }
        let mut cur = self.snapshots.as_deref();
        while let Some(node) = cur {
            if node.live.get(key) == expected {
                return true;
            }
            cur = node.prev.as_deref();
        }
        false
    }
}

/// Porcupine [`Model`] for Kubernetes KV / CRUD + CAS + MVCC `resourceVersion` histories.
#[derive(Clone, Debug)]
pub struct KvModel {
    initial_rev: u64,
    initial_live: BTreeMap<String, LiveEntry>,
    track_snapshots: bool,
    partition_by_key: bool,
    /// `(key, unique_value) -> observed_rv` harvested from successful reads/watches
    /// so `Unknown` writes that actually committed can transition to their true RV.
    value_rv_hints: HashMap<(String, String), u64>,
    /// `(key, prev_rv) -> delete_rv` harvested from watch `DELETED` events so
    /// `Delete` transitions can pin the exact server delete revision.
    delete_rv_hints: HashMap<(String, u64), u64>,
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
            track_snapshots: true,
            partition_by_key: false,
            value_rv_hints: HashMap::new(),
            delete_rv_hints: HashMap::new(),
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

    /// Harvests observed RV hints from the recorded operation history and optional
    /// watch streams, and disables snapshot tracking when the history contains no
    /// non-quorum historical reads (`Any` / `NotOlderThan` / `Exact`).
    #[must_use]
    pub fn with_history_hints(
        mut self,
        ops: &[Operation<KvInput, KvOutput>],
        watches: &[WatchStreamRecord],
    ) -> Self {
        let mut needs_snapshots = false;
        for op in ops {
            match &op.input {
                KvInput::Get {
                    mode: GetRvMode::Any,
                    ..
                }
                | KvInput::List {
                    mode: ListRvMode::Any | ListRvMode::NotOlderThan(_) | ListRvMode::Exact(_),
                } => needs_snapshots = true,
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

        for stream in watches {
            let mut last_key_rv: HashMap<String, u64> = HashMap::new();
            if let Some(init) = &stream.initial_state {
                for (k, e) in init {
                    last_key_rv.insert(k.clone(), e.rv);
                }
            }
            for ev in &stream.events {
                match ev.kind {
                    WatchEventKind::Added | WatchEventKind::Modified => {
                        if let (Some(k), Some(v)) = (&ev.key, &ev.value) {
                            self.value_rv_hints
                                .entry((k.clone(), v.clone()))
                                .or_insert(ev.rv);
                            last_key_rv.insert(k.clone(), ev.rv);
                        }
                    }
                    WatchEventKind::Deleted => {
                        if let Some(k) = &ev.key {
                            if let Some(prev_rv) = last_key_rv.remove(k) {
                                self.delete_rv_hints
                                    .entry((k.clone(), prev_rv))
                                    .or_insert(ev.rv);
                            }
                        }
                    }
                    WatchEventKind::Bookmark | WatchEventKind::Error => {}
                }
            }
        }

        self.track_snapshots = needs_snapshots;
        self
    }

    /// Enables or disables per-key partitioning for single-key-only histories.
    #[must_use]
    pub const fn with_partition_by_key(mut self, enabled: bool) -> Self {
        self.partition_by_key = enabled;
        self
    }

    fn step_create(
        &self,
        state: &KvState,
        key: &str,
        value: &str,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        match output {
            KvOutput::Created { rv } => {
                if !state.live.contains_key(key) && *rv > state.rev {
                    let mut next = state.clone();
                    next.live.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.to_owned(),
                            rv: *rv,
                        },
                    );
                    next.rev = *rv;
                    next.push_snapshot(*rv, true, self.track_snapshots);
                    out.push(next);
                }
            }
            KvOutput::AlreadyExists => {
                if state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Unknown { .. } => {
                // Branch 1: did not commit.
                out.push(state.clone());
                // Branch 2: committed (if key is currently absent).
                if !state.live.contains_key(key) {
                    if let Some(&hint_rv) =
                        self.value_rv_hints.get(&(key.to_owned(), value.to_owned()))
                    {
                        if hint_rv > state.rev {
                            let mut next = state.clone();
                            next.live.insert(
                                key.to_owned(),
                                LiveEntry {
                                    value: value.to_owned(),
                                    rv: hint_rv,
                                },
                            );
                            next.rev = hint_rv;
                            next.push_snapshot(hint_rv, true, self.track_snapshots);
                            out.push(next);
                        }
                    } else {
                        let min_rv = state.rev.saturating_add(1);
                        let mut next = state.clone();
                        next.live.insert(
                            key.to_owned(),
                            LiveEntry {
                                value: value.to_owned(),
                                rv: min_rv,
                            },
                        );
                        next.rev = min_rv;
                        next.push_snapshot(min_rv, false, self.track_snapshots);
                        out.push(next);
                    }
                }
            }
            _ => {}
        }
    }

    fn step_get(
        state: &KvState,
        key: &str,
        mode: GetRvMode,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        match output {
            KvOutput::Found { value, rv } => {
                let target = LiveEntry {
                    value: value.clone(),
                    rv: *rv,
                };
                match mode {
                    GetRvMode::Quorum => {
                        if state.live.get(key) == Some(&target) {
                            out.push(state.clone());
                        }
                    }
                    GetRvMode::Any => {
                        if state.existed_in_any_snapshot(key, Some(&target)) {
                            out.push(state.clone());
                        }
                    }
                }
            }
            KvOutput::NotFound => match mode {
                GetRvMode::Quorum => {
                    if !state.live.contains_key(key) {
                        out.push(state.clone());
                    }
                }
                GetRvMode::Any => {
                    if state.existed_in_any_snapshot(key, None) {
                        out.push(state.clone());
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
        mode: ListRvMode,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        match output {
            KvOutput::ListOk { list_rv, items } => match mode {
                ListRvMode::Quorum => {
                    if *list_rv >= state.rev && *items == state.live {
                        let mut next = state.clone();
                        if *list_rv > next.rev {
                            next.rev = *list_rv;
                            next.push_snapshot(*list_rv, true, self.track_snapshots);
                        }
                        out.push(next);
                    }
                }
                ListRvMode::Any => {
                    if state.matches_snapshot_at(*list_rv, items) {
                        let mut next = state.clone();
                        if *list_rv > next.rev {
                            next.rev = *list_rv;
                            next.push_snapshot(*list_rv, true, self.track_snapshots);
                        }
                        out.push(next);
                    }
                }
                ListRvMode::NotOlderThan(min_rv) => {
                    if *list_rv >= min_rv && state.matches_snapshot_at(*list_rv, items) {
                        let mut next = state.clone();
                        if *list_rv > next.rev {
                            next.rev = *list_rv;
                            next.push_snapshot(*list_rv, true, self.track_snapshots);
                        }
                        out.push(next);
                    }
                }
                ListRvMode::Exact(target_rv) => {
                    if *list_rv == target_rv && state.matches_snapshot_at(target_rv, items) {
                        let mut next = state.clone();
                        if *list_rv > next.rev {
                            next.rev = *list_rv;
                            next.push_snapshot(*list_rv, true, self.track_snapshots);
                        }
                        out.push(next);
                    }
                }
            },
            KvOutput::Expired => {
                if matches!(mode, ListRvMode::Exact(_) | ListRvMode::NotOlderThan(_)) {
                    out.push(state.clone());
                }
            }
            KvOutput::TooLarge => {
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

    fn step_update(
        &self,
        state: &KvState,
        key: &str,
        expected_rv: u64,
        value: &str,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        match output {
            KvOutput::Updated { rv } => {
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
                        next.push_snapshot(*rv, true, self.track_snapshots);
                        out.push(next);
                    }
                }
            }
            KvOutput::Conflict => {
                // CAS precondition `cur.rv == expected_rv` failed: either the key
                // now has a different RV, or a concurrent DELETE removed it
                // between the server's fetch and its conditional `ExpectRev::Exact`
                // commit (both `rk-apiserver` and upstream `kube-apiserver`
                // `GuaranteedUpdate` return 409 Conflict in this race).
                if state.live.get(key).map(|c| c.rv) != Some(expected_rv) {
                    out.push(state.clone());
                }
            }
            KvOutput::NotFound => {
                if !state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Unknown { .. } => {
                // Branch 1: did not commit.
                out.push(state.clone());
                // Branch 2: committed iff current RV matches `expected_rv`.
                if let Some(cur) = state.live.get(key) {
                    if cur.rv == expected_rv {
                        if let Some(&hint_rv) =
                            self.value_rv_hints.get(&(key.to_owned(), value.to_owned()))
                        {
                            if hint_rv > state.rev {
                                let mut next = state.clone();
                                next.live.insert(
                                    key.to_owned(),
                                    LiveEntry {
                                        value: value.to_owned(),
                                        rv: hint_rv,
                                    },
                                );
                                next.rev = hint_rv;
                                next.push_snapshot(hint_rv, true, self.track_snapshots);
                                out.push(next);
                            }
                        } else {
                            let min_rv = state.rev.saturating_add(1);
                            let mut next = state.clone();
                            next.live.insert(
                                key.to_owned(),
                                LiveEntry {
                                    value: value.to_owned(),
                                    rv: min_rv,
                                },
                            );
                            next.rev = min_rv;
                            next.push_snapshot(min_rv, false, self.track_snapshots);
                            out.push(next);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn step_delete(
        &self,
        state: &KvState,
        key: &str,
        precondition_rv: Option<u64>,
        output: &KvOutput,
        out: &mut Vec<KvState>,
    ) {
        match output {
            KvOutput::Deleted {
                prev_rv,
                prev_value,
            } => {
                if let Some(cur) = state.live.get(key) {
                    let pre_ok = precondition_rv.is_none_or(|exp| cur.rv == exp);
                    let rv_ok = prev_rv.is_none_or(|r| cur.rv == r);
                    let val_ok = prev_value.as_ref().is_none_or(|v| cur.value == *v);
                    if pre_ok && rv_ok && val_ok {
                        let (next_rev, exact_rev) =
                            match self.delete_rv_hints.get(&(key.to_owned(), cur.rv)) {
                                Some(&del_rv) if del_rv > state.rev => (del_rv, true),
                                Some(_) => return,
                                None => (state.rev.saturating_add(1), false),
                            };
                        let mut next = state.clone();
                        next.live.remove(key);
                        next.rev = next_rev;
                        next.push_snapshot(next_rev, exact_rev, self.track_snapshots);
                        out.push(next);
                    }
                }
            }
            KvOutput::NotFound => {
                if !state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Conflict => {
                if precondition_rv.is_some_and(|exp| state.live.get(key).map(|c| c.rv) != Some(exp))
                {
                    out.push(state.clone());
                }
            }
            KvOutput::Unknown { .. } => {
                // Branch 1: did not commit.
                out.push(state.clone());
                // Branch 2: committed iff key exists and precondition holds.
                if let Some(cur) = state.live.get(key) {
                    if precondition_rv.is_none_or(|exp| cur.rv == exp) {
                        let (next_rev, exact_rev) =
                            match self.delete_rv_hints.get(&(key.to_owned(), cur.rv)) {
                                Some(&del_rv) if del_rv > state.rev => (del_rv, true),
                                Some(_) => return,
                                None => (state.rev.saturating_add(1), false),
                            };
                        let mut next = state.clone();
                        next.live.remove(key);
                        next.rev = next_rev;
                        next.push_snapshot(next_rev, exact_rev, self.track_snapshots);
                        out.push(next);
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
            Some(Arc::new(SnapshotNode {
                rev: self.initial_rev,
                exact_rev: true,
                live: self.initial_live.clone(),
                prev: None,
            }))
        } else {
            None
        };
        KvState {
            live: self.initial_live.clone(),
            rev: self.initial_rev,
            snapshots,
        }
    }

    fn steps(&self, state: &KvState, input: &KvInput, output: &KvOutput, out: &mut Vec<KvState>) {
        match input {
            KvInput::Create { key, value } => self.step_create(state, key, value, output, out),
            KvInput::Get { key, mode } => Self::step_get(state, key, *mode, output, out),
            KvInput::List { mode } => self.step_list(state, *mode, output, out),
            KvInput::Update {
                key,
                expected_rv,
                value,
            } => self.step_update(state, key, *expected_rv, value, output, out),
            KvInput::Delete {
                key,
                precondition_rv,
            } => self.step_delete(state, key, *precondition_rv, output, out),
        }
    }

    fn partition(&self, ops: &[Operation<KvInput, KvOutput>]) -> Vec<Vec<usize>> {
        if ops.is_empty() {
            return Vec::new();
        }
        let has_list = ops
            .iter()
            .any(|op| matches!(op.input, KvInput::List { .. }));
        if !self.partition_by_key || has_list {
            return vec![(0..ops.len()).collect()];
        }
        let mut by_key: BTreeMap<String, Vec<usize>> = BTreeMap::new();
        for (idx, op) in ops.iter().enumerate() {
            if let Some(k) = op.input.key() {
                by_key.entry(k.to_owned()).or_default().push(idx);
            }
        }
        by_key.into_values().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::porcupine::{CheckConfig, check_operations};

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
}
