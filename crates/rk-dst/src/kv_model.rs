//! Upstream Kubernetes / etcd Porcupine `KvModel` (`correctness.Model` port).
//!
//! Models linearizable Kubernetes CRUD + optimistic-concurrency CAS + MVCC
//! `resourceVersion` / `resourceVersionMatch` semantics over a collection of
//! keyed objects (e.g. `core/v1` `ConfigMap`s):
//!
//! * **`Create`**: succeeds iff key is absent and returned `rv` exceeds the
//!   revision floor; returns `AlreadyExists` (`409`) iff key is present.
//! * **`Get`**:
//!   * `GetRvMode::Quorum` (`resourceVersion=""`): strictly linearizable
//!     against the current live state.
//!   * `GetRvMode::Any` (`resourceVersion="0"`): watch-cache read allowed to
//!     observe any modeled historical state.
//! * **`List`**:
//!   * `ListRvMode::Quorum`: strictly linearizable; requires `list_rv >= floor`
//!     and exact live-map equality.
//!   * `ListRvMode::Any` / `NotOlderThan(min_rv)` / `Exact(target_rv)`: the
//!     returned items must equal the modeled state at `list_rv`.
//! * **`Update` (CAS)**: succeeds iff key exists with `cur.rv == expected_rv`;
//!   `Conflict` iff the key exists with a different RV, or the key is absent
//!   and its most recently deleted version had exactly `expected_rv` (the
//!   fetch/delete race); `NotFound` iff absent otherwise.
//! * **`Delete`**: succeeds iff key exists (and matches optional
//!   `precondition_rv` + returned pre-delete RV/value); `NotFound` iff absent;
//!   `Conflict` iff the precondition mismatched (same race rule as `Update`).
//! * **`Unknown` outcomes** (`CommittedThenError`, `5xx`, client timeout,
//!   transport loss after send): both the uncommitted and committed branches.
//! * **`Rejected`**: definite non-commit (`429`); **`Malformed`**: a response
//!   that no correct server could produce (never accepted → `Illegal`).
//!
//! # Revisions are global
//! Kubernetes/etcd `resourceVersion`s form ONE strictly increasing sequence
//! across all keys, so the model is always checked jointly (no per-key
//! partitioning: `Create(z)@9` followed by `Create(a)@5` must be rejected).
//!
//! # Hidden commit revisions
//! A committed write whose revision was never observed (an untimestamped
//! `Delete`, or an `Unknown` write without RV evidence) is modeled as a
//! snapshot whose commit revision lies in a constrained interval `[lo, hi]`.
//! Every historical read narrows the interval of the branch it is checked
//! in, so two contradictory `Exact(rv)` answers can never both be accepted.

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

    /// `true` for `Create` / `Update` / `Delete`.
    #[must_use]
    pub const fn is_write(&self) -> bool {
        matches!(
            self,
            Self::Create { .. } | Self::Update { .. } | Self::Delete { .. }
        )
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
    /// Definite rejection of a request that was NOT executed (e.g. `429
    /// TooManyRequests` from API Priority & Fairness): never commits.
    Rejected {
        /// Short diagnostic message.
        detail: String,
    },
    /// Ambiguous outcome on a mutating request (`CommittedThenError`, `500`/`503`/`504`,
    /// client timeout or transport loss after the request was sent): the write
    /// may or may not have committed, possibly long after the client gave up.
    Unknown {
        /// Short diagnostic message.
        detail: String,
    },
    /// A successful response no correct API server can produce (duplicate List
    /// items, unparsable/zero `resourceVersion`, undecodable `2xx` body). The
    /// model accepts it in NO state, so it always yields an `Illegal` witness.
    Malformed {
        /// Short diagnostic message.
        detail: String,
    },
}

/// One committed state of the modeled collection.
///
/// The state became active at a commit revision `c` with `lo <= c <= hi`
/// (`lo == hi` when the server reported the revision; `hi == u64::MAX` while
/// an untimestamped latest commit is still unbounded above).
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct SnapshotNode {
    /// Lowest admissible commit revision.
    pub lo: u64,
    /// Highest admissible commit revision.
    pub hi: u64,
    /// Live object map from this commit until the next one.
    pub live: Arc<BTreeMap<String, LiveEntry>>,
}

impl SnapshotNode {
    /// Whether the commit revision is exactly known.
    #[must_use]
    pub const fn exact(&self) -> bool {
        self.lo == self.hi
    }
}

/// Sequential state of [`KvModel`].
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct KvState {
    /// Current live objects (`key -> LiveEntry`).
    pub live: BTreeMap<String, LiveEntry>,
    /// Revision floor: every commit linearized after this state has `rv > rev`.
    pub rev: u64,
    /// `key -> rv` of the most recently deleted version of a currently-absent key.
    pub tombstones: BTreeMap<String, u64>,
    /// Commit chain (populated when `track_snapshots` is enabled so `rv=0`,
    /// `NotOlderThan`, and `Exact` reads validate against modeled history).
    pub snapshots: Option<Arc<[SnapshotNode]>>,
}

/// Re-establishes `c_0 < c_1 < ... < c_n` over the interval chain; `false` if empty.
fn normalize_chain(chain: &mut [SnapshotNode]) -> bool {
    let mut prev_lo: Option<u64> = None;
    for n in chain.iter_mut() {
        if let Some(p) = prev_lo {
            n.lo = n.lo.max(p.saturating_add(1));
        }
        prev_lo = Some(n.lo);
    }
    let mut next_hi: Option<u64> = None;
    for n in chain.iter_mut().rev() {
        if let Some(h) = next_hi {
            n.hi = n.hi.min(h.saturating_sub(1));
        }
        next_hi = Some(n.hi);
    }
    chain.iter().all(|n| n.lo <= n.hi)
}

/// Every chain variant (with narrowed intervals) in which `items` is the state at `t`.
fn constrain_at(
    chain: &Arc<[SnapshotNode]>,
    t: u64,
    items: &BTreeMap<String, LiveEntry>,
    only_latest: bool,
) -> Vec<Arc<[SnapshotNode]>> {
    let mut out = Vec::new();
    let n = chain.len();
    let first = if only_latest { n.saturating_sub(1) } else { 0 };
    for i in first..n {
        let Some(node) = chain.get(i) else { break };
        if node.lo > t || *node.live != *items {
            continue;
        }
        let next = chain.get(i + 1);
        if next.is_some_and(|nx| nx.hi <= t) {
            continue;
        }
        let needs_hi = node.hi > t;
        let needs_next_lo = next.is_some_and(|nx| nx.lo <= t);
        if !needs_hi && !needs_next_lo {
            out.push(Arc::clone(chain));
            continue;
        }
        let mut v: Vec<SnapshotNode> = chain.to_vec();
        if let Some(nd) = v.get_mut(i) {
            nd.hi = nd.hi.min(t);
        }
        if let Some(nx) = v.get_mut(i + 1) {
            nx.lo = nx.lo.max(t.saturating_add(1));
        }
        if normalize_chain(&mut v) {
            out.push(Arc::from(v));
        }
    }
    out
}

/// Revision at which a write commits in a model branch.
#[derive(Copy, Clone, Debug)]
enum CommitRv {
    /// Server-reported revision.
    Exact(u64),
    /// Unobserved revision: somewhere above the floor.
    Hidden,
}

impl KvState {
    /// Applies a commit (live map already mutated in `self`) at `rv`; `false` if inadmissible.
    fn finish_commit(&mut self, rv: CommitRv, track_snapshots: bool) -> bool {
        let (lo, hi) = match rv {
            CommitRv::Exact(r) => {
                if r <= self.rev {
                    return false;
                }
                (r, r)
            }
            CommitRv::Hidden => (self.rev.saturating_add(1), u64::MAX),
        };
        self.rev = lo;
        if track_snapshots {
            let mut v: Vec<SnapshotNode> = self
                .snapshots
                .as_ref()
                .map_or_else(Vec::new, |c| c.to_vec());
            v.push(SnapshotNode {
                lo,
                hi,
                live: Arc::new(self.live.clone()),
            });
            if !normalize_chain(&mut v) {
                return false;
            }
            self.snapshots = Some(Arc::from(v));
        }
        true
    }

    /// Successor states in which `items` is the modeled state at revision `t`.
    fn observe_at(
        &self,
        t: u64,
        items: &BTreeMap<String, LiveEntry>,
        only_latest: bool,
        out: &mut Vec<Self>,
    ) {
        let bump = |mut s: Self| {
            s.rev = s.rev.max(t);
            s
        };
        match &self.snapshots {
            Some(chain) => {
                for c in constrain_at(chain, t, items, only_latest) {
                    let mut s = self.clone();
                    s.snapshots = Some(c);
                    out.push(bump(s));
                }
            }
            None => {
                // Without history only the current state is modeled.
                if t >= self.rev && self.live == *items {
                    out.push(bump(self.clone()));
                }
            }
        }
    }

    /// Checks whether a `Get(Any)` (`rv=0`) observation matches some modeled state.
    fn existed_in_any_snapshot(&self, key: &str, expected: Option<&LiveEntry>) -> bool {
        if self.live.get(key) == expected {
            return true;
        }
        self.snapshots
            .as_ref()
            .is_some_and(|c| c.iter().any(|n| n.live.get(key) == expected))
    }

    /// The fetch/delete race: the key is absent but its last deleted version had `rv`.
    fn raced_with_delete(&self, key: &str, rv: u64) -> bool {
        !self.live.contains_key(key) && self.tombstones.get(key) == Some(&rv)
    }
}

/// Porcupine [`Model`] for Kubernetes KV / CRUD + CAS + MVCC `resourceVersion` histories.
#[derive(Clone, Debug)]
pub struct KvModel {
    initial_rev: u64,
    initial_live: BTreeMap<String, LiveEntry>,
    track_snapshots: bool,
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
            value_rv_hints: HashMap::new(),
            delete_rv_hints: HashMap::new(),
        }
    }

    /// Creates a [`KvModel`] whose modeled epoch starts at `initial_rev` with
    /// `initial_live` (e.g. a quorum `List` taken before any recorded write).
    ///
    /// Historical reads at revisions `< initial_rev` are outside the modeled
    /// epoch; see [`Self::pre_epoch_ops`].
    #[must_use]
    pub fn with_initial(initial_rev: u64, initial_live: BTreeMap<String, LiveEntry>) -> Self {
        Self {
            initial_rev,
            initial_live,
            ..Self::new()
        }
    }

    /// First revision of the modeled epoch.
    #[must_use]
    pub const fn epoch_rev(&self) -> u64 {
        self.initial_rev
    }

    /// Indices of successful historical `List`s whose snapshot revision lies
    /// before the modeled epoch: their state is unverifiable (neither legal nor
    /// illegal), so callers must exclude them and report an inconclusive result.
    #[must_use]
    pub fn pre_epoch_ops(&self, ops: &[Operation<KvInput, KvOutput>]) -> Vec<usize> {
        ops.iter()
            .enumerate()
            .filter(|(_, op)| {
                matches!(
                    (&op.input, &op.output),
                    (
                        KvInput::List {
                            mode: ListRvMode::Any | ListRvMode::NotOlderThan(_) | ListRvMode::Exact(_)
                        },
                        KvOutput::ListOk { list_rv, .. }
                    ) if *list_rv < self.initial_rev
                )
            })
            .map(|(i, _)| i)
            .collect()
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
            if !stream.send_initial_events {
                if let Some(init) = &stream.initial_state {
                    for (k, e) in init {
                        last_key_rv.insert(k.clone(), e.rv);
                    }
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

    fn put(&self, state: &KvState, key: &str, value: &str, rv: CommitRv, out: &mut Vec<KvState>) {
        let mut next = state.clone();
        let entry_rv = match rv {
            CommitRv::Exact(r) => r,
            CommitRv::Hidden => state.rev.saturating_add(1),
        };
        next.live.insert(
            key.to_owned(),
            LiveEntry {
                value: value.to_owned(),
                rv: entry_rv,
            },
        );
        next.tombstones.remove(key);
        if next.finish_commit(rv, self.track_snapshots) {
            out.push(next);
        }
    }

    fn remove(&self, state: &KvState, key: &str, prev_rv: u64, out: &mut Vec<KvState>) {
        let rv = match self.delete_rv_hints.get(&(key.to_owned(), prev_rv)) {
            Some(&del_rv) => CommitRv::Exact(del_rv),
            None => CommitRv::Hidden,
        };
        let mut next = state.clone();
        next.live.remove(key);
        next.tombstones.insert(key.to_owned(), prev_rv);
        if next.finish_commit(rv, self.track_snapshots) {
            out.push(next);
        }
    }

    fn hinted(&self, key: &str, value: &str) -> CommitRv {
        self.value_rv_hints
            .get(&(key.to_owned(), value.to_owned()))
            .map_or(CommitRv::Hidden, |&r| CommitRv::Exact(r))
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
                if !state.live.contains_key(key) {
                    self.put(state, key, value, CommitRv::Exact(*rv), out);
                }
            }
            KvOutput::AlreadyExists => {
                if state.live.contains_key(key) {
                    out.push(state.clone());
                }
            }
            KvOutput::Rejected { .. } => out.push(state.clone()),
            KvOutput::Unknown { .. } => {
                out.push(state.clone());
                if !state.live.contains_key(key) {
                    self.put(state, key, value, self.hinted(key, value), out);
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
                let ok = match mode {
                    GetRvMode::Quorum => state.live.get(key) == Some(&target),
                    GetRvMode::Any => state.existed_in_any_snapshot(key, Some(&target)),
                };
                if ok {
                    out.push(state.clone());
                }
            }
            KvOutput::NotFound => {
                let ok = match mode {
                    GetRvMode::Quorum => !state.live.contains_key(key),
                    GetRvMode::Any => state.existed_in_any_snapshot(key, None),
                };
                if ok {
                    out.push(state.clone());
                }
            }
            KvOutput::ReadError { .. }
            | KvOutput::Rejected { .. }
            | KvOutput::Expired
            | KvOutput::TooLarge => {
                out.push(state.clone());
            }
            _ => {}
        }
    }

    fn step_list(state: &KvState, mode: ListRvMode, output: &KvOutput, out: &mut Vec<KvState>) {
        match output {
            KvOutput::ListOk { list_rv, items } => match mode {
                ListRvMode::Quorum => {
                    if *list_rv >= state.rev && *items == state.live {
                        state.observe_at(*list_rv, items, true, out);
                    }
                }
                ListRvMode::Any => state.observe_at(*list_rv, items, false, out),
                ListRvMode::NotOlderThan(min_rv) => {
                    if *list_rv >= min_rv {
                        state.observe_at(*list_rv, items, false, out);
                    }
                }
                ListRvMode::Exact(target_rv) => {
                    if *list_rv == target_rv {
                        state.observe_at(target_rv, items, false, out);
                    }
                }
            },
            KvOutput::Expired | KvOutput::TooLarge => {
                if matches!(mode, ListRvMode::Exact(_) | ListRvMode::NotOlderThan(_)) {
                    out.push(state.clone());
                }
            }
            KvOutput::ReadError { .. } | KvOutput::Rejected { .. } => out.push(state.clone()),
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
        let cur_rv = state.live.get(key).map(|c| c.rv);
        match output {
            KvOutput::Updated { rv } => {
                if cur_rv == Some(expected_rv) {
                    self.put(state, key, value, CommitRv::Exact(*rv), out);
                }
            }
            KvOutput::Conflict => {
                // CAS precondition failed: the key exists with another RV, or the
                // server fetched version `expected_rv` and a concurrent DELETE
                // removed it before the conditional commit (upstream
                // `GuaranteedUpdate` answers 409 in that race). A key that never
                // carried `expected_rv` must answer 404 instead.
                let mismatched = cur_rv.is_some_and(|r| r != expected_rv);
                if mismatched || state.raced_with_delete(key, expected_rv) {
                    out.push(state.clone());
                }
            }
            KvOutput::NotFound => {
                if cur_rv.is_none() {
                    out.push(state.clone());
                }
            }
            KvOutput::Rejected { .. } => out.push(state.clone()),
            KvOutput::Unknown { .. } => {
                out.push(state.clone());
                if cur_rv == Some(expected_rv) {
                    self.put(state, key, value, self.hinted(key, value), out);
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
        let cur = state.live.get(key);
        match output {
            KvOutput::Deleted {
                prev_rv,
                prev_value,
            } => {
                if let Some(cur) = cur {
                    let pre_ok = precondition_rv.is_none_or(|exp| cur.rv == exp);
                    let rv_ok = prev_rv.is_none_or(|r| cur.rv == r);
                    let val_ok = prev_value.as_ref().is_none_or(|v| cur.value == *v);
                    if pre_ok && rv_ok && val_ok {
                        self.remove(state, key, cur.rv, out);
                    }
                }
            }
            KvOutput::NotFound => {
                if cur.is_none() {
                    out.push(state.clone());
                }
            }
            KvOutput::Conflict => {
                if let Some(exp) = precondition_rv {
                    let mismatched = cur.is_some_and(|c| c.rv != exp);
                    if mismatched || state.raced_with_delete(key, exp) {
                        out.push(state.clone());
                    }
                }
            }
            KvOutput::Rejected { .. } => out.push(state.clone()),
            KvOutput::Unknown { .. } => {
                out.push(state.clone());
                if let Some(cur) = cur {
                    if precondition_rv.is_none_or(|exp| cur.rv == exp) {
                        self.remove(state, key, cur.rv, out);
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
        let snapshots = self.track_snapshots.then(|| {
            Arc::from(vec![SnapshotNode {
                lo: self.initial_rev,
                hi: self.initial_rev,
                live: Arc::new(self.initial_live.clone()),
            }])
        });
        KvState {
            live: self.initial_live.clone(),
            rev: self.initial_rev,
            tombstones: BTreeMap::new(),
            snapshots,
        }
    }

    fn steps(&self, state: &KvState, input: &KvInput, output: &KvOutput, out: &mut Vec<KvState>) {
        match input {
            KvInput::Create { key, value } => self.step_create(state, key, value, output, out),
            KvInput::Get { key, mode } => Self::step_get(state, key, *mode, output, out),
            KvInput::List { mode } => Self::step_list(state, *mode, output, out),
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

    /// Always ONE joint partition: `resourceVersion`s are a single global
    /// sequence, so per-key partitions would silently accept cross-key
    /// revision regressions (`Create(z)@9` then `Create(a)@5`).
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

    fn op(
        id: usize,
        input: KvInput,
        call: u64,
        output: KvOutput,
        ret: u64,
    ) -> Operation<KvInput, KvOutput> {
        Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_: ret,
        }
    }

    fn create(k: &str, v: &str) -> KvInput {
        KvInput::Create {
            key: k.to_owned(),
            value: v.to_owned(),
        }
    }

    fn entry(v: &str, rv: u64) -> LiveEntry {
        LiveEntry {
            value: v.to_owned(),
            rv,
        }
    }

    fn map(items: &[(&str, &str, u64)]) -> BTreeMap<String, LiveEntry> {
        items
            .iter()
            .map(|(k, v, rv)| ((*k).to_owned(), entry(v, *rv)))
            .collect()
    }

    fn exact_list(t: u64, items: BTreeMap<String, LiveEntry>) -> (KvInput, KvOutput) {
        (
            KvInput::List {
                mode: ListRvMode::Exact(t),
            },
            KvOutput::ListOk { list_rv: t, items },
        )
    }

    fn check(
        model: &KvModel,
        ops: &[Operation<KvInput, KvOutput>],
    ) -> CheckResult<KvInput, KvOutput> {
        check_operations(model, ops, &CheckConfig::default())
    }

    #[test]
    fn kv_model_accepts_valid_crud_cas_and_list_modes() {
        let snap2 = map(&[("k1", "v1", 2)]);
        let snap3 = map(&[("k1", "v2", 3)]);
        let ops = vec![
            op(0, create("k1", "v1"), 0, KvOutput::Created { rv: 2 }, 10),
            op(
                1,
                KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                15,
                KvOutput::Updated { rv: 3 },
                25,
            ),
            op(
                2,
                KvInput::List {
                    mode: ListRvMode::Exact(2),
                },
                30,
                KvOutput::ListOk {
                    list_rv: 2,
                    items: snap2.clone(),
                },
                40,
            ),
            op(
                3,
                KvInput::List {
                    mode: ListRvMode::Any,
                },
                45,
                KvOutput::ListOk {
                    list_rv: 2,
                    items: snap2,
                },
                50,
            ),
            op(
                4,
                KvInput::List {
                    mode: ListRvMode::NotOlderThan(3),
                },
                55,
                KvOutput::ListOk {
                    list_rv: 3,
                    items: snap3.clone(),
                },
                60,
            ),
            op(
                5,
                KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                65,
                KvOutput::ListOk {
                    list_rv: 3,
                    items: snap3,
                },
                70,
            ),
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check(&model, &ops);
        assert!(res.is_linearizable(), "{res:?}");
    }

    #[test]
    fn kv_model_rejects_stale_quorum_read_lost_cas_and_stale_not_older_than() {
        let stale_get = vec![
            op(0, create("k1", "v1"), 0, KvOutput::Created { rv: 2 }, 10),
            op(
                1,
                KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                20,
                KvOutput::Updated { rv: 3 },
                30,
            ),
            op(
                2,
                KvInput::Get {
                    key: "k1".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                40,
                KvOutput::Found {
                    value: "v1".to_owned(),
                    rv: 2,
                },
                50,
            ),
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&stale_get, &[]);
        assert!(check(&model, &stale_get).is_illegal());

        let lost_cas = vec![
            op(0, create("k1", "v1"), 0, KvOutput::Created { rv: 2 }, 10),
            op(
                1,
                KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                20,
                KvOutput::Updated { rv: 3 },
                30,
            ),
            op(
                2,
                KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v3-stale-cas".to_owned(),
                },
                40,
                KvOutput::Updated { rv: 4 },
                50,
            ),
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&lost_cas, &[]);
        assert!(check(&model, &lost_cas).is_illegal());

        let stale_not_older = vec![
            op(0, create("k1", "v1"), 0, KvOutput::Created { rv: 2 }, 10),
            op(
                1,
                KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                20,
                KvOutput::Updated { rv: 3 },
                30,
            ),
            op(
                2,
                KvInput::List {
                    mode: ListRvMode::NotOlderThan(3),
                },
                40,
                KvOutput::ListOk {
                    list_rv: 2,
                    items: map(&[("k1", "v1", 2)]),
                },
                50,
            ),
        ];
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&stale_not_older, &[]);
        assert!(check(&model, &stale_not_older).is_illegal());
    }

    /// Astra R1 P1-6(a): an untimestamped DELETE after `Create@2` really commits
    /// at RV 9 (other cluster writes in between); a later `Exact(5)` that still
    /// contains the object is VALID and must pass.
    #[test]
    fn astra_p1_6a_exact_read_across_untimestamped_delete_passes() {
        let (li, lo) = exact_list(5, map(&[("k", "v", 2)]));
        let ops = vec![
            op(0, create("k", "v"), 0, KvOutput::Created { rv: 2 }, 10),
            op(
                1,
                KvInput::Delete {
                    key: "k".to_owned(),
                    precondition_rv: None,
                },
                20,
                KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v".to_owned()),
                },
                30,
            ),
            op(2, li, 40, lo, 50),
            op(
                3,
                KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                60,
                KvOutput::ListOk {
                    list_rv: 12,
                    items: BTreeMap::new(),
                },
                70,
            ),
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check(&model, &ops);
        assert!(res.is_linearizable(), "{res:?}");
    }

    /// Astra R1 P1-6(b): after another write `@10`, two `Exact(5)` answers — one
    /// empty, one containing the object — contradict each other in every branch.
    #[test]
    fn astra_p1_6b_contradictory_exact_reads_are_illegal() {
        let (li_a, lo_a) = exact_list(5, BTreeMap::new());
        let (li_b, lo_b) = exact_list(5, map(&[("k", "v", 2)]));
        let ops = vec![
            op(0, create("k", "v"), 0, KvOutput::Created { rv: 2 }, 10),
            op(
                1,
                KvInput::Delete {
                    key: "k".to_owned(),
                    precondition_rv: None,
                },
                20,
                KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v".to_owned()),
                },
                30,
            ),
            op(
                2,
                create("other", "o"),
                40,
                KvOutput::Created { rv: 10 },
                50,
            ),
            op(3, li_a, 60, lo_a, 70),
            op(4, li_b, 80, lo_b, 90),
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        let res = check(&model, &ops);
        assert!(res.is_illegal(), "{res:?}");

        // Each answer alone is fine (the delete commits in (2, 10)).
        for keep in [3usize, 4] {
            let sub: Vec<_> = ops
                .iter()
                .filter(|o| o.id < 3 || o.id == keep)
                .cloned()
                .collect();
            let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&sub, &[]);
            assert!(check(&model, &sub).is_linearizable());
        }
    }

    /// Astra R1 P1-8: seed written at RV 9 BEFORE the quorum baseline at RV 12;
    /// `Exact(9)` returns the seed.
    #[test]
    fn astra_p1_8_pre_baseline_seed_exact_read() {
        let seed = map(&[("seed", "s", 9)]);
        let (li, lo) = exact_list(9, seed.clone());
        // (a) Epoch recorded before the seed write: the history verifies.
        let ops = vec![
            op(0, create("seed", "s"), 0, KvOutput::Created { rv: 9 }, 10),
            op(
                1,
                KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                20,
                KvOutput::ListOk {
                    list_rv: 12,
                    items: seed.clone(),
                },
                30,
            ),
            op(2, li.clone(), 40, lo.clone(), 50),
        ];
        let model = KvModel::with_initial(8, BTreeMap::new()).with_history_hints(&ops, &[]);
        assert!(model.pre_epoch_ops(&ops).is_empty());
        let res = check(&model, &ops);
        assert!(res.is_linearizable(), "{res:?}");

        // (b) Epoch = baseline@12: `Exact(9)` is pre-epoch, so it is flagged as
        // unverifiable instead of being reported as a false `Illegal`.
        let ops_b = vec![op(0, li, 40, lo, 50)];
        let model = KvModel::with_initial(12, seed).with_history_hints(&ops_b, &[]);
        assert_eq!(model.pre_epoch_ops(&ops_b), vec![0]);
    }

    /// Astra R1 P1-10: revisions are global; `Create(z)@9` then a
    /// non-overlapping `Create(a)@5` must be rejected.
    #[test]
    fn astra_p1_10_global_revision_monotonicity() {
        let ops = vec![
            op(0, create("z", "zv"), 0, KvOutput::Created { rv: 9 }, 10),
            op(1, create("a", "av"), 20, KvOutput::Created { rv: 5 }, 30),
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        assert_eq!(model.partition(&ops).len(), 1);
        let res = check(&model, &ops);
        assert!(res.is_illegal(), "{res:?}");
    }

    /// Astra R1 P2-1: `Conflict` on a never-existing key is illegal (must be
    /// `NotFound`), but is legal after a delete of exactly `expected_rv`.
    #[test]
    fn astra_p2_1_conflict_on_absent_key_requires_delete_race() {
        let upd = KvInput::Update {
            key: "k".to_owned(),
            expected_rv: 7,
            value: "u".to_owned(),
        };
        let del = KvInput::Delete {
            key: "k".to_owned(),
            precondition_rv: Some(7),
        };
        for input in [upd.clone(), del.clone()] {
            let ops = vec![op(0, input, 0, KvOutput::Conflict, 10)];
            let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
            assert!(check(&model, &ops).is_illegal());
        }
        for input in [upd, del] {
            let ops = vec![
                op(0, create("k", "v"), 0, KvOutput::Created { rv: 7 }, 10),
                op(
                    1,
                    KvInput::Delete {
                        key: "k".to_owned(),
                        precondition_rv: None,
                    },
                    20,
                    KvOutput::Deleted {
                        prev_rv: Some(7),
                        prev_value: Some("v".to_owned()),
                    },
                    30,
                ),
                op(2, input, 15, KvOutput::Conflict, 40),
            ];
            let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
            assert!(check(&model, &ops).is_linearizable());
        }
    }

    #[test]
    fn malformed_output_is_never_accepted() {
        let ops = vec![op(
            0,
            KvInput::List {
                mode: ListRvMode::Quorum,
            },
            0,
            KvOutput::Malformed {
                detail: "duplicate list item k".to_owned(),
            },
            10,
        )];
        let model = KvModel::new().with_history_hints(&ops, &[]);
        assert!(check(&model, &ops).is_illegal());
    }
}
