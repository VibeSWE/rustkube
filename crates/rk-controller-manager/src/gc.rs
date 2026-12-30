//! Event-driven, cycle-safe garbage collector (upstream
//! `pkg/controller/garbagecollector/`).
//!
//! * **[`DependencyGraph`]:** incremental UID-indexed owner → dependents graph
//!   fed inline by every registered kind's shared informer (upstream
//!   `GraphBuilder.processGraphChanges`), with *virtual* nodes for owners that
//!   have not been observed yet.
//! * **Propagation policies:** `Background` (dependents of absent /
//!   UID-mismatched owners are deleted), `Foreground` (`foregroundDeletion`
//!   finalizer is removed only once every `blockOwnerDeletion: true` dependent
//!   is gone), and `Orphan` (owner references are stripped from all
//!   dependents before the `orphan` finalizer is removed).
//! * **Quorum checks:** owner existence is always confirmed with a live `GET`
//!   (UID equality), so a recreated same-name owner never adopts stale
//!   dependents.
//! * **Cycle safety:** every traversal is iterative with a `visited` set;
//!   cyclic `blockOwnerDeletion` chains (`A -> B -> A`, `A -> A`) are detected,
//!   counted in [`GcStats::cycles_detected`], and broken by unblocking the
//!   cyclic owner references exactly like upstream's
//!   `unblockOwnerReferencesStrategicMergePatch`.
//! * All metadata mutations use upstream-shaped JSON merge patches
//!   (`ownerReferences` + `uid` precondition, `finalizers` + `resourceVersion`
//!   precondition) through the fenced [`WriteSink`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::task::Poll;
use std::time::Duration;

use rk_api_core::ObjectReference;
use rk_api_meta::{DeleteOptions, ObjectMeta, OwnerReference, Preconditions, write_json_string};
use rk_client_api::{
    GetOptions, GroupVersionResource, NamespaceScope, ObjectRef, PatchBody, PatchOptions, RkClient,
};
use rk_controller_runtime::{
    Controller, ControllerConfig, ControllerError, ReconcileAction, ReconcileContext, Reconciler,
    WriteSink,
};
use rk_informer::{InformerEvent, SharedIndexInformer};

use crate::registry::{ResourceInfo, ResourceRegistry};
use crate::resource::{ApiKind, Kube, decode_object_meta};
use crate::util::{ControllerContext, client_err, is_conflict, is_not_found};

/// `foregroundDeletion` finalizer.
pub const FINALIZER_FOREGROUND: &str = "foregroundDeletion";
/// `orphan` finalizer.
pub const FINALIZER_ORPHAN: &str = "orphan";

/// Default `(group, resource)` pairs ignored by the garbage collector
/// (upstream `pkg/controller/garbagecollector/graph_builder.go:411-421`,
/// `ignoredResources` / `DefaultIgnoredResources()`).
///
/// Upstream's `GraphBuilder.syncMonitors` skips starting monitors for any
/// resource whose `(group, resource)` matches an entry in `ignoredResources`
/// (`pkg/controller/garbagecollector/graph_builder.go:254-257`), across all
/// served API versions (`v1`, `v1beta1`, ...). Because no monitor feeds those
/// objects into `graphChanges` / `uidToNode`, Events never enter the
/// dependency graph and an Event whose `ownerReferences` point to a deleted
/// owner is never enqueued for deletion.
///
/// Only the garbage collector applies this filter: `GetDeletableResources`
/// (`pkg/controller/garbagecollector/garbagecollector.go:796-828`) and the
/// Namespace deletion controller
/// (`pkg/controller/namespace/deletion/namespaced_resources_deleter.go:510-588`)
/// still include Events, so terminating a namespace still deletes its Events.
pub const DEFAULT_IGNORED_RESOURCES: &[(&str, &str)] =
    &[("", "events"), ("events.k8s.io", "events")];

/// Returns the default set of `(group, resource)` pairs ignored by the garbage
/// collector (upstream
/// `pkg/controller/garbagecollector/graph_builder.go:419-421`,
/// `DefaultIgnoredResources()`, wired into `kube-controller-manager`'s default
/// `GCIgnoredResources` in
/// `cmd/kube-controller-manager/app/options/options.go:241-246`).
#[must_use]
pub fn default_ignored_resources() -> Vec<(String, String)> {
    DEFAULT_IGNORED_RESOURCES
        .iter()
        .map(|&(group, resource)| (group.to_owned(), resource.to_owned()))
        .collect()
}

/// Returns `true` if `gvr` matches any `(group, resource)` pair in `ignored`
/// (upstream `pkg/controller/garbagecollector/graph_builder.go:255`,
/// `gb.ignoredResources[resource.GroupResource()]`).
#[must_use]
pub fn is_ignored_resource(gvr: &GroupVersionResource, ignored: &[(String, String)]) -> bool {
    ignored
        .iter()
        .any(|(group, resource)| group == &gvr.group && resource == &gvr.resource)
}

/// Garbage-collector work item.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub enum GcKey {
    /// Upstream `attemptToDelete` queue item (node UID).
    Delete(Arc<str>),
    /// Upstream `attemptToOrphan` queue item (owner UID).
    Orphan(Arc<str>),
}

fn empty_str() -> Arc<str> {
    static EMPTY: OnceLock<Arc<str>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from("")))
}

fn empty_owners() -> Arc<[OwnerReference]> {
    static EMPTY: OnceLock<Arc<[OwnerReference]>> = OnceLock::new();
    Arc::clone(EMPTY.get_or_init(|| Arc::from([])))
}

/// Compact UID set avoiding a heap-allocated `BTreeSet` in the common 0- or
/// 1-element case (saving a ~224 B B-tree node per single-UID entry).
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SmallUidSet {
    /// No UIDs.
    #[default]
    Empty,
    /// Single inline UID (zero B-tree allocation).
    One(Arc<str>),
    /// Two or more UIDs.
    Many(Box<BTreeSet<Arc<str>>>),
}

/// Iterator over references to UIDs in a [`SmallUidSet`].
pub enum SmallUidSetIter<'a> {
    /// Empty iterator.
    Empty,
    /// Single-element iterator.
    One(Option<&'a Arc<str>>),
    /// Multi-element B-tree set iterator.
    Many(std::collections::btree_set::Iter<'a, Arc<str>>),
}

impl<'a> Iterator for SmallUidSetIter<'a> {
    type Item = &'a Arc<str>;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(slot) => slot.take(),
            Self::Many(it) => it.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Empty => (0, Some(0)),
            Self::One(slot) => {
                let n = usize::from(slot.is_some());
                (n, Some(n))
            }
            Self::Many(it) => it.size_hint(),
        }
    }
}

impl SmallUidSet {
    /// Number of UIDs in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(_) => 1,
            Self::Many(set) => set.len(),
        }
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// `true` if `uid` is in the set.
    #[must_use]
    pub fn contains(&self, uid: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::One(u) => u.as_ref() == uid,
            Self::Many(set) => set.contains(uid),
        }
    }

    /// Inserts `uid`; returns `true` if it was newly added.
    pub fn insert(&mut self, uid: Arc<str>) -> bool {
        match self {
            Self::Empty => {
                *self = Self::One(uid);
                true
            }
            Self::One(existing) => {
                if existing.as_ref() == uid.as_ref() {
                    return false;
                }
                let prev = core::mem::replace(self, Self::Empty);
                let Self::One(first) = prev else {
                    return false;
                };
                let mut set = BTreeSet::new();
                set.insert(first);
                set.insert(uid);
                *self = Self::Many(Box::new(set));
                true
            }
            Self::Many(set) => set.insert(uid),
        }
    }

    /// Removes `uid`; returns `true` if it was present.
    pub fn remove(&mut self, uid: &str) -> bool {
        match self {
            Self::Empty => false,
            Self::One(existing) => {
                if existing.as_ref() == uid {
                    *self = Self::Empty;
                    true
                } else {
                    false
                }
            }
            Self::Many(set) => {
                let removed = set.remove(uid);
                if removed {
                    if set.is_empty() {
                        *self = Self::Empty;
                    } else if set.len() == 1 {
                        if let Some(only) = set.pop_first() {
                            *self = Self::One(only);
                        }
                    }
                }
                removed
            }
        }
    }

    /// Removes all UIDs.
    pub fn clear(&mut self) {
        *self = Self::Empty;
    }

    /// Iterates over the UIDs in sorted order.
    #[must_use]
    pub fn iter(&self) -> SmallUidSetIter<'_> {
        match self {
            Self::Empty => SmallUidSetIter::Empty,
            Self::One(u) => SmallUidSetIter::One(Some(u)),
            Self::Many(set) => SmallUidSetIter::Many(set.iter()),
        }
    }
}

impl<'a> IntoIterator for &'a SmallUidSet {
    type Item = &'a Arc<str>;
    type IntoIter = SmallUidSetIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Compact per-observer snapshot map avoiding a heap-allocated `BTreeMap` in
/// the common 0- or 1-observer case (saving ~1 KiB per single-observer node).
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Observations {
    /// No observers.
    #[default]
    Empty,
    /// Single inline observer (zero B-tree allocation).
    One(ObservationKey, VersionObservation),
    /// Two or more observers.
    Many(Box<BTreeMap<ObservationKey, VersionObservation>>),
}

/// Iterator over `(&ObservationKey, &VersionObservation)` pairs in [`Observations`].
pub enum ObservationsIter<'a> {
    /// Empty iterator.
    Empty,
    /// Single-element iterator.
    One(Option<(&'a ObservationKey, &'a VersionObservation)>),
    /// Multi-element B-tree map iterator.
    Many(std::collections::btree_map::Iter<'a, ObservationKey, VersionObservation>),
}

impl<'a> Iterator for ObservationsIter<'a> {
    type Item = (&'a ObservationKey, &'a VersionObservation);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Empty => None,
            Self::One(slot) => slot.take(),
            Self::Many(it) => it.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Empty => (0, Some(0)),
            Self::One(slot) => {
                let n = usize::from(slot.is_some());
                (n, Some(n))
            }
            Self::Many(it) => it.size_hint(),
        }
    }
}

impl Observations {
    /// Number of active observations.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(_, _) => 1,
            Self::Many(map) => map.len(),
        }
    }

    /// `true` when there are no observations.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// Looks up the observation for `key`.
    #[must_use]
    pub fn get(&self, key: &ObservationKey) -> Option<&VersionObservation> {
        self.get_by(key.source_id, key.api_version.as_ref())
    }

    /// Zero-allocation lookup by `(source_id, api_version)`.
    #[must_use]
    pub fn get_by(&self, source_id: u64, api_version: &str) -> Option<&VersionObservation> {
        match self {
            Self::Empty => None,
            Self::One(k, v) => {
                (k.source_id == source_id && k.api_version.as_ref() == api_version).then_some(v)
            }
            Self::Many(map) => map
                .iter()
                .find(|(k, _)| k.source_id == source_id && k.api_version.as_ref() == api_version)
                .map(|(_, v)| v),
        }
    }

    /// `true` if `key` is present.
    #[must_use]
    pub fn contains_key(&self, key: &ObservationKey) -> bool {
        self.get(key).is_some()
    }

    /// Zero-allocation presence check by `(source_id, api_version)`.
    #[must_use]
    pub fn contains_by(&self, source_id: u64, api_version: &str) -> bool {
        self.get_by(source_id, api_version).is_some()
    }

    /// Inserts or replaces the observation for `key`.
    pub fn insert(
        &mut self,
        key: ObservationKey,
        value: VersionObservation,
    ) -> Option<VersionObservation> {
        match self {
            Self::Empty => {
                *self = Self::One(key, value);
                None
            }
            Self::One(existing_key, existing_val) => {
                if *existing_key == key {
                    return Some(core::mem::replace(existing_val, value));
                }
                let prev = core::mem::replace(self, Self::Empty);
                let Self::One(k1, v1) = prev else {
                    return None;
                };
                let mut map = BTreeMap::new();
                map.insert(k1, v1);
                map.insert(key, value);
                *self = Self::Many(Box::new(map));
                None
            }
            Self::Many(map) => map.insert(key, value),
        }
    }

    /// Removes the observation for `key`, demoting back to `One`/`Empty` when
    /// possible.
    pub fn remove(&mut self, key: &ObservationKey) -> Option<VersionObservation> {
        self.remove_by(key.source_id, key.api_version.as_ref())
    }

    /// Zero-allocation removal by `(source_id, api_version)`.
    pub fn remove_by(&mut self, source_id: u64, api_version: &str) -> Option<VersionObservation> {
        match self {
            Self::Empty => None,
            Self::One(k, _) => {
                if k.source_id == source_id && k.api_version.as_ref() == api_version {
                    let prev = core::mem::replace(self, Self::Empty);
                    match prev {
                        Self::One(_, v) => Some(v),
                        Self::Empty | Self::Many(_) => None,
                    }
                } else {
                    None
                }
            }
            Self::Many(map) => {
                let target = map
                    .keys()
                    .find(|k| k.source_id == source_id && k.api_version.as_ref() == api_version)
                    .cloned()?;
                let removed = map.remove(&target);
                if removed.is_some() {
                    if map.is_empty() {
                        *self = Self::Empty;
                    } else if map.len() == 1 {
                        if let Some((k, v)) = map.pop_first() {
                            *self = Self::One(k, v);
                        }
                    }
                }
                removed
            }
        }
    }

    /// Clears all observations.
    pub fn clear(&mut self) {
        *self = Self::Empty;
    }

    /// Iterates over `(&ObservationKey, &VersionObservation)` pairs.
    #[must_use]
    pub fn iter(&self) -> ObservationsIter<'_> {
        match self {
            Self::Empty => ObservationsIter::Empty,
            Self::One(k, v) => ObservationsIter::One(Some((k, v))),
            Self::Many(map) => ObservationsIter::Many(map.iter()),
        }
    }

    /// Iterates over observation keys.
    pub fn keys(&self) -> impl Iterator<Item = &ObservationKey> {
        self.iter().map(|(k, _)| k)
    }

    /// Iterates over observation values.
    pub fn values(&self) -> impl Iterator<Item = &VersionObservation> {
        self.iter().map(|(_, v)| v)
    }
}

impl<'a> IntoIterator for &'a Observations {
    type Item = (&'a ObservationKey, &'a VersionObservation);
    type IntoIter = ObservationsIter<'a>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

/// Interning pool for repeated `apiVersion`, `kind`, and `namespace` strings,
/// automatically pruning entries that are no longer referenced by any node.
#[derive(Debug)]
struct StringInterner {
    pool: HashSet<Arc<str>>,
    next_prune: usize,
}

impl Default for StringInterner {
    fn default() -> Self {
        Self {
            pool: HashSet::new(),
            next_prune: 128,
        }
    }
}

impl StringInterner {
    fn intern(&mut self, s: &str) -> Arc<str> {
        if s.is_empty() {
            return empty_str();
        }
        if let Some(existing) = self.pool.get(s) {
            return Arc::clone(existing);
        }
        if self.pool.len() >= self.next_prune {
            self.pool.retain(|entry| Arc::strong_count(entry) > 1);
            self.next_prune = self.pool.len().saturating_mul(2).max(128);
        }
        let arc: Arc<str> = Arc::from(s);
        self.pool.insert(Arc::clone(&arc));
        arc
    }
}

/// One node of the [`DependencyGraph`].
#[derive(Clone, Debug)]
pub struct GcNode {
    /// Object UID.
    pub uid: Arc<str>,
    /// `apiVersion` (interned; from the object or from the referencing ownerRef).
    pub api_version: Arc<str>,
    /// Kind (interned).
    pub kind: Arc<str>,
    /// Namespace (interned; `""` for cluster-scoped).
    pub namespace: Arc<str>,
    /// Name.
    pub name: String,
    /// Owner references as last observed (shared via `Arc` with
    /// [`VersionObservation::owners`] in the common single-observer case).
    pub owners: Arc<[OwnerReference]>,
    /// UIDs of nodes referencing this node as an owner.
    pub dependents: SmallUidSet,
    /// `false` for virtual (not yet observed) owner nodes.
    pub observed: bool,
    /// Per-observer snapshot, keyed by `(source_id, apiVersion)` of every
    /// observer (typed informer, metadata monitor, or direct caller `0`)
    /// currently observing this object. One observer losing sight of the UID
    /// (its own deletion event, relist diff, label filter removal, or a `404`
    /// for its version) only removes ITS entry; the node leaves the graph once
    /// no observer is left.
    ///
    /// [`Self::owners`] (and the deletion flags) are always DERIVED from
    /// the surviving observations (newest `resourceVersion` wins): a stale
    /// observation delivered late by one observer can never overwrite a
    /// newer one delivered by another, and withdrawing an observer restores
    /// exactly what the surviving observers observed.
    pub observations: Observations,
    /// `deletionTimestamp != nil`.
    pub being_deleted: bool,
    /// Being deleted with the `foregroundDeletion` finalizer.
    pub deleting_dependents: bool,
    /// Being deleted with the `orphan` finalizer.
    pub orphaning: bool,
}

impl Default for GcNode {
    fn default() -> Self {
        Self {
            uid: empty_str(),
            api_version: empty_str(),
            kind: empty_str(),
            namespace: empty_str(),
            name: String::new(),
            owners: empty_owners(),
            dependents: SmallUidSet::Empty,
            observed: false,
            observations: Observations::Empty,
            being_deleted: false,
            deleting_dependents: false,
            orphaning: false,
        }
    }
}

/// Unique observer key scoping one entry in [`GcNode::observations`].
///
/// Each registered typed informer (`watch_kind`) and each metadata monitor
/// receives a distinct monotonic `source_id >= 1` (`0` is reserved for direct
/// [`DependencyGraph::observe`] / [`GcState::observe_typed`] calls), so
/// overlapping informers watching the same `(apiVersion, kind)` (e.g. an
/// unfiltered informer plus a label-filtered informer) never withdraw each
/// other's observations.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObservationKey {
    /// Unique observer source ID (`0` for direct callers, `>= 1` for
    /// registered informers and metadata monitors).
    pub source_id: u64,
    /// Served `apiVersion` reported by this observer (interned).
    pub api_version: Arc<str>,
}

impl Default for ObservationKey {
    fn default() -> Self {
        Self {
            source_id: 0,
            api_version: empty_str(),
        }
    }
}

impl ObservationKey {
    /// Creates an observation key for `(source_id, api_version)`.
    #[must_use]
    pub fn new(source_id: u64, api_version: impl Into<Arc<str>>) -> Self {
        Self {
            source_id,
            api_version: api_version.into(),
        }
    }
}

/// What ONE served version last observed of an object.
#[derive(Clone, Debug, PartialEq)]
pub struct VersionObservation {
    /// Owner references as observed through this version.
    pub owners: Arc<[OwnerReference]>,
    /// `metadata.resourceVersion` of the observation.
    pub resource_version: String,
    /// `deletionTimestamp != nil`.
    pub being_deleted: bool,
    /// Being deleted with the `foregroundDeletion` finalizer.
    pub foreground: bool,
    /// Being deleted with the `orphan` finalizer.
    pub orphaning: bool,
}

impl Default for VersionObservation {
    fn default() -> Self {
        Self {
            owners: empty_owners(),
            resource_version: String::new(),
            being_deleted: false,
            foreground: false,
            orphaning: false,
        }
    }
}

impl VersionObservation {
    fn of(meta: &ObjectMeta) -> Self {
        let being_deleted = meta.deletion_timestamp.is_some();
        let owners = if meta.owner_references.is_empty() {
            empty_owners()
        } else {
            Arc::from(meta.owner_references.as_slice())
        };
        Self {
            owners,
            resource_version: meta.resource_version.clone(),
            being_deleted,
            foreground: being_deleted && has_finalizer(meta, FINALIZER_FOREGROUND),
            orphaning: being_deleted && has_finalizer(meta, FINALIZER_ORPHAN),
        }
    }
}

/// The node state derived from its per-version observations.
#[derive(Debug)]
pub(crate) struct Effective {
    /// Served version the node is addressed through (live reads / writes).
    pub(crate) api_version: Arc<str>,
    pub(crate) owners: Arc<[OwnerReference]>,
    pub(crate) being_deleted: bool,
    pub(crate) foreground: bool,
    pub(crate) orphaning: bool,
}

impl Default for Effective {
    fn default() -> Self {
        Self {
            api_version: empty_str(),
            owners: empty_owners(),
            being_deleted: false,
            foreground: false,
            orphaning: false,
        }
    }
}

/// Derives a node's effective state from its surviving observations.
///
/// * When every observation carries a numeric `resourceVersion`, only the
///   NEWEST ones (highest RV) count: an older observation delivered late by
///   another version never overrides them.
/// * Otherwise (RVs incomparable) — and among observations tied at the
///   newest RV — blocking protection is UNIONED: every reference any of
///   them carries is kept, and a reference blocks when any of them says it
///   blocks (fail closed: an owner is never released early).
///
/// The node keeps being addressed through `prefer` while it is among the
/// winners (otherwise through the first winner).
#[must_use]
pub(crate) fn effective_observation(observations: &Observations, prefer: &str) -> Effective {
    match observations {
        Observations::Empty => Effective::default(),
        Observations::One(k, o) => Effective {
            api_version: Arc::clone(&k.api_version),
            owners: Arc::clone(&o.owners),
            being_deleted: o.being_deleted,
            foreground: o.foreground,
            orphaning: o.orphaning,
        },
        Observations::Many(map) => {
            let rvs: Option<Vec<u64>> = map
                .values()
                .map(|o| o.resource_version.parse::<u64>().ok())
                .collect();
            let newest = rvs.and_then(|v| v.into_iter().max());
            let winners: Vec<(&ObservationKey, &VersionObservation)> = map
                .iter()
                .filter(|(_, o)| {
                    newest.is_none_or(|max| o.resource_version.parse::<u64>().ok() == Some(max))
                })
                .collect();
            let api_version = winners
                .iter()
                .find(|(k, _)| k.api_version.as_ref() == prefer)
                .or_else(|| winners.first())
                .map_or_else(empty_str, |(k, _)| Arc::clone(&k.api_version));
            if let [(_, only)] = winners.as_slice() {
                return Effective {
                    api_version,
                    owners: Arc::clone(&only.owners),
                    being_deleted: only.being_deleted,
                    foreground: only.foreground,
                    orphaning: only.orphaning,
                };
            }
            let mut owners: Vec<OwnerReference> = Vec::new();
            let mut being_deleted = false;
            let mut foreground = false;
            let mut orphaning = false;
            for (_, o) in &winners {
                being_deleted |= o.being_deleted;
                foreground |= o.foreground;
                orphaning |= o.orphaning;
                for r in o.owners.iter() {
                    match owners.iter_mut().find(|e| same_ref_ignoring_block(e, r)) {
                        Some(e) => {
                            if blocks(r) {
                                e.block_owner_deletion = Some(true);
                            }
                        }
                        None => owners.push(r.clone()),
                    }
                }
            }
            let owners = if owners.is_empty() {
                empty_owners()
            } else {
                Arc::from(owners)
            };
            Effective {
                api_version,
                owners,
                being_deleted,
                foreground,
                orphaning,
            }
        }
    }
}

/// `true` when BOTH resourceVersions are numeric and `incoming` is strictly
/// older than `existing` (opaque RVs are never ordered).
pub(crate) fn is_stale_rv(incoming: &str, existing: &str) -> bool {
    match (incoming.parse::<u64>(), existing.parse::<u64>()) {
        (Ok(i), Ok(e)) => i < e,
        _ => false,
    }
}

/// `true` when relist ABSENCE evidence at `list_rv` is too old to withdraw an
/// observation made at `existing`: `existing` is numeric and `list_rv` is
/// either numeric and strictly older, or empty / non-numeric (unordered
/// evidence never dominates a known numeric revision). An opaque / empty
/// `existing` can not be ordered and never makes the evidence stale.
pub(crate) fn absence_is_stale(list_rv: &str, existing: &str) -> bool {
    match (list_rv.parse::<u64>(), existing.parse::<u64>()) {
        (Ok(l), Ok(e)) => l < e,
        (Err(_), Ok(_)) => true,
        _ => false,
    }
}

/// Picks the newer of two non-empty `resourceVersion` strings when both are
/// numeric, otherwise prefers `b` if non-empty.
fn pick_newer_rv(a: &str, b: &str) -> String {
    match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(va), Ok(vb)) => {
            if vb >= va {
                b.to_owned()
            } else {
                a.to_owned()
            }
        }
        _ => {
            if !b.is_empty() {
                b.to_owned()
            } else {
                a.to_owned()
            }
        }
    }
}

/// Strict identity of a live read: the object answering a `GET` by
/// `name` (in `namespace`, `""` for cluster-scoped kinds) must carry a
/// non-empty UID and exactly that name and namespace.
fn identity_verified(meta: &ObjectMeta, name: &str, namespace: &str) -> bool {
    !meta.uid.is_empty() && meta.name == name && meta.namespace == namespace
}

fn has_finalizer(meta: &ObjectMeta, f: &str) -> bool {
    meta.finalizers.iter().any(|x| x == f)
}

fn deletion_starts_with(old: Option<&ObjectMeta>, new: &ObjectMeta, finalizer: &str) -> bool {
    if new.deletion_timestamp.is_none() || !has_finalizer(new, finalizer) {
        return false;
    }
    old.is_none_or(|o| o.deletion_timestamp.is_none() || !has_finalizer(o, finalizer))
}

fn blocks(r: &OwnerReference) -> bool {
    r.block_owner_deletion == Some(true)
}

/// Full normalized ownerReference identity: UID, API group, kind, name and
/// `blockOwnerDeletion`. Correcting any of them (same UID) is a reference
/// change that must re-wire (or unwire) the graph edge.
fn same_ref(a: &OwnerReference, b: &OwnerReference) -> bool {
    a.uid == b.uid
        && a.name == b.name
        && a.kind == b.kind
        && api_group(&a.api_version) == api_group(&b.api_version)
        && blocks(a) == blocks(b)
}

/// [`same_ref`] without `blockOwnerDeletion` (one reference as seen by
/// several observations).
fn same_ref_ignoring_block(a: &OwnerReference, b: &OwnerReference) -> bool {
    a.uid == b.uid
        && a.name == b.name
        && a.kind == b.kind
        && api_group(&a.api_version) == api_group(&b.api_version)
}

/// Exact `(apiVersion, kind, name, uid)` identity of an [`OwnerReference`] for
/// cleanup removal: never matches by `uid` alone, so a dangling alias sharing
/// a live owner's UID can never strip the solid reference.
fn same_owner_ref_entry(a: &OwnerReference, b: &OwnerReference) -> bool {
    a.api_version == b.api_version && a.kind == b.kind && a.name == b.name && a.uid == b.uid
}

/// API group of an `apiVersion` (`"apps/v1"` → `"apps"`, `"v1"` → `""`).
fn api_group(api_version: &str) -> &str {
    api_version.split_once('/').map_or("", |(g, _)| g)
}

/// `true` when `r` names the same object coordinates as `(api_version, kind, name)`
/// (same name, kind, and API group; the version may differ between served versions).
fn ref_matches_coords(r: &OwnerReference, api_version: &str, kind: &str, name: &str) -> bool {
    r.name == name && r.kind == kind && api_group(&r.api_version) == api_group(api_version)
}

/// `true` when `r` names the same object coordinates as `node` (same name,
/// kind, and API group; the version may differ between served versions).
fn ref_matches_node(r: &OwnerReference, node: &GcNode) -> bool {
    ref_matches_coords(r, &node.api_version, &node.kind, &node.name)
}

/// Coordinates key (`group|kind|namespace|name`) of an observed object.
fn coords_key(api_version: &str, kind: &str, namespace: &str, name: &str) -> String {
    format!("{}|{kind}|{namespace}|{name}", api_group(api_version))
}

/// Incremental owner/dependents graph keyed by UID.
#[derive(Debug, Default)]
pub struct DependencyGraph {
    nodes: HashMap<Arc<str>, GcNode>,
    /// OBSERVED node UIDs by [`coords_key`]: resolves "who does this
    /// observer currently see at these coordinates" without scanning the
    /// whole graph (UID-less deletions, same-coordinates UID replacement).
    by_coords: HashMap<String, SmallUidSet>,
    /// Interns repeated `apiVersion`, `kind`, and `namespace` strings across
    /// nodes and observations.
    interner: StringInterner,
    /// `OwnerRefInvalidNamespace` reports not yet emitted as Events
    /// ([`Self::take_invalid_namespace_refs`]).
    invalid_namespace: Vec<InvalidNamespaceRef>,
}

/// One upstream `reportInvalidNamespaceOwnerRef`
/// (pkg/controller/garbagecollector/graph_builder.go:505-535): a dependent
/// referencing an OBSERVED namespaced owner from another namespace (or from
/// cluster scope).
#[derive(Clone, Debug, PartialEq)]
pub struct InvalidNamespaceRef {
    /// The dependent (`Event.involvedObject`, no `resourceVersion`).
    pub involved: ObjectReference,
    /// `ownerRef [<apiVersion>/<kind>, namespace: <dependent ns>, name:
    /// <name>, uid: <uid>] does not exist in namespace "<dependent ns>"`.
    pub message: String,
}

impl InvalidNamespaceRef {
    /// Upstream builds the report from the dependent's FIRST owner reference
    /// with the invalid owner's UID; no such reference, no report.
    fn of(dep: &GcNode, owner_uid: &str) -> Option<Self> {
        let r = dep.owners.iter().find(|r| r.uid == owner_uid)?;
        // graph.go:36 `objectReference.String()`, with the dependent's
        // namespace (graph_builder.go:526-532).
        let message = format!(
            "ownerRef [{}/{}, namespace: {}, name: {}, uid: {}] does not exist in namespace {:?}",
            r.api_version, r.kind, dep.namespace, r.name, r.uid, dep.namespace
        );
        Some(Self {
            involved: ObjectReference {
                kind: dep.kind.to_string(),
                api_version: dep.api_version.to_string(),
                namespace: dep.namespace.to_string(),
                name: dep.name.clone(),
                uid: dep.uid.to_string(),
                ..ObjectReference::default()
            },
            message,
        })
    }
}

impl DependencyGraph {
    /// Empty graph.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of nodes (observed + virtual).
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Drains the pending `OwnerRefInvalidNamespace` reports.
    pub fn take_invalid_namespace_refs(&mut self) -> Vec<InvalidNamespaceRef> {
        core::mem::take(&mut self.invalid_namespace)
    }

    /// Clones the node for `uid`.
    #[must_use]
    pub fn node(&self, uid: &str) -> Option<GcNode> {
        self.nodes.get(uid).cloned()
    }

    /// Upstream `addDependentToOwners` (v1.37 `graph_builder.go`): wires
    /// `dep` under each owner, creating (and enqueuing) virtual owners.
    ///
    /// Scope / identity rules (upstream `operations.go` / `graph_builder.go`):
    /// * a namespaced owner that has been OBSERVED in a different namespace is
    ///   never wired (the reference is definitely invalid); the dependent is
    ///   enqueued so the collector verifies its remaining references;
    /// * an OBSERVED owner whose name / kind / API group disagree with the
    ///   reference (same UID, different coordinates) is never wired either:
    ///   the reference is unverified, so the dependent is enqueued and the
    ///   collector resolves it with a live `GET` by the reference's own
    ///   coordinates;
    /// * a virtual owner whose (guessed) namespace or coordinates differ from
    ///   the reference keeps the edge but the dependent is still enqueued for
    ///   verification.
    ///
    /// Attaching a dependent to a virtual owner ALWAYS enqueues that owner
    /// (TEST-GC-PROPAGATION-DST-SEED0). Upstream drops a deleted owner's node
    /// at once (graph_builder.go:557-560 `removeNode`, :861) so the next
    /// dependent re-creates it and enqueues it (:448-469); this graph keeps a
    /// virtual tombstone instead ([`Self::remove_node`]), so a dependent
    /// joining an existing virtual owner must enqueue it too, or a
    /// tombstone whose earlier dependents have all gone strands it
    /// (`attemptToDeleteItem`, garbagecollector.go:520-531, then proves the
    /// owner absent and the virtual delete event enqueues every dependent,
    /// graph_builder.go:861-869).
    fn add_dependent_to_owners(
        &mut self,
        dep: &GcNode,
        owners: &[OwnerReference],
        out: &mut Vec<GcKey>,
    ) {
        let mut verify = false;
        for owner in owners {
            let ouid: Arc<str> = Arc::from(owner.uid.as_str());
            match self.nodes.get_mut(owner.uid.as_str()) {
                Some(o) => {
                    let coords_match = ref_matches_node(owner, o);
                    let wrong_ns = !o.namespace.is_empty() && o.namespace != dep.namespace;
                    if o.observed && (wrong_ns || !coords_match) {
                        if wrong_ns {
                            // graph_builder.go:472-478: definitely wrong.
                            self.invalid_namespace
                                .extend(InvalidNamespaceRef::of(dep, &owner.uid));
                        }
                        verify = true;
                        continue;
                    }
                    if !o.observed && (o.namespace != dep.namespace || !coords_match) {
                        verify = true;
                    }
                    o.dependents.insert(Arc::clone(&dep.uid));
                    if !o.observed && o.uid != dep.uid {
                        out.push(GcKey::Delete(Arc::clone(&ouid)));
                    }
                }
                None => {
                    out.push(GcKey::Delete(Arc::clone(&ouid)));
                    let mut virt = GcNode {
                        uid: Arc::clone(&ouid),
                        api_version: self.interner.intern(&owner.api_version),
                        kind: self.interner.intern(&owner.kind),
                        namespace: Arc::clone(&dep.namespace),
                        name: owner.name.clone(),
                        ..GcNode::default()
                    };
                    virt.dependents.insert(Arc::clone(&dep.uid));
                    self.nodes.insert(ouid, virt);
                }
            }
        }
        if verify {
            out.push(GcKey::Delete(Arc::clone(&dep.uid)));
        }
    }

    /// Upstream `removeDependentFromOwners` (graph_builder.go:545-553). A
    /// virtual owner left without dependents is dropped; one that keeps
    /// other dependents is re-enqueued so the collector re-verifies it
    /// against the dependents still referencing it
    /// (TEST-GC-PROPAGATION-DST-SEED0): a virtual owner is never left
    /// holding dependents without a pending verification.
    fn remove_dependent_from_owners(
        &mut self,
        dep_uid: &str,
        owners: &[OwnerReference],
        out: &mut Vec<GcKey>,
    ) {
        for owner in owners {
            let (remove_virtual, requeue) = match self.nodes.get_mut(owner.uid.as_str()) {
                Some(n) => {
                    let had = n.dependents.remove(dep_uid);
                    let empty = n.dependents.is_empty();
                    (
                        !n.observed && empty,
                        had && !n.observed && !empty && n.uid.as_ref() != dep_uid,
                    )
                }
                None => (false, false),
            };
            if remove_virtual {
                self.nodes.remove(owner.uid.as_str());
            } else if requeue {
                out.push(GcKey::Delete(Arc::from(owner.uid.as_str())));
            }
        }
    }

    /// Upstream add/update event processing; returns work items to enqueue.
    ///
    /// `api_version` identifies the observer (the served version whose
    /// informer / monitor saw the object); see [`GcNode::observations`].
    ///
    /// An object without `metadata.uid` can not be placed in the graph and
    /// is ignored HERE; every ingestion path must treat it as an integrity
    /// failure and gate the collector (see [`GcState::observe_typed`]
    /// and the metadata monitors' UID-checked decoding).
    ///
    /// A STALE observation — one whose numeric `resourceVersion` is OLDER
    /// than the numeric `resourceVersion` this same observer
    /// (`api_version`) already delivered for the UID — is ignored: e.g. the
    /// startup queue seeding replays a lister snapshot taken at RV `10`
    /// after the inline informer handler already delivered RV `11`.
    ///
    /// One observer sees at most one object at given coordinates (API
    /// group, kind, namespace, name): observing `uid` there withdraws this
    /// observer's observation of every OTHER UID it still reported at
    /// those coordinates (dropping that node and its blocking edges once
    /// no version observes it), unless the incoming observation is OLDER
    /// than that other UID's — a stale replay, ignored.
    pub fn observe(
        &mut self,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
        api_version: &str,
        kind: &str,
    ) -> Vec<GcKey> {
        self.observe_from_source(0, meta, old, api_version, kind)
    }

    /// Source-scoped add/update event processing; returns work items to enqueue.
    pub(crate) fn observe_from_source(
        &mut self,
        source_id: u64,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
        api_version: &str,
        kind: &str,
    ) -> Vec<GcKey> {
        self.observe_checked_from_source(source_id, meta, old, api_version, kind)
            .1
    }

    /// Fast path for a `Modified` watch event whose GC-relevant metadata
    /// (`namespace`, `name`, `ownerReferences`, `deletionTimestamp`,
    /// `finalizers`) is unchanged and whose single observer is
    /// `(source_id, api_version)`: advances only `resource_version` in place
    /// without cloning `GcNode`, re-interning strings, or rewiring edges.
    /// Returns `false` if the full [`Self::observe_from_source`] path must run.
    pub(crate) fn touch_rv_if_sole_observer(
        &mut self,
        source_id: u64,
        api_version: &str,
        uid: &str,
        resource_version: &str,
    ) -> bool {
        let Some(node) = self.nodes.get_mut(uid) else {
            return false;
        };
        if !node.observed {
            return false;
        }
        let Observations::One(k, obs) = &mut node.observations else {
            return false;
        };
        if k.source_id != source_id || k.api_version.as_ref() != api_version {
            return false;
        }
        if is_stale_rv(resource_version, &obs.resource_version) {
            return false;
        }
        obs.resource_version.clear();
        obs.resource_version.push_str(resource_version);
        true
    }

    /// Withdraws `(source_id, api_version)`'s observation of any OTHER UID
    /// currently indexed at `meta`'s coordinates; returns `None` when `meta`
    /// is older than that existing observation (stale replay).
    fn evict_replaced_at(
        &mut self,
        source_id: u64,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
        out: &mut Vec<GcKey>,
    ) -> Option<String> {
        let key = coords_key(api_version, kind, &meta.namespace, &meta.name);
        let replaced: Vec<(Arc<str>, String)> = self
            .by_coords
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|o| o.as_ref() != meta.uid.as_str())
            .filter_map(|o| {
                self.nodes
                    .get(o.as_ref())
                    .and_then(|n| n.observations.get_by(source_id, api_version))
                    .map(|obs| (Arc::clone(o), obs.resource_version.clone()))
            })
            .collect();
        if replaced
            .iter()
            .any(|(_, rv)| is_stale_rv(&meta.resource_version, rv))
        {
            return None;
        }
        for (other, _) in replaced {
            let gone = ObjectMeta {
                uid: other.to_string(),
                namespace: meta.namespace.clone(),
                name: meta.name.clone(),
                ..ObjectMeta::default()
            };
            out.extend(self.observe_deleted_by_source(source_id, api_version, &gone));
        }
        Some(key)
    }

    /// Re-validates dependents attached while this owner was virtual (upstream
    /// "bad child -> good parent" sequence): drops edges whose dependent sits
    /// in another namespace or references this UID ONLY under different
    /// coordinates; keeps (and re-verifies) any dependent with at least one
    /// matching surviving reference.
    fn reconcile_virtual_dependents(
        &self,
        meta: &ObjectMeta,
        api_version: &str,
        kind: &str,
        dependents: &mut SmallUidSet,
        out: &mut Vec<GcKey>,
        reports: &mut Vec<InvalidNamespaceRef>,
    ) {
        let mut invalid = Vec::new();
        let mut verify = Vec::new();
        for d in dependents.iter() {
            let Some(dn) = self.nodes.get(d.as_ref()) else {
                continue;
            };
            let mut refs = dn.owners.iter().filter(|r| r.uid == meta.uid).peekable();
            let referenced = refs.peek().is_some();
            let (mut matching, mut mismatching) = (false, false);
            for r in refs {
                if ref_matches_coords(r, api_version, kind, &meta.name) {
                    matching = true;
                } else {
                    mismatching = true;
                }
            }
            if !meta.namespace.is_empty() && dn.namespace.as_ref() != meta.namespace.as_str() {
                // graph_builder.go:737-746 ("bad child -> good parent").
                reports.extend(InvalidNamespaceRef::of(dn, &meta.uid));
                invalid.push(Arc::clone(d));
            } else if referenced && !matching {
                invalid.push(Arc::clone(d));
            } else if mismatching {
                verify.push(Arc::clone(d));
            }
        }
        for d in invalid {
            dependents.remove(&d);
            out.push(GcKey::Delete(d));
        }
        out.extend(verify.into_iter().map(GcKey::Delete));
    }

    pub(crate) fn observe_checked_from_source(
        &mut self,
        source_id: u64,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
        api_version: &str,
        kind: &str,
    ) -> (bool, Vec<GcKey>) {
        let mut out = Vec::new();
        if meta.uid.is_empty() {
            return (false, out);
        }
        let uid: Arc<str> = Arc::from(meta.uid.as_str());
        if self
            .nodes
            .get(meta.uid.as_str())
            .filter(|p| p.observed)
            .and_then(|p| p.observations.get_by(source_id, api_version))
            .is_some_and(|existing| is_stale_rv(&meta.resource_version, &existing.resource_version))
        {
            return (false, out);
        }
        let Some(key) = self.evict_replaced_at(source_id, api_version, kind, meta, &mut out) else {
            return (false, out);
        };
        let api_version_arc = self.interner.intern(api_version);
        let kind_arc = self.interner.intern(kind);
        let namespace_arc = self.interner.intern(&meta.namespace);
        let obs_key = ObservationKey::new(source_id, api_version_arc);
        let prev = self.nodes.get(meta.uid.as_str()).cloned();
        let prev_owners = prev
            .as_ref()
            .map_or_else(empty_owners, |p| Arc::clone(&p.owners));
        let prev_observed = prev.as_ref().filter(|p| p.observed);
        let prev_was_orphaning = prev_observed.is_some_and(|p| p.orphaning);
        let prev_was_foreground = prev_observed.is_some_and(|p| p.deleting_dependents);
        // If `old` lacked a UID (e.g. UID repair on `Modified` after a
        // UID-less update), belonged to another UID, or this UID was never
        // previously observed, treat `meta` as having no prior transitioned
        // state so orphan / foreground work is always scheduled.
        let effective_old =
            old.filter(|o| !o.uid.is_empty() && o.uid == meta.uid && prev_observed.is_some());
        let mut observations = prev_observed
            .map(|p| p.observations.clone())
            .unwrap_or_default();
        observations.insert(obs_key, VersionObservation::of(meta));
        let prefer = prev_observed.map_or(api_version, |p| p.api_version.as_ref());
        let eff = effective_observation(&observations, prefer);
        let mut dependents = prev
            .as_ref()
            .map(|p| p.dependents.clone())
            .unwrap_or_default();
        if prev.as_ref().is_some_and(|p| !p.observed) {
            let mut reports = Vec::new();
            self.reconcile_virtual_dependents(
                meta,
                api_version,
                kind,
                &mut dependents,
                &mut out,
                &mut reports,
            );
            self.invalid_namespace.extend(reports);
        }
        let node = GcNode {
            uid: Arc::clone(&uid),
            api_version: eff.api_version,
            kind: kind_arc,
            namespace: namespace_arc,
            name: meta.name.clone(),
            owners: eff.owners,
            dependents,
            observed: true,
            observations,
            being_deleted: eff.being_deleted,
            deleting_dependents: prev.as_ref().is_some_and(|p| p.deleting_dependents)
                || eff.foreground,
            orphaning: eff.orphaning,
        };
        if let Some(p) = prev_observed {
            let old_key = coords_key(&p.api_version, &p.kind, &p.namespace, &p.name);
            if old_key != key {
                self.unindex(&old_key, &uid);
            }
        }
        self.by_coords
            .entry(key)
            .or_default()
            .insert(Arc::clone(&uid));
        self.nodes.insert(Arc::clone(&uid), node.clone());
        self.rewire(&node, &prev_owners, &mut out);
        // processTransitions.
        if deletion_starts_with(effective_old, meta, FINALIZER_ORPHAN)
            || (meta.deletion_timestamp.is_some()
                && has_finalizer(meta, FINALIZER_ORPHAN)
                && !prev_was_orphaning)
        {
            out.push(GcKey::Orphan(Arc::clone(&uid)));
        }
        if deletion_starts_with(effective_old, meta, FINALIZER_FOREGROUND)
            || (meta.deletion_timestamp.is_some()
                && has_finalizer(meta, FINALIZER_FOREGROUND)
                && !prev_was_foreground)
        {
            if let Some(n) = self.nodes.get_mut(meta.uid.as_str()) {
                n.deleting_dependents = true;
                out.extend(n.dependents.iter().map(|d| GcKey::Delete(Arc::clone(d))));
            }
            out.push(GcKey::Delete(Arc::clone(&uid)));
        }
        (true, out)
    }

    /// Re-wires `node`'s owner edges after its EFFECTIVE owner references
    /// changed from `prev_owners` to `node.owners` (upstream
    /// `referencesDiffs` + `addUnblockedOwnersToDeleteQueue`), diffing the
    /// FULL normalized identity ([`same_ref`]), not just the UID: a
    /// reference whose name / kind / group (or `blockOwnerDeletion`) is
    /// corrected under the same UID is removed and re-added, so the edge is
    /// re-evaluated. `node` must already be stored.
    ///
    /// Reverse edges are keyed by owner UID only, so unwiring a removed
    /// reference drops the edge for EVERY reference to that UID. Each
    /// surviving reference sharing a removed reference's UID (e.g. `v2`'s
    /// corrected owner name outliving `v1`'s retired wrong one, both
    /// blocking under opaque RVs) is therefore re-wired too: the effective
    /// owner set — not the raw reference diff — decides which edges exist.
    fn rewire(&mut self, node: &GcNode, prev_owners: &[OwnerReference], out: &mut Vec<GcKey>) {
        let removed: Vec<OwnerReference> = prev_owners
            .iter()
            .filter(|p| !node.owners.iter().any(|r| same_ref(p, r)))
            .cloned()
            .collect();
        let added: Vec<OwnerReference> = node
            .owners
            .iter()
            .filter(|r| {
                !prev_owners.iter().any(|p| same_ref(p, r))
                    || removed.iter().any(|p| p.uid == r.uid)
            })
            .cloned()
            .collect();
        for r in &removed {
            if blocks(r)
                && self
                    .nodes
                    .get(r.uid.as_str())
                    .is_some_and(|n| n.deleting_dependents)
            {
                out.push(GcKey::Delete(Arc::from(r.uid.as_str())));
            }
        }
        for r in node.owners.iter() {
            let unblocked = prev_owners
                .iter()
                .any(|p| p.uid == r.uid && blocks(p) && !blocks(r));
            if unblocked
                && self
                    .nodes
                    .get(r.uid.as_str())
                    .is_some_and(|n| n.deleting_dependents)
            {
                out.push(GcKey::Delete(Arc::from(r.uid.as_str())));
            }
        }
        // Unwire stale identities FIRST so a corrected reference to the same
        // UID is wired (or rejected) by the add below, never undone by it.
        self.remove_dependent_from_owners(&node.uid, &removed, out);
        self.add_dependent_to_owners(node, &added, out);
    }

    /// Drops `uid` from the coordinates index entry `key`.
    fn unindex(&mut self, key: &str, uid: &str) {
        if let Some(set) = self.by_coords.get_mut(key) {
            set.remove(uid);
            if set.is_empty() {
                self.by_coords.remove(key);
            }
        }
    }

    fn remove_node(&mut self, uid: &str) -> Vec<GcKey> {
        let Some(node) = self.nodes.remove(uid) else {
            return Vec::new();
        };
        if node.observed {
            let key = coords_key(&node.api_version, &node.kind, &node.namespace, &node.name);
            self.unindex(&key, uid);
        }
        let mut out: Vec<GcKey> = node
            .dependents
            .iter()
            .filter(|d| d.as_ref() != uid)
            .map(|d| GcKey::Delete(Arc::clone(d)))
            .collect();
        self.remove_dependent_from_owners(uid, &node.owners, &mut out);
        for owner in node.owners.iter() {
            if self
                .nodes
                .get(owner.uid.as_str())
                .is_some_and(|o| o.deleting_dependents)
            {
                out.push(GcKey::Delete(Arc::from(owner.uid.as_str())));
            }
        }
        if !node.dependents.is_empty() {
            // Keep a virtual tombstone so dependents can still be resolved,
            // and enqueue it: upstream removes the node outright
            // (graph_builder.go:861), so the tombstone must be verified
            // absent and dropped like any virtual owner
            // (garbagecollector.go:520-531), never outlive its verification
            // (TEST-GC-PROPAGATION-DST-SEED0).
            let mut tomb = node;
            tomb.observed = false;
            tomb.observations.clear();
            tomb.owners = empty_owners();
            tomb.being_deleted = false;
            tomb.deleting_dependents = false;
            tomb.orphaning = false;
            tomb.dependents.remove(uid);
            if !tomb.dependents.is_empty() {
                out.push(GcKey::Delete(Arc::clone(&tomb.uid)));
                self.nodes.insert(Arc::clone(&tomb.uid), tomb);
            }
        }
        out
    }

    /// Upstream delete event processing for an observed object, from EVERY
    /// observer at once.
    pub fn observe_deleted(&mut self, meta: &ObjectMeta) -> Vec<GcKey> {
        self.remove_node(meta.uid.as_str())
    }

    /// Delete event (or relist-diff / `404` disappearance) for `meta` as
    /// seen by the observer of `api_version` only.
    ///
    /// Only that observer's [`VersionObservation`] is dropped; while another
    /// served version still observes the UID the node stays in the graph,
    /// its owner edges are re-derived from the SURVIVING observations (a
    /// stale withdrawn observation never outlives its version), and the
    /// node is removed once its LAST observer lets go.
    ///
    /// When the withdrawal switches the version the node is addressed
    /// through, the node — and every foreground-deleting owner it
    /// references — is re-enqueued: a live read through the withdrawn
    /// version may already have answered `404` and ended its work item. A
    /// node being deleted with the `orphan` finalizer is re-enqueued as
    /// [`GcKey::Orphan`] as well, so its orphaning completes through the
    /// surviving version.
    pub fn observe_deleted_by(&mut self, api_version: &str, meta: &ObjectMeta) -> Vec<GcKey> {
        self.observe_deleted_by_source(0, api_version, meta)
    }

    /// Source-scoped deletion withdrawal for `(source_id, api_version)` only.
    pub(crate) fn observe_deleted_by_source(
        &mut self,
        source_id: u64,
        api_version: &str,
        meta: &ObjectMeta,
    ) -> Vec<GcKey> {
        let uid = meta.uid.as_str();
        let Some(n) = self.nodes.get_mut(uid) else {
            return Vec::new();
        };
        if n.observed {
            n.observations.remove_by(source_id, api_version);
            if !n.observations.is_empty() {
                let prev_owners = core::mem::replace(&mut n.owners, empty_owners());
                let prev_version = core::mem::replace(&mut n.api_version, empty_str());
                let eff = effective_observation(&n.observations, &prev_version);
                n.api_version = eff.api_version;
                n.owners = eff.owners;
                n.being_deleted = eff.being_deleted;
                n.deleting_dependents |= eff.foreground;
                n.orphaning = eff.orphaning;
                let node = n.clone();
                let mut out = Vec::new();
                self.rewire(&node, &prev_owners, &mut out);
                if node.api_version != prev_version {
                    out.push(GcKey::Delete(Arc::clone(&node.uid)));
                    if node.orphaning {
                        // The orphan worker may have ended its item on a
                        // `404` from the withdrawn version: retry it through
                        // the survivor, or the `orphan` finalizer sticks.
                        out.push(GcKey::Orphan(Arc::clone(&node.uid)));
                    }
                    for o in node.owners.iter() {
                        if self
                            .nodes
                            .get(o.uid.as_str())
                            .is_some_and(|on| on.deleting_dependents)
                        {
                            out.push(GcKey::Delete(Arc::from(o.uid.as_str())));
                        }
                    }
                }
                return out;
            }
        }
        self.remove_node(uid)
    }

    /// Delete event WITHOUT `metadata.uid` for the object at `namespace` /
    /// `name` of `kind`, as seen by the observer of `api_version`.
    ///
    /// The UID can not be read from the event, so it is resolved from the
    /// graph: EVERY observed node of `kind` (same API group) at those
    /// coordinates that `api_version` currently observes loses that
    /// observation (exactly like [`Self::observe_deleted_by`]). The
    /// observer reports nothing left at the coordinates, so no node it
    /// observed there may outlive the deletion (and keep blocking an owner
    /// forever).
    pub fn observe_deleted_at(
        &mut self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Vec<GcKey> {
        self.observe_deleted_at_source(0, api_version, kind, namespace, name)
    }

    /// Source-scoped UID-less deletion withdrawal by coordinates.
    pub(crate) fn observe_deleted_at_source(
        &mut self,
        source_id: u64,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Vec<GcKey> {
        let key = coords_key(api_version, kind, namespace, name);
        let uids: Vec<Arc<str>> = self
            .by_coords
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|u| {
                self.nodes.get(u.as_ref()).is_some_and(|n| {
                    n.observed && n.observations.contains_by(source_id, api_version)
                })
            })
            .cloned()
            .collect();
        let mut out = Vec::new();
        for uid in uids {
            let meta = ObjectMeta {
                uid: uid.to_string(),
                namespace: namespace.to_owned(),
                name: name.to_owned(),
                ..ObjectMeta::default()
            };
            out.extend(self.observe_deleted_by_source(source_id, api_version, &meta));
        }
        out
    }

    /// Delete event for `meta` at `(api_version, kind, namespace, name)` as
    /// seen by the observer of `api_version`.
    ///
    /// Withdraws `api_version`'s observation of `meta.uid` (when non-empty)
    /// AND also withdraws `api_version`'s observation of any non-stale
    /// predecessor UID still indexed at those coordinates (so `Deleted(B)`
    /// after a UID-less replacement never leaves prior blocking UID `A` alive
    /// at the same coordinates).
    pub fn observe_deleted_for(
        &mut self,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
    ) -> Vec<GcKey> {
        self.observe_deleted_for_source(0, api_version, kind, meta, None)
    }

    /// Source-scoped delete event processing for `(source_id, api_version, kind)`.
    ///
    /// When `live_at_coord` is `Some(cur)` (the source informer's live cache
    /// currently holds `cur` at these coordinates — e.g. a synthetic relist
    /// `Deleted(A)` preceding `Added(B)`):
    /// * if `cur.uid` is empty (a UID-less object currently sits at these
    ///   coordinates), fail closed and do not evict existing blockers;
    /// * otherwise, NEVER evict `cur.uid` even when resourceVersions are
    ///   opaque/incomparable — only withdraw `meta.uid` (if different from
    ///   `cur.uid`) and non-stale predecessors other than `cur.uid`.
    pub(crate) fn observe_deleted_for_source(
        &mut self,
        source_id: u64,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
        live_at_coord: Option<&ObjectMeta>,
    ) -> Vec<GcKey> {
        let mut out = Vec::new();
        let protected_uid = match live_at_coord {
            Some(cur) if cur.uid.is_empty() => return out,
            Some(cur) => Some(cur.uid.as_str()),
            None => None,
        };
        if !meta.uid.is_empty() && protected_uid != Some(meta.uid.as_str()) {
            out.extend(self.observe_deleted_by_source(source_id, api_version, meta));
        }
        let key = coords_key(api_version, kind, &meta.namespace, &meta.name);
        let predecessors: Vec<Arc<str>> = self
            .by_coords
            .get(&key)
            .into_iter()
            .flatten()
            .filter(|u| u.as_ref() != meta.uid.as_str() && protected_uid != Some(u.as_ref()))
            .filter(|u| {
                self.nodes
                    .get(u.as_ref())
                    .filter(|n| n.observed)
                    .and_then(|n| n.observations.get_by(source_id, api_version))
                    .is_some_and(|obs| !is_stale_rv(&meta.resource_version, &obs.resource_version))
            })
            .cloned()
            .collect();
        for uid in predecessors {
            let gone = ObjectMeta {
                uid: uid.to_string(),
                namespace: meta.namespace.clone(),
                name: meta.name.clone(),
                ..ObjectMeta::default()
            };
            out.extend(self.observe_deleted_by_source(source_id, api_version, &gone));
        }
        out
    }

    /// Returns the non-empty `resourceVersion` currently observed by
    /// `(source_id, api_version)` at `(api_version, kind, namespace, name)`, if any.
    fn observed_rv_at_source(
        &self,
        source_id: u64,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Option<String> {
        let key = coords_key(api_version, kind, namespace, name);
        let mut best: Option<String> = None;
        for uid in self.by_coords.get(&key).into_iter().flatten() {
            let Some(rv) = self
                .nodes
                .get(uid.as_ref())
                .filter(|n| n.observed)
                .and_then(|n| n.observations.get_by(source_id, api_version))
                .map(|o| o.resource_version.as_str())
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            best = Some(match best {
                None => rv.to_owned(),
                Some(prev) => pick_newer_rv(&prev, rv),
            });
        }
        best
    }

    /// Newest numeric `resourceVersion` observed by `(source_id, api_version)`
    /// for `uid` or at `(api_version, kind, namespace, name)` that relist
    /// ABSENCE evidence at `list_rv` fails to dominate ([`absence_is_stale`]),
    /// or `None` when `list_rv` is at least as new as every such observation.
    ///
    /// A relist omitting an object only proves it absent AT `list_rv`: a
    /// stale LIST (`15`) can never withdraw an observation made at a newer
    /// revision (`20`), neither by UID nor by coordinates.
    pub(crate) fn stale_absence_rv(
        &self,
        source_id: u64,
        api_version: &str,
        kind: &str,
        target: (&str, &str, &str),
        list_rv: &str,
    ) -> Option<u64> {
        let (uid, namespace, name) = target;
        let key = coords_key(api_version, kind, namespace, name);
        let by_uid = (!uid.is_empty()).then_some(uid);
        by_uid
            .into_iter()
            .chain(self.by_coords.get(&key).into_iter().flatten().map(|u| &**u))
            .filter_map(|u| {
                self.nodes
                    .get(u)
                    .filter(|n| n.observed)
                    .and_then(|n| n.observations.get_by(source_id, api_version))
            })
            .filter(|o| absence_is_stale(list_rv, &o.resource_version))
            .filter_map(|o| o.resource_version.parse::<u64>().ok())
            .max()
    }

    /// Distinct `(api_version, kind, namespace, name)` coordinates referenced
    /// by current dependents of virtual owner `uid` (falling back to the
    /// virtual node's stored coordinates if none).
    #[must_use]
    pub(crate) fn virtual_owner_coords(&self, uid: &str) -> Vec<(String, String, String, String)> {
        let Some(node) = self.nodes.get(uid) else {
            return Vec::new();
        };
        let mut set: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        for dep_uid in &node.dependents {
            let Some(dep) = self.nodes.get(dep_uid.as_ref()) else {
                continue;
            };
            for r in dep.owners.iter() {
                if r.uid == uid {
                    set.insert((
                        r.api_version.clone(),
                        r.kind.clone(),
                        dep.namespace.to_string(),
                        r.name.clone(),
                    ));
                }
            }
        }
        if set.is_empty() && !node.name.is_empty() {
            set.insert((
                node.api_version.to_string(),
                node.kind.to_string(),
                node.namespace.to_string(),
                node.name.clone(),
            ));
        }
        set.into_iter().collect()
    }

    /// Updates a still-virtual owner's stored coordinates once a live lookup
    /// confirms `uid` exists at `(api_version, kind, namespace, name)`, and
    /// returns work items for dependents whose reference to `uid` mismatches
    /// those real coordinates (without removing any dependent edge). Decide
    /// whether to retry under the same lock, as the informer can observe the
    /// owner or remove its last edge during the GET.
    pub(crate) fn confirm_virtual_owner(
        &mut self,
        uid: &str,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> (Vec<GcKey>, ReconcileAction) {
        if !self.nodes.contains_key(uid) {
            return (Vec::new(), ReconcileAction::Done);
        }
        let api_version_arc = self.interner.intern(api_version);
        let kind_arc = self.interner.intern(kind);
        let namespace_arc = self.interner.intern(namespace);
        let Some(node) = self.nodes.get_mut(uid) else {
            return (Vec::new(), ReconcileAction::Done);
        };
        // Upstream garbagecollector.go:369-374. A matching GET is not an
        // informer observation. The owner's entire lifetime can fit between
        // two lists, leaving no deletion event to wake its dependents.
        let action = if !node.observed && !node.dependents.is_empty() {
            ReconcileAction::Requeue
        } else {
            ReconcileAction::Done
        };
        if !node.observed {
            node.api_version = api_version_arc;
            node.kind = kind_arc;
            node.namespace = namespace_arc;
            name.clone_into(&mut node.name);
        }
        let dependents: Vec<Arc<str>> = node.dependents.iter().cloned().collect();
        let mut verify = Vec::new();
        for dep_uid in dependents {
            if dep_uid.as_ref() == uid {
                continue;
            }
            let Some(dep) = self.nodes.get(dep_uid.as_ref()) else {
                continue;
            };
            let cross_ns = !namespace.is_empty() && dep.namespace.as_ref() != namespace;
            let has_mismatch = dep
                .owners
                .iter()
                .filter(|r| r.uid == uid)
                .any(|r| cross_ns || !ref_matches_coords(r, api_version, kind, name));
            if has_mismatch {
                verify.push(GcKey::Delete(dep_uid));
            }
        }
        (verify, action)
    }

    /// Returns work items for dependents of `uid` that reference any
    /// coordinate in `absent` (without removing the virtual node or its edges).
    pub(crate) fn dependents_referencing_coords(
        &self,
        uid: &str,
        absent: &BTreeSet<(String, String, String, String)>,
    ) -> Vec<GcKey> {
        if absent.is_empty() {
            return Vec::new();
        }
        let Some(node) = self.nodes.get(uid) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for dep_uid in &node.dependents {
            if dep_uid.as_ref() == uid {
                continue;
            }
            let Some(dep) = self.nodes.get(dep_uid.as_ref()) else {
                continue;
            };
            let matches_absent = dep.owners.iter().any(|r| {
                r.uid == uid
                    && absent.contains(&(
                        r.api_version.clone(),
                        r.kind.clone(),
                        dep.namespace.to_string(),
                        r.name.clone(),
                    ))
            });
            if matches_absent {
                out.push(GcKey::Delete(Arc::clone(dep_uid)));
            }
        }
        out
    }
    /// Upstream *virtual* delete event: a live lookup proved `uid` absent
    /// (or recreated under a different UID). Returns one work item per
    /// dependent (never `uid` itself, so an absent self-referencing node can
    /// not re-enqueue itself forever); the caller enqueues each one
    /// independently so a transient failure on one dependent never loses the
    /// others.
    pub fn remove_virtual(&mut self, uid: &str) -> Vec<GcKey> {
        let Some(n) = self.nodes.get(uid) else {
            return Vec::new();
        };
        let observed = n.observed;
        let mut deps: Vec<GcKey> = n
            .dependents
            .iter()
            .filter(|d| d.as_ref() != uid)
            .map(|d| GcKey::Delete(Arc::clone(d)))
            .collect();
        if !observed {
            let owners = self
                .nodes
                .remove(uid)
                .map_or_else(empty_owners, |n| n.owners);
            self.remove_dependent_from_owners(uid, &owners, &mut deps);
        }
        deps
    }

    /// Dependents of `uid` whose reference to `uid` has `blockOwnerDeletion:
    /// true` (excluding `uid` itself, which would be a trivial self-cycle).
    #[must_use]
    pub fn blocking_dependents(&self, uid: &str) -> Vec<GcNode> {
        let Some(node) = self.nodes.get(uid) else {
            return Vec::new();
        };
        node.dependents
            .iter()
            .filter(|d| d.as_ref() != uid)
            .filter_map(|d| self.nodes.get(d.as_ref()))
            .filter(|d| {
                node.namespace.is_empty() || !node.observed || d.namespace == node.namespace
            })
            .filter(|d| d.owners.iter().any(|r| r.uid == uid && blocks(r)))
            .cloned()
            .collect()
    }

    /// `true` when processing `node` must break the ownership cycle through
    /// its dependent `dep` (upstream `attemptToDeleteItem` cycle breaking,
    /// tightened to TRUE cycles only): `dep` blocks `node` AND `node` is
    /// (transitively) a blocking dependent of `dep`, i.e. a directed blocking
    /// path `dep -> ... -> node` closes the loop. An acyclic chain
    /// `A -> B -> C` where `C` is merely being foreground-deleted is NOT a
    /// cycle, and `C`'s reference to `B` must be left untouched.
    #[must_use]
    pub fn is_true_cycle(&self, node: &str, dep: &str) -> bool {
        let dep_blocks_node = self
            .nodes
            .get(dep)
            .is_some_and(|d| d.owners.iter().any(|r| r.uid == node && blocks(r)));
        dep_blocks_node && self.blocking_path_exists(dep, node)
    }

    /// Work items for every VIRTUAL (not yet observed) owner whose
    /// reference names `kind` in `api_version`'s API group: once a monitor of
    /// that kind has synced, each one is either observed by now or provably
    /// absent, so the collector must verify it (and its dependents) again.
    #[must_use]
    pub fn virtual_owner_keys(&self, api_version: &str, kind: &str) -> Vec<GcKey> {
        let group = api_group(api_version);
        self.nodes
            .values()
            .filter(|n| {
                !n.observed
                    && ((n.kind.as_ref() == kind && api_group(&n.api_version) == group)
                        || self
                            .virtual_owner_coords(&n.uid)
                            .iter()
                            .any(|(av, k, _, _)| k == kind && api_group(av) == group))
            })
            .map(|n| GcKey::Delete(Arc::clone(&n.uid)))
            .collect()
    }

    /// Dependents of `uid` (cloned).
    #[must_use]
    pub fn dependents(&self, uid: &str) -> Vec<GcNode> {
        self.nodes.get(uid).map_or_else(Vec::new, |n| {
            n.dependents
                .iter()
                .filter_map(|d| self.nodes.get(d.as_ref()))
                .cloned()
                .collect()
        })
    }

    /// `true` if `target` is reachable from `from` along blocking
    /// owner → dependent edges (iterative DFS with a `visited` set, so it
    /// always terminates even on arbitrary cycles).
    #[must_use]
    pub fn blocking_path_exists(&self, from: &str, target: &str) -> bool {
        let mut visited: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = vec![from];
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            let Some(node) = self.nodes.get(cur) else {
                continue;
            };
            for dep in &node.dependents {
                let Some(dn) = self.nodes.get(dep.as_ref()) else {
                    continue;
                };
                if !dn.owners.iter().any(|r| r.uid == cur && blocks(r)) {
                    continue;
                }
                if dep.as_ref() == target {
                    return true;
                }
                stack.push(dep.as_ref());
            }
        }
        false
    }

    /// Detects every ownership cycle (including self-references) with an
    /// iterative three-colour DFS over owner edges; returns one UID path per
    /// cycle found.
    #[must_use]
    pub fn detect_cycles(&self) -> Vec<Vec<Arc<str>>> {
        #[derive(Copy, Clone, Eq, PartialEq)]
        enum Color {
            Grey,
            Black,
        }
        let mut color: HashMap<&str, Color> = HashMap::new();
        let mut cycles = Vec::new();
        let mut roots: Vec<&Arc<str>> = self.nodes.keys().collect();
        roots.sort();
        for root in roots {
            if color.contains_key(root.as_ref()) {
                continue;
            }
            // Stack of (node, next owner index); `path` mirrors grey nodes.
            let mut stack: Vec<(&str, usize)> = vec![(root.as_ref(), 0)];
            let mut path: Vec<&str> = vec![root.as_ref()];
            color.insert(root.as_ref(), Color::Grey);
            while let Some((cur, idx)) = stack.last_mut() {
                let owners: &[OwnerReference] = self.nodes.get(*cur).map_or(&[][..], |n| &n.owners);
                let Some(owner) = owners.get(*idx) else {
                    color.insert(*cur, Color::Black);
                    stack.pop();
                    path.pop();
                    continue;
                };
                *idx += 1;
                let next = owner.uid.as_str();
                let Some((key, _)) = self.nodes.get_key_value(next) else {
                    continue;
                };
                match color.get(next) {
                    Some(Color::Grey) => {
                        let start = path.iter().position(|p| *p == next).unwrap_or(0);
                        cycles.push(path.iter().skip(start).map(|p| Arc::from(*p)).collect());
                    }
                    Some(Color::Black) => {}
                    None => {
                        color.insert(key.as_ref(), Color::Grey);
                        stack.push((key.as_ref(), 0));
                        path.push(key.as_ref());
                    }
                }
            }
        }
        cycles
    }
}

/// Garbage-collector counters.
#[derive(Debug, Default)]
pub struct GcStats {
    /// Ownership cycles detected and broken.
    pub cycles_detected: AtomicU64,
    /// Deletions issued (any propagation policy).
    pub deletes_issued: AtomicU64,
    /// Dependents orphaned.
    pub orphaned: AtomicU64,
    /// GC finalizers removed (`orphan` / `foregroundDeletion`).
    pub finalizers_removed: AtomicU64,
    /// Preconditioned DELETEs rejected with `409 Conflict` (requeued and
    /// re-classified against fresh state).
    pub delete_conflicts: AtomicU64,
    /// Live reads that could not be used for a preconditioned write
    /// (e.g. an empty `resourceVersion`): the write was NOT dispatched and
    /// the item was requeued.
    pub unverifiable_reads: AtomicU64,
    /// GC-finalizer removals aborted (and requeued) because a monitor was
    /// (re)gated — e.g. a kind was registered — after the decision's
    /// blocker scan began.
    pub aborted_finalizations: AtomicU64,
    /// Typed-informer objects delivered without `metadata.uid` (each one
    /// gates the collector until replaced by a UID-bearing observation).
    pub integrity_violations: AtomicU64,
}

/// Callback enqueuing a work item onto the collector's active workqueue.
pub type GcEnqueue = Arc<dyn Fn(GcKey) + Send + Sync>;

type TypedCacheRelistContains = Arc<dyn Fn(&str, &str) -> bool + Send + Sync>;

struct TypedCacheSnapshotData {
    generation: u64,
    relist_generation: u64,
    last_relist_rv: String,
    last_write_was_relist: bool,
    last_relist_contains: TypedCacheRelistContains,
    items: Vec<ObjectMeta>,
}

impl TypedCacheSnapshotData {
    fn last_relist_contains(&self, namespace: &str, name: &str) -> bool {
        (self.last_relist_contains)(namespace, name)
    }
}

type TypedCacheSnapshot = Arc<dyn Fn() -> Option<TypedCacheSnapshotData> + Send + Sync>;
type TypedCacheGet = Arc<dyn Fn(&str, &str) -> Option<ObjectMeta> + Send + Sync>;
/// Cheap (no item copy) view of a typed informer store's write provenance.
#[derive(Clone, Debug, Default)]
struct TypedCacheGens {
    /// Store `generation()` (bumped on every write).
    generation: u64,
    /// Store `relist_generation()` (bumped on full relists only).
    relist_generation: u64,
    /// `resourceVersion` of the last full relist (`""` when it carried none).
    last_relist_rv: String,
    /// `true` while the store's LAST write was a full relist (so a coordinate
    /// absent from the live cache was omitted by THAT relist).
    last_write_was_relist: bool,
}

type TypedCacheGen = Arc<dyn Fn() -> TypedCacheGens + Send + Sync>;

#[derive(Clone)]
struct TypedCacheHandle {
    api_version: String,
    kind: String,
    snapshot: TypedCacheSnapshot,
    get: TypedCacheGet,
    generations: TypedCacheGen,
}

/// Coordinates key for one gated typed-informer object in [`GcState::typed_uidless`].
///
/// Scoped by `informer_id` (`0` for direct `observe_typed` / `reconcile_typed_relist`
/// calls, unique monotonic IDs `>= 1` for each registered typed informer) so multiple
/// scoped informers watching the same `(apiVersion, kind)` never overwrite or clear
/// each other's gates.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct TypedGateKey {
    informer_id: u64,
    api_version: String,
    kind: String,
    namespace: String,
    name: String,
}

impl TypedGateKey {
    fn new(informer_id: u64, api_version: &str, kind: &str, meta: &ObjectMeta) -> Self {
        Self {
            informer_id,
            api_version: api_version.to_owned(),
            kind: kind.to_owned(),
            namespace: meta.namespace.clone(),
            name: meta.name.clone(),
        }
    }
}

/// State tracked for one UID-less typed-informer coordinate in
/// [`GcState::typed_uidless`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct TypedGate {
    /// Newest numeric `resourceVersion` carried by a UID-less delivery (`None`
    /// when the UID-less delivery had an empty or opaque RV).
    pub(crate) gate_rv: Option<u64>,
    /// Non-empty `resourceVersion` already observed at these coordinates
    /// BEFORE the UID-less delivery arrived (from the graph or `old`). When
    /// `gate_rv` is `None`, replaying this exact (or older) RV can NEVER
    /// reopen the gate.
    pub(crate) pre_gate_rv: Option<String>,
    /// Typed informer store `generation()` at the time this gate was raised.
    pub(crate) raised_gen: Option<u64>,
    /// Typed informer store `relist_generation()` at the time this gate was
    /// raised (incremented ONLY on full relists, never on single-object watch
    /// events, so a stale watch `Deleted` never clears an absent gate).
    pub(crate) raised_relist_gen: Option<u64>,
}

/// Shared GC state handle (graph + counters).
#[derive(Clone, Default)]
pub struct GcState {
    /// Dependency graph.
    pub graph: Arc<Mutex<DependencyGraph>>,
    /// Counters.
    pub stats: Arc<GcStats>,
    /// Metadata monitors started but not yet through their first LIST; the
    /// collector defers all work until the graph covers every monitored kind
    /// (upstream `GraphBuilder.IsSynced`).
    pending_monitors: Arc<AtomicUsize>,
    /// Bumped (synchronously, before the gate is observable as raised)
    /// every time a monitor gate is raised: a kind registration or a
    /// monitor falling out of sync. A GC-finalizer removal decided under an
    /// older epoch is aborted ([`Self::stable_since`]).
    sync_epoch: Arc<AtomicU64>,
    /// Serializes every gate RAISE ([`Self::monitor_started`], run
    /// synchronously inside [`ResourceRegistry::register`]) with the
    /// dispatch of every GC-finalizer PATCH ([`Self::dispatch_if_stable`])
    /// and virtual-owner removal ([`Self::remove_virtual_if_stable`]):
    /// a finalizer removal or virtual-owner removal is either linearized
    /// strictly before a registration's gate is raised, or it observes the
    /// raised gate and is aborted — never in between.
    ///
    /// Strict lock ordering across [`GcState`] mutexes:
    /// `typed_uidless` -> `gate` -> `graph`.
    /// Never acquire `typed_uidless` while holding `gate` or `graph`, and
    /// never acquire `gate` while holding `graph`.
    gate: Arc<Mutex<()>>,
    /// Typed-informer objects last delivered WITHOUT `metadata.uid`, keyed by
    /// `(informer_id, apiVersion, kind, namespace, name)`. While any is present
    /// the collector is gated exactly like an unsynced monitor; see
    /// [`typed_gate_clears`] and [`Self::reconcile_typed_gates`].
    typed_uidless: Arc<Mutex<BTreeMap<TypedGateKey, TypedGate>>>,
    /// Registered typed informer cache handles keyed by unique `informer_id`
    /// (`>= 1`), used to reconcile `typed_uidless` after a clean full relist or
    /// live deletion without cross-talk between scoped informers of the same kind.
    typed_caches: Arc<Mutex<BTreeMap<u64, TypedCacheHandle>>>,
    /// Per registered typed informer: the newest `relist_generation` whose
    /// committed snapshot was already ingested into the graph ahead of that
    /// relist's withdrawals (see [`Self::ingest_relist_snapshot_once`]).
    /// Leaf lock: never held while acquiring another [`GcState`] mutex.
    relist_ingested: Arc<Mutex<BTreeMap<u64, u64>>>,
    /// Monotonic generator for observer source IDs (`1, 2, ...`, shared across
    /// registered typed informers and metadata monitors; `0` is reserved for
    /// direct `DependencyGraph::observe` / `observe_typed` /
    /// `reconcile_typed_relist` callers).
    next_source_id: Arc<AtomicU64>,
    /// Test seam: the next finalizer dispatch parks on this before its
    /// final gate check (see [`Self::pause_next_finalize_dispatch`]).
    dispatch_pause: Arc<Mutex<Option<Arc<tokio::sync::Notify>>>>,
    paused_dispatches: Arc<AtomicUsize>,
    enqueue: Arc<OnceLock<GcEnqueue>>,
}

impl core::fmt::Debug for GcState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GcState")
            .field("stats", &self.stats)
            .field(
                "pending_monitors",
                &self.pending_monitors.load(Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

impl GcState {
    pub(crate) fn with_graph<R>(&self, f: impl FnOnce(&mut DependencyGraph) -> R) -> R {
        f(&mut self.graph.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Runs cycle detection over the current graph and returns the cycles.
    #[must_use]
    pub fn detect_cycles(&self) -> Vec<Vec<Arc<str>>> {
        self.with_graph(|g| g.detect_cycles())
    }

    /// `true` once every started metadata monitor completed its first LIST.
    #[must_use]
    pub fn monitors_synced(&self) -> bool {
        self.pending_monitors.load(Ordering::SeqCst) == 0
    }

    /// Current gate epoch (see [`Self::stable_since`]). Read it BEFORE
    /// checking [`Self::monitors_synced`] and before any blocker scan.
    #[must_use]
    pub fn sync_epoch(&self) -> u64 {
        self.sync_epoch.load(Ordering::SeqCst)
    }

    /// `true` when every monitor is synced AND no gate has been raised since
    /// `epoch` was read: a decision made from the graph after reading
    /// `epoch` still covers every registered kind.
    #[must_use]
    pub fn stable_since(&self, epoch: u64) -> bool {
        self.monitors_synced() && self.sync_epoch() == epoch
    }

    /// Allocates a unique monotonic observer source ID (`>= 1`) for a typed
    /// informer or metadata monitor.
    pub(crate) fn next_source_id(&self) -> u64 {
        self.next_source_id
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1)
    }

    /// Removes virtual owner `uid` ONLY IF no monitor gate has been raised
    /// since `epoch` AND every coordinate still referenced by `uid`'s
    /// dependents is in `checked`.
    ///
    /// Acquires `self.gate` BEFORE `self.graph` (strict lock order:
    /// `typed_uidless -> gate -> graph`), linearizing virtual-owner removal
    /// with every gate raise ([`Self::monitor_started`]) so a registration
    /// racing virtual resolution can never lose the virtual node or its
    /// blocking edges.
    pub fn remove_virtual_if_stable(
        &self,
        epoch: u64,
        uid: &str,
        checked: &BTreeSet<(String, String, String, String)>,
    ) -> Option<Vec<GcKey>> {
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.with_graph(|g| {
            let Some(n) = g.nodes.get(uid) else {
                return Some(Vec::new());
            };
            if n.observed {
                return Some(Vec::new());
            }
            if !self.stable_since(epoch)
                || g.virtual_owner_coords(uid)
                    .iter()
                    .any(|c| !checked.contains(c))
            {
                return None;
            }
            Some(g.remove_virtual(uid))
        })
    }

    /// Raises one monitor gate (and bumps the epoch, both before returning)
    /// under the dispatch gate lock (see [`Self::dispatch_if_stable`]).
    pub(crate) fn monitor_started(&self) {
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.pending_monitors.fetch_add(1, Ordering::SeqCst);
        self.sync_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Bumps the sync epoch under the dispatch gate lock without altering
    /// `pending_monitors` (e.g. when discovery removes a resource).
    pub(crate) fn bump_sync_epoch(&self) {
        let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        self.sync_epoch.fetch_add(1, Ordering::SeqCst);
    }

    /// Drives `dispatch` (a GC write) only while no gate has been raised since
    /// `epoch` AND `extra_ok()` remains `true`; returns `None` (dropping
    /// `dispatch`) as soon as either check fails.
    pub(crate) async fn dispatch_if_stable_with<F: Future>(
        &self,
        epoch: u64,
        mut extra_ok: impl FnMut() -> bool,
        dispatch: F,
    ) -> Option<F::Output> {
        let mut dispatch = core::pin::pin!(dispatch);
        core::future::poll_fn(move |cx| {
            let _gate = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
            if !self.stable_since(epoch) || !extra_ok() {
                return Poll::Ready(None);
            }
            dispatch.as_mut().poll(cx).map(Some)
        })
        .await
    }

    /// Drives `dispatch` (a GC-finalizer PATCH) only while no gate has been
    /// raised since `epoch`; returns `None` (dropping `dispatch`) as soon as
    /// one has.
    ///
    /// EVERY poll of `dispatch` runs under the lock every gate raise takes,
    /// right after a fresh [`Self::stable_since`] check. The transport may
    /// return `Pending` BEFORE handing the request over (e.g. while loading
    /// TLS credentials), so no poll can be trusted to be "the" sending one:
    /// a registration racing the dispatch is linearized either strictly
    /// before some poll (that poll aborts and drops the future, so a PATCH
    /// not yet transmitted never is) or strictly after the poll that
    /// completed it (decided on a graph covering every kind registered at
    /// the time). If the request had already been transmitted when the
    /// abort happens, dropping the response future only costs a harmless
    /// requeue: the caller re-decides against the complete graph.
    #[cfg(test)]
    pub(crate) async fn dispatch_if_stable<F: Future>(
        &self,
        epoch: u64,
        dispatch: F,
    ) -> Option<F::Output> {
        self.dispatch_if_stable_with(epoch, || true, dispatch).await
    }

    /// Applies one typed-informer event for `api_version` `kind` to the
    /// graph and the typed-integrity gate, in the only safe order (the
    /// whole step runs under the gate-set lock, so concurrent deliveries —
    /// e.g. startup queue seeding racing the inline handler — are
    /// linearized):
    ///
    /// * a UID-less add / update RAISES the gate, recording its
    ///   `resourceVersion` (the graph can not place it, so it is left
    ///   untouched — a previously observed UID keeps blocking);
    /// * a UID-bearing add / update OLDER than the raised gate's
    ///   `resourceVersion` (a stale replay, e.g. a startup seed snapshot at
    ///   RV `10` after a UID-less update at RV `11`) is ignored entirely:
    ///   the graph keeps what it had and the gate stays SHUT
    ///   ([`typed_gate_clears`]);
    /// * every other event is applied to the graph FIRST (inserting a
    ///   repaired object and its blocking edges — evicting any OTHER UID
    ///   this observer still reported at the same coordinates — or
    ///   withdrawing a deleted one), and only once the graph reflects it
    ///   may the gate be lowered: a foreground worker that sees the gate
    ///   open always sees the repaired blocker;
    /// * a UID-less deletion is resolved by coordinates
    ///   ([`DependencyGraph::observe_deleted_at`]), so the node previously
    ///   observed at `namespace` / `name` never lingers as a phantom
    ///   blocker.
    pub fn observe_typed(
        &self,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
        deleted: bool,
    ) -> Vec<GcKey> {
        self.observe_typed_from(0, api_version, kind, meta, old, deleted)
    }

    fn observe_typed_from(
        &self,
        informer_id: u64,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
        deleted: bool,
    ) -> Vec<GcKey> {
        let key = TypedGateKey::new(informer_id, api_version, kind, meta);
        let cache_handle = self.typed_cache_handle(informer_id);
        let mut gates = self
            .typed_uidless
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !deleted && meta.uid.is_empty() {
            // Generations FIRST, live lookup second, both under
            // `typed_uidless`: a stale replay (startup queue seeding /
            // resync) of a UID-less object skips raising a gate ONLY on
            // fresh superseding evidence for `meta`'s own revision
            // ([`typed_gate_clears`] against a candidate gate built from
            // `meta`): a UID-bearing live object at a superseding RV, or a
            // full relist at a superseding RV that omitted the coordinate.
            // Mere absence (e.g. a stale watch `Deleted` at RV `10` removing
            // a UID-less RV `20`) or a stale UID-bearing replacement always
            // raises. A gate raised here carries a `raised_relist_gen` older
            // than any later relist dropping the object, so reconciliation
            // can clear it.
            let gens = cache_handle.as_ref().map(|h| (h.generations)());
            if cache_handle
                .as_ref()
                .is_some_and(|h| uidless_replay_superseded(h, meta))
            {
                return Vec::new();
            }
            let pre_gate_rv = self.pre_gate_rv_for(informer_id, api_version, kind, meta, old);
            self.raise_typed_gate(
                &mut gates,
                key,
                &meta.resource_version,
                pre_gate_rv,
                gens.as_ref().map(|g| g.generation),
                gens.as_ref().map(|g| g.relist_generation),
            );
            return Vec::new();
        }
        // The FIRST UID-bearing typed callback (`Added`, `Modified` or
        // `Deleted`) of a new clean relist ingests that relist's whole
        // committed snapshot under ONE graph lock before this callback may
        // rewire or withdraw anything: a blocker transfer (`dep-a` stops
        // blocking, `dep-b` starts) delivered as `Modified(dep-a)` before
        // `Modified(dep-b)` never exposes a 0-blocker owner.
        let mut out = Vec::new();
        if let Some(handle) = cache_handle.as_ref() {
            let gens = (handle.generations)();
            if gens.last_write_was_relist {
                self.ingest_relist_snapshot_once(
                    &mut gates,
                    informer_id,
                    handle,
                    gens.relist_generation,
                    &mut out,
                );
            }
        }
        let was_gated = gates.contains_key(&key);
        if deleted {
            out.extend(self.observe_typed_deleted_from(
                &mut gates,
                cache_handle.as_ref(),
                &key,
                meta,
                was_gated,
            ));
            return out;
        }

        // Never let a stale replay (e.g. startup queue seeding or resync) of
        // an old UID `A` overwrite or evict a replacement UID `B` already
        // present at `(namespace, name)` in this informer's live cache (even
        // when resourceVersions are opaque/incomparable).
        if let Some(cur) = cache_handle
            .as_ref()
            .and_then(|h| (h.get)(&meta.namespace, &meta.name))
        {
            if !cur.uid.is_empty() && cur.uid != meta.uid {
                return out;
            }
        }

        if gates
            .get(&key)
            .is_some_and(|gate| !typed_gate_clears(gate, &meta.resource_version))
        {
            return out;
        }
        // When a coordinate was gated under `typed_uidless`, ignore `old` so
        // UID repair on `Modified` always triggers orphan / foreground work.
        let effective_old = if was_gated { None } else { old };
        let (accepted, mut keys) = self.with_graph(|g| {
            g.observe_checked_from_source(informer_id, meta, effective_old, api_version, kind)
        });
        if accepted && was_gated {
            // Always scan this informer's full cache snapshot BEFORE removing
            // any gate (never guard with `gates.len() == 1`), so any newly
            // relisted UID-less or clean blocking item whose delta has not
            // yet been delivered is recorded/ingested before `key` is dropped.
            let mut still_uidless_here = false;
            if let Some(handle) = cache_handle.as_ref() {
                if let Some(snap) = (handle.snapshot)() {
                    let any_uidless = self.record_uidless_in_snapshot(
                        &mut gates,
                        informer_id,
                        handle,
                        snap.generation,
                        snap.relist_generation,
                        &snap.items,
                    );
                    still_uidless_here = snap.items.iter().any(|item| {
                        item.uid.is_empty()
                            && item.namespace == meta.namespace
                            && item.name == meta.name
                    });
                    if !any_uidless {
                        self.ingest_ungated_snapshot_items(
                            &gates,
                            informer_id,
                            handle,
                            &snap.items,
                            &mut keys,
                        );
                    }
                }
            }
            if !still_uidless_here
                && gates
                    .get(&key)
                    .is_some_and(|gate| typed_gate_clears(gate, &meta.resource_version))
                && gates.remove(&key).is_some()
                && gates.is_empty()
            {
                self.monitor_synced();
            }
        }
        out.extend(keys);
        out
    }

    fn observe_typed_deleted_from(
        &self,
        gates: &mut BTreeMap<TypedGateKey, TypedGate>,
        cache_handle: Option<&TypedCacheHandle>,
        key: &TypedGateKey,
        meta: &ObjectMeta,
        was_gated: bool,
    ) -> Vec<GcKey> {
        let informer_id = key.informer_id;
        let api_version = key.api_version.as_str();
        let kind = key.kind.as_str();
        if !was_gated {
            return self.observe_typed_deleted_ungated(gates, cache_handle, key, meta);
        }

        // Gated `deleted == true` path: take one atomic snapshot of this
        // informer's cache (if registered and synced) so RV gate checks,
        // UID-less scanning, deletion, and clean-item ingestion all observe
        // the exact same store state.
        let snap = cache_handle.and_then(|h| (h.snapshot)());
        let fallback_live = if snap.is_none() {
            cache_handle.and_then(|h| (h.get)(&meta.namespace, &meta.name))
        } else {
            None
        };
        let live_at_coord: Option<&ObjectMeta> = match &snap {
            Some(s) => s
                .items
                .iter()
                .find(|m| m.namespace == meta.namespace && m.name == meta.name),
            None => fallback_live.as_ref(),
        };

        // `Deleted` must NEVER bypass `typed_gate_clears`:
        // - if the informer cache currently holds a replacement object at this
        //   coordinate, it MUST carry a non-empty UID AND pass `typed_gate_clears`;
        // - if the coordinate is absent after a full relist (`last_write_was_relist`),
        //   this is a synthetic relist delete carrying `old_object` — NEVER check
        //   `old_object.resource_version`! Instead require the relist itself to
        //   pass `typed_gate_snapshot_eligible` (newer `relist_generation`,
        //   `typed_gate_clears(gate, &last_relist_rv)`, and absent from that relist);
        // - if the coordinate is absent after a real watch `DELETED` (or direct
        //   `informer_id == 0`), the deleted event's RV MUST pass `typed_gate_clears`.
        let is_relist_absent_delete =
            live_at_coord.is_none() && snap.as_ref().is_some_and(|s| s.last_write_was_relist);
        let clears_gate = gates.get(key).is_some_and(|gate| match live_at_coord {
            Some(cur) => !cur.uid.is_empty() && typed_gate_clears(gate, &cur.resource_version),
            None => match &snap {
                Some(s) if s.last_write_was_relist => {
                    typed_gate_snapshot_eligible(gate, s, &key.namespace, &key.name, None)
                        && !self.relist_absence_stale_at(informer_id, key, &meta.uid, s)
                }
                _ => typed_gate_clears(gate, &meta.resource_version),
            },
        });
        if !clears_gate {
            if let (Some(handle), Some(s)) = (cache_handle, &snap) {
                self.record_uidless_in_snapshot(
                    gates,
                    informer_id,
                    handle,
                    s.generation,
                    s.relist_generation,
                    &s.items,
                );
            }
            return Vec::new();
        }

        // Ingest any live replacement `B` FIRST under the same graph lock
        // before withdrawing `A`, guaranteeing zero blocker gap. If live
        // replacement ingestion is rejected as stale, preserve `A` and keep
        // the gate shut. For a relist-originated absent delete, use `list_rv`
        // as the delete evidence RV rather than `old_object.resource_version`.
        let relist_delete_meta = if is_relist_absent_delete {
            snap.as_ref().map(|s| {
                let mut m = meta.clone();
                m.resource_version.clone_from(&s.last_relist_rv);
                m
            })
        } else {
            None
        };
        let delete_meta = relist_delete_meta.as_ref().unwrap_or(meta);
        let (accepted_live, mut keys) = self.with_graph(|g| {
            let mut keys = Vec::new();
            let mut accepted_live = true;
            if let Some(cur) = live_at_coord {
                if !cur.uid.is_empty() {
                    let (accepted, k) =
                        g.observe_checked_from_source(informer_id, cur, None, api_version, kind);
                    keys.extend(k);
                    accepted_live = accepted;
                }
            }
            if accepted_live {
                keys.extend(g.observe_deleted_for_source(
                    informer_id,
                    api_version,
                    kind,
                    delete_meta,
                    live_at_coord,
                ));
            }
            (accepted_live, keys)
        });

        // Always scan this informer's full cache snapshot BEFORE removing `key`
        // (never guard with `gates.len() == 1`).
        let allow_remove = accepted_live;
        if let (Some(handle), Some(s)) = (cache_handle, &snap) {
            let any_uidless = self.record_uidless_in_snapshot(
                gates,
                informer_id,
                handle,
                s.generation,
                s.relist_generation,
                &s.items,
            );
            if !any_uidless {
                self.ingest_ungated_snapshot_items(gates, informer_id, handle, &s.items, &mut keys);
            }
        }
        if allow_remove && gates.remove(key).is_some() && gates.is_empty() {
            self.monitor_synced();
        }
        keys
    }

    /// Ungated `Deleted` for `key`.
    ///
    /// Fast O(1) lookup of this informer's live cache: never let a synthetic
    /// relist `Deleted(A)` evict replacement `B` already present in the
    /// informer cache (even with opaque RVs), AND ingest replacement `B` FIRST
    /// under the same graph lock before removing `A` so there is zero blocker
    /// gap even if `Added(B)` is paused. If replacement ingestion is rejected
    /// as stale (e.g. `B@10` against newer cached blocker `A@20`), preserve
    /// `A` and do NOT withdraw it.
    ///
    /// When the coordinate is ABSENT and the store's last write was a full
    /// relist (a synthetic relist `Deleted`, whose payload is the OLD object
    /// and therefore proves nothing about absence):
    ///
    /// 1. the committed relist snapshot is ingested into the graph FIRST
    ///    (once per relist generation), so every blocker that relist
    ///    installed — even under a different name whose `Added` delta has not
    ///    been delivered yet — is wired before anything is withdrawn;
    /// 2. the absence evidence is the relist's `list_rv`, never the payload
    ///    RV: when `list_rv` does not dominate the newest observation of the
    ///    UID / coordinate ([`absence_is_stale`], e.g. a stale LIST at `15`
    ///    omitting `A@20`), `A` is NOT withdrawn. Instead the coordinate is
    ///    gated at that observation's revision, so the collector stays fail
    ///    closed until a relist at `list_rv >= 20` (or a newer observation at
    ///    the coordinate) settles it through [`Self::reconcile_typed_gates`].
    fn observe_typed_deleted_ungated(
        &self,
        gates: &mut BTreeMap<TypedGateKey, TypedGate>,
        cache_handle: Option<&TypedCacheHandle>,
        key: &TypedGateKey,
        meta: &ObjectMeta,
    ) -> Vec<GcKey> {
        let informer_id = key.informer_id;
        let api_version = key.api_version.as_str();
        let kind = key.kind.as_str();
        let live_at_coord = cache_handle.and_then(|h| (h.get)(&meta.namespace, &meta.name));
        let mut keys = Vec::new();
        let relist = match (cache_handle, &live_at_coord) {
            (Some(h), None) => {
                Some((h, (h.generations)())).filter(|(_, g)| g.last_write_was_relist)
            }
            _ => None,
        };
        let mut relist_delete_meta = None;
        if let Some((handle, gens)) = relist {
            self.ingest_relist_snapshot_once(
                gates,
                informer_id,
                handle,
                gens.relist_generation,
                &mut keys,
            );
            let stale = self.with_graph(|g| {
                g.stale_absence_rv(
                    informer_id,
                    api_version,
                    kind,
                    (&meta.uid, &meta.namespace, &meta.name),
                    &gens.last_relist_rv,
                )
            });
            if let Some(existing) = stale {
                let existing = existing.to_string();
                self.raise_typed_gate(
                    gates,
                    key.clone(),
                    &existing,
                    Some(existing.clone()),
                    Some(gens.generation),
                    Some(gens.relist_generation),
                );
                return keys;
            }
            let mut m = meta.clone();
            m.resource_version.clone_from(&gens.last_relist_rv);
            relist_delete_meta = Some(m);
        }
        let delete_meta = relist_delete_meta.as_ref().unwrap_or(meta);
        let withdrawn = self.with_graph(|g| {
            let mut out = Vec::new();
            let mut accepted_live = true;
            if let Some(cur) = live_at_coord.as_ref() {
                if !cur.uid.is_empty() && cur.uid != meta.uid {
                    let (accepted, k) =
                        g.observe_checked_from_source(informer_id, cur, None, api_version, kind);
                    out.extend(k);
                    accepted_live = accepted;
                }
            }
            if accepted_live {
                out.extend(g.observe_deleted_for_source(
                    informer_id,
                    api_version,
                    kind,
                    delete_meta,
                    live_at_coord.as_ref(),
                ));
            }
            out
        });
        keys.extend(withdrawn);
        keys
    }

    /// Ingests every UID-bearing, non-gated item of informer `informer_id`'s
    /// committed relist snapshot into the graph — at most once per
    /// `relist_generation`, and only while that relist is still the store's
    /// last write — so a relist's withdrawals (or a `Modified` dropping an
    /// old blocking edge) never run ahead of the blockers it installed.
    ///
    /// Every UID-less item of that snapshot has its `typed_uidless` gate
    /// raised BEFORE any edge is applied (caller holds `typed_uidless`; lock
    /// order `typed_uidless -> graph`), so a relist that both drops an old
    /// blocker and adds a UID-less one never exposes a 0-blocker owner.
    fn ingest_relist_snapshot_once(
        &self,
        gates: &mut BTreeMap<TypedGateKey, TypedGate>,
        informer_id: u64,
        handle: &TypedCacheHandle,
        relist_generation: u64,
        keys: &mut Vec<GcKey>,
    ) {
        let done = self
            .relist_ingested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&informer_id)
            .is_some_and(|g| *g >= relist_generation);
        if done {
            return;
        }
        let Some(snap) = (handle.snapshot)() else {
            return;
        };
        if !snap.last_write_was_relist || snap.relist_generation != relist_generation {
            return;
        }
        self.record_uidless_in_snapshot(
            gates,
            informer_id,
            handle,
            snap.generation,
            snap.relist_generation,
            &snap.items,
        );
        self.ingest_ungated_snapshot_items(gates, informer_id, handle, &snap.items, keys);
        self.relist_ingested
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(informer_id, relist_generation);
    }

    fn ingest_ungated_snapshot_items(
        &self,
        gates: &BTreeMap<TypedGateKey, TypedGate>,
        informer_id: u64,
        handle: &TypedCacheHandle,
        items: &[ObjectMeta],
        keys: &mut Vec<GcKey>,
    ) {
        // ONE graph lock across the whole pass: no foreground worker can
        // observe the graph mid-snapshot (e.g. after `dep-a` dropped its
        // blocking edge but before `dep-b` installed its own).
        self.with_graph(|g| {
            for item in items {
                let item_key =
                    TypedGateKey::new(informer_id, &handle.api_version, &handle.kind, item);
                if !gates.contains_key(&item_key) {
                    let (_, k) = g.observe_checked_from_source(
                        informer_id,
                        item,
                        None,
                        &handle.api_version,
                        &handle.kind,
                    );
                    keys.extend(k);
                }
            }
        });
    }

    fn pre_gate_rv_for(
        &self,
        source_id: u64,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
        old: Option<&ObjectMeta>,
    ) -> Option<String> {
        let from_graph = self.with_graph(|g| {
            g.observed_rv_at_source(source_id, api_version, kind, &meta.namespace, &meta.name)
        });
        let from_old = old
            .map(|o| o.resource_version.as_str())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        match (from_graph, from_old) {
            (Some(a), Some(b)) => Some(pick_newer_rv(&a, &b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    fn register_typed_cache(
        &self,
        api_version: &str,
        kind: &str,
        snapshot: TypedCacheSnapshot,
        get: TypedCacheGet,
        generations: TypedCacheGen,
    ) -> u64 {
        let informer_id = self.next_source_id();
        self.typed_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                informer_id,
                TypedCacheHandle {
                    api_version: api_version.to_owned(),
                    kind: kind.to_owned(),
                    snapshot,
                    get,
                    generations,
                },
            );
        informer_id
    }

    fn typed_cache_handle(&self, informer_id: u64) -> Option<TypedCacheHandle> {
        if informer_id == 0 {
            return None;
        }
        self.typed_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&informer_id)
            .cloned()
    }

    fn record_uidless_in_snapshot(
        &self,
        gates: &mut BTreeMap<TypedGateKey, TypedGate>,
        informer_id: u64,
        handle: &TypedCacheHandle,
        snap_gen: u64,
        snap_relist_gen: u64,
        items: &[ObjectMeta],
    ) -> bool {
        let mut any_uidless = false;
        for meta in items {
            if meta.uid.is_empty() {
                any_uidless = true;
                let key = TypedGateKey::new(informer_id, &handle.api_version, &handle.kind, meta);
                let pre_gate_rv = self.pre_gate_rv_for(
                    informer_id,
                    &handle.api_version,
                    &handle.kind,
                    meta,
                    None,
                );
                self.raise_typed_gate(
                    gates,
                    key,
                    &meta.resource_version,
                    pre_gate_rv,
                    Some(snap_gen),
                    Some(snap_relist_gen),
                );
            }
        }
        any_uidless
    }

    /// Reconciles any active `typed_uidless` gates against their own registered
    /// typed informers' current synced cache snapshots once a newer snapshot
    /// (live deletion or clean full relist) has committed to the store.
    ///
    /// Scans EVERY item in each gated informer's full snapshot (`list_all()`):
    /// * if ANY item in that informer's cache lacks a UID, its gate is raised
    ///   immediately and NO gates for that informer are cleared (a dirty relist
    ///   never opens the gate even if delta delivery is paused);
    /// * when EVERY item in that informer's cache carries a non-empty UID and
    ///   at least one gate is eligible to clear (`snap_gen > raised_gen` and
    ///   either absent or passing [`typed_gate_clears`]), every non-gated item
    ///   in the snapshot is observed into the graph FIRST (so no undelivered
    ///   relist blocker can be missed), then each eligible gated coordinate is
    ///   applied (only if [`typed_gate_clears`] passes) or withdrawn (if absent)
    ///   before its gate entry is removed.
    pub fn reconcile_typed_gates(&self) {
        let caches: BTreeMap<u64, TypedCacheHandle> = self
            .typed_caches
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if caches.is_empty() {
            return;
        }
        let mut enq = Vec::new();
        {
            let mut gates = self
                .typed_uidless
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if gates.is_empty() {
                return;
            }
            let mut by_informer: BTreeMap<u64, Vec<TypedGateKey>> = BTreeMap::new();
            for key in gates.keys() {
                by_informer
                    .entry(key.informer_id)
                    .or_default()
                    .push(key.clone());
            }
            let was_non_empty = !gates.is_empty();
            for (informer_id, keys_for_informer) in by_informer {
                let Some(handle) = caches.get(&informer_id) else {
                    continue;
                };
                let Some(snap) = (handle.snapshot)() else {
                    continue;
                };
                // Pass 1: inspect ALL cached items in this informer's snapshot.
                // Any UID-less item (e.g. a newly relisted UID-less blocker whose
                // delta has not been delivered yet) raises its gate immediately
                // and keeps this informer's gates shut.
                if self.record_uidless_in_snapshot(
                    &mut gates,
                    informer_id,
                    handle,
                    snap.generation,
                    snap.relist_generation,
                    &snap.items,
                ) {
                    continue;
                }

                // Pass 2: snapshot is clean (every item carries a non-empty UID).
                // Only reconcile when at least one gate for this informer is
                // actually eligible to clear:
                // - absent coordinate: ONLY if a genuine full relist newer than
                //   the gate occurred (`relist_generation > raised_relist_gen`)
                //   AND `typed_gate_clears(gate, &last_relist_rv)` passes (never
                //   let a stale watch `Deleted` clear an absent gate!);
                // - present coordinate: newer generation AND `typed_gate_clears`.
                let present: HashMap<(&str, &str), &ObjectMeta> = snap
                    .items
                    .iter()
                    .map(|m| ((m.namespace.as_str(), m.name.as_str()), m))
                    .collect();
                let any_eligible = keys_for_informer.iter().any(|gate_key| {
                    gates.get(gate_key).is_some_and(|gate| {
                        let meta = present
                            .get(&(gate_key.namespace.as_str(), gate_key.name.as_str()))
                            .copied();
                        typed_gate_snapshot_eligible(
                            gate,
                            &snap,
                            &gate_key.namespace,
                            &gate_key.name,
                            meta,
                        )
                    })
                });
                if !any_eligible {
                    continue;
                }

                // Observe all non-gated items from this clean snapshot BEFORE
                // lowering any gate so undelivered relist blockers are already
                // wired in the dependency graph.
                self.ingest_ungated_snapshot_items(
                    &gates,
                    informer_id,
                    handle,
                    &snap.items,
                    &mut enq,
                );

                for gate_key in keys_for_informer {
                    self.reconcile_one_typed_gate(
                        &mut gates,
                        informer_id,
                        handle,
                        &snap,
                        &present,
                        &gate_key,
                        &mut enq,
                    );
                }
            }
            if was_non_empty && gates.is_empty() {
                self.monitor_synced();
            }
        }
        self.enqueue_all(enq);
    }

    /// `true` when `snap`'s relist (`last_relist_rv`) is too old to withdraw
    /// the newest observation `informer_id` holds for `uid` or at
    /// `gate_key`'s coordinate ([`DependencyGraph::stale_absence_rv`]).
    fn relist_absence_stale_at(
        &self,
        informer_id: u64,
        gate_key: &TypedGateKey,
        uid: &str,
        snap: &TypedCacheSnapshotData,
    ) -> bool {
        self.with_graph(|g| {
            g.stale_absence_rv(
                informer_id,
                &gate_key.api_version,
                &gate_key.kind,
                (uid, &gate_key.namespace, &gate_key.name),
                &snap.last_relist_rv,
            )
            .is_some()
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn reconcile_one_typed_gate(
        &self,
        gates: &mut BTreeMap<TypedGateKey, TypedGate>,
        informer_id: u64,
        handle: &TypedCacheHandle,
        snap: &TypedCacheSnapshotData,
        present: &HashMap<(&str, &str), &ObjectMeta>,
        gate_key: &TypedGateKey,
        enq: &mut Vec<GcKey>,
    ) {
        let Some(gate) = gates.get(gate_key) else {
            return;
        };
        let present_meta = present
            .get(&(gate_key.namespace.as_str(), gate_key.name.as_str()))
            .copied();
        if !typed_gate_snapshot_eligible(
            gate,
            snap,
            &gate_key.namespace,
            &gate_key.name,
            present_meta,
        ) {
            return;
        }
        match present_meta {
            None => {
                if self.relist_absence_stale_at(informer_id, gate_key, "", snap) {
                    // Absence evidence older than the newest observation at
                    // this coordinate: keep the gate (and the blocker).
                    return;
                }
                let k = self.with_graph(|g| {
                    g.observe_deleted_at_source(
                        informer_id,
                        &handle.api_version,
                        &handle.kind,
                        &gate_key.namespace,
                        &gate_key.name,
                    )
                });
                enq.extend(k);
                gates.remove(gate_key);
            }
            Some(meta) => {
                let (accepted, k) = self.with_graph(|g| {
                    g.observe_checked_from_source(
                        informer_id,
                        meta,
                        None,
                        &handle.api_version,
                        &handle.kind,
                    )
                });
                enq.extend(k);
                if accepted {
                    gates.remove(gate_key);
                }
            }
        }
    }

    /// Reconciles `typed_uidless` for `(api_version, kind)` against a full
    /// relist snapshot `present`.
    ///
    /// If ANY item in `present` lacks a UID, the relist is NOT clean: gates
    /// are raised for the UID-less items and no existing gate entries are
    /// cleared. When EVERY item in `present` carries a non-empty UID (clean
    /// full relist), every gated entry for `(api_version, kind)` is either
    /// applied from `present` (if still present and accepted by
    /// [`typed_gate_clears`]) or withdrawn and cleared (if absent from the
    /// clean relist).
    pub fn reconcile_typed_relist(
        &self,
        api_version: &str,
        kind: &str,
        present: &[ObjectMeta],
    ) -> Vec<GcKey> {
        let mut gates = self
            .typed_uidless
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut any_uidless = false;
        for meta in present {
            if meta.uid.is_empty() {
                any_uidless = true;
                let key = TypedGateKey::new(0, api_version, kind, meta);
                let pre_gate_rv = self.pre_gate_rv_for(0, api_version, kind, meta, None);
                self.raise_typed_gate(
                    &mut gates,
                    key,
                    &meta.resource_version,
                    pre_gate_rv,
                    None,
                    None,
                );
            }
        }
        let mut out = Vec::new();
        // ALWAYS ingest EVERY clean UID-bearing non-gated item from `present`
        // into the graph BEFORE returning (even in a mixed relist containing a
        // UID-less item), so repairing the UID-less item later can never open
        // the gate while a newly relisted clean blocker is still missing.
        // Track every coordinate where an incoming replacement was rejected as
        // stale so the absent-UID cleanup pass below NEVER erases the existing
        // newer blocker at that coordinate.
        let mut rejected_coords: HashSet<(&str, &str)> = HashSet::new();
        for meta in present {
            if meta.uid.is_empty() {
                continue;
            }
            let item_key = TypedGateKey::new(0, api_version, kind, meta);
            if !gates.contains_key(&item_key) {
                let (accepted, keys) = self.with_graph(|g| {
                    g.observe_checked_from_source(0, meta, None, api_version, kind)
                });
                out.extend(keys);
                if accepted {
                    rejected_coords.remove(&(meta.namespace.as_str(), meta.name.as_str()));
                } else {
                    rejected_coords.insert((meta.namespace.as_str(), meta.name.as_str()));
                }
            }
        }
        if any_uidless {
            return out;
        }
        let present_by_coords: HashMap<(&str, &str), &ObjectMeta> = present
            .iter()
            .map(|m| ((m.namespace.as_str(), m.name.as_str()), m))
            .collect();
        let present_uids: HashSet<&str> = present.iter().map(|m| m.uid.as_str()).collect();
        let matching_keys: Vec<TypedGateKey> = gates
            .keys()
            .filter(|k| k.informer_id == 0 && k.api_version == api_version && k.kind == kind)
            .cloned()
            .collect();
        let was_non_empty = !gates.is_empty();
        for gate_key in matching_keys {
            match present_by_coords.get(&(gate_key.namespace.as_str(), gate_key.name.as_str())) {
                Some(meta) => {
                    let clears = gates
                        .get(&gate_key)
                        .is_some_and(|gate| typed_gate_clears(gate, &meta.resource_version));
                    if !clears {
                        continue;
                    }
                    let (accepted, keys) = self.with_graph(|g| {
                        g.observe_checked_from_source(0, meta, None, api_version, kind)
                    });
                    out.extend(keys);
                    if accepted {
                        rejected_coords.remove(&(meta.namespace.as_str(), meta.name.as_str()));
                        gates.remove(&gate_key);
                    } else {
                        rejected_coords.insert((meta.namespace.as_str(), meta.name.as_str()));
                    }
                }
                None => {
                    let keys = self.with_graph(|g| {
                        g.observe_deleted_at_source(
                            0,
                            api_version,
                            kind,
                            &gate_key.namespace,
                            &gate_key.name,
                        )
                    });
                    out.extend(keys);
                    gates.remove(&gate_key);
                }
            }
        }
        let absent_keys = self.withdraw_absent_source0(
            api_version,
            kind,
            &gates,
            &present_uids,
            &rejected_coords,
        );
        out.extend(absent_keys);
        if was_non_empty && gates.is_empty() {
            self.monitor_synced();
        }
        out
    }

    /// Clean full relist: withdraws all previously-observed source-0
    /// `(api_version, kind)` items absent from `present_uids`, skipping any
    /// coordinate still protected by an uncleared gate or where an incoming
    /// stale replacement was rejected.
    fn withdraw_absent_source0(
        &self,
        api_version: &str,
        kind: &str,
        gates: &BTreeMap<TypedGateKey, TypedGate>,
        present_uids: &HashSet<&str>,
        rejected_coords: &HashSet<(&str, &str)>,
    ) -> Vec<GcKey> {
        let still_gated: HashSet<(&str, &str)> = gates
            .keys()
            .filter(|k| k.informer_id == 0 && k.api_version == api_version && k.kind == kind)
            .map(|k| (k.namespace.as_str(), k.name.as_str()))
            .collect();
        self.with_graph(|g| {
            let absent: Vec<(Arc<str>, String, String)> = g
                .nodes
                .values()
                .filter(|n| {
                    n.observed
                        && n.kind.as_ref() == kind
                        && n.observations.contains_by(0, api_version)
                        && !present_uids.contains(n.uid.as_ref())
                        && !still_gated.contains(&(n.namespace.as_ref(), n.name.as_str()))
                        && !rejected_coords.contains(&(n.namespace.as_ref(), n.name.as_str()))
                })
                .map(|n| (Arc::clone(&n.uid), n.namespace.to_string(), n.name.clone()))
                .collect();
            let mut keys = Vec::new();
            for (uid, namespace, name) in absent {
                let gone = ObjectMeta {
                    uid: uid.to_string(),
                    namespace,
                    name,
                    ..ObjectMeta::default()
                };
                keys.extend(g.observe_deleted_by_source(0, api_version, &gone));
            }
            keys
        })
    }

    /// Raises (or tightens) the typed-integrity gate entry `key` for a
    /// UID-less delivery at `resource_version`.
    fn raise_typed_gate(
        &self,
        gates: &mut BTreeMap<TypedGateKey, TypedGate>,
        key: TypedGateKey,
        resource_version: &str,
        pre_gate_rv: Option<String>,
        raised_gen: Option<u64>,
        raised_relist_gen: Option<u64>,
    ) {
        let rv = resource_version.parse::<u64>().ok();
        match gates.get_mut(&key) {
            Some(gate) => {
                if let Some(rv) = rv {
                    gate.gate_rv = Some(gate.gate_rv.map_or(rv, |g| g.max(rv)));
                }
                if let Some(prev) = pre_gate_rv {
                    gate.pre_gate_rv = Some(match gate.pre_gate_rv.as_deref() {
                        Some(existing) => pick_newer_rv(existing, &prev),
                        None => prev,
                    });
                }
                if let Some(rg) = raised_gen {
                    gate.raised_gen = Some(gate.raised_gen.map_or(rg, |cur| cur.max(rg)));
                }
                if let Some(rrg) = raised_relist_gen {
                    gate.raised_relist_gen =
                        Some(gate.raised_relist_gen.map_or(rrg, |cur| cur.max(rrg)));
                }
            }
            None => {
                gates.insert(
                    key,
                    TypedGate {
                        gate_rv: rv,
                        pre_gate_rv,
                        raised_gen,
                        raised_relist_gen,
                    },
                );
                self.stats
                    .integrity_violations
                    .fetch_add(1, Ordering::Relaxed);
                if gates.len() == 1 {
                    self.monitor_started();
                }
            }
        }
    }

    /// Records whether a typed informer delivered `meta` (of
    /// `api_version` `kind`) with a usable `metadata.uid`.
    ///
    /// A UID-less object can not be placed in the dependency graph (it may
    /// be a blocker the collector would otherwise never see), so it raises
    /// a typed-integrity gate — exactly like an unsynced monitor, bumping
    /// the sync epoch — that is lowered only once a later event (a clean
    /// relist / resync / update, or the object's deletion) has replaced
    /// EVERY UID-less object with a UID-bearing observation.
    ///
    /// Callers feeding the graph must use [`Self::observe_typed`], which
    /// lowers the gate only AFTER the graph reflects the event.
    ///
    /// A UID-bearing (non-deleted) observation lowers the entry only when
    /// [`typed_gate_clears`] accepts its `resourceVersion`.
    pub fn note_typed_integrity(
        &self,
        api_version: &str,
        kind: &str,
        meta: &ObjectMeta,
        deleted: bool,
    ) {
        let key = TypedGateKey::new(0, api_version, kind, meta);
        let mut gates = self
            .typed_uidless
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !deleted && meta.uid.is_empty() {
            let pre_gate_rv = self.pre_gate_rv_for(0, api_version, kind, meta, None);
            self.raise_typed_gate(
                &mut gates,
                key,
                &meta.resource_version,
                pre_gate_rv,
                None,
                None,
            );
            return;
        }
        let clears = gates
            .get(&key)
            .is_some_and(|gate| typed_gate_clears(gate, &meta.resource_version));
        if clears && gates.remove(&key).is_some() && gates.is_empty() {
            self.monitor_synced();
        }
    }

    /// Test seam: parks the NEXT GC-finalizer removal after its first
    /// gate check and before the final one at the dispatch boundary, until
    /// the returned notify is signalled (counted by
    /// [`Self::paused_dispatches`]).
    #[doc(hidden)]
    #[must_use]
    pub fn pause_next_finalize_dispatch(&self) -> Arc<tokio::sync::Notify> {
        let release = Arc::new(tokio::sync::Notify::new());
        *self
            .dispatch_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&release));
        release
    }

    /// Test seam: finalizer dispatches parked so far.
    #[doc(hidden)]
    #[must_use]
    pub fn paused_dispatches(&self) -> usize {
        self.paused_dispatches.load(Ordering::SeqCst)
    }

    async fn dispatch_pause_point(&self) {
        let pause = self
            .dispatch_pause
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(release) = pause {
            self.paused_dispatches.fetch_add(1, Ordering::SeqCst);
            release.notified().await;
        }
    }

    pub(crate) fn monitor_synced(&self) {
        let mut cur = self.pending_monitors.load(Ordering::Acquire);
        while let Some(next) = cur.checked_sub(1) {
            match self.pending_monitors.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Installs the workqueue callback (done once by [`GarbageCollector::into_controller`]).
    pub fn set_enqueue(&self, f: GcEnqueue) {
        // A second install is ignored: the first collector keeps the queue.
        drop(self.enqueue.set(f));
    }

    /// Enqueues every key independently onto the collector's workqueue.
    pub fn enqueue_all(&self, keys: impl IntoIterator<Item = GcKey>) {
        if let Some(f) = self.enqueue.get() {
            for k in keys {
                f(k);
            }
        }
    }

    /// Work items that must be (re)processed when a new leadership term
    /// starts (items queued in a previous term were discarded with its queue):
    /// every virtual owner, every node being deleted with a GC finalizer,
    /// and every observed dependent that still has owner references (its
    /// owners may have vanished while it sat in the lost term's queue, so its
    /// references are re-verified — upstream re-runs `attemptToDelete` for
    /// every such node after a resync).
    #[must_use]
    pub fn reseed_keys(&self) -> Vec<GcKey> {
        self.with_graph(|g| {
            let mut out = Vec::new();
            for n in g.nodes.values() {
                if !n.observed || n.deleting_dependents || !n.owners.is_empty() {
                    out.push(GcKey::Delete(Arc::clone(&n.uid)));
                }
                if n.orphaning {
                    out.push(GcKey::Orphan(Arc::clone(&n.uid)));
                }
            }
            out
        })
    }
}

/// `true` when typed cache `h` holds FRESH evidence that the UID-less
/// delivery `meta` (a startup-seed / resync replay) is already superseded,
/// judged by [`typed_gate_clears`] against the candidate gate `meta` would
/// raise (numeric RV `g` needs evidence `>= g`; an opaque RV needs a
/// different non-empty RV): either a UID-bearing live object at a
/// superseding RV, or a full relist at a superseding RV omitting the
/// coordinate. Absence alone (a stale watch `Deleted`) is never evidence.
fn uidless_replay_superseded(h: &TypedCacheHandle, meta: &ObjectMeta) -> bool {
    let rv = meta.resource_version.as_str();
    let gate_rv = rv.parse::<u64>().ok();
    let candidate = TypedGate {
        gate_rv,
        pre_gate_rv: gate_rv.is_none().then(|| rv.to_owned()),
        ..TypedGate::default()
    };
    match (h.get)(&meta.namespace, &meta.name) {
        Some(cur) if cur.uid.is_empty() => false,
        Some(cur) if typed_gate_clears(&candidate, &cur.resource_version) => true,
        _ => (h.snapshot)().is_some_and(|s| {
            s.relist_generation > 0
                && typed_gate_clears(&candidate, &s.last_relist_rv)
                && !s.last_relist_contains(&meta.namespace, &meta.name)
        }),
    }
}

fn typed_gate_snapshot_eligible(
    gate: &TypedGate,
    snap: &TypedCacheSnapshotData,
    namespace: &str,
    name: &str,
    present_meta: Option<&ObjectMeta>,
) -> bool {
    match present_meta {
        None => {
            gate.raised_relist_gen
                .is_some_and(|rrg| snap.relist_generation > rrg)
                && typed_gate_clears(gate, &snap.last_relist_rv)
                && !snap.last_relist_contains(namespace, name)
        }
        Some(meta) => {
            gate.raised_gen.is_some_and(|rg| snap.generation > rg)
                && typed_gate_clears(gate, &meta.resource_version)
        }
    }
}

/// `true` when a UID-bearing observation (or relist absence evidence) at
/// `resource_version` may lower a typed-integrity gate raised by a UID-less
/// delivery. The candidate must dominate EVERY revision recorded on the gate,
/// never just the smallest one:
///
/// * When the UID-less delivery carried a numeric RV (`gate.gate_rv = Some(g)`),
///   only a numeric RV `>= g` clears the gate (fail closed on older or
///   unordered/opaque replays) — AND, when a numeric `pre_gate_rv = p` was
///   already observed at these coordinates, also `>= p`: i.e. the candidate
///   must be `>= max(g, p)`. A STALE UID-less update (`g = 10`) arriving
///   after a newer observation (`p = 20`) can therefore never let evidence
///   at `15` withdraw the newer blocker. (An opaque `pre_gate_rv` can not be
///   ordered against the required numeric candidate, which always differs
///   from it.)
/// * When the UID-less delivery carried NO numeric RV (`gate.gate_rv = None`),
///   if a non-empty `pre_gate_rv` was already observed at these coordinates:
///   - numeric `pre_gate_rv = p` requires a STRICTLY newer numeric RV (`> p`),
///     so replaying the pre-corruption RV (e.g. `10`) NEVER reopens the gate;
///   - opaque `pre_gate_rv` requires a non-empty DIFFERENT RV (`!= pre_gate_rv`).
/// * Otherwise (neither numeric `gate_rv` nor prior `pre_gate_rv`), a live
///   UID-bearing observation clears the gate.
#[must_use]
pub(crate) fn typed_gate_clears(gate: &TypedGate, resource_version: &str) -> bool {
    if let Some(g) = gate.gate_rv {
        let Ok(rv) = resource_version.parse::<u64>() else {
            return false;
        };
        let pre_num = gate
            .pre_gate_rv
            .as_deref()
            .and_then(|p| p.parse::<u64>().ok());
        return rv >= pre_num.map_or(g, |p| g.max(p));
    }
    if let Some(prev) = gate.pre_gate_rv.as_deref().filter(|s| !s.is_empty()) {
        if let Ok(prev_num) = prev.parse::<u64>() {
            return resource_version
                .parse::<u64>()
                .is_ok_and(|rv| rv > prev_num);
        }
        return !resource_version.is_empty() && resource_version != prev;
    }
    true
}

/// Outcome of reading an observed node across all served versions of its kind.
enum ObservedFetch {
    Present(Box<ObjectMeta>, String),
    Absent(BTreeSet<(String, String, String, String)>),
    UnknownKind,
    Uncertain,
}

/// Outcome of a live owner lookup.
enum Lookup {
    /// Live object whose identity (non-empty UID, requested name and
    /// namespace) was verified.
    Present(Box<ObjectMeta>),
    Absent,
    UnknownKind,
    /// The server answered with an object whose identity can not be
    /// verified (empty `metadata.uid`, or a different name / namespace
    /// than requested): never treated as present OR absent — retry.
    Uncertain,
    /// A NAMESPACED kind addressed without a namespace (a cluster-scoped
    /// dependent's reference): an invalid cross-scope reference
    /// (upstream `namespacedOwnerOfClusterScopedObjectErr`) — never
    /// `Absent`, so the dependent is never collected over it.
    CrossScope,
}

/// Outcome of a GC metadata PATCH.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Patched {
    /// The server applied it.
    Applied,
    /// Not dispatched: a monitor gate was raised since the decision epoch.
    Aborted,
    /// The addressed version answered `404` (or is no longer registered):
    /// the object may be gone OR only that version retired while another
    /// still serves it — never proof of success; re-read and retry.
    NotFound,
}

/// Outcome of a gated ownerReference edit ([`GarbageCollector::edit_owner_refs`]).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Edited {
    /// The PATCH was applied.
    Applied,
    /// Nothing to change (or the object is gone from every served version).
    Unchanged,
    /// Not dispatched: a monitor gate was raised, or the discovery
    /// generation moved, since the `(epoch, reg_gen)` decision point. The
    /// caller MUST requeue and decide again; it must not go on to write
    /// (e.g. DELETE) on the strength of the aborted edit.
    Aborted,
}

/// Upstream `classifyReferences` result.
#[derive(Default)]
struct Classified {
    solid: Vec<OwnerReference>,
    dangling: Vec<OwnerReference>,
    waiting: Vec<OwnerReference>,
    /// A cluster-scoped dependent references a namespaced owner: invalid and
    /// uncollectable (upstream `namespacedOwnerOfClusterScopedObjectErr`).
    namespaced_owner_of_cluster_scoped: bool,
}

/// Delay before re-checking work deferred until monitors sync.
const MONITOR_SYNC_REQUEUE: Duration = Duration::from_millis(100);
/// Conflict retries for read-modify-patch helpers.
const PATCH_RETRIES: usize = 5;

/// Garbage-collector reconciler.
pub struct GarbageCollector<C, S> {
    ctx: ControllerContext<C, S>,
    registry: ResourceRegistry,
    state: GcState,
}

impl<C, S> core::fmt::Debug for GarbageCollector<C, S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("GarbageCollector").finish_non_exhaustive()
    }
}

/// A live read whose identity could not be verified: the item is retried,
/// nothing is decided on it.
#[cold]
#[inline(never)]
fn unverifiable_err(namespace: &str, name: &str) -> ControllerError {
    ControllerError::reconcile(format!(
        "live read of {namespace}/{name} returned an object whose identity (uid / name / namespace) cannot be verified; retrying"
    ))
}

fn owner_refs_json(refs: &[OwnerReference]) -> Vec<u8> {
    let mut out = Vec::from(&b"["[..]);
    for (i, r) in refs.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        if rk_wire::encode_json(r, &mut out).is_err() {
            out.extend_from_slice(b"{}");
        }
    }
    out.push(b']');
    out
}

/// `{"metadata":{"ownerReferences":[...],"uid":"<uid>","resourceVersion":"<rv>"}}`
/// (upstream `deleteOwnerRefJSONMergePatch` /
/// `unblockOwnerReferencesJSONMergePatch`): BOTH the `uid` and the
/// `resourceVersion` the references were computed from are carried as
/// optimistic-concurrency preconditions, so a concurrently added owner
/// reference (or a recreated object) yields `409 Conflict` instead of being
/// silently overwritten.
fn owner_refs_patch(refs: &[OwnerReference], uid: &str, rv: &str) -> Vec<u8> {
    let mut out = Vec::from(&b"{\"metadata\":{\"ownerReferences\":"[..]);
    out.extend_from_slice(&owner_refs_json(refs));
    out.extend_from_slice(b",\"uid\":");
    write_json_string(uid, &mut out);
    out.extend_from_slice(b",\"resourceVersion\":");
    write_json_string(rv, &mut out);
    out.extend_from_slice(b"}}");
    out
}

/// `{"metadata":{"resourceVersion":"<rv>","finalizers":[...]}}` (upstream
/// `objectForFinalizersPatch`).
fn finalizers_patch(finalizers: &[String], rv: &str) -> Vec<u8> {
    let mut out = Vec::from(&b"{\"metadata\":{\"resourceVersion\":"[..]);
    write_json_string(rv, &mut out);
    out.extend_from_slice(b",\"finalizers\":[");
    for (i, f) in finalizers.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        write_json_string(f, &mut out);
    }
    out.extend_from_slice(b"]}}");
    out
}

impl<C, S> GarbageCollector<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    /// Creates the collector.
    #[must_use]
    pub fn new(ctx: ControllerContext<C, S>, registry: ResourceRegistry) -> Self {
        Self {
            ctx,
            registry,
            state: GcState::default(),
        }
    }

    /// Shared graph + counters handle.
    #[must_use]
    pub fn state(&self) -> GcState {
        self.state.clone()
    }

    /// Builds the [`Controller`] and wires the collector's own workqueue
    /// callback (dependents / owners are enqueued as independent work items);
    /// register kinds with [`watch_kind`].
    pub fn into_controller(
        self,
        config: ControllerConfig,
    ) -> Result<Arc<Controller<GcKey, Self>>, ControllerError> {
        let state = self.state.clone();
        let ctrl = Arc::new(Controller::new(self, config)?);
        let weak = Arc::downgrade(&ctrl);
        state.set_enqueue(Arc::new(move |k| {
            if let Some(c) = weak.upgrade() {
                c.enqueue(k);
            }
        }));
        Ok(ctrl)
    }

    fn resolve(&self, api_version: &str, kind: &str) -> Option<ResourceInfo> {
        self.registry.lookup_kind(api_version, kind)
    }

    fn object_ref(info: &ResourceInfo, namespace: &str, name: &str) -> ObjectRef {
        let scope = if info.namespaced {
            NamespaceScope::namespaced(namespace.to_owned())
        } else {
            NamespaceScope::Cluster
        };
        ObjectRef::new(info.gvr.clone(), scope, name)
    }

    /// Live quorum metadata lookup.
    ///
    /// A namespaced kind addressed without a namespace (a cluster-scoped
    /// dependent's virtual owner) is reported [`Lookup::CrossScope`] —
    /// never `Absent` — WITHOUT issuing an empty-namespace `GET`. A response whose identity can not be verified
    /// (empty UID, or another name / namespace than requested) is
    /// [`Lookup::Uncertain`].
    async fn lookup(
        &self,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<Lookup, ControllerError> {
        let Some(info) = self.resolve(api_version, kind) else {
            return Ok(Lookup::UnknownKind);
        };
        if info.namespaced && namespace.is_empty() {
            return Ok(Lookup::CrossScope);
        }
        let target = Self::object_ref(&info, namespace, name);
        match self
            .ctx
            .client
            .get(&self.ctx.request, &target, &GetOptions::default())
            .await
        {
            Ok(raw) => {
                let meta = decode_object_meta(&raw.body).map_err(client_err)?;
                let expected_ns = if info.namespaced { namespace } else { "" };
                if identity_verified(&meta, name, expected_ns) {
                    Ok(Lookup::Present(Box::new(meta)))
                } else {
                    self.note_unverifiable();
                    Ok(Lookup::Uncertain)
                }
            }
            Err(e) if e.is_not_found() => Ok(Lookup::Absent),
            Err(e) => Err(client_err(e)),
        }
    }

    /// Fresh metadata for `node` (same UID only) and the served version
    /// that returned it.
    ///
    /// The version `node` is addressed through may already be retired
    /// (`404`, or no longer in discovery) while the SAME object is still
    /// served through another version of its group + kind: before the
    /// object is ever reported gone (`Ok(None)`), every alternate version
    /// ([`Self::alternate_versions`]) is tried. An unverifiable answer from
    /// ANY of them is an error (requeue), never "gone".
    async fn fetch_same_uid(
        &self,
        node: &GcNode,
    ) -> Result<Option<(Box<ObjectMeta>, String)>, ControllerError> {
        match self
            .lookup(&node.api_version, &node.kind, &node.namespace, &node.name)
            .await?
        {
            Lookup::Present(m) if m.uid == *node.uid => {
                return Ok(Some((m, node.api_version.to_string())));
            }
            // Recreated under another UID: this object is gone.
            Lookup::Present(_) => return Ok(None),
            Lookup::Uncertain => return Err(unverifiable_err(&node.namespace, &node.name)),
            Lookup::Absent | Lookup::UnknownKind | Lookup::CrossScope => {}
        }
        for version in self.alternate_versions(&node.uid, &node.api_version, &node.kind) {
            match self
                .lookup(&version, &node.kind, &node.namespace, &node.name)
                .await?
            {
                Lookup::Present(m) if m.uid == *node.uid => return Ok(Some((m, version))),
                Lookup::Uncertain => return Err(unverifiable_err(&node.namespace, &node.name)),
                Lookup::Present(_) | Lookup::Absent | Lookup::UnknownKind | Lookup::CrossScope => {}
            }
        }
        Ok(None)
    }

    /// Merge-patches `node`'s metadata through served version
    /// `api_version`. Returns [`Patched::Aborted`] — WITHOUT sending
    /// anything — when a monitor gate was raised since decision epoch
    /// `gate.0`, or the discovery generation is no longer `gate.1`: the
    /// final check runs AFTER the target is resolved in the registry,
    /// atomically with the dispatch itself ([`GcState::dispatch_if_stable`]).
    ///
    /// The `(epoch, reg_gen)` gate is mandatory (not an `Option`): every GC
    /// metadata write is invalidated by a discovery / monitor transition
    /// across its decision, so no caller can dispatch an unguarded PATCH.
    ///
    /// A `404` (or a version no longer registered) is [`Patched::NotFound`],
    /// NEVER success: the version may have retired between the read and the
    /// PATCH while another version still serves the same object, so callers
    /// re-read through every served version ([`Self::fetch_same_uid`])
    /// before concluding the object is gone.
    async fn patch_meta(
        &self,
        node: &GcNode,
        api_version: &str,
        body: Vec<u8>,
        (epoch, reg_gen): (u64, u64),
    ) -> Result<Patched, ControllerError> {
        let Some(info) = self.resolve(api_version, &node.kind) else {
            return Ok(Patched::NotFound);
        };
        let target = Self::object_ref(&info, &node.namespace, &node.name);
        let opts = PatchOptions::default();
        let dispatch = self.ctx.sink.patch(
            &self.ctx.request,
            &target,
            PatchBody::merge_patch(body),
            &opts,
        );
        let Some(sent) = self
            .state
            .dispatch_if_stable_with(epoch, || self.registry.generation() == reg_gen, dispatch)
            .await
        else {
            return Ok(Patched::Aborted);
        };
        match sent {
            Ok(_) => Ok(Patched::Applied),
            Err(e) if is_not_found(&e) => Ok(Patched::NotFound),
            Err(e) => Err(e),
        }
    }

    /// Requeue action after an epoch / discovery transition invalidated an
    /// in-flight GC decision.
    fn requeue_after_transition(&self) -> ReconcileAction {
        if self.state.monitors_synced() {
            ReconcileAction::Requeue
        } else {
            ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE)
        }
    }

    /// Upstream `deleteObject` (v1.37 `operations.go`): deletes with BOTH
    /// `uid` and `resourceVersion` preconditions taken from the metadata the
    /// decision was made on — on EVERY attempt, never weakened. Also guards
    /// the dispatch against `(epoch, reg_gen)` so a discovery/monitor
    /// transition across the owner lookup or before dispatch aborts the DELETE
    /// and reclassifies against the replacement endpoint. On `409 Conflict`
    /// the object is re-fetched: gone or recreated → done; otherwise the item
    /// is requeued so the next attempt re-reads it, re-classifies its owner
    /// references against the FRESH state, and (if still garbage) deletes with
    /// the fresh `resourceVersion`. An adoption racing any attempt therefore
    /// always fails that attempt's precondition.
    async fn delete_node(
        &self,
        node: &GcNode,
        api_version: &str,
        latest: &ObjectMeta,
        policy: &str,
        epoch: u64,
        reg_gen: u64,
    ) -> Result<ReconcileAction, ControllerError> {
        if !self.state.stable_since(epoch) || self.registry.generation() != reg_gen {
            return Ok(self.requeue_after_transition());
        }
        let Some(info) = self.resolve(api_version, &node.kind) else {
            return Ok(if self.fetch_same_uid(node).await?.is_some() {
                ReconcileAction::Requeue
            } else {
                ReconcileAction::Done
            });
        };
        if latest.resource_version.is_empty() {
            // Fail closed: a UID-only DELETE would let an adoption racing
            // this decision succeed. Never dispatch it; re-read later.
            self.note_unverifiable();
            return Ok(ReconcileAction::Requeue);
        }
        let target = Self::object_ref(&info, &node.namespace, &node.name);
        let opts = DeleteOptions {
            propagation_policy: Some(policy.to_owned()),
            preconditions: Some(Box::new(Preconditions {
                uid: Some(node.uid.to_string()),
                resource_version: Some(latest.resource_version.clone()),
            })),
            ..DeleteOptions::default()
        };
        self.state.dispatch_pause_point().await;
        let Some(res) = self
            .state
            .dispatch_if_stable_with(
                epoch,
                || self.registry.generation() == reg_gen,
                self.ctx.sink.delete(&self.ctx.request, &target, &opts),
            )
            .await
        else {
            return Ok(self.requeue_after_transition());
        };
        self.state
            .stats
            .deletes_issued
            .fetch_add(1, Ordering::Relaxed);
        match res {
            Ok(_) => Ok(ReconcileAction::Done),
            Err(e) if is_not_found(&e) => {
                // The addressed version may have retired right before DELETE
                // while another version still serves the same UID.
                Ok(if self.fetch_same_uid(node).await?.is_some() {
                    ReconcileAction::Requeue
                } else {
                    ReconcileAction::Done
                })
            }
            Err(e) if is_conflict(&e) => {
                if self.fetch_same_uid(node).await?.is_none() {
                    return Ok(ReconcileAction::Done);
                }
                self.state
                    .stats
                    .delete_conflicts
                    .fetch_add(1, Ordering::Relaxed);
                Ok(ReconcileAction::Requeue)
            }
            Err(e) => Err(e),
        }
    }

    fn note_aborted_finalization(&self) {
        self.state
            .stats
            .aborted_finalizations
            .fetch_add(1, Ordering::Relaxed);
    }

    fn note_unverifiable(&self) {
        self.state
            .stats
            .unverifiable_reads
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Fails closed on a live read without a `resourceVersion`: a patch
    /// carrying an empty `resourceVersion` would be unconditional.
    fn require_rv<'m>(&self, meta: &'m ObjectMeta) -> Result<&'m str, ControllerError> {
        if meta.resource_version.is_empty() {
            self.note_unverifiable();
            return Err(ControllerError::reconcile(format!(
                "live read of {}/{} returned no resourceVersion; refusing an unconditional write",
                meta.namespace, meta.name
            )));
        }
        Ok(&meta.resource_version)
    }

    /// Upstream `removeFinalizer` (retry on conflict).
    ///
    /// `epoch` is the [`GcState::sync_epoch`] read before the decision's
    /// blocker scan: right before the PATCH is sent the collector re-checks
    /// [`GcState::stable_since`], and returns `Ok(false)` WITHOUT patching
    /// when a monitor gate was raised in between (e.g. a kind holding a
    /// blocker was registered while the live read was in flight); the caller
    /// requeues and decides again against the complete graph.
    async fn remove_finalizer(
        &self,
        node: &GcNode,
        finalizer: &str,
        epoch: u64,
        reg_gen: u64,
    ) -> Result<bool, ControllerError> {
        for _ in 0..PATCH_RETRIES {
            let Some((meta, version)) = self.fetch_same_uid(node).await? else {
                return Ok(true);
            };
            if !has_finalizer(&meta, finalizer) {
                return Ok(true);
            }
            let rv = self.require_rv(&meta)?;
            let rest: Vec<String> = meta
                .finalizers
                .iter()
                .filter(|f| f.as_str() != finalizer)
                .cloned()
                .collect();
            if !self.state.stable_since(epoch) || self.registry.generation() != reg_gen {
                self.note_aborted_finalization();
                return Ok(false);
            }
            self.state.dispatch_pause_point().await;
            // Re-checked at the dispatch boundary (after the registry
            // lookup, atomically with sending the PATCH): a kind registered
            // since the check above aborts the removal.
            match self
                .patch_meta(
                    node,
                    &version,
                    finalizers_patch(&rest, rv),
                    (epoch, reg_gen),
                )
                .await
            {
                Ok(Patched::Aborted) => {
                    self.note_aborted_finalization();
                    return Ok(false);
                }
                Ok(Patched::Applied) => {
                    self.state
                        .stats
                        .finalizers_removed
                        .fetch_add(1, Ordering::Relaxed);
                    return Ok(true);
                }
                // Retired version (or a real deletion): re-read through
                // every served version; gone everywhere ends the loop above.
                Ok(Patched::NotFound) => {}
                Err(e) if is_conflict(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(ControllerError::reconcile(format!(
            "conflict removing finalizer {finalizer} from {}/{}",
            node.namespace, node.name
        )))
    }

    /// Rewrites `node`'s owner references with `edit` against freshly read
    /// metadata, carrying `uid` + `resourceVersion` preconditions; retries on
    /// conflict by re-reading. `edit` returns `None` when nothing changes.
    ///
    /// The read (and the PATCH) go through whichever served version still
    /// serves `node`'s UID ([`Self::fetch_same_uid`]): a `404` from a
    /// retired version while another version serves the object is never
    /// mistaken for "gone", and an unverifiable read is an error, so e.g.
    /// the orphan worker requeues instead of removing the owner's `orphan`
    /// finalizer over a dependent that still references it.
    ///
    /// The same holds for the PATCH itself: a version retiring BETWEEN the
    /// read and the PATCH answers `404` ([`Patched::NotFound`]), which is
    /// never reported as an edit — the object is re-read across every
    /// served version and patched through the survivor; only an object
    /// absent from ALL of them ends the edit as "nothing to change".
    ///
    /// Every attempt is guarded by the caller's `(epoch, reg_gen)` decision
    /// point: the metadata read above may span a discovery transition (e.g.
    /// a CRD plural replaced while the GET is in flight), so the gate is
    /// re-checked after the read and again atomically with the dispatch
    /// ([`Self::patch_meta`]). Either failing returns [`Edited::Aborted`]
    /// WITHOUT patching; the caller requeues and re-decides against the
    /// replacement endpoint (it never writes on the strength of the edit).
    async fn edit_owner_refs(
        &self,
        node: &GcNode,
        (epoch, reg_gen): (u64, u64),
        edit: impl Fn(&[OwnerReference]) -> Option<Vec<OwnerReference>>,
    ) -> Result<Edited, ControllerError> {
        for _ in 0..PATCH_RETRIES {
            let Some((meta, version)) = self.fetch_same_uid(node).await? else {
                return Ok(Edited::Unchanged);
            };
            let Some(refs) = edit(&meta.owner_references) else {
                return Ok(Edited::Unchanged);
            };
            let rv = self.require_rv(&meta)?;
            if !self.state.stable_since(epoch) || self.registry.generation() != reg_gen {
                return Ok(Edited::Aborted);
            }
            self.state.dispatch_pause_point().await;
            match self
                .patch_meta(
                    node,
                    &version,
                    owner_refs_patch(&refs, &node.uid, rv),
                    (epoch, reg_gen),
                )
                .await
            {
                Ok(Patched::Applied) => return Ok(Edited::Applied),
                Ok(Patched::Aborted) => return Ok(Edited::Aborted),
                Ok(Patched::NotFound) => {}
                Err(e) if is_conflict(&e) => {}
                Err(e) => return Err(e),
            }
        }
        Err(ControllerError::reconcile(format!(
            "conflict patching ownerReferences of {}/{}",
            node.namespace, node.name
        )))
    }

    /// Unblocks `dep`'s owner references pointing at `owner_uid`
    /// (`blockOwnerDeletion: false`), guarded by the `(epoch, reg_gen)`
    /// decision point like every other GC write. Returns `false` when the
    /// PATCH was aborted by a discovery / monitor transition: the caller
    /// must requeue WITHOUT dispatching anything that relied on the unblock.
    async fn unblock(
        &self,
        dep: &GcNode,
        owner_uid: &str,
        gate: (u64, u64),
    ) -> Result<bool, ControllerError> {
        self.edit_owner_refs(dep, gate, |refs| {
            if !refs.iter().any(|r| r.uid == owner_uid && blocks(r)) {
                return None;
            }
            Some(
                refs.iter()
                    .map(|r| {
                        let mut r = r.clone();
                        if r.uid == owner_uid {
                            r.block_owner_deletion = Some(false);
                        }
                        r
                    })
                    .collect(),
            )
        })
        .await
        .map(|e| e != Edited::Aborted)
    }

    /// Upstream `processDeletingDependentsItem`: removes `foregroundDeletion`
    /// once no blocking dependent remains; otherwise enqueues every blocking
    /// dependent that is not itself deleting its dependents (each as an
    /// independent work item) and waits for their graph events.
    async fn process_deleting_dependents(
        &self,
        node: &GcNode,
        epoch: u64,
        reg_gen: u64,
    ) -> Result<ReconcileAction, ControllerError> {
        let blocking = self.state.with_graph(|g| g.blocking_dependents(&node.uid));
        if blocking.is_empty() {
            if !self
                .remove_finalizer(node, FINALIZER_FOREGROUND, epoch, reg_gen)
                .await?
            {
                return Ok(ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE));
            }
            return Ok(ReconcileAction::Done);
        }
        let mut requeue = Vec::new();
        for dep in blocking {
            if !dep.deleting_dependents {
                requeue.push(GcKey::Delete(Arc::clone(&dep.uid)));
                continue;
            }
            let cyclic = self
                .state
                .with_graph(|g| g.is_true_cycle(&node.uid, &dep.uid));
            if cyclic {
                self.state
                    .stats
                    .cycles_detected
                    .fetch_add(1, Ordering::Relaxed);
                if !self.unblock(&dep, &node.uid, (epoch, reg_gen)).await? {
                    return Ok(self.requeue_after_transition());
                }
            }
        }
        self.state.enqueue_all(requeue);
        Ok(ReconcileAction::Done)
    }

    /// Upstream `classifyReferences` + `isDangling` (live `GET` per owner,
    /// always in the DEPENDENT's namespace, so a cross-namespace reference to
    /// a namespaced owner resolves as dangling).
    async fn classify(
        &self,
        dep: &GcNode,
        refs: &[OwnerReference],
    ) -> Result<Classified, ControllerError> {
        let mut c = Classified::default();
        for r in refs {
            if dep.namespace.is_empty() && self.kind_is_namespaced(&r.api_version, &r.kind) {
                c.namespaced_owner_of_cluster_scoped = true;
                return Ok(c);
            }
            match self.lookup_owner(dep, r).await? {
                Lookup::CrossScope => {
                    c.namespaced_owner_of_cluster_scoped = true;
                    return Ok(c);
                }
                Lookup::Absent => c.dangling.push(r.clone()),
                Lookup::Present(m) if m.uid != r.uid => c.dangling.push(r.clone()),
                Lookup::Present(m)
                    if m.deletion_timestamp.is_some()
                        && has_finalizer(&m, FINALIZER_FOREGROUND) =>
                {
                    c.waiting.push(r.clone());
                }
                Lookup::Present(_) | Lookup::UnknownKind => c.solid.push(r.clone()),
                Lookup::Uncertain => return Err(unverifiable_err(&dep.namespace, &r.name)),
            }
        }
        Ok(c)
    }

    /// Live lookup of the owner named by `r` (in `dep`'s namespace).
    ///
    /// The reference's own `apiVersion` may have been retired — answering
    /// `404`, or missing from discovery altogether (e.g. the manager started
    /// after `v1` was retired) — while the SAME owner is still served
    /// through another version of its group + kind. Before an owner is
    /// ever declared absent (or, for an undiscovered version, solid), every
    /// surviving served version — the versions the graph still observes
    /// the owner UID through, then every other registered version of the
    /// same group + kind — is tried:
    ///
    /// * the owner is present only when one of them returns EXACTLY the
    ///   reference's name, the expected namespace, and its UID;
    /// * any unverifiable answer (empty UID, other name / namespace) makes
    ///   the whole lookup [`Lookup::Uncertain`] — never `Absent`;
    /// * [`Lookup::UnknownKind`] (solid) is reported only when NO version of
    ///   the group + kind is served at all.
    /// * a NAMESPACED version addressed without a namespace (a
    ///   cluster-scoped dependent) is [`Lookup::CrossScope`] — never
    ///   `Absent` — whichever version (the reference's own or an
    ///   alternate) reports the scope.
    async fn lookup_owner(
        &self,
        dep: &GcNode,
        r: &OwnerReference,
    ) -> Result<Lookup, ControllerError> {
        self.lookup_any_version(&r.uid, &r.api_version, &r.kind, &dep.namespace, &r.name)
            .await
    }

    /// [`Self::lookup`] of `uid` at `namespace` / `name` through
    /// `api_version`, falling back to every alternate served version of the
    /// group + kind ([`Self::alternate_versions`]); see
    /// [`Self::lookup_owner`] for the resolution rules.
    async fn lookup_any_version(
        &self,
        uid: &str,
        api_version: &str,
        kind: &str,
        namespace: &str,
        name: &str,
    ) -> Result<Lookup, ControllerError> {
        let mut resolved = match self.lookup(api_version, kind, namespace, name).await? {
            first @ (Lookup::Present(_) | Lookup::Uncertain | Lookup::CrossScope) => {
                return Ok(first);
            }
            Lookup::Absent => true,
            Lookup::UnknownKind => false,
        };
        for version in self.alternate_versions(uid, api_version, kind) {
            match self.lookup(&version, kind, namespace, name).await? {
                Lookup::Present(m) if m.uid == uid => return Ok(Lookup::Present(m)),
                Lookup::Uncertain => return Ok(Lookup::Uncertain),
                Lookup::CrossScope => return Ok(Lookup::CrossScope),
                Lookup::Present(_) | Lookup::Absent => resolved = true,
                Lookup::UnknownKind => {}
            }
        }
        Ok(if resolved {
            Lookup::Absent
        } else {
            Lookup::UnknownKind
        })
    }

    /// `true` when the group + kind of `api_version` / `kind` is NAMESPACED
    /// through ANY served version: the reference's own version, or — when
    /// that one is retired / undiscovered — any registered version of the
    /// same group + kind (scope is a property of the kind, so a
    /// cluster-scoped dependent's reference to it is invalid whichever
    /// version it names).
    fn kind_is_namespaced(&self, api_version: &str, kind: &str) -> bool {
        if let Some(info) = self.resolve(api_version, kind) {
            return info.namespaced;
        }
        let group = api_group(api_version);
        self.registry
            .all()
            .into_iter()
            .any(|i| i.kind == kind && i.gvr.group == group && i.namespaced)
    }

    /// Other served versions of the group + kind of `api_version` / `kind`:
    /// first those the graph observes `uid` through, then the registry's
    /// (deduplicated, never `api_version` itself).
    fn alternate_versions(&self, uid: &str, api_version: &str, kind: &str) -> Vec<String> {
        let group = api_group(api_version);
        let mut out: Vec<String> = self.state.with_graph(|g| {
            g.nodes
                .get(uid)
                .filter(|n| n.observed && n.kind.as_ref() == kind)
                .map(|n| {
                    n.observations
                        .keys()
                        .map(|k| k.api_version.to_string())
                        .collect()
                })
                .unwrap_or_default()
        });
        out.extend(
            self.registry
                .all()
                .into_iter()
                .filter(|i| i.kind == kind)
                .map(|i| i.api_version()),
        );
        let mut seen = HashSet::new();
        out.retain(|v| v != api_version && api_group(v) == group && seen.insert(v.clone()));
        out
    }

    /// Resolves an OBSERVED node across its primary `api_version` and every
    /// surviving alternate served version of `(group, kind)` so a retired
    /// primary version (`404` / unregistered) never drops a live object or
    /// stalls owner-reference cleanup on a surviving version.
    async fn fetch_observed_for_delete(
        &self,
        node: &GcNode,
    ) -> Result<ObservedFetch, ControllerError> {
        let mut checked = BTreeSet::new();
        let mut resolved = match self
            .lookup(&node.api_version, &node.kind, &node.namespace, &node.name)
            .await?
        {
            Lookup::Present(m) if m.uid == *node.uid => {
                return Ok(ObservedFetch::Present(m, node.api_version.to_string()));
            }
            Lookup::Present(_) => {
                checked.insert((
                    node.api_version.to_string(),
                    node.kind.to_string(),
                    node.namespace.to_string(),
                    node.name.clone(),
                ));
                return Ok(ObservedFetch::Absent(checked));
            }
            Lookup::Uncertain => return Ok(ObservedFetch::Uncertain),
            Lookup::Absent | Lookup::CrossScope => {
                checked.insert((
                    node.api_version.to_string(),
                    node.kind.to_string(),
                    node.namespace.to_string(),
                    node.name.clone(),
                ));
                true
            }
            Lookup::UnknownKind => false,
        };
        for version in self.alternate_versions(&node.uid, &node.api_version, &node.kind) {
            match self
                .lookup(&version, &node.kind, &node.namespace, &node.name)
                .await?
            {
                Lookup::Present(m) if m.uid == *node.uid => {
                    return Ok(ObservedFetch::Present(m, version));
                }
                Lookup::Uncertain => return Ok(ObservedFetch::Uncertain),
                Lookup::Present(_) | Lookup::Absent | Lookup::CrossScope => {
                    checked.insert((
                        version,
                        node.kind.to_string(),
                        node.namespace.to_string(),
                        node.name.clone(),
                    ));
                    resolved = true;
                }
                Lookup::UnknownKind => {}
            }
        }
        Ok(if resolved {
            ObservedFetch::Absent(checked)
        } else {
            ObservedFetch::UnknownKind
        })
    }

    /// Resolves a VIRTUAL (not yet observed) owner across ALL distinct
    /// `(api_version, kind, namespace, name)` coordinates referenced by its
    /// dependents, across all served versions of each kind.
    ///
    /// Only removes the virtual node when EVERY distinct referenced coordinate
    /// (re-checked atomically under the graph lock so a concurrently arriving
    /// dependent with a new coordinate is never dropped) is absent or
    /// UID-mismatched across all served versions AND [`GcState::stable_since`]
    /// still holds for `epoch` (so a new served version registered mid-flight
    /// never loses the virtual node or its blocking edges before syncing).
    async fn resolve_virtual_owner(
        &self,
        uid: &str,
        epoch: u64,
    ) -> Result<ReconcileAction, ControllerError> {
        let mut checked: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        let mut absent: BTreeSet<(String, String, String, String)> = BTreeSet::new();
        let mut any_uncertain = false;
        let mut any_kept_unverified = false;

        for _ in 0..PATCH_RETRIES {
            let pending: Vec<(String, String, String, String)> = self.state.with_graph(|g| {
                let Some(n) = g.nodes.get(uid) else {
                    return Vec::new();
                };
                if n.observed {
                    return Vec::new();
                }
                g.virtual_owner_coords(uid)
                    .into_iter()
                    .filter(|c| !checked.contains(c))
                    .collect()
            });
            if pending.is_empty() {
                break;
            }
            for coord in pending {
                let (av, kind, ns, name) = &coord;
                match self.lookup_any_version(uid, av, kind, ns, name).await? {
                    Lookup::Present(m) if m.uid == uid => {
                        let (verify, action) = self.state.with_graph(|g| {
                            g.confirm_virtual_owner(uid, av, kind, &m.namespace, &m.name)
                        });
                        self.state.enqueue_all(verify);
                        return Ok(action);
                    }
                    Lookup::Uncertain => any_uncertain = true,
                    Lookup::UnknownKind | Lookup::CrossScope => any_kept_unverified = true,
                    Lookup::Absent | Lookup::Present(_) => {
                        absent.insert(coord.clone());
                    }
                }
                checked.insert(coord);
            }
        }

        if any_uncertain {
            return Ok(ReconcileAction::Requeue);
        }
        if any_kept_unverified {
            let verify = self
                .state
                .with_graph(|g| g.dependents_referencing_coords(uid, &absent));
            self.state.enqueue_all(verify);
            return Ok(ReconcileAction::Done);
        }
        let removal = self.state.remove_virtual_if_stable(epoch, uid, &checked);
        match removal {
            Some(keys) => {
                self.state.enqueue_all(keys);
                Ok(ReconcileAction::Done)
            }
            None if !self.state.monitors_synced() => {
                Ok(ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE))
            }
            None => Ok(ReconcileAction::Requeue),
        }
    }

    /// Handles an [`ObservedFetch::Absent`] outcome for `uid`: if the node is
    /// still observed (the informer has not yet delivered its deletion event),
    /// re-enqueues dependents only when `epoch` is still stable; if it already
    /// transitioned to a virtual tombstone, ALWAYS removes it through
    /// [`GcState::remove_virtual_if_stable`] (holding `gate` before `graph`).
    fn handle_observed_absent(
        &self,
        uid: &str,
        epoch: u64,
        checked: &BTreeSet<(String, String, String, String)>,
    ) -> ReconcileAction {
        let still_observed_deps = self.state.with_graph(|g| {
            g.nodes.get(uid).filter(|n| n.observed).map(|n| {
                n.dependents
                    .iter()
                    .filter(|d| d.as_ref() != uid)
                    .map(|d| GcKey::Delete(Arc::clone(d)))
                    .collect::<Vec<_>>()
            })
        });
        if let Some(deps) = still_observed_deps {
            if !self.state.stable_since(epoch) {
                return if self.state.monitors_synced() {
                    ReconcileAction::Requeue
                } else {
                    ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE)
                };
            }
            self.state.enqueue_all(deps);
            return ReconcileAction::Done;
        }
        match self.state.remove_virtual_if_stable(epoch, uid, checked) {
            Some(keys) => {
                self.state.enqueue_all(keys);
                ReconcileAction::Done
            }
            None if !self.state.monitors_synced() => {
                ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE)
            }
            None => ReconcileAction::Requeue,
        }
    }

    /// Upstream `attemptToDeleteItem`.
    async fn attempt_to_delete(
        &self,
        uid: &str,
        epoch: u64,
        reg_gen: u64,
    ) -> Result<ReconcileAction, ControllerError> {
        let Some(node) = self.state.with_graph(|g| g.node(uid)) else {
            return Ok(ReconcileAction::Done);
        };
        if node.being_deleted && !node.deleting_dependents {
            return Ok(ReconcileAction::Done);
        }
        if !node.observed {
            return self.resolve_virtual_owner(uid, epoch).await;
        }
        let (meta, active_version) = match self.fetch_observed_for_delete(&node).await? {
            ObservedFetch::UnknownKind => return Ok(ReconcileAction::Done),
            ObservedFetch::Uncertain => return Ok(ReconcileAction::Requeue),
            ObservedFetch::Present(m, v) => (m, v),
            ObservedFetch::Absent(checked) => {
                return Ok(self.handle_observed_absent(uid, epoch, &checked));
            }
        };
        if meta.resource_version.is_empty() {
            // Unverifiable read: every write below is preconditioned on it.
            self.note_unverifiable();
            return Ok(ReconcileAction::Requeue);
        }
        let deleting_dependents =
            meta.deletion_timestamp.is_some() && has_finalizer(&meta, FINALIZER_FOREGROUND);
        if meta.deletion_timestamp.is_some() && !deleting_dependents {
            return Ok(ReconcileAction::Done);
        }
        if deleting_dependents {
            return self
                .process_deleting_dependents(&node, epoch, reg_gen)
                .await;
        }
        if meta.owner_references.is_empty() {
            return Ok(ReconcileAction::Done);
        }
        let c = self.classify(&node, &meta.owner_references).await?;
        // Any discovery or monitor gate transition during owner classification
        // invalidates a 404/dangling verdict (e.g. an owner lookup against a
        // retired CRD plural while the replacement plural was established).
        if !self.state.stable_since(epoch) || self.registry.generation() != reg_gen {
            return Ok(self.requeue_after_transition());
        }
        if c.namespaced_owner_of_cluster_scoped {
            // Invalid and uncollectable; retrying can never resolve it.
            return Ok(ReconcileAction::Done);
        }
        if !c.solid.is_empty() {
            if c.dangling.is_empty() && c.waiting.is_empty() {
                return Ok(ReconcileAction::Done);
            }
            let drop_refs: Vec<&OwnerReference> =
                c.dangling.iter().chain(c.waiting.iter()).collect();
            let keep: Vec<OwnerReference> = meta
                .owner_references
                .iter()
                .filter(|r| !drop_refs.iter().any(|d| same_owner_ref_entry(r, d)))
                .cloned()
                .collect();
            if keep.len() == meta.owner_references.len() {
                return Ok(ReconcileAction::Done);
            }
            // Computed from `meta`: the `resourceVersion` precondition makes a
            // concurrent ownerReference change fail with 409 → requeue and
            // reclassify against fresh state, while `(epoch, reg_gen)` aborts
            // the PATCH at the dispatch boundary if discovery/monitors
            // transitioned after owner classification started. A `404` (the
            // addressed version retired after the read) is re-decided across
            // all surviving served versions, never assumed done.
            self.state.dispatch_pause_point().await;
            return match self
                .patch_meta(
                    &node,
                    &active_version,
                    owner_refs_patch(&keep, &node.uid, &meta.resource_version),
                    (epoch, reg_gen),
                )
                .await?
            {
                Patched::Applied => Ok(ReconcileAction::Done),
                Patched::Aborted => Ok(self.requeue_after_transition()),
                Patched::NotFound => Ok(ReconcileAction::Requeue),
            };
        }
        if !c.waiting.is_empty() && !node.dependents.is_empty() {
            let cyclic: Vec<GcNode> = self.state.with_graph(|g| {
                g.dependents(&node.uid)
                    .into_iter()
                    .filter(|d| d.deleting_dependents && g.is_true_cycle(&node.uid, &d.uid))
                    .collect()
            });
            for dep in &cyclic {
                self.state
                    .stats
                    .cycles_detected
                    .fetch_add(1, Ordering::Relaxed);
                if !self.unblock(dep, &node.uid, (epoch, reg_gen)).await? {
                    // A transition since classification: never DELETE (or
                    // keep unblocking) on a stale decision; re-decide.
                    return Ok(self.requeue_after_transition());
                }
            }
            return self
                .delete_node(&node, &active_version, &meta, "Foreground", epoch, reg_gen)
                .await;
        }
        let policy = if has_finalizer(&meta, FINALIZER_ORPHAN) {
            "Orphan"
        } else if has_finalizer(&meta, FINALIZER_FOREGROUND) || !c.waiting.is_empty() {
            "Foreground"
        } else {
            "Background"
        };
        self.delete_node(&node, &active_version, &meta, policy, epoch, reg_gen)
            .await
    }

    /// Upstream `attemptToOrphanWorker` / `orphanDependents`.
    async fn attempt_to_orphan(
        &self,
        uid: &str,
        epoch: u64,
        reg_gen: u64,
    ) -> Result<ReconcileAction, ControllerError> {
        let Some(owner) = self.state.with_graph(|g| g.node(uid)) else {
            return Ok(ReconcileAction::Done);
        };
        let deps = self.state.with_graph(|g| g.dependents(uid));
        for dep in deps.iter().filter(|d| d.uid.as_ref() != uid) {
            match self
                .edit_owner_refs(dep, (epoch, reg_gen), |refs| {
                    refs.iter()
                        .any(|r| r.uid == uid)
                        .then(|| refs.iter().filter(|r| r.uid != uid).cloned().collect())
                })
                .await?
            {
                Edited::Applied => {
                    self.state.stats.orphaned.fetch_add(1, Ordering::Relaxed);
                }
                Edited::Unchanged => {}
                Edited::Aborted => return Ok(self.requeue_after_transition()),
            }
        }
        if !self
            .remove_finalizer(&owner, FINALIZER_ORPHAN, epoch, reg_gen)
            .await?
        {
            return Ok(ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE));
        }
        Ok(ReconcileAction::Done)
    }
}

impl<C, S> Reconciler<GcKey> for GarbageCollector<C, S>
where
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    async fn reconcile(
        &self,
        key: GcKey,
        _ctx: &ReconcileContext,
    ) -> Result<ReconcileAction, ControllerError> {
        // Every report enqueues its dependent, so draining here emits each
        // one promptly (upstream records it inline in the graph builder).
        for r in self
            .state
            .with_graph(DependencyGraph::take_invalid_namespace_refs)
        {
            self.ctx.emit_event(
                "garbage-collector-controller",
                r.involved,
                "Warning",
                "OwnerRefInvalidNamespace",
                r.message,
            );
        }
        if !self.state.monitors_synced() {
            self.state.reconcile_typed_gates();
        }
        // Epoch + discovery generation FIRST, gate second: a registration or
        // discovery transition racing this check either shows up as an
        // unsynced gate here or invalidates any in-flight owner lookup,
        // dependent DELETE, ownerReference PATCH, or GC finalizer removal.
        let reg_gen = self.registry.generation();
        let epoch = self.state.sync_epoch();
        if !self.state.monitors_synced() {
            return Ok(ReconcileAction::RequeueAfter(MONITOR_SYNC_REQUEUE));
        }
        match key {
            GcKey::Delete(uid) => self.attempt_to_delete(&uid, epoch, reg_gen).await,
            GcKey::Orphan(uid) => self.attempt_to_orphan(&uid, epoch, reg_gen).await,
        }
    }
}

/// Registers kind `T` with the garbage collector: its informer feeds the
/// [`DependencyGraph`] inline and enqueues resulting work items.
///
/// Callers should configure `InformerConfig::with_track_relist_keys(true)` on
/// `informer` so [`GcState::reconcile_typed_gates`] can verify relist absence.
pub fn watch_kind<T, C, S>(
    ctrl: &Controller<GcKey, GarbageCollector<C, S>>,
    informer: &SharedIndexInformer<Kube<T>>,
) where
    T: ApiKind,
    C: RkClient + Clone + 'static,
    S: WriteSink + Clone + 'static,
{
    let state = ctrl.reconciler().state();
    let lister_snap = informer.lister();
    let lister_get = informer.lister();
    let lister_gen = informer.lister();
    let inf_synced = informer.clone();
    let informer_id = state.register_typed_cache(
        T::API_VERSION,
        T::KIND,
        Arc::new(move || {
            if !inf_synced.has_synced() {
                return None;
            }
            let snap = lister_snap.snapshot();
            let generation = snap.generation();
            let relist_generation = snap.relist_generation();
            let last_relist_rv = snap.last_relist_resource_version().to_owned();
            let last_write_was_relist = snap.last_write_was_relist();
            let items = snap
                .list_all()
                .into_iter()
                .map(|o| o.meta().clone())
                .collect();
            let last_relist_contains: TypedCacheRelistContains =
                Arc::new(move |ns, name| snap.last_relist_contains(ns, name));
            Some(TypedCacheSnapshotData {
                generation,
                relist_generation,
                last_relist_rv,
                last_write_was_relist,
                last_relist_contains,
                items,
            })
        }),
        Arc::new(move |ns, name| lister_get.get(ns, name).map(|o| o.meta().clone())),
        Arc::new(move || {
            let snap = lister_gen.snapshot();
            TypedCacheGens {
                generation: snap.generation(),
                relist_generation: snap.relist_generation(),
                last_relist_rv: snap.last_relist_resource_version().to_owned(),
                last_write_was_relist: snap.last_write_was_relist(),
            }
        }),
    );
    ctrl.watch_informer_many(informer, move |ev| {
        // UID-less objects can not enter the graph: gate the collector
        // until a later observation replaces them (fail closed); the gate
        // is lowered only after the graph reflects the replacement.
        let (meta, old, deleted) = match ev {
            InformerEvent::Added(o) | InformerEvent::Resync(o) => (o.meta(), None, false),
            InformerEvent::Modified { old, new } => (new.meta(), Some(old.meta()), false),
            InformerEvent::Deleted(o) => (o.meta(), None, true),
        };
        let keys =
            state.observe_typed_from(informer_id, T::API_VERSION, T::KIND, meta, old, deleted);
        if !state.monitors_synced() {
            state.reconcile_typed_gates();
        }
        keys
    });
}

/// Summary of the dependency graph for diagnostics: `kind -> node count`.
#[must_use]
pub fn graph_summary(state: &GcState) -> BTreeMap<String, usize> {
    state.with_graph(|g| {
        let mut out = BTreeMap::new();
        for n in g.nodes.values() {
            *out.entry(n.kind.to_string()).or_insert(0) += 1;
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_meta::Time;

    fn meta(uid: &str, owners: &[(&str, bool)]) -> ObjectMeta {
        ObjectMeta {
            uid: uid.to_owned(),
            name: uid.to_owned(),
            namespace: "ns".to_owned(),
            owner_references: owners
                .iter()
                .map(|(o, block)| OwnerReference {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                    name: (*o).to_owned(),
                    uid: (*o).to_owned(),
                    controller: None,
                    block_owner_deletion: Some(*block),
                })
                .collect(),
            ..ObjectMeta::default()
        }
    }

    /// CD6: upstream `reportInvalidNamespaceOwnerRef` (graph_builder.go:478
    /// "good parent -> bad child" and :746 "bad child -> good parent"):
    /// a dependent referencing an OBSERVED namespaced owner from another
    /// namespace, or from cluster scope, yields exactly one Warning
    /// `OwnerRefInvalidNamespace` report on the dependent.
    #[test]
    fn invalid_namespace_owner_refs_are_reported() {
        let in_ns = |m: ObjectMeta, ns: &str| ObjectMeta {
            namespace: ns.to_owned(),
            ..m
        };
        let want = |ns: &str| InvalidNamespaceRef {
            involved: ObjectReference {
                kind: "ConfigMap".to_owned(),
                api_version: "v1".to_owned(),
                namespace: ns.to_owned(),
                name: "d-x".to_owned(),
                uid: "d-x".to_owned(),
                ..ObjectReference::default()
            },
            message: format!(
                "ownerRef [v1/ConfigMap, namespace: {ns}, name: o-x, uid: o-x] does not exist in namespace {ns:?}"
            ),
        };
        // Owner first, then a cross-namespace / cluster-scoped dependent.
        for ns in ["cd-gc2", ""] {
            let mut g = DependencyGraph::new();
            g.observe(&in_ns(meta("o-x", &[]), "cd-gc"), None, "v1", "ConfigMap");
            let keys = g.observe(
                &in_ns(meta("d-x", &[("o-x", false)]), ns),
                None,
                "v1",
                "ConfigMap",
            );
            assert!(keys.contains(&GcKey::Delete(Arc::from("d-x"))), "{keys:?}");
            assert_eq!(g.take_invalid_namespace_refs(), vec![want(ns)], "{ns:?}");
            assert!(g.take_invalid_namespace_refs().is_empty(), "drained");
        }
        // Dependent first (virtual owner), then the owner is observed.
        let mut g = DependencyGraph::new();
        g.observe(
            &in_ns(meta("d-x", &[("o-x", false)]), "cd-gc2"),
            None,
            "v1",
            "ConfigMap",
        );
        assert!(g.take_invalid_namespace_refs().is_empty());
        g.observe(&in_ns(meta("o-x", &[]), "cd-gc"), None, "v1", "ConfigMap");
        assert_eq!(g.take_invalid_namespace_refs(), vec![want("cd-gc2")]);
        // Same namespace, or a cluster-scoped owner: valid, no report.
        let mut g = DependencyGraph::new();
        g.observe(&in_ns(meta("o-x", &[]), "cd-gc"), None, "v1", "ConfigMap");
        g.observe(
            &in_ns(meta("d-x", &[("o-x", false)]), "cd-gc"),
            None,
            "v1",
            "ConfigMap",
        );
        g.observe(&in_ns(meta("o-c", &[]), ""), None, "v1", "ConfigMap");
        g.observe(
            &in_ns(meta("d-c", &[("o-c", false)]), "any"),
            None,
            "v1",
            "ConfigMap",
        );
        assert!(g.take_invalid_namespace_refs().is_empty());
    }

    #[test]
    fn virtual_owner_is_created_and_enqueued() {
        let mut g = DependencyGraph::new();
        let keys = g.observe(&meta("child", &[("parent", true)]), None, "v1", "ConfigMap");
        assert_eq!(keys, vec![GcKey::Delete(Arc::from("parent"))]);
        assert!(g.node("parent").is_some_and(|n| !n.observed));
        let keys = g.remove_virtual("parent");
        assert_eq!(keys, vec![GcKey::Delete(Arc::from("child"))]);
        assert!(g.node("parent").is_none());
    }

    #[test]
    fn cycles_are_detected_without_hanging() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("a", &[("b", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("b", &[("a", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("s", &[("s", true)]), None, "v1", "ConfigMap");
        let cycles = g.detect_cycles();
        assert_eq!(cycles.len(), 2, "{cycles:?}");
        assert!(g.blocking_path_exists("a", "b"));
        assert!(g.blocking_path_exists("b", "a"));
        assert!(g.blocking_dependents("s").is_empty());
        assert_eq!(g.blocking_dependents("a").len(), 1);
    }

    #[test]
    fn foreground_transition_enqueues_dependents_and_owner() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        g.observe(&meta("dep", &[("owner", true)]), None, "v1", "ConfigMap");
        let mut deleting = meta("owner", &[]);
        deleting.deletion_timestamp = Some(Time::from_unix_seconds(1));
        deleting.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
        let keys = g.observe(&deleting, Some(&meta("owner", &[])), "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))));
        assert!(keys.contains(&GcKey::Delete(Arc::from("owner"))));
        assert!(g.node("owner").is_some_and(|n| n.deleting_dependents));
        let keys = g.observe_deleted(&meta("dep", &[("owner", true)]));
        assert!(keys.contains(&GcKey::Delete(Arc::from("owner"))));
        assert!(g.blocking_dependents("owner").is_empty());
    }

    #[test]
    fn only_true_cycles_are_broken_never_acyclic_chains() {
        // a <- b <- c (c owned by b, b owned by a), all blocking.
        let mut g = DependencyGraph::new();
        g.observe(&meta("a", &[]), None, "v1", "ConfigMap");
        g.observe(&meta("b", &[("a", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("c", &[("b", true)]), None, "v1", "ConfigMap");
        assert!(!g.is_true_cycle("a", "b"));
        assert!(!g.is_true_cycle("b", "c"));
        // x <-> y is a real loop.
        g.observe(&meta("x", &[("y", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("y", &[("x", true)]), None, "v1", "ConfigMap");
        assert!(g.is_true_cycle("x", "y"));
        assert!(g.is_true_cycle("y", "x"));
        // A non-blocking back reference does not close a blocking loop.
        g.observe(&meta("p", &[("q", false)]), None, "v1", "ConfigMap");
        g.observe(&meta("q", &[("p", true)]), None, "v1", "ConfigMap");
        assert!(!g.is_true_cycle("p", "q"));
    }

    #[test]
    fn remove_virtual_excludes_self_and_yields_each_dependent() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("d1", &[("v", true)]), None, "v1", "ConfigMap");
        g.observe(&meta("d2", &[("v", false)]), None, "v1", "ConfigMap");
        let mut keys = g.remove_virtual("v");
        keys.sort_by(|a, b| format!("{a:?}").cmp(&format!("{b:?}")));
        assert_eq!(
            keys,
            vec![
                GcKey::Delete(Arc::from("d1")),
                GcKey::Delete(Arc::from("d2"))
            ]
        );
        // A self-referencing node never re-enqueues itself.
        g.observe(&meta("s", &[("s", true)]), None, "v1", "ConfigMap");
        assert!(g.remove_virtual("s").is_empty());
    }

    #[test]
    fn observed_owner_in_other_namespace_is_never_wired() {
        let mut g = DependencyGraph::new();
        let mut owner = meta("owner", &[]);
        owner.namespace = "other".to_owned();
        g.observe(&owner, None, "v1", "ConfigMap");
        let keys = g.observe(&meta("dep", &[("owner", true)]), None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))), "{keys:?}");
        assert!(g.dependents("owner").is_empty());
        assert!(g.blocking_dependents("owner").is_empty());
        // A virtual owner later observed in another namespace drops the edge.
        let mut g = DependencyGraph::new();
        g.observe(&meta("dep", &[("late", true)]), None, "v1", "ConfigMap");
        let mut late = meta("late", &[]);
        late.namespace = "elsewhere".to_owned();
        let keys = g.observe(&late, None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))), "{keys:?}");
        assert!(g.dependents("late").is_empty());
    }

    /// R2 P2-3: an ownerRef whose UID matches an OBSERVED owner but whose
    /// name (or kind / group) disagrees is never wired as an edge; the
    /// dependent is enqueued for live verification instead.
    #[test]
    fn r2_p2_3_owner_ref_coordinates_must_match_the_observed_owner() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        let mut dep = meta("dep", &[("owner", true)]);
        if let Some(r) = dep.owner_references.first_mut() {
            r.name = "someone-else".to_owned();
        }
        let keys = g.observe(&dep, None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))), "{keys:?}");
        assert!(g.dependents("owner").is_empty());
        assert!(g.blocking_dependents("owner").is_empty());
        // Same name, different kind: not wired either.
        let mut dep2 = meta("dep2", &[("owner", true)]);
        if let Some(r) = dep2.owner_references.first_mut() {
            r.kind = "Secret".to_owned();
        }
        let keys = g.observe(&dep2, None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep2"))), "{keys:?}");
        assert!(g.dependents("owner").is_empty());
        // Matching coordinates are wired.
        let ok = meta("ok", &[("owner", true)]);
        g.observe(&ok, None, "v1", "ConfigMap");
        assert_eq!(g.dependents("owner").len(), 1);
        // A virtual owner observed under other coordinates drops the edge.
        let mut g = DependencyGraph::new();
        g.observe(&meta("child", &[("late", true)]), None, "v1", "ConfigMap");
        let mut late = meta("late", &[]);
        late.name = "renamed".to_owned();
        let keys = g.observe(&late, None, "v1", "ConfigMap");
        assert!(
            keys.contains(&GcKey::Delete(Arc::from("child"))),
            "{keys:?}"
        );
        assert!(g.dependents("late").is_empty());
    }

    /// R2 P2-2: virtual owners are found by API group + kind (any version)
    /// so they can be requeued once a monitor of that kind syncs.
    #[test]
    fn r2_p2_2_virtual_owner_keys_by_group_and_kind() {
        let mut g = DependencyGraph::new();
        let mut dep = meta("dep", &[]);
        dep.owner_references = vec![OwnerReference {
            api_version: "example.com/v1beta1".to_owned(),
            kind: "Widget".to_owned(),
            name: "w".to_owned(),
            uid: "w-uid".to_owned(),
            controller: None,
            block_owner_deletion: None,
        }];
        g.observe(&dep, None, "v1", "ConfigMap");
        assert_eq!(
            g.virtual_owner_keys("example.com/v1", "Widget"),
            vec![GcKey::Delete(Arc::from("w-uid"))]
        );
        assert!(g.virtual_owner_keys("other.com/v1", "Widget").is_empty());
        assert!(g.virtual_owner_keys("example.com/v1", "Gadget").is_empty());
        // Observed nodes are never reported.
        assert!(g.virtual_owner_keys("v1", "ConfigMap").is_empty());
    }

    /// R2 P2-1: a new leadership term re-verifies every observed dependent
    /// that still has owner references (work queued just before lease loss
    /// was discarded with the old queue).
    #[test]
    fn r2_p2_1_reseed_includes_observed_dependents_with_owners() {
        let state = GcState::default();
        state.with_graph(|g| {
            g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
            g.observe(&meta("dep", &[("owner", false)]), None, "v1", "ConfigMap");
            g.observe(&meta("lonely", &[]), None, "v1", "ConfigMap");
        });
        let keys = state.reseed_keys();
        assert!(keys.contains(&GcKey::Delete(Arc::from("dep"))), "{keys:?}");
        assert!(
            !keys.contains(&GcKey::Delete(Arc::from("lonely"))),
            "{keys:?}"
        );
        assert!(
            !keys.contains(&GcKey::Delete(Arc::from("owner"))),
            "{keys:?}"
        );
    }

    #[test]
    fn patches_are_upstream_shaped() {
        let p = finalizers_patch(&[], "7");
        assert_eq!(
            p,
            br#"{"metadata":{"resourceVersion":"7","finalizers":[]}}"#
        );
        let p = owner_refs_patch(&[], "u", "9");
        assert_eq!(
            p,
            br#"{"metadata":{"ownerReferences":[],"uid":"u","resourceVersion":"9"}}"#
        );
    }

    /// R3 P1-7: correcting a blocking ownerReference's name under the SAME
    /// UID re-evaluates the edge, wiring the now-valid blocker; breaking it
    /// again unwires it.
    #[test]
    fn r3_p1_7_corrected_owner_ref_identity_rewires_the_edge() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        let good = meta("dep", &[("owner", true)]);
        let mut bad = good.clone();
        if let Some(r) = bad.owner_references.first_mut() {
            r.name = "typo".to_owned();
        }
        g.observe(&bad, None, "v1", "ConfigMap");
        assert!(g.blocking_dependents("owner").is_empty());
        g.observe(&good, Some(&bad), "v1", "ConfigMap");
        assert_eq!(
            g.blocking_dependents("owner").len(),
            1,
            "corrected ref not wired"
        );
        // Breaking the identity again (kind) unwires it.
        let mut wrong_kind = good.clone();
        if let Some(r) = wrong_kind.owner_references.first_mut() {
            r.kind = "Secret".to_owned();
        }
        g.observe(&wrong_kind, Some(&good), "v1", "ConfigMap");
        assert!(g.blocking_dependents("owner").is_empty());
        // Toggling blockOwnerDeletion keeps a single, correct edge.
        let mut unblocked = good.clone();
        if let Some(r) = unblocked.owner_references.first_mut() {
            r.block_owner_deletion = Some(false);
        }
        g.observe(&good, Some(&wrong_kind), "v1", "ConfigMap");
        g.observe(&unblocked, Some(&good), "v1", "ConfigMap");
        assert_eq!(g.dependents("owner").len(), 1);
        assert!(g.blocking_dependents("owner").is_empty());
        g.observe(&good, Some(&unblocked), "v1", "ConfigMap");
        assert_eq!(g.blocking_dependents("owner").len(), 1);
    }

    /// R3 P1-6: a UID observed through two served versions stays in the
    /// graph (and keeps blocking) until BOTH stop observing it.
    #[test]
    fn r3_p1_6_node_survives_until_every_observer_lets_go() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        let w = meta("w", &[("owner", true)]);
        g.observe(&w, None, "example.com/v1", "Widget");
        g.observe(&w, None, "example.com/v2", "Widget");
        // Withdrawing the version the node is addressed through switches
        // it to v2 and re-enqueues it (R4 P2-8).
        assert_eq!(
            g.observe_deleted_by("example.com/v1", &w),
            vec![GcKey::Delete(Arc::from("w"))]
        );
        let node = g.node("w");
        assert!(node.as_ref().is_some_and(|n| n.observed
            && n.api_version.as_ref() == "example.com/v2"
            && n.observations.len() == 1));
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        // A repeated withdrawal by the same version changes nothing.
        assert!(g.observe_deleted_by("example.com/v1", &w).is_empty());
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        let keys = g.observe_deleted_by("example.com/v2", &w);
        assert!(g.node("w").is_none());
        assert!(g.blocking_dependents("owner").is_empty());
        assert!(keys.is_empty() || keys.iter().all(|k| matches!(k, GcKey::Delete(_))));
    }

    fn widget_dep(rv: &str, block: bool) -> ObjectMeta {
        let mut m = meta("w", &[("owner", block)]);
        m.resource_version = rv.to_owned();
        m
    }

    /// R4 P1-7 (Astra's exact sequence): `v2` delivers
    /// `blockOwnerDeletion: true`, a STALE `v1` observation then delivers
    /// `false`, and `v1` retires — the owner stays blocked throughout.
    #[test]
    fn r4_p1_7_stale_version_never_overwrites_newer_blocking_edge() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        g.observe(&widget_dep("10", false), None, "example.com/v1", "Widget");
        g.observe(&widget_dep("10", false), None, "example.com/v2", "Widget");
        assert!(g.blocking_dependents("owner").is_empty());
        g.observe(
            &widget_dep("20", true),
            Some(&widget_dep("10", false)),
            "example.com/v2",
            "Widget",
        );
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        // Stale v1 delivery (older RV) must not unblock.
        g.observe(&widget_dep("10", false), None, "example.com/v1", "Widget");
        assert_eq!(
            g.blocking_dependents("owner").len(),
            1,
            "stale v1 unblocked"
        );
        // v1 retires: only v2's exact observation remains.
        g.observe_deleted_by("example.com/v1", &widget_dep("10", false));
        assert_eq!(
            g.blocking_dependents("owner").len(),
            1,
            "v1 retirement unblocked"
        );
        let n = g.node("w");
        assert!(
            n.as_ref()
                .is_some_and(|n| n.api_version.as_ref() == "example.com/v2"
                    && n.observations.len() == 1
                    && n.owners.iter().all(blocks))
        );
        // A NEWER v1 observation does win (and unblocks).
        g.observe(&widget_dep("30", false), None, "example.com/v1", "Widget");
        assert!(g.blocking_dependents("owner").is_empty());
    }

    /// R4 P1-7: incomparable resourceVersions union blocking protection.
    #[test]
    fn r4_p1_7_incomparable_versions_union_blocking() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        g.observe(&widget_dep("", true), None, "example.com/v2", "Widget");
        g.observe(
            &widget_dep("opaque", false),
            None,
            "example.com/v1",
            "Widget",
        );
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        g.observe_deleted_by("example.com/v2", &widget_dep("", true));
        assert!(g.blocking_dependents("owner").is_empty());
    }

    /// R4 P2-8: switching a node to a surviving version re-enqueues it and
    /// every foreground-deleting owner it references.
    #[test]
    fn r4_p2_8_version_switch_requeues_node_and_deleting_owners() {
        let mut g = DependencyGraph::new();
        let mut owner = meta("owner", &[]);
        g.observe(&owner, None, "v1", "ConfigMap");
        g.observe(&widget_dep("5", true), None, "example.com/v1", "Widget");
        g.observe(&widget_dep("5", true), None, "example.com/v2", "Widget");
        assert!(
            g.node("w")
                .is_some_and(|n| n.api_version.as_ref() == "example.com/v1")
        );
        let old = owner.clone();
        owner.deletion_timestamp = Some(Time::from_unix_seconds(1));
        owner.finalizers = vec![FINALIZER_FOREGROUND.to_owned()];
        g.observe(&owner, Some(&old), "v1", "ConfigMap");
        let keys = g.observe_deleted_by("example.com/v1", &widget_dep("5", true));
        assert!(keys.contains(&GcKey::Delete(Arc::from("w"))), "{keys:?}");
        assert!(
            keys.contains(&GcKey::Delete(Arc::from("owner"))),
            "{keys:?}"
        );
        assert!(
            g.node("w")
                .is_some_and(|n| n.api_version.as_ref() == "example.com/v2")
        );
        // Withdrawing a version the node is NOT addressed through is quiet.
        g.observe(&widget_dep("5", true), None, "example.com/v3", "Widget");
        assert!(
            g.observe_deleted_by("example.com/v3", &widget_dep("5", true))
                .is_empty()
        );
    }

    /// R4 P1-4: a typed object without `metadata.uid` gates the collector
    /// (bumping the epoch) until it is replaced or deleted.
    #[test]
    fn r4_p1_4_uid_less_typed_object_gates_until_replaced() {
        let state = GcState::default();
        let e0 = state.sync_epoch();
        let mut blank = meta("p", &[]);
        blank.uid.clear();
        state.note_typed_integrity("v1", "Pod", &blank, false);
        assert!(!state.monitors_synced());
        assert!(!state.stable_since(e0));
        // A second UID-less object (or a repeat) does not double-count.
        let mut blank2 = meta("q", &[]);
        blank2.uid.clear();
        state.note_typed_integrity("v1", "Pod", &blank2, false);
        state.note_typed_integrity("v1", "Pod", &blank, false);
        state.note_typed_integrity("v1", "Pod", &meta("p", &[]), false);
        assert!(!state.monitors_synced(), "q is still UID-less");
        state.note_typed_integrity("v1", "Pod", &blank2, true);
        assert!(state.monitors_synced());
        assert_eq!(state.stats.integrity_violations.load(Ordering::Relaxed), 2);
    }

    /// R4 P1-5: a gate raised before the dispatch boundary aborts the
    /// dispatch WITHOUT polling it; a stable epoch dispatches.
    #[test]
    fn r4_p1_5_dispatch_is_gated_atomically() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("runtime: {e}"));
        let state = GcState::default();
        let epoch = state.sync_epoch();
        let polled = Arc::new(AtomicUsize::new(0));
        let p = Arc::clone(&polled);
        let sent = rt.block_on(state.dispatch_if_stable(epoch, async move {
            p.fetch_add(1, Ordering::SeqCst);
            7
        }));
        assert_eq!(sent, Some(7));
        state.monitor_started();
        state.monitor_synced();
        let p = Arc::clone(&polled);
        let sent = rt.block_on(state.dispatch_if_stable(epoch, async move {
            p.fetch_add(1, Ordering::SeqCst);
            7
        }));
        assert_eq!(sent, None);
        assert_eq!(
            polled.load(Ordering::SeqCst),
            1,
            "aborted dispatch was polled"
        );
    }

    /// R3 P1-5: raising any monitor gate bumps the sync epoch, so a
    /// decision made under an older epoch is no longer `stable_since`.
    #[test]
    fn r3_p1_5_gate_raise_invalidates_older_decisions() {
        let state = GcState::default();
        let e0 = state.sync_epoch();
        assert!(state.stable_since(e0));
        state.monitor_started();
        assert!(!state.stable_since(e0));
        state.monitor_synced();
        assert!(state.monitors_synced());
        assert!(
            !state.stable_since(e0),
            "a gate raised and lowered after the scan must still abort it"
        );
        assert!(state.stable_since(state.sync_epoch()));
    }

    /// Future returning `Pending` on its FIRST poll (e.g. loading TLS
    /// credentials) and "sending" the PATCH only on a later poll.
    struct PendingOnce {
        polls: Arc<AtomicUsize>,
        sent: Arc<AtomicUsize>,
    }

    impl Future for PendingOnce {
        type Output = u8;
        fn poll(self: core::pin::Pin<&mut Self>, cx: &mut core::task::Context<'_>) -> Poll<u8> {
            if self.polls.fetch_add(1, Ordering::SeqCst) == 0 {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.sent.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(7)
        }
    }

    /// R5 P1-1: the PATCH future returns `Pending` before sending; a kind
    /// holding a blocker is registered during that pause; the NEXT poll
    /// must abort (dropping the future) WITHOUT sending the PATCH.
    #[test]
    fn r5_p1_1_every_dispatch_poll_rechecks_the_gate() {
        let registry = ResourceRegistry::empty();
        let state = GcState::default();
        let _guard = crate::gc_monitor::install_gate(&registry, &state, &[]);
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        let (polls, sent) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));

        // Control: a stable epoch dispatches on the second poll.
        let epoch = state.sync_epoch();
        let fut = state.dispatch_if_stable(
            epoch,
            PendingOnce {
                polls: Arc::clone(&polls),
                sent: Arc::clone(&sent),
            },
        );
        let mut fut = core::pin::pin!(fut);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Some(7)));
        assert_eq!(sent.load(Ordering::SeqCst), 1);

        // Registration between the first (Pending) poll and the next one.
        polls.store(0, Ordering::SeqCst);
        sent.store(0, Ordering::SeqCst);
        let epoch = state.sync_epoch();
        let fut = state.dispatch_if_stable(
            epoch,
            PendingOnce {
                polls: Arc::clone(&polls),
                sent: Arc::clone(&sent),
            },
        );
        let mut fut = core::pin::pin!(fut);
        assert!(fut.as_mut().poll(&mut cx).is_pending());
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        registry.register(ResourceInfo::new(
            "example.com",
            "v1",
            "widgets",
            "Widget",
            true,
        ));
        assert!(!state.stable_since(epoch));
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(None));
        assert_eq!(
            sent.load(Ordering::SeqCst),
            0,
            "PATCH sent after the gate rose"
        );
        assert_eq!(polls.load(Ordering::SeqCst), 1, "inner future polled again");
    }

    /// R5 P1-2: repairing the LAST UID-less blocker must publish the
    /// repaired object and its blocking edge BEFORE the typed-integrity gate
    /// is lowered. While the graph lock is held (a worker mid-scan), the
    /// repair must keep the gate raised.
    #[test]
    fn r5_p1_2_gate_lowers_only_after_graph_reflects_the_repair() {
        let state = GcState::default();
        state.observe_typed("v1", "ConfigMap", &meta("owner", &[]), None, false);
        let repaired = meta("b", &[("owner", true)]);
        let mut blank = repaired.clone();
        blank.uid.clear();
        state.observe_typed("v1", "ConfigMap", &blank, None, false);
        assert!(!state.monitors_synced());
        let held = state.graph.lock().unwrap_or_else(PoisonError::into_inner);
        let s2 = state.clone();
        let r2 = repaired;
        let t = std::thread::spawn(move || {
            s2.observe_typed("v1", "ConfigMap", &r2, Some(&blank), false);
        });
        std::thread::sleep(Duration::from_millis(150));
        assert!(
            !state.monitors_synced(),
            "gate lowered before the repaired blocker reached the graph"
        );
        drop(held);
        t.join()
            .unwrap_or_else(|_| panic!("observer thread panicked"));
        assert!(state.monitors_synced());
        assert_eq!(
            state.with_graph(|g| g.blocking_dependents("owner").len()),
            1
        );
    }

    /// R5 P1-3 (Astra's exact sequence): `v1` reports the OLD wrong owner
    /// name and `v2` the corrected one, both blocking, opaque RVs; `v1`
    /// retires and the owner must stay blocked (either delivery order).
    #[test]
    fn r5_p1_3_withdrawing_incomparable_observation_keeps_surviving_edge() {
        for v1_first in [true, false] {
            let mut g = DependencyGraph::new();
            g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
            let mut right = meta("w", &[("owner", true)]);
            "opaque-b".clone_into(&mut right.resource_version);
            let mut wrong = right.clone();
            "opaque-a".clone_into(&mut wrong.resource_version);
            if let Some(r) = wrong.owner_references.first_mut() {
                "typo".clone_into(&mut r.name);
            }
            if v1_first {
                g.observe(&wrong, None, "example.com/v1", "Widget");
                g.observe(&right, None, "example.com/v2", "Widget");
            } else {
                g.observe(&right, None, "example.com/v2", "Widget");
                g.observe(&wrong, None, "example.com/v1", "Widget");
            }
            assert_eq!(g.blocking_dependents("owner").len(), 1);
            g.observe_deleted_by("example.com/v1", &wrong);
            assert_eq!(
                g.blocking_dependents("owner").len(),
                1,
                "v1 retirement dropped v2's blocking edge (v1_first={v1_first})"
            );
            assert!(
                g.node("w").is_some_and(|n| n.owners.len() == 1
                    && n.owners.iter().all(|r| r.name == "owner" && blocks(r)))
            );
        }
    }

    /// R5 P1-4: a stale observation from the SAME observer (startup queue
    /// seeding replaying RV 10 after the informer delivered RV 11) never
    /// overwrites the newer one; equal and newer RVs still apply.
    #[test]
    fn r5_p1_4_stale_same_version_observation_is_ignored() {
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        g.observe(&widget_dep("11", true), None, "v1", "ConfigMap");
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        assert!(
            g.observe(&widget_dep("10", false), None, "v1", "ConfigMap")
                .is_empty()
        );
        assert_eq!(
            g.blocking_dependents("owner").len(),
            1,
            "RV 10 overwrote RV 11"
        );
        assert!(g.node("w").is_some_and(|n| {
            n.observations
                .get(&ObservationKey::new(0, "v1"))
                .is_some_and(|o| o.resource_version == "11")
        }));
        g.observe(&widget_dep("11", true), None, "v1", "ConfigMap");
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        g.observe(&widget_dep("12", false), None, "v1", "ConfigMap");
        assert!(
            g.blocking_dependents("owner").is_empty(),
            "newer RV ignored"
        );
        // Opaque RVs are never ordered.
        g.observe(&widget_dep("x", true), None, "v1", "ConfigMap");
        assert_eq!(g.blocking_dependents("owner").len(), 1);
    }

    /// R5 P1-6: a live read's identity needs a non-empty UID and EXACTLY
    /// the requested name and namespace.
    #[test]
    fn r5_p1_6_live_read_identity_is_strict() {
        let m = meta("u", &[]);
        assert!(identity_verified(&m, "u", "ns"));
        assert!(!identity_verified(&m, "other", "ns"));
        assert!(!identity_verified(&m, "u", "other"));
        assert!(!identity_verified(&m, "u", ""));
        let mut blank = m;
        blank.uid.clear();
        assert!(!identity_verified(&blank, "u", "ns"));
    }

    /// R5 P2-8: withdrawing the version an ORPHANING node is addressed
    /// through re-enqueues its orphan work item as well.
    #[test]
    fn r5_p2_8_version_switch_requeues_orphaning_node() {
        let mut g = DependencyGraph::new();
        let mut owner = meta("o", &[]);
        "5".clone_into(&mut owner.resource_version);
        g.observe(&owner, None, "example.com/v1", "Widget");
        g.observe(&owner, None, "example.com/v2", "Widget");
        let old = owner.clone();
        owner.deletion_timestamp = Some(Time::from_unix_seconds(1));
        owner.finalizers = vec![FINALIZER_ORPHAN.to_owned()];
        "6".clone_into(&mut owner.resource_version);
        g.observe(&owner, Some(&old), "example.com/v1", "Widget");
        g.observe(&owner, Some(&old), "example.com/v2", "Widget");
        let keys = g.observe_deleted_by("example.com/v1", &owner);
        assert!(keys.contains(&GcKey::Delete(Arc::from("o"))), "{keys:?}");
        assert!(keys.contains(&GcKey::Orphan(Arc::from("o"))), "{keys:?}");
        // A non-orphaning switch queues no orphan item.
        let mut g = DependencyGraph::new();
        g.observe(&old, None, "example.com/v1", "Widget");
        g.observe(&old, None, "example.com/v2", "Widget");
        let keys = g.observe_deleted_by("example.com/v1", &old);
        assert!(
            !keys.iter().any(|k| matches!(k, GcKey::Orphan(_))),
            "{keys:?}"
        );
    }

    /// R5 P2-9: a valid typed blocker `U`, then a UID-less update and a
    /// UID-less deletion at the same coordinates: the deletion lowers the
    /// gate AND withdraws node `U` (no phantom blocker).
    #[test]
    fn r5_p2_9_uid_less_deletion_withdraws_the_observed_node() {
        let state = GcState::default();
        state.observe_typed("v1", "ConfigMap", &meta("owner", &[]), None, false);
        let b = meta("b", &[("owner", true)]);
        state.observe_typed("v1", "ConfigMap", &b, None, false);
        assert_eq!(
            state.with_graph(|g| g.blocking_dependents("owner").len()),
            1
        );
        let mut blank = b.clone();
        blank.uid.clear();
        state.observe_typed("v1", "ConfigMap", &blank, Some(&b), false);
        assert!(!state.monitors_synced());
        assert_eq!(
            state.with_graph(|g| g.blocking_dependents("owner").len()),
            1,
            "a UID-less update must keep the last known blocker"
        );
        state.observe_typed("v1", "ConfigMap", &blank, None, true);
        assert!(state.monitors_synced());
        assert!(state.with_graph(|g| g.node("b").is_none()), "phantom node");
        assert!(state.with_graph(|g| g.blocking_dependents("owner").is_empty()));
        // Only nodes the deleting observer saw at those coordinates go.
        let mut g = DependencyGraph::new();
        g.observe(&b, None, "example.com/v2", "Widget");
        assert!(
            g.observe_deleted_at("example.com/v1", "Widget", "ns", "b")
                .is_empty()
        );
        assert!(g.node("b").is_some());
        g.observe_deleted_at("example.com/v2", "Widget", "ns", "b");
        assert!(g.node("b").is_none());
    }

    /// R6 P1-3 (Astra's exact sequence): before the owner is observed,
    /// `v1` and `v2` of a dependent report incomparable RVs and blocking
    /// references to the same owner UID — `v1` under a wrong name, `v2`
    /// under the right one. Observing the real owner must keep the
    /// dependent linked (and blocking) through `v2`'s matching reference,
    /// in either delivery order.
    #[test]
    fn r6_p1_3_real_owner_keeps_dependent_with_any_matching_reference() {
        for v1_first in [true, false] {
            let mut g = DependencyGraph::new();
            let mut right = meta("w", &[("owner", true)]);
            "opaque-b".clone_into(&mut right.resource_version);
            let mut wrong = right.clone();
            "opaque-a".clone_into(&mut wrong.resource_version);
            if let Some(r) = wrong.owner_references.first_mut() {
                "typo".clone_into(&mut r.name);
            }
            if v1_first {
                g.observe(&wrong, None, "example.com/v1", "Widget");
                g.observe(&right, None, "example.com/v2", "Widget");
            } else {
                g.observe(&right, None, "example.com/v2", "Widget");
                g.observe(&wrong, None, "example.com/v1", "Widget");
            }
            assert!(g.node("owner").is_some_and(|n| !n.observed));
            let keys = g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
            assert_eq!(
                g.blocking_dependents("owner").len(),
                1,
                "real owner dropped a dependent with a matching reference (v1_first={v1_first})"
            );
            // The stale (mismatching) reference is still re-verified.
            assert!(keys.contains(&GcKey::Delete(Arc::from("w"))), "{keys:?}");
        }
        // A dependent whose ONLY references to the UID mismatch is dropped.
        let mut g = DependencyGraph::new();
        let mut wrong = meta("w", &[("owner", true)]);
        if let Some(r) = wrong.owner_references.first_mut() {
            "typo".clone_into(&mut r.name);
        }
        g.observe(&wrong, None, "example.com/v1", "Widget");
        let keys = g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        assert!(keys.contains(&GcKey::Delete(Arc::from("w"))), "{keys:?}");
        assert!(g.dependents("owner").is_empty());
    }

    /// R6 P1-4 (Astra's exact sequence): the startup seed snapshots a
    /// UID-bearing dependent at RV `10` (no blocker); an inline UID-less
    /// update at RV `11` adds the blocker and raises the typed-integrity
    /// gate; the seed then replays RV `10`. The gate must stay SHUT (and
    /// the stale seed be ignored) until an observation at RV `>= 11`.
    #[test]
    fn r6_p1_4_stale_seed_never_reopens_newer_uid_less_gate() {
        for seeded_first in [true, false] {
            let state = GcState::default();
            state.observe_typed("v1", "ConfigMap", &meta("owner", &[]), None, false);
            let mut seed = meta("b", &[]);
            "10".clone_into(&mut seed.resource_version);
            if seeded_first {
                state.observe_typed("v1", "ConfigMap", &seed, None, false);
            }
            let mut blank = meta("b", &[("owner", true)]);
            blank.uid.clear();
            "11".clone_into(&mut blank.resource_version);
            state.observe_typed("v1", "ConfigMap", &blank, None, false);
            assert!(!state.monitors_synced());
            // Stale seed replay: ignored, gate stays shut.
            assert!(
                state
                    .observe_typed("v1", "ConfigMap", &seed, None, false)
                    .is_empty()
            );
            assert!(
                !state.monitors_synced(),
                "stale RV 10 seed reopened the gate raised at RV 11 (seeded_first={seeded_first})"
            );
            // An unordered (opaque) RV can not prove it is newer either.
            let mut opaque = seed.clone();
            "opaque".clone_into(&mut opaque.resource_version);
            state.observe_typed("v1", "ConfigMap", &opaque, None, false);
            assert!(!state.monitors_synced());
            // The repaired object at RV 11 publishes the blocker, then opens.
            let mut repaired = meta("b", &[("owner", true)]);
            "11".clone_into(&mut repaired.resource_version);
            state.observe_typed("v1", "ConfigMap", &repaired, None, false);
            assert!(state.monitors_synced());
            assert_eq!(
                state.with_graph(|g| g.blocking_dependents("owner").len()),
                1
            );
        }
        let state = GcState::default();
        let mut blank = meta("c", &[]);
        blank.uid.clear();
        "11".clone_into(&mut blank.resource_version);
        state.observe_typed("v1", "ConfigMap", &blank, None, false);
        "13".clone_into(&mut blank.resource_version);
        state.observe_typed("v1", "ConfigMap", &blank, None, false);
        let mut c = meta("c", &[]);
        "12".clone_into(&mut c.resource_version);
        state.observe_typed("v1", "ConfigMap", &c, None, false);
        assert!(
            !state.monitors_synced(),
            "RV 12 cleared a gate raised at 13"
        );
        "13".clone_into(&mut c.resource_version);
        state.observe_typed("v1", "ConfigMap", &c, None, false);
        assert!(state.monitors_synced());
        assert_eq!(state.stats.integrity_violations.load(Ordering::Relaxed), 1);
        // Even when the UID-less event carries no numeric RV, replaying an
        // older OR equal (already-seen pre-corruption) RV must NEVER clear the
        // gate — only a strictly newer RV (or clean relist / deletion) may.
        let mut blank_no_rv = meta("c", &[]);
        blank_no_rv.uid.clear();
        state.observe_typed("v1", "ConfigMap", &blank_no_rv, None, false);
        assert!(!state.monitors_synced());
        let mut stale_c = meta("c", &[]);
        "12".clone_into(&mut stale_c.resource_version);
        state.observe_typed("v1", "ConfigMap", &stale_c, None, false);
        assert!(
            !state.monitors_synced(),
            "stale RV 12 rejected by graph must not clear gate"
        );
        "13".clone_into(&mut stale_c.resource_version);
        state.observe_typed("v1", "ConfigMap", &stale_c, None, false);
        assert!(
            !state.monitors_synced(),
            "replayed pre-corruption RV 13 must not clear gate"
        );
        "14".clone_into(&mut stale_c.resource_version);
        state.observe_typed("v1", "ConfigMap", &stale_c, None, false);
        assert!(state.monitors_synced());
    }

    #[test]
    fn r7_p1_2_typed_gate_clears_rules() {
        let gate_none = TypedGate::default();
        let gate_11 = TypedGate {
            gate_rv: Some(11),
            ..TypedGate::default()
        };
        let gate_pre_10 = TypedGate {
            pre_gate_rv: Some("10".to_owned()),
            ..TypedGate::default()
        };
        let gate_pre_opaque = TypedGate {
            pre_gate_rv: Some("opaque-a".to_owned()),
            ..TypedGate::default()
        };
        assert!(typed_gate_clears(&gate_none, ""));
        assert!(typed_gate_clears(&gate_none, "x"));
        assert!(typed_gate_clears(&gate_11, "11"));
        assert!(typed_gate_clears(&gate_11, "12"));
        assert!(!typed_gate_clears(&gate_11, "10"));
        assert!(!typed_gate_clears(&gate_11, "opaque"));
        assert!(!typed_gate_clears(&gate_pre_10, "10"));
        assert!(!typed_gate_clears(&gate_pre_10, "9"));
        assert!(!typed_gate_clears(&gate_pre_10, ""));
        assert!(!typed_gate_clears(&gate_pre_10, "opaque"));
        assert!(typed_gate_clears(&gate_pre_10, "11"));
        assert!(!typed_gate_clears(&gate_pre_opaque, ""));
        assert!(!typed_gate_clears(&gate_pre_opaque, "opaque-a"));
        assert!(typed_gate_clears(&gate_pre_opaque, "opaque-b"));
    }

    /// R12 P1-2: a numeric gate clears only at `>= max(gate_rv, pre_gate_rv)`
    /// (a stale UID-less update at `10` after `A@20` never lets `15` clear),
    /// and relist absence evidence never dominates a newer numeric observation.
    #[test]
    fn r12_p1_2_gate_clears_only_above_every_recorded_numeric_rv() {
        let stale_uidless = TypedGate {
            gate_rv: Some(10),
            pre_gate_rv: Some("20".to_owned()),
            ..TypedGate::default()
        };
        assert!(!typed_gate_clears(&stale_uidless, "10"));
        assert!(!typed_gate_clears(&stale_uidless, "15"));
        assert!(!typed_gate_clears(&stale_uidless, "19"));
        assert!(!typed_gate_clears(&stale_uidless, ""));
        assert!(!typed_gate_clears(&stale_uidless, "opaque"));
        assert!(typed_gate_clears(&stale_uidless, "20"));
        assert!(typed_gate_clears(&stale_uidless, "25"));
        // Newer UID-less update: `gate_rv` dominates `pre_gate_rv`.
        let newer_uidless = TypedGate {
            gate_rv: Some(30),
            pre_gate_rv: Some("20".to_owned()),
            ..TypedGate::default()
        };
        assert!(!typed_gate_clears(&newer_uidless, "25"));
        assert!(typed_gate_clears(&newer_uidless, "30"));
        // Mixed: opaque prior observation can not be ordered; numeric rule holds.
        let opaque_prior = TypedGate {
            gate_rv: Some(10),
            pre_gate_rv: Some("opaque".to_owned()),
            ..TypedGate::default()
        };
        assert!(!typed_gate_clears(&opaque_prior, "9"));
        assert!(!typed_gate_clears(&opaque_prior, "opaque"));
        assert!(typed_gate_clears(&opaque_prior, "10"));

        assert!(absence_is_stale("15", "20"));
        assert!(absence_is_stale("", "20"));
        assert!(absence_is_stale("opaque", "20"));
        assert!(!absence_is_stale("20", "20"));
        assert!(!absence_is_stale("25", "20"));
        assert!(!absence_is_stale("15", "opaque"));
        assert!(!absence_is_stale("15", ""));
    }

    /// R6 P2-8 (Astra's exact sequence): blocking UID `A` observed, then a
    /// UID-less update at the same coordinates, then the object is
    /// recreated as UID `B` (delivered as `Modified`). Inserting `B` must
    /// evict `A` and its blocking edge BEFORE the gate is lowered.
    #[test]
    fn r6_p2_8_new_uid_at_same_coordinates_evicts_the_old_uid() {
        let state = GcState::default();
        state.observe_typed("v1", "ConfigMap", &meta("owner", &[]), None, false);
        let mut a = meta("a", &[("owner", true)]);
        "b".clone_into(&mut a.name);
        "5".clone_into(&mut a.resource_version);
        state.observe_typed("v1", "ConfigMap", &a, None, false);
        assert_eq!(
            state.with_graph(|g| g.blocking_dependents("owner").len()),
            1
        );
        let mut blank = a.clone();
        blank.uid.clear();
        "6".clone_into(&mut blank.resource_version);
        state.observe_typed("v1", "ConfigMap", &blank, Some(&a), false);
        assert!(!state.monitors_synced());
        let mut b = meta("bb", &[]);
        "b".clone_into(&mut b.name);
        "7".clone_into(&mut b.resource_version);
        state.observe_typed("v1", "ConfigMap", &b, Some(&blank), false);
        assert!(state.monitors_synced());
        assert!(state.with_graph(|g| g.node("a").is_none()), "phantom A");
        assert!(
            state.with_graph(|g| g.blocking_dependents("owner").is_empty()),
            "phantom A still blocks the owner"
        );
        assert!(state.with_graph(|g| g.node("bb").is_some_and(|n| n.observed)));
        // A STALE replay of A (older than B) never evicts B.
        state.with_graph(|g| {
            assert!(g.observe(&a, None, "v1", "ConfigMap").is_empty());
            assert!(g.node("bb").is_some_and(|n| n.observed));
            assert!(g.node("a").is_none());
        });
        // Another observer (version) of A is untouched by this one's swap.
        let mut g = DependencyGraph::new();
        g.observe(&meta("owner", &[]), None, "v1", "ConfigMap");
        g.observe(&a, None, "example.com/v1", "Widget");
        g.observe(&a, None, "example.com/v2", "Widget");
        let mut b = b.clone();
        "8".clone_into(&mut b.resource_version);
        g.observe(&b, None, "example.com/v1", "Widget");
        assert!(g.node("a").is_some_and(|n| {
            n.observations.len() == 1
                && n.observations
                    .contains_key(&ObservationKey::new(0, "example.com/v2"))
        }));
        assert_eq!(g.blocking_dependents("owner").len(), 1);
        g.observe(&b, None, "example.com/v2", "Widget");
        assert!(g.node("a").is_none());
        assert!(g.blocking_dependents("owner").is_empty());
    }

    /// R9 P1-6: `remove_virtual_if_stable` acquires `self.gate` BEFORE
    /// `self.graph`, serializing virtual-owner removal with `monitor_started`.
    #[test]
    fn r9_p1_6_remove_virtual_if_stable_serializes_under_gate_lock() {
        let state = GcState::default();
        state.observe_typed(
            "v1",
            "ConfigMap",
            &meta("dep", &[("virt", true)]),
            None,
            false,
        );
        let epoch = state.sync_epoch();
        let mut checked = BTreeSet::new();
        checked.insert((
            "v1".to_owned(),
            "ConfigMap".to_owned(),
            "ns".to_owned(),
            "virt".to_owned(),
        ));
        let held = state.gate.lock().unwrap_or_else(PoisonError::into_inner);
        let s2 = state.clone();
        let c2 = checked.clone();
        let t = std::thread::spawn(move || s2.remove_virtual_if_stable(epoch, "virt", &c2));
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            state.with_graph(|g| g.node("virt").is_some_and(|n| !n.observed)),
            "virtual owner was removed while gate lock was held"
        );
        state.pending_monitors.fetch_add(1, Ordering::SeqCst);
        state.sync_epoch.fetch_add(1, Ordering::SeqCst);
        drop(held);
        let removed = t.join().unwrap_or_else(|_| panic!("thread panicked"));
        assert!(removed.is_none(), "removal must abort after epoch bump");
        assert!(
            state.with_graph(|g| g.node("virt").is_some_and(|n| !n.observed)),
            "virtual owner must survive"
        );
    }

    /// LEAK-2: default ignored resources match upstream
    /// `pkg/controller/garbagecollector/graph_builder.go:411-421` (`""/events`
    /// and `events.k8s.io/events`, across all API versions).
    #[test]
    fn default_ignored_resources_matches_upstream() {
        let ignored = default_ignored_resources();
        assert_eq!(ignored.len(), DEFAULT_IGNORED_RESOURCES.len());
        assert!(is_ignored_resource(
            &GroupVersionResource::new("", "v1", "events"),
            &ignored
        ));
        assert!(is_ignored_resource(
            &GroupVersionResource::new("events.k8s.io", "v1", "events"),
            &ignored
        ));
        assert!(is_ignored_resource(
            &GroupVersionResource::new("events.k8s.io", "v1beta1", "events"),
            &ignored
        ));
        assert!(!is_ignored_resource(
            &GroupVersionResource::new("", "v1", "configmaps"),
            &ignored
        ));
        assert!(!is_ignored_resource(
            &GroupVersionResource::new("batch", "v1", "jobs"),
            &ignored
        ));
        assert!(!is_ignored_resource(
            &GroupVersionResource::new("example.com", "v1", "events"),
            &ignored
        ));
    }

    #[test]
    fn compact_graph_inline_storage_sharing_and_interning() {
        let mut g = DependencyGraph::new();
        let owner = meta("owner", &[]);
        let d1 = meta("d1", &[("owner", true)]);
        let d2 = meta("d2", &[("owner", false)]);

        g.observe(&owner, None, "v1", "ConfigMap");
        g.observe(&d1, None, "v1", "ConfigMap");

        // Single-observer node uses inline `Observations::One` and shares
        // `Arc<[OwnerReference]>` between `GcNode::owners` and its observation.
        let n1 = g.node("d1").unwrap_or_else(|| panic!("missing d1"));
        match &n1.observations {
            Observations::One(k, v) => {
                assert_eq!(k.api_version.as_ref(), "v1");
                assert!(Arc::ptr_eq(&n1.owners, &v.owners));
                assert!(Arc::ptr_eq(&n1.api_version, &k.api_version));
            }
            other => panic!("expected Observations::One, got {other:?}"),
        }

        // Single dependent uses inline `SmallUidSet::One`; `api_version`,
        // `kind`, and `namespace` are interned across nodes.
        let no = g.node("owner").unwrap_or_else(|| panic!("missing owner"));
        assert!(matches!(no.dependents, SmallUidSet::One(_)));
        assert!(Arc::ptr_eq(&no.api_version, &n1.api_version));
        assert!(Arc::ptr_eq(&no.kind, &n1.kind));
        assert!(Arc::ptr_eq(&no.namespace, &n1.namespace));

        // Second dependent promotes `SmallUidSet` to `Many`, then removing
        // one demotes back to `One`, and removing the last demotes to `Empty`.
        g.observe(&d2, None, "v1", "ConfigMap");
        assert!(matches!(
            g.node("owner").map(|n| n.dependents),
            Some(SmallUidSet::Many(_))
        ));
        g.observe_deleted(&d2);
        assert!(matches!(
            g.node("owner").map(|n| n.dependents),
            Some(SmallUidSet::One(_))
        ));
        g.observe_deleted(&d1);
        assert!(matches!(
            g.node("owner").map(|n| n.dependents),
            Some(SmallUidSet::Empty)
        ));

        // Second observer promotes `Observations` to `Many`, then withdrawing
        // one demotes back to `One`.
        g.observe(&d1, None, "example.com/v1", "Widget");
        g.observe(&d1, None, "example.com/v2", "Widget");
        assert!(matches!(
            g.node("d1").map(|n| n.observations),
            Some(Observations::Many(_))
        ));
        g.observe_deleted_by("example.com/v1", &d1);
        assert!(matches!(
            g.node("d1").map(|n| n.observations),
            Some(Observations::One(_, _))
        ));
    }
}
