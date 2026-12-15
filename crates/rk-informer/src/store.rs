//! Zero-copy immutable snapshot cache (`IndexerStore<T>`) and concurrent
//! [`Lister<T>`] reader.
//!
//! * Objects are stored once as `Arc<T>` — zero `DeepCopy` across [`Lister<T>`]
//!   reads and event handler notifications (`Arc::ptr_eq` preserved).
//! * Namespace buckets (`Arc<ChunkedBucket<T>>`: `Arc`'d sorted chunks of at
//!   most 64 entries) and reverse secondary indexes (`Arc<SnapshotReverseIndex>`)
//!   use copy-on-write structural sharing, so a watch event copies one chunk of
//!   its namespace rather than the whole namespace, and readers clone an
//!   immutable `Arc<CacheSnapshot<T>>` under a brief shared
//!   [`tokio::sync::watch`] read lock and execute all traversals completely
//!   outside the writer mutex.
//! * Label selector queries (`list_by_selector` / `list_namespace_by_selector`)
//!   take a shared [`std::sync::RwLock`] read lock over the `rk-meta-soa` index
//!   paired with its matching `Arc<CacheSnapshot<T>>`, then release the lock
//!   before sorting and materializing object handles.
//! * Enforces `max_objects` without silent eviction so runaway API responses
//!   return [`InformerErrorKind::CapacityExceeded`](crate::InformerErrorKind::CapacityExceeded).

use core::fmt;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use rk_client_api::ResourceObject;
use rk_meta_soa::LabelSelector;
use tokio::sync::watch;

use crate::bucket::ChunkedBucket;
use crate::error::InformerError;
use crate::events::{
    DispatchTargets, EventHub, EventSubscription, InformerEvent, SubscriptionConfig,
};
use crate::index::{IndexDef, RegisteredIndex, SnapshotReverseIndex, SoaMetaIndex};
use crate::informer::TombstoneFn;
use crate::key::{ObjectKey, validate_meta_key};

type NamespaceBucket<T> = ChunkedBucket<T>;
type RelistKeySet = BTreeMap<Arc<str>, Box<[Arc<str>]>>;
type RelistExtracted = BTreeMap<Arc<str>, BTreeMap<ObjectKey, Vec<String>>>;
type SharedTargets<T> = Arc<DispatchTargets<T>>;

#[inline]
fn relist_keys_contain(keys: &RelistKeySet, namespace: &str, name: &str) -> bool {
    keys.get(namespace)
        .is_some_and(|names| names.binary_search_by(|k| k.as_ref().cmp(name)).is_ok())
}

/// Last observed `resourceVersion`: an owned string, or a cached object whose
/// own `metadata.resourceVersion` it is. Watch upserts use the latter, so the
/// hot path shares the object instead of allocating an `Arc<str>` per event.
enum LastRv<T> {
    Owned(Arc<str>),
    Object(Arc<T>, fn(&T) -> &str),
}

impl<T> Clone for LastRv<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Owned(rv) => Self::Owned(Arc::clone(rv)),
            Self::Object(obj, rv_of) => Self::Object(Arc::clone(obj), *rv_of),
        }
    }
}

impl<T> LastRv<T> {
    fn owned(rv: &str) -> Self {
        Self::Owned(Arc::from(rv))
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Owned(rv) => rv,
            Self::Object(obj, rv_of) => rv_of(obj),
        }
    }

    /// Shared handle; allocates only when the version lives in an object.
    fn to_arc(&self) -> Arc<str> {
        match self {
            Self::Owned(rv) => Arc::clone(rv),
            Self::Object(obj, rv_of) => Arc::from(rv_of(obj)),
        }
    }
}

fn object_resource_version<T: ResourceObject>(obj: &T) -> &str {
    obj.metadata().resource_version()
}

fn object_metadata<T: ResourceObject>(obj: &T) -> &rk_api_meta::ObjectMeta {
    obj.metadata()
}

/// Immutable point-in-time snapshot shared across all [`Lister<T>`] clones.
pub(crate) struct CacheSnapshot<T> {
    by_ns: BTreeMap<Arc<str>, Arc<NamespaceBucket<T>>>,
    indexes: BTreeMap<Arc<str>, Arc<SnapshotReverseIndex>>,
    len: usize,
    last_rv: LastRv<T>,
    generation: u64,
    relist_generation: u64,
    last_relist_rv: Arc<str>,
    last_relist_keys: Arc<RelistKeySet>,
    last_write_was_relist: bool,
}

impl<T> Default for CacheSnapshot<T> {
    fn default() -> Self {
        Self {
            by_ns: BTreeMap::new(),
            indexes: BTreeMap::new(),
            len: 0,
            last_rv: LastRv::owned(""),
            generation: 0,
            relist_generation: 0,
            last_relist_rv: Arc::from(""),
            last_relist_keys: Arc::new(BTreeMap::new()),
            last_write_was_relist: false,
        }
    }
}

impl<T> CacheSnapshot<T> {
    fn get_object(&self, namespace: &str, name: &str) -> Option<Arc<T>> {
        self.by_ns
            .get(namespace)
            .and_then(|bucket| bucket.get(name))
            .map(Arc::clone)
    }

    /// Borrowed `(namespace, name, object)` entry for a key, if cached.
    fn get_entry(&self, namespace: &str, name: &str) -> Option<(&str, &str, &Arc<T>)> {
        let (ns_arc, bucket) = self.by_ns.get_key_value(namespace)?;
        let (name_arc, obj) = bucket.get_key_value(name)?;
        Some((ns_arc.as_ref(), name_arc.as_ref(), obj))
    }

    fn list_all(&self) -> Vec<Arc<T>> {
        let mut out = Vec::with_capacity(self.len);
        for bucket in self.by_ns.values() {
            for obj in bucket.values() {
                out.push(Arc::clone(obj));
            }
        }
        out
    }

    fn list_namespace(&self, namespace: &str) -> Vec<Arc<T>> {
        let Some(bucket) = self.by_ns.get(namespace) else {
            return Vec::new();
        };
        let mut out = Vec::with_capacity(bucket.len());
        for obj in bucket.values() {
            out.push(Arc::clone(obj));
        }
        out
    }

    #[inline]
    fn namespace_len(&self, namespace: &str) -> usize {
        self.by_ns.get(namespace).map_or(0, |bucket| bucket.len())
    }

    fn by_index(&self, index_name: &str, value: &str) -> Result<Vec<Arc<T>>, InformerError> {
        let Some(rev) = self.indexes.get(index_name) else {
            return Err(InformerError::index_not_found(index_name));
        };
        let Some(keys) = rev.get(value) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::with_capacity(keys.len());
        for key in keys.iter() {
            if let Some(obj) = self.get_object(key.namespace(), key.name()) {
                out.push(obj);
            }
        }
        Ok(out)
    }

    fn index_keys(&self, index_name: &str) -> Result<Vec<String>, InformerError> {
        let Some(rev) = self.indexes.get(index_name) else {
            return Err(InformerError::index_not_found(index_name));
        };
        Ok(rev.keys().map(|k| k.as_ref().to_owned()).collect())
    }
}

/// Frozen point-in-time read handle captured from a [`Lister<T>`].
///
/// All calls on a [`StoreSnapshot<T>`] observe the exact same cache generation
/// and `resourceVersion` even while the reflector concurrently applies watch
/// events or relists.
pub struct StoreSnapshot<T> {
    inner: Arc<CacheSnapshot<T>>,
}

impl<T> Clone for StoreSnapshot<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> fmt::Debug for StoreSnapshot<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StoreSnapshot")
            .field("len", &self.inner.len)
            .field("last_rv", &self.inner.last_rv.as_str())
            .field("generation", &self.inner.generation)
            .field("relist_generation", &self.inner.relist_generation)
            .field("last_relist_rv", &self.inner.last_relist_rv)
            .field("last_write_was_relist", &self.inner.last_write_was_relist)
            .finish()
    }
}

impl<T> StoreSnapshot<T> {
    /// Zero-allocation point lookup by `(namespace, name)`.
    #[inline]
    #[must_use]
    pub fn get(&self, namespace: &str, name: &str) -> Option<Arc<T>> {
        self.inner.get_object(namespace, name)
    }

    /// Zero-allocation point lookup for a cluster-scoped object (`namespace == ""`).
    #[inline]
    #[must_use]
    pub fn get_cluster(&self, name: &str) -> Option<Arc<T>> {
        self.inner.get_object("", name)
    }

    /// Zero-allocation point lookup by [`ObjectKey`].
    #[inline]
    #[must_use]
    pub fn get_by_key(&self, key: &ObjectKey) -> Option<Arc<T>> {
        self.inner.get_object(key.namespace(), key.name())
    }

    /// Lists all objects in ascending UTF-8 `(namespace, name)` lexical order.
    #[must_use]
    pub fn list_all(&self) -> Vec<Arc<T>> {
        self.inner.list_all()
    }

    /// Lists all objects in `namespace` in ascending UTF-8 `name` order.
    #[must_use]
    pub fn list_namespace(&self, namespace: &str) -> Vec<Arc<T>> {
        self.inner.list_namespace(namespace)
    }

    /// Number of objects in `namespace` without allocating or cloning handles.
    #[inline]
    #[must_use]
    pub fn namespace_len(&self, namespace: &str) -> usize {
        self.inner.namespace_len(namespace)
    }

    /// Looks up all objects matching `value` in secondary index `index_name`.
    pub fn by_index(&self, index_name: &str, value: &str) -> Result<Vec<Arc<T>>, InformerError> {
        self.inner.by_index(index_name, value)
    }

    /// Returns all currently populated distinct keys in secondary index `index_name`.
    pub fn index_keys(&self, index_name: &str) -> Result<Vec<String>, InformerError> {
        self.inner.index_keys(index_name)
    }

    /// Number of objects in this snapshot.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.inner.len
    }

    /// `true` when this snapshot contains zero objects.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.inner.len == 0
    }

    /// Last observed Kubernetes `resourceVersion`.
    #[inline]
    #[must_use]
    pub fn last_resource_version(&self) -> &str {
        self.inner.last_rv.as_str()
    }

    /// Monotonic local snapshot generation counter.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.inner.generation
    }

    /// Monotonic full-relist generation counter, incremented ONLY on atomic
    /// full store replacements (`replace`) and never on single-object watch
    /// events or index installations.
    #[inline]
    #[must_use]
    pub fn relist_generation(&self) -> u64 {
        self.inner.relist_generation
    }

    /// `resourceVersion` reported by the most recent full store replacement
    /// (`replace`), or `""` before the first full list/relist commits.
    #[inline]
    #[must_use]
    pub fn last_relist_resource_version(&self) -> &str {
        &self.inner.last_relist_rv
    }

    /// `true` if `(namespace, name)` was present in the most recent full store
    /// replacement (`replace`), independent of any subsequent single-object
    /// watch upserts or deletes. Always returns `false` unless
    /// [`crate::InformerConfig::track_relist_keys`] is enabled.
    #[inline]
    #[must_use]
    pub fn last_relist_contains(&self, namespace: &str, name: &str) -> bool {
        relist_keys_contain(&self.inner.last_relist_keys, namespace, name)
    }

    /// `true` if `key` was present in the most recent full store replacement
    /// (`replace`), independent of any subsequent single-object watch upserts
    /// or deletes.
    #[inline]
    #[must_use]
    pub fn last_relist_contains_key(&self, key: &ObjectKey) -> bool {
        self.last_relist_contains(key.namespace(), key.name())
    }

    /// `true` when the most recent object mutation committed to the store was
    /// an atomic full store replacement (`replace`) rather than a single-object
    /// watch upsert or delete.
    #[inline]
    #[must_use]
    pub fn last_write_was_relist(&self) -> bool {
        self.inner.last_write_was_relist
    }
}

/// Pair of lazily-initialized `rk-meta-soa` index + matching snapshot kept in
/// lockstep so Bloom-accelerated label selector queries never observe torn snapshots.
struct MetaSnapshot<T> {
    soa: Option<SoaMetaIndex>,
    meta_of: fn(&T) -> &rk_api_meta::ObjectMeta,
    snapshot: Arc<CacheSnapshot<T>>,
}

/// Concurrent snapshot reader for a [`crate::SharedIndexInformer`].
///
/// Cloning a [`Lister<T>`] is cheap (`Arc` + `watch::Receiver` clone) and
/// shares the underlying zero-copy cache.
///
/// # Locking semantics
///
/// * Snapshot reads ([`Self::snapshot`], [`Self::get`], [`Self::list_all`],
///   [`Self::by_index`], etc.) acquire [`tokio::sync::watch::Receiver`]'s
///   internal shared read lock only long enough to clone an
///   `Arc<CacheSnapshot<T>>` (or read a scalar field), and never touch the
///   store's writer mutex. All B-tree lookups and traversals run lock-free on
///   the cloned immutable snapshot.
/// * Label selector queries ([`Self::list_by_selector`],
///   [`Self::list_namespace_by_selector`]) acquire a shared [`RwLock`] read lock
///   over the `rk-meta-soa` Bloom table and its paired `CacheSnapshot` for the
///   duration of the SoA key scan, then drop the read lock before sorting and
///   materializing `Arc<T>` results.
pub struct Lister<T> {
    snap_rx: watch::Receiver<Arc<CacheSnapshot<T>>>,
    meta: Arc<RwLock<MetaSnapshot<T>>>,
}

impl<T> Clone for Lister<T> {
    fn clone(&self) -> Self {
        Self {
            snap_rx: self.snap_rx.clone(),
            meta: Arc::clone(&self.meta),
        }
    }
}

impl<T> fmt::Debug for Lister<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let snap = self.snapshot();
        f.debug_struct("Lister")
            .field("len", &snap.len())
            .field("last_rv", &snap.last_resource_version())
            .field("generation", &snap.generation())
            .finish()
    }
}

impl<T> Lister<T> {
    #[inline]
    fn current_snapshot(&self) -> Arc<CacheSnapshot<T>> {
        Arc::clone(&*self.snap_rx.borrow())
    }

    /// Captures a frozen, consistent [`StoreSnapshot<T>`] via a brief shared
    /// [`tokio::sync::watch`] read lock (releasing it immediately after
    /// cloning the snapshot `Arc`).
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> StoreSnapshot<T> {
        StoreSnapshot {
            inner: self.current_snapshot(),
        }
    }

    /// Zero-allocation point lookup by `(namespace, name)`.
    #[inline]
    #[must_use]
    pub fn get(&self, namespace: &str, name: &str) -> Option<Arc<T>> {
        self.current_snapshot().get_object(namespace, name)
    }

    /// Zero-allocation point lookup for a cluster-scoped object (`namespace == ""`).
    #[inline]
    #[must_use]
    pub fn get_cluster(&self, name: &str) -> Option<Arc<T>> {
        self.current_snapshot().get_object("", name)
    }

    /// Zero-allocation point lookup by [`ObjectKey`].
    #[inline]
    #[must_use]
    pub fn get_by_key(&self, key: &ObjectKey) -> Option<Arc<T>> {
        self.current_snapshot()
            .get_object(key.namespace(), key.name())
    }

    /// Lists all cached objects in ascending UTF-8 `(namespace, name)` order.
    #[must_use]
    pub fn list_all(&self) -> Vec<Arc<T>> {
        self.current_snapshot().list_all()
    }

    /// Lists all cached objects in `namespace` in ascending UTF-8 `name` order.
    #[must_use]
    pub fn list_namespace(&self, namespace: &str) -> Vec<Arc<T>> {
        self.current_snapshot().list_namespace(namespace)
    }

    /// Number of cached objects in `namespace` without allocating a `Vec` or
    /// cloning `Arc<T>` handles.
    #[inline]
    #[must_use]
    pub fn namespace_len(&self, namespace: &str) -> usize {
        self.snap_rx.borrow().namespace_len(namespace)
    }

    /// Looks up all cached objects matching `value` in secondary index `index_name`.
    pub fn by_index(&self, index_name: &str, value: &str) -> Result<Vec<Arc<T>>, InformerError> {
        self.current_snapshot().by_index(index_name, value)
    }

    /// Returns all currently populated distinct keys in secondary index `index_name`.
    pub fn index_keys(&self, index_name: &str) -> Result<Vec<String>, InformerError> {
        self.current_snapshot().index_keys(index_name)
    }

    /// Bloom-accelerated Kubernetes label selector query across all namespaces
    /// via `rk-meta-soa`, returning matching `Arc<T>` objects in lexical order.
    ///
    /// Holds a shared read lock over the `rk-meta-soa` metadata table during
    /// the Bloom/label scan (resolving each match to a borrowed entry of the
    /// paired snapshot, with no per-match `String` copies) and releases it
    /// before sorting and materializing the `Arc<T>` handles.
    #[must_use]
    pub fn list_by_selector(&self, selector: &LabelSelector) -> Vec<Arc<T>> {
        self.select_with_soa(None, selector)
    }

    /// Bloom-accelerated Kubernetes label selector query scoped to `namespace`
    /// via `rk-meta-soa`, returning matching `Arc<T>` objects in lexical order.
    ///
    /// Holds a shared read lock over the `rk-meta-soa` metadata table during
    /// the Bloom/label scan (resolving each match to a borrowed entry of the
    /// paired snapshot, with no per-match `String` copies) and releases it
    /// before sorting and materializing the `Arc<T>` handles.
    #[must_use]
    pub fn list_namespace_by_selector(
        &self,
        namespace: &str,
        selector: &LabelSelector,
    ) -> Vec<Arc<T>> {
        self.select_with_soa(Some(namespace), selector)
    }

    /// Number of objects currently in the cache.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.snap_rx.borrow().len
    }

    /// `true` when the cache contains zero objects.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.snap_rx.borrow().len == 0
    }

    /// Last observed Kubernetes `resourceVersion`.
    #[must_use]
    pub fn last_resource_version(&self) -> String {
        self.current_snapshot().last_rv.as_str().to_owned()
    }

    /// Last observed Kubernetes `resourceVersion` as a shared `Arc<str>`.
    ///
    /// Zero-alloc when the version was set by a bookmark, relist or delete;
    /// after a watch upsert the version lives in the cached object, and one
    /// `Arc<str>` copy is made per call (the write path no longer allocates
    /// one per event).
    #[inline]
    #[must_use]
    pub fn last_resource_version_arc(&self) -> Arc<str> {
        self.current_snapshot().last_rv.to_arc()
    }

    /// Monotonic local snapshot generation counter.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.snap_rx.borrow().generation
    }

    /// Monotonic full-relist generation counter, incremented ONLY on atomic
    /// full store replacements (`replace`) and never on single-object watch
    /// events.
    #[inline]
    #[must_use]
    pub fn relist_generation(&self) -> u64 {
        self.snap_rx.borrow().relist_generation
    }

    /// `resourceVersion` reported by the most recent full store replacement
    /// (`replace`), or `""` before the first full list/relist commits.
    #[must_use]
    pub fn last_relist_resource_version(&self) -> String {
        let rv = self.last_relist_resource_version_arc();
        rv.as_ref().to_owned()
    }

    /// `resourceVersion` reported by the most recent full store replacement
    /// as a shared `Arc<str>` (zero-alloc).
    #[inline]
    #[must_use]
    pub fn last_relist_resource_version_arc(&self) -> Arc<str> {
        Arc::clone(&self.snap_rx.borrow().last_relist_rv)
    }

    /// `true` if `(namespace, name)` was present in the most recent full store
    /// replacement (`replace`), independent of subsequent watch mutations.
    /// Always returns `false` unless [`crate::InformerConfig::track_relist_keys`]
    /// is enabled.
    #[inline]
    #[must_use]
    pub fn last_relist_contains(&self, namespace: &str, name: &str) -> bool {
        relist_keys_contain(&self.snap_rx.borrow().last_relist_keys, namespace, name)
    }

    /// `true` when the most recent object mutation committed to the store was
    /// an atomic full store replacement (`replace`).
    #[inline]
    #[must_use]
    pub fn last_write_was_relist(&self) -> bool {
        self.snap_rx.borrow().last_write_was_relist
    }

    #[cold]
    #[inline(never)]
    fn ensure_soa_initialized(&self) {
        let mut guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
        if guard.soa.is_none() {
            let mut soa = SoaMetaIndex::new();
            let meta_of = guard.meta_of;
            soa.rebuild_from_meta(guard.snapshot.by_ns.iter().flat_map(|(ns, bucket)| {
                bucket
                    .iter()
                    .map(move |(name, obj)| (ns.as_ref(), name.as_ref(), meta_of(obj)))
            }));
            guard.soa = Some(soa);
        }
    }

    fn select_with_soa(&self, namespace: Option<&str>, selector: &LabelSelector) -> Vec<Arc<T>> {
        let guard = {
            let read = self.meta.read().unwrap_or_else(PoisonError::into_inner);
            if read.soa.is_some() {
                read
            } else {
                drop(read);
                self.ensure_soa_initialized();
                self.meta.read().unwrap_or_else(PoisonError::into_inner)
            }
        };
        let snap = Arc::clone(&guard.snapshot);
        // Borrowed from `snap` (not from the SoA table), so the entries
        // outlive the read lock; keys missing from the snapshot are skipped.
        let mut hits: Vec<(&str, &str, &Arc<T>)> = Vec::new();
        if let Some(soa) = guard.soa.as_ref() {
            soa.for_each_match(namespace, selector, |ns, name| {
                if let Some(hit) = snap.get_entry(ns, name) {
                    hits.push(hit);
                }
            });
        }
        drop(guard);
        hits.sort_unstable_by_key(|&(ns, name, _)| (ns, name));
        let mut out = Vec::with_capacity(hits.len());
        for (_, _, obj) in hits {
            out.push(Arc::clone(obj));
        }
        out
    }
}

/// Staged full-list / WatchList snapshot built directly into namespace-interned
/// [`ChunkedBucket`]s, avoiding an intermediate flat `BTreeMap<ObjectKey, Arc<T>>`
/// and duplicate namespace `Arc<str>` allocations during list/relist.
pub(crate) struct StagedSnapshot<T> {
    by_ns: BTreeMap<Arc<str>, NamespaceBucket<T>>,
    len: usize,
}

impl<T: ResourceObject> StagedSnapshot<T> {
    pub(crate) fn new() -> Self {
        Self {
            by_ns: BTreeMap::new(),
            len: 0,
        }
    }

    pub(crate) fn upsert(&mut self, obj: T, max_objects: usize) -> Result<(), InformerError> {
        let (ns_str, name_str) = validate_meta_key(obj.metadata(), T::is_namespaced())?;
        if let Some(bucket) = self.by_ns.get_mut(ns_str) {
            if self.len >= max_objects && !bucket.contains_key(name_str) {
                return Err(InformerError::capacity_exceeded(
                    self.len.saturating_add(1),
                    max_objects,
                ));
            }
            if bucket.insert(Arc::from(name_str), Arc::new(obj)).is_none() {
                self.len = self.len.saturating_add(1);
            }
        } else {
            if self.len >= max_objects {
                return Err(InformerError::capacity_exceeded(
                    self.len.saturating_add(1),
                    max_objects,
                ));
            }
            let ns_arc: Arc<str> = Arc::from(ns_str);
            let name_arc: Arc<str> = Arc::from(name_str);
            let mut bucket = ChunkedBucket::default();
            bucket.insert(name_arc, Arc::new(obj));
            self.by_ns.insert(ns_arc, bucket);
            self.len = self.len.saturating_add(1);
        }
        Ok(())
    }

    pub(crate) fn remove(&mut self, ns: &str, name: &str) {
        let mut empty = false;
        if let Some(bucket) = self.by_ns.get_mut(ns) {
            if bucket.remove(name).is_some() {
                self.len = self.len.saturating_sub(1);
                empty = bucket.is_empty();
            }
        }
        if empty {
            self.by_ns.remove(ns);
        }
    }
}

/// Minimal per-key metadata retained in storeless reflector mode (`retain_store == false`)
/// to compute exact relist diffs and synthesize tombstone `Deleted` events.
#[derive(Clone, Debug)]
struct StorelessMeta {
    rv: Box<str>,
    uid: Box<str>,
}

const _: () = assert!(core::mem::size_of::<StorelessMeta>() <= 32);

/// Outcome of a single-object upsert on [`WriterState`].
struct UpsertOutcome<T> {
    event: InformerEvent<T>,
    key: Option<ObjectKey>,
    snapshot: Arc<CacheSnapshot<T>>,
}

/// Outcome of a single-object delete on [`WriterState`].
struct DeleteOutcome<T> {
    event: Option<InformerEvent<T>>,
    key: Option<ObjectKey>,
    snapshot: Arc<CacheSnapshot<T>>,
}

/// Outcome of an atomic store replacement on [`WriterState`].
struct ReplaceOutcome<T> {
    deltas: Vec<InformerEvent<T>>,
    snapshot: Arc<CacheSnapshot<T>>,
}

/// Single-writer mutable store state held behind `IndexerStore`'s writer mutex.
struct WriterState<T> {
    by_ns: BTreeMap<Arc<str>, Arc<NamespaceBucket<T>>>,
    indexes: BTreeMap<Arc<str>, RegisteredIndex<T>>,
    len: usize,
    max_objects: usize,
    retain_store: bool,
    track_relist_keys: bool,
    storeless_meta: BTreeMap<Arc<str>, BTreeMap<Arc<str>, StorelessMeta>>,
    storeless_len: usize,
    tombstone: Option<TombstoneFn<T>>,
    empty_relist_keys: Arc<RelistKeySet>,
    last_rv: LastRv<T>,
    generation: u64,
    relist_generation: u64,
    last_relist_rv: Arc<str>,
    last_relist_keys: Arc<RelistKeySet>,
    last_write_was_relist: bool,
    index_gen: u64,
    data_gen: u64,
}

impl<T: ResourceObject> WriterState<T> {
    fn new(
        max_objects: usize,
        retain_store: bool,
        track_relist_keys: bool,
        tombstone: Option<TombstoneFn<T>>,
    ) -> Self {
        let empty_relist_keys = Arc::new(BTreeMap::new());
        Self {
            by_ns: BTreeMap::new(),
            indexes: BTreeMap::new(),
            len: 0,
            max_objects,
            retain_store,
            track_relist_keys,
            storeless_meta: BTreeMap::new(),
            storeless_len: 0,
            tombstone,
            last_relist_keys: Arc::clone(&empty_relist_keys),
            empty_relist_keys,
            last_rv: LastRv::owned(""),
            generation: 0,
            relist_generation: 0,
            last_relist_rv: Arc::from(""),
            last_write_was_relist: false,
            index_gen: 0,
            data_gen: 0,
        }
    }

    fn snapshot_pairs(&self) -> Vec<(ObjectKey, Arc<T>)> {
        let mut pairs = Vec::with_capacity(self.len);
        for (ns_arc, bucket) in &self.by_ns {
            for (name_arc, obj) in bucket.iter() {
                pairs.push((
                    ObjectKey::from_arcs(Arc::clone(ns_arc), Arc::clone(name_arc)),
                    Arc::clone(obj),
                ));
            }
        }
        pairs
    }

    fn intern_ns(&self, ns: &str) -> Arc<str> {
        if let Some((existing, _)) = self.by_ns.get_key_value(ns) {
            Arc::clone(existing)
        } else {
            Arc::from(ns)
        }
    }

    fn lookup_arc(&self, ns: &str, name: &str) -> Option<(ObjectKey, Arc<T>)> {
        let (ns_arc, bucket) = self.by_ns.get_key_value(ns)?;
        let (name_arc, obj) = bucket.get_key_value(name)?;
        Some((
            ObjectKey::from_arcs(Arc::clone(ns_arc), Arc::clone(name_arc)),
            Arc::clone(obj),
        ))
    }

    fn build_snapshot(&self) -> Arc<CacheSnapshot<T>> {
        let mut idx_snaps = BTreeMap::new();
        for (name, idx) in &self.indexes {
            idx_snaps.insert(Arc::clone(name), idx.snapshot_reverse());
        }
        Arc::new(CacheSnapshot {
            by_ns: self.by_ns.clone(),
            indexes: idx_snaps,
            len: self.len,
            last_rv: self.last_rv.clone(),
            generation: self.generation,
            relist_generation: self.relist_generation,
            last_relist_rv: Arc::clone(&self.last_relist_rv),
            last_relist_keys: Arc::clone(&self.last_relist_keys),
            last_write_was_relist: self.last_write_was_relist,
        })
    }

    fn build_tombstone(&self, ns: &str, name: &str, old: &StorelessMeta) -> Option<Arc<T>> {
        let make = self.tombstone.as_ref()?;
        let mut meta = rk_api_meta::ObjectMeta::default();
        if !ns.is_empty() {
            meta.namespace = ns.to_owned();
        }
        meta.name = name.to_owned();
        meta.uid = old.uid.to_string();
        meta.resource_version = old.rv.to_string();
        Some(Arc::new(make(meta)))
    }

    fn install_index(
        &mut self,
        def: IndexDef<T>,
        extracted: &BTreeMap<ObjectKey, (Arc<T>, Vec<String>)>,
    ) -> Result<Arc<CacheSnapshot<T>>, InformerError> {
        if self.indexes.contains_key(def.name()) {
            return Err(InformerError::duplicate_index(def.name()));
        }
        let name_arc = Arc::clone(def.name_arc());
        let mut reg = RegisteredIndex::new(def);

        // Backfill from pre-extracted values matching the exact current cache.
        let mut entries: Vec<(ObjectKey, &[String])> = Vec::with_capacity(self.len);
        for (ns_arc, bucket) in &self.by_ns {
            for name in bucket.keys() {
                let key = ObjectKey::from_arcs(Arc::clone(ns_arc), Arc::clone(name));
                if let Some((_, vals)) = extracted.get(&key) {
                    entries.push((key, vals.as_slice()));
                }
            }
        }
        reg.rebuild_from_extracted(entries.iter().map(|(k, v)| (k, *v)));
        self.indexes.insert(name_arc, reg);
        self.index_gen = self.index_gen.saturating_add(1);
        self.generation = self.generation.saturating_add(1);
        Ok(self.build_snapshot())
    }

    fn apply_upsert(
        &mut self,
        obj: &Arc<T>,
        rv_override: Option<&str>,
        extracted: Option<&BTreeMap<Arc<str>, Vec<String>>>,
    ) -> Result<UpsertOutcome<T>, InformerError> {
        if !self.retain_store {
            return self.apply_upsert_storeless(obj, rv_override);
        }
        let (ns_str, name_str) = validate_meta_key(obj.metadata(), T::is_namespaced())?;
        let existing = self.lookup_arc(ns_str, name_str);

        if existing.is_none() && self.len >= self.max_objects {
            return Err(InformerError::capacity_exceeded(
                self.len.saturating_add(1),
                self.max_objects,
            ));
        }

        let key = match &existing {
            Some((k, _)) => k.clone(),
            None => ObjectKey::from_arcs(self.intern_ns(ns_str), Arc::from(name_str)),
        };

        // Copy-on-write: clones this namespace's chunk spine and the one chunk
        // holding the key; every other chunk stays shared with snapshots.
        let bucket = self
            .by_ns
            .entry(Arc::clone(key.namespace_arc()))
            .or_default();
        Arc::make_mut(bucket).insert(Arc::clone(key.name_arc()), Arc::clone(obj));

        if existing.is_none() {
            self.len = self.len.saturating_add(1);
        }

        if let Some(extracted) = extracted {
            for (name, idx) in &mut self.indexes {
                let vals = extracted.get(name).map_or(&[][..], Vec::as_slice);
                idx.upsert_extracted(&key, vals);
            }
        }

        self.maybe_advance_rv(obj, rv_override, true);
        self.last_write_was_relist = false;
        self.generation = self.generation.saturating_add(1);
        self.data_gen = self.data_gen.saturating_add(1);

        let event = match existing {
            Some((_, old)) => InformerEvent::Modified {
                old,
                new: Arc::clone(obj),
            },
            None => InformerEvent::Added(Arc::clone(obj)),
        };
        Ok(UpsertOutcome {
            event,
            key: Some(key),
            snapshot: self.build_snapshot(),
        })
    }

    fn apply_upsert_storeless(
        &mut self,
        obj: &Arc<T>,
        rv_override: Option<&str>,
    ) -> Result<UpsertOutcome<T>, InformerError> {
        let meta = obj.metadata();
        let (ns_str, name_str) = validate_meta_key(meta, T::is_namespaced())?;
        let next_meta = StorelessMeta {
            rv: meta.resource_version.as_str().into(),
            uid: meta.uid.as_str().into(),
        };

        let was_present = if let Some(ns_map) = self.storeless_meta.get_mut(ns_str) {
            if let Some(slot) = ns_map.get_mut(name_str) {
                *slot = next_meta;
                true
            } else {
                if self.storeless_len >= self.max_objects {
                    return Err(InformerError::capacity_exceeded(
                        self.storeless_len.saturating_add(1),
                        self.max_objects,
                    ));
                }
                ns_map.insert(Arc::from(name_str), next_meta);
                self.storeless_len = self.storeless_len.saturating_add(1);
                false
            }
        } else {
            if self.storeless_len >= self.max_objects {
                return Err(InformerError::capacity_exceeded(
                    self.storeless_len.saturating_add(1),
                    self.max_objects,
                ));
            }
            let mut ns_map = BTreeMap::new();
            ns_map.insert(Arc::from(name_str), next_meta);
            self.storeless_meta.insert(Arc::from(ns_str), ns_map);
            self.storeless_len = self.storeless_len.saturating_add(1);
            false
        };

        // Pass `share_obj = false` so `LastRv` never pins `Arc<T>` in storeless mode.
        self.maybe_advance_rv(obj, rv_override, false);
        self.last_write_was_relist = false;
        self.generation = self.generation.saturating_add(1);

        let event = if was_present {
            InformerEvent::Modified {
                old: Arc::clone(obj),
                new: Arc::clone(obj),
            }
        } else {
            InformerEvent::Added(Arc::clone(obj))
        };
        Ok(UpsertOutcome {
            event,
            key: None,
            snapshot: self.build_snapshot(),
        })
    }

    fn apply_delete(
        &mut self,
        obj: Arc<T>,
        rv_override: Option<&str>,
    ) -> Result<DeleteOutcome<T>, InformerError> {
        if !self.retain_store {
            return self.apply_delete_storeless(obj, rv_override);
        }
        let (ns_str, name_str) = validate_meta_key(obj.metadata(), T::is_namespaced())?;
        let existing = self.lookup_arc(ns_str, name_str);
        self.maybe_advance_rv(&obj, rv_override, false);

        let Some((key, _old)) = existing else {
            // Object was already absent; still advance RV/snapshot cleanly.
            let key = ObjectKey::namespaced(ns_str, name_str);
            self.last_write_was_relist = false;
            self.generation = self.generation.saturating_add(1);
            return Ok(DeleteOutcome {
                event: None,
                key: Some(key),
                snapshot: self.build_snapshot(),
            });
        };

        let mut bucket_empty = false;
        if let Some(bucket) = self.by_ns.get_mut(key.namespace()) {
            Arc::make_mut(bucket).remove(key.name());
            bucket_empty = bucket.is_empty();
        }
        if bucket_empty {
            self.by_ns.remove(key.namespace());
        }
        self.len = self.len.saturating_sub(1);

        for idx in self.indexes.values_mut() {
            idx.remove(&key);
        }

        self.last_write_was_relist = false;
        self.generation = self.generation.saturating_add(1);
        self.data_gen = self.data_gen.saturating_add(1);
        Ok(DeleteOutcome {
            event: Some(InformerEvent::Deleted(obj)),
            key: Some(key),
            snapshot: self.build_snapshot(),
        })
    }

    fn apply_delete_storeless(
        &mut self,
        obj: Arc<T>,
        rv_override: Option<&str>,
    ) -> Result<DeleteOutcome<T>, InformerError> {
        let (ns_str, name_str) = validate_meta_key(obj.metadata(), T::is_namespaced())?;
        self.maybe_advance_rv(&obj, rv_override, false);

        let mut removed = false;
        let mut ns_empty = false;
        if let Some(ns_map) = self.storeless_meta.get_mut(ns_str) {
            removed = ns_map.remove(name_str).is_some();
            ns_empty = ns_map.is_empty();
        }
        if ns_empty {
            self.storeless_meta.remove(ns_str);
        }
        if removed {
            self.storeless_len = self.storeless_len.saturating_sub(1);
        }

        self.last_write_was_relist = false;
        self.generation = self.generation.saturating_add(1);
        Ok(DeleteOutcome {
            event: removed.then_some(InformerEvent::Deleted(obj)),
            key: None,
            snapshot: self.build_snapshot(),
        })
    }

    fn update_rv(&mut self, rv: &str) -> Arc<CacheSnapshot<T>> {
        if !rv.is_empty() && rv != "0" {
            self.last_rv = LastRv::owned(rv);
        }
        self.generation = self.generation.saturating_add(1);
        self.build_snapshot()
    }

    /// Atomically replaces the entire store with `staged` (namespace-interned
    /// chunked buckets), computing exact synthetic `Added` / `Modified` /
    /// `Deleted` deltas using pre-extracted secondary index values computed
    /// outside `store.writer`.
    fn replace_staged_retained(
        &mut self,
        staged: StagedSnapshot<T>,
        list_rv: &str,
        extracted: Option<&RelistExtracted>,
    ) -> Result<ReplaceOutcome<T>, InformerError> {
        if staged.len > self.max_objects {
            return Err(InformerError::capacity_exceeded(
                staged.len,
                self.max_objects,
            ));
        }

        let mut next_by_ns: BTreeMap<Arc<str>, Arc<NamespaceBucket<T>>> = BTreeMap::new();
        let next_len = staged.len;
        let track_index_keys = !self.indexes.is_empty();
        let mut index_keys: Vec<(ObjectKey, bool)> = if track_index_keys {
            Vec::with_capacity(next_len)
        } else {
            Vec::new()
        };

        // Delta ORDER is part of the contract: every relist delta that
        // INSTALLS state is delivered before any delta that WITHDRAWS it:
        //
        // 1. `Added` (new keys) and `Modified` (same key, same UID);
        // 2. same-key UID replacements as `Deleted(old)` immediately followed
        //    by `Added(new)`;
        // 3. `Deleted` for keys absent from the relist, LAST.
        let mut installs: Vec<InformerEvent<T>> = Vec::new();
        let mut replacements: Vec<InformerEvent<T>> = Vec::new();
        for (staged_ns, mut next_bucket) in staged.by_ns {
            let (ns_arc, old_bucket) = match self.by_ns.get_key_value(staged_ns.as_ref()) {
                Some((existing_ns, existing_bucket)) => {
                    (Arc::clone(existing_ns), Some(existing_bucket.as_ref()))
                }
                None => (staged_ns, None),
            };
            next_bucket.for_each_mut(|name_arc, slot_obj| {
                let retained_old = match old_bucket.and_then(|b| b.get(name_arc.as_ref())) {
                    None => {
                        installs.push(InformerEvent::Added(Arc::clone(slot_obj)));
                        false
                    }
                    Some(old_obj) => classify_relist_update_in_place(
                        old_obj,
                        slot_obj,
                        &mut installs,
                        &mut replacements,
                    ),
                };
                if track_index_keys {
                    let key = ObjectKey::from_arcs(Arc::clone(&ns_arc), Arc::clone(name_arc));
                    index_keys.push((key, retained_old));
                }
            });
            next_by_ns.insert(ns_arc, Arc::new(next_bucket));
        }

        let mut deltas = installs;
        deltas.append(&mut replacements);
        for (ns_arc, bucket) in &self.by_ns {
            let next_bucket = next_by_ns.get(ns_arc.as_ref());
            for (name_arc, old_obj) in bucket.iter() {
                if !next_bucket.is_some_and(|b| b.contains_key(name_arc.as_ref())) {
                    deltas.push(InformerEvent::Deleted(Arc::clone(old_obj)));
                }
            }
        }

        // Rebuild all secondary indexes atomically without invoking user extractors.
        if !self.indexes.is_empty() {
            let empty_precomputed: BTreeMap<ObjectKey, Vec<String>> = BTreeMap::new();
            for (name, idx) in &mut self.indexes {
                let precomputed = extracted
                    .and_then(|map| map.get(name))
                    .unwrap_or(&empty_precomputed);
                idx.rebuild_from_relist(index_keys.iter().map(|(k, r)| (k, *r)), precomputed);
            }
        }

        let relist_keys = if self.track_relist_keys {
            Arc::new(build_relist_keys_from_buckets(&next_by_ns))
        } else {
            Arc::clone(&self.empty_relist_keys)
        };

        self.by_ns = next_by_ns;
        self.len = next_len;
        self.commit_relist_metadata(list_rv, relist_keys);
        let snapshot = self.build_snapshot();
        Ok(ReplaceOutcome { deltas, snapshot })
    }

    /// Storeless reflector full replacement: computes exact relist deltas using
    /// minimal `(rv, uid)` metadata and synthesizes tombstones for vanished or
    /// UID-replaced keys without pinning any `Arc<T>` in the store.
    fn replace_staged_storeless(
        &mut self,
        staged: StagedSnapshot<T>,
        list_rv: &str,
    ) -> Result<ReplaceOutcome<T>, InformerError> {
        if staged.len > self.max_objects {
            return Err(InformerError::capacity_exceeded(
                staged.len,
                self.max_objects,
            ));
        }

        let mut next_meta: BTreeMap<Arc<str>, BTreeMap<Arc<str>, StorelessMeta>> = BTreeMap::new();
        let next_len = staged.len;
        let mut installs: Vec<InformerEvent<T>> = Vec::new();
        let mut replacements: Vec<InformerEvent<T>> = Vec::new();

        for (staged_ns, next_bucket) in staged.by_ns {
            let (ns_arc, old_ns_map) = match self.storeless_meta.get_key_value(staged_ns.as_ref()) {
                Some((existing_ns, existing_map)) => (Arc::clone(existing_ns), Some(existing_map)),
                None => (staged_ns, None),
            };
            let mut next_ns_map: BTreeMap<Arc<str>, StorelessMeta> = BTreeMap::new();
            for (name_arc, new_obj) in next_bucket.into_entries() {
                let new_meta = new_obj.metadata();
                let next_entry = StorelessMeta {
                    rv: new_meta.resource_version.as_str().into(),
                    uid: new_meta.uid.as_str().into(),
                };
                match old_ns_map.and_then(|m| m.get(name_arc.as_ref())) {
                    None => {
                        installs.push(InformerEvent::Added(new_obj));
                    }
                    Some(old_entry) => {
                        let uid_replaced = !old_entry.uid.is_empty()
                            && !new_meta.uid.is_empty()
                            && old_entry.uid.as_ref() != new_meta.uid.as_str();
                        if uid_replaced {
                            if let Some(tombstone) =
                                self.build_tombstone(ns_arc.as_ref(), name_arc.as_ref(), old_entry)
                            {
                                replacements.push(InformerEvent::Deleted(tombstone));
                            }
                            replacements.push(InformerEvent::Added(new_obj));
                        } else {
                            let same_rv = !old_entry.rv.is_empty()
                                && old_entry.rv.as_ref() == new_meta.resource_version.as_str();
                            let same_uid = old_entry.uid.as_ref() == new_meta.uid.as_str();
                            if !(same_rv && same_uid) {
                                installs.push(InformerEvent::Modified {
                                    old: Arc::clone(&new_obj),
                                    new: new_obj,
                                });
                            }
                        }
                    }
                }
                next_ns_map.insert(name_arc, next_entry);
            }
            next_meta.insert(ns_arc, next_ns_map);
        }

        let mut deltas = installs;
        deltas.append(&mut replacements);
        for (ns_arc, old_ns_map) in &self.storeless_meta {
            let next_ns_map = next_meta.get(ns_arc.as_ref());
            for (name_arc, old_entry) in old_ns_map {
                if !next_ns_map.is_some_and(|m| m.contains_key(name_arc.as_ref())) {
                    if let Some(tombstone) =
                        self.build_tombstone(ns_arc.as_ref(), name_arc.as_ref(), old_entry)
                    {
                        deltas.push(InformerEvent::Deleted(tombstone));
                    }
                }
            }
        }

        let relist_keys = if self.track_relist_keys {
            Arc::new(build_relist_keys_from_storeless(&next_meta))
        } else {
            Arc::clone(&self.empty_relist_keys)
        };

        self.storeless_meta = next_meta;
        self.storeless_len = next_len;
        self.commit_relist_metadata(list_rv, relist_keys);
        let snapshot = self.build_snapshot();
        Ok(ReplaceOutcome { deltas, snapshot })
    }

    fn commit_relist_metadata(&mut self, list_rv: &str, relist_keys: Arc<RelistKeySet>) {
        if !list_rv.is_empty() {
            let rv_arc: Arc<str> = Arc::from(list_rv);
            self.last_rv = LastRv::Owned(Arc::clone(&rv_arc));
            self.last_relist_rv = rv_arc;
        } else {
            self.last_relist_rv = Arc::from("");
        }
        self.last_relist_keys = relist_keys;
        self.last_write_was_relist = true;
        self.generation = self.generation.saturating_add(1);
        self.data_gen = self.data_gen.saturating_add(1);
        self.relist_generation = self.relist_generation.saturating_add(1);
    }

    /// Advances `last_rv` from `rv_override` or the object's own version.
    ///
    /// With `share_obj` (watch upserts, whose object stays cached) the
    /// snapshot borrows the object's `resourceVersion` instead of allocating
    /// an `Arc<str>` copy per event; a deleted object is not retained just
    /// for its version string.
    fn maybe_advance_rv(&mut self, obj: &Arc<T>, rv_override: Option<&str>, share_obj: bool) {
        if let Some(rv) = rv_override {
            if !rv.is_empty() && rv != "0" {
                self.last_rv = LastRv::owned(rv);
                return;
            }
        }
        let obj_rv = obj.metadata().resource_version();
        if !obj_rv.is_empty() && obj_rv != "0" {
            self.last_rv = if share_obj {
                LastRv::Object(Arc::clone(obj), object_resource_version::<T>)
            } else {
                LastRv::owned(obj_rv)
            };
        }
    }
}

fn build_relist_keys_from_buckets<T>(
    by_ns: &BTreeMap<Arc<str>, Arc<NamespaceBucket<T>>>,
) -> RelistKeySet {
    let mut relist_keys: RelistKeySet = BTreeMap::new();
    for (ns_arc, bucket) in by_ns {
        let mut names = Vec::with_capacity(bucket.len());
        for name_arc in bucket.keys() {
            names.push(Arc::clone(name_arc));
        }
        relist_keys.insert(Arc::clone(ns_arc), names.into_boxed_slice());
    }
    relist_keys
}

fn build_relist_keys_from_storeless(
    meta: &BTreeMap<Arc<str>, BTreeMap<Arc<str>, StorelessMeta>>,
) -> RelistKeySet {
    let mut relist_keys: RelistKeySet = BTreeMap::new();
    for (ns_arc, ns_map) in meta {
        let mut names = Vec::with_capacity(ns_map.len());
        for name_arc in ns_map.keys() {
            names.push(Arc::clone(name_arc));
        }
        relist_keys.insert(Arc::clone(ns_arc), names.into_boxed_slice());
    }
    relist_keys
}

/// Returns `true` when `old_obj` and `new_obj` have the same non-empty
/// `resourceVersion` and identical `uid`, matching the `retained_old == true`
/// branch of [`classify_relist_update_in_place`].
#[inline]
fn is_same_rv_and_uid<T: ResourceObject>(old_obj: &T, new_obj: &T) -> bool {
    let old_meta = old_obj.metadata();
    let new_meta = new_obj.metadata();
    !old_meta.resource_version.is_empty()
        && old_meta.resource_version == new_meta.resource_version
        && old_meta.uid == new_meta.uid
}

/// Decides what synthetic delta(s) a relist produces when `key` existed before
/// and exists after relist, updating `*slot_obj` in place to retain `old_obj`
/// when `(resourceVersion, uid)` is unchanged. Returns `true` if `old_obj` was
/// retained.
fn classify_relist_update_in_place<T: ResourceObject>(
    old_obj: &Arc<T>,
    slot_obj: &mut Arc<T>,
    installs: &mut Vec<InformerEvent<T>>,
    replacements: &mut Vec<InformerEvent<T>>,
) -> bool {
    let old_meta = old_obj.metadata();
    let new_meta = slot_obj.metadata();

    let uid_replaced =
        !old_meta.uid.is_empty() && !new_meta.uid.is_empty() && old_meta.uid != new_meta.uid;
    if uid_replaced {
        // Object was deleted and recreated with the same `(ns, name)` between relists.
        replacements.push(InformerEvent::Deleted(Arc::clone(old_obj)));
        replacements.push(InformerEvent::Added(Arc::clone(slot_obj)));
        return false;
    }

    let same_rv = !old_meta.resource_version.is_empty()
        && old_meta.resource_version == new_meta.resource_version;
    let same_uid = old_meta.uid == new_meta.uid;
    if same_rv && same_uid {
        // Unchanged at identical resourceVersion and UID: retain old Arc to
        // preserve pointer identity and avoid spurious Modified storms.
        *slot_obj = Arc::clone(old_obj);
        return true;
    }

    installs.push(InformerEvent::Modified {
        old: Arc::clone(old_obj),
        new: Arc::clone(slot_obj),
    });
    false
}

/// Thread-safe, single-writer, snapshot-read zero-copy cache with secondary
/// indexes and lazily-initialized `rk-meta-soa` Bloom label indexing.
///
/// Lock ordering across the crate is strictly `writer -> meta` and
/// `writer -> hub.inner`. Holding `writer` across state mutation, `meta` SoA
/// update, `snap_tx.send_replace`, and `EventHub` target capture guarantees
/// strict generation monotonicity and an atomic seed-and-subscribe boundary.
pub(crate) struct IndexerStore<T> {
    writer: Mutex<WriterState<T>>,
    snap_tx: watch::Sender<Arc<CacheSnapshot<T>>>,
    meta: Arc<RwLock<MetaSnapshot<T>>>,
}

impl<T: ResourceObject> IndexerStore<T> {
    pub(crate) fn new(
        max_objects: usize,
        retain_store: bool,
        track_relist_keys: bool,
        tombstone: Option<TombstoneFn<T>>,
    ) -> Self {
        let initial_snap = Arc::new(CacheSnapshot::default());
        let (snap_tx, _rx) = watch::channel(Arc::clone(&initial_snap));
        let meta = Arc::new(RwLock::new(MetaSnapshot {
            soa: None,
            meta_of: object_metadata::<T>,
            snapshot: initial_snap,
        }));
        Self {
            writer: Mutex::new(WriterState::new(
                max_objects,
                retain_store,
                track_relist_keys,
                tombstone,
            )),
            snap_tx,
            meta,
        }
    }

    pub(crate) fn lister(&self) -> Lister<T> {
        Lister {
            snap_rx: self.snap_tx.subscribe(),
            meta: Arc::clone(&self.meta),
        }
    }

    /// Captures all current cached objects as [`InformerEvent::Resync`] events
    /// together with the current `EventHub` subscriber list atomically under
    /// `writer` (used for local periodic resync).
    ///
    /// Builds the event vector directly (one `Vec`, not an intermediate
    /// `Vec<Arc<T>>`), and captures the subscriber list first so a resync pass
    /// with no subscribers clones no objects at all.
    pub(crate) fn snapshot_resync_and_capture(
        &self,
        hub: &EventHub<T>,
    ) -> (Vec<InformerEvent<T>>, SharedTargets<T>) {
        let guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let targets = hub.snapshot_targets();
        if targets.is_empty() {
            return (Vec::new(), targets);
        }
        let mut out = Vec::with_capacity(guard.len);
        for bucket in guard.by_ns.values() {
            for obj in bucket.values() {
                out.push(InformerEvent::Resync(Arc::clone(obj)));
            }
        }
        (out, targets)
    }

    /// Atomically seeds a new subscription with the exact current cache
    /// snapshot and registers it in `hub` under `writer` so no event can be
    /// missed, duplicated, or ordered before the initial seed.
    pub(crate) fn subscribe_seeded(
        &self,
        hub: &Arc<EventHub<T>>,
        config: SubscriptionConfig,
    ) -> Result<EventSubscription<T>, InformerError> {
        let prepared = EventHub::prepare_channel(config)?;
        let guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.retain_store {
            return Err(InformerError::invalid_config(
                "seed_initial_snapshot is not supported when retain_store is false",
            ));
        }
        let mut seeded: usize = 0;
        'seed: for bucket in guard.by_ns.values() {
            for obj in bucket.values() {
                if prepared
                    .tx
                    .try_send(InformerEvent::Added(Arc::clone(obj)))
                    .is_err()
                {
                    let dropped = guard.len.saturating_sub(seeded);
                    prepared
                        .lag
                        .record_drops(u64::try_from(dropped).unwrap_or(u64::MAX));
                    break 'seed;
                }
                seeded = seeded.saturating_add(1);
            }
        }
        Ok(hub.register_prepared(config.overflow_policy, prepared))
    }

    pub(crate) fn len(&self) -> usize {
        self.snap_tx.borrow().len
    }

    pub(crate) fn soa_diagnostics(&self) -> (usize, usize) {
        let guard = self.meta.read().unwrap_or_else(PoisonError::into_inner);
        match guard.soa.as_ref() {
            Some(soa) => (soa.memory_bytes(), soa.live_symbols()),
            None => (0, 0),
        }
    }

    pub(crate) fn add_index(&self, def: IndexDef<T>) -> Result<(), InformerError> {
        // Snapshot existing objects briefly so user-supplied index extractors
        // run completely outside `store.writer` (preventing re-entrant deadlocks).
        let (mut snap_gen, mut to_extract) = {
            let guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.retain_store {
                return Err(InformerError::invalid_config(
                    "secondary indexes are not supported when retain_store is false",
                ));
            }
            if guard.indexes.contains_key(def.name()) {
                return Err(InformerError::duplicate_index(def.name()));
            }
            (guard.generation, guard.snapshot_pairs())
        };

        let mut extracted: BTreeMap<ObjectKey, (Arc<T>, Vec<String>)> = BTreeMap::new();
        let mut scratch = Vec::new();
        loop {
            for (key, obj) in to_extract.drain(..) {
                def.extract(&obj, &mut scratch);
                extracted.insert(key, (obj, scratch.clone()));
            }

            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.indexes.contains_key(def.name()) {
                return Err(InformerError::duplicate_index(def.name()));
            }
            if guard.generation != snap_gen {
                snap_gen = guard.generation;
                for (ns_arc, bucket) in &guard.by_ns {
                    for (name_arc, obj) in bucket.iter() {
                        let key = ObjectKey::from_arcs(Arc::clone(ns_arc), Arc::clone(name_arc));
                        let unchanged = extracted
                            .get(&key)
                            .is_some_and(|(cached, _)| Arc::ptr_eq(cached, obj));
                        if !unchanged {
                            to_extract.push((key, Arc::clone(obj)));
                        }
                    }
                }
                drop(guard);
                continue;
            }

            let snap = guard.install_index(def, &extracted)?;
            self.publish_snapshot_only_locked(snap);
            drop(guard);
            return Ok(());
        }
    }

    pub(crate) fn apply_upsert_and_capture(
        &self,
        obj: &Arc<T>,
        rv_override: Option<&str>,
        hub: &EventHub<T>,
    ) -> Result<(InformerEvent<T>, SharedTargets<T>), InformerError> {
        let _ = validate_meta_key(obj.metadata(), T::is_namespaced())?;

        // Fast-path inside the first writer lock when storeless or when no
        // secondary indexes are registered, avoiding a second mutex round-trip
        // per watch event.
        let (mut idx_gen, mut pending_defs): (u64, Vec<IndexDef<T>>) = {
            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.retain_store {
                let outcome = guard.apply_upsert_storeless(obj, rv_override)?;
                self.publish_snapshot_only_locked(outcome.snapshot);
                let targets = hub.snapshot_targets();
                drop(guard);
                return Ok((outcome.event, targets));
            }
            if guard.indexes.is_empty() {
                let outcome = guard.apply_upsert(obj, rv_override, None)?;
                {
                    let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
                    if let Some(soa) = meta_guard.soa.as_mut() {
                        if let Some(key) = outcome.key.as_ref() {
                            soa.upsert_meta(key.namespace(), key.name(), obj.metadata());
                        }
                    }
                    meta_guard.snapshot = Arc::clone(&outcome.snapshot);
                }
                self.snap_tx.send_replace(outcome.snapshot);
                let targets = hub.snapshot_targets();
                drop(guard);
                return Ok((outcome.event, targets));
            }
            let defs = guard.indexes.values().map(|r| r.def().clone()).collect();
            (guard.index_gen, defs)
        };

        // Snapshot index definitions briefly and evaluate extractors outside
        // `store.writer` so re-entrant extractors (e.g. seeded `subscribe()`)
        // can never self-deadlock.
        let mut extracted: BTreeMap<Arc<str>, Vec<String>> = BTreeMap::new();
        let mut scratch = Vec::new();
        loop {
            for def in pending_defs.drain(..) {
                def.extract(obj, &mut scratch);
                extracted.insert(Arc::clone(def.name_arc()), scratch.clone());
            }

            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.index_gen != idx_gen {
                idx_gen = guard.index_gen;
                pending_defs = guard
                    .indexes
                    .iter()
                    .filter(|(name, _)| !extracted.contains_key(*name))
                    .map(|(_, reg)| reg.def().clone())
                    .collect();
                drop(guard);
                continue;
            }

            let outcome = guard.apply_upsert(obj, rv_override, Some(&extracted))?;
            {
                let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(soa) = meta_guard.soa.as_mut() {
                    if let Some(key) = outcome.key.as_ref() {
                        soa.upsert_meta(key.namespace(), key.name(), obj.metadata());
                    }
                }
                meta_guard.snapshot = Arc::clone(&outcome.snapshot);
            }
            self.snap_tx.send_replace(outcome.snapshot);
            let targets = hub.snapshot_targets();
            drop(guard);
            return Ok((outcome.event, targets));
        }
    }

    pub(crate) fn apply_delete_and_capture(
        &self,
        obj: Arc<T>,
        rv_override: Option<&str>,
        hub: &EventHub<T>,
    ) -> Result<(Option<InformerEvent<T>>, SharedTargets<T>), InformerError> {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let outcome = guard.apply_delete(obj, rv_override)?;
        {
            let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(soa) = meta_guard.soa.as_mut() {
                if let Some(key) = outcome.key.as_ref() {
                    soa.remove_meta(key.namespace(), key.name());
                }
            }
            meta_guard.snapshot = Arc::clone(&outcome.snapshot);
        }
        self.snap_tx.send_replace(outcome.snapshot);
        let targets = if outcome.event.is_some() {
            hub.snapshot_targets()
        } else {
            hub.empty_targets()
        };
        drop(guard);
        Ok((outcome.event, targets))
    }

    pub(crate) fn update_resource_version(&self, rv: &str) {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let snap = guard.update_rv(rv);
        self.publish_snapshot_only_locked(snap);
        drop(guard);
    }

    pub(crate) fn replace_staged_and_capture(
        &self,
        staged: StagedSnapshot<T>,
        list_rv: &str,
        hub: &EventHub<T>,
    ) -> Result<(Vec<InformerEvent<T>>, SharedTargets<T>), InformerError> {
        let (mut idx_gen, mut base_data_gen, mut base_snap, mut pending_defs): (
            u64,
            u64,
            Arc<CacheSnapshot<T>>,
            Vec<IndexDef<T>>,
        ) = {
            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if staged.len > guard.max_objects {
                return Err(InformerError::capacity_exceeded(
                    staged.len,
                    guard.max_objects,
                ));
            }
            if !guard.retain_store {
                let outcome = guard.replace_staged_storeless(staged, list_rv)?;
                self.publish_snapshot_only_locked(outcome.snapshot);
                let targets = if outcome.deltas.is_empty() {
                    hub.empty_targets()
                } else {
                    hub.snapshot_targets()
                };
                drop(guard);
                return Ok((outcome.deltas, targets));
            }
            if guard.indexes.is_empty() {
                let outcome = guard.replace_staged_retained(staged, list_rv, None)?;
                {
                    let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
                    if let Some(soa) = meta_guard.soa.as_mut() {
                        soa.rebuild_from(outcome.snapshot.by_ns.iter().flat_map(|(ns, bucket)| {
                            bucket
                                .iter()
                                .map(move |(name, obj)| (ns.as_ref(), name.as_ref(), obj))
                        }));
                    }
                    meta_guard.snapshot = Arc::clone(&outcome.snapshot);
                }
                self.snap_tx.send_replace(outcome.snapshot);
                let targets = if outcome.deltas.is_empty() {
                    hub.empty_targets()
                } else {
                    hub.snapshot_targets()
                };
                drop(guard);
                return Ok((outcome.deltas, targets));
            }
            let defs = guard.indexes.values().map(|r| r.def().clone()).collect();
            let snap = Arc::clone(&*self.snap_tx.borrow());
            (guard.index_gen, guard.data_gen, snap, defs)
        };

        let mut extracted: BTreeMap<Arc<str>, BTreeMap<ObjectKey, Vec<String>>> = BTreeMap::new();
        let mut scratch = Vec::new();
        loop {
            for def in pending_defs.drain(..) {
                let mut per_obj: BTreeMap<ObjectKey, Vec<String>> = BTreeMap::new();
                for (ns_arc, bucket) in &staged.by_ns {
                    let old_bucket = base_snap.by_ns.get(ns_arc.as_ref());
                    for (name_arc, obj) in bucket.iter() {
                        // Skip redundant index extraction for unchanged items whose
                        // previous `Arc<T>` and forward index entries will be retained.
                        if old_bucket
                            .and_then(|b| b.get(name_arc.as_ref()))
                            .is_some_and(|old_obj| {
                                is_same_rv_and_uid(old_obj.as_ref(), obj.as_ref())
                            })
                        {
                            continue;
                        }
                        def.extract(obj, &mut scratch);
                        if !scratch.is_empty() {
                            let key =
                                ObjectKey::from_arcs(Arc::clone(ns_arc), Arc::clone(name_arc));
                            per_obj.insert(key, scratch.clone());
                        }
                    }
                }
                extracted.insert(Arc::clone(def.name_arc()), per_obj);
            }

            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.data_gen != base_data_gen {
                base_data_gen = guard.data_gen;
                idx_gen = guard.index_gen;
                base_snap = Arc::clone(&*self.snap_tx.borrow());
                extracted.clear();
                pending_defs = guard.indexes.values().map(|r| r.def().clone()).collect();
                drop(guard);
                continue;
            }
            if guard.index_gen != idx_gen {
                idx_gen = guard.index_gen;
                pending_defs = guard
                    .indexes
                    .iter()
                    .filter(|(name, _)| !extracted.contains_key(*name))
                    .map(|(_, reg)| reg.def().clone())
                    .collect();
                drop(guard);
                continue;
            }

            let outcome = guard.replace_staged_retained(staged, list_rv, Some(&extracted))?;
            {
                let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
                if let Some(soa) = meta_guard.soa.as_mut() {
                    soa.rebuild_from(outcome.snapshot.by_ns.iter().flat_map(|(ns, bucket)| {
                        bucket
                            .iter()
                            .map(move |(name, obj)| (ns.as_ref(), name.as_ref(), obj))
                    }));
                }
                meta_guard.snapshot = Arc::clone(&outcome.snapshot);
            }
            self.snap_tx.send_replace(outcome.snapshot);
            let targets = if outcome.deltas.is_empty() {
                hub.empty_targets()
            } else {
                hub.snapshot_targets()
            };
            drop(guard);
            return Ok((outcome.deltas, targets));
        }
    }

    fn publish_snapshot_only_locked(&self, snap: Arc<CacheSnapshot<T>>) {
        {
            let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
            meta_guard.snapshot = Arc::clone(&snap);
        }
        self.snap_tx.send_replace(snap);
    }
}
