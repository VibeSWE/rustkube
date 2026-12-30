//! Zero-copy immutable snapshot cache (`IndexerStore<T>`) and concurrent
//! [`Lister<T>`] reader.
//!
//! * Objects are stored once as `Arc<T>` — zero `DeepCopy` across [`Lister<T>`]
//!   reads and event handler notifications (`Arc::ptr_eq` preserved).
//! * Namespace buckets (`Arc<ChunkedBucket>`: `Arc`'d sorted chunks of at
//!   most 64 entries) and reverse secondary indexes (`Arc<SnapshotReverseIndex>`)
//!   use copy-on-write structural sharing, so a watch event copies one chunk of
//!   its namespace rather than the whole namespace, and readers clone an
//!   immutable `Arc<CacheSnapshot>` under a brief shared
//!   [`tokio::sync::watch`] read lock and execute all traversals completely
//!   outside the writer mutex.
//! * Label selector queries (`list_by_selector` / `list_namespace_by_selector`)
//!   take a shared [`std::sync::RwLock`] read lock over the `rk-meta-soa` index
//!   paired with its matching `Arc<CacheSnapshot>`, then release the lock
//!   before sorting and materializing object handles.
//! * Enforces `max_objects` without silent eviction so runaway API responses
//!   return [`InformerErrorKind::CapacityExceeded`](crate::InformerErrorKind::CapacityExceeded).
//! * All B-tree, chunked-bucket, index, and writer state machines live on
//!   non-generic erased types (`ErasedObj = Arc<dyn Any + Send + Sync>`) so
//!   every `ResourceObject` shares one copy of the store machine code with
//!   zero extra steady-state heap allocations.

use core::any::Any;
use core::fmt;
use core::marker::PhantomData;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use rk_client_api::ResourceObject;
use rk_meta_soa::LabelSelector;
use tokio::sync::watch;

use crate::bucket::{ChunkedBucket, ErasedObj};
use crate::error::InformerError;
use crate::events::{
    DispatchTargets, EventHub, EventSubscription, InformerEvent, SubscriptionConfig,
};
use crate::index::{ErasedIndexDef, IndexDef, RegisteredIndex, SnapshotReverseIndex, SoaMetaIndex};
use crate::informer::TombstoneFn;
use crate::key::{ObjectKey, validate_meta_key};

type NamespaceBucket = ChunkedBucket<dyn Any + Send + Sync>;
type RelistKeySet = BTreeMap<Arc<str>, Box<[Arc<str>]>>;
type RelistExtracted = BTreeMap<Arc<str>, BTreeMap<ObjectKey, Vec<String>>>;
type SharedTargets<T> = Arc<DispatchTargets<T>>;
type ErasedTombstoneFn = Arc<dyn Fn(rk_api_meta::ObjectMeta) -> ErasedObj + Send + Sync>;

#[cold]
#[inline(never)]
fn empty_object_meta() -> &'static rk_api_meta::ObjectMeta {
    static EMPTY: OnceLock<rk_api_meta::ObjectMeta> = OnceLock::new();
    EMPTY.get_or_init(rk_api_meta::ObjectMeta::default)
}

fn object_metadata_erased<T: ResourceObject>(raw: &dyn Any) -> &rk_api_meta::ObjectMeta {
    match raw.downcast_ref::<T>() {
        Some(t) => t.metadata(),
        None => empty_object_meta(),
    }
}

#[derive(Copy, Clone)]
pub(crate) struct StoreTypeOps {
    pub(crate) is_namespaced: bool,
    pub(crate) meta_of: fn(&dyn Any) -> &rk_api_meta::ObjectMeta,
}

impl StoreTypeOps {
    #[inline]
    pub(crate) fn for_type<T: ResourceObject>() -> Self {
        Self {
            is_namespaced: T::is_namespaced(),
            meta_of: object_metadata_erased::<T>,
        }
    }

    #[inline]
    fn meta<'a>(&self, obj: &'a ErasedObj) -> &'a rk_api_meta::ObjectMeta {
        (self.meta_of)(obj.as_ref())
    }
}

#[inline]
fn relist_keys_contain(keys: &RelistKeySet, namespace: &str, name: &str) -> bool {
    keys.get(namespace)
        .is_some_and(|names| names.binary_search_by(|k| k.as_ref().cmp(name)).is_ok())
}

/// Last observed `resourceVersion`: an owned string, or a cached object whose
/// own `metadata.resourceVersion` it is. Watch upserts use the latter, so the
/// hot path shares the object instead of allocating an `Arc<str>` per event.
#[derive(Clone)]
enum LastRv {
    Owned(Arc<str>),
    Object(ErasedObj, fn(&dyn Any) -> &rk_api_meta::ObjectMeta),
}

impl LastRv {
    fn owned(rv: &str) -> Self {
        Self::Owned(Arc::from(rv))
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Owned(rv) => rv,
            Self::Object(obj, meta_of) => meta_of(obj.as_ref()).resource_version(),
        }
    }

    /// Shared handle; allocates only when the version lives in an object.
    fn to_arc(&self) -> Arc<str> {
        match self {
            Self::Owned(rv) => Arc::clone(rv),
            Self::Object(obj, meta_of) => Arc::from(meta_of(obj.as_ref()).resource_version()),
        }
    }
}

trait ObjCollector {
    fn reserve(&mut self, len: usize);
    fn push(&mut self, raw: &ErasedObj);
}

struct TypedVecCollector<T>(Vec<Arc<T>>);

impl<T: Send + Sync + 'static> ObjCollector for TypedVecCollector<T> {
    #[inline]
    fn reserve(&mut self, len: usize) {
        self.0.reserve(len);
    }

    #[inline]
    fn push(&mut self, raw: &ErasedObj) {
        if let Ok(typed) = Arc::clone(raw).downcast::<T>() {
            self.0.push(typed);
        }
    }
}

/// Immutable point-in-time snapshot shared across all [`Lister<T>`] clones.
pub(crate) struct CacheSnapshot {
    by_ns: BTreeMap<Arc<str>, Arc<NamespaceBucket>>,
    indexes: BTreeMap<Arc<str>, Arc<SnapshotReverseIndex>>,
    len: usize,
    last_rv: LastRv,
    generation: u64,
    relist_generation: u64,
    last_relist_rv: Arc<str>,
    last_relist_keys: Arc<RelistKeySet>,
    last_write_was_relist: bool,
}

impl Default for CacheSnapshot {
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

impl CacheSnapshot {
    fn get_object(&self, namespace: &str, name: &str) -> Option<ErasedObj> {
        self.by_ns
            .get(namespace)
            .and_then(|bucket| bucket.get(name))
            .map(Arc::clone)
    }

    /// Borrowed `(namespace, name, object)` entry for a key, if cached.
    fn get_entry(&self, namespace: &str, name: &str) -> Option<(&str, &str, &ErasedObj)> {
        let (ns_arc, bucket) = self.by_ns.get_key_value(namespace)?;
        let (name_arc, obj) = bucket.get_key_value(name)?;
        Some((ns_arc.as_ref(), name_arc.as_ref(), obj))
    }

    fn collect_all(&self, out: &mut dyn ObjCollector) {
        out.reserve(self.len);
        for bucket in self.by_ns.values() {
            for obj in bucket.values() {
                out.push(obj);
            }
        }
    }

    fn collect_namespace(&self, namespace: &str, out: &mut dyn ObjCollector) {
        let Some(bucket) = self.by_ns.get(namespace) else {
            return;
        };
        out.reserve(bucket.len());
        for obj in bucket.values() {
            out.push(obj);
        }
    }

    #[inline]
    fn namespace_len(&self, namespace: &str) -> usize {
        self.by_ns.get(namespace).map_or(0, |bucket| bucket.len())
    }

    fn collect_by_index(
        &self,
        index_name: &str,
        value: &str,
        out: &mut dyn ObjCollector,
    ) -> Result<(), InformerError> {
        let Some(rev) = self.indexes.get(index_name) else {
            return Err(InformerError::index_not_found(index_name));
        };
        let Some(keys) = rev.get(value) else {
            return Ok(());
        };
        out.reserve(keys.len());
        for key in keys.iter() {
            if let Some(bucket) = self.by_ns.get(key.namespace()) {
                if let Some(obj) = bucket.get(key.name()) {
                    out.push(obj);
                }
            }
        }
        Ok(())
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
    inner: Arc<CacheSnapshot>,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for StoreSnapshot<T> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            _marker: PhantomData,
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

impl<T: Send + Sync + 'static> StoreSnapshot<T> {
    /// Zero-allocation point lookup by `(namespace, name)`.
    #[inline]
    #[must_use]
    pub fn get(&self, namespace: &str, name: &str) -> Option<Arc<T>> {
        self.inner
            .get_object(namespace, name)
            .and_then(|raw| raw.downcast::<T>().ok())
    }

    /// Zero-allocation point lookup for a cluster-scoped object (`namespace == ""`).
    #[inline]
    #[must_use]
    pub fn get_cluster(&self, name: &str) -> Option<Arc<T>> {
        self.get("", name)
    }

    /// Zero-allocation point lookup by [`ObjectKey`].
    #[inline]
    #[must_use]
    pub fn get_by_key(&self, key: &ObjectKey) -> Option<Arc<T>> {
        self.get(key.namespace(), key.name())
    }

    /// Lists all objects in ascending UTF-8 `(namespace, name)` lexical order.
    #[must_use]
    pub fn list_all(&self) -> Vec<Arc<T>> {
        let mut out = TypedVecCollector(Vec::new());
        self.inner.collect_all(&mut out);
        out.0
    }

    /// Lists all objects in `namespace` in ascending UTF-8 `name` order.
    #[must_use]
    pub fn list_namespace(&self, namespace: &str) -> Vec<Arc<T>> {
        let mut out = TypedVecCollector(Vec::new());
        self.inner.collect_namespace(namespace, &mut out);
        out.0
    }

    /// Looks up all objects matching `value` in secondary index `index_name`.
    pub fn by_index(&self, index_name: &str, value: &str) -> Result<Vec<Arc<T>>, InformerError> {
        let mut out = TypedVecCollector(Vec::new());
        self.inner.collect_by_index(index_name, value, &mut out)?;
        Ok(out.0)
    }
}

impl<T> StoreSnapshot<T> {
    /// Number of objects in `namespace` without allocating or cloning handles.
    #[inline]
    #[must_use]
    pub fn namespace_len(&self, namespace: &str) -> usize {
        self.inner.namespace_len(namespace)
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
struct MetaSnapshot {
    soa: Option<SoaMetaIndex>,
    meta_of: fn(&dyn Any) -> &rk_api_meta::ObjectMeta,
    snapshot: Arc<CacheSnapshot>,
}

#[derive(Clone)]
struct ListerCore {
    snap_rx: watch::Receiver<Arc<CacheSnapshot>>,
    meta: Arc<RwLock<MetaSnapshot>>,
}

impl ListerCore {
    #[inline]
    fn current_snapshot(&self) -> Arc<CacheSnapshot> {
        Arc::clone(&*self.snap_rx.borrow())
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
                    .map(move |(name, obj)| (ns.as_ref(), name.as_ref(), meta_of(obj.as_ref())))
            }));
            guard.soa = Some(soa);
        }
    }

    fn select_with_soa(
        &self,
        namespace: Option<&str>,
        selector: &LabelSelector,
        out: &mut dyn ObjCollector,
    ) {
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
        let mut hits: Vec<(&str, &str, &ErasedObj)> = Vec::new();
        if let Some(soa) = guard.soa.as_ref() {
            soa.for_each_match(namespace, selector, |ns, name| {
                if let Some(hit) = snap.get_entry(ns, name) {
                    hits.push(hit);
                }
            });
        }
        drop(guard);
        hits.sort_unstable_by_key(|&(ns, name, _)| (ns, name));
        out.reserve(hits.len());
        for (_, _, obj) in hits {
            out.push(obj);
        }
    }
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
///   `Arc<CacheSnapshot>` (or read a scalar field), and never touch the
///   store's writer mutex. All B-tree lookups and traversals run lock-free on
///   the cloned immutable snapshot.
/// * Label selector queries ([`Self::list_by_selector`],
///   [`Self::list_namespace_by_selector`]) acquire a shared [`RwLock`] read lock
///   over the `rk-meta-soa` Bloom table and its paired `CacheSnapshot` for the
///   duration of the SoA key scan, then drop the read lock before sorting and
///   materializing `Arc<T>` results.
pub struct Lister<T> {
    core: ListerCore,
    _marker: PhantomData<fn() -> T>,
}

impl<T> Clone for Lister<T> {
    fn clone(&self) -> Self {
        Self {
            core: self.core.clone(),
            _marker: PhantomData,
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

impl<T: Send + Sync + 'static> Lister<T> {
    /// Zero-allocation point lookup by `(namespace, name)`.
    #[inline]
    #[must_use]
    pub fn get(&self, namespace: &str, name: &str) -> Option<Arc<T>> {
        self.core
            .current_snapshot()
            .get_object(namespace, name)
            .and_then(|raw| raw.downcast::<T>().ok())
    }

    /// Zero-allocation point lookup for a cluster-scoped object (`namespace == ""`).
    #[inline]
    #[must_use]
    pub fn get_cluster(&self, name: &str) -> Option<Arc<T>> {
        self.get("", name)
    }

    /// Zero-allocation point lookup by [`ObjectKey`].
    #[inline]
    #[must_use]
    pub fn get_by_key(&self, key: &ObjectKey) -> Option<Arc<T>> {
        self.get(key.namespace(), key.name())
    }

    /// Lists all cached objects in ascending UTF-8 `(namespace, name)` order.
    #[must_use]
    pub fn list_all(&self) -> Vec<Arc<T>> {
        let mut out = TypedVecCollector(Vec::new());
        self.core.current_snapshot().collect_all(&mut out);
        out.0
    }

    /// Lists all cached objects in `namespace` in ascending UTF-8 `name` order.
    #[must_use]
    pub fn list_namespace(&self, namespace: &str) -> Vec<Arc<T>> {
        let mut out = TypedVecCollector(Vec::new());
        self.core
            .current_snapshot()
            .collect_namespace(namespace, &mut out);
        out.0
    }

    /// Looks up all cached objects matching `value` in secondary index `index_name`.
    pub fn by_index(&self, index_name: &str, value: &str) -> Result<Vec<Arc<T>>, InformerError> {
        let mut out = TypedVecCollector(Vec::new());
        self.core
            .current_snapshot()
            .collect_by_index(index_name, value, &mut out)?;
        Ok(out.0)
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
        let mut out = TypedVecCollector(Vec::new());
        self.core.select_with_soa(None, selector, &mut out);
        out.0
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
        let mut out = TypedVecCollector(Vec::new());
        self.core
            .select_with_soa(Some(namespace), selector, &mut out);
        out.0
    }
}

impl<T> Lister<T> {
    /// Captures a frozen, consistent [`StoreSnapshot<T>`] via a brief shared
    /// [`tokio::sync::watch`] read lock (releasing it immediately after
    /// cloning the snapshot `Arc`).
    #[inline]
    #[must_use]
    pub fn snapshot(&self) -> StoreSnapshot<T> {
        StoreSnapshot {
            inner: self.core.current_snapshot(),
            _marker: PhantomData,
        }
    }

    /// Returns all currently populated distinct keys in secondary index `index_name`.
    pub fn index_keys(&self, index_name: &str) -> Result<Vec<String>, InformerError> {
        self.core.current_snapshot().index_keys(index_name)
    }

    /// Number of objects currently in the cache.
    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.core.snap_rx.borrow().len
    }

    /// Number of cached objects in `namespace` without allocating a `Vec` or
    /// cloning `Arc<T>` handles.
    #[inline]
    #[must_use]
    pub fn namespace_len(&self, namespace: &str) -> usize {
        self.core.snap_rx.borrow().namespace_len(namespace)
    }

    /// `true` when the cache contains zero objects.
    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.core.snap_rx.borrow().len == 0
    }

    /// Last observed Kubernetes `resourceVersion`.
    #[must_use]
    pub fn last_resource_version(&self) -> String {
        self.core.current_snapshot().last_rv.as_str().to_owned()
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
        self.core.current_snapshot().last_rv.to_arc()
    }

    /// Monotonic local snapshot generation counter.
    #[inline]
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.core.snap_rx.borrow().generation
    }

    /// Monotonic full-relist generation counter, incremented ONLY on atomic
    /// full store replacements (`replace`) and never on single-object watch
    /// events.
    #[inline]
    #[must_use]
    pub fn relist_generation(&self) -> u64 {
        self.core.snap_rx.borrow().relist_generation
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
        Arc::clone(&self.core.snap_rx.borrow().last_relist_rv)
    }

    /// `true` if `(namespace, name)` was present in the most recent full store
    /// replacement (`replace`), independent of subsequent watch mutations.
    /// Always returns `false` unless [`crate::InformerConfig::track_relist_keys`]
    /// is enabled.
    #[inline]
    #[must_use]
    pub fn last_relist_contains(&self, namespace: &str, name: &str) -> bool {
        relist_keys_contain(
            &self.core.snap_rx.borrow().last_relist_keys,
            namespace,
            name,
        )
    }

    /// `true` when the most recent object mutation committed to the store was
    /// an atomic full store replacement (`replace`).
    #[inline]
    #[must_use]
    pub fn last_write_was_relist(&self) -> bool {
        self.core.snap_rx.borrow().last_write_was_relist
    }
}

/// Staged full-list / WatchList snapshot built directly into namespace-interned
/// [`ChunkedBucket`]s, avoiding an intermediate flat `BTreeMap<ObjectKey, Arc<T>>`
/// and duplicate namespace `Arc<str>` allocations during list/relist.
pub(crate) struct StagedSnapshot {
    by_ns: BTreeMap<Arc<str>, NamespaceBucket>,
    len: usize,
    ops: StoreTypeOps,
}

impl StagedSnapshot {
    pub(crate) fn new(ops: StoreTypeOps) -> Self {
        Self {
            by_ns: BTreeMap::new(),
            len: 0,
            ops,
        }
    }

    pub(crate) fn upsert_erased(
        &mut self,
        obj: ErasedObj,
        max_objects: usize,
    ) -> Result<(), InformerError> {
        let (ns_str, name_str) = validate_meta_key(self.ops.meta(&obj), self.ops.is_namespaced)?;
        if let Some(bucket) = self.by_ns.get_mut(ns_str) {
            if self.len >= max_objects && !bucket.contains_key(name_str) {
                return Err(InformerError::capacity_exceeded(
                    self.len.saturating_add(1),
                    max_objects,
                ));
            }
            let name_arc: Arc<str> = Arc::from(name_str);
            if bucket.insert(name_arc, obj).is_none() {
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
            bucket.insert(name_arc, obj);
            self.by_ns.insert(ns_arc, bucket);
            self.len = self.len.saturating_add(1);
        }
        Ok(())
    }

    #[inline]
    pub(crate) fn upsert<T: ResourceObject>(
        &mut self,
        obj: T,
        max_objects: usize,
    ) -> Result<(), InformerError> {
        self.upsert_erased(Arc::new(obj), max_objects)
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

/// Zero-intermediate-allocation typed event sink passed into non-generic
/// relist replacement routines.
trait RelistEventSink {
    fn push_install_added(&mut self, obj: ErasedObj);
    fn push_install_modified(&mut self, old: ErasedObj, new: ErasedObj);
    fn push_replacement_deleted(&mut self, obj: ErasedObj);
    fn push_replacement_added(&mut self, obj: ErasedObj);
    fn flush_replacements(&mut self);
    fn push_deleted(&mut self, obj: ErasedObj);
    fn is_empty(&self) -> bool;
    fn apply_soa_deltas(&self, soa: &mut SoaMetaIndex);
}

struct TypedRelistSink<T> {
    installs: Vec<InformerEvent<T>>,
    replacements: Vec<InformerEvent<T>>,
}

impl<T> TypedRelistSink<T> {
    fn new() -> Self {
        Self {
            installs: Vec::new(),
            replacements: Vec::new(),
        }
    }

    fn into_vec(self) -> Vec<InformerEvent<T>> {
        self.installs
    }
}

impl<T: ResourceObject> RelistEventSink for TypedRelistSink<T> {
    fn push_install_added(&mut self, obj: ErasedObj) {
        if let Ok(typed) = obj.downcast::<T>() {
            self.installs.push(InformerEvent::Added(typed));
        }
    }

    fn push_install_modified(&mut self, old: ErasedObj, new: ErasedObj) {
        if let (Ok(old), Ok(new)) = (old.downcast::<T>(), new.downcast::<T>()) {
            self.installs.push(InformerEvent::Modified { old, new });
        }
    }

    fn push_replacement_deleted(&mut self, obj: ErasedObj) {
        if let Ok(typed) = obj.downcast::<T>() {
            self.replacements.push(InformerEvent::Deleted(typed));
        }
    }

    fn push_replacement_added(&mut self, obj: ErasedObj) {
        if let Ok(typed) = obj.downcast::<T>() {
            self.replacements.push(InformerEvent::Added(typed));
        }
    }

    fn flush_replacements(&mut self) {
        self.installs.append(&mut self.replacements);
    }

    fn push_deleted(&mut self, obj: ErasedObj) {
        if let Ok(typed) = obj.downcast::<T>() {
            self.installs.push(InformerEvent::Deleted(typed));
        }
    }

    fn is_empty(&self) -> bool {
        self.installs.is_empty() && self.replacements.is_empty()
    }

    fn apply_soa_deltas(&self, soa: &mut SoaMetaIndex) {
        soa.apply_relist_deltas(&self.installs);
    }
}

enum ErasedUpsertEvent {
    Added,
    Modified { old: ErasedObj },
    ModifiedSelf,
}

/// Outcome of a single-object upsert on [`WriterState`].
struct UpsertOutcome {
    event: ErasedUpsertEvent,
    key: Option<ObjectKey>,
    snapshot: Arc<CacheSnapshot>,
}

/// Outcome of a single-object delete on [`WriterState`].
struct DeleteOutcome {
    event: Option<ErasedObj>,
    key: Option<ObjectKey>,
    snapshot: Arc<CacheSnapshot>,
}

/// Single-writer mutable store state held behind `IndexerStore`'s writer mutex.
struct WriterState {
    ops: StoreTypeOps,
    by_ns: BTreeMap<Arc<str>, Arc<NamespaceBucket>>,
    indexes: BTreeMap<Arc<str>, RegisteredIndex>,
    len: usize,
    max_objects: usize,
    retain_store: bool,
    track_relist_keys: bool,
    storeless_meta: BTreeMap<Arc<str>, BTreeMap<Arc<str>, StorelessMeta>>,
    storeless_len: usize,
    tombstone: Option<ErasedTombstoneFn>,
    empty_relist_keys: Arc<RelistKeySet>,
    last_rv: LastRv,
    generation: u64,
    relist_generation: u64,
    last_relist_rv: Arc<str>,
    last_relist_keys: Arc<RelistKeySet>,
    last_write_was_relist: bool,
    index_gen: u64,
    data_gen: u64,
}

impl WriterState {
    fn new(
        ops: StoreTypeOps,
        max_objects: usize,
        retain_store: bool,
        track_relist_keys: bool,
        tombstone: Option<ErasedTombstoneFn>,
    ) -> Self {
        let empty_relist_keys = Arc::new(BTreeMap::new());
        Self {
            ops,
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

    fn snapshot_pairs(&self) -> Vec<(ObjectKey, ErasedObj)> {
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

    fn lookup_arc(&self, ns: &str, name: &str) -> Option<(ObjectKey, ErasedObj)> {
        let (ns_arc, bucket) = self.by_ns.get_key_value(ns)?;
        let (name_arc, obj) = bucket.get_key_value(name)?;
        Some((
            ObjectKey::from_arcs(Arc::clone(ns_arc), Arc::clone(name_arc)),
            Arc::clone(obj),
        ))
    }

    fn build_snapshot(&self) -> Arc<CacheSnapshot> {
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

    fn build_tombstone(&self, ns: &str, name: &str, old: &StorelessMeta) -> Option<ErasedObj> {
        let make = self.tombstone.as_ref()?;
        let mut meta = rk_api_meta::ObjectMeta::default();
        if !ns.is_empty() {
            ns.clone_into(&mut meta.namespace);
        }
        name.clone_into(&mut meta.name);
        meta.uid = old.uid.to_string();
        meta.resource_version = old.rv.to_string();
        Some(make(meta))
    }

    fn install_index(
        &mut self,
        def: ErasedIndexDef,
        extracted: &BTreeMap<ObjectKey, (ErasedObj, Vec<String>)>,
    ) -> Result<Arc<CacheSnapshot>, InformerError> {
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
        obj: &ErasedObj,
        rv_override: Option<&str>,
        extracted: Option<&BTreeMap<Arc<str>, Vec<String>>>,
    ) -> Result<UpsertOutcome, InformerError> {
        if !self.retain_store {
            return self.apply_upsert_storeless(obj, rv_override);
        }
        let (ns_str, name_str) = validate_meta_key(self.ops.meta(obj), self.ops.is_namespaced)?;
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
            Some((_, old)) => ErasedUpsertEvent::Modified { old },
            None => ErasedUpsertEvent::Added,
        };
        Ok(UpsertOutcome {
            event,
            key: Some(key),
            snapshot: self.build_snapshot(),
        })
    }

    fn apply_upsert_storeless(
        &mut self,
        obj: &ErasedObj,
        rv_override: Option<&str>,
    ) -> Result<UpsertOutcome, InformerError> {
        let meta = self.ops.meta(obj);
        let (ns_str, name_str) = validate_meta_key(meta, self.ops.is_namespaced)?;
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
            ErasedUpsertEvent::ModifiedSelf
        } else {
            ErasedUpsertEvent::Added
        };
        Ok(UpsertOutcome {
            event,
            key: None,
            snapshot: self.build_snapshot(),
        })
    }

    fn apply_delete(
        &mut self,
        obj: ErasedObj,
        rv_override: Option<&str>,
    ) -> Result<DeleteOutcome, InformerError> {
        if !self.retain_store {
            return self.apply_delete_storeless(obj, rv_override);
        }
        let (ns_str, name_str) = validate_meta_key(self.ops.meta(&obj), self.ops.is_namespaced)?;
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
            event: Some(obj),
            key: Some(key),
            snapshot: self.build_snapshot(),
        })
    }

    fn apply_delete_storeless(
        &mut self,
        obj: ErasedObj,
        rv_override: Option<&str>,
    ) -> Result<DeleteOutcome, InformerError> {
        let (ns_str, name_str) = validate_meta_key(self.ops.meta(&obj), self.ops.is_namespaced)?;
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
            event: removed.then_some(obj),
            key: None,
            snapshot: self.build_snapshot(),
        })
    }

    fn update_rv(&mut self, rv: &str) -> Arc<CacheSnapshot> {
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
        staged: StagedSnapshot,
        list_rv: &str,
        extracted: Option<&RelistExtracted>,
        sink: &mut dyn RelistEventSink,
    ) -> Result<Arc<CacheSnapshot>, InformerError> {
        if staged.len > self.max_objects {
            return Err(InformerError::capacity_exceeded(
                staged.len,
                self.max_objects,
            ));
        }

        let mut next_by_ns: BTreeMap<Arc<str>, Arc<NamespaceBucket>> = BTreeMap::new();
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
        let meta_of = self.ops.meta_of;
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
                        sink.push_install_added(Arc::clone(slot_obj));
                        false
                    }
                    Some(old_obj) => {
                        classify_relist_update_in_place(meta_of, old_obj, slot_obj, sink)
                    }
                };
                if track_index_keys {
                    let key = ObjectKey::from_arcs(Arc::clone(&ns_arc), Arc::clone(name_arc));
                    index_keys.push((key, retained_old));
                }
            });
            next_by_ns.insert(ns_arc, Arc::new(next_bucket));
        }

        sink.flush_replacements();
        for (ns_arc, bucket) in &self.by_ns {
            let next_bucket = next_by_ns.get(ns_arc.as_ref());
            for (name_arc, old_obj) in bucket.iter() {
                if !next_bucket.is_some_and(|b| b.contains_key(name_arc.as_ref())) {
                    sink.push_deleted(Arc::clone(old_obj));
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
        Ok(self.build_snapshot())
    }

    /// Storeless reflector full replacement: computes exact relist deltas using
    /// minimal `(rv, uid)` metadata and synthesizes tombstones for vanished or
    /// UID-replaced keys without pinning any `Arc<T>` in the store.
    fn replace_staged_storeless(
        &mut self,
        staged: StagedSnapshot,
        list_rv: &str,
        sink: &mut dyn RelistEventSink,
    ) -> Result<Arc<CacheSnapshot>, InformerError> {
        if staged.len > self.max_objects {
            return Err(InformerError::capacity_exceeded(
                staged.len,
                self.max_objects,
            ));
        }

        let mut next_meta: BTreeMap<Arc<str>, BTreeMap<Arc<str>, StorelessMeta>> = BTreeMap::new();
        let next_len = staged.len;

        for (staged_ns, next_bucket) in staged.by_ns {
            let (ns_arc, old_ns_map) = match self.storeless_meta.get_key_value(staged_ns.as_ref()) {
                Some((existing_ns, existing_map)) => (Arc::clone(existing_ns), Some(existing_map)),
                None => (staged_ns, None),
            };
            let mut next_ns_map: BTreeMap<Arc<str>, StorelessMeta> = BTreeMap::new();
            for (name_arc, new_obj) in next_bucket.into_entries() {
                let new_meta = self.ops.meta(&new_obj);
                let next_entry = StorelessMeta {
                    rv: new_meta.resource_version.as_str().into(),
                    uid: new_meta.uid.as_str().into(),
                };
                match old_ns_map.and_then(|m| m.get(name_arc.as_ref())) {
                    None => {
                        sink.push_install_added(new_obj);
                    }
                    Some(old_entry) => {
                        let uid_replaced = !old_entry.uid.is_empty()
                            && !new_meta.uid.is_empty()
                            && old_entry.uid.as_ref() != new_meta.uid.as_str();
                        if uid_replaced {
                            if let Some(tombstone) =
                                self.build_tombstone(ns_arc.as_ref(), name_arc.as_ref(), old_entry)
                            {
                                sink.push_replacement_deleted(tombstone);
                            }
                            sink.push_replacement_added(new_obj);
                        } else {
                            let same_rv = !old_entry.rv.is_empty()
                                && old_entry.rv.as_ref() == new_meta.resource_version.as_str();
                            let same_uid = old_entry.uid.as_ref() == new_meta.uid.as_str();
                            if !(same_rv && same_uid) {
                                sink.push_install_modified(Arc::clone(&new_obj), new_obj);
                            }
                        }
                    }
                }
                next_ns_map.insert(name_arc, next_entry);
            }
            next_meta.insert(ns_arc, next_ns_map);
        }

        sink.flush_replacements();
        for (ns_arc, old_ns_map) in &self.storeless_meta {
            let next_ns_map = next_meta.get(ns_arc.as_ref());
            for (name_arc, old_entry) in old_ns_map {
                if !next_ns_map.is_some_and(|m| m.contains_key(name_arc.as_ref())) {
                    if let Some(tombstone) =
                        self.build_tombstone(ns_arc.as_ref(), name_arc.as_ref(), old_entry)
                    {
                        sink.push_deleted(tombstone);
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
        Ok(self.build_snapshot())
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
    fn maybe_advance_rv(&mut self, obj: &ErasedObj, rv_override: Option<&str>, share_obj: bool) {
        if let Some(rv) = rv_override {
            if !rv.is_empty() && rv != "0" {
                self.last_rv = LastRv::owned(rv);
                return;
            }
        }
        let obj_rv = self.ops.meta(obj).resource_version();
        if !obj_rv.is_empty() && obj_rv != "0" {
            self.last_rv = if share_obj {
                LastRv::Object(Arc::clone(obj), self.ops.meta_of)
            } else {
                LastRv::owned(obj_rv)
            };
        }
    }
}

fn build_relist_keys_from_buckets(
    by_ns: &BTreeMap<Arc<str>, Arc<NamespaceBucket>>,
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
fn is_same_rv_and_uid(
    meta_of: fn(&dyn Any) -> &rk_api_meta::ObjectMeta,
    old_obj: &ErasedObj,
    new_obj: &ErasedObj,
) -> bool {
    let old_meta = meta_of(old_obj.as_ref());
    let new_meta = meta_of(new_obj.as_ref());
    !old_meta.resource_version.is_empty()
        && old_meta.resource_version == new_meta.resource_version
        && old_meta.uid == new_meta.uid
}

/// Decides what synthetic delta(s) a relist produces when `key` existed before
/// and exists after relist, updating `*slot_obj` in place to retain `old_obj`
/// when `(resourceVersion, uid)` is unchanged. Returns `true` if `old_obj` was
/// retained.
fn classify_relist_update_in_place(
    meta_of: fn(&dyn Any) -> &rk_api_meta::ObjectMeta,
    old_obj: &ErasedObj,
    slot_obj: &mut ErasedObj,
    sink: &mut dyn RelistEventSink,
) -> bool {
    let old_meta = meta_of(old_obj.as_ref());
    let new_meta = meta_of(slot_obj.as_ref());

    let uid_replaced =
        !old_meta.uid.is_empty() && !new_meta.uid.is_empty() && old_meta.uid != new_meta.uid;
    if uid_replaced {
        // Object was deleted and recreated with the same `(ns, name)` between relists.
        sink.push_replacement_deleted(Arc::clone(old_obj));
        sink.push_replacement_added(Arc::clone(slot_obj));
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

    sink.push_install_modified(Arc::clone(old_obj), Arc::clone(slot_obj));
    false
}

/// Non-generic core backing [`IndexerStore<T>`].
///
/// Lock ordering across the crate is strictly `writer -> meta` and
/// `writer -> hub.inner`. Holding `writer` across state mutation, `meta` SoA
/// update, `snap_tx.send_replace`, and `EventHub` target capture guarantees
/// strict generation monotonicity and an atomic seed-and-subscribe boundary.
pub(crate) struct IndexerStoreCore {
    ops: StoreTypeOps,
    writer: Mutex<WriterState>,
    snap_tx: watch::Sender<Arc<CacheSnapshot>>,
    meta: Arc<RwLock<MetaSnapshot>>,
}

impl IndexerStoreCore {
    fn new(
        ops: StoreTypeOps,
        max_objects: usize,
        retain_store: bool,
        track_relist_keys: bool,
        tombstone: Option<ErasedTombstoneFn>,
    ) -> Self {
        let initial_snap = Arc::new(CacheSnapshot::default());
        let (snap_tx, _rx) = watch::channel(Arc::clone(&initial_snap));
        let meta = Arc::new(RwLock::new(MetaSnapshot {
            soa: None,
            meta_of: ops.meta_of,
            snapshot: initial_snap,
        }));
        Self {
            ops,
            writer: Mutex::new(WriterState::new(
                ops,
                max_objects,
                retain_store,
                track_relist_keys,
                tombstone,
            )),
            snap_tx,
            meta,
        }
    }

    fn lister_core(&self) -> ListerCore {
        ListerCore {
            snap_rx: self.snap_tx.subscribe(),
            meta: Arc::clone(&self.meta),
        }
    }

    fn snapshot_resync_and_capture(
        &self,
        capture_has_targets: &mut dyn FnMut() -> bool,
        out: &mut dyn ObjCollector,
    ) {
        let guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if !capture_has_targets() {
            return;
        }
        out.reserve(guard.len);
        for bucket in guard.by_ns.values() {
            for obj in bucket.values() {
                out.push(obj);
            }
        }
    }

    fn subscribe_seeded_locked(
        &self,
        try_send: &mut dyn FnMut(&ErasedObj) -> bool,
        record_drops: &mut dyn FnMut(u64),
        register: &mut dyn FnMut(),
    ) -> Result<(), InformerError> {
        let guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.retain_store {
            return Err(InformerError::invalid_config(
                "seed_initial_snapshot is not supported when retain_store is false",
            ));
        }
        let mut seeded: usize = 0;
        'seed: for bucket in guard.by_ns.values() {
            for obj in bucket.values() {
                if !try_send(obj) {
                    let dropped = guard.len.saturating_sub(seeded);
                    record_drops(u64::try_from(dropped).unwrap_or(u64::MAX));
                    break 'seed;
                }
                seeded = seeded.saturating_add(1);
            }
        }
        register();
        drop(guard);
        Ok(())
    }

    fn len(&self) -> usize {
        self.snap_tx.borrow().len
    }

    fn soa_diagnostics(&self) -> (usize, usize) {
        let guard = self.meta.read().unwrap_or_else(PoisonError::into_inner);
        match guard.soa.as_ref() {
            Some(soa) => (soa.memory_bytes(), soa.live_symbols()),
            None => (0, 0),
        }
    }

    fn add_index(&self, def: ErasedIndexDef) -> Result<(), InformerError> {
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

        let mut extracted: BTreeMap<ObjectKey, (ErasedObj, Vec<String>)> = BTreeMap::new();
        let mut scratch = Vec::new();
        loop {
            for (key, obj) in to_extract.drain(..) {
                def.extract(obj.as_ref(), &mut scratch);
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

    fn apply_upsert_and_capture(
        &self,
        obj: &ErasedObj,
        rv_override: Option<&str>,
        capture_targets: &mut dyn FnMut(),
    ) -> Result<ErasedUpsertEvent, InformerError> {
        let _ = validate_meta_key(self.ops.meta(obj), self.ops.is_namespaced)?;

        // Fast-path inside the first writer lock when storeless or when no
        // secondary indexes are registered, avoiding a second mutex round-trip
        // per watch event.
        let (mut idx_gen, mut pending_defs): (u64, Vec<ErasedIndexDef>) = {
            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if !guard.retain_store {
                let outcome = guard.apply_upsert_storeless(obj, rv_override)?;
                self.publish_snapshot_only_locked(outcome.snapshot);
                capture_targets();
                drop(guard);
                return Ok(outcome.event);
            }
            if guard.indexes.is_empty() {
                let outcome = guard.apply_upsert(obj, rv_override, None)?;
                {
                    let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
                    if let Some(soa) = meta_guard.soa.as_mut() {
                        if let Some(key) = outcome.key.as_ref() {
                            soa.upsert_meta(key.namespace(), key.name(), self.ops.meta(obj));
                        }
                    }
                    meta_guard.snapshot = Arc::clone(&outcome.snapshot);
                }
                self.snap_tx.send_replace(outcome.snapshot);
                capture_targets();
                drop(guard);
                return Ok(outcome.event);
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
                def.extract(obj.as_ref(), &mut scratch);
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
                        soa.upsert_meta(key.namespace(), key.name(), self.ops.meta(obj));
                    }
                }
                meta_guard.snapshot = Arc::clone(&outcome.snapshot);
            }
            self.snap_tx.send_replace(outcome.snapshot);
            capture_targets();
            drop(guard);
            return Ok(outcome.event);
        }
    }

    fn apply_delete_and_capture(
        &self,
        obj: ErasedObj,
        rv_override: Option<&str>,
        capture_targets: &mut dyn FnMut(),
    ) -> Result<Option<ErasedObj>, InformerError> {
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
        if outcome.event.is_some() {
            capture_targets();
        }
        drop(guard);
        Ok(outcome.event)
    }

    pub(crate) fn update_resource_version(&self, rv: &str) {
        let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
        let snap = guard.update_rv(rv);
        self.publish_snapshot_only_locked(snap);
        drop(guard);
    }

    fn replace_staged_and_capture(
        &self,
        staged: StagedSnapshot,
        list_rv: &str,
        sink: &mut dyn RelistEventSink,
        capture_targets: &mut dyn FnMut(),
    ) -> Result<(), InformerError> {
        let (mut idx_gen, mut base_data_gen, mut base_snap, mut pending_defs): (
            u64,
            u64,
            Arc<CacheSnapshot>,
            Vec<ErasedIndexDef>,
        ) = {
            let mut guard = self.writer.lock().unwrap_or_else(PoisonError::into_inner);
            if staged.len > guard.max_objects {
                return Err(InformerError::capacity_exceeded(
                    staged.len,
                    guard.max_objects,
                ));
            }
            if !guard.retain_store {
                let snapshot = guard.replace_staged_storeless(staged, list_rv, sink)?;
                self.publish_snapshot_only_locked(snapshot);
                if !sink.is_empty() {
                    capture_targets();
                }
                drop(guard);
                return Ok(());
            }
            if guard.indexes.is_empty() {
                let snapshot = guard.replace_staged_retained(staged, list_rv, None, sink)?;
                self.publish_retained_relist_locked(&snapshot, sink);
                if !sink.is_empty() {
                    capture_targets();
                }
                drop(guard);
                return Ok(());
            }
            let defs = guard.indexes.values().map(|r| r.def().clone()).collect();
            let snap = Arc::clone(&*self.snap_tx.borrow());
            (guard.index_gen, guard.data_gen, snap, defs)
        };

        let mut extracted: RelistExtracted = BTreeMap::new();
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
                                is_same_rv_and_uid(self.ops.meta_of, old_obj, obj)
                            })
                        {
                            continue;
                        }
                        def.extract(obj.as_ref(), &mut scratch);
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

            let snapshot =
                guard.replace_staged_retained(staged, list_rv, Some(&extracted), sink)?;
            self.publish_retained_relist_locked(&snapshot, sink);
            if !sink.is_empty() {
                capture_targets();
            }
            drop(guard);
            return Ok(());
        }
    }

    fn publish_retained_relist_locked(
        &self,
        snapshot: &Arc<CacheSnapshot>,
        sink: &dyn RelistEventSink,
    ) {
        {
            let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
            if let Some(soa) = meta_guard.soa.as_mut() {
                if soa.should_rebuild_on_relist(snapshot.len) {
                    let meta_of = self.ops.meta_of;
                    soa.rebuild_from_meta(snapshot.by_ns.iter().flat_map(|(ns, bucket)| {
                        bucket.iter().map(move |(name, obj)| {
                            (ns.as_ref(), name.as_ref(), meta_of(obj.as_ref()))
                        })
                    }));
                } else {
                    sink.apply_soa_deltas(soa);
                }
            }
            meta_guard.snapshot = Arc::clone(snapshot);
        }
        self.snap_tx.send_replace(Arc::clone(snapshot));
    }

    fn publish_snapshot_only_locked(&self, snap: Arc<CacheSnapshot>) {
        {
            let mut meta_guard = self.meta.write().unwrap_or_else(PoisonError::into_inner);
            meta_guard.snapshot = Arc::clone(&snap);
        }
        self.snap_tx.send_replace(snap);
    }
}

struct ResyncCollector<T>(Vec<InformerEvent<T>>);

impl<T: Send + Sync + 'static> ObjCollector for ResyncCollector<T> {
    #[inline]
    fn reserve(&mut self, len: usize) {
        self.0.reserve(len);
    }

    #[inline]
    fn push(&mut self, raw: &ErasedObj) {
        if let Ok(typed) = Arc::clone(raw).downcast::<T>() {
            self.0.push(InformerEvent::Resync(typed));
        }
    }
}

/// Thread-safe, single-writer, snapshot-read zero-copy cache with secondary
/// indexes and lazily-initialized `rk-meta-soa` Bloom label indexing.
pub(crate) struct IndexerStore<T> {
    core: IndexerStoreCore,
    _marker: PhantomData<fn() -> T>,
}

impl<T: ResourceObject> IndexerStore<T> {
    pub(crate) fn new(
        max_objects: usize,
        retain_store: bool,
        track_relist_keys: bool,
        tombstone: Option<TombstoneFn<T>>,
    ) -> Self {
        let erased_tombstone: Option<ErasedTombstoneFn> =
            tombstone.map(|make| Arc::new(move |meta| Arc::new(make(meta)) as ErasedObj) as _);
        Self {
            core: IndexerStoreCore::new(
                StoreTypeOps::for_type::<T>(),
                max_objects,
                retain_store,
                track_relist_keys,
                erased_tombstone,
            ),
            _marker: PhantomData,
        }
    }

    pub(crate) fn lister(&self) -> Lister<T> {
        Lister {
            core: self.core.lister_core(),
            _marker: PhantomData,
        }
    }

    pub(crate) fn snapshot_resync_and_capture(
        &self,
        hub: &EventHub<T>,
    ) -> (Vec<InformerEvent<T>>, SharedTargets<T>) {
        let mut targets = hub.empty_targets();
        let mut out = ResyncCollector(Vec::new());
        self.core.snapshot_resync_and_capture(
            &mut || {
                targets = hub.snapshot_targets();
                !targets.is_empty()
            },
            &mut out,
        );
        (out.0, targets)
    }

    pub(crate) fn subscribe_seeded(
        &self,
        hub: &Arc<EventHub<T>>,
        config: SubscriptionConfig,
    ) -> Result<EventSubscription<T>, InformerError> {
        let prepared = EventHub::prepare_channel(config)?;
        let tx = prepared.tx.clone();
        let lag = Arc::clone(&prepared.lag);
        let mut prepared = Some(prepared);
        let mut subscription: Option<EventSubscription<T>> = None;
        self.core.subscribe_seeded_locked(
            &mut |raw| match Arc::clone(raw).downcast::<T>() {
                Ok(typed) => tx.try_send(InformerEvent::Added(typed)).is_ok(),
                Err(_) => true,
            },
            &mut |dropped| lag.record_drops(dropped),
            &mut || {
                if let Some(p) = prepared.take() {
                    subscription = Some(hub.register_prepared(config.overflow_policy, p));
                }
            },
        )?;
        subscription.ok_or_else(|| {
            InformerError::invalid_config("seeded subscription registration did not complete")
        })
    }

    #[inline]
    pub(crate) fn len(&self) -> usize {
        self.core.len()
    }

    #[inline]
    pub(crate) fn soa_diagnostics(&self) -> (usize, usize) {
        self.core.soa_diagnostics()
    }

    #[inline]
    pub(crate) fn add_index(&self, def: IndexDef<T>) -> Result<(), InformerError> {
        self.core.add_index(def.into_erased())
    }

    pub(crate) fn apply_upsert_and_capture(
        &self,
        obj: &Arc<T>,
        rv_override: Option<&str>,
        hub: &EventHub<T>,
    ) -> Result<(InformerEvent<T>, SharedTargets<T>), InformerError> {
        let erased: ErasedObj = Arc::clone(obj) as ErasedObj;
        let mut targets = hub.empty_targets();
        let ev = self
            .core
            .apply_upsert_and_capture(&erased, rv_override, &mut || {
                targets = hub.snapshot_targets();
            })?;
        let typed = match ev {
            ErasedUpsertEvent::Added => InformerEvent::Added(Arc::clone(obj)),
            ErasedUpsertEvent::Modified { old } => {
                let old = old.downcast::<T>().unwrap_or_else(|_| Arc::clone(obj));
                InformerEvent::Modified {
                    old,
                    new: Arc::clone(obj),
                }
            }
            ErasedUpsertEvent::ModifiedSelf => InformerEvent::Modified {
                old: Arc::clone(obj),
                new: Arc::clone(obj),
            },
        };
        Ok((typed, targets))
    }

    pub(crate) fn apply_delete_and_capture(
        &self,
        obj: Arc<T>,
        rv_override: Option<&str>,
        hub: &EventHub<T>,
    ) -> Result<(Option<InformerEvent<T>>, SharedTargets<T>), InformerError> {
        let erased: ErasedObj = obj;
        let mut targets = hub.empty_targets();
        let out = self
            .core
            .apply_delete_and_capture(erased, rv_override, &mut || {
                targets = hub.snapshot_targets();
            })?;
        let typed = out
            .and_then(|raw| raw.downcast::<T>().ok())
            .map(InformerEvent::Deleted);
        Ok((typed, targets))
    }

    #[inline]
    pub(crate) fn core(&self) -> &IndexerStoreCore {
        &self.core
    }

    #[inline]
    pub(crate) fn update_resource_version(&self, rv: &str) {
        self.core.update_resource_version(rv);
    }

    pub(crate) fn replace_staged_and_capture(
        &self,
        staged: StagedSnapshot,
        list_rv: &str,
        hub: &EventHub<T>,
    ) -> Result<(Vec<InformerEvent<T>>, SharedTargets<T>), InformerError> {
        let mut sink = TypedRelistSink::<T>::new();
        let mut targets = hub.empty_targets();
        self.core
            .replace_staged_and_capture(staged, list_rv, &mut sink, &mut || {
                targets = hub.snapshot_targets();
            })?;
        Ok((sink.into_vec(), targets))
    }
}
