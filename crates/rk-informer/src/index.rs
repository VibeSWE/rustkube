//! Secondary index definitions and `rk-meta-soa` Bloom-accelerated label index.
//!
//! Supports arbitrary named secondary index functions (such as `spec.nodeName`,
//! `owner_uid`, or `pvc_by_volume`) alongside an epoch-swept [`rk_meta_soa::HotMetaTable`]
//! for Bloom-filtered Kubernetes label-selector queries with bounded memory.

use core::any::Any;
use core::fmt;
use std::collections::BTreeMap;
use std::sync::Arc;

use rk_client_api::ResourceObject;
use rk_meta_soa::{
    FLAG_HAS_FINALIZERS, FLAG_TERMINATING, HotMetaTable, LabelSelector, ObjectMeta as SoaMeta,
    SymbolTable,
};

use crate::bucket::{ChunkedBucket, ChunkedSet};
use crate::error::InformerError;
use crate::events::InformerEvent;
use crate::key::{ObjectKey, canonical_meta_ns};

/// Built-in secondary index name for owner reference UIDs (`metadata.ownerReferences[*].uid`).
pub const INDEX_BY_OWNER_UID: &str = "owner_uid";

/// Built-in namespace index name (also directly accessible via [`crate::Lister::list_namespace`]).
pub const INDEX_BY_NAMESPACE: &str = "namespace";

/// Multi-valued key extractor for a secondary index.
///
/// Implementations push zero, one, or more index values for `&T` into `out`
/// (which the caller clears and reuses across objects).
pub type IndexFunc<T> = Arc<dyn Fn(&T, &mut Vec<String>) + Send + Sync>;

/// Named secondary index definition registered on a [`crate::SharedIndexInformer`].
pub struct IndexDef<T> {
    name: Arc<str>,
    func: IndexFunc<T>,
}

impl<T> Clone for IndexDef<T> {
    fn clone(&self) -> Self {
        Self {
            name: Arc::clone(&self.name),
            func: Arc::clone(&self.func),
        }
    }
}

impl<T> fmt::Debug for IndexDef<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexDef")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl<T: 'static> IndexDef<T> {
    /// Defines a multi-valued secondary index with `name` and extractor `func`.
    pub fn new(
        name: impl AsRef<str>,
        func: impl Fn(&T, &mut Vec<String>) + Send + Sync + 'static,
    ) -> Result<Self, InformerError> {
        let name = name.as_ref();
        if name.is_empty() {
            return Err(InformerError::invalid_config(
                "secondary index name must not be empty",
            ));
        }
        Ok(Self {
            name: Arc::from(name),
            func: Arc::new(func),
        })
    }

    /// Defines a single-valued secondary index (e.g. `spec.nodeName`).
    pub fn single(
        name: impl AsRef<str>,
        func: impl Fn(&T) -> Option<String> + Send + Sync + 'static,
    ) -> Result<Self, InformerError> {
        Self::new(name, move |obj, out| {
            if let Some(val) = func(obj) {
                out.push(val);
            }
        })
    }

    /// Index name.
    #[inline]
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    pub(crate) fn into_erased(self) -> ErasedIndexDef {
        let func = self.func;
        ErasedIndexDef {
            name: self.name,
            func: Arc::new(move |obj: &dyn Any, out: &mut Vec<String>| {
                if let Some(typed) = obj.downcast_ref::<T>() {
                    func(typed, out);
                }
            }),
        }
    }
}

type ErasedIndexFunc = Arc<dyn Fn(&dyn Any, &mut Vec<String>) + Send + Sync>;

/// Type-erased secondary index definition stored inside non-generic
/// [`RegisteredIndex`] and writer state.
#[derive(Clone)]
pub(crate) struct ErasedIndexDef {
    name: Arc<str>,
    func: ErasedIndexFunc,
}

impl ErasedIndexDef {
    #[inline]
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    #[inline]
    pub(crate) fn name_arc(&self) -> &Arc<str> {
        &self.name
    }

    #[inline]
    pub(crate) fn extract(&self, obj: &dyn Any, out: &mut Vec<String>) {
        out.clear();
        (self.func)(obj, out);
        if out.len() > 1 {
            out.sort_unstable();
            out.dedup();
        }
    }
}

impl<T: ResourceObject> IndexDef<T> {
    /// Built-in [`INDEX_BY_OWNER_UID`] index extracting every non-empty
    /// `metadata.ownerReferences[*].uid`.
    #[must_use]
    pub fn by_owner_uid() -> Self {
        Self {
            name: Arc::from(INDEX_BY_OWNER_UID),
            func: Arc::new(|obj, out| {
                for owner in &obj.metadata().owner_references {
                    if !owner.uid.is_empty() {
                        out.push(owner.uid.clone());
                    }
                }
            }),
        }
    }
}

/// Shared immutable reverse map published inside a snapshot for one named index.
///
/// Uses chunked copy-on-write buckets at both the index-value level and the
/// per-value key-set level so secondary index mutations copy O(`CHUNK_MAX`)
/// entries instead of cloning full `BTreeMap`/`BTreeSet` trees.
pub(crate) type SnapshotReverseIndex = ChunkedBucket<ChunkedSet<ObjectKey>>;

/// Mutable writer-side state for one registered secondary index.
pub(crate) struct RegisteredIndex {
    def: ErasedIndexDef,
    /// ObjectKey -> current interned index values (enables O(k log M) update/delete).
    forward: BTreeMap<ObjectKey, Vec<Arc<str>>>,
    /// Index value -> CoW chunked set of ObjectKeys (shared directly with read snapshots).
    reverse: Arc<SnapshotReverseIndex>,
}

impl RegisteredIndex {
    pub(crate) fn new(def: ErasedIndexDef) -> Self {
        Self {
            def,
            forward: BTreeMap::new(),
            reverse: Arc::new(ChunkedBucket::default()),
        }
    }

    #[inline]
    pub(crate) fn def(&self) -> &ErasedIndexDef {
        &self.def
    }

    #[inline]
    pub(crate) fn snapshot_reverse(&self) -> Arc<SnapshotReverseIndex> {
        Arc::clone(&self.reverse)
    }

    /// Updates index entries for `key` using pre-extracted, sorted, deduplicated
    /// `values` (computed outside `store.writer`).
    pub(crate) fn upsert_extracted(&mut self, key: &ObjectKey, values: &[String]) {
        // Fast path: if index values did not change, avoid touching `reverse` at all.
        if let Some(prev) = self.forward.get(key) {
            if prev.len() == values.len()
                && prev
                    .iter()
                    .zip(values.iter())
                    .all(|(a, b)| a.as_ref() == b.as_str())
            {
                return;
            }
        }

        let reverse = Arc::make_mut(&mut self.reverse);
        if let Some(old_vals) = self.forward.remove(key) {
            remove_from_reverse(reverse, key, &old_vals);
        }
        if values.is_empty() {
            return;
        }
        let mut new_vals = Vec::with_capacity(values.len());
        for raw in values {
            if let Some((val_arc, bucket)) =
                reverse.get_or_insert_with(raw.as_str(), || Arc::new(ChunkedSet::default()))
            {
                Arc::make_mut(bucket).insert(key.clone());
                new_vals.push(val_arc);
            }
        }
        self.forward.insert(key.clone(), new_vals);
    }

    /// Removes `key` from this secondary index.
    pub(crate) fn remove(&mut self, key: &ObjectKey) {
        let Some(old_vals) = self.forward.remove(key) else {
            return;
        };
        let reverse = Arc::make_mut(&mut self.reverse);
        remove_from_reverse(reverse, key, &old_vals);
    }

    /// Rebuilds this index atomically from pre-extracted `(key, values)` pairs
    /// computed outside `store.writer` (used when registering a new index).
    pub(crate) fn rebuild_from_extracted<'a>(
        &mut self,
        entries: impl Iterator<Item = (&'a ObjectKey, &'a [String])>,
    ) {
        let mut next_forward: BTreeMap<ObjectKey, Vec<Arc<str>>> = BTreeMap::new();
        let mut next_reverse: SnapshotReverseIndex = ChunkedBucket::default();

        for (key, values) in entries {
            if values.is_empty() {
                continue;
            }
            let mut vals = Vec::with_capacity(values.len());
            for raw in values {
                if let Some((val_arc, bucket)) = next_reverse
                    .get_or_insert_with(raw.as_str(), || Arc::new(ChunkedSet::default()))
                {
                    Arc::make_mut(bucket).insert(key.clone());
                    vals.push(val_arc);
                }
            }
            next_forward.insert(key.clone(), vals);
        }

        self.forward = next_forward;
        self.reverse = Arc::new(next_reverse);
    }

    /// Rebuilds this index atomically during a relist without invoking the
    /// extractor closure: keys whose previous `Arc<T>` was retained reuse their
    /// existing forward entries, while new/modified keys use `precomputed`.
    pub(crate) fn rebuild_from_relist<'a>(
        &mut self,
        next_keys: impl Iterator<Item = (&'a ObjectKey, bool)>,
        precomputed: &BTreeMap<ObjectKey, Vec<String>>,
    ) {
        let mut next_forward: BTreeMap<ObjectKey, Vec<Arc<str>>> = BTreeMap::new();
        let mut next_reverse: SnapshotReverseIndex = ChunkedBucket::default();

        for (key, retained_old) in next_keys {
            if retained_old {
                let Some(existing_vals) = self.forward.get(key) else {
                    continue;
                };
                if existing_vals.is_empty() {
                    continue;
                }
                let mut vals = Vec::with_capacity(existing_vals.len());
                for existing in existing_vals {
                    if let Some((val_arc, bucket)) = next_reverse
                        .get_or_insert_with(existing.as_ref(), || Arc::new(ChunkedSet::default()))
                    {
                        Arc::make_mut(bucket).insert(key.clone());
                        vals.push(val_arc);
                    }
                }
                next_forward.insert(key.clone(), vals);
            } else {
                let Some(values) = precomputed.get(key) else {
                    continue;
                };
                if values.is_empty() {
                    continue;
                }
                let mut vals = Vec::with_capacity(values.len());
                for raw in values {
                    if let Some((val_arc, bucket)) = next_reverse
                        .get_or_insert_with(raw.as_str(), || Arc::new(ChunkedSet::default()))
                    {
                        Arc::make_mut(bucket).insert(key.clone());
                        vals.push(val_arc);
                    }
                }
                next_forward.insert(key.clone(), vals);
            }
        }

        self.forward = next_forward;
        self.reverse = Arc::new(next_reverse);
    }
}

fn remove_from_reverse(reverse: &mut SnapshotReverseIndex, key: &ObjectKey, vals: &[Arc<str>]) {
    for val in vals {
        let mut empty = false;
        if let Some(bucket) = reverse.get_mut(val) {
            let set = Arc::make_mut(bucket);
            set.remove(key);
            empty = set.is_empty();
        }
        if empty {
            reverse.remove(val);
        }
    }
}

/// Minimum symbol growth / removals before triggering an epoch mark-and-sweep pass.
const SWEEP_EVERY: usize = 1024;

/// Minimum peak row count before a >4x contraction on relist triggers a full
/// `HotMetaTable` / `SymbolTable` rebuild to release excess capacity.
const REBUILD_SHRINK_MIN_PEAK: usize = 256;

/// Single-type `rk-meta-soa` metadata index for Bloom-accelerated label selection
/// with bounded epoch-swept symbol reclamation.
pub(crate) struct SoaMetaIndex {
    syms: SymbolTable,
    table: HotMetaTable,
    sweep_at: usize,
    removals_since_sweep: usize,
    // A sweep reclaims symbols but retains the table's row capacity.
    peak_before_removal: usize,
}

impl SoaMetaIndex {
    pub(crate) fn new() -> Self {
        let syms = SymbolTable::new();
        let sweep_at = syms.len() + SWEEP_EVERY;
        Self {
            syms,
            table: HotMetaTable::new(),
            sweep_at,
            removals_since_sweep: 0,
            peak_before_removal: 0,
        }
    }

    /// Labels up to this count are handed to `rk-meta-soa` from a stack
    /// buffer, so the per-event metadata upsert allocates nothing for the
    /// common case; larger label sets fall back to one heap `Vec`.
    const STACK_LABELS: usize = 8;

    pub(crate) fn upsert_meta(&mut self, ns: &str, name: &str, meta: &rk_api_meta::ObjectMeta) {
        self.upsert_meta_no_sweep(ns, name, meta);
        self.maybe_sweep();
    }

    fn upsert_meta_no_sweep(&mut self, ns: &str, name: &str, meta: &rk_api_meta::ObjectMeta) {
        let mut buf: [(&str, &str); Self::STACK_LABELS] = [("", ""); Self::STACK_LABELS];
        match meta.labels.as_ref() {
            Some(labels) if labels.len() <= Self::STACK_LABELS => {
                for (slot, (k, v)) in buf.iter_mut().zip(labels.iter()) {
                    *slot = (k.as_str(), v.as_str());
                }
                let filled = buf.get(..labels.len()).unwrap_or(&[]);
                self.upsert_meta_with_labels_no_sweep(ns, name, meta, filled);
            }
            Some(labels) => {
                let owned: Vec<(&str, &str)> = labels
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                self.upsert_meta_with_labels_no_sweep(ns, name, meta, &owned);
            }
            None => self.upsert_meta_with_labels_no_sweep(ns, name, meta, &[]),
        }
    }

    fn upsert_meta_with_labels_no_sweep(
        &mut self,
        ns: &str,
        name: &str,
        meta: &rk_api_meta::ObjectMeta,
        labels: &[(&str, &str)],
    ) {
        let mod_rev = meta.resource_version.parse::<u64>().unwrap_or(0);
        let uid_lo = fnv1a_64(meta.uid.as_bytes());
        let mut flags = 0u16;
        if meta.deletion_timestamp.is_some() {
            flags |= FLAG_TERMINATING;
        }
        if !meta.finalizers.is_empty() {
            flags |= FLAG_HAS_FINALIZERS;
        }
        let soa = SoaMeta {
            gvk: 0,
            namespace: ns,
            name,
            labels,
            mod_rev,
            uid_lo,
            node_or_owner: 0,
            flags,
            payload_ref: 0,
        };
        let _ = self.table.upsert(&mut self.syms, &soa);
    }

    pub(crate) fn remove_meta(&mut self, ns: &str, name: &str) {
        if self.remove_meta_no_sweep(ns, name) {
            self.maybe_sweep();
        }
    }

    fn remove_meta_no_sweep(&mut self, ns: &str, name: &str) -> bool {
        let before = self.table.len();
        if self.table.remove(&self.syms, 0, ns, name).is_some() {
            self.peak_before_removal = self.peak_before_removal.max(before);
            self.removals_since_sweep = self.removals_since_sweep.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Returns `true` when rebuilding from scratch is preferable to applying
    /// relist deltas incrementally (a large cache shrank by >4x, or an emptied
    /// table still retains dead symbols/capacity from earlier churn).
    #[inline]
    pub(crate) fn should_rebuild_on_relist(&self, next_len: usize) -> bool {
        let prev_len = self.table.len();
        // Count successive small contractions as well as one large drop.
        let peak = prev_len.max(self.peak_before_removal);
        (peak >= REBUILD_SHRINK_MIN_PEAK && next_len.saturating_mul(4) < peak)
            || (prev_len == 0 && (self.syms.len() > 1 || self.removals_since_sweep > 0))
    }

    /// Applies exact relist deltas incrementally to the existing `HotMetaTable`
    /// and `SymbolTable`, avoiding full teardown and reallocation on steady-state
    /// `410 Gone` relists.
    ///
    /// Deletions run before installs: in relist deltas a key never appears as an
    /// install followed by a delete (same-key UID replacements already emit
    /// `Deleted(old)` then `Added(new)`, and absent-key deletes are disjoint from
    /// installs), so freeing removed rows first prevents transient capacity
    /// doubling on high-turnover relists.
    /// Non-generic core of [`Self::apply_relist_deltas`].
    #[allow(clippy::type_complexity)]
    pub(crate) fn apply_relist_deltas_erased(
        &mut self,
        is_namespaced: bool,
        for_each_delete: &mut dyn FnMut(&mut dyn FnMut(&rk_api_meta::ObjectMeta)),
        for_each_upsert: &mut dyn FnMut(&mut dyn FnMut(&rk_api_meta::ObjectMeta)),
    ) {
        let started_empty = self.table.is_empty();
        let mut had_deletes = false;
        for_each_delete(&mut |meta| {
            let ns = canonical_meta_ns(meta, is_namespaced);
            if self.remove_meta_no_sweep(ns, meta.name.as_str()) {
                had_deletes = true;
            }
        });
        if had_deletes {
            if self.table.is_empty() {
                self.sweep_now();
            } else {
                self.maybe_sweep();
            }
        }
        for_each_upsert(&mut |meta| {
            let ns = canonical_meta_ns(meta, is_namespaced);
            self.upsert_meta_no_sweep(ns, meta.name.as_str(), meta);
        });
        if started_empty {
            self.sweep_at = self.syms.len().saturating_add(SWEEP_EVERY);
        } else {
            self.maybe_sweep();
        }
    }

    pub(crate) fn apply_relist_deltas<T: ResourceObject>(&mut self, deltas: &[InformerEvent<T>]) {
        self.apply_relist_deltas_erased(
            T::is_namespaced(),
            &mut |on_delete| {
                for ev in deltas {
                    if let InformerEvent::Deleted(obj) = ev {
                        on_delete(obj.metadata());
                    }
                }
            },
            &mut |on_upsert| {
                for ev in deltas {
                    if let InformerEvent::Added(obj) | InformerEvent::Modified { new: obj, .. } = ev
                    {
                        on_upsert(obj.metadata());
                    }
                }
            },
        );
    }

    pub(crate) fn rebuild_from_meta<'a>(
        &mut self,
        items: impl Iterator<Item = (&'a str, &'a str, &'a rk_api_meta::ObjectMeta)>,
    ) {
        self.syms = SymbolTable::new();
        self.table = HotMetaTable::new();
        self.peak_before_removal = 0;
        self.removals_since_sweep = 0;
        for (namespace, name, meta) in items {
            self.upsert_meta_no_sweep(namespace, name, meta);
        }
        self.sweep_at = self.syms.len().saturating_add(SWEEP_EVERY);
    }

    /// Evaluates `selector` over the SoA Bloom + label columns and calls
    /// `on_match(namespace, name)` for every matching row, borrowing the
    /// interned strings (no per-match `String` copies).
    pub(crate) fn for_each_match(
        &self,
        namespace: Option<&str>,
        selector: &LabelSelector,
        mut on_match: impl FnMut(&str, &str),
    ) {
        let (indices, _stats) = self.table.select(&self.syms, Some(0), namespace, selector);
        let rows = self.table.rows();
        for idx in indices {
            if let Some(row) = rows.get(idx) {
                let ns = self.syms.resolve(row.ns).unwrap_or("");
                let name = self.syms.resolve(row.name).unwrap_or("");
                on_match(ns, name);
            }
        }
    }

    /// Approximate heap bytes owned by the SoA metadata table.
    #[must_use]
    pub(crate) fn memory_bytes(&self) -> usize {
        self.table.memory_bytes()
    }

    /// Number of currently live interned symbols in the `SymbolTable`.
    #[must_use]
    pub(crate) fn live_symbols(&self) -> usize {
        self.syms.len()
    }

    fn maybe_sweep(&mut self) {
        let row_threshold = self.table.len().max(SWEEP_EVERY);
        if self.syms.len() < self.sweep_at && self.removals_since_sweep < row_threshold {
            return;
        }
        self.sweep_now();
    }

    fn sweep_now(&mut self) {
        self.syms.advance_epoch();
        self.table.mark_symbols(&mut self.syms);
        let _ = self.syms.sweep();
        self.table.maintain();
        self.removals_since_sweep = 0;
        let growth = self.syms.len().max(SWEEP_EVERY);
        self.sweep_at = self.syms.len().saturating_add(growth);
    }
}

#[inline]
fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}
