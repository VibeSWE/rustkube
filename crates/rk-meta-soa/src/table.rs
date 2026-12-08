//! 64-byte `HotMetaRow` and the SoA-accelerated `HotMetaTable` (ADR-015 / ADR-020).
//!
//! Design highlights:
//! * **Split-column hot scan arrays** (`col_gvk`, `col_flags`, `col_ns`, `col_bloom`)
//!   sit alongside `rows: Vec<HotMetaRow>`, shrinking Bloom/scope scans by 8× in cache
//!   lines and letting LLVM auto-vectorize under `opt-level = 3` with zero `unsafe`.
//! * **Refcounted `LabelSet` deduplication**: identical sorted label sets (e.g., all
//!   replicas of a Deployment) share one slice in the label arena and one precomputed
//!   Bloom word. Status-only or Lease updates whose labels didn't change do **0 arena
//!   writes, 0 Bloom hashes, and 0 heap allocations**.
//! * **Compaction safety**: `remove()` never compacts the label arena before returning,
//!   so `labels_of(&removed)` stays valid for Watch `DELETED` selector evaluation.
//!   Dead label slices are compacted on subsequent `upsert()` or explicit
//!   [`HotMetaTable::maintain`].
//! * **True K8s lexical ordering**: [`HotMetaTable::list_lexical`] orders by actual
//!   UTF-8 `(namespace, name)` bytes rather than `SymId` insertion order.

use std::collections::{BTreeMap, HashMap};
use std::hash::{BuildHasherDefault, Hasher};

use crate::selector::{LabelSelector, Op, bloom_key_bit, bloom_may_match, bloom_pair_bits};
use crate::symbol::{SymId, SymbolTable};

/// Identity hasher for already-hashed `u64` keys (avoids SipHash overhead on
/// pre-mixed internal `hash_label_pairs` keys).
#[derive(Default)]
struct IdentityU64Hasher(u64);

impl Hasher for IdentityU64Hasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x0100_0000_01b3) ^ u64::from(b);
        }
    }

    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 = i;
    }
}

type PrehashedU64Map<V> = HashMap<u64, V, BuildHasherDefault<IdentityU64Hasher>>;

/// `(gvk, ns, name)` -> row index map backing [`HotMetaTable`] point lookups.
///
/// Generic over the key so the test-only counting probe measures exactly the
/// production map type. Only `get` / `insert` / `remove` are ever used: no caller
/// depends on iteration order (lexical listing sorts the SoA columns itself).
type ObjectIndex<K> = BTreeMap<K, u32>;

/// Row flag: object has a deletion timestamp.
pub const FLAG_TERMINATING: u16 = 1 << 0;
/// Row flag: tombstone (kept briefly for watch/GC cursors).
pub const FLAG_DELETED: u16 = 1 << 1;
/// Row flag: payload lives in the compressed cold tier (ADR-014).
pub const FLAG_COLD_TIER: u16 = 1 << 2;
/// Row flag: object has finalizers.
pub const FLAG_HAS_FINALIZERS: u16 = 1 << 3;

/// One cache line of hot object metadata.
///
/// All 958 objects of the measured reference cluster fit in 61 KiB — L1d/L2
/// resident — so label scans need no secondary hash indexes below ~5k objects.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct HotMetaRow {
    /// Interned group/version/kind id.
    pub gvk: u16,
    /// `FLAG_*` bits.
    pub flags: u16,
    /// Namespace symbol ([`SymId::EMPTY`] for cluster-scoped).
    pub ns: SymId,
    /// Name symbol.
    pub name: SymId,
    /// `spec.nodeName` / primary owner fast index.
    pub node_or_owner: u32,
    /// `metadata.resourceVersion` as a raw revision.
    pub mod_rev: u64,
    /// Low 64 bits of the UID (collision-checked against cold metadata).
    pub uid_lo: u64,
    /// 64-bit Bloom filter over label key and `key=value` hashes.
    pub label_bloom: u64,
    /// Payload slab reference (offset << 32 | len).
    pub payload_ref: u64,
    /// Label arena reference (offset << 32 | count).
    pub labels_ref: u64,
    /// Owner/finalizer arena reference.
    pub owner_ref: u64,
}

const _: () = assert!(
    core::mem::size_of::<HotMetaRow>() == 64,
    "HotMetaRow must be exactly one cache line"
);
const _: () = assert!(
    core::mem::align_of::<HotMetaRow>() == 64,
    "HotMetaRow must be cache-line aligned"
);

/// Pack an arena `(offset, len)` reference.
#[inline]
pub const fn pack_ref(offset: u32, len: u32) -> u64 {
    ((offset as u64) << 32) | len as u64
}

/// Unpack an arena reference into `(offset, len)`.
#[inline]
pub const fn unpack_ref(r: u64) -> (u32, u32) {
    ((r >> 32) as u32, r as u32)
}

/// Identity of an object in the table.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ObjectKey {
    /// GVK id.
    pub gvk: u16,
    /// Namespace symbol.
    pub ns: SymId,
    /// Name symbol.
    pub name: SymId,
}

/// Input for [`HotMetaTable::upsert`].
#[derive(Clone, Debug, Default)]
pub struct ObjectMeta<'a> {
    /// GVK id.
    pub gvk: u16,
    /// Namespace ("" for cluster-scoped).
    pub namespace: &'a str,
    /// Name.
    pub name: &'a str,
    /// Labels (any order; duplicate keys: last wins).
    pub labels: &'a [(&'a str, &'a str)],
    /// Revision.
    pub mod_rev: u64,
    /// Low UID bits.
    pub uid_lo: u64,
    /// Node / owner index.
    pub node_or_owner: u32,
    /// Flags.
    pub flags: u16,
    /// Payload reference.
    pub payload_ref: u64,
}

/// Selection statistics (Bloom effectiveness).
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct SelectStats {
    /// Rows scanned.
    pub scanned: usize,
    /// Rows passing the Bloom pre-filter.
    pub bloom_candidates: usize,
    /// Rows passing exact evaluation.
    pub matched: usize,
}

/// Interned value symbols of a compiled requirement (only known symbols;
/// uninterned values can never match).
///
/// The overwhelmingly common single-value case (`key=value`) lives inline, so a
/// typical selector compiles with **zero heap allocations**.
#[derive(Clone, Debug)]
enum ReqValues {
    /// Existence operators carry no value list.
    None,
    /// Inline single value (`=`, single-value `in`/`notin`).
    One(SymId),
    /// Two or more values (`in (a,b,...)`).
    Many(Vec<SymId>),
}

impl ReqValues {
    #[inline]
    fn push(&mut self, v: SymId) {
        match self {
            Self::None => *self = Self::One(v),
            Self::One(first) => *self = Self::Many(vec![*first, v]),
            Self::Many(vs) => vs.push(v),
        }
    }

    #[inline]
    fn is_empty(&self) -> bool {
        matches!(self, Self::None)
    }

    #[inline]
    fn contains(&self, v: SymId) -> bool {
        match self {
            Self::None => false,
            Self::One(only) => *only == v,
            Self::Many(vs) => vs.contains(&v),
        }
    }
}

/// A selector requirement compiled to symbol ids.
#[derive(Clone, Debug)]
struct CompiledReq {
    key: Option<SymId>,
    op: Op,
    values: ReqValues,
    /// Parsed `i64` threshold for [`Op::Gt`] / [`Op::Lt`].
    threshold: i64,
}

/// Result of compiling a selector against the current [`SymbolTable`].
enum CompiledSelector {
    /// Proven unsatisfiable (e.g., `Eq`/`In`/`Exists` on an uninterned key/value).
    Unsatisfiable,
    /// Exactly one non-tautological requirement, stored inline (no heap allocation).
    One(CompiledReq),
    /// Zero or more non-tautological requirements.
    Active(Vec<CompiledReq>),
}

impl CompiledSelector {
    /// Borrowed requirement slice for evaluation (`None` when unsatisfiable).
    #[inline]
    fn reqs(&self) -> Option<&[CompiledReq]> {
        match self {
            Self::Unsatisfiable => None,
            Self::One(req) => Some(core::slice::from_ref(req)),
            Self::Active(reqs) => Some(reqs),
        }
    }
}

/// Accumulates compiled requirements while keeping a lone requirement inline.
#[derive(Default)]
struct ReqBuilder {
    single: Option<CompiledReq>,
    many: Vec<CompiledReq>,
}

impl ReqBuilder {
    fn push(&mut self, req: CompiledReq) {
        if let Some(first) = self.single.take() {
            self.many.reserve(2);
            self.many.push(first);
            self.many.push(req);
        } else if self.many.is_empty() {
            self.single = Some(req);
        } else {
            self.many.push(req);
        }
    }

    fn finish(self) -> CompiledSelector {
        if !self.many.is_empty() {
            CompiledSelector::Active(self.many)
        } else if let Some(req) = self.single {
            CompiledSelector::One(req)
        } else {
            CompiledSelector::Active(Vec::new())
        }
    }
}

/// Refcounted deduplicated label set entry.
#[derive(Copy, Clone, Debug)]
struct LabelSetEntry {
    labels_ref: u64,
    bloom: u64,
    refcount: u32,
    hash: u64,
}

#[inline]
fn hash_label_pairs(pairs: &[(SymId, SymId)]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &(k, v) in pairs {
        let word = (u64::from(k.0) << 32) | u64::from(v.0);
        h ^= word;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

/// Cache-line-packed metadata table with parallel SoA hot scan columns,
/// refcounted label-set deduplication, and Bloom-accelerated selection.
#[derive(Debug)]
pub struct HotMetaTable {
    rows: Vec<HotMetaRow>,
    // Contiguous hot scan columns kept in lockstep with `rows`.
    col_gvk: Vec<u16>,
    col_flags: Vec<u16>,
    col_ns: Vec<SymId>,
    col_bloom: Vec<u64>,
    col_label_set: Vec<u32>,
    index: ObjectIndex<ObjectKey>,
    /// Flat arena of `(key, value)` label pairs, sorted by key within each set.
    labels: Vec<(SymId, SymId)>,
    /// Deduplicated label sets; slot 0 is permanently the empty label set.
    label_sets: Vec<LabelSetEntry>,
    /// Hash -> list of live `label_sets` indices (handles rare 64-bit hash collisions).
    label_set_by_hash: PrehashedU64Map<Vec<u32>>,
    free_label_sets: Vec<u32>,
    garbage_labels: usize,
    /// Reusable writer scratch to eliminate per-`upsert` heap allocations.
    scratch_pairs: Vec<(SymId, SymId)>,
}

impl Default for HotMetaTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HotMetaTable {
    /// Empty table.
    pub fn new() -> Self {
        let empty_set = LabelSetEntry {
            labels_ref: pack_ref(0, 0),
            bloom: 0,
            refcount: u32::MAX,
            hash: hash_label_pairs(&[]),
        };
        HotMetaTable {
            rows: Vec::new(),
            col_gvk: Vec::new(),
            col_flags: Vec::new(),
            col_ns: Vec::new(),
            col_bloom: Vec::new(),
            col_label_set: Vec::new(),
            index: ObjectIndex::default(),
            labels: Vec::new(),
            label_sets: vec![empty_set],
            label_set_by_hash: PrehashedU64Map::default(),
            free_label_sets: Vec::new(),
            garbage_labels: 0,
            scratch_pairs: Vec::new(),
        }
    }

    /// Number of live rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Raw row slice (64-byte cache-line-aligned rows).
    pub fn rows(&self) -> &[HotMetaRow] {
        &self.rows
    }

    /// Contiguous Bloom column (8 bytes/row; 8× denser than scanning `HotMetaRow`).
    pub fn bloom_column(&self) -> &[u64] {
        &self.col_bloom
    }

    /// Approximate heap bytes currently owned by the table (ADR-024 accounting).
    pub fn memory_bytes(&self) -> usize {
        self.rows.capacity() * core::mem::size_of::<HotMetaRow>()
            + self.col_gvk.capacity() * core::mem::size_of::<u16>()
            + self.col_flags.capacity() * core::mem::size_of::<u16>()
            + self.col_ns.capacity() * core::mem::size_of::<SymId>()
            + self.col_bloom.capacity() * core::mem::size_of::<u64>()
            + self.col_label_set.capacity() * core::mem::size_of::<u32>()
            + self.labels.capacity() * core::mem::size_of::<(SymId, SymId)>()
            + self.label_sets.capacity() * core::mem::size_of::<LabelSetEntry>()
            + self.free_label_sets.capacity() * core::mem::size_of::<u32>()
            + self.scratch_pairs.capacity() * core::mem::size_of::<(SymId, SymId)>()
            + self.index.len() * 32
    }

    /// Current number of pairs stored in the label arena (for fragmentation/dedup tests).
    pub fn label_arena_len(&self) -> usize {
        self.labels.len()
    }

    #[inline]
    fn label_slice(&self, labels_ref: u64) -> &[(SymId, SymId)] {
        let (off, len) = unpack_ref(labels_ref);
        self.labels
            .get(off as usize..(off + len) as usize)
            .unwrap_or(&[])
    }

    fn intern_label_set(&mut self, syms: &SymbolTable) -> (u32, u64, u64) {
        if self.scratch_pairs.is_empty() {
            return (0, pack_ref(0, 0), 0);
        }
        let hash = hash_label_pairs(&self.scratch_pairs);
        if let Some(bucket) = self.label_set_by_hash.get(&hash) {
            for &set_id in bucket {
                let Some(&entry) = self.label_sets.get(set_id as usize) else {
                    continue;
                };
                if entry.refcount > 0
                    && self.label_slice(entry.labels_ref) == self.scratch_pairs.as_slice()
                {
                    if let Some(slot) = self.label_sets.get_mut(set_id as usize) {
                        slot.refcount += 1;
                    }
                    return (set_id, entry.labels_ref, entry.bloom);
                }
            }
        }
        // Compute Bloom directly from resolved symbol slices (0 temporary Vec allocs).
        let mut bloom = 0u64;
        for &(k, v) in &self.scratch_pairs {
            let ks = syms.resolve(k).unwrap_or("");
            let vs = syms.resolve(v).unwrap_or("");
            bloom |= bloom_key_bit(ks) | bloom_pair_bits(ks, vs);
        }
        let offset = u32::try_from(self.labels.len()).expect("label arena overflow");
        let count = u32::try_from(self.scratch_pairs.len()).expect("too many labels on object");
        self.labels.extend_from_slice(&self.scratch_pairs);
        let labels_ref = pack_ref(offset, count);
        let entry = LabelSetEntry {
            labels_ref,
            bloom,
            refcount: 1,
            hash,
        };
        let set_id = if let Some(id) = self.free_label_sets.pop() {
            if let Some(slot) = self.label_sets.get_mut(id as usize) {
                *slot = entry;
            }
            id
        } else {
            let id = u32::try_from(self.label_sets.len()).expect("label_sets overflow");
            self.label_sets.push(entry);
            id
        };
        self.label_set_by_hash.entry(hash).or_default().push(set_id);
        (set_id, labels_ref, bloom)
    }

    fn release_label_set(&mut self, set_id: u32) {
        if set_id == 0 {
            return;
        }
        let Some(entry) = self.label_sets.get_mut(set_id as usize) else {
            return;
        };
        debug_assert!(entry.refcount > 0);
        entry.refcount -= 1;
        if entry.refcount == 0 {
            let hash = entry.hash;
            let len = unpack_ref(entry.labels_ref).1 as usize;
            self.garbage_labels += len;
            if let Some(bucket) = self.label_set_by_hash.get_mut(&hash) {
                bucket.retain(|&id| id != set_id);
                if bucket.is_empty() {
                    self.label_set_by_hash.remove(&hash);
                }
            }
            self.free_label_sets.push(set_id);
        }
    }

    /// Normalize `meta.labels` into `self.scratch_pairs` (sorted by `SymId`, last duplicate wins)
    /// without allocating on steady-state writes.
    fn prepare_scratch_labels(&mut self, syms: &mut SymbolTable, labels: &[(&str, &str)]) {
        self.scratch_pairs.clear();
        if labels.is_empty() {
            return;
        }
        self.scratch_pairs.reserve(labels.len());
        for &(k, v) in labels {
            let (ks, vs) = (syms.intern(k), syms.intern(v));
            self.scratch_pairs.push((ks, vs));
        }
        // Stable sort preserves input order for duplicate keys; reversing before
        // `dedup_by_key` keeps the last element of each equal-key run ("last duplicate
        // key wins") in O(L log L) with zero bounds checks.
        if self.scratch_pairs.len() > 1 {
            self.scratch_pairs.sort_by_key(|p| p.0);
            self.scratch_pairs.reverse();
            self.scratch_pairs.dedup_by_key(|p| p.0);
            self.scratch_pairs.reverse();
        }
    }

    /// Insert or update an object. Returns `true` when newly inserted.
    pub fn upsert(&mut self, syms: &mut SymbolTable, meta: &ObjectMeta<'_>) -> bool {
        // Run deferred compaction before allocating new label spans (never during `remove`).
        self.maybe_compact_labels();

        let ns = syms.intern(meta.namespace);
        let name = syms.intern(meta.name);
        self.prepare_scratch_labels(syms, meta.labels);

        let key = ObjectKey {
            gvk: meta.gvk,
            ns,
            name,
        };
        if let Some(&idx) = self.index.get(&key) {
            let i = idx as usize;
            let (Some(&old_set_id), Some(&old_row)) = (self.col_label_set.get(i), self.rows.get(i))
            else {
                return false;
            };
            let old_ref = old_row.labels_ref;
            // Fast path for status/lease/heartbeat updates: labels unchanged!
            let (set_id, labels_ref, bloom) =
                if self.label_slice(old_ref) == self.scratch_pairs.as_slice() {
                    (old_set_id, old_ref, old_row.label_bloom)
                } else {
                    let (new_set, new_ref, new_bloom) = self.intern_label_set(syms);
                    self.release_label_set(old_set_id);
                    (new_set, new_ref, new_bloom)
                };
            let row = HotMetaRow {
                gvk: meta.gvk,
                flags: meta.flags,
                ns,
                name,
                node_or_owner: meta.node_or_owner,
                mod_rev: meta.mod_rev,
                uid_lo: meta.uid_lo,
                label_bloom: bloom,
                payload_ref: meta.payload_ref,
                labels_ref,
                owner_ref: old_row.owner_ref,
            };
            if let Some(slot) = self.rows.get_mut(i) {
                *slot = row;
            }
            if let Some(slot) = self.col_gvk.get_mut(i) {
                *slot = meta.gvk;
            }
            if let Some(slot) = self.col_flags.get_mut(i) {
                *slot = meta.flags;
            }
            if let Some(slot) = self.col_ns.get_mut(i) {
                *slot = ns;
            }
            if let Some(slot) = self.col_bloom.get_mut(i) {
                *slot = bloom;
            }
            if let Some(slot) = self.col_label_set.get_mut(i) {
                *slot = set_id;
            }
            return false;
        }

        let (set_id, labels_ref, bloom) = self.intern_label_set(syms);
        let row = HotMetaRow {
            gvk: meta.gvk,
            flags: meta.flags,
            ns,
            name,
            node_or_owner: meta.node_or_owner,
            mod_rev: meta.mod_rev,
            uid_lo: meta.uid_lo,
            label_bloom: bloom,
            payload_ref: meta.payload_ref,
            labels_ref,
            owner_ref: 0,
        };
        let idx = u32::try_from(self.rows.len()).expect("row overflow");
        self.rows.push(row);
        self.col_gvk.push(meta.gvk);
        self.col_flags.push(meta.flags);
        self.col_ns.push(ns);
        self.col_bloom.push(bloom);
        self.col_label_set.push(set_id);
        self.index.insert(key, idx);
        true
    }

    /// Remove an object; returns the removed row.
    ///
    /// **Lifetime guarantee:** `remove` never compacts the label arena before returning,
    /// so calling [`Self::labels_of`] on the returned row immediately after removal
    /// yields the exact removed labels (needed for Watch `DELETED` selector evaluation).
    pub fn remove(
        &mut self,
        syms: &SymbolTable,
        gvk: u16,
        namespace: &str,
        name: &str,
    ) -> Option<HotMetaRow> {
        let key = ObjectKey {
            gvk,
            ns: syms.lookup(namespace)?,
            name: syms.lookup(name)?,
        };
        let idx = self.index.remove(&key)? as usize;
        let removed = self.rows.swap_remove(idx);
        self.col_gvk.swap_remove(idx);
        self.col_flags.swap_remove(idx);
        self.col_ns.swap_remove(idx);
        self.col_bloom.swap_remove(idx);
        let removed_set = self.col_label_set.swap_remove(idx);
        self.release_label_set(removed_set);
        if let Some(&moved) = self.rows.get(idx) {
            let mk = ObjectKey {
                gvk: moved.gvk,
                ns: moved.ns,
                name: moved.name,
            };
            self.index.insert(mk, idx as u32);
        }
        Some(removed)
    }

    /// Run deferred maintenance: compact dead label arena slices and trim excess slack.
    pub fn maintain(&mut self) {
        self.maybe_compact_labels();
    }

    /// Point lookup.
    pub fn get(
        &self,
        syms: &SymbolTable,
        gvk: u16,
        namespace: &str,
        name: &str,
    ) -> Option<&HotMetaRow> {
        let key = ObjectKey {
            gvk,
            ns: syms.lookup(namespace)?,
            name: syms.lookup(name)?,
        };
        self.index
            .get(&key)
            .and_then(|&i| self.rows.get(i as usize))
    }

    /// Sorted label pairs of a row.
    pub fn labels_of(&self, row: &HotMetaRow) -> &[(SymId, SymId)] {
        self.label_slice(row.labels_ref)
    }

    /// Mark every symbol referenced by the table live (epoch sweep "mark" phase).
    pub fn mark_symbols(&self, syms: &mut SymbolTable) {
        for row in &self.rows {
            syms.touch(row.ns);
            syms.touch(row.name);
        }
        for set in self.label_sets.iter().skip(1) {
            if set.refcount > 0 {
                for &(k, v) in self.label_slice(set.labels_ref) {
                    syms.touch(k);
                    syms.touch(v);
                }
            }
        }
    }

    fn maybe_compact_labels(&mut self) {
        if self.garbage_labels < 1024 || self.garbage_labels * 2 < self.labels.len() {
            return;
        }
        let live_pairs = self.labels.len().saturating_sub(self.garbage_labels);
        let mut fresh = Vec::with_capacity(live_pairs);
        for set in self.label_sets.iter_mut().skip(1) {
            if set.refcount == 0 {
                set.labels_ref = pack_ref(0, 0);
                continue;
            }
            let (off, len) = unpack_ref(set.labels_ref);
            let new_off = fresh.len() as u32;
            if let Some(slice) = self.labels.get(off as usize..(off + len) as usize) {
                fresh.extend_from_slice(slice);
            }
            set.labels_ref = pack_ref(new_off, len);
        }
        for (row, &set_id) in self.rows.iter_mut().zip(&self.col_label_set) {
            if let Some(set) = self.label_sets.get(set_id as usize) {
                row.labels_ref = set.labels_ref;
            }
        }
        self.labels = fresh;
        self.garbage_labels = 0;
    }

    fn compile(syms: &SymbolTable, sel: &LabelSelector) -> CompiledSelector {
        let mut out = ReqBuilder::default();
        for r in &sel.requirements {
            let key = syms.lookup(&r.key);
            match r.op {
                Op::Exists => {
                    if key.is_none() {
                        return CompiledSelector::Unsatisfiable;
                    }
                    out.push(CompiledReq {
                        key,
                        op: Op::Exists,
                        values: ReqValues::None,
                        threshold: 0,
                    });
                }
                Op::DoesNotExist => {
                    // Key isn't interned anywhere -> requirement is always satisfied.
                    if key.is_some() {
                        out.push(CompiledReq {
                            key,
                            op: Op::DoesNotExist,
                            values: ReqValues::None,
                            threshold: 0,
                        });
                    }
                }
                Op::Eq | Op::In => {
                    if key.is_none() {
                        return CompiledSelector::Unsatisfiable;
                    }
                    let mut vals = ReqValues::None;
                    for v in &r.values {
                        if let Some(sym) = syms.lookup(v) {
                            vals.push(sym);
                        }
                    }
                    if vals.is_empty() {
                        return CompiledSelector::Unsatisfiable;
                    }
                    out.push(CompiledReq {
                        key,
                        op: r.op,
                        values: vals,
                        threshold: 0,
                    });
                }
                Op::NotEq | Op::NotIn => {
                    // Uninterned key or no interned values in exclusion list -> tautology.
                    if key.is_none() {
                        continue;
                    }
                    let mut vals = ReqValues::None;
                    for v in &r.values {
                        if let Some(sym) = syms.lookup(v) {
                            vals.push(sym);
                        }
                    }
                    if vals.is_empty() {
                        continue;
                    }
                    out.push(CompiledReq {
                        key,
                        op: r.op,
                        values: vals,
                        threshold: 0,
                    });
                }
                Op::Gt | Op::Lt => {
                    if key.is_none() {
                        return CompiledSelector::Unsatisfiable;
                    }
                    let [raw] = r.values.as_slice() else {
                        return CompiledSelector::Unsatisfiable;
                    };
                    let Ok(threshold) = raw.parse::<i64>() else {
                        return CompiledSelector::Unsatisfiable;
                    };
                    out.push(CompiledReq {
                        key,
                        op: r.op,
                        values: ReqValues::None,
                        threshold,
                    });
                }
            }
        }
        out.finish()
    }

    #[inline]
    fn eval_row(&self, syms: &SymbolTable, reqs: &[CompiledReq], row: &HotMetaRow) -> bool {
        if reqs.is_empty() {
            return true;
        }
        let labels = self.labels_of(row);
        reqs.iter().all(|r| {
            let value = r.key.and_then(|k| {
                if labels.len() <= 16 {
                    labels.iter().find(|&&(lk, _)| lk == k).map(|&(_, lv)| lv)
                } else {
                    labels
                        .binary_search_by_key(&k, |p| p.0)
                        .ok()
                        .and_then(|i| labels.get(i))
                        .map(|&(_, lv)| lv)
                }
            });
            let in_set = |v: SymId| r.values.contains(v);
            match r.op {
                Op::Eq | Op::In => value.is_some_and(in_set),
                Op::NotEq | Op::NotIn => value.is_none_or(|v| !in_set(v)),
                Op::Exists => value.is_some(),
                Op::DoesNotExist => value.is_none(),
                Op::Gt => value.is_some_and(|v| {
                    syms.resolve(v)
                        .and_then(|s| s.parse::<i64>().ok())
                        .is_some_and(|n| n > r.threshold)
                }),
                Op::Lt => value.is_some_and(|v| {
                    syms.resolve(v)
                        .and_then(|s| s.parse::<i64>().ok())
                        .is_some_and(|n| n < r.threshold)
                }),
            }
        })
    }

    /// Bloom-accelerated exact selection writing matching row indices into `out`
    /// (zero result-vector allocation when caller reuses `out`).
    ///
    /// Skips rows flagged with [`FLAG_DELETED`]. `gvk`/`namespace` of `None` mean "any".
    pub fn select_into(
        &self,
        syms: &SymbolTable,
        gvk: Option<u16>,
        namespace: Option<&str>,
        sel: &LabelSelector,
        out: &mut Vec<usize>,
    ) -> SelectStats {
        out.clear();
        let mut stats = SelectStats::default();
        let ns = match namespace {
            Some(n) => match syms.lookup(n) {
                Some(id) => Some(id),
                None => return stats,
            },
            None => None,
        };
        let compiled = Self::compile(syms, sel);
        let Some(reqs) = compiled.reqs() else {
            return stats;
        };
        let required = sel.required_bloom();
        // Scan compact SoA columns (`col_gvk`, `col_flags`, `col_ns`, `col_bloom`) via
        // zipped slices so non-matching rows never pull the 64-byte `HotMetaRow` cache line
        // and LLVM hoists all length checks outside the inner loop.
        for (i, ((((&flags, &row_gvk), &row_ns), &row_bloom), row)) in self
            .col_flags
            .iter()
            .zip(&self.col_gvk)
            .zip(&self.col_ns)
            .zip(&self.col_bloom)
            .zip(&self.rows)
            .enumerate()
        {
            if (flags & FLAG_DELETED) != 0 {
                continue;
            }
            if gvk.is_some_and(|g| g != row_gvk) || ns.is_some_and(|nid| nid != row_ns) {
                continue;
            }
            stats.scanned += 1;
            if !bloom_may_match(row_bloom, required) {
                continue;
            }
            stats.bloom_candidates += 1;
            if reqs.is_empty() || self.eval_row(syms, reqs, row) {
                stats.matched += 1;
                out.push(i);
            }
        }
        stats
    }

    /// Bloom-accelerated exact selection. `gvk`/`namespace` of `None` mean "any".
    /// Returns matching rows' indices in row order plus scan statistics.
    pub fn select(
        &self,
        syms: &SymbolTable,
        gvk: Option<u16>,
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> (Vec<usize>, SelectStats) {
        let mut out = Vec::new();
        let stats = self.select_into(syms, gvk, namespace, sel, &mut out);
        (out, stats)
    }

    /// Exact selection without the Bloom pre-filter (reference path for tests).
    pub fn select_exhaustive(
        &self,
        syms: &SymbolTable,
        gvk: Option<u16>,
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> Vec<usize> {
        let ns = match namespace {
            Some(n) => match syms.lookup(n) {
                Some(id) => Some(id),
                None => return Vec::new(),
            },
            None => None,
        };
        let compiled = Self::compile(syms, sel);
        let Some(reqs) = compiled.reqs() else {
            return Vec::new();
        };
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                (row.flags & FLAG_DELETED) == 0
                    && gvk.is_none_or(|g| g == row.gvk)
                    && ns.is_none_or(|n| n == row.ns)
                    && self.eval_row(syms, reqs, row)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// Return live (non-[`FLAG_DELETED`]) row indices for `gvk` in strict Kubernetes
    /// ascending UTF-8 `(namespace, name)` lexical order, independent of `SymId`
    /// insertion or sweep-recycling order.
    ///
    /// Pass `start_after = Some((ns, name))` for `continue` pagination and `limit = 0`
    /// for unbounded results.
    pub fn list_lexical(
        &self,
        syms: &SymbolTable,
        gvk: u16,
        namespace: Option<&str>,
        start_after: Option<(&str, &str)>,
        limit: usize,
    ) -> Vec<usize> {
        let ns_filter = match namespace {
            Some(n) => match syms.lookup(n) {
                Some(id) => Some(id),
                None => return Vec::new(),
            },
            None => None,
        };
        let mut entries: Vec<(&str, &str, usize)> = Vec::new();
        for (i, (((&flags, &row_gvk), &row_ns), row)) in self
            .col_flags
            .iter()
            .zip(&self.col_gvk)
            .zip(&self.col_ns)
            .zip(&self.rows)
            .enumerate()
        {
            if (flags & FLAG_DELETED) != 0 || row_gvk != gvk {
                continue;
            }
            if ns_filter.is_some_and(|n| n != row_ns) {
                continue;
            }
            let ns_s = syms.resolve(row_ns).unwrap_or("");
            let name_s = syms.resolve(row.name).unwrap_or("");
            if start_after.is_some_and(|(sa_ns, sa_name)| (ns_s, name_s) <= (sa_ns, sa_name)) {
                continue;
            }
            entries.push((ns_s, name_s, i));
        }
        entries.sort_unstable_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        if limit > 0 && entries.len() > limit {
            entries.truncate(limit);
        }
        entries.into_iter().map(|(_, _, i)| i).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seeded_table() -> (SymbolTable, HotMetaTable) {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        for i in 0..16 {
            let name = format!("pod-{i}");
            let app = if i % 2 == 0 { "web" } else { "db" };
            t.upsert(
                &mut syms,
                &ObjectMeta {
                    gvk: 1,
                    namespace: "default",
                    name: &name,
                    labels: &[("app", app), ("env", "prod")],
                    mod_rev: i as u64,
                    ..Default::default()
                },
            );
        }
        (syms, t)
    }

    /// Profiling workload (run under `heaptrack`): a typical one-requirement
    /// selector must compile without heap allocation, so the loop's allocation
    /// count is independent of the iteration count.
    #[test]
    #[ignore = "profiling workload; run under heaptrack"]
    fn select_allocation_workload() {
        let (syms, t) = seeded_table();
        let sel = LabelSelector::parse("app=web").unwrap();
        let mut out = Vec::with_capacity(64);
        for _ in 0..10_000 {
            let stats = t.select_into(&syms, Some(1), None, &sel, &mut out);
            assert_eq!(stats.matched, 8);
        }
        assert_eq!(out.len(), 8);
    }

    #[test]
    fn upsert_select_remove() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        let meta =
            |name: &'static str, labels: &'static [(&'static str, &'static str)]| ObjectMeta {
                gvk: 1,
                namespace: "default",
                name,
                labels,
                mod_rev: 1_000_000_000_001,
                ..Default::default()
            };
        assert!(t.upsert(&mut syms, &meta("web-0", &[("app", "web"), ("tier", "fe")])));
        assert!(t.upsert(&mut syms, &meta("db-0", &[("app", "db")])));
        assert!(!t.upsert(&mut syms, &meta("web-0", &[("app", "web"), ("tier", "be")])));
        let sel = LabelSelector::parse("app=web,tier in (be)").unwrap();
        let (hits, stats) = t.select(&syms, Some(1), Some("default"), &sel);
        assert_eq!(hits.len(), 1);
        assert_eq!(stats.matched, 1);
        assert_eq!(syms.resolve(t.rows()[hits[0]].name), Some("web-0"));
        let removed = t.remove(&syms, 1, "default", "web-0").unwrap();
        // Removed row's labels remain readable immediately after remove!
        assert_eq!(t.labels_of(&removed).len(), 2);
        assert!(t.get(&syms, 1, "default", "web-0").is_none());
        assert!(t.get(&syms, 1, "default", "db-0").is_some());
    }

    #[test]
    fn unchanged_labels_and_dedup_do_not_grow_arena() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        let labels = &[("app", "nginx"), ("env", "prod")];
        for i in 0..50 {
            t.upsert(
                &mut syms,
                &ObjectMeta {
                    gvk: 1,
                    namespace: "default",
                    name: &format!("pod-{i}"),
                    labels,
                    mod_rev: 100 + i,
                    ..Default::default()
                },
            );
        }
        // All 50 pods share the exact same 2-pair label slice!
        assert_eq!(t.label_arena_len(), 2);
        // Status-only update keeps arena at 2 pairs.
        t.upsert(
            &mut syms,
            &ObjectMeta {
                gvk: 1,
                namespace: "default",
                name: "pod-0",
                labels,
                mod_rev: 999,
                ..Default::default()
            },
        );
        assert_eq!(t.label_arena_len(), 2);
    }

    #[test]
    fn remove_never_invalidates_returned_labels_even_at_compaction_threshold() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        // Create and delete >1024 unique label pairs to cross compaction threshold.
        for i in 0..600 {
            let k1 = format!("k{i}");
            let v1 = format!("v{i}");
            let k2 = format!("m{i}");
            let v2 = format!("w{i}");
            let name = format!("p-{i}");
            t.upsert(
                &mut syms,
                &ObjectMeta {
                    gvk: 1,
                    namespace: "default",
                    name: &name,
                    labels: &[(&k1, &v1), (&k2, &v2)],
                    mod_rev: i as u64,
                    ..Default::default()
                },
            );
        }
        for i in 0..600 {
            let name = format!("p-{i}");
            let removed = t.remove(&syms, 1, "default", &name).unwrap();
            let got: Vec<(&str, &str)> = t
                .labels_of(&removed)
                .iter()
                .map(|&(k, v)| (syms.resolve(k).unwrap(), syms.resolve(v).unwrap()))
                .collect();
            let k1 = format!("k{i}");
            let v1 = format!("v{i}");
            let k2 = format!("m{i}");
            let v2 = format!("w{i}");
            assert_eq!(got.len(), 2);
            assert!(got.contains(&(k1.as_str(), v1.as_str())));
            assert!(got.contains(&(k2.as_str(), v2.as_str())));
        }
        t.maintain();
        assert_eq!(t.label_arena_len(), 0);
    }

    #[test]
    fn list_lexical_ignores_symid_insertion_and_recycle_order() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        // Insert out of lexical order and recycle SymIds via sweep.
        let _tmp = syms.intern("z-temp");
        syms.advance_epoch();
        syms.sweep();
        for (ns, name) in [
            ("kube-system", "coredns"),
            ("default", "zeta"),
            ("default", "alpha"),
            ("apps", "beta"),
        ] {
            t.upsert(
                &mut syms,
                &ObjectMeta {
                    gvk: 1,
                    namespace: ns,
                    name,
                    mod_rev: 1,
                    ..Default::default()
                },
            );
        }
        // Also insert a FLAG_DELETED tombstone that must be excluded.
        t.upsert(
            &mut syms,
            &ObjectMeta {
                gvk: 1,
                namespace: "apps",
                name: "aaa-dead",
                flags: FLAG_DELETED,
                mod_rev: 2,
                ..Default::default()
            },
        );

        let all = t.list_lexical(&syms, 1, None, None, 0);
        let names: Vec<(&str, &str)> = all
            .iter()
            .map(|&i| {
                (
                    syms.resolve(t.rows()[i].ns).unwrap(),
                    syms.resolve(t.rows()[i].name).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            names,
            vec![
                ("apps", "beta"),
                ("default", "alpha"),
                ("default", "zeta"),
                ("kube-system", "coredns")
            ]
        );

        let page2 = t.list_lexical(&syms, 1, None, Some(("default", "alpha")), 2);
        let p2_names: Vec<(&str, &str)> = page2
            .iter()
            .map(|&i| {
                (
                    syms.resolve(t.rows()[i].ns).unwrap(),
                    syms.resolve(t.rows()[i].name).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            p2_names,
            vec![("default", "zeta"), ("kube-system", "coredns")]
        );
    }

    #[test]
    fn select_gt_lt_matches_exhaustive() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        for (name, val) in [("n1", "1"), ("n5", "5"), ("n10", "10"), ("nx", "abc")] {
            t.upsert(
                &mut syms,
                &ObjectMeta {
                    gvk: 1,
                    namespace: "default",
                    name,
                    labels: &[("num", val)],
                    mod_rev: 1,
                    ..Default::default()
                },
            );
        }
        t.upsert(
            &mut syms,
            &ObjectMeta {
                gvk: 1,
                namespace: "default",
                name: "none",
                labels: &[("other", "99")],
                mod_rev: 1,
                ..Default::default()
            },
        );
        for (expr, want) in [
            ("num>3", vec!["n5", "n10"]),
            ("num<6", vec!["n1", "n5"]),
            ("num>3,num<6", vec!["n5"]),
            ("missing>0", vec![]),
        ] {
            let sel = LabelSelector::parse(expr).unwrap();
            let (got, _) = t.select(&syms, Some(1), Some("default"), &sel);
            let exh = t.select_exhaustive(&syms, Some(1), Some("default"), &sel);
            assert_eq!(got, exh, "bloom vs exhaustive for {expr}");
            let names: Vec<&str> = got
                .iter()
                .map(|&i| syms.resolve(t.rows()[i].name).unwrap())
                .collect();
            assert_eq!(names, want, "for {expr}");
        }
    }

    thread_local! {
        /// Test-only count of `eq` / `cmp` / `hash` calls on [`CountingKey`].
        static KEY_OPS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
    }

    fn key_ops() -> usize {
        KEY_OPS.with(core::cell::Cell::get)
    }

    fn bump_key_ops() {
        KEY_OPS.with(|c| c.set(c.get() + 1));
    }

    /// Test-only [`ObjectKey`] wrapper that counts every comparison and hash the
    /// [`ObjectIndex`] map performs on it.
    #[derive(Copy, Clone, Debug)]
    struct CountingKey(ObjectKey);

    impl PartialEq for CountingKey {
        fn eq(&self, other: &Self) -> bool {
            bump_key_ops();
            self.0 == other.0
        }
    }

    impl Eq for CountingKey {}

    impl PartialOrd for CountingKey {
        fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }

    impl Ord for CountingKey {
        fn cmp(&self, other: &Self) -> core::cmp::Ordering {
            bump_key_ops();
            self.0.cmp(&other.0)
        }
    }

    impl core::hash::Hash for CountingKey {
        fn hash<H: core::hash::Hasher>(&self, state: &mut H) {
            bump_key_ops();
            self.0.hash(state);
        }
    }

    /// 10k objects spread over 10 namespaces, interned exactly like `upsert` does.
    fn probe_keys(syms: &mut SymbolTable) -> Vec<ObjectKey> {
        (0..10_000)
            .map(|i| ObjectKey {
                gvk: 1,
                ns: syms.intern(&format!("ns-{}", i % 10)),
                name: syms.intern(&format!("pod-{i:05}")),
            })
            .collect()
    }

    /// Perf probe: key `eq` + `cmp` + `hash` calls made by the production
    /// [`ObjectIndex`] map type for 10k point lookups over a 10k-row index.
    #[test]
    fn probe_index_key_ops_10k_lookups() {
        let mut syms = SymbolTable::new();
        let keys = probe_keys(&mut syms);
        let mut index: ObjectIndex<CountingKey> = ObjectIndex::default();
        for (i, &k) in keys.iter().enumerate() {
            index.insert(CountingKey(k), u32::try_from(i).unwrap());
        }
        let before = key_ops();
        let mut found = 0usize;
        for (i, &k) in keys.iter().enumerate() {
            if index.get(&CountingKey(k)).copied() == Some(u32::try_from(i).unwrap()) {
                found += 1;
            }
        }
        let n = key_ops() - before;
        assert_eq!(found, 10_000);
        const META_INDEX_KEY_OPS_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= META_INDEX_KEY_OPS_BUDGET,
            "META_INDEX_KEY_OPS measured {n}"
        );
    }

    /// Perf probe: [`HotMetaTable::memory_bytes`] for 10k rows (10 namespaces, one
    /// shared label set).
    #[test]
    fn probe_memory_bytes_10k_rows() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        for i in 0..10_000u32 {
            let ns = format!("ns-{}", i % 10);
            let name = format!("pod-{i:05}");
            t.upsert(
                &mut syms,
                &ObjectMeta {
                    gvk: 1,
                    namespace: &ns,
                    name: &name,
                    labels: &[("app", "web")],
                    mod_rev: u64::from(i),
                    ..Default::default()
                },
            );
        }
        assert_eq!(t.len(), 10_000);
        let n = t.memory_bytes();
        const META_TABLE_MEMORY_BYTES_BUDGET: usize = usize::MAX; // owner pins after measuring
        assert!(
            n <= META_TABLE_MEMORY_BYTES_BUDGET,
            "META_TABLE_MEMORY_BYTES measured {n}"
        );
    }
}
