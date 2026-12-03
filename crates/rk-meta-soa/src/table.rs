//! 64-byte `HotMetaRow` and the flat `HotMetaTable` (ADR-015).

use std::collections::BTreeMap;

use crate::selector::{LabelSelector, Op, bloom_may_match, label_bloom};
use crate::symbol::{SymId, SymbolTable};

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

const _: () = assert!(core::mem::size_of::<HotMetaRow>() == 64, "HotMetaRow must be exactly one cache line");
const _: () = assert!(core::mem::align_of::<HotMetaRow>() == 64, "HotMetaRow must be cache-line aligned");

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

/// A selector compiled to symbol ids.
#[derive(Clone, Debug)]
struct CompiledReq {
    key: Option<SymId>,
    op: Op,
    values: Vec<Option<SymId>>,
}

/// Flat, cache-line-packed metadata table with Bloom-accelerated label selection.
#[derive(Debug, Default)]
pub struct HotMetaTable {
    rows: Vec<HotMetaRow>,
    index: BTreeMap<ObjectKey, u32>,
    /// Flat arena of `(key, value)` label pairs, sorted by key within each row.
    labels: Vec<(SymId, SymId)>,
    garbage_labels: usize,
}

impl HotMetaTable {
    /// Empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of live rows.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// `true` when empty.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Raw row slice (the SIMD-scannable column of cache lines).
    pub fn rows(&self) -> &[HotMetaRow] {
        &self.rows
    }

    /// Insert or update an object. Returns `true` when newly inserted.
    pub fn upsert(&mut self, syms: &mut SymbolTable, meta: &ObjectMeta<'_>) -> bool {
        let ns = syms.intern(meta.namespace);
        let name = syms.intern(meta.name);
        // Last duplicate key wins, then sort by key symbol for binary search.
        let mut pairs: Vec<(SymId, SymId)> = Vec::with_capacity(meta.labels.len());
        for (k, v) in meta.labels {
            let (k, v) = (syms.intern(k), syms.intern(v));
            match pairs.iter_mut().find(|(pk, _)| *pk == k) {
                Some(slot) => slot.1 = v,
                None => pairs.push((k, v)),
            }
        }
        pairs.sort_unstable_by_key(|p| p.0);
        let bloom = {
            let resolved: Vec<(&str, &str)> =
                pairs.iter().map(|&(k, v)| (syms.resolve(k).unwrap_or(""), syms.resolve(v).unwrap_or(""))).collect();
            label_bloom(&resolved)
        };
        let offset = u32::try_from(self.labels.len()).expect("label arena overflow");
        let count = pairs.len() as u32;
        self.labels.extend_from_slice(&pairs);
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
            labels_ref: pack_ref(offset, count),
            owner_ref: 0,
        };
        let key = ObjectKey { gvk: meta.gvk, ns, name };
        let inserted = match self.index.get(&key) {
            Some(&idx) => {
                self.garbage_labels += unpack_ref(self.rows[idx as usize].labels_ref).1 as usize;
                self.rows[idx as usize] = row;
                false
            }
            None => {
                let idx = u32::try_from(self.rows.len()).expect("row overflow");
                self.rows.push(row);
                self.index.insert(key, idx);
                true
            }
        };
        self.maybe_compact_labels();
        inserted
    }

    /// Remove an object; returns the removed row.
    pub fn remove(&mut self, syms: &SymbolTable, gvk: u16, namespace: &str, name: &str) -> Option<HotMetaRow> {
        let key = ObjectKey { gvk, ns: syms.lookup(namespace)?, name: syms.lookup(name)? };
        let idx = self.index.remove(&key)? as usize;
        let removed = self.rows.swap_remove(idx);
        self.garbage_labels += unpack_ref(removed.labels_ref).1 as usize;
        if idx < self.rows.len() {
            let moved = self.rows[idx];
            let mk = ObjectKey { gvk: moved.gvk, ns: moved.ns, name: moved.name };
            self.index.insert(mk, idx as u32);
        }
        self.maybe_compact_labels();
        Some(removed)
    }

    /// Point lookup.
    pub fn get(&self, syms: &SymbolTable, gvk: u16, namespace: &str, name: &str) -> Option<&HotMetaRow> {
        let key = ObjectKey { gvk, ns: syms.lookup(namespace)?, name: syms.lookup(name)? };
        self.index.get(&key).map(|&i| &self.rows[i as usize])
    }

    /// Sorted label pairs of a row.
    pub fn labels_of(&self, row: &HotMetaRow) -> &[(SymId, SymId)] {
        let (off, len) = unpack_ref(row.labels_ref);
        &self.labels[off as usize..(off + len) as usize]
    }

    /// Mark every symbol referenced by the table live (epoch sweep "mark" phase).
    pub fn mark_symbols(&self, syms: &mut SymbolTable) {
        for row in &self.rows {
            syms.touch(row.ns);
            syms.touch(row.name);
            for &(k, v) in self.labels_of(row) {
                syms.touch(k);
                syms.touch(v);
            }
        }
    }

    fn maybe_compact_labels(&mut self) {
        if self.garbage_labels < 1024 || self.garbage_labels * 2 < self.labels.len() {
            return;
        }
        let mut fresh = Vec::with_capacity(self.labels.len() - self.garbage_labels);
        for row in &mut self.rows {
            let (off, len) = unpack_ref(row.labels_ref);
            let new_off = fresh.len() as u32;
            fresh.extend_from_slice(&self.labels[off as usize..(off + len) as usize]);
            row.labels_ref = pack_ref(new_off, len);
        }
        self.labels = fresh;
        self.garbage_labels = 0;
    }

    fn compile(syms: &SymbolTable, sel: &LabelSelector) -> Vec<CompiledReq> {
        sel.requirements
            .iter()
            .map(|r| CompiledReq { key: syms.lookup(&r.key), op: r.op, values: r.values.iter().map(|v| syms.lookup(v)).collect() })
            .collect()
    }

    fn eval_row(&self, reqs: &[CompiledReq], row: &HotMetaRow) -> bool {
        let labels = self.labels_of(row);
        reqs.iter().all(|r| {
            let value = r.key.and_then(|k| labels.binary_search_by_key(&k, |p| p.0).ok().map(|i| labels[i].1));
            let in_set = |v: SymId| r.values.contains(&Some(v));
            match r.op {
                Op::Eq | Op::In => value.is_some_and(in_set),
                Op::NotEq | Op::NotIn => value.is_none_or(|v| !in_set(v)),
                Op::Exists => value.is_some(),
                Op::DoesNotExist => value.is_none(),
            }
        })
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
        let mut stats = SelectStats::default();
        let ns = match namespace {
            Some(n) => match syms.lookup(n) {
                Some(id) => Some(id),
                None => return (Vec::new(), stats),
            },
            None => None,
        };
        let required = sel.required_bloom();
        let reqs = Self::compile(syms, sel);
        let mut out = Vec::new();
        for (i, row) in self.rows.iter().enumerate() {
            if gvk.is_some_and(|g| g != row.gvk) || ns.is_some_and(|n| n != row.ns) {
                continue;
            }
            stats.scanned += 1;
            if !bloom_may_match(row.label_bloom, required) {
                continue;
            }
            stats.bloom_candidates += 1;
            if self.eval_row(&reqs, row) {
                stats.matched += 1;
                out.push(i);
            }
        }
        (out, stats)
    }

    /// Exact selection without the Bloom pre-filter (reference path for tests).
    pub fn select_exhaustive(&self, syms: &SymbolTable, gvk: Option<u16>, namespace: Option<&str>, sel: &LabelSelector) -> Vec<usize> {
        let ns = namespace.map(|n| syms.lookup(n));
        let reqs = Self::compile(syms, sel);
        self.rows
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                gvk.is_none_or(|g| g == row.gvk) && ns.is_none_or(|n| n == Some(row.ns)) && self.eval_row(&reqs, row)
            })
            .map(|(i, _)| i)
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upsert_select_remove() {
        let mut syms = SymbolTable::new();
        let mut t = HotMetaTable::new();
        let meta = |name: &'static str, labels: &'static [(&'static str, &'static str)]| ObjectMeta {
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
        assert!(t.remove(&syms, 1, "default", "web-0").is_some());
        assert!(t.get(&syms, 1, "default", "web-0").is_none());
        assert!(t.get(&syms, 1, "default", "db-0").is_some());
    }
}
