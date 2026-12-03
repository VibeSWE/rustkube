//! Optional secondary label index over `rk-meta-soa` (ADR-015).
//!
//! The store itself never parses values. When configured with one or more
//! [`IndexSpec`] resource prefixes and a [`LabelExtractor`] supplied by the API
//! layer, every commit under an indexed prefix upserts/removes one 64-byte
//! `HotMetaRow` (interned namespace/name + Bloom-filtered label set) atomically
//! with publishing the new snapshot, so [`crate::MvccCacher::select`] evaluates
//! label selectors over the SoA columns and returns entries from the *same*
//! consistent snapshot revision.

use bytes::Bytes;
use rk_meta_soa::{HotMetaTable, LabelSelector, ObjectMeta, SymbolTable};
use rk_store_api::KvEntry;

use crate::btree::Tree;

/// Removals between symbol-table mark/sweep passes.
const SWEEP_EVERY: usize = 1024;

/// Extracts `(key, value)` labels from an opaque canonical value buffer.
pub trait LabelExtractor: Send + Sync + 'static {
    /// Append the object's labels to `out` (which is cleared by the caller).
    fn extract(&self, value: &[u8], out: &mut Vec<(String, String)>);
}

impl<F> LabelExtractor for F
where
    F: Fn(&[u8], &mut Vec<(String, String)>) + Send + Sync + 'static,
{
    fn extract(&self, value: &[u8], out: &mut Vec<(String, String)>) {
        self(value, out)
    }
}

/// One indexed resource: keys are `prefix + namespace + "/" + name` when
/// `namespaced`, else `prefix + name`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IndexSpec {
    /// Resource key prefix, e.g. `/registry/pods/`.
    pub prefix: Bytes,
    /// Whether keys carry a namespace segment.
    pub namespaced: bool,
}

impl IndexSpec {
    /// Namespaced resource under `prefix`.
    pub fn namespaced(prefix: impl Into<Bytes>) -> Self {
        IndexSpec { prefix: prefix.into(), namespaced: true }
    }

    /// Cluster-scoped resource under `prefix`.
    pub fn cluster(prefix: impl Into<Bytes>) -> Self {
        IndexSpec { prefix: prefix.into(), namespaced: false }
    }
}

pub(crate) struct SecondaryIndex {
    specs: Vec<IndexSpec>,
    syms: SymbolTable,
    table: HotMetaTable,
    extractor: Box<dyn LabelExtractor>,
    scratch: Vec<(String, String)>,
    removals: usize,
}

impl std::fmt::Debug for SecondaryIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecondaryIndex").field("specs", &self.specs).field("rows", &self.table.len()).finish()
    }
}

impl SecondaryIndex {
    pub(crate) fn new(specs: Vec<IndexSpec>, extractor: Box<dyn LabelExtractor>) -> Self {
        assert!(specs.len() <= usize::from(u16::MAX), "too many indexed resources");
        SecondaryIndex { specs, syms: SymbolTable::new(), table: HotMetaTable::new(), extractor, scratch: Vec::new(), removals: 0 }
    }

    /// `(gvk, namespace, name)` of an indexed key.
    fn locate<'k>(&self, key: &'k [u8]) -> Option<(u16, &'k str, &'k str)> {
        let (gvk, spec) = self.specs.iter().enumerate().filter(|(_, s)| key.starts_with(&s.prefix)).max_by_key(|(_, s)| s.prefix.len())?;
        let rest = std::str::from_utf8(&key[spec.prefix.len()..]).ok()?;
        let (ns, name) = if spec.namespaced { rest.split_once('/')? } else { ("", rest) };
        if name.is_empty() || name.contains('/') {
            return None;
        }
        Some((gvk as u16, ns, name))
    }

    pub(crate) fn rows(&self) -> usize {
        self.table.len()
    }

    /// Apply one committed mutation of `key` (`cur = None` for deletes).
    pub(crate) fn apply(&mut self, key: &[u8], cur: Option<&KvEntry>) {
        let Some((gvk, ns, name)) = self.locate(key) else { return };
        match cur {
            Some(e) => {
                self.scratch.clear();
                self.extractor.extract(&e.value, &mut self.scratch);
                let labels: Vec<(&str, &str)> = self.scratch.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
                let meta = ObjectMeta { gvk, namespace: ns, name, labels: &labels, mod_rev: e.mod_rev.get(), ..Default::default() };
                self.table.upsert(&mut self.syms, &meta);
            }
            None => {
                if self.table.remove(&self.syms, gvk, ns, name).is_some() {
                    self.removals += 1;
                    if self.removals % SWEEP_EVERY == 0 {
                        self.syms.advance_epoch();
                        self.table.mark_symbols(&mut self.syms);
                        self.syms.sweep();
                        self.table.maintain();
                    }
                }
            }
        }
    }

    /// Entries of `resource_prefix` (optionally one namespace) matching `sel`, read
    /// from `tree` (which must be the snapshot the index currently describes), in
    /// ascending key order. `None` when the prefix is not indexed.
    pub(crate) fn select(&self, tree: &Tree, resource_prefix: &[u8], namespace: Option<&str>, sel: &LabelSelector) -> Option<Vec<KvEntry>> {
        let gvk = self.specs.iter().position(|s| s.prefix.as_ref() == resource_prefix)?;
        let spec = &self.specs[gvk];
        let mut rows = Vec::new();
        self.table.select_into(&self.syms, Some(gvk as u16), namespace, sel, &mut rows);
        let mut out = Vec::with_capacity(rows.len());
        let mut key = Vec::new();
        for i in rows {
            let row = &self.table.rows()[i];
            let (Some(ns), Some(name)) = (self.syms.resolve(row.ns), self.syms.resolve(row.name)) else { continue };
            key.clear();
            key.extend_from_slice(&spec.prefix);
            if spec.namespaced {
                key.extend_from_slice(ns.as_bytes());
                key.push(b'/');
            }
            key.extend_from_slice(name.as_bytes());
            if let Some(e) = tree.get(&key) {
                out.push(KvEntry::clone(e));
            } else {
                debug_assert!(false, "index row without a live entry");
            }
        }
        out.sort_unstable_by(|a, b| a.key.cmp(&b.key));
        Some(out)
    }
}
