//! Optional secondary label index over `rk-meta-soa` (ADR-015).
//!
//! The store itself never parses values. When configured with one or more
//! [`IndexSpec`] resource prefixes and a [`LabelExtractor`] supplied by the API
//! layer, every commit under an indexed prefix upserts/removes one 64-byte
//! `HotMetaRow` (interned namespace/name + Bloom-filtered label set) atomically
//! with publishing the new snapshot, so [`crate::MvccCacher::select`] evaluates
//! label selectors over the SoA columns and returns entries from the *same*
//! consistent snapshot revision.

use std::sync::Arc;

use bytes::Bytes;
use rk_meta_soa::{HotMetaTable, LabelSelector, ObjectMeta, SymbolTable};
use rk_store_api::KvEntry;

use crate::btree::Tree;

/// Minimum work between mark/sweep passes. A pass runs when **either**
///
/// * the symbol table grew by `max(SWEEP_EVERY, live symbols after the previous
///   sweep)` — reclaims label-only (relabel) churn on live rows, which never
///   removes a row; or
/// * `max(SWEEP_EVERY, live rows)` rows were removed since the previous sweep —
///   reclaims bulk deletions, which kill symbols without growing the table.
///
/// Both thresholds scale with the live set, so sweeps stay amortized `O(1)` per
/// interned symbol / removed row while dead symbols stay bounded.
pub(crate) const SWEEP_EVERY: usize = 1024;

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
        self(value, out);
    }
}

impl LabelExtractor for Arc<dyn LabelExtractor> {
    fn extract(&self, value: &[u8], out: &mut Vec<(String, String)>) {
        (**self).extract(value, out);
    }
}

/// Shareable configuration for the optional `rk-meta-soa` secondary label index.
#[derive(Clone)]
pub struct SecondaryIndexConfig {
    /// Resource prefixes to index.
    pub specs: Vec<IndexSpec>,
    /// Label extractor applied to values under indexed prefixes.
    pub extractor: Arc<dyn LabelExtractor>,
}

impl SecondaryIndexConfig {
    /// Build a shareable secondary-index configuration.
    pub fn new(specs: Vec<IndexSpec>, extractor: impl LabelExtractor) -> Self {
        Self {
            specs,
            extractor: Arc::new(extractor),
        }
    }
}

impl PartialEq for SecondaryIndexConfig {
    fn eq(&self, other: &Self) -> bool {
        self.specs == other.specs && Arc::ptr_eq(&self.extractor, &other.extractor)
    }
}

impl Eq for SecondaryIndexConfig {}

impl std::fmt::Debug for SecondaryIndexConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecondaryIndexConfig")
            .field("specs", &self.specs)
            .finish_non_exhaustive()
    }
}

/// One indexed resource: keys are `prefix + namespace + "/" + name` when
/// `namespaced`, else `prefix + name`.
///
/// Prefixes must be unique: when the same prefix is configured more than once only
/// the **first** spec is kept (later duplicates are ignored), so mutation routing and
/// [`crate::MvccCacher::select`] always resolve to the same index.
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
        IndexSpec {
            prefix: prefix.into(),
            namespaced: true,
        }
    }

    /// Cluster-scoped resource under `prefix`.
    pub fn cluster(prefix: impl Into<Bytes>) -> Self {
        IndexSpec {
            prefix: prefix.into(),
            namespaced: false,
        }
    }
}

pub(crate) struct SecondaryIndex {
    specs: Vec<IndexSpec>,
    syms: SymbolTable,
    table: HotMetaTable,
    extractor: Box<dyn LabelExtractor>,
    /// Symbol-table size that triggers the next mark/sweep pass.
    sweep_at: usize,
    /// Rows removed since the last mark/sweep pass.
    removals_since_sweep: usize,
}

impl std::fmt::Debug for SecondaryIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecondaryIndex")
            .field("specs", &self.specs)
            .field("rows", &self.table.len())
            .finish()
    }
}

impl SecondaryIndex {
    pub(crate) fn new(specs: Vec<IndexSpec>, extractor: Box<dyn LabelExtractor>) -> Self {
        // Deterministic duplicate handling: first spec per prefix wins.
        let mut unique: Vec<IndexSpec> = Vec::with_capacity(specs.len());
        for spec in specs {
            if !unique.iter().any(|u| u.prefix == spec.prefix) {
                unique.push(spec);
            }
        }
        assert!(
            u16::try_from(unique.len()).is_ok(),
            "too many indexed resources"
        );
        let syms = SymbolTable::new();
        let sweep_at = syms.len() + SWEEP_EVERY;
        SecondaryIndex {
            specs: unique,
            syms,
            table: HotMetaTable::new(),
            extractor,
            sweep_at,
            removals_since_sweep: 0,
        }
    }

    /// Effective (deduplicated) specs, in configuration order.
    #[cfg(test)]
    pub(crate) fn specs(&self) -> &[IndexSpec] {
        &self.specs
    }

    /// `(gvk, namespace, name)` of an indexed key: the longest matching prefix
    /// (prefixes are unique, so the choice is unambiguous).
    fn locate<'k>(&self, key: &'k [u8]) -> Option<(u16, &'k str, &'k str)> {
        let (gvk, spec) = self
            .specs
            .iter()
            .enumerate()
            .filter(|(_, s)| key.starts_with(&s.prefix))
            .max_by_key(|(_, s)| s.prefix.len())?;
        let rest = std::str::from_utf8(key.strip_prefix(spec.prefix.as_ref())?).ok()?;
        let (ns, name) = if spec.namespaced {
            rest.split_once('/')?
        } else {
            ("", rest)
        };
        if name.is_empty() || name.contains('/') {
            return None;
        }
        Some((u16::try_from(gvk).ok()?, ns, name))
    }

    pub(crate) fn rows(&self) -> usize {
        self.table.len()
    }

    /// Live interned symbols (namespaces, names, label keys/values).
    pub(crate) fn symbols(&self) -> usize {
        self.syms.len()
    }

    /// Run the user [`LabelExtractor`] for a pending mutation of `key` into a
    /// caller-owned reusable `out` buffer (which is cleared before extraction).
    /// Returns `true` when `key` is indexed and `cur` is `Some` (so `out` holds the
    /// extracted labels). Pure with respect to the index; must be called *before*
    /// mutating any store state.
    pub(crate) fn prepare_into(
        &self,
        key: &[u8],
        cur: Option<&KvEntry>,
        out: &mut Vec<(String, String)>,
    ) -> bool {
        out.clear();
        let Some(e) = cur else {
            return false;
        };
        if self.locate(key).is_none() {
            return false;
        }
        self.extractor.extract(&e.value, out);
        true
    }

    /// Apply one committed mutation of `key` (`cur = None` for deletes) using a
    /// pre-extracted label slice from [`Self::prepare_into`]. Runs no user code and
    /// allocates no intermediate `Vec`.
    pub(crate) fn apply_slice(
        &mut self,
        key: &[u8],
        cur: Option<&KvEntry>,
        labels: Option<&[(String, String)]>,
    ) {
        let Some((gvk, ns, name)) = self.locate(key) else {
            return;
        };
        match (cur, labels) {
            (Some(e), Some(owned)) => {
                let meta = ObjectMeta {
                    gvk,
                    namespace: ns,
                    name,
                    labels: &[],
                    mod_rev: e.mod_rev.get(),
                    ..Default::default()
                };
                self.table.upsert_with_labels(
                    &mut self.syms,
                    &meta,
                    owned.iter().map(|(k, v)| (k.as_str(), v.as_str())),
                );
            }
            (Some(_), None) => debug_assert!(false, "indexed upsert without prepared labels"),
            (None, _) => {
                if self.table.remove(&self.syms, gvk, ns, name).is_some() {
                    self.removals_since_sweep += 1;
                }
            }
        }
        self.maybe_sweep();
    }

    /// Bulk-restore helper reusing a caller-owned `scratch` buffer across entries.
    pub(crate) fn restore_entry(
        &mut self,
        key: &[u8],
        entry: &KvEntry,
        scratch: &mut Vec<(String, String)>,
    ) {
        let Some((gvk, ns, name)) = self.locate(key) else {
            return;
        };
        scratch.clear();
        self.extractor.extract(&entry.value, scratch);
        let meta = ObjectMeta {
            gvk,
            namespace: ns,
            name,
            labels: &[],
            mod_rev: entry.mod_rev.get(),
            ..Default::default()
        };
        self.table.upsert_with_labels(
            &mut self.syms,
            &meta,
            scratch.iter().map(|(k, v)| (k.as_str(), v.as_str())),
        );
        self.maybe_sweep();
    }

    /// Epoch mark/sweep of dead symbols (see [`SWEEP_EVERY`]): triggered by
    /// symbol-table growth (relabel churn) *and* by row removals (bulk deletes,
    /// which free symbols without growing the table).
    fn maybe_sweep(&mut self) {
        let grown = self.syms.len() >= self.sweep_at;
        let removed = self.removals_since_sweep >= SWEEP_EVERY.max(self.table.len());
        if !grown && !removed {
            return;
        }
        self.syms.advance_epoch();
        self.table.mark_symbols(&mut self.syms);
        self.syms.sweep();
        self.table.maintain();
        let live = self.syms.len();
        self.sweep_at = live + live.max(SWEEP_EVERY);
        self.removals_since_sweep = 0;
    }

    /// Entries of `resource_prefix` (optionally one namespace) matching `sel`, read
    /// from `tree` (which must be the snapshot the index currently describes), in
    /// ascending key order. `None` when the prefix is not indexed.
    pub(crate) fn select(
        &self,
        tree: &Tree,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> Option<Vec<KvEntry>> {
        let (gvk, spec) = self
            .specs
            .iter()
            .enumerate()
            .find(|(_, s)| s.prefix.as_ref() == resource_prefix)?;
        let mut rows = Vec::new();
        self.table.select_into(
            &self.syms,
            u16::try_from(gvk).ok(),
            namespace,
            sel,
            &mut rows,
        );
        let mut out = Vec::with_capacity(rows.len());
        let mut key = Vec::new();
        let all_rows = self.table.rows();
        for i in rows {
            let Some(row) = all_rows.get(i) else {
                continue;
            };
            let (Some(ns), Some(name)) = (self.syms.resolve(row.ns), self.syms.resolve(row.name))
            else {
                continue;
            };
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
