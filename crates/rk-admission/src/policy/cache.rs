//! Bounded cache of compiled admission policies.
//!
//! Entries are keyed by policy name and validated against a fingerprint of
//! the source object (`metadata.uid`, `metadata.resourceVersion` and
//! `metadata.generation`, plus a digest of the spec when the object carries
//! no `resourceVersion`): a changed — or deleted and re-created — policy
//! recompiles, an unchanged one reuses its `Arc`. The cache
//! never grows past its capacity (least-recently-used eviction), and
//! entries of policies that disappeared are dropped by
//! [`PolicyCache::retain`].

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use rk_api_meta::ObjectMeta;

/// Default capacity of a [`PolicyCache`].
pub const DEFAULT_POLICY_CACHE_CAPACITY: usize = 1024;

/// Compile-cache fingerprint of an object: `uid/resourceVersion/generation`,
/// with a digest of `spec` appended when `resourceVersion` is unset.
#[must_use]
pub fn fingerprint(meta: &ObjectMeta, spec: &impl core::fmt::Debug) -> String {
    let base = format!("{}/{}/{}", meta.uid, meta.resource_version, meta.generation);
    if meta.resource_version.is_empty() {
        let mut h = DefaultHasher::new();
        format!("{spec:?}").hash(&mut h);
        format!("{base}/spec:{:016x}", h.finish())
    } else {
        base
    }
}

#[derive(Debug)]
struct Entry<T> {
    fingerprint: String,
    value: Arc<T>,
    last_used: u64,
}

/// A bounded, fingerprint-validated, LRU compile cache.
#[derive(Debug)]
pub struct PolicyCache<T> {
    entries: HashMap<String, Entry<T>>,
    capacity: usize,
    tick: u64,
    compiles: u64,
}

impl<T> Default for PolicyCache<T> {
    fn default() -> Self {
        Self::new(DEFAULT_POLICY_CACHE_CAPACITY)
    }
}

impl<T> PolicyCache<T> {
    /// An empty cache holding at most `capacity` (`>= 1`) entries.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: HashMap::new(),
            capacity: capacity.max(1),
            tick: 0,
            compiles: 0,
        }
    }

    /// The cached value for `name` when its fingerprint still matches,
    /// otherwise `compile()`'s result (cached, evicting the least recently
    /// used entry when full).
    pub fn get_or_compile(
        &mut self,
        name: &str,
        fingerprint: &str,
        compile: impl FnOnce() -> T,
    ) -> Arc<T> {
        self.tick += 1;
        let tick = self.tick;
        if let Some(e) = self.entries.get_mut(name) {
            if e.fingerprint == fingerprint {
                e.last_used = tick;
                return Arc::clone(&e.value);
            }
        }
        let value = Arc::new(compile());
        self.compiles += 1;
        if !self.entries.contains_key(name) && self.entries.len() >= self.capacity {
            let lru = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone());
            if let Some(k) = lru {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            name.to_owned(),
            Entry {
                fingerprint: fingerprint.to_owned(),
                value: Arc::clone(&value),
                last_used: tick,
            },
        );
        value
    }

    /// Drops every entry whose name `keep` rejects.
    pub fn retain(&mut self, mut keep: impl FnMut(&str) -> bool) {
        self.entries.retain(|k, _| keep(k));
    }

    /// Number of cached entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Total compilations performed (cache misses).
    #[must_use]
    pub const fn compiles(&self) -> u64 {
        self.compiles
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalidation_and_bounded_lru() {
        let mut c: PolicyCache<u32> = PolicyCache::new(2);
        let a1 = c.get_or_compile("a", "rv1", || 1);
        let a1b = c.get_or_compile("a", "rv1", || 99);
        assert!(Arc::ptr_eq(&a1, &a1b));
        assert_eq!(*c.get_or_compile("a", "rv2", || 2), 2);
        let _b = c.get_or_compile("b", "rv1", || 3);
        let _a = c.get_or_compile("a", "rv2", || 0);
        let _c = c.get_or_compile("c", "rv1", || 4);
        assert_eq!(c.len(), 2);
        // `b` was least recently used and got evicted.
        assert_eq!(*c.get_or_compile("b", "rv1", || 5), 5);
        assert_eq!(c.compiles(), 5);
        c.retain(|k| k == "b");
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn fingerprints() {
        let mut m = ObjectMeta::default();
        let f1 = fingerprint(&m, &"spec-a");
        assert_ne!(f1, fingerprint(&m, &"spec-b"));
        m.uid = "u".to_owned();
        m.resource_version = "7".to_owned();
        assert_eq!(fingerprint(&m, &"spec-a"), "u/7/0");
        // A re-created policy (new uid) or a generation bump recompiles.
        let mut other = m.clone();
        other.uid = "u2".to_owned();
        assert_ne!(fingerprint(&other, &"spec-a"), fingerprint(&m, &"spec-a"));
        let mut bumped = m.clone();
        bumped.generation = 2;
        assert_ne!(fingerprint(&bumped, &"spec-a"), fingerprint(&m, &"spec-a"));
    }
}
