//! Scheduler `AssumeCache` (`pkg/scheduler/util/assumecache`): the latest
//! informer object per key plus an optional *assumed* version written by
//! Reserve. Informer updates replace the assumed version only once they are
//! strictly newer (so a resync of the base version never drops an in-flight
//! assumption); `restore` reverts to the informer version.

use std::collections::HashMap;
use std::sync::Arc;

use rk_api_meta::ObjectMeta;

/// Objects with metadata.
pub trait HasMeta {
    /// Borrows `metadata`.
    fn meta(&self) -> &ObjectMeta;
}

impl HasMeta for rk_api_core::PersistentVolume {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

impl HasMeta for rk_api_core::PersistentVolumeClaim {
    fn meta(&self) -> &ObjectMeta {
        &self.metadata
    }
}

/// Numeric `resourceVersion` (`0` when empty or opaque).
#[must_use]
pub fn rv_of(meta: &ObjectMeta) -> u64 {
    meta.resource_version.parse().unwrap_or(0)
}

#[derive(Debug)]
struct Entry<T> {
    api: Arc<T>,
    latest: Arc<T>,
}

/// Assume cache keyed by `name` (cluster-scoped) or `namespace/name`.
#[derive(Debug)]
pub struct AssumeCache<T> {
    map: HashMap<String, Entry<T>>,
}

impl<T> Default for AssumeCache<T> {
    fn default() -> Self {
        Self {
            map: HashMap::new(),
        }
    }
}

/// Assume rejected: the object is unknown or the assumed version is older
/// than the cached one.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AssumeError(pub String);

impl core::fmt::Display for AssumeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AssumeError {}

impl<T: HasMeta> AssumeCache<T> {
    /// Informer add / update: stored unless not newer than the current
    /// (possibly assumed) version.
    pub fn upsert(&mut self, key: &str, obj: Arc<T>) {
        if let Some(e) = self.map.get_mut(key) {
            if rv_of(obj.meta()) <= rv_of(e.latest.meta()) && e.latest.meta().uid == obj.meta().uid
            {
                // Keep the newer-or-assumed object, but track the API copy.
                if rv_of(obj.meta()) >= rv_of(e.api.meta()) {
                    e.api = obj;
                }
                return;
            }
            e.api = Arc::clone(&obj);
            e.latest = obj;
            return;
        }
        self.map.insert(
            key.to_owned(),
            Entry {
                api: Arc::clone(&obj),
                latest: obj,
            },
        );
    }

    /// Informer delete.
    pub fn remove(&mut self, key: &str) {
        self.map.remove(key);
    }

    /// Latest (assumed or informer) object.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Arc<T>> {
        self.map.get(key).map(|e| &e.latest)
    }

    /// Informer object, ignoring any assumption.
    #[must_use]
    pub fn get_api(&self, key: &str) -> Option<&Arc<T>> {
        self.map.get(key).map(|e| &e.api)
    }

    /// `true` while `key` carries an assumed version.
    #[must_use]
    pub fn is_assumed(&self, key: &str) -> bool {
        self.map
            .get(key)
            .is_some_and(|e| !Arc::ptr_eq(&e.api, &e.latest))
    }

    /// Records `obj` as the assumed version of `key`.
    ///
    /// # Errors
    ///
    /// Unknown key, or `obj` older than the stored version.
    pub fn assume(&mut self, key: &str, obj: T) -> Result<(), AssumeError> {
        let Some(e) = self.map.get_mut(key) else {
            return Err(assume_err(format!("{key} not found in assume cache")));
        };
        if rv_of(obj.meta()) < rv_of(e.latest.meta()) {
            return Err(assume_err(format!(
                "{key} is out of sync (stored: {}, assume: {})",
                e.latest.meta().resource_version,
                obj.meta().resource_version
            )));
        }
        e.latest = Arc::new(obj);
        Ok(())
    }

    /// Drops the assumed version of `key` (back to the informer object).
    pub fn restore(&mut self, key: &str) {
        if let Some(e) = self.map.get_mut(key) {
            e.latest = Arc::clone(&e.api);
        }
    }

    /// Every latest object.
    pub fn values(&self) -> impl Iterator<Item = &Arc<T>> + '_ {
        self.map.values().map(|e| &e.latest)
    }

    /// Number of keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// `true` when empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cold]
#[inline(never)]
fn assume_err(msg: String) -> AssumeError {
    AssumeError(msg)
}
