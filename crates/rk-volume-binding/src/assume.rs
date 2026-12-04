//! Scheduler `AssumeCache` (`pkg/scheduler/util/assumecache`): the latest
//! informer object per key plus an optional *assumed* version written by
//! Reserve. Informer updates replace the assumed version only once they are
//! strictly newer (so a resync of the base version never drops an in-flight
//! assumption); `restore` reverts to the informer version.
//!
//! Every assumption is **owned** by one scheduling attempt
//! ([`AssumeOwner`]: pod UID + bind generation). A second attempt can never
//! overwrite an entry another attempt assumed (not even with an equal
//! `resourceVersion`), and `restore` only drops an assumption owned by the
//! caller, so an Unreserve of one cycle never discards another cycle's
//! reservation.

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

/// The scheduling attempt that owns an assumed version: the pod UID plus
/// the scheduler's bind generation (`attempt`) of that cycle.
#[derive(Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct AssumeOwner {
    /// Pod `metadata.uid`.
    pub pod_uid: String,
    /// Scheduling generation (bind attempt) of the reserving cycle.
    pub generation: u64,
}

impl AssumeOwner {
    /// Owner `(pod_uid, generation)`.
    #[must_use]
    pub fn new(pod_uid: impl Into<String>, generation: u64) -> Self {
        Self {
            pod_uid: pod_uid.into(),
            generation,
        }
    }
}

impl core::fmt::Display for AssumeOwner {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "pod {} (generation {})", self.pod_uid, self.generation)
    }
}

#[derive(Debug)]
struct Entry<T> {
    api: Arc<T>,
    latest: Arc<T>,
    /// Owner of `latest` while it is an assumed version.
    owner: Option<AssumeOwner>,
}

impl<T> Entry<T> {
    fn assumed(&self) -> bool {
        !Arc::ptr_eq(&self.api, &self.latest)
    }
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
            let same_uid = e.latest.meta().uid == obj.meta().uid;
            let new_rv = rv_of(obj.meta());
            if same_uid && e.assumed() && new_rv <= rv_of(e.latest.meta()) {
                // Keep the assumed object, but track the API copy.
                if new_rv >= rv_of(e.api.meta()) {
                    e.api = obj;
                }
                return;
            }
            if same_uid && !e.assumed() && new_rv < rv_of(e.api.meta()) {
                // Stale replay of an unassumed entry.
                return;
            }
            // Strictly newer (or another incarnation): supersedes any
            // assumption.
            e.api = Arc::clone(&obj);
            e.latest = obj;
            e.owner = None;
            return;
        }
        self.map.insert(
            key.to_owned(),
            Entry {
                api: Arc::clone(&obj),
                latest: obj,
                owner: None,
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
        self.map.get(key).is_some_and(Entry::assumed)
    }

    /// Owner of `key`'s assumed version (`None` when not assumed).
    #[must_use]
    pub fn owner(&self, key: &str) -> Option<&AssumeOwner> {
        self.map
            .get(key)
            .filter(|e| e.assumed())
            .and_then(|e| e.owner.as_ref())
    }

    /// Records `obj` as the assumed version of `key`, owned by `owner`.
    ///
    /// # Errors
    ///
    /// Unknown key, `obj` older than the stored version, or `key` already
    /// assumed by **another** owner (a conflicting reservation — rejected
    /// even when the `resourceVersion`s are equal, never silently
    /// overwritten).
    pub fn assume(&mut self, key: &str, obj: T, owner: &AssumeOwner) -> Result<(), AssumeError> {
        let Some(e) = self.map.get_mut(key) else {
            return Err(assume_err(format!("{key} not found in assume cache")));
        };
        if e.assumed() && e.owner.as_ref() != Some(owner) {
            let held = e
                .owner
                .as_ref()
                .map_or_else(|| "an unknown owner".to_owned(), ToString::to_string);
            return Err(assume_err(format!(
                "{key} is already assumed by {held}; refusing reservation for {owner}"
            )));
        }
        if rv_of(obj.meta()) < rv_of(e.latest.meta()) {
            return Err(assume_err(format!(
                "{key} is out of sync (stored: {}, assume: {})",
                e.latest.meta().resource_version,
                obj.meta().resource_version
            )));
        }
        e.latest = Arc::new(obj);
        e.owner = Some(owner.clone());
        Ok(())
    }

    /// Drops the assumed version of `key` (back to the informer object) —
    /// only when `owner` owns it. Returns `true` when an assumption was
    /// dropped.
    pub fn restore(&mut self, key: &str, owner: &AssumeOwner) -> bool {
        let Some(e) = self.map.get_mut(key) else {
            return false;
        };
        if !e.assumed() || e.owner.as_ref() != Some(owner) {
            return false;
        }
        e.latest = Arc::clone(&e.api);
        e.owner = None;
        true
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
