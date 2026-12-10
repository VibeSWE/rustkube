//! `metadata.ownerReferences[].uid` translation from source UIDs to the UIDs
//! of the corresponding mirrored target owners (P1-5).
//!
//! * Every mirrored target object carries
//!   [`SOURCE_UID_ANNOTATION`](crate::normalize::SOURCE_UID_ANNOTATION), so
//!   the source-UID -> target-UID mapping is cached in memory as objects are
//!   mirrored AND can always be rebuilt from target reads (restarts, owners
//!   mirrored by another watcher) — a target owner is only accepted when its
//!   annotation names exactly the referenced source UID.
//! * References whose owner kind is not mirrored at all (excluded / not
//!   served) are dropped: no target object can ever satisfy them, and a
//!   dangling UID would invite target garbage collection of the dependent.
//! * References to a mirrored owner that is not (yet) on target are omitted
//!   and the dependent is indexed under the owner's source UID; once the
//!   owner's target UID becomes known (or changes because the owner was
//!   recreated on target) every indexed dependent is queued for repair, so
//!   no dangling source UID is ever written or persists.
//! * **Atomic registration (R2 P1-5):** mapping updates and dependent
//!   registration happen under ONE lock. [`OwnerTracker::record_dependent`]
//!   rechecks, under that lock, whether any owner mapping changed since the
//!   dependent's references were translated; if so the dependent queues
//!   ITSELF for repair. Either the owner publishes its mapping first (the
//!   dependent sees it on registration) or the dependent registers first (the
//!   owner sees it when publishing) — no interleaving drops a reference.
//! * Repairs are only *queued* here ([`OwnerTracker::take_repairs`]); the
//!   engine routes each one to the dependent collection's single writer
//!   (R2 P1-6), never writing from the owner's task.
//! * **Epoch-guarded target lookups (R3 P1-7):** every owner key (source
//!   uid) carries a monotonic `epoch`, bumped whenever its mapping is
//!   updated or removed. [`resolve_from_target`] captures the epoch BEFORE
//!   issuing its target `GET` and only caches the looked-up uid if the epoch
//!   is unchanged when the `GET` returns, so a delayed lookup can never
//!   overwrite a newer mapping (or resurrect a removed one). Removal also
//!   queues every indexed dependent and makes any concurrent registration
//!   that wrote the removed mapping stale.
//! * **Removal always invalidates in-flight lookups (R5 P1-6):**
//!   [`OwnerTracker::forget_target_uid`] takes the removed object's source
//!   uid and bumps that key's epoch EVEN WHEN no mapping is cached, so a
//!   first-time lookup that read the owner right before its teardown can
//!   never publish the dead target uid into an empty cache.
//! * **Per-collection eviction (R5 P1-7):** every mapping (and in-flight
//!   lookup) is indexed by its owner's `(group, resource)`;
//!   [`OwnerTracker::forget_collection`] evicts ALL of them when a CRD
//!   incarnation is confirmed removed — including instances that target
//!   finalization deleted before any drain `LIST` could observe them.

use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use rk_client_api::{GroupVersionResource, ObjectRef};
use rk_informer::ObjectKey;
use serde_json::Value;

use crate::discovery::{DiscoveredResource, GroupResource, group_resource};
use crate::error::MirrorError;
use crate::normalize::{object_uid, source_uid_annotation};
use crate::target::TargetClient;

/// `(group, kind)` key of an owner reference.
pub type GroupKind = (String, String);

/// Identity of an indexed dependent object.
pub type DependentKey = (GroupVersionResource, ObjectKey);

/// One owner reference as used while translating a dependent: the owner's
/// SOURCE uid and the TARGET uid written into the dependent (`None` when the
/// owner was not yet resolvable and the reference was omitted).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OwnerUse {
    /// Owner source `metadata.uid`.
    pub source_uid: String,
    /// Target owner uid written into the dependent (`None` = omitted).
    pub target_uid: Option<String>,
}

/// Per-owner-key lookup epoch (R3 P1-7). Present only while a target
/// lookup for the key is in flight, so the map stays bounded; a fresh entry
/// always starts from the global monotonic counter, so a captured epoch can
/// never be confused with a later one.
#[derive(Clone, Debug)]
struct KeyEpoch {
    epoch: u64,
    inflight: usize,
    /// Owner collection of the in-flight lookup (R5 P1-7).
    collection: Option<GroupResource>,
}

#[derive(Default)]
struct OwnerState {
    uid_map: BTreeMap<String, String>,
    /// Owner collection of every cached mapping (R5 P1-7).
    collection_of: BTreeMap<String, GroupResource>,
    /// Reverse index: cached owner source uids per `(group, resource)`.
    by_collection: BTreeMap<GroupResource, BTreeSet<String>>,
    /// Global monotonic epoch counter (never reused).
    next_epoch: u64,
    /// Epochs of owner keys with in-flight target lookups.
    epochs: BTreeMap<String, KeyEpoch>,
    kinds: BTreeMap<GroupKind, DiscoveredResource>,
    by_owner: BTreeMap<String, BTreeSet<DependentKey>>,
    by_dep: BTreeMap<DependentKey, (DiscoveredResource, Vec<String>)>,
    /// Dependents whose written owner references are stale (queued repairs).
    repairs: BTreeMap<DependentKey, DiscoveredResource>,
}

impl OwnerState {
    fn fresh_epoch(&mut self) -> u64 {
        self.next_epoch = self.next_epoch.wrapping_add(1);
        self.next_epoch
    }

    /// Invalidates every in-flight target lookup of `source_uid`.
    fn bump_epoch(&mut self, source_uid: &str) {
        let fresh = self.fresh_epoch();
        if let Some(entry) = self.epochs.get_mut(source_uid) {
            entry.epoch = fresh;
        }
    }

    /// Removes the cached mapping of `source_uid` (and its collection
    /// index entry); `true` when one existed.
    fn remove_mapping(&mut self, source_uid: &str) -> bool {
        if let Some(gr) = self.collection_of.remove(source_uid) {
            let now_empty = self.by_collection.get_mut(&gr).is_some_and(|set| {
                set.remove(source_uid);
                set.is_empty()
            });
            if now_empty {
                self.by_collection.remove(&gr);
            }
        }
        self.uid_map.remove(source_uid).is_some()
    }

    /// Records the owner collection of a cached mapping.
    fn index_collection(&mut self, source_uid: &str, collection: Option<&GroupResource>) {
        let Some(gr) = collection else {
            return;
        };
        if self.collection_of.get(source_uid) == Some(gr) {
            return;
        }
        if let Some(prev) = self.collection_of.remove(source_uid) {
            if let Some(set) = self.by_collection.get_mut(&prev) {
                set.remove(source_uid);
                if set.is_empty() {
                    self.by_collection.remove(&prev);
                }
            }
        }
        self.collection_of.insert(source_uid.to_owned(), gr.clone());
        self.by_collection
            .entry(gr.clone())
            .or_default()
            .insert(source_uid.to_owned());
    }

    /// Queues every indexed dependent of `source_uid` for repair.
    fn queue_dependents_of(&mut self, source_uid: &str) {
        let Some(deps) = self.by_owner.get(source_uid) else {
            return;
        };
        for dep in deps {
            if let Some((res, _)) = self.by_dep.get(dep) {
                self.repairs.insert(dep.clone(), res.clone());
            }
        }
    }
}

/// Shared source-UID -> target-UID map plus owner -> dependents index.
#[derive(Default)]
pub struct OwnerTracker {
    inner: Mutex<OwnerState>,
}

impl core::fmt::Debug for OwnerTracker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OwnerTracker")
    }
}

/// Splits an `apiVersion` into its group (`""` for core).
#[must_use]
pub fn api_version_group(api_version: &str) -> &str {
    match api_version.split_once('/') {
        Some((group, _version)) => group,
        None => "",
    }
}

/// `(group, kind)` of one owner reference JSON object.
#[must_use]
pub fn owner_ref_group_kind(owner_ref: &Value) -> Option<GroupKind> {
    let api_version = owner_ref.get("apiVersion").and_then(Value::as_str)?;
    let kind = owner_ref.get("kind").and_then(Value::as_str)?;
    Some((api_version_group(api_version).to_owned(), kind.to_owned()))
}

impl OwnerTracker {
    /// Creates an empty tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> std::sync::MutexGuard<'_, OwnerState> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the mirrored `(group, kind)` -> resource index.
    pub fn set_kinds(&self, kinds: BTreeMap<GroupKind, DiscoveredResource>) {
        self.state().kinds = kinds;
    }

    /// Adds one mirrored kind (dynamic CRD).
    pub fn add_kind(&self, res: &DiscoveredResource) {
        if res.kind.is_empty() {
            return;
        }
        let key = (res.gvr.group.clone(), res.kind.clone());
        self.state().kinds.insert(key, res.clone());
    }

    /// Removes one mirrored kind (CRD deleted), but only while `(group, kind)`
    /// is still served by `res`'s own plural: another live CRD may have
    /// taken over the same kind under a different plural (R15 P1), and its
    /// registration must survive the removal of the old collection.
    pub fn remove_kind(&self, res: &DiscoveredResource) {
        let key = (res.gvr.group.clone(), res.kind.clone());
        let mut state = self.state();
        if state
            .kinds
            .get(&key)
            .is_some_and(|cur| cur.gvr.resource == res.gvr.resource)
        {
            state.kinds.remove(&key);
        }
    }

    /// Removes any mirrored kind served by `(group, resource)` `gr` (R9 P1-3).
    pub fn remove_collection_kind(&self, gr: &GroupResource) {
        self.state()
            .kinds
            .retain(|_, res| res.gvr.group != gr.0 || res.gvr.resource != gr.1);
    }

    /// Resource serving `(group, kind)`, if mirrored.
    #[must_use]
    pub fn lookup_kind(&self, group: &str, kind: &str) -> Option<DiscoveredResource> {
        self.state()
            .kinds
            .get(&(group.to_owned(), kind.to_owned()))
            .cloned()
    }

    /// Cached target UID for a source UID.
    #[must_use]
    pub fn target_uid_of(&self, source_uid: &str) -> Option<String> {
        self.state().uid_map.get(source_uid).cloned()
    }

    /// Records `source_uid -> target_uid`; returns `true` when the mapping is
    /// new or CHANGED (owner created or recreated on target). A change queues
    /// every indexed dependent of the owner for repair in the SAME critical
    /// section (see [`Self::take_repairs`]).
    pub fn record_mapping(&self, source_uid: &str, target_uid: &str) -> bool {
        if source_uid.is_empty() || target_uid.is_empty() {
            return false;
        }
        let mut st = self.state();
        publish_mapping(&mut st, source_uid, target_uid, None)
    }

    /// [`Self::record_mapping`] for an owner served by `res`, indexed by
    /// its `(group, resource)` so [`Self::forget_collection`] can evict it
    /// (R5 P1-7).
    pub fn record_mapping_in(
        &self,
        res: &DiscoveredResource,
        source_uid: &str,
        target_uid: &str,
    ) -> bool {
        if source_uid.is_empty() || target_uid.is_empty() {
            return false;
        }
        let gr = group_resource(res);
        let mut st = self.state();
        publish_mapping(&mut st, source_uid, target_uid, Some(&gr))
    }

    /// Forgets the mapping for a removed source object (R3 P1-7): bumps the
    /// key's epoch (invalidating any in-flight [`resolve_from_target`]) and
    /// queues every indexed dependent for repair; a concurrent registration
    /// that wrote the removed mapping is reported stale by
    /// [`Self::record_dependent`].
    pub fn forget_mapping(&self, source_uid: &str) {
        if source_uid.is_empty() {
            return;
        }
        let mut st = self.state();
        st.bump_epoch(source_uid);
        if st.remove_mapping(source_uid) {
            st.queue_dependents_of(source_uid);
        }
    }

    /// Forgets every mapping whose TARGET uid is `target_uid` (a target
    /// object confirmed removed, e.g. by a CRD teardown — R4 P1-6): each
    /// affected source key's epoch is bumped (invalidating in-flight
    /// lookups) and its indexed dependents are queued for repair, so no
    /// dependent keeps (or is ever re-written with) the dead target uid.
    ///
    /// `source_uid` is the removed object's
    /// [`SOURCE_UID_ANNOTATION`](crate::normalize::SOURCE_UID_ANNOTATION)
    /// (R5 P1-6): its epoch is bumped EVEN WHEN no mapping is cached, so a
    /// first-time [`resolve_from_target`] that read the owner just before
    /// the teardown can never publish the dead uid into an empty cache.
    pub fn forget_target_uid(&self, target_uid: &str, source_uid: Option<&str>) {
        let mut st = self.state();
        if let Some(src) = source_uid.filter(|s| !s.is_empty()) {
            st.bump_epoch(src);
        }
        if target_uid.is_empty() {
            return;
        }
        let stale: Vec<String> = st
            .uid_map
            .iter()
            .filter(|(_src, tgt)| tgt.as_str() == target_uid)
            .map(|(src, _tgt)| src.clone())
            .collect();
        for src in stale {
            st.bump_epoch(&src);
            let _removed = st.remove_mapping(&src);
            st.queue_dependents_of(&src);
        }
    }

    /// Evicts EVERY cached owner mapping (and invalidates every in-flight
    /// lookup) of the `(group, resource)` collection `gr`, queues their
    /// dependents for repair, and unlinks every dependent registration of
    /// that collection — used once a CRD incarnation is confirmed removed
    /// from target, so instances that target finalization deleted before
    /// any drain `LIST` saw them are evicted too (R5 P1-7).
    pub fn forget_collection(&self, gr: &GroupResource) {
        let mut st = self.state();
        let fresh = st.fresh_epoch();
        for entry in st.epochs.values_mut() {
            if entry.collection.as_ref() == Some(gr) {
                entry.epoch = fresh;
            }
        }
        let owners: Vec<String> = st
            .by_collection
            .get(gr)
            .map(|set| set.iter().cloned().collect())
            .unwrap_or_default();
        for src in owners {
            st.bump_epoch(&src);
            let _removed = st.remove_mapping(&src);
            st.queue_dependents_of(&src);
        }
        let deps: Vec<DependentKey> = st
            .by_dep
            .keys()
            .filter(|(gvr, _key)| gvr.group == gr.0 && gvr.resource == gr.1)
            .cloned()
            .collect();
        for dep in deps {
            st.repairs.remove(&dep);
            unlink_dependent(&mut st, &dep);
        }
    }

    /// Number of cached mappings indexed under `gr` (diagnostics/tests).
    #[must_use]
    pub fn collection_mapping_count(&self, gr: &GroupResource) -> usize {
        self.state().by_collection.get(gr).map_or(0, BTreeSet::len)
    }

    /// Starts an epoch-guarded target lookup of owner `source_uid`: the
    /// key's current epoch is captured BEFORE the lookup's `GET` is issued.
    fn begin_lookup(&self, source_uid: &str, collection: Option<GroupResource>) -> OwnerLookup<'_> {
        let mut st = self.state();
        let epoch = match st.epochs.get_mut(source_uid) {
            Some(entry) => {
                entry.inflight = entry.inflight.saturating_add(1);
                if entry.collection.is_none() {
                    entry.collection.clone_from(&collection);
                }
                entry.epoch
            }
            None => {
                let epoch = st.fresh_epoch();
                st.epochs.insert(
                    source_uid.to_owned(),
                    KeyEpoch {
                        epoch,
                        inflight: 1,
                        collection: collection.clone(),
                    },
                );
                epoch
            }
        };
        OwnerLookup {
            tracker: self,
            source_uid: source_uid.to_owned(),
            collection,
            epoch,
            finished: false,
        }
    }

    /// Current epoch of `source_uid` while a lookup is in flight (tests).
    #[cfg(test)]
    fn lookup_epoch(&self, source_uid: &str) -> Option<u64> {
        self.state().epochs.get(source_uid).map(|e| e.epoch)
    }

    /// Indexes `dep` (served by `res`) as a dependent of every owner in
    /// `owners` (replacing any earlier index entry) and — atomically, under
    /// the same lock — rechecks every owner mapping against the target uid
    /// that was actually written. When an owner mapping appeared or changed
    /// after translation, the dependent is queued for repair and `true` is
    /// returned.
    pub fn record_dependent(
        &self,
        res: &DiscoveredResource,
        key: &ObjectKey,
        owners: Vec<OwnerUse>,
    ) -> bool {
        let dep: DependentKey = (res.gvr.clone(), key.clone());
        let mut st = self.state();
        unlink_dependent(&mut st, &dep);
        if owners.is_empty() {
            return false;
        }
        // Stale when the mapping appeared, changed, OR was removed (R3
        // P1-7) after the dependent's references were translated.
        let stale = owners
            .iter()
            .any(|o| st.uid_map.get(&o.source_uid).map(String::as_str) != o.target_uid.as_deref());
        let mut owner_uids = Vec::with_capacity(owners.len());
        for owner in owners {
            st.by_owner
                .entry(owner.source_uid.clone())
                .or_default()
                .insert(dep.clone());
            owner_uids.push(owner.source_uid);
        }
        if stale {
            st.repairs.insert(dep.clone(), res.clone());
        }
        st.by_dep.insert(dep, (res.clone(), owner_uids));
        stale
    }

    /// Removes a deleted dependent from the index (and any queued repair).
    pub fn forget_dependent(&self, gvr: &GroupVersionResource, key: &ObjectKey) {
        let dep: DependentKey = (gvr.clone(), key.clone());
        let mut st = self.state();
        st.repairs.remove(&dep);
        unlink_dependent(&mut st, &dep);
    }

    /// Drains every queued owner-triggered repair as `(resource, key)`.
    #[must_use]
    pub fn take_repairs(&self) -> Vec<(DiscoveredResource, ObjectKey)> {
        let repairs = core::mem::take(&mut self.state().repairs);
        repairs
            .into_iter()
            .map(|((_gvr, key), res)| (res, key))
            .collect()
    }

    /// Number of queued (not yet routed) repairs (diagnostics/tests).
    #[must_use]
    pub fn queued_repairs(&self) -> usize {
        self.state().repairs.len()
    }

    /// Indexed dependents of the owner with `source_uid`.
    #[must_use]
    pub fn dependents_of(&self, source_uid: &str) -> Vec<(DiscoveredResource, ObjectKey)> {
        let st = self.state();
        let Some(deps) = st.by_owner.get(source_uid) else {
            return Vec::new();
        };
        deps.iter()
            .filter_map(|dep| {
                st.by_dep
                    .get(dep)
                    .map(|(res, _)| (res.clone(), dep.1.clone()))
            })
            .collect()
    }

    /// Number of cached source -> target UID mappings (diagnostics/tests).
    #[must_use]
    pub fn mapping_count(&self) -> usize {
        self.state().uid_map.len()
    }
}

/// Publishes `source_uid -> target_uid` under the tracker lock; a new or
/// changed mapping bumps the key's epoch and queues its dependents.
fn publish_mapping(
    st: &mut OwnerState,
    source_uid: &str,
    target_uid: &str,
    collection: Option<&GroupResource>,
) -> bool {
    st.index_collection(source_uid, collection);
    let prev = st
        .uid_map
        .insert(source_uid.to_owned(), target_uid.to_owned());
    let changed = prev.as_deref() != Some(target_uid);
    if changed {
        st.bump_epoch(source_uid);
        st.queue_dependents_of(source_uid);
    }
    changed
}

/// An in-flight, epoch-guarded owner lookup (R3 P1-7). Dropping it without
/// [`OwnerLookup::finish`] (error / cancellation) caches nothing.
struct OwnerLookup<'a> {
    tracker: &'a OwnerTracker,
    source_uid: String,
    collection: Option<GroupResource>,
    epoch: u64,
    finished: bool,
}

impl OwnerLookup<'_> {
    /// Completes the lookup with the target uid it observed. The uid is
    /// cached ONLY if the key's epoch is unchanged since the lookup began;
    /// otherwise the (newer) current mapping — or `None` after a removal —
    /// is returned and nothing is cached.
    fn finish(mut self, observed: Option<String>) -> Option<String> {
        self.finished = true;
        let mut st = self.tracker.state();
        let unchanged = release_lookup(&mut st, &self.source_uid, self.epoch);
        match observed {
            Some(uid) if unchanged => {
                let _changed =
                    publish_mapping(&mut st, &self.source_uid, &uid, self.collection.as_ref());
                Some(uid)
            }
            _ if unchanged => None,
            _ => st.uid_map.get(&self.source_uid).cloned(),
        }
    }
}

impl Drop for OwnerLookup<'_> {
    fn drop(&mut self) {
        if !self.finished {
            let mut st = self.tracker.state();
            let _unchanged = release_lookup(&mut st, &self.source_uid, self.epoch);
        }
    }
}

/// Releases one in-flight lookup of `source_uid`; returns `true` when the
/// key's epoch still equals `epoch`.
fn release_lookup(st: &mut OwnerState, source_uid: &str, epoch: u64) -> bool {
    let Some(entry) = st.epochs.get_mut(source_uid) else {
        return false;
    };
    let unchanged = entry.epoch == epoch;
    entry.inflight = entry.inflight.saturating_sub(1);
    if entry.inflight == 0 {
        st.epochs.remove(source_uid);
    }
    unchanged
}

fn unlink_dependent(st: &mut OwnerState, dep: &DependentKey) {
    if let Some((_res, owners)) = st.by_dep.remove(dep) {
        for owner in owners {
            let now_empty = st.by_owner.get_mut(&owner).is_some_and(|set| {
                set.remove(dep);
                set.is_empty()
            });
            if now_empty {
                st.by_owner.remove(&owner);
            }
        }
    }
}

/// Rewrites `desired.metadata.ownerReferences[].uid` (a copy of a SOURCE
/// object) to the UIDs of the corresponding target owners.
///
/// Returns every reference to a MIRRORED owner kind (resolved or not) with
/// the target uid written, for atomic dependent indexing. Unresolved
/// references are omitted from `desired` (see module docs).
pub async fn translate_owner_refs(
    tracker: &OwnerTracker,
    target: &TargetClient,
    desired: &mut Value,
    dependent_namespace: Option<&str>,
) -> Result<Vec<OwnerUse>, MirrorError> {
    let Some(refs) = desired
        .get("metadata")
        .and_then(|m| m.get("ownerReferences"))
        .and_then(Value::as_array)
        .cloned()
    else {
        return Ok(Vec::new());
    };

    let mut owners = Vec::with_capacity(refs.len());
    let mut translated = Vec::with_capacity(refs.len());
    for mut owner_ref in refs {
        let Some((group, kind)) = owner_ref_group_kind(&owner_ref) else {
            continue;
        };
        let Some(owner_res) = tracker.lookup_kind(&group, &kind) else {
            // Owner kind is not mirrored: nothing on target can satisfy it.
            continue;
        };
        let src_uid = owner_ref
            .get("uid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        let name = owner_ref
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if src_uid.is_empty() || name.is_empty() {
            continue;
        }
        let resolved = match tracker.target_uid_of(&src_uid) {
            Some(uid) => Some(uid),
            None => {
                let ns = owner_res
                    .namespaced
                    .then_some(dependent_namespace)
                    .flatten();
                resolve_from_target(tracker, target, &owner_res, ns, &name, &src_uid).await?
            }
        };
        if let Some(tgt_uid) = resolved.as_ref() {
            if let Some(map) = owner_ref.as_object_mut() {
                map.insert("uid".to_owned(), Value::String(tgt_uid.clone()));
            }
            translated.push(owner_ref);
        }
        owners.push(OwnerUse {
            source_uid: src_uid,
            target_uid: resolved,
        });
    }

    if let Some(meta) = desired.get_mut("metadata").and_then(Value::as_object_mut) {
        if translated.is_empty() {
            meta.remove("ownerReferences");
        } else {
            meta.insert("ownerReferences".to_owned(), Value::Array(translated));
        }
    }
    Ok(owners)
}

/// Rebuilds one mapping from the target: the target owner is accepted only
/// when its source-UID annotation names exactly `src_uid`. Epoch-guarded
/// (R3 P1-7): see [`resolve_guarded`].
async fn resolve_from_target(
    tracker: &OwnerTracker,
    target: &TargetClient,
    owner_res: &DiscoveredResource,
    namespace: Option<&str>,
    name: &str,
    src_uid: &str,
) -> Result<Option<String>, MirrorError> {
    let obj_ref = match namespace {
        Some(ns) if !ns.is_empty() => ObjectRef::namespaced(owner_res.gvr.clone(), ns, name),
        _ => ObjectRef::cluster(owner_res.gvr.clone(), name),
    };
    Box::pin(resolve_guarded(
        tracker,
        src_uid,
        Some(group_resource(owner_res)),
        target.get_json_optional(&obj_ref),
    ))
    .await
}

/// Runs the (lazy) target `fetch` of owner `src_uid` under an epoch guard:
/// the key's epoch is captured BEFORE `fetch` is first polled (i.e. before
/// the `GET` is issued), and the observed uid is cached only if no mapping
/// update / removal bumped the epoch meanwhile (R3 P1-7).
pub(crate) async fn resolve_guarded<F>(
    tracker: &OwnerTracker,
    src_uid: &str,
    collection: Option<GroupResource>,
    fetch: F,
) -> Result<Option<String>, MirrorError>
where
    F: Future<Output = Result<Option<Value>, MirrorError>>,
{
    let lookup = tracker.begin_lookup(src_uid, collection);
    let observed = fetch.await?.and_then(|owner| {
        if source_uid_annotation(&owner) != Some(src_uid) {
            return None;
        }
        let tgt_uid = object_uid(&owner);
        (!tgt_uid.is_empty()).then(|| tgt_uid.to_owned())
    });
    Ok(lookup.finish(observed))
}

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;
    use rk_informer::ObjectKey;

    use serde_json::{Value, json};

    use crate::discovery::DiscoveredResource;
    use crate::error::MirrorError;
    use crate::normalize::SOURCE_UID_ANNOTATION;
    use crate::owners::{OwnerTracker, OwnerUse, api_version_group, resolve_guarded};

    fn waiting(owner: &str) -> Vec<OwnerUse> {
        vec![OwnerUse {
            source_uid: owner.to_owned(),
            target_uid: None,
        }]
    }

    fn cm() -> DiscoveredResource {
        DiscoveredResource {
            gvr: GroupVersionResource::core_v1("configmaps"),
            kind: "ConfigMap".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        }
    }

    #[test]
    fn dependent_index_and_mapping_changes() {
        let t = OwnerTracker::new();
        assert_eq!(api_version_group("apps/v1"), "apps");
        assert_eq!(api_version_group("v1"), "");
        let key = ObjectKey::namespaced("ns", "child");
        assert!(!t.record_dependent(&cm(), &key, waiting("owner-src")));
        assert_eq!(t.dependents_of("owner-src").len(), 1);
        assert!(t.record_mapping("owner-src", "tgt-1"));
        assert_eq!(
            t.take_repairs().len(),
            1,
            "owner arrival queues the dependent"
        );
        assert!(!t.record_mapping("owner-src", "tgt-1"));
        assert!(
            t.take_repairs().is_empty(),
            "unchanged mapping queues nothing"
        );
        assert!(t.record_mapping("owner-src", "tgt-2"));
        assert_eq!(
            t.take_repairs().len(),
            1,
            "owner recreation queues the dependent"
        );
        t.forget_dependent(&cm().gvr, &key);
        assert!(t.dependents_of("owner-src").is_empty());
    }

    /// R2 P1-5 interleaving: the dependent translated its references while
    /// the owner was absent, the owner then published its mapping (finding
    /// NO registered dependent), and only afterwards the dependent
    /// registers. Registration must recheck under the same lock and queue
    /// the dependent for repair.
    #[test]
    fn late_registration_after_owner_publish_queues_self_repair() {
        let t = OwnerTracker::new();
        let key = ObjectKey::namespaced("ns", "late-child");
        // 1. dependent translation: owner unresolved (nothing recorded yet).
        // 2. owner publishes its mapping: no dependent registered yet.
        assert!(t.record_mapping("owner-src", "tgt-1"));
        assert!(t.take_repairs().is_empty());
        // 3. dependent registers with the stale (omitted) reference.
        assert!(t.record_dependent(&cm(), &key, waiting("owner-src")));
        let repairs = t.take_repairs();
        assert_eq!(repairs.len(), 1);
        assert_eq!(repairs.first().map(|(_, k)| k), Some(&key));

        // A dependent written with the CURRENT mapping is not stale.
        let fresh = vec![OwnerUse {
            source_uid: "owner-src".to_owned(),
            target_uid: Some("tgt-1".to_owned()),
        }];
        assert!(!t.record_dependent(&cm(), &key, fresh.clone()));
        assert!(t.take_repairs().is_empty());
        // ... but one written with an OLD target uid is.
        assert!(t.record_mapping("owner-src", "tgt-2"));
        assert_eq!(t.take_repairs().len(), 1);
        assert!(t.record_dependent(&cm(), &key, fresh));
        assert_eq!(t.queued_repairs(), 1);
        t.forget_dependent(&cm().gvr, &key);
        assert_eq!(
            t.queued_repairs(),
            0,
            "forgotten dependents drop queued repairs"
        );
    }

    /// Concurrent owner publish vs dependent registration on real threads:
    /// for every interleaving, the dependent is either seen by the owner's
    /// publish or queues itself — never lost.
    #[test]
    fn concurrent_publish_and_registration_never_drops_a_dependent() {
        use std::sync::Arc;
        for round in 0..200 {
            let t = Arc::new(OwnerTracker::new());
            let key = ObjectKey::namespaced("ns", "racer");
            let barrier = Arc::new(std::sync::Barrier::new(2));
            let (t1, b1) = (Arc::clone(&t), Arc::clone(&barrier));
            let owner = std::thread::spawn(move || {
                b1.wait();
                let _ = t1.record_mapping("owner-src", "tgt");
            });
            let (t2, b2, k2) = (Arc::clone(&t), Arc::clone(&barrier), key.clone());
            let dep = std::thread::spawn(move || {
                b2.wait();
                let _ = t2.record_dependent(&cm(), &k2, waiting("owner-src"));
            });
            owner.join().expect("owner thread");
            dep.join().expect("dependent thread");
            assert_eq!(
                t.take_repairs().len(),
                1,
                "round {round}: the dependent must be queued for repair exactly once"
            );
        }
    }

    /// R4 P1-6: a confirmed-removed target object (CRD teardown) evicts
    /// every mapping pointing at its target uid and queues the dependents.
    #[test]
    fn forget_target_uid_evicts_mapping_and_queues_dependents() {
        let t = OwnerTracker::new();
        let key = ObjectKey::namespaced("ns", "child");
        assert!(t.record_mapping("crd-src", "crd-tgt-old"));
        assert!(t.record_mapping("other-src", "other-tgt"));
        let written = vec![OwnerUse {
            source_uid: "crd-src".to_owned(),
            target_uid: Some("crd-tgt-old".to_owned()),
        }];
        assert!(!t.record_dependent(&cm(), &key, written.clone()));
        assert!(t.take_repairs().is_empty());

        t.forget_target_uid("crd-tgt-old", None);
        assert_eq!(t.target_uid_of("crd-src"), None, "old target uid evicted");
        assert_eq!(t.target_uid_of("other-src").as_deref(), Some("other-tgt"));
        assert_eq!(t.take_repairs().len(), 1, "dependent queued for repair");
        assert!(
            t.record_dependent(&cm(), &key, written),
            "a registration that wrote the evicted target uid is stale"
        );
        t.forget_target_uid("", None);
        t.forget_target_uid("unknown", None);
        assert_eq!(t.mapping_count(), 1);
    }

    fn target_owner(src_uid: &str, tgt_uid: &str) -> Value {
        json!({"metadata": {"name": "owner", "uid": tgt_uid,
            "annotations": {SOURCE_UID_ANNOTATION: src_uid}}})
    }

    /// R3 P1-7: a delayed `resolve_from_target` that started before the
    /// owner's mapping was updated to B (or removed) and then returns the
    /// OLD target uid A must not overwrite B (or resurrect a removed
    /// mapping). Deterministic interleaving via a gated fetch future.
    #[tokio::test]
    async fn delayed_target_lookup_never_overwrites_newer_owner_mapping() {
        // (a) update published while the lookup GET is in flight.
        let t = OwnerTracker::new();
        let (tx, rx) = tokio::sync::oneshot::channel::<Value>();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let fetch = async move {
            let _sent = started_tx.send(());
            Ok::<_, MirrorError>(Some(rx.await.expect("gate")))
        };
        let resolver = async { resolve_guarded(&t, "owner-src", None, fetch).await };
        let driver = async {
            started_rx.await.expect("lookup started");
            assert!(t.lookup_epoch("owner-src").is_some(), "epoch captured");
            assert!(t.record_mapping("owner-src", "tgt-B"));
            let _sent = tx.send(target_owner("owner-src", "tgt-A"));
        };
        let (resolved, ()) = tokio::join!(resolver, driver);
        assert_eq!(
            resolved.expect("resolve").as_deref(),
            Some("tgt-B"),
            "the stale lookup yields the newer mapping"
        );
        assert_eq!(t.target_uid_of("owner-src").as_deref(), Some("tgt-B"));
        assert!(
            t.lookup_epoch("owner-src").is_none(),
            "epoch entry released"
        );

        // (b) removal published while the lookup GET is in flight.
        let t = OwnerTracker::new();
        assert!(t.record_mapping("owner-src", "tgt-B"));
        let key = ObjectKey::namespaced("ns", "child");
        let written_b = vec![OwnerUse {
            source_uid: "owner-src".to_owned(),
            target_uid: Some("tgt-B".to_owned()),
        }];
        assert!(!t.record_dependent(&cm(), &key, written_b.clone()));
        let (tx, rx) = tokio::sync::oneshot::channel::<Value>();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let fetch = async move {
            let _sent = started_tx.send(());
            Ok::<_, MirrorError>(Some(rx.await.expect("gate")))
        };
        let resolver = async { resolve_guarded(&t, "owner-src", None, fetch).await };
        let driver = async {
            started_rx.await.expect("lookup started");
            t.forget_mapping("owner-src");
            let _sent = tx.send(target_owner("owner-src", "tgt-A"));
        };
        let (resolved, ()) = tokio::join!(resolver, driver);
        assert_eq!(resolved.expect("resolve"), None);
        assert_eq!(
            t.target_uid_of("owner-src"),
            None,
            "a removed mapping is never resurrected by a stale lookup"
        );
        assert_eq!(
            t.take_repairs().len(),
            1,
            "removal queues the affected dependent"
        );
        assert!(
            t.record_dependent(&cm(), &key, written_b),
            "a registration that wrote the removed mapping is stale"
        );

        // (c) an undisturbed lookup caches its result.
        let t = OwnerTracker::new();
        let fetch = async { Ok::<_, MirrorError>(Some(target_owner("owner-src", "tgt-A"))) };
        let resolved = resolve_guarded(&t, "owner-src", None, fetch)
            .await
            .expect("resolve");
        assert_eq!(resolved.as_deref(), Some("tgt-A"));
        assert_eq!(t.target_uid_of("owner-src").as_deref(), Some("tgt-A"));
        assert!(t.lookup_epoch("owner-src").is_none());
    }

    /// R5 P1-6: a FIRST-TIME lookup (nothing cached) reads the owner, then
    /// the owner's teardown runs `forget_target_uid` on the EMPTY cache,
    /// then the lookup completes with the dead uid: the epoch bump keyed by
    /// the removed object's source uid stops it from being published.
    #[tokio::test]
    async fn first_time_lookup_across_teardown_on_empty_cache_publishes_nothing() {
        let t = OwnerTracker::new();
        assert_eq!(t.mapping_count(), 0, "empty cache");
        let (tx, rx) = tokio::sync::oneshot::channel::<Value>();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let fetch = async move {
            let _sent = started_tx.send(());
            Ok::<_, MirrorError>(Some(rx.await.expect("gate")))
        };
        let resolver = async { resolve_guarded(&t, "owner-src", None, fetch).await };
        let driver = async {
            started_rx.await.expect("lookup started");
            // The GET already observed `tgt-dead`; teardown confirms it gone.
            t.forget_target_uid("tgt-dead", Some("owner-src"));
            let _sent = tx.send(target_owner("owner-src", "tgt-dead"));
        };
        let (resolved, ()) = tokio::join!(resolver, driver);
        assert_eq!(resolved.expect("resolve"), None, "dead uid not returned");
        assert_eq!(
            t.target_uid_of("owner-src"),
            None,
            "the dead target uid must never be published into the empty cache"
        );
        assert_eq!(t.mapping_count(), 0);
        assert!(
            t.lookup_epoch("owner-src").is_none(),
            "epoch entry released"
        );
    }

    fn widget() -> DiscoveredResource {
        DiscoveredResource {
            gvr: GroupVersionResource::new("w.example.io", "v1", "widgets"),
            kind: "Widget".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        }
    }

    /// R5 P1-7: when a CRD incarnation is confirmed removed, EVERY cached
    /// instance mapping of its collection is evicted (even instances no
    /// drain `LIST` ever observed), in-flight lookups of that collection
    /// are invalidated, dependents are queued, and the collection's own
    /// dependent registrations are unlinked; other collections are kept.
    #[tokio::test]
    async fn forget_collection_evicts_every_instance_mapping_of_the_crd() {
        let t = OwnerTracker::new();
        let gr = ("w.example.io".to_owned(), "widgets".to_owned());
        assert!(t.record_mapping_in(&widget(), "w1-src", "w1-tgt"));
        assert!(t.record_mapping_in(&widget(), "w2-src", "w2-tgt"));
        assert!(t.record_mapping_in(&cm(), "cm-src", "cm-tgt"));
        assert_eq!(t.collection_mapping_count(&gr), 2);
        let dep = ObjectKey::namespaced("ns", "dep");
        let written = vec![OwnerUse {
            source_uid: "w1-src".to_owned(),
            target_uid: Some("w1-tgt".to_owned()),
        }];
        assert!(!t.record_dependent(&cm(), &dep, written.clone()));
        // A widget instance that is itself a registered dependent.
        let inst = ObjectKey::namespaced("ns", "w2");
        let inst_owner = vec![OwnerUse {
            source_uid: "cm-src".to_owned(),
            target_uid: Some("cm-tgt".to_owned()),
        }];
        assert!(!t.record_dependent(&widget(), &inst, inst_owner));
        assert!(t.take_repairs().is_empty());

        // In-flight first-time lookup of a third widget across the eviction.
        let (tx, rx) = tokio::sync::oneshot::channel::<Value>();
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let fetch = async move {
            let _sent = started_tx.send(());
            Ok::<_, MirrorError>(Some(rx.await.expect("gate")))
        };
        let resolver = async { resolve_guarded(&t, "w3-src", Some(gr.clone()), fetch).await };
        let driver = async {
            started_rx.await.expect("lookup started");
            t.forget_collection(&gr);
            let _sent = tx.send(target_owner("w3-src", "w3-tgt"));
        };
        let (resolved, ()) = tokio::join!(resolver, driver);
        assert_eq!(resolved.expect("resolve"), None);

        for src in ["w1-src", "w2-src", "w3-src"] {
            assert_eq!(t.target_uid_of(src), None, "{src} evicted");
        }
        assert_eq!(t.target_uid_of("cm-src").as_deref(), Some("cm-tgt"));
        assert_eq!(t.collection_mapping_count(&gr), 0);
        let repairs = t.take_repairs();
        assert_eq!(
            repairs.len(),
            1,
            "the dependent of w1 is queued: {repairs:?}"
        );
        assert_eq!(repairs.first().map(|(_, k)| k), Some(&dep));
        assert!(
            t.dependents_of("cm-src").is_empty(),
            "the widget instance's own registration is unlinked"
        );
        assert!(
            t.record_dependent(&cm(), &dep, written),
            "a registration that wrote an evicted instance uid is stale"
        );
    }
}
