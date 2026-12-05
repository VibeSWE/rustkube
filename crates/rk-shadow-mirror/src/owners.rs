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

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Mutex, PoisonError};

use rk_client_api::{GroupVersionResource, ObjectRef};
use rk_informer::ObjectKey;
use serde_json::Value;

use crate::discovery::DiscoveredResource;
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

#[derive(Default)]
struct OwnerState {
    uid_map: BTreeMap<String, String>,
    kinds: BTreeMap<GroupKind, DiscoveredResource>,
    by_owner: BTreeMap<String, BTreeSet<DependentKey>>,
    by_dep: BTreeMap<DependentKey, (DiscoveredResource, Vec<String>)>,
    /// Dependents whose written owner references are stale (queued repairs).
    repairs: BTreeMap<DependentKey, DiscoveredResource>,
}

impl OwnerState {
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

    /// Removes one mirrored kind (CRD deleted).
    pub fn remove_kind(&self, res: &DiscoveredResource) {
        let key = (res.gvr.group.clone(), res.kind.clone());
        self.state().kinds.remove(&key);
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
        let prev = st
            .uid_map
            .insert(source_uid.to_owned(), target_uid.to_owned());
        let changed = prev.as_deref() != Some(target_uid);
        if changed {
            st.queue_dependents_of(source_uid);
        }
        changed
    }

    /// Forgets the mapping for a removed source object.
    pub fn forget_mapping(&self, source_uid: &str) {
        self.state().uid_map.remove(source_uid);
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
        let stale = owners.iter().any(|o| {
            st.uid_map
                .get(&o.source_uid)
                .is_some_and(|current| o.target_uid.as_deref() != Some(current.as_str()))
        });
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
/// when its source-UID annotation names exactly `src_uid`.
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
    let Some(owner) = target.get_json_optional(&obj_ref).await? else {
        return Ok(None);
    };
    if source_uid_annotation(&owner) != Some(src_uid) {
        return Ok(None);
    }
    let tgt_uid = object_uid(&owner).to_owned();
    if tgt_uid.is_empty() {
        return Ok(None);
    }
    let _changed = tracker.record_mapping(src_uid, &tgt_uid);
    Ok(Some(tgt_uid))
}

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;
    use rk_informer::ObjectKey;

    use crate::discovery::DiscoveredResource;
    use crate::owners::{OwnerTracker, OwnerUse, api_version_group};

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
}
