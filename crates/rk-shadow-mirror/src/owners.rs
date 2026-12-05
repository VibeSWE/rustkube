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
//!   recreated on target) the engine re-mirrors every indexed dependent, so
//!   no dangling source UID is ever written or persists.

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

#[derive(Default)]
struct OwnerState {
    uid_map: BTreeMap<String, String>,
    kinds: BTreeMap<GroupKind, DiscoveredResource>,
    by_owner: BTreeMap<String, BTreeSet<DependentKey>>,
    by_dep: BTreeMap<DependentKey, (DiscoveredResource, Vec<String>)>,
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
    /// new or CHANGED (owner created or recreated on target).
    pub fn record_mapping(&self, source_uid: &str, target_uid: &str) -> bool {
        if source_uid.is_empty() || target_uid.is_empty() {
            return false;
        }
        let prev = self
            .state()
            .uid_map
            .insert(source_uid.to_owned(), target_uid.to_owned());
        prev.as_deref() != Some(target_uid)
    }

    /// Forgets the mapping for a removed source object.
    pub fn forget_mapping(&self, source_uid: &str) {
        self.state().uid_map.remove(source_uid);
    }

    /// Indexes `dep` (served by `res`) as a dependent of every owner source
    /// UID in `owner_uids` (replacing any earlier index entry).
    pub fn record_dependent(
        &self,
        res: &DiscoveredResource,
        key: &ObjectKey,
        owner_uids: Vec<String>,
    ) {
        let dep: DependentKey = (res.gvr.clone(), key.clone());
        let mut st = self.state();
        unlink_dependent(&mut st, &dep);
        if owner_uids.is_empty() {
            return;
        }
        for owner in &owner_uids {
            st.by_owner
                .entry(owner.clone())
                .or_default()
                .insert(dep.clone());
        }
        st.by_dep.insert(dep, (res.clone(), owner_uids));
    }

    /// Removes a deleted dependent from the index.
    pub fn forget_dependent(&self, gvr: &GroupVersionResource, key: &ObjectKey) {
        let dep: DependentKey = (gvr.clone(), key.clone());
        unlink_dependent(&mut self.state(), &dep);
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
/// Returns the source UIDs of every MIRRORED owner kind referenced (resolved
/// or not), for dependent indexing. Unresolved references are omitted from
/// `desired` (see module docs).
pub async fn translate_owner_refs(
    tracker: &OwnerTracker,
    target: &TargetClient,
    desired: &mut Value,
    dependent_namespace: Option<&str>,
) -> Result<Vec<String>, MirrorError> {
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
        owners.push(src_uid.clone());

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
        if let Some(tgt_uid) = resolved {
            if let Some(map) = owner_ref.as_object_mut() {
                map.insert("uid".to_owned(), Value::String(tgt_uid));
            }
            translated.push(owner_ref);
        }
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
    use crate::owners::{OwnerTracker, api_version_group};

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
        t.record_dependent(&cm(), &key, vec!["owner-src".to_owned()]);
        assert_eq!(t.dependents_of("owner-src").len(), 1);
        assert!(t.record_mapping("owner-src", "tgt-1"));
        assert!(!t.record_mapping("owner-src", "tgt-1"));
        assert!(t.record_mapping("owner-src", "tgt-2"));
        t.forget_dependent(&cm().gvr, &key);
        assert!(t.dependents_of("owner-src").is_empty());
    }
}
