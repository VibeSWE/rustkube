//! Shared workload-controller helpers: generic `ControllerRefManager`
//! claiming (upstream `pkg/controller/controller_ref_manager.go`), node
//! scheduling predicates (taints / tolerations, `nodeSelector`, required
//! node affinity — `component-helpers/scheduling/corev1`), and small status
//! utilities.

use std::collections::BTreeMap;
use std::sync::Arc;

use rk_api_core::{Node, NodeSelectorRequirement, NodeSelectorTerm, Pod, Taint, Toleration};
use rk_api_meta::{
    Condition, DeleteOptions, LabelSelector, ObjectMeta, OwnerReference, Preconditions, Time,
};
use rk_client_api::{
    GetOptions, NamespaceScope, PatchBody, PatchOptions, ResourceObject, RkClient,
};
use rk_controller_runtime::{ControllerError, WriteSink};

use crate::resource::{ApiKind, Kube};
use crate::util::{
    ClaimDecision, ControllerContext, classify_claim, client_err, is_not_found, new_controller_ref,
    selector_matches,
};

/// Taint effect `NoSchedule`.
pub const NO_SCHEDULE: &str = "NoSchedule";
/// Taint effect `PreferNoSchedule`.
pub const PREFER_NO_SCHEDULE: &str = "PreferNoSchedule";
/// Taint effect `NoExecute`.
pub const NO_EXECUTE: &str = "NoExecute";

/// `node.kubernetes.io/not-ready`.
pub const TAINT_NOT_READY: &str = "node.kubernetes.io/not-ready";
/// `node.kubernetes.io/unreachable`.
pub const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";
/// `node.kubernetes.io/unschedulable`.
pub const TAINT_UNSCHEDULABLE: &str = "node.kubernetes.io/unschedulable";
/// `node.kubernetes.io/memory-pressure`.
pub const TAINT_MEMORY_PRESSURE: &str = "node.kubernetes.io/memory-pressure";
/// `node.kubernetes.io/disk-pressure`.
pub const TAINT_DISK_PRESSURE: &str = "node.kubernetes.io/disk-pressure";
/// `node.kubernetes.io/pid-pressure`.
pub const TAINT_PID_PRESSURE: &str = "node.kubernetes.io/pid-pressure";
/// `node.kubernetes.io/network-unavailable`.
pub const TAINT_NETWORK_UNAVAILABLE: &str = "node.kubernetes.io/network-unavailable";

/// Upstream `v1helper.ToleratesTaint` (`Equal` / `Exists` operators; an
/// empty effect / key matches every effect / key).
#[must_use]
pub fn tolerates_taint(tol: &Toleration, taint: &Taint) -> bool {
    if !tol.effect.is_empty() && tol.effect != taint.effect {
        return false;
    }
    if !tol.key.is_empty() && tol.key != taint.key {
        return false;
    }
    match tol.operator.as_str() {
        "" | "Equal" => tol.value == taint.value,
        "Exists" => true,
        _ => false,
    }
}

/// `true` when every taint in `taints` whose effect is accepted by
/// `effect` is tolerated by some toleration in `tolerations`.
#[must_use]
pub fn tolerates_all(
    tolerations: &[Toleration],
    taints: &[Taint],
    effect: impl Fn(&str) -> bool,
) -> bool {
    taints
        .iter()
        .filter(|t| effect(&t.effect))
        .all(|t| tolerations.iter().any(|tol| tolerates_taint(tol, t)))
}

fn requirement_matches(req: &NodeSelectorRequirement, value: Option<&str>) -> bool {
    match req.operator.as_str() {
        "In" => value.is_some_and(|v| req.values.iter().any(|x| x == v)),
        "NotIn" => value.is_none_or(|v| req.values.iter().all(|x| x != v)),
        "Exists" => value.is_some(),
        "DoesNotExist" => value.is_none(),
        "Gt" | "Lt" => {
            let (Some(v), Some(bound)) = (
                value.and_then(|v| v.parse::<i64>().ok()),
                req.values.first().and_then(|b| b.parse::<i64>().ok()),
            ) else {
                return false;
            };
            if req.operator == "Gt" {
                v > bound
            } else {
                v < bound
            }
        }
        _ => false,
    }
}

/// Upstream `nodeaffinity` term match: every `matchExpressions` entry
/// against the node labels and every `matchFields` entry (`metadata.name`)
/// must match; a term with neither matches nothing.
#[must_use]
pub fn node_selector_term_matches(term: &NodeSelectorTerm, node: &Node) -> bool {
    if term.match_expressions.is_empty() && term.match_fields.is_empty() {
        return false;
    }
    let labels = node.metadata.labels_or_empty();
    term.match_expressions
        .iter()
        .all(|r| requirement_matches(r, labels.get(&r.key).map(String::as_str)))
        && term.match_fields.iter().all(|r| {
            r.key == "metadata.name" && requirement_matches(r, Some(node.metadata.name.as_str()))
        })
}

/// Upstream `RequiredNodeAffinity.Match`: `spec.nodeSelector` (equality
/// subset of the node labels) AND the required node-affinity terms (OR).
#[must_use]
pub fn pod_matches_node_selector_and_affinity(pod: &Pod, node: &Node) -> bool {
    let labels = node.metadata.labels_or_empty();
    if let Some(sel) = &pod.spec.node_selector {
        if !sel.iter().all(|(k, v)| labels.get(k) == Some(v)) {
            return false;
        }
    }
    let required = pod
        .spec
        .affinity
        .as_deref()
        .and_then(|a| a.node_affinity.as_deref())
        .and_then(|na| {
            na.required_during_scheduling_ignored_during_execution
                .as_deref()
        });
    match required {
        None => true,
        Some(sel) => sel
            .node_selector_terms
            .as_deref()
            .unwrap_or_default()
            .iter()
            .any(|t| node_selector_term_matches(t, node)),
    }
}

/// Node condition lookup.
#[must_use]
pub fn node_condition<'a>(node: &'a Node, type_: &str) -> Option<&'a rk_api_core::NodeCondition> {
    node.status.conditions.iter().find(|c| c.type_ == type_)
}

/// `true` when the node's `Ready` condition is `True`.
#[must_use]
pub fn is_node_ready(node: &Node) -> bool {
    node_condition(node, "Ready").is_some_and(|c| c.status == "True")
}

/// Upstream `meta.SetStatusCondition`: inserts or updates `cond` by type,
/// keeping `lastTransitionTime` unless the status changes. Returns `true`
/// when anything changed.
pub fn set_status_condition(conds: &mut Vec<Condition>, cond: Condition) -> bool {
    match conds.iter_mut().find(|c| c.type_ == cond.type_) {
        None => {
            conds.push(cond);
            true
        }
        Some(cur) => {
            let mut changed = false;
            if cur.status != cond.status {
                cur.status.clone_from(&cond.status);
                cur.last_transition_time = cond.last_transition_time;
                changed = true;
            }
            if cur.reason != cond.reason {
                cur.reason.clone_from(&cond.reason);
                changed = true;
            }
            if cur.message != cond.message {
                cur.message.clone_from(&cond.message);
                changed = true;
            }
            if cur.observed_generation != cond.observed_generation {
                cur.observed_generation = cond.observed_generation;
                changed = true;
            }
            changed
        }
    }
}

/// `DeleteOptions` carrying a UID precondition (and optionally a
/// `resourceVersion` one): a delete issued from a stale cache can never
/// remove a re-created namesake.
#[must_use]
pub fn delete_precondition(meta: &ObjectMeta, with_rv: bool) -> DeleteOptions {
    DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: Some(meta.uid.clone()),
            resource_version: with_rv.then(|| meta.resource_version.clone()),
        })),
        ..DeleteOptions::default()
    }
}

/// Deletes `obj` with a UID precondition; `NotFound` (already gone) is success.
pub async fn delete_with_uid<C, S, T>(
    ctx: &ControllerContext<C, S>,
    meta: &ObjectMeta,
) -> Result<(), ControllerError>
where
    S: WriteSink,
    T: ApiKind,
{
    let res = ctx
        .sink
        .delete_typed::<Kube<T>>(
            &ctx.request,
            NamespaceScope::namespaced(meta.namespace.clone()),
            &meta.name,
            &delete_precondition(meta, false),
        )
        .await;
    match res {
        Ok(_) => Ok(()),
        Err(e) if is_not_found(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Upstream `RecheckDeletionTimestamp(getFreshOwner)`: a quorum read of the
/// owner must show the SAME UID and no `deletionTimestamp` before anything
/// is adopted.
pub async fn can_adopt<C, S, O>(
    ctx: &ControllerContext<C, S>,
    owner: &O,
) -> Result<(), ControllerError>
where
    C: RkClient,
    O: ApiKind,
{
    let m = owner.meta();
    let fresh: Kube<O> = ctx
        .client
        .get_typed(
            &ctx.request,
            NamespaceScope::namespaced(m.namespace.clone()),
            &m.name,
            &GetOptions::default(),
        )
        .await
        .map_err(client_err)?;
    if fresh.meta().uid != m.uid {
        return Err(ControllerError::reconcile(format!(
            "original {} {}/{} is gone: got uid {}, wanted {}",
            O::KIND,
            m.namespace,
            m.name,
            fresh.meta().uid,
            m.uid
        )));
    }
    if fresh.meta().deletion_timestamp.is_some() {
        return Err(ControllerError::reconcile(format!(
            "{} {}/{} has just been deleted",
            O::KIND,
            m.namespace,
            m.name
        )));
    }
    Ok(())
}

/// Upstream `ClaimObject` over a list of children of kind `T`: keeps owned
/// matching children, adopts matching orphans (after one live
/// [`can_adopt`] owner re-check per sync, never across namespaces, never a
/// child being deleted, never one controlled by someone else), and releases
/// owned children that no longer match. `extra` is an additional
/// membership predicate (e.g. the StatefulSet `<set>-<ordinal>` name
/// pattern) AND-ed with the selector.
pub async fn claim_children<C, S, O, T>(
    ctx: &ControllerContext<C, S>,
    owner: &O,
    selector: Option<&LabelSelector>,
    children: Vec<Arc<Kube<T>>>,
    extra: impl Fn(&T) -> bool,
) -> Result<Vec<Arc<Kube<T>>>, ControllerError>
where
    C: RkClient,
    S: WriteSink,
    O: ApiKind,
    T: ApiKind,
{
    claim_children_with(
        ctx,
        owner,
        selector,
        children,
        extra,
        |_| {},
        |_| true,
        |_| {},
    )
    .await
}

/// [`claim_children`] with extra mutations applied in the SAME write that
/// adopts (`on_adopt`) or releases (`on_release`) a child — upstream
/// `PodControllerRefManager.finalizers` (the Job controller adds / removes
/// `batch.kubernetes.io/job-tracking` together with the controller ref).
///
/// `on_release` returning `false` DEFERS that release entirely: no write
/// (the controller ref and every finalizer stay), and the child is not
/// claimed either (its labels no longer match — upstream `ClaimPods`
/// never returns a child whose release failed).
///
/// `on_release_failed` runs (with the child as it was BEFORE `on_release`)
/// whenever THAT child's release write returns ANY error — `404 NotFound`
/// (swallowed) included — before the error propagates: per-write cleanup
/// of whatever `on_release` recorded for it, which a later failure of
/// another child's write never touches.
/// Encodes a JSON Merge Patch updating `metadata.ownerReferences` (and
/// `metadata.finalizers` when changed), guarded by `metadata.uid` and
/// `metadata.resourceVersion` — upstream `PodControllerRefManager`
/// (`pkg/controller/controller_ref_manager.go`) uses `PATCH` so controllers
/// such as `daemon-set-controller` (which holds `patch` but NOT `update` on
/// `pods`, `controller_policy.go:109`) can adopt and release children.
fn claim_meta_patch(before: &ObjectMeta, after: &ObjectMeta) -> Result<Vec<u8>, ControllerError> {
    let mut meta = serde_json::Map::new();
    if !before.uid.is_empty() {
        meta.insert(
            "uid".to_owned(),
            serde_json::Value::String(before.uid.clone()),
        );
    }
    if !before.resource_version.is_empty() {
        meta.insert(
            "resourceVersion".to_owned(),
            serde_json::Value::String(before.resource_version.clone()),
        );
    }
    let refs: Vec<serde_json::Value> = after
        .owner_references
        .iter()
        .map(|r| {
            let mut m = serde_json::Map::new();
            m.insert(
                "apiVersion".to_owned(),
                serde_json::Value::String(r.api_version.clone()),
            );
            m.insert("kind".to_owned(), serde_json::Value::String(r.kind.clone()));
            m.insert("name".to_owned(), serde_json::Value::String(r.name.clone()));
            m.insert("uid".to_owned(), serde_json::Value::String(r.uid.clone()));
            if let Some(c) = r.controller {
                m.insert("controller".to_owned(), serde_json::Value::Bool(c));
            }
            if let Some(b) = r.block_owner_deletion {
                m.insert("blockOwnerDeletion".to_owned(), serde_json::Value::Bool(b));
            }
            serde_json::Value::Object(m)
        })
        .collect();
    meta.insert("ownerReferences".to_owned(), serde_json::Value::Array(refs));
    if after.finalizers != before.finalizers {
        let fins: Vec<serde_json::Value> = after
            .finalizers
            .iter()
            .map(|f| serde_json::Value::String(f.clone()))
            .collect();
        meta.insert("finalizers".to_owned(), serde_json::Value::Array(fins));
    }
    let mut root = serde_json::Map::new();
    root.insert("metadata".to_owned(), serde_json::Value::Object(meta));
    serde_json::to_vec(&serde_json::Value::Object(root))
        .map_err(|e| ControllerError::reconcile(format!("encode claim patch: {e}")))
}

/// Like [`claim_children`], with an additional `on_release_failed` callback
/// notified whenever a release patch fails (so callers can roll back local
/// expectations before returning the error).
#[allow(clippy::too_many_arguments)]
pub async fn claim_children_with<C, S, O, T>(
    ctx: &ControllerContext<C, S>,
    owner: &O,
    selector: Option<&LabelSelector>,
    children: Vec<Arc<Kube<T>>>,
    extra: impl Fn(&T) -> bool,
    on_adopt: impl Fn(&mut T),
    mut on_release: impl FnMut(&mut T) -> bool,
    mut on_release_failed: impl FnMut(&T),
) -> Result<Vec<Arc<Kube<T>>>, ControllerError>
where
    C: RkClient,
    S: WriteSink,
    O: ApiKind,
    T: ApiKind,
{
    let mut claimed = Vec::with_capacity(children.len());
    let mut adopt_checked = false;
    for child in children {
        let matches = selector_matches(selector, child.meta().labels_or_empty()) && extra(&child);
        match classify_claim(owner.meta(), child.meta(), matches) {
            ClaimDecision::Owned => claimed.push(child),
            ClaimDecision::Ignore => {}
            ClaimDecision::Adopt => {
                if !adopt_checked {
                    can_adopt(ctx, owner).await?;
                    adopt_checked = true;
                }
                let mut updated = (*child).clone();
                updated
                    .meta_mut()
                    .owner_references
                    .push(new_controller_ref(owner));
                on_adopt(&mut updated);
                let body = claim_meta_patch(child.meta(), updated.meta())?;
                let scope = if T::NAMESPACED {
                    NamespaceScope::namespaced(child.meta().namespace.clone())
                } else {
                    NamespaceScope::Cluster
                };
                match ctx
                    .sink
                    .patch_typed::<Kube<T>>(
                        &ctx.request,
                        scope,
                        &child.meta().name,
                        PatchBody::merge_patch(body),
                        &PatchOptions::default(),
                    )
                    .await
                {
                    Ok(raw) => {
                        let fresh = Kube::<T>::decode(&raw.body).map_err(client_err)?;
                        claimed.push(Arc::new(fresh));
                    }
                    Err(e) if is_not_found(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            ClaimDecision::Release => {
                let mut updated = (*child).clone();
                let uid = owner.meta().uid.clone();
                if !on_release(&mut updated) {
                    continue;
                }
                updated.meta_mut().owner_references.retain(|r| r.uid != uid);
                let body = claim_meta_patch(child.meta(), updated.meta())?;
                let scope = if T::NAMESPACED {
                    NamespaceScope::namespaced(child.meta().namespace.clone())
                } else {
                    NamespaceScope::Cluster
                };
                match ctx
                    .sink
                    .patch_typed::<Kube<T>>(
                        &ctx.request,
                        scope,
                        &child.meta().name,
                        PatchBody::merge_patch(body),
                        &PatchOptions::default(),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(e) => {
                        on_release_failed(&child);
                        if !is_not_found(&e) {
                            return Err(e);
                        }
                    }
                }
            }
        }
    }
    Ok(claimed)
}

/// Resolves the key of the `kind` owner controlling `meta`, verified
/// against the owner cache by UID (a stale reference to a deleted
/// namesake resolves to nothing).
#[must_use]
pub fn owner_key<O: ApiKind>(
    lister: &rk_informer::Lister<Kube<O>>,
    meta: &ObjectMeta,
) -> Option<rk_informer::ObjectKey> {
    let cref = crate::util::controller_ref(meta)?;
    if cref.kind != O::KIND {
        return None;
    }
    let owner = lister.get(&meta.namespace, &cref.name)?;
    (owner.meta().uid == cref.uid)
        .then(|| rk_informer::ObjectKey::namespaced(&meta.namespace, &cref.name))
}

/// Keys of every `O` in `meta`'s namespace whose selector matches its labels
/// (orphan adoption candidates).
#[must_use]
pub fn matching_owner_keys<O: ApiKind>(
    lister: &rk_informer::Lister<Kube<O>>,
    meta: &ObjectMeta,
    selector: impl Fn(&O) -> Option<&LabelSelector>,
) -> Vec<rk_informer::ObjectKey> {
    let labels = meta.labels_or_empty();
    lister
        .list_namespace(&meta.namespace)
        .iter()
        .filter(|o| selector_matches(selector(o), labels))
        .map(|o| rk_informer::ObjectKey::namespaced(&o.meta().namespace, &o.meta().name))
        .collect()
}

/// Maps a child event to the owner keys to sync: the controlling owner of
/// the new and (if it changed) old object, or — for orphans — every owner
/// whose selector matches.
pub fn child_event_keys<O: ApiKind, T: ApiKind>(
    lister: &rk_informer::Lister<Kube<O>>,
    event: &rk_informer::InformerEvent<Kube<T>>,
    selector: impl Fn(&O) -> Option<&LabelSelector> + Copy,
) -> Vec<rk_informer::ObjectKey> {
    use rk_informer::InformerEvent;
    let keys_for = |meta: &ObjectMeta| match owner_key(lister, meta) {
        Some(k) => vec![k],
        None if crate::util::controller_ref(meta).is_none() => {
            matching_owner_keys(lister, meta, selector)
        }
        None => Vec::new(),
    };
    match event {
        InformerEvent::Added(o) | InformerEvent::Resync(o) => keys_for(o.meta()),
        InformerEvent::Deleted(o) => owner_key(lister, o.meta()).into_iter().collect(),
        InformerEvent::Modified { old, new } => {
            let mut keys = keys_for(new.meta());
            if let Some(k) = owner_key(lister, old.meta()) {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
            keys
        }
    }
}

/// `true` when `refs` contains a reference to `uid`.
#[must_use]
pub fn has_owner(refs: &[OwnerReference], uid: &str) -> bool {
    refs.iter().any(|r| r.uid == uid)
}

/// Seconds from `now` until `at` (`ZERO` when already due).
#[must_use]
pub fn until(now: Time, at: Time) -> core::time::Duration {
    let secs = at.unix_seconds().saturating_sub(now.unix_seconds());
    core::time::Duration::from_secs(u64::try_from(secs).unwrap_or(0))
}

/// Merges `extra` labels into a template's label map.
#[must_use]
pub fn with_labels(
    base: Option<&BTreeMap<String, String>>,
    extra: &[(&str, &str)],
) -> BTreeMap<String, String> {
    let mut out = base.cloned().unwrap_or_default();
    for (k, v) in extra {
        out.insert((*k).to_owned(), (*v).to_owned());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::{Affinity, NodeAffinity, NodeSelector};

    fn taint(key: &str, value: &str, effect: &str) -> Taint {
        Taint {
            key: key.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
            time_added: None,
        }
    }

    fn tol(key: &str, op: &str, value: &str, effect: &str) -> Toleration {
        Toleration {
            key: key.to_owned(),
            operator: op.to_owned(),
            value: value.to_owned(),
            effect: effect.to_owned(),
            toleration_seconds: None,
        }
    }

    #[test]
    fn toleration_matching_follows_upstream() {
        let t = taint("k", "v", NO_SCHEDULE);
        assert!(tolerates_taint(&tol("k", "Equal", "v", NO_SCHEDULE), &t));
        assert!(tolerates_taint(&tol("k", "", "v", ""), &t));
        assert!(!tolerates_taint(&tol("k", "Equal", "x", NO_SCHEDULE), &t));
        assert!(tolerates_taint(&tol("k", "Exists", "", ""), &t));
        assert!(tolerates_taint(&tol("", "Exists", "", ""), &t));
        assert!(!tolerates_taint(&tol("k", "Exists", "", NO_EXECUTE), &t));
        let all = [t.clone(), taint("p", "", PREFER_NO_SCHEDULE)];
        assert!(tolerates_all(&[tol("k", "Exists", "", "")], &all, |e| e
            != PREFER_NO_SCHEDULE));
        assert!(!tolerates_all(&[], &all, |e| e == NO_SCHEDULE));
    }

    fn req(key: &str, op: &str, values: &[&str]) -> NodeSelectorRequirement {
        NodeSelectorRequirement {
            key: key.to_owned(),
            operator: op.to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }
    }

    #[test]
    fn node_affinity_and_selector() {
        let mut node = Node::default();
        node.metadata.name = "n1".to_owned();
        node.metadata.labels = Some(
            [
                ("zone".to_owned(), "a".to_owned()),
                ("cpu".to_owned(), "8".to_owned()),
            ]
            .into(),
        );
        let mut pod = Pod::default();
        assert!(pod_matches_node_selector_and_affinity(&pod, &node));
        pod.spec.node_selector = Some([("zone".to_owned(), "b".to_owned())].into());
        assert!(!pod_matches_node_selector_and_affinity(&pod, &node));
        pod.spec.node_selector = Some([("zone".to_owned(), "a".to_owned())].into());
        let term = |exprs: Vec<NodeSelectorRequirement>, fields: Vec<NodeSelectorRequirement>| {
            NodeSelectorTerm {
                match_expressions: exprs,
                match_fields: fields,
            }
        };
        pod.spec.affinity = Some(Box::new(Affinity {
            node_affinity: Some(Box::new(NodeAffinity {
                required_during_scheduling_ignored_during_execution: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(vec![
                        term(vec![req("cpu", "Gt", &["16"])], vec![]),
                        term(
                            vec![req("cpu", "Lt", &["16"]), req("gpu", "DoesNotExist", &[])],
                            vec![req("metadata.name", "In", &["n1"])],
                        ),
                    ]),
                })),
                ..NodeAffinity::default()
            })),
            ..Affinity::default()
        }));
        assert!(pod_matches_node_selector_and_affinity(&pod, &node));
        node.metadata.name = "n2".to_owned();
        assert!(!pod_matches_node_selector_and_affinity(&pod, &node));
    }

    #[test]
    fn set_condition_keeps_transition_time_on_same_status() {
        let mut conds = Vec::new();
        let mk = |status: &str, t: i64| Condition {
            type_: "X".to_owned(),
            status: status.to_owned(),
            last_transition_time: Time::from_unix_seconds(t),
            ..Condition::default()
        };
        assert!(set_status_condition(&mut conds, mk("True", 1)));
        assert!(!set_status_condition(&mut conds, mk("True", 5)));
        assert_eq!(
            conds.first().map(|c| c.last_transition_time),
            Some(Time::from_unix_seconds(1))
        );
        assert!(set_status_condition(&mut conds, mk("False", 9)));
        assert_eq!(
            conds.first().map(|c| c.last_transition_time),
            Some(Time::from_unix_seconds(9))
        );
    }
}
