//! Object identity extraction, target-replay payload normalization, and
//! canonical equality/diffing between source and target Kubernetes JSON objects.

use std::collections::BTreeSet;

use rk_client_api::{GroupVersionResource, ObjectRef};
use rk_informer::ObjectKey;
use serde_json::{Map, Value};

use crate::discovery::DiscoveredResource;
use crate::error::MirrorError;

/// Metadata keys always generated/managed by the target API server and stripped
/// when preparing replay payloads or performing semantic equality verification.
const SERVER_MANAGED_META_KEYS: &[&str] = &[
    "uid",
    "resourceVersion",
    "generation",
    "creationTimestamp",
    "managedFields",
    "selfLink",
];

/// Deletion-lifecycle metadata keys stripped from replay create/update payloads.
const DELETION_META_KEYS: &[&str] = &["deletionTimestamp", "deletionGracePeriodSeconds"];

/// Internal annotation recording the SOURCE object's `metadata.uid` on every
/// mirrored target object (incarnation identity, P1-6) — also the key used to
/// rebuild the source-UID -> target-UID owner mapping across restarts (P1-5).
/// Stripped during equality verification.
pub const SOURCE_UID_ANNOTATION: &str = "rk-shadow-mirror.rustkube.io/source-uid";

/// Placeholder replacing raw `deletionTimestamp` values in canonical forms so
/// only the lifecycle state (terminating vs live) is compared, never the
/// server-generated timestamps (P1-8).
pub const TERMINATING_MARKER: &str = "<terminating>";

/// `metadata.uid` of a Kubernetes JSON object (`""` if absent).
#[must_use]
pub fn object_uid(obj: &Value) -> &str {
    obj.get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// Source UID recorded in [`SOURCE_UID_ANNOTATION`] on `obj`, if any.
#[must_use]
pub fn source_uid_annotation(obj: &Value) -> Option<&str> {
    obj.get("metadata")
        .and_then(|m| m.get("annotations"))
        .and_then(|a| a.get(SOURCE_UID_ANNOTATION))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Stamps `obj` (a copy of a SOURCE object) with [`SOURCE_UID_ANNOTATION`]
/// set to its own `metadata.uid`, so replay payloads carry the source
/// incarnation identity. No-op when the source object has no uid.
pub fn stamp_source_uid(obj: &mut Value) {
    let uid = object_uid(obj).to_owned();
    if uid.is_empty() {
        return;
    }
    let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let annotations = meta
        .entry("annotations".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !annotations.is_object() {
        *annotations = Value::Object(Map::new());
    }
    if let Some(map) = annotations.as_object_mut() {
        map.insert(SOURCE_UID_ANNOTATION.to_owned(), Value::String(uid));
    }
}

/// Removes [`SOURCE_UID_ANNOTATION`] (and an emptied `annotations` map).
pub fn strip_source_uid(obj: &mut Value) {
    let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) else {
        return;
    };
    let now_empty = match meta.get_mut("annotations").and_then(Value::as_object_mut) {
        Some(ann) => {
            ann.remove(SOURCE_UID_ANNOTATION);
            ann.is_empty()
        }
        None => false,
    };
    if now_empty {
        meta.remove("annotations");
    }
}

/// `true` for an absent-equivalent `status` (`null` or `{}`).
#[must_use]
pub fn status_is_empty(status: Option<&Value>) -> bool {
    status.is_none_or(|v| v.is_null() || v.as_object().is_some_and(Map::is_empty))
}

/// Extracted identity and metadata fields from a raw Kubernetes JSON object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObjectIdentity {
    /// Object `metadata.name`.
    pub name: String,
    /// Object `metadata.namespace` (`None` for cluster-scoped objects).
    pub namespace: Option<String>,
    /// Object `metadata.resourceVersion` (`""` if absent).
    pub resource_version: String,
    /// Whether `metadata.deletionTimestamp` is set.
    pub is_deleting: bool,
    /// Whether `metadata.finalizers` is non-empty.
    pub has_finalizers: bool,
}

impl ObjectIdentity {
    /// Builds an [`ObjectKey`] for set/map indexing.
    #[must_use]
    pub fn key(&self) -> ObjectKey {
        match self.namespace.as_deref() {
            Some(ns) if !ns.is_empty() => ObjectKey::namespaced(ns, &self.name),
            _ => ObjectKey::cluster(&self.name),
        }
    }

    /// Builds an [`ObjectRef`] targeting `gvr`.
    #[must_use]
    pub fn object_ref(&self, gvr: GroupVersionResource) -> ObjectRef {
        match self.namespace.as_deref() {
            Some(ns) if !ns.is_empty() => ObjectRef::namespaced(gvr, ns, &self.name),
            _ => ObjectRef::cluster(gvr, &self.name),
        }
    }
}

/// Extracts [`ObjectIdentity`] from a decoded Kubernetes JSON object.
pub fn extract_identity(obj: &Value, namespaced: bool) -> Result<ObjectIdentity, MirrorError> {
    let meta = obj
        .get("metadata")
        .and_then(Value::as_object)
        .ok_or_else(|| MirrorError::codec("Kubernetes object missing metadata object"))?;
    let name = meta
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| MirrorError::codec("Kubernetes object missing metadata.name"))?
        .to_owned();
    let namespace = if namespaced {
        let ns = meta
            .get("namespace")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                MirrorError::codec(format!(
                    "namespaced object {name:?} missing metadata.namespace"
                ))
            })?;
        Some(ns.to_owned())
    } else {
        None
    };
    let resource_version = meta
        .get("resourceVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let is_deleting = meta
        .get("deletionTimestamp")
        .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
    let has_finalizers = meta
        .get("finalizers")
        .and_then(Value::as_array)
        .is_some_and(|arr| !arr.is_empty());

    Ok(ObjectIdentity {
        name,
        namespace,
        resource_version,
        is_deleting,
        has_finalizers,
    })
}

/// Ensures `apiVersion` and `kind` are populated on `obj` (Kubernetes `*List`
/// items frequently omit them).
pub fn ensure_type_meta(obj: &mut Value, res: &DiscoveredResource) {
    let Some(map) = obj.as_object_mut() else {
        return;
    };
    let needs_av = map
        .get("apiVersion")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty);
    if needs_av {
        map.insert(
            "apiVersion".to_owned(),
            Value::String(res.gvr.api_version()),
        );
    }
    let needs_kind = map
        .get("kind")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty);
    if needs_kind && !res.kind.is_empty() {
        map.insert("kind".to_owned(), Value::String(res.kind.clone()));
    }
}

/// Prepares a source JSON object for target `POST` (create).
///
/// Strips server-managed metadata (`uid`, `resourceVersion`, `generation`,
/// `creationTimestamp`, `deletionTimestamp`, `managedFields`, `selfLink`),
/// preserves `labels`, `annotations`, `ownerReferences`, `finalizers`, `spec`,
/// `data`, `binaryData`, etc., and strips `status` for CRDs / status-subresource
/// kinds (status is replayed separately via `PUT .../status`).
///
/// `batch` Jobs carrying a `spec.selector` additionally get
/// `spec.manualSelector: true` (see `pin_job_manual_selector`); the source
/// selector and pod-template labels are kept verbatim.
pub fn prepare_for_create(source: &Value, res: &DiscoveredResource) -> Result<Value, MirrorError> {
    let mut out = source.clone();
    ensure_type_meta(&mut out, res);
    let map = out
        .as_object_mut()
        .ok_or_else(|| MirrorError::codec("source object is not a JSON object"))?;

    if res.is_crd() || res.has_status {
        map.remove("status");
    }
    if res.is_batch_job() {
        pin_job_manual_selector(map);
    }

    let meta = map
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
        .ok_or_else(|| MirrorError::codec("source object missing metadata object"))?;
    strip_server_metadata(meta, true);
    if res.is_crd() {
        strip_crd_cleanup_finalizer(meta);
    }

    Ok(out)
}

/// Prepares a source JSON object for target `PUT` (update) given the current
/// live `target` object on the destination cluster.
///
/// Injects target's `metadata.resourceVersion` (required for optimistic
/// concurrency and `unconditional_update = false` kinds), preserves target's
/// `status` field so the main `PUT` does not spuriously conflict with `/status`,
/// and preserves server-allocated `Service.spec.clusterIP(s)` if omitted by source.
pub fn prepare_for_update(
    source: &Value,
    target: &Value,
    res: &DiscoveredResource,
) -> Result<Value, MirrorError> {
    let mut out = prepare_for_create(source, res)?;
    let target_rv = target
        .get("metadata")
        .and_then(|m| m.get("resourceVersion"))
        .and_then(Value::as_str)
        .unwrap_or("");

    let map = out
        .as_object_mut()
        .ok_or_else(|| MirrorError::codec("prepared object is not a JSON object"))?;

    if let Some(meta) = map.get_mut("metadata").and_then(Value::as_object_mut) {
        if !target_rv.is_empty() {
            meta.insert(
                "resourceVersion".to_owned(),
                Value::String(target_rv.to_owned()),
            );
        }
        // Preserve target's CRD cleanup finalizer if target already owns it.
        if res.is_crd() && target_has_finalizer(target, rk_crd::CLEANUP_FINALIZER) {
            ensure_finalizer(meta, rk_crd::CLEANUP_FINALIZER);
        }
    }

    // Preserve target's existing status in main PUT body when /status is separate.
    if (res.has_status || res.is_crd()) && target.get("status").is_some() {
        if let Some(st) = target.get("status").cloned() {
            map.insert("status".to_owned(), st);
        }
    }

    // Preserve server-allocated Service clusterIP/clusterIPs when source omitted them.
    if res.gvr.group.is_empty() && res.gvr.resource == "services" {
        preserve_service_cluster_ip(map, target);
    }

    Ok(out)
}

/// Prepares a `/status` subresource `PUT` payload using `target`'s latest
/// metadata (`resourceVersion`) and `source`'s `status` object.
///
/// When `source` has no `status` (absent / `null` / `{}`) but `target` still
/// carries one, returns `target` with `status` OMITTED so the `/status`
/// endpoint actually clears the stale target status (P1-7).
///
/// Returns `None` when there is nothing to write or `res.is_crd()`.
pub fn prepare_status_update(
    source: &Value,
    target: &Value,
    res: &DiscoveredResource,
) -> Result<Option<Value>, MirrorError> {
    if !res.has_status || res.is_crd() {
        return Ok(None);
    }
    let src_status = source.get("status").filter(|s| !status_is_empty(Some(s)));
    if src_status.is_none() && status_is_empty(target.get("status")) {
        return Ok(None);
    }

    let mut out = target.clone();
    ensure_type_meta(&mut out, res);
    let map = out
        .as_object_mut()
        .ok_or_else(|| MirrorError::codec("target object is not a JSON object"))?;
    match src_status {
        Some(st) => {
            map.insert("status".to_owned(), st.clone());
        }
        None => {
            map.remove("status");
        }
    }
    Ok(Some(out))
}

/// Produces a copy of `target` with `metadata.finalizers` cleared (and
/// `spec.finalizers` cleared when `clear_spec_finalizers` is `true`, e.g. for
/// `namespaces/finalize`) so deleted source objects never stall in `Terminating`.
pub fn prepare_clear_finalizers(
    target: &Value,
    res: &DiscoveredResource,
    clear_spec_finalizers: bool,
) -> Result<Value, MirrorError> {
    let mut out = target.clone();
    ensure_type_meta(&mut out, res);
    let map = out
        .as_object_mut()
        .ok_or_else(|| MirrorError::codec("target object is not a JSON object"))?;
    if let Some(meta) = map.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.remove("finalizers");
    }
    if clear_spec_finalizers {
        if let Some(spec) = map.get_mut("spec").and_then(Value::as_object_mut) {
            spec.insert("finalizers".to_owned(), Value::Array(Vec::new()));
        }
    }
    Ok(out)
}

/// Canonicalizes a Kubernetes JSON object for semantic equality verification,
/// stripping ONLY server-generated volatile fields (`uid`, `resourceVersion`,
/// `creationTimestamp`, `generation`, `managedFields`, `selfLink`, CRD
/// condition timestamps / `storedVersions` / server cleanup finalizer),
/// replacing a raw `deletionTimestamp` with [`TERMINATING_MARKER`] (lifecycle
/// state only, P1-8) and treating `status: null` / `status: {}` as absent.
///
/// `batch` Jobs whose selector was generated for their OWN uid (every
/// source Job) get the same `spec.manualSelector: true` pin as replay
/// payloads (`pin_job_manual_selector`), so a source Job without it and its
/// mirrored target compare equal. A mirrored target carries the SOURCE uid
/// in its selector under a new uid of its own, so it is compared as stored
/// and a target whose pin was removed still shows as drift.
#[must_use]
pub fn canonicalize_for_compare(obj: &Value, res: &DiscoveredResource) -> Value {
    let mut out = obj.clone();
    ensure_type_meta(&mut out, res);
    if let Some(map) = out.as_object_mut() {
        if res.is_batch_job() && job_selector_bound_to_own_uid(map) {
            pin_job_manual_selector(map);
        }
        if let Some(meta) = map.get_mut("metadata").and_then(Value::as_object_mut) {
            let deleting = meta
                .get("deletionTimestamp")
                .is_some_and(|v| !v.is_null() && v.as_str() != Some(""));
            strip_server_metadata(meta, true);
            if deleting {
                meta.insert(
                    "deletionTimestamp".to_owned(),
                    Value::String(TERMINATING_MARKER.to_owned()),
                );
            }
            if res.is_crd() {
                strip_crd_cleanup_finalizer(meta);
            }
            prune_empty_optional_meta_fields(meta);
        }
        if status_is_empty(map.get("status")) {
            map.remove("status");
        }
        if res.is_crd() {
            normalize_crd_status_for_compare(map);
        }
    }
    out
}

/// Compares the main (non-status when `res.has_status`) semantic body of
/// `source` vs `target` to skip no-op `PUT` writes.
#[must_use]
pub fn main_body_equal(source: &Value, target: &Value, res: &DiscoveredResource) -> bool {
    let mut a = canonicalize_for_compare(source, res);
    let mut b = canonicalize_for_compare(target, res);
    // Lifecycle state cannot be changed by a PUT; it is driven by DELETE.
    for v in [&mut a, &mut b] {
        if let Some(meta) = v.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.remove("deletionTimestamp");
        }
    }
    if res.has_status || res.is_crd() {
        if let Some(m) = a.as_object_mut() {
            m.remove("status");
        }
        if let Some(m) = b.as_object_mut() {
            m.remove("status");
        }
    }
    a == b
}

/// Compares the `status` field of `source` vs `target`.
#[must_use]
pub fn status_equal(source: &Value, target: &Value, res: &DiscoveredResource) -> bool {
    let a = canonicalize_for_compare(source, res);
    let b = canonicalize_for_compare(target, res);
    a.get("status") == b.get("status")
}

/// Computes a bounded list of differing JSON paths between two canonicalized
/// JSON values (`a` = source, `b` = target).
#[must_use]
pub fn diff_json_paths(a: &Value, b: &Value, max_paths: usize) -> Vec<String> {
    let mut out = Vec::new();
    diff_recursive("", a, b, max_paths, &mut out);
    out
}

fn diff_recursive(prefix: &str, a: &Value, b: &Value, max_paths: usize, out: &mut Vec<String>) {
    if out.len() >= max_paths || a == b {
        return;
    }
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            let mut keys: BTreeSet<&str> = BTreeSet::new();
            for k in ma.keys() {
                keys.insert(k.as_str());
            }
            for k in mb.keys() {
                keys.insert(k.as_str());
            }
            for k in keys {
                if out.len() >= max_paths {
                    return;
                }
                let child = if prefix.is_empty() {
                    k.to_owned()
                } else {
                    format!("{prefix}.{k}")
                };
                match (ma.get(k), mb.get(k)) {
                    (Some(va), Some(vb)) => diff_recursive(&child, va, vb, max_paths, out),
                    (Some(_), None) => out.push(format!("{child} (missing on target)")),
                    (None, Some(_)) => out.push(format!("{child} (extra on target)")),
                    (None, None) => {}
                }
            }
        }
        (Value::Array(la), Value::Array(lb)) => {
            let max_len = la.len().max(lb.len());
            for idx in 0..max_len {
                if out.len() >= max_paths {
                    return;
                }
                let child = format!("{prefix}[{idx}]");
                match (la.get(idx), lb.get(idx)) {
                    (Some(va), Some(vb)) => diff_recursive(&child, va, vb, max_paths, out),
                    (Some(_), None) => out.push(format!("{child} (missing on target)")),
                    (None, Some(_)) => out.push(format!("{child} (extra on target)")),
                    (None, None) => {}
                }
            }
        }
        _ => {
            let path = if prefix.is_empty() { "<root>" } else { prefix };
            out.push(path.to_owned());
        }
    }
}

/// Sets `spec.manualSelector: true` on a `batch` Job body that carries a
/// non-null `spec.selector` (every Job read from a live cluster does).
///
/// The source apiserver's `generateSelectorIfNeeded` bound the source Job's
/// `spec.selector.matchLabels` and `spec.template.metadata.labels`
/// (`controller-uid`, `batch.kubernetes.io/controller-uid`) to the SOURCE
/// `metadata.uid`, but the target assigns a NEW uid on create. Unless
/// `manualSelector` is `true`, the target's `validateGeneratedSelector`
/// (`rk_api_batch::validation::validate_job`) then rejects the create with
/// `422`: each template uid label must equal the target uid and the selector
/// is "not auto-generated". With `manualSelector: true` the target skips both
/// selector generation and that check and stores the source selector and
/// template labels verbatim; the remaining `ValidateJobSpec` rules (selector
/// present and matching the template labels) hold because both are copied
/// unchanged, and no rule forbids the `controller-uid` labels themselves.
/// On update `manualSelector` is mutable (only `spec.selector` and most of
/// `spec.template` are immutable, and they are replayed unchanged), and the
/// `/status` strategy resets `spec`, so neither path can trip on the pin.
fn pin_job_manual_selector(map: &mut Map<String, Value>) {
    let Some(spec) = map.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    if spec.get("selector").is_some_and(|s| !s.is_null()) {
        spec.insert("manualSelector".to_owned(), Value::Bool(true));
    }
}

/// Selector labels the apiserver's `generateSelectorIfNeeded` binds to the
/// Job's own `metadata.uid`.
const JOB_CONTROLLER_UID_LABELS: [&str; 2] =
    ["batch.kubernetes.io/controller-uid", "controller-uid"];

/// True when the Job's `spec.selector.matchLabels` carries a controller-uid
/// label equal to its own `metadata.uid`, i.e. the selector was generated
/// for THIS object (a source Job), not replayed from another cluster (a
/// mirrored target, whose labels keep the source uid).
fn job_selector_bound_to_own_uid(map: &Map<String, Value>) -> bool {
    let Some(uid) = map
        .get("metadata")
        .and_then(|m| m.get("uid"))
        .and_then(Value::as_str)
        .filter(|u| !u.is_empty())
    else {
        return false;
    };
    let Some(labels) = map
        .get("spec")
        .and_then(|s| s.get("selector"))
        .and_then(|s| s.get("matchLabels"))
        .and_then(Value::as_object)
    else {
        return false;
    };
    JOB_CONTROLLER_UID_LABELS
        .iter()
        .any(|k| labels.get(*k).and_then(Value::as_str) == Some(uid))
}

fn strip_server_metadata(meta: &mut Map<String, Value>, strip_deletion: bool) {
    for &key in SERVER_MANAGED_META_KEYS {
        meta.remove(key);
    }
    if strip_deletion {
        for &key in DELETION_META_KEYS {
            meta.remove(key);
        }
    }
}

fn strip_crd_cleanup_finalizer(meta: &mut Map<String, Value>) {
    let should_remove = if let Some(arr) = meta.get_mut("finalizers").and_then(Value::as_array_mut)
    {
        arr.retain(|v| v.as_str() != Some(rk_crd::CLEANUP_FINALIZER));
        arr.is_empty()
    } else {
        false
    };
    if should_remove {
        meta.remove("finalizers");
    }
}

fn target_has_finalizer(target: &Value, finalizer: &str) -> bool {
    target
        .get("metadata")
        .and_then(|m| m.get("finalizers"))
        .and_then(Value::as_array)
        .is_some_and(|arr| arr.iter().any(|v| v.as_str() == Some(finalizer)))
}

fn ensure_finalizer(meta: &mut Map<String, Value>, finalizer: &str) {
    let entry = meta
        .entry("finalizers".to_owned())
        .or_insert_with(|| Value::Array(Vec::new()));
    if let Some(arr) = entry.as_array_mut() {
        if !arr.iter().any(|v| v.as_str() == Some(finalizer)) {
            arr.push(Value::String(finalizer.to_owned()));
        }
    }
}

fn prune_empty_optional_meta_fields(meta: &mut Map<String, Value>) {
    for key in ["labels", "annotations"] {
        let is_empty = meta
            .get(key)
            .is_some_and(|v| v.is_null() || v.as_object().is_some_and(Map::is_empty));
        if is_empty {
            meta.remove(key);
        }
    }
    for key in ["finalizers", "ownerReferences"] {
        let is_empty = meta
            .get(key)
            .is_some_and(|v| v.is_null() || v.as_array().is_some_and(Vec::is_empty));
        if is_empty {
            meta.remove(key);
        }
    }
}

fn normalize_crd_status_for_compare(map: &mut Map<String, Value>) {
    let Some(status) = map.get_mut("status").and_then(Value::as_object_mut) else {
        return;
    };
    // `storedVersions` is migration history; the verifier checks target
    // invariants separately instead of comparing it literally (P2-3).
    status.remove("storedVersions");
    if let Some(conds) = status.get_mut("conditions").and_then(Value::as_array_mut) {
        for cond in conds.iter_mut() {
            if let Some(cm) = cond.as_object_mut() {
                cm.remove("lastTransitionTime");
            }
        }
        conds.sort_by(|a, b| {
            let ta = a.get("type").and_then(Value::as_str).unwrap_or("");
            let tb = b.get("type").and_then(Value::as_str).unwrap_or("");
            ta.cmp(tb)
        });
    }
}

fn preserve_service_cluster_ip(out_map: &mut Map<String, Value>, target: &Value) {
    let Some(t_spec) = target.get("spec").and_then(Value::as_object) else {
        return;
    };
    let Some(o_spec) = out_map.get_mut("spec").and_then(Value::as_object_mut) else {
        return;
    };
    let src_ip_empty = o_spec
        .get("clusterIP")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty);
    if src_ip_empty {
        if let Some(ip) = t_spec.get("clusterIP") {
            o_spec.insert("clusterIP".to_owned(), ip.clone());
        }
    }
    let src_ips_empty = o_spec
        .get("clusterIPs")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    if src_ips_empty {
        if let Some(ips) = t_spec.get("clusterIPs") {
            o_spec.insert("clusterIPs".to_owned(), ips.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use rk_client_api::GroupVersionResource;
    use serde_json::{Value, json};

    use crate::discovery::DiscoveredResource;
    use crate::normalize::{
        SOURCE_UID_ANNOTATION, canonicalize_for_compare, diff_json_paths, main_body_equal,
        prepare_for_create, prepare_for_update, prepare_status_update, source_uid_annotation,
        stamp_source_uid, status_equal, strip_source_uid,
    };

    fn cm_res() -> DiscoveredResource {
        DiscoveredResource {
            gvr: GroupVersionResource::core_v1("configmaps"),
            kind: "ConfigMap".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        }
    }

    fn deploy_res() -> DiscoveredResource {
        DiscoveredResource {
            gvr: GroupVersionResource::new("apps", "v1", "deployments"),
            kind: "Deployment".to_owned(),
            namespaced: true,
            has_status: true,
            has_finalize: false,
        }
    }

    #[test]
    fn prepare_strips_server_fields_and_preserves_user_metadata() {
        let src = json!({
            "metadata": {
                "name": "cfg",
                "namespace": "app",
                "uid": "src-uid-1",
                "resourceVersion": "42",
                "generation": 3,
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "managedFields": [{"manager": "kubectl"}],
                "labels": {"env": "prod"},
                "annotations": {"note": "hi"},
                "finalizers": ["example.io/keep"],
                "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "parent", "uid": "p-uid"}]
            },
            "data": {"k": "v"}
        });

        let created = prepare_for_create(&src, &cm_res()).expect("create payload");
        assert_eq!(created["apiVersion"], "v1");
        assert_eq!(created["kind"], "ConfigMap");
        assert!(created["metadata"].get("uid").is_none());
        assert!(created["metadata"].get("resourceVersion").is_none());
        assert!(created["metadata"].get("managedFields").is_none());
        assert_eq!(created["metadata"]["labels"]["env"], "prod");
        assert_eq!(created["metadata"]["annotations"]["note"], "hi");
        assert_eq!(created["metadata"]["finalizers"][0], "example.io/keep");
        assert_eq!(created["metadata"]["ownerReferences"][0]["name"], "parent");

        let target = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "cfg",
                "namespace": "app",
                "uid": "tgt-uid-9",
                "resourceVersion": "99",
                "creationTimestamp": "2026-01-02T00:00:00Z",
                "labels": {"env": "prod"},
                "annotations": {"note": "hi"},
                "finalizers": ["example.io/keep"],
                "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "parent", "uid": "p-uid"}]
            },
            "data": {"k": "v"}
        });
        assert!(main_body_equal(&src, &target, &cm_res()));
        let updated = prepare_for_update(&src, &target, &cm_res()).expect("update payload");
        assert_eq!(updated["metadata"]["resourceVersion"], "99");
    }

    #[test]
    fn status_update_and_diff_paths_work() {
        let res = deploy_res();
        let src = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "default", "resourceVersion": "10"},
            "spec": {"replicas": 2},
            "status": {"readyReplicas": 2}
        });
        let tgt = json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "web", "namespace": "default", "resourceVersion": "55"},
            "spec": {"replicas": 2},
            "status": {"readyReplicas": 1}
        });
        let status_body = prepare_status_update(&src, &tgt, &res)
            .expect("status payload")
            .expect("has status");
        assert_eq!(status_body["metadata"]["resourceVersion"], "55");
        assert_eq!(status_body["status"]["readyReplicas"], 2);

        let ca = canonicalize_for_compare(&src, &res);
        let cb = canonicalize_for_compare(&tgt, &res);
        let diffs = diff_json_paths(&ca, &cb, 16);
        assert_eq!(diffs, vec!["status.readyReplicas"]);
    }

    #[test]
    fn status_clearing_payload_omits_target_status() {
        let res = deploy_res();
        let src = json!({
            "metadata": {"name": "web", "namespace": "default"},
            "spec": {"replicas": 2}
        });
        let tgt = json!({
            "metadata": {"name": "web", "namespace": "default", "resourceVersion": "7"},
            "spec": {"replicas": 2},
            "status": {"readyReplicas": 2}
        });
        assert!(!status_equal(&src, &tgt, &res));
        let body = prepare_status_update(&src, &tgt, &res)
            .expect("payload")
            .expect("clearing payload");
        assert!(body.get("status").is_none());
        assert_eq!(body["metadata"]["resourceVersion"], "7");

        let cleared = json!({"metadata": {"name": "web"}, "status": {}});
        assert!(status_equal(&src, &cleared, &res));
        assert!(
            prepare_status_update(&src, &cleared, &res)
                .expect("payload")
                .is_none()
        );
    }

    #[test]
    fn deletion_lifecycle_compares_state_not_timestamps() {
        let res = cm_res();
        let a = json!({"metadata": {"name": "x", "namespace": "n",
            "deletionTimestamp": "2026-01-01T00:00:00Z", "deletionGracePeriodSeconds": 0}});
        let b = json!({"metadata": {"name": "x", "namespace": "n",
            "deletionTimestamp": "2026-02-02T00:00:00Z", "deletionGracePeriodSeconds": 30}});
        let live = json!({"metadata": {"name": "x", "namespace": "n"}});
        assert_eq!(
            canonicalize_for_compare(&a, &res),
            canonicalize_for_compare(&b, &res)
        );
        assert_ne!(
            canonicalize_for_compare(&a, &res),
            canonicalize_for_compare(&live, &res)
        );
        assert!(main_body_equal(&a, &live, &res));
    }

    #[test]
    fn source_uid_annotation_roundtrip() {
        let mut obj = json!({"metadata": {"name": "x", "uid": "src-1"}});
        stamp_source_uid(&mut obj);
        assert_eq!(source_uid_annotation(&obj), Some("src-1"));
        assert_eq!(
            obj["metadata"]["annotations"][SOURCE_UID_ANNOTATION],
            "src-1"
        );
        strip_source_uid(&mut obj);
        assert!(obj["metadata"].get("annotations").is_none());
    }

    fn job_res() -> DiscoveredResource {
        DiscoveredResource {
            gvr: GroupVersionResource::new("batch", "v1", "jobs"),
            kind: "Job".to_owned(),
            namespaced: true,
            has_status: true,
            has_finalize: false,
        }
    }

    const SRC_JOB_UID: &str = "8d0c6f0e-41a7-4a2b-9c3d-5e0f00000001";
    const TGT_JOB_UID: &str = "f00dbeef-0000-4000-8000-000000000002";
    const JOB_NAME: &str = "backup-29412345";

    /// A completed CronJob-spawned Job exactly as the source (K3s) serves it:
    /// `spec.selector` and the template labels bound to the SOURCE uid by the
    /// source apiserver's generated selector, `spec.manualSelector` unset.
    fn cronjob_spawned_job() -> Value {
        let uid_labels = json!({
            "batch.kubernetes.io/controller-uid": SRC_JOB_UID,
            "batch.kubernetes.io/job-name": JOB_NAME,
            "controller-uid": SRC_JOB_UID,
            "job-name": JOB_NAME
        });
        json!({
            "apiVersion": "batch/v1",
            "kind": "Job",
            "metadata": {
                "name": JOB_NAME,
                "namespace": "ops",
                "uid": SRC_JOB_UID,
                "resourceVersion": "812345",
                "generation": 1,
                "creationTimestamp": "2026-12-07T03:00:00Z",
                "labels": uid_labels,
                "annotations": {
                    "batch.kubernetes.io/cronjob-scheduled-timestamp": "2026-12-07T03:00:00Z"
                },
                "ownerReferences": [{
                    "apiVersion": "batch/v1",
                    "kind": "CronJob",
                    "name": "backup",
                    "uid": "5b6e1a2c-0000-4000-8000-00000000cafe",
                    "controller": true,
                    "blockOwnerDeletion": true
                }]
            },
            "spec": {
                "parallelism": 1,
                "completions": 1,
                "backoffLimit": 6,
                "completionMode": "NonIndexed",
                "suspend": false,
                "podReplacementPolicy": "TerminatingOrFailed",
                "selector": {
                    "matchLabels": {"batch.kubernetes.io/controller-uid": SRC_JOB_UID}
                },
                "template": {
                    "metadata": {"labels": uid_labels},
                    "spec": {
                        "restartPolicy": "OnFailure",
                        "containers": [{
                            "name": "backup",
                            "image": "busybox:1.36",
                            "command": ["sh", "-c", "true"]
                        }]
                    }
                }
            },
            "status": {
                "startTime": "2026-12-07T03:00:00Z",
                "completionTime": "2026-12-07T03:00:09Z",
                "succeeded": 1,
                "ready": 0,
                "terminating": 0,
                "uncountedTerminatedPods": {},
                "conditions": [
                    {"type": "SuccessCriteriaMet", "status": "True"},
                    {"type": "Complete", "status": "True"}
                ]
            }
        })
    }

    /// What the target stores for a create of `body`: a NEW uid and
    /// server-assigned metadata, plus the mirrored `status`.
    fn stored_on_target(body: &Value, status: &Value) -> Value {
        let mut out = body.clone();
        out["metadata"]["uid"] = json!(TGT_JOB_UID);
        out["metadata"]["resourceVersion"] = json!("17");
        out["metadata"]["generation"] = json!(1);
        out["metadata"]["creationTimestamp"] = json!("2026-12-07T04:10:00Z");
        out["status"] = status.clone();
        out
    }

    #[test]
    fn job_create_pins_manual_selector_and_keeps_selector_and_labels_verbatim() {
        let res = job_res();
        let src = cronjob_spawned_job();
        let created = prepare_for_create(&src, &res).expect("create payload");

        // Only `spec.manualSelector` is added; selector and template labels
        // (bound to the SOURCE uid) are replayed verbatim.
        let mut expected_spec = src["spec"].clone();
        expected_spec["manualSelector"] = json!(true);
        assert_eq!(created["spec"], expected_spec);
        assert_eq!(created["spec"]["selector"], src["spec"]["selector"]);
        assert_eq!(
            created["spec"]["template"]["metadata"]["labels"],
            src["spec"]["template"]["metadata"]["labels"]
        );
        assert_eq!(created["metadata"]["labels"], src["metadata"]["labels"]);
        assert_eq!(
            created["metadata"]["ownerReferences"],
            src["metadata"]["ownerReferences"]
        );
        // Server-managed metadata and the status subresource are not replayed.
        assert!(created["metadata"].get("uid").is_none());
        assert!(created["metadata"].get("resourceVersion").is_none());
        assert!(created.get("status").is_none());
        // The source object itself is never modified.
        assert!(src["spec"].get("manualSelector").is_none());

        // An explicit `manualSelector: false` (the defaulted value) is pinned too.
        let mut defaulted = src.clone();
        defaulted["spec"]["manualSelector"] = json!(false);
        let created = prepare_for_create(&defaulted, &res).expect("create payload");
        assert_eq!(created["spec"]["manualSelector"], json!(true));

        // A selector-less manifest is left for the target to generate.
        let mut bare = src.clone();
        if let Some(spec) = bare["spec"].as_object_mut() {
            spec.remove("selector");
        }
        let created = prepare_for_create(&bare, &res).expect("create payload");
        assert!(created["spec"].get("manualSelector").is_none());
    }

    #[test]
    fn mirrored_job_compares_equal_with_zero_drift_and_no_update_loop() {
        let res = job_res();
        let src = cronjob_spawned_job();
        let created = prepare_for_create(&src, &res).expect("create payload");
        let tgt = stored_on_target(&created, &src["status"]);
        assert_eq!(tgt["spec"]["manualSelector"], json!(true));

        // Reconcile: neither a main `PUT` nor a `/status` `PUT` is due.
        assert!(main_body_equal(&src, &tgt, &res));
        assert!(status_equal(&src, &tgt, &res));
        // Verify: zero drifted paths, also against a source that carries the
        // defaulted `manualSelector: false`.
        let ct = canonicalize_for_compare(&tgt, &res);
        assert_eq!(ct["spec"]["manualSelector"], json!(true));
        let mut defaulted = src.clone();
        defaulted["spec"]["manualSelector"] = json!(false);
        for source in [&src, &defaulted] {
            let cs = canonicalize_for_compare(source, &res);
            assert!(diff_json_paths(&cs, &ct, 16).is_empty(), "{cs} vs {ct}");
            assert!(main_body_equal(source, &tgt, &res));
        }
        // Canonicalization is idempotent (stable across reconciles).
        assert_eq!(canonicalize_for_compare(&ct, &res), ct);

        // A target whose pin was dropped is real drift that the mirror heals.
        let mut unpinned = tgt.clone();
        unpinned["spec"]["manualSelector"] = json!(false);
        assert!(!main_body_equal(&src, &unpinned, &res));
        let diffs = diff_json_paths(
            &canonicalize_for_compare(&src, &res),
            &canonicalize_for_compare(&unpinned, &res),
            16,
        );
        assert_eq!(diffs, vec!["spec.manualSelector"]);
        // Same for a target whose pin is absent rather than `false`.
        let mut bare = tgt.clone();
        if let Some(spec) = bare["spec"].as_object_mut() {
            spec.remove("manualSelector");
        }
        assert!(!main_body_equal(&src, &bare, &res));
    }

    #[test]
    fn job_update_and_status_payloads_keep_immutable_selector_fields() {
        let res = job_res();
        let src = cronjob_spawned_job();
        let created = prepare_for_create(&src, &res).expect("create payload");
        let tgt = stored_on_target(&created, &json!({}));
        let tgt_rv = &tgt["metadata"]["resourceVersion"];

        // Mutable spec change on the source (e.g. `kubectl patch --type=merge`).
        let mut changed = src.clone();
        changed["spec"]["activeDeadlineSeconds"] = json!(600);
        assert!(!main_body_equal(&changed, &tgt, &res));
        let put = prepare_for_update(&changed, &tgt, &res).expect("update payload");
        assert_eq!(&put["metadata"]["resourceVersion"], tgt_rv);
        assert_eq!(put["spec"]["activeDeadlineSeconds"], json!(600));
        // Immutable on update: replayed exactly as stored on target.
        let (put_spec, tgt_spec) = (&put["spec"], &tgt["spec"]);
        assert_eq!(put_spec["manualSelector"], tgt_spec["manualSelector"]);
        assert_eq!(put_spec["selector"], tgt_spec["selector"]);
        assert_eq!(put_spec["template"], tgt_spec["template"]);
        // Applying the PUT converges: no further main-body write.
        let mut after = put.clone();
        after["metadata"]["resourceVersion"] = json!("18");
        after["metadata"]["uid"] = json!(TGT_JOB_UID);
        assert!(main_body_equal(&changed, &after, &res));

        // `/status` replay: built on the target object, spec untouched.
        let body = prepare_status_update(&src, &tgt, &res)
            .expect("status payload")
            .expect("status differs");
        assert_eq!(body["status"], src["status"]);
        assert_eq!(body["spec"], tgt["spec"]);
        assert_eq!(&body["metadata"]["resourceVersion"], tgt_rv);
    }

    #[test]
    fn manual_selector_pin_is_limited_to_batch_jobs() {
        let selector = json!({"matchLabels": {"controller-uid": SRC_JOB_UID}});
        let cronjob_res = DiscoveredResource {
            gvr: GroupVersionResource::new("batch", "v1", "cronjobs"),
            kind: "CronJob".to_owned(),
            namespaced: true,
            has_status: true,
            has_finalize: false,
        };
        let crd_jobs_res = DiscoveredResource {
            gvr: GroupVersionResource::new("example.io", "v1", "jobs"),
            kind: "Job".to_owned(),
            namespaced: true,
            has_status: false,
            has_finalize: false,
        };
        let cases = [
            (
                deploy_res(),
                json!({"metadata": {"name": "web", "namespace": "default"},
                    "spec": {"replicas": 1, "selector": selector}}),
            ),
            (
                cronjob_res,
                json!({"metadata": {"name": "backup", "namespace": "ops"},
                    "spec": {"schedule": "0 3 * * *",
                        "jobTemplate": {"spec": {"template": {"spec": {}}}}}}),
            ),
            (
                crd_jobs_res,
                json!({"metadata": {"name": "x", "namespace": "ops"},
                    "spec": {"selector": selector}}),
            ),
        ];
        for (res, obj) in cases {
            assert!(!res.is_batch_job(), "{:?}", res.gvr);
            let created = prepare_for_create(&obj, &res).expect("create payload");
            assert_eq!(created["spec"], obj["spec"], "{:?}", res.gvr);
            let canon = canonicalize_for_compare(&obj, &res);
            assert_eq!(canon["spec"], obj["spec"], "{:?}", res.gvr);
        }
        assert!(job_res().is_batch_job());
        let mut other_version = job_res();
        other_version.gvr = GroupVersionResource::new("batch", "v2", "jobs");
        assert!(other_version.is_batch_job());
    }
}
