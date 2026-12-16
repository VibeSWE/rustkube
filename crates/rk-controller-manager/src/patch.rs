//! Targeted RFC 7386 JSON Merge Patch helpers with optimistic-concurrency
//! (`metadata.resourceVersion` + `metadata.uid`) preconditions.
//!
//! Sending minimal JSON Merge Patches instead of full-object `PUT`s avoids
//! re-uploading unchanged `spec`, `status`, and `managedFields` payloads (often
//! 10–30 KiB on `Node` objects and several KiB on `Pod`, `ReplicaSet`,
//! `PersistentVolume`, and `PersistentVolumeClaim` objects) while preserving
//! exact Kubernetes `409 Conflict` CAS preconditions on `rk-apiserver`,
//! upstream `kube-apiserver`, and test fakes.

use std::collections::BTreeMap;

use rk_api_meta::schema::Message;
use rk_api_meta::{ObjectMeta, OwnerReference};
use rk_client_api::{
    NamespaceScope, PatchBody, PatchOptions, RawObject, RequestContext, ResourceObject,
};
use rk_controller_runtime::{ControllerError, WriteSink};
use serde_json::{Map, Value};

use crate::resource::{ApiKind, Kube};
use crate::util::client_err;

/// Builds a `metadata` JSON map containing the optimistic-concurrency
/// preconditions (`resourceVersion` and `uid`, each when non-empty) from
/// `meta`.
#[must_use]
pub(crate) fn meta_precondition(meta: &ObjectMeta) -> Map<String, Value> {
    let mut m = Map::new();
    if !meta.resource_version.is_empty() {
        m.insert(
            "resourceVersion".to_owned(),
            Value::String(meta.resource_version.clone()),
        );
    }
    if !meta.uid.is_empty() {
        m.insert("uid".to_owned(), Value::String(meta.uid.clone()));
    }
    m
}

/// Encodes any Kubernetes [`Message`] to a canonical JSON [`Value`].
pub(crate) fn encode_message_value<M: Message>(msg: &M) -> Result<Value, ControllerError> {
    let mut buf = Vec::new();
    rk_wire::encode_json(msg, &mut buf)
        .map_err(|e| ControllerError::reconcile(format!("encode patch message: {e}")))?;
    serde_json::from_slice(&buf)
        .map_err(|e| ControllerError::reconcile(format!("parse patch message json: {e}")))
}

/// Encodes a slice of Kubernetes [`Message`] items to a JSON [`Value::Array`].
pub(crate) fn encode_message_array<M: Message>(items: &[M]) -> Result<Value, ControllerError> {
    let mut arr = Vec::with_capacity(items.len());
    for item in items {
        arr.push(encode_message_value(item)?);
    }
    Ok(Value::Array(arr))
}

/// Computes an RFC 7386 JSON Merge Patch transforming `old` into `new`.
///
/// Keys present in `old` but absent in `new` (for example fields reset to
/// their zero/default value and omitted by proto-JSON encoding) are emitted as
/// explicit `null`s so the merge patch deletes them; unchanged fields are
/// omitted.
#[must_use]
pub(crate) fn json_merge_diff(old: &Value, new: &Value) -> Value {
    match (old, new) {
        (Value::Object(old_map), Value::Object(new_map)) => {
            let mut diff = Map::new();
            for k in old_map.keys() {
                if !new_map.contains_key(k) {
                    diff.insert(k.clone(), Value::Null);
                }
            }
            for (k, new_v) in new_map {
                match old_map.get(k) {
                    Some(old_v) if old_v == new_v => {}
                    Some(old_v) => {
                        diff.insert(k.clone(), json_merge_diff(old_v, new_v));
                    }
                    None => {
                        diff.insert(k.clone(), new_v.clone());
                    }
                }
            }
            Value::Object(diff)
        }
        _ => new.clone(),
    }
}

/// Computes an RFC 7386 JSON Merge Patch map for a string map (annotations or
/// labels): changed/added entries map to strings, removed entries map to
/// `null`. Returns `None` when the maps are identical.
#[must_use]
pub(crate) fn string_map_diff(
    before: Option<&BTreeMap<String, String>>,
    after: Option<&BTreeMap<String, String>>,
) -> Option<Map<String, Value>> {
    let mut diff = Map::new();
    if let Some(b) = before {
        for (k, old_v) in b {
            match after.and_then(|a| a.get(k)) {
                Some(new_v) if new_v == old_v => {}
                Some(new_v) => {
                    diff.insert(k.clone(), Value::String(new_v.clone()));
                }
                None => {
                    diff.insert(k.clone(), Value::Null);
                }
            }
        }
    }
    if let Some(a) = after {
        for (k, new_v) in a {
            if before.is_none_or(|b| !b.contains_key(k)) {
                diff.insert(k.clone(), Value::String(new_v.clone()));
            }
        }
    }
    (!diff.is_empty()).then_some(diff)
}

/// Serializes a JSON root object map into patch bytes.
pub(crate) fn encode_root(root: Map<String, Value>) -> Result<Vec<u8>, ControllerError> {
    serde_json::to_vec(&Value::Object(root))
        .map_err(|e| ControllerError::reconcile(format!("encode merge patch: {e}")))
}

/// Resolves the [`NamespaceScope`] of `T` from `meta`.
#[must_use]
pub(crate) fn scope_of<T: ApiKind>(meta: &ObjectMeta) -> NamespaceScope {
    if T::NAMESPACED {
        NamespaceScope::namespaced(meta.namespace.clone())
    } else {
        NamespaceScope::Cluster
    }
}

/// Decodes the full object returned by a `PATCH` / `PATCH /status` write.
///
/// Real API servers and `FakeServer` always return the full merged object.
/// `DryRunWriteSink` echoes the raw patch bytes back verbatim; when the
/// response body is byte-identical to `sent`, `fallback` constructs the
/// expected post-patch object with the returned `resourceVersion`.
pub(crate) fn decode_patched<T: ApiKind>(
    raw: &RawObject,
    sent: &[u8],
    fallback: impl FnOnce() -> Kube<T>,
) -> Result<Kube<T>, ControllerError> {
    if raw.body.bytes.as_ref() == sent {
        let mut obj = fallback();
        if !raw.resource_version.is_empty() {
            obj.meta_mut()
                .resource_version
                .clone_from(&raw.resource_version);
        }
        return Ok(obj);
    }
    Kube::<T>::decode(&raw.body).map_err(client_err)
}

/// Builds an RFC 7386 Merge Patch adding or removing `finalizer` in
/// `metadata.finalizers` with `resourceVersion` + `uid` CAS preconditions.
pub(crate) fn finalizers_patch_bytes(
    meta: &ObjectMeta,
    finalizer: &str,
    add: bool,
) -> Result<Vec<u8>, ControllerError> {
    let mut fins: Vec<Value> = if add {
        let mut v: Vec<Value> = meta
            .finalizers
            .iter()
            .map(|f| Value::String(f.clone()))
            .collect();
        if !meta.finalizers.iter().any(|f| f == finalizer) {
            v.push(Value::String(finalizer.to_owned()));
        }
        v
    } else {
        meta.finalizers
            .iter()
            .filter(|f| f.as_str() != finalizer)
            .map(|f| Value::String(f.clone()))
            .collect()
    };
    let mut m = meta_precondition(meta);
    m.insert(
        "finalizers".to_owned(),
        Value::Array(core::mem::take(&mut fins)),
    );
    let mut root = Map::new();
    root.insert("metadata".to_owned(), Value::Object(m));
    encode_root(root)
}

/// Patches `metadata.finalizers` on `obj` (adding or removing `finalizer`),
/// guarded by `resourceVersion` + `uid` CAS preconditions.
pub(crate) async fn patch_finalizers<S: WriteSink, T: ApiKind>(
    sink: &S,
    request: &RequestContext,
    meta: &ObjectMeta,
    finalizer: &str,
    add: bool,
) -> Result<RawObject, ControllerError> {
    let bytes = finalizers_patch_bytes(meta, finalizer, add)?;
    let scope = scope_of::<T>(meta);
    sink.patch_typed::<Kube<T>>(
        request,
        scope,
        &meta.name,
        PatchBody::merge_patch(bytes),
        &PatchOptions::default(),
    )
    .await
}

/// Builds an RFC 7386 Merge Patch replacing `metadata.ownerReferences` with
/// `resourceVersion` + `uid` CAS preconditions.
pub(crate) fn owner_references_patch_bytes(
    meta: &ObjectMeta,
    refs: &[OwnerReference],
) -> Result<Vec<u8>, ControllerError> {
    let mut m = meta_precondition(meta);
    m.insert("ownerReferences".to_owned(), encode_message_array(refs)?);
    let mut root = Map::new();
    root.insert("metadata".to_owned(), Value::Object(m));
    encode_root(root)
}

/// Patches `metadata.ownerReferences` on `obj` and returns the updated object.
pub(crate) async fn patch_owner_references<S: WriteSink, T: ApiKind>(
    sink: &S,
    request: &RequestContext,
    obj: &Kube<T>,
    refs: &[OwnerReference],
) -> Result<Kube<T>, ControllerError> {
    let bytes = owner_references_patch_bytes(obj.meta(), refs)?;
    let scope = scope_of::<T>(obj.meta());
    let raw = sink
        .patch_typed::<Kube<T>>(
            request,
            scope,
            &obj.meta().name,
            PatchBody::merge_patch(bytes.clone()),
            &PatchOptions::default(),
        )
        .await?;
    decode_patched(&raw, &bytes, || {
        let mut copy = obj.clone();
        copy.meta_mut().owner_references = refs.to_vec();
        copy
    })
}

/// Builds an RFC 7386 Merge Patch for `/status` containing ONLY the changed
/// fields between `old_status` and `new_status` (plus optional metadata
/// annotation diff, e.g. Deployment's revision annotation) and
/// `resourceVersion` + `uid` CAS preconditions.
pub(crate) fn status_diff_patch_bytes<M: Message>(
    meta: &ObjectMeta,
    old_status: &M,
    new_status: &M,
    ann_diff: Option<Map<String, Value>>,
) -> Result<Vec<u8>, ControllerError> {
    let old_val = encode_message_value(old_status)?;
    let new_val = encode_message_value(new_status)?;
    let status_diff = json_merge_diff(&old_val, &new_val);
    let mut m = meta_precondition(meta);
    if let Some(ann) = ann_diff {
        m.insert("annotations".to_owned(), Value::Object(ann));
    }
    let mut root = Map::new();
    root.insert("metadata".to_owned(), Value::Object(m));
    if status_diff != Value::Object(Map::new()) {
        root.insert("status".to_owned(), status_diff);
    }
    encode_root(root)
}

/// Sends a targeted `PATCH /status` with `bytes` and returns the decoded
/// updated object (falling back to `fallback` on dry-run echo).
pub(crate) async fn send_status_patch<S: WriteSink, T: ApiKind>(
    sink: &S,
    request: &RequestContext,
    meta: &ObjectMeta,
    bytes: Vec<u8>,
    fallback: impl FnOnce() -> Kube<T>,
) -> Result<Kube<T>, ControllerError> {
    let scope = scope_of::<T>(meta);
    let raw = sink
        .patch_status::<Kube<T>>(
            request,
            scope,
            &meta.name,
            PatchBody::merge_patch(bytes.clone()),
            &PatchOptions::default(),
        )
        .await?;
    decode_patched(&raw, &bytes, fallback)
}

/// Sends a targeted `PATCH` on the main resource with `bytes` and returns the
/// decoded updated object (falling back to `fallback` on dry-run echo).
pub(crate) async fn send_object_patch<S: WriteSink, T: ApiKind>(
    sink: &S,
    request: &RequestContext,
    meta: &ObjectMeta,
    bytes: Vec<u8>,
    fallback: impl FnOnce() -> Kube<T>,
) -> Result<Kube<T>, ControllerError> {
    let scope = scope_of::<T>(meta);
    let raw = sink
        .patch_typed::<Kube<T>>(
            request,
            scope,
            &meta.name,
            PatchBody::merge_patch(bytes.clone()),
            &PatchOptions::default(),
        )
        .await?;
    decode_patched(&raw, &bytes, fallback)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;
    use rk_api_apps::{Deployment, DeploymentStatus, ReplicaSet, ReplicaSetStatus};
    use rk_api_core::{
        Container, ContainerImage, EnvVar, Node, NodeCondition, PersistentVolume,
        PersistentVolumeClaim, Pod, Taint, Volume, VolumeMount,
    };
    use rk_api_meta::{ManagedFieldsEntry, Time};

    fn heavy_managed_fields(count: usize) -> Vec<ManagedFieldsEntry> {
        (0..count)
            .map(|i| ManagedFieldsEntry {
                manager: format!("kube-controller-manager-{i}"),
                operation: "Update".to_owned(),
                api_version: "v1".to_owned(),
                fields_type: "FieldsV1".to_owned(),
                fields_v1: Some(rk_api_meta::FieldsV1::new(
                    br#"{"f:metadata":{"f:annotations":{},"f:labels":{}},"f:spec":{"f:containers":{},"f:volumes":{}}}"#.to_vec(),
                )),
                ..ManagedFieldsEntry::default()
            })
            .collect()
    }

    fn json_len<M: Message>(msg: &M) -> usize {
        let mut buf = Vec::new();
        rk_wire::encode_json(msg, &mut buf).unwrap();
        buf.len()
    }

    #[test]
    fn json_merge_diff_emits_null_for_cleared_fields_and_omits_unchanged() {
        let old = ReplicaSetStatus {
            replicas: 3,
            fully_labeled_replicas: 3,
            ready_replicas: 3,
            available_replicas: 3,
            observed_generation: 2,
            ..ReplicaSetStatus::default()
        };
        let new = ReplicaSetStatus {
            replicas: 1,
            fully_labeled_replicas: 1,
            ready_replicas: 0,
            available_replicas: 0,
            observed_generation: 2,
            ..ReplicaSetStatus::default()
        };
        let meta = ObjectMeta {
            name: "web-rs".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-rs-1".to_owned(),
            resource_version: "42".to_owned(),
            ..ObjectMeta::default()
        };
        let patch = status_diff_patch_bytes(&meta, &old, &new, None).unwrap();
        let val: Value = serde_json::from_slice(&patch).unwrap();
        assert_eq!(val["metadata"]["resourceVersion"], "42");
        assert_eq!(val["metadata"]["uid"], "uid-rs-1");
        assert_eq!(val["status"]["replicas"], 1);
        assert_eq!(val["status"]["fullyLabeledReplicas"], 1);
        assert!(val["status"]["readyReplicas"].is_null());
        assert!(val["status"]["availableReplicas"].is_null());
        assert!(val["status"].get("observedGeneration").is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn targeted_patches_achieve_over_60_percent_payload_reduction() {
        // 1. Realistic Node with 40 cached images + managedFields (~10+ KiB).
        let mut node = Node {
            metadata: ObjectMeta {
                name: "worker-1".to_owned(),
                uid: "node-uid-1".to_owned(),
                resource_version: "100".to_owned(),
                managed_fields: heavy_managed_fields(6),
                ..ObjectMeta::default()
            },
            ..Node::default()
        };
        for i in 0..40 {
            node.status.images.push(ContainerImage {
                names: Some(vec![
                    format!("registry.k8s.io/prod/service-{i}@sha256:{i:064x}"),
                    format!("registry.k8s.io/prod/service-{i}:v1.37.{i}"),
                ]),
                size_bytes: 120_000_000,
            });
        }
        node.status.conditions.push(NodeCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_heartbeat_time: Time::from_unix_seconds(1_700_000_000),
            last_transition_time: Time::from_unix_seconds(1_700_000_000),
            reason: "KubeletReady".to_owned(),
            message: "kubelet is posting ready status".to_owned(),
        });
        let taint = Taint {
            key: "node.kubernetes.io/not-ready".to_owned(),
            effect: "NoSchedule".to_owned(),
            ..Taint::default()
        };
        let mut full_node = node.clone();
        full_node.spec.taints.push(taint.clone());
        let full_node_bytes = json_len(&full_node);
        let mut spec = Map::new();
        spec.insert("taints".to_owned(), encode_message_array(&[taint]).unwrap());
        let mut root = Map::new();
        root.insert(
            "metadata".to_owned(),
            Value::Object(meta_precondition(&node.metadata)),
        );
        root.insert("spec".to_owned(), Value::Object(spec));
        let patch_node_bytes = encode_root(root).unwrap().len();
        assert!(
            patch_node_bytes * 100 <= full_node_bytes * 40,
            "node taint patch {patch_node_bytes}B must be <=40% of full PUT {full_node_bytes}B"
        );

        // 2. Realistic PVC & PV finalizer protection patch.
        let mut pvc = PersistentVolumeClaim {
            metadata: ObjectMeta {
                name: "data-0".to_owned(),
                namespace: "prod".to_owned(),
                uid: "pvc-uid-1".to_owned(),
                resource_version: "55".to_owned(),
                managed_fields: heavy_managed_fields(4),
                ..ObjectMeta::default()
            },
            ..PersistentVolumeClaim::default()
        };
        pvc.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        pvc.spec.storage_class_name = Some("fast-ssd".to_owned());
        pvc.spec.volume_name = "pv-fast-ssd-001".to_owned();
        let full_pvc_bytes = json_len(&pvc);
        let patch_pvc_bytes =
            finalizers_patch_bytes(&pvc.metadata, "kubernetes.io/pvc-protection", true)
                .unwrap()
                .len();
        assert!(
            patch_pvc_bytes * 100 <= full_pvc_bytes * 40,
            "pvc finalizer patch {patch_pvc_bytes}B must be <=40% of full PUT {full_pvc_bytes}B"
        );

        let mut pv = PersistentVolume {
            metadata: ObjectMeta {
                name: "pv-fast-ssd-001".to_owned(),
                uid: "pv-uid-1".to_owned(),
                resource_version: "77".to_owned(),
                managed_fields: heavy_managed_fields(4),
                ..ObjectMeta::default()
            },
            ..PersistentVolume::default()
        };
        pv.spec.storage_class_name = "fast-ssd".to_owned();
        pv.spec.access_modes = vec!["ReadWriteOnce".to_owned()];
        let full_pv_bytes = json_len(&pv);
        let patch_pv_bytes =
            finalizers_patch_bytes(&pv.metadata, "kubernetes.io/pv-protection", true)
                .unwrap()
                .len();
        assert!(
            patch_pv_bytes * 100 <= full_pv_bytes * 40,
            "pv finalizer patch {patch_pv_bytes}B must be <=40% of full PUT {full_pv_bytes}B"
        );

        // 3. Realistic Pod ownerReference adoption + ReplicaSet/Deployment status patch.
        let mut pod = Pod {
            metadata: ObjectMeta {
                name: "web-0".to_owned(),
                namespace: "prod".to_owned(),
                uid: "pod-uid-1".to_owned(),
                resource_version: "88".to_owned(),
                managed_fields: heavy_managed_fields(4),
                ..ObjectMeta::default()
            },
            ..Pod::default()
        };
        pod.spec.containers = Some(vec![Container {
            name: "app".to_owned(),
            image: "registry.k8s.io/prod/web:v1.37.0".to_owned(),
            env: (0..10)
                .map(|i| EnvVar {
                    name: format!("CONFIG_VAR_{i}"),
                    value: format!("value-for-config-var-{i}"),
                    ..EnvVar::default()
                })
                .collect(),
            volume_mounts: vec![VolumeMount {
                name: "config".to_owned(),
                mount_path: "/etc/app/config".to_owned(),
                ..VolumeMount::default()
            }],
            ..Container::default()
        }]);
        pod.spec.volumes.push(Volume {
            name: "config".to_owned(),
            ..Volume::default()
        });
        let owner = OwnerReference {
            api_version: "apps/v1".to_owned(),
            kind: "ReplicaSet".to_owned(),
            name: "web-rs".to_owned(),
            uid: "rs-uid-1".to_owned(),
            controller: Some(true),
            block_owner_deletion: Some(true),
        };
        let full_pod_bytes = json_len(&pod);
        let patch_pod_bytes = owner_references_patch_bytes(&pod.metadata, &[owner])
            .unwrap()
            .len();
        assert!(
            patch_pod_bytes * 100 <= full_pod_bytes * 40,
            "pod ownerRef patch {patch_pod_bytes}B must be <=40% of full PUT {full_pod_bytes}B"
        );

        let mut rs = ReplicaSet {
            metadata: ObjectMeta {
                name: "web-rs".to_owned(),
                namespace: "prod".to_owned(),
                uid: "rs-uid-1".to_owned(),
                resource_version: "99".to_owned(),
                managed_fields: heavy_managed_fields(4),
                ..ObjectMeta::default()
            },
            ..ReplicaSet::default()
        };
        rs.spec.template.spec = pod.spec.clone();
        let new_rs_status = ReplicaSetStatus {
            replicas: 3,
            ready_replicas: 3,
            available_replicas: 3,
            observed_generation: 1,
            ..ReplicaSetStatus::default()
        };
        let full_rs_bytes = json_len(&rs);
        let patch_rs_bytes =
            status_diff_patch_bytes(&rs.metadata, &rs.status, &new_rs_status, None)
                .unwrap()
                .len();
        assert!(
            patch_rs_bytes * 100 <= full_rs_bytes * 40,
            "rs status patch {patch_rs_bytes}B must be <=40% of full PUT {full_rs_bytes}B"
        );

        let mut dep = Deployment {
            metadata: ObjectMeta {
                name: "web".to_owned(),
                namespace: "prod".to_owned(),
                uid: "dep-uid-1".to_owned(),
                resource_version: "101".to_owned(),
                managed_fields: heavy_managed_fields(4),
                ..ObjectMeta::default()
            },
            ..Deployment::default()
        };
        dep.spec.template.spec = pod.spec;
        let new_dep_status = DeploymentStatus {
            replicas: 3,
            updated_replicas: 3,
            ready_replicas: 3,
            available_replicas: 3,
            observed_generation: 1,
            ..DeploymentStatus::default()
        };
        let full_dep_bytes = json_len(&dep);
        let patch_dep_bytes =
            status_diff_patch_bytes(&dep.metadata, &dep.status, &new_dep_status, None)
                .unwrap()
                .len();
        assert!(
            patch_dep_bytes * 100 <= full_dep_bytes * 40,
            "deployment status patch {patch_dep_bytes}B must be <=40% of full PUT {full_dep_bytes}B"
        );
    }
}
