//! `NodeRestriction` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/kubernetes/plugin/pkg/admission/noderestriction/admission.go`:
//! * Applies ONLY to callers authenticated with BOTH username `system:node:<node_name>`
//!   AND group `system:nodes` (matching `nodeidentifier.NewDefaultNodeIdentifier()`).
//! * Enforces Node self-isolation: forbids modifying any other Node, requires typed
//!   `old_object` on ALL Node updates (including `/status`), enforces taint immutability,
//!   ownerReference immutability, `spec.configSource` immutability, and restricted-label
//!   checks (parsing label namespaces strictly on `'/'`) on both `nodes` and `nodes/status`.
//! * Enforces Pod restrictions:
//!   - `Create` on `pods`: ONLY mirror pods (`kubernetes.io/config.mirror`,
//!     `spec.nodeName == <node_name>`, single controlling `Node/<node_name>` ownerReference
//!     with verified Node UID and `blockOwnerDeletion != Some(true)`, and no API object
//!     references).
//!   - `Delete` on `pods` and `Create` on `pods/eviction`: verified against stored Pod
//!     (`ClusterStateLookup::get_pod` or `old_object`) bound to `<node_name>`.
//!   - `Update` on `pods/status`: requires typed `old_object` bound to `<node_name>`,
//!     forbids label changes and resource-claim status edits.
//!   - `Update` on `pods` (empty subresource) and `Create` on `pods/binding` (or any
//!     subresource other than `status`/`eviction`): always forbidden.
//! * Enforces `serviceaccounts/token` `TokenRequest` Pod-binding + UID + `nodeName` +
//!   v1.37.3 audience restriction checks.
//! * Enforces `coordination.k8s.io/leases` (`kube-node-lease/<node_name>` only),
//!   `persistentvolumeclaims` (only `/status` capacity/conditions/allocatedResources updates),
//!   `storage.k8s.io/csinodes` (`<node_name>` only), `resource.k8s.io/resourceslices`,
//!   `certificates.k8s.io/certificatesigningrequests`, and
//!   `certificates.k8s.io/podcertificaterequests` (fail-closed).

use std::collections::BTreeMap;

use rk_api_certificates::PodCertificateRequest;
use rk_api_core::{Node, Pod, VolumeSource};
use rk_api_meta::GroupResource;
use rk_client_api::{GROUP_SYSTEM_NODES, NODE_USER_PREFIX};

use crate::chain::{AdmissionPhase, StateNeeds};
use crate::error::AdmissionError;
use crate::lookup::ClusterStateLookup;
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};
use crate::plugins::{
    MIRROR_POD_ANNOTATION_KEY, is_mirror_pod, pod_references_any_config_map,
    pod_references_any_secret,
};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "NodeRestriction";

/// System namespace reserved for kubelet node heartbeat Leases (`kube-node-lease`).
pub const NAMESPACE_NODE_LEASE: &str = "kube-node-lease";

/// Upstream kubelet-modifiable exact label keys under `kubernetes.io`.
const ALLOWED_KUBELET_LABELS: &[&str] = &[
    "kubernetes.io/hostname",
    "kubernetes.io/arch",
    "kubernetes.io/os",
    "beta.kubernetes.io/arch",
    "beta.kubernetes.io/os",
    "beta.kubernetes.io/instance-type",
    "node.kubernetes.io/instance-type",
    "failure-domain.beta.kubernetes.io/zone",
    "failure-domain.beta.kubernetes.io/region",
    "topology.kubernetes.io/zone",
    "topology.kubernetes.io/region",
];

/// Extracts the label namespace prefix strictly on `'/'` (matching upstream
/// `getLabelNamespace`): slashless keys have an empty namespace `""`.
#[inline]
fn label_namespace(label_key: &str) -> &str {
    match label_key.split_once('/') {
        Some((ns, _)) => ns,
        None => "",
    }
}

/// Returns `true` if a kubelet node identity is forbidden from adding, removing,
/// or modifying `label_key` on its own `Node` object.
#[must_use]
pub fn is_forbidden_node_label(label_key: &str) -> bool {
    let namespace = label_namespace(label_key);
    if namespace.is_empty() {
        return false;
    }

    // Explicit `node-restriction.kubernetes.io` namespace is always forbidden.
    if is_domain_or_subdomain(namespace, "node-restriction.kubernetes.io") {
        return true;
    }

    // Only `kubernetes.io` / `k8s.io` domains are restricted.
    if !is_domain_or_subdomain(namespace, "kubernetes.io")
        && !is_domain_or_subdomain(namespace, "k8s.io")
    {
        return false;
    }

    if ALLOWED_KUBELET_LABELS.contains(&label_key) {
        return false;
    }
    if is_domain_or_subdomain(namespace, "kubelet.kubernetes.io")
        || is_domain_or_subdomain(namespace, "node.kubernetes.io")
    {
        return false;
    }

    true
}

fn is_domain_or_subdomain(prefix: &str, domain: &str) -> bool {
    if prefix == domain {
        return true;
    }
    if let Some(rest) = prefix.strip_suffix(domain) {
        return rest.ends_with('.');
    }
    false
}

/// Identifies a node caller per upstream `nodeidentifier.NewDefaultNodeIdentifier()`:
/// returns `Some(node_name)` iff BOTH `username` starts with `"system:node:"` AND
/// `groups` contains `"system:nodes"`. The returned `node_name` may be empty
/// (which `admit` then rejects with `403 Forbidden`).
fn identify_node(attrs: &AdmissionAttributes) -> Option<&str> {
    let rest = attrs.identity.username.strip_prefix(NODE_USER_PREFIX)?;
    if !attrs.identity.in_group(GROUP_SYSTEM_NODES) {
        return None;
    }
    Some(rest)
}

/// The [`StateNeeds`] of `NodeRestriction` (mutating phase only): the `Node`
/// a mirror Pod's owner reference names, read on a main-resource Pod
/// `Create`. (`PodCertificateRequest` node / ServiceAccount lookups are not
/// [`StateNeeds`] fields; hosts always prefetch them.)
#[must_use]
pub fn state_needs(phase: AdmissionPhase, attrs: &AdmissionAttributes) -> StateNeeds {
    StateNeeds {
        owner_node: phase == AdmissionPhase::Mutate
            && attrs.is_core_resource("pods")
            && !attrs.has_subresource()
            && attrs.operation == AdmissionOperation::Create,
        ..StateNeeds::NONE
    }
}

/// Mutating/first-phase admission check for `NodeRestriction` (upstream runs
/// `NodeRestriction.Admit` in Phase 1 immediately after `ServiceAccount`).
pub fn admit(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    let Some(caller_node) = identify_node(attrs) else {
        return Ok(());
    };

    if caller_node.is_empty() || attrs.identity.node_name().is_none() {
        let name = attrs.effective_name(obj);
        let msg = format!(
            "could not determine node from user {:?}",
            attrs.identity.username
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            attrs.gvr.group_resource(),
            name,
            &msg,
        ));
    }

    if (attrs.gvr.group.as_str(), attrs.gvr.resource.as_str())
        == ("certificates.k8s.io", "podcertificaterequests")
    {
        return admit_pod_certificate_request(attrs, obj, old_obj, state, caller_node);
    }

    if attrs.operation == AdmissionOperation::Connect {
        return Ok(());
    }

    match (attrs.gvr.group.as_str(), attrs.gvr.resource.as_str()) {
        ("", "pods") => admit_pod_resource(attrs, obj, old_obj, state, caller_node),
        ("", "nodes") => admit_node(attrs, obj, old_obj, caller_node),
        ("", "persistentvolumeclaims") => admit_pvc(attrs, obj, old_obj, caller_node),
        ("", "serviceaccounts") => admit_service_account(attrs, obj, state, caller_node),
        ("coordination.k8s.io", "leases") => admit_lease(attrs, obj, caller_node),
        ("storage.k8s.io", "csinodes") => admit_csi_node(attrs, obj, caller_node),
        ("resource.k8s.io", "resourceslices") => {
            admit_resource_slice(attrs, obj, old_obj, caller_node)
        }
        ("certificates.k8s.io", "certificatesigningrequests") => admit_csr(attrs, obj, caller_node),
        _ => Ok(()),
    }
}

fn admit_node(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let target_name = attrs.effective_name(obj);
    if target_name != caller_node {
        let msg = format!("node \"{caller_node}\" is not allowed to modify node \"{target_name}\"");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "nodes"),
            target_name,
            &msg,
        ));
    }

    match attrs.operation {
        AdmissionOperation::Create => {
            let Some(new_node) = obj.as_node() else {
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    "unexpected object type for Node create",
                ));
            };
            if new_node.spec.config_source.is_some() {
                let msg = format!(
                    "node \"{caller_node}\" is not allowed to create nodes with a non-nil configSource"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    &msg,
                ));
            }
            check_node_labels(new_node, None, caller_node, target_name)?;
            Ok(())
        }
        AdmissionOperation::Update => {
            // Require BOTH typed new Node and typed old Node on ALL updates (including /status).
            let Some(new_node) = obj.as_node() else {
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    "unexpected object type for Node update",
                ));
            };
            let Some(old_node) = old_obj.and_then(AdmissionObject::as_node) else {
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    "missing or invalid old Node object on update",
                ));
            };

            if new_node.spec.config_source.is_some()
                && new_node.spec.config_source != old_node.spec.config_source
            {
                let msg = format!(
                    "node \"{caller_node}\" is not allowed to update configSource to a new non-nil configSource"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    &msg,
                ));
            }

            if new_node.spec.taints != old_node.spec.taints {
                let msg = format!("node \"{caller_node}\" is not allowed to modify taints");
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    &msg,
                ));
            }

            if new_node.metadata.owner_references != old_node.metadata.owner_references {
                let msg =
                    format!("node \"{caller_node}\" is not allowed to modify ownerReferences");
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    target_name,
                    &msg,
                ));
            }

            check_node_labels(new_node, Some(old_node), caller_node, target_name)?;
            Ok(())
        }
        AdmissionOperation::Delete | AdmissionOperation::Connect => Ok(()),
    }
}

fn check_node_labels(
    new_node: &Node,
    old_node: Option<&Node>,
    caller_node: &str,
    target_name: &str,
) -> Result<(), AdmissionError> {
    let old_labels = old_node.and_then(|n| n.metadata.labels.as_ref());
    let new_labels = new_node.metadata.labels.as_ref();
    let forbidden = collect_forbidden_modified_labels(old_labels, new_labels);
    if !forbidden.is_empty() {
        let msg = format!(
            "node \"{caller_node}\" is not allowed to modify labels: {}",
            forbidden.join(", ")
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "nodes"),
            target_name,
            &msg,
        ));
    }
    Ok(())
}

fn collect_forbidden_modified_labels<'a>(
    old_labels: Option<&'a BTreeMap<String, String>>,
    new_labels: Option<&'a BTreeMap<String, String>>,
) -> Vec<&'a str> {
    let mut forbidden = Vec::new();
    if let Some(new_map) = new_labels {
        for (k, new_val) in new_map {
            let changed = old_labels
                .and_then(|m| m.get(k))
                .is_none_or(|old_val| old_val != new_val);
            if changed && is_forbidden_node_label(k) {
                forbidden.push(k.as_str());
            }
        }
    }
    if let Some(old_map) = old_labels {
        for k in old_map.keys() {
            let removed = new_labels.is_none_or(|m| !m.contains_key(k));
            if removed && is_forbidden_node_label(k) {
                forbidden.push(k.as_str());
            }
        }
    }
    forbidden.sort_unstable();
    forbidden.dedup();
    forbidden
}

fn admit_pod_resource(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    match attrs.subresource_str() {
        "" => admit_pod(attrs, obj, old_obj, state, caller_node),
        "status" => admit_pod_status(attrs, obj, old_obj, caller_node),
        "eviction" => admit_pod_eviction(attrs, obj, old_obj, state, caller_node),
        other => {
            let pod_name = attrs.effective_name(obj);
            let msg = format!(
                "unexpected pod subresource {other:?}, only 'status' and 'eviction' are allowed"
            );
            Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ))
        }
    }
}

fn admit_pod(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let pod_name = attrs.effective_name(obj);
    match attrs.operation {
        AdmissionOperation::Create => admit_pod_create(obj, state, caller_node, pod_name),
        AdmissionOperation::Delete => {
            let ns = attrs.effective_namespace(obj);
            let existing = resolve_existing_pod(ns, pod_name, old_obj, state)?;
            if existing.spec.node_name != caller_node {
                let msg = format!(
                    "node \"{caller_node}\" can only delete pods with spec.nodeName set to itself"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            }
            Ok(())
        }
        other => {
            let msg = format!(
                "unexpected operation \"{other}\", node \"{caller_node}\" can only create and delete mirror pods"
            );
            Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ))
        }
    }
}

fn resolve_existing_pod(
    namespace: &str,
    pod_name: &str,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
) -> Result<Pod, AdmissionError> {
    if let Some(pod) = state.get_pod(namespace, pod_name) {
        return Ok(pod);
    }
    if let Some(old_pod) = old_obj.and_then(AdmissionObject::as_pod) {
        return Ok(old_pod.clone());
    }
    Err(AdmissionError::not_found(
        PLUGIN_NAME,
        GroupResource::new("", "pods"),
        pod_name,
    ))
}

fn admit_pod_create(
    obj: &AdmissionObject,
    state: &dyn ClusterStateLookup,
    caller_node: &str,
    pod_name: &str,
) -> Result<(), AdmissionError> {
    let Some(pod) = obj.as_pod() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            "unexpected object type for Pod create",
        ));
    };

    if !is_mirror_pod(pod) {
        let msg = format!(
            "pod does not have \"{MIRROR_POD_ANNOTATION_KEY}\" annotation, node \"{caller_node}\" can only create mirror pods"
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    if pod.spec.node_name != caller_node {
        let msg =
            format!("node \"{caller_node}\" can only create pods with spec.nodeName set to itself");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    match pod.metadata.owner_references.as_slice() {
        [] => {
            let msg = format!(
                "node \"{caller_node}\" can only create pods with an owner reference set to itself"
            );
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ));
        }
        [owner] => {
            if owner.api_version != "v1" || owner.kind != "Node" || owner.name != caller_node {
                let msg = format!(
                    "node \"{caller_node}\" can only create pods with an owner reference set to itself"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            }
            if owner.controller != Some(true) {
                let msg = format!(
                    "node \"{caller_node}\" can only create pods with a controller owner reference set to itself"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            }
            if owner.block_owner_deletion == Some(true) {
                let msg = format!(
                    "node \"{caller_node}\" must not set blockOwnerDeletion on an owner reference"
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            }

            // Verify node UID against cluster state.
            let Some(node) = state.get_node(caller_node) else {
                return Err(AdmissionError::not_found(
                    PLUGIN_NAME,
                    GroupResource::new("", "nodes"),
                    caller_node,
                ));
            };
            if owner.uid != node.metadata.uid {
                let msg = format!(
                    "node {caller_node} UID mismatch: expected {} got {}",
                    owner.uid, node.metadata.uid
                );
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "pods"),
                    pod_name,
                    &msg,
                ));
            }
        }
        _ => {
            let msg = format!(
                "node \"{caller_node}\" can only create pods with a single owner reference set to itself"
            );
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "pods"),
                pod_name,
                &msg,
            ));
        }
    }

    if let Some(reason) = pod_api_object_reference_reason(pod) {
        let msg = format!("node \"{caller_node}\" can not create pods that reference {reason}");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    Ok(())
}

/// Port of upstream `podutil.HasAPIObjectReference(pod)`.
fn pod_api_object_reference_reason(pod: &Pod) -> Option<String> {
    if !pod.spec.service_account_name.is_empty() || !pod.spec.service_account.is_empty() {
        return Some("serviceaccounts".to_owned());
    }
    if pod_references_any_secret(pod) {
        return Some("secrets".to_owned());
    }
    if pod_references_any_config_map(pod) {
        return Some("configmaps".to_owned());
    }
    if !pod.spec.resource_claims.is_empty() {
        return Some("resourceclaims".to_owned());
    }
    for v in &pod.spec.volumes {
        if let Some(reason) = volume_source_api_reference(&v.name, &v.volume_source) {
            return Some(reason);
        }
    }
    None
}

fn volume_source_api_reference(vol_name: &str, v: &VolumeSource) -> Option<String> {
    if v.config_map.is_some() {
        return Some("configmaps (via configmap volumes)".to_owned());
    }
    if v.secret.is_some() {
        return Some("secrets (via secret volumes)".to_owned());
    }
    if v.csi.is_some() {
        return Some("csidrivers (via CSI volumes)".to_owned());
    }
    if v.glusterfs.is_some() {
        return Some("endpoints (via glusterFS volumes)".to_owned());
    }
    if v.persistent_volume_claim.is_some() {
        return Some("persistentvolumeclaims".to_owned());
    }
    if v.ephemeral.is_some() {
        return Some("persistentvolumeclaims (via ephemeral volumes)".to_owned());
    }
    if v.azure_file.is_some() {
        return Some("secrets (via azureFile volumes)".to_owned());
    }
    if let Some(proj) = v.projected.as_deref() {
        for s in proj.sources.iter().flatten() {
            if s.config_map.is_some() {
                return Some("configmaps (via projected volumes)".to_owned());
            }
            if s.secret.is_some() {
                return Some("secrets (via projected volumes)".to_owned());
            }
            if s.service_account_token.is_some() {
                return Some("serviceaccounts (via projected volumes)".to_owned());
            }
            if s.cluster_trust_bundle.is_some() {
                return Some("clustertrustbundles".to_owned());
            }
            if s.pod_certificate.is_some() {
                return Some("podcertificates".to_owned());
            }
            if s.downward_api.is_none() {
                return Some(format!(
                    "unknown source for projected volume \"{vol_name}\""
                ));
            }
        }
        return None;
    }

    let allowed_local_source = v.aws_elastic_block_store.is_some()
        || v.azure_disk.is_some()
        || v.cephfs.is_some()
        || v.cinder.is_some()
        || v.downward_api.is_some()
        || v.empty_dir.is_some()
        || v.fc.is_some()
        || v.flex_volume.is_some()
        || v.flocker.is_some()
        || v.gce_persistent_disk.is_some()
        || v.git_repo.is_some()
        || v.host_path.is_some()
        || v.image.is_some()
        || v.iscsi.is_some()
        || v.nfs.is_some()
        || v.photon_persistent_disk.is_some()
        || v.portworx_volume.is_some()
        || v.quobyte.is_some()
        || v.rbd.is_some()
        || v.scale_io.is_some()
        || v.storageos.is_some()
        || v.vsphere_volume.is_some();

    if allowed_local_source {
        None
    } else {
        Some(format!("unknown volume type for volume \"{vol_name}\""))
    }
}

fn labels_equal(
    a: Option<&BTreeMap<String, String>>,
    b: Option<&BTreeMap<String, String>>,
) -> bool {
    match (a, b) {
        (None, None) => true,
        (None, Some(m)) | (Some(m), None) => m.is_empty(),
        (Some(x), Some(y)) => x == y,
    }
}

fn admit_pod_status(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let pod_name = attrs.effective_name(obj);
    if attrs.operation != AdmissionOperation::Update {
        let msg = format!("unexpected operation \"{}\"", attrs.operation);
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    let Some(old_pod) = old_obj.and_then(AdmissionObject::as_pod) else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            "missing or invalid old Pod object on pods/status update",
        ));
    };
    if old_pod.spec.node_name != caller_node {
        let msg = format!(
            "node \"{caller_node}\" can only update pod status for pods with spec.nodeName set to itself"
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    let Some(new_pod) = obj.as_pod() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            "unexpected object type for pods/status update",
        ));
    };

    if !labels_equal(
        old_pod.metadata.labels.as_ref(),
        new_pod.metadata.labels.as_ref(),
    ) {
        let msg = format!("node \"{caller_node}\" cannot update labels through pod status");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }
    if old_pod.status.resource_claim_statuses != new_pod.status.resource_claim_statuses {
        let msg = format!("node \"{caller_node}\" cannot update resource claim statuses");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }
    if old_pod.status.extended_resource_claim_status
        != new_pod.status.extended_resource_claim_status
    {
        let msg = format!("node \"{caller_node}\" cannot update extended resource claim status");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    Ok(())
}

fn admit_pod_eviction(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let fallback_name = attrs.effective_name(obj);
    if attrs.operation != AdmissionOperation::Create {
        let msg = format!("unexpected operation {}", attrs.operation);
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            fallback_name,
            &msg,
        ));
    }

    let Some(eviction) = obj.as_eviction() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            fallback_name,
            "unexpected object type for pods/eviction",
        ));
    };

    let pod_name = if !attrs.name.is_empty() {
        attrs.name.as_str()
    } else if !eviction.metadata.name.is_empty() {
        eviction.metadata.name.as_str()
    } else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            "",
            "could not determine pod from request data",
        ));
    };

    let ns = attrs.effective_namespace(obj);
    let existing = resolve_existing_pod(ns, pod_name, old_obj, state)?;
    if existing.spec.node_name != caller_node {
        let msg =
            format!("node {caller_node} can only evict pods with spec.nodeName set to itself");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            pod_name,
            &msg,
        ));
    }

    Ok(())
}

fn admit_service_account(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    state: &dyn ClusterStateLookup,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    if attrs.operation != AdmissionOperation::Create || attrs.subresource_str() != "token" {
        return Ok(());
    }
    let sa_name = attrs.effective_name(obj);
    let Some(tr) = obj.as_token_request() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            "unexpected object type for serviceaccounts/token",
        ));
    };

    let Some(bound_ref) = tr.spec.bound_object_ref.as_deref() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            "node requested token not bound to a pod",
        ));
    };
    if bound_ref.api_version != "v1" || bound_ref.kind != "Pod" || bound_ref.name.is_empty() {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            "node requested token not bound to a pod",
        ));
    }
    if bound_ref.uid.is_empty() {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            "node requested token with a pod binding without a uid",
        ));
    }

    let ns = attrs.effective_namespace(obj);
    let Some(pod) = state.get_pod(ns, &bound_ref.name) else {
        return Err(AdmissionError::not_found(
            PLUGIN_NAME,
            GroupResource::new("", "pods"),
            &bound_ref.name,
        ));
    };
    if bound_ref.uid != pod.metadata.uid {
        let msg = format!(
            "the UID in the bound object reference ({}) does not match the UID in record",
            bound_ref.uid
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            &msg,
        ));
    }
    if pod.spec.node_name != caller_node {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            "node requested token bound to a pod scheduled on a different node",
        ));
    }

    // Upstream v1.38.0 `ServiceAccountNodeAudienceRestriction` (`validateNodeServiceAccountAudience`):
    // - Permit at most 1 audience (len > 1 -> 403 Forbidden).
    // - Empty list or single empty string represents the default cluster API audience.
    // - Non-empty single audience MUST be referenced by the bound Pod's volumes
    //   (projected serviceAccountToken or CSI driver tokenRequests) or explicitly
    //   authorized via ClusterStateLookup::is_node_authorized_for_token_audience.
    //   Since v1.38 that grant also applies when a volume source of the Pod
    //   (PVC, PV or CSIDriver) does not resolve.
    let audiences = tr.spec.audiences.as_deref().unwrap_or(&[]);
    let requested_audience = match audiences {
        [] => "",
        [single] => single.as_str(),
        [_, _, ..] => {
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("", "serviceaccounts"),
                sa_name,
                "node may only request 0 or 1 audiences",
            ));
        }
    };

    if requested_audience.is_empty() {
        return Ok(());
    }
    let referenced = pod_references_audience(&pod, requested_audience, state);
    if referenced != Ok(true)
        && !state.is_node_authorized_for_token_audience(
            caller_node,
            ns,
            sa_name,
            requested_audience,
        )
    {
        // An unresolved volume source is the more actionable error.
        let msg = match referenced {
            Err(e) => format!("error validating audience {requested_audience:?}: {e}"),
            Ok(_) => format!(
                "{} is not authorized to request tokens for audience {requested_audience:?}",
                attrs.identity.username
            ),
        };
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "serviceaccounts"),
            sa_name,
            &msg,
        ));
    }

    Ok(())
}

/// Resolves the CSI driver name for a PVC-backed volume (`pvc -> pv ->
/// csi.driver`): `Ok(None)` when the volume is not a CSI volume, the lister's
/// `NotFound` text when the claim or the volume is missing.
fn csi_driver_from_pvc(
    namespace: &str,
    claim_name: &str,
    state: &dyn ClusterStateLookup,
) -> Result<Option<String>, String> {
    let pvc = state
        .get_pvc(namespace, claim_name)
        .ok_or_else(|| format!("persistentvolumeclaim {claim_name:?} not found"))?;
    let volume_name = &pvc.spec.volume_name;
    let pv = state
        .get_pv(volume_name)
        .ok_or_else(|| format!("persistentvolume {volume_name:?} not found"))?;
    let csi = pv.spec.persistent_volume_source.csi.as_deref();
    Ok(csi.map(|c| c.driver.clone()))
}

/// Checks whether `pod.spec.volumes` references `audience` via a projected
/// `serviceAccountToken` volume or a CSI volume (inline, PVC-backed, or
/// generic-ephemeral PVC-backed) whose `CSIDriver` declares `audience` in
/// `spec.tokenRequests` (upstream `podReferencesAudience`). `Err` joins the
/// lookups that failed when no other volume references it.
fn pod_references_audience(
    pod: &Pod,
    audience: &str,
    state: &dyn ClusterStateLookup,
) -> Result<bool, String> {
    let mut errs: Vec<String> = Vec::new();
    for vol in &pod.spec.volumes {
        if let Some(proj) = vol.volume_source.projected.as_deref() {
            for src in proj.sources.iter().flatten() {
                if let Some(sat) = src.service_account_token.as_deref() {
                    if sat.audience == audience {
                        return Ok(true);
                    }
                }
            }
        }
        let driver = if let Some(eph) = vol.volume_source.ephemeral.as_deref() {
            if eph.volume_claim_template.is_some() {
                let claim_name = format!("{}-{}", pod.metadata.name, vol.name);
                csi_driver_from_pvc(&pod.metadata.namespace, &claim_name, state)
            } else {
                Ok(None)
            }
        } else if let Some(pvc) = vol.volume_source.persistent_volume_claim.as_deref() {
            csi_driver_from_pvc(&pod.metadata.namespace, &pvc.claim_name, state)
        } else {
            let csi = vol.volume_source.csi.as_deref();
            Ok(csi.map(|c| c.driver.clone()))
        };
        let err = match driver {
            Ok(Some(driver)) if !driver.is_empty() => {
                match state.csi_driver_has_token_audience(&driver, audience) {
                    Some(true) => return Ok(true),
                    Some(false) => continue,
                    None => format!("csidriver.storage.k8s.io {driver:?} not found"),
                }
            }
            Ok(_) => continue,
            Err(e) => e,
        };
        // `utilerrors.NewAggregate` reports each distinct error once.
        if !errs.contains(&err) {
            errs.push(err);
        }
    }
    match errs.as_slice() {
        [] => Ok(false),
        [one] => Err(one.clone()),
        many => Err(format!("[{}]", many.join(", "))),
    }
}

fn admit_lease(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let ns = attrs.effective_namespace(obj);
    let lease_name = attrs.effective_name(obj);
    if ns != NAMESPACE_NODE_LEASE {
        let msg =
            format!("can only access leases in the \"{NAMESPACE_NODE_LEASE}\" system namespace");
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("coordination.k8s.io", "leases"),
            lease_name,
            &msg,
        ));
    }

    if attrs.operation == AdmissionOperation::Create {
        let Some(lease) = obj.as_lease() else {
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("coordination.k8s.io", "leases"),
                lease_name,
                "unexpected object type for Lease create",
            ));
        };
        if lease.metadata.name != caller_node {
            return Err(AdmissionError::forbidden(
                PLUGIN_NAME,
                GroupResource::new("coordination.k8s.io", "leases"),
                &lease.metadata.name,
                "can only access node lease with the same name as the requesting node",
            ));
        }
    } else if lease_name != caller_node {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("coordination.k8s.io", "leases"),
            lease_name,
            "can only access node lease with the same name as the requesting node",
        ));
    }

    Ok(())
}

fn admit_pvc(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let pvc_name = attrs.effective_name(obj);
    if attrs.subresource_str() != "status" {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            pvc_name,
            "may only update PVC status",
        ));
    }
    if attrs.operation != AdmissionOperation::Update {
        let msg = format!("unexpected operation \"{}\"", attrs.operation);
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            pvc_name,
            &msg,
        ));
    }

    let Some(old_pvc) = old_obj.and_then(AdmissionObject::as_pvc) else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            pvc_name,
            "missing or invalid old PersistentVolumeClaim object",
        ));
    };
    let Some(new_pvc) = obj.as_pvc() else {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            pvc_name,
            "unexpected object type for PersistentVolumeClaim status update",
        ));
    };

    let mut old_cmp = old_pvc.clone();
    let mut new_cmp = new_pvc.clone();

    old_cmp.metadata.resource_version.clear();
    new_cmp.metadata.resource_version.clear();
    old_cmp.metadata.managed_fields.clear();
    new_cmp.metadata.managed_fields.clear();

    old_cmp.status.capacity = None;
    new_cmp.status.capacity = None;
    old_cmp.status.conditions.clear();
    new_cmp.status.conditions.clear();
    old_cmp.status.allocated_resources = None;
    new_cmp.status.allocated_resources = None;
    old_cmp.status.allocated_resource_statuses = None;
    new_cmp.status.allocated_resource_statuses = None;

    if old_cmp != new_cmp {
        let msg = format!(
            "node \"{caller_node}\" is not allowed to update fields other than status.capacity, status.conditions, and status.allocatedResources"
        );
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("", "persistentvolumeclaims"),
            pvc_name,
            &msg,
        ));
    }

    Ok(())
}

fn admit_csi_node(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let target_name = if attrs.operation == AdmissionOperation::Create {
        obj.metadata().name.as_str()
    } else {
        attrs.effective_name(obj)
    };
    if target_name != caller_node {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("storage.k8s.io", "csinodes"),
            target_name,
            "can only access CSINode with the same name as the requesting node",
        ));
    }
    if attrs.subresource_str() == "status" {
        return Err(AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("storage.k8s.io", "csinodes"),
            target_name,
            "CSIVolumeHealth feature gate is disabled",
        ));
    }
    Ok(())
}

fn admit_resource_slice(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let name = attrs.effective_name(obj);
    let forbidden = |msg: &str| {
        AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("resource.k8s.io", "resourceslices"),
            name,
            msg,
        )
    };
    match attrs.operation {
        AdmissionOperation::Create => {
            let Some(slice) = obj.as_resource_slice() else {
                return Err(forbidden("unexpected object type for ResourceSlice"));
            };
            if slice.spec.node_name.as_deref() != Some(caller_node) {
                return Err(forbidden(&format!(
                    "node \"{caller_node}\" can only create ResourceSlices with spec.nodeName set to itself"
                )));
            }
            Ok(())
        }
        AdmissionOperation::Update => {
            let (Some(new_slice), Some(old_slice)) = (
                obj.as_resource_slice(),
                old_obj.and_then(AdmissionObject::as_resource_slice),
            ) else {
                return Err(forbidden("unexpected object type for ResourceSlice"));
            };
            if old_slice.spec.node_name.as_deref() != Some(caller_node)
                || new_slice.spec.node_name.as_deref() != Some(caller_node)
            {
                return Err(forbidden(&format!(
                    "node \"{caller_node}\" can only update ResourceSlices with spec.nodeName set to itself"
                )));
            }
            Ok(())
        }
        AdmissionOperation::Delete => {
            let Some(slice) = old_obj
                .and_then(AdmissionObject::as_resource_slice)
                .or_else(|| obj.as_resource_slice())
            else {
                return Err(forbidden("unexpected object type for ResourceSlice"));
            };
            if slice.spec.node_name.as_deref() != Some(caller_node) {
                return Err(forbidden(&format!(
                    "node \"{caller_node}\" can only delete ResourceSlices with spec.nodeName set to itself"
                )));
            }
            Ok(())
        }
        AdmissionOperation::Connect => Ok(()),
    }
}

/// Upstream `admitCSR`: a node may only create a
/// `kubernetes.io/kubelet-serving` or
/// `kubernetes.io/kube-apiserver-client-kubelet` CSR whose (parsed,
/// signature-verified) subject `CN` is exactly `system:node:<caller_node>`;
/// other signers are left to the signer's own validation.
fn admit_csr(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    if attrs.operation != AdmissionOperation::Create {
        return Ok(());
    }
    let name = attrs.effective_name(obj);
    let forbidden = |msg: &str| {
        AdmissionError::forbidden(
            PLUGIN_NAME,
            GroupResource::new("certificates.k8s.io", "certificatesigningrequests"),
            name,
            msg,
        )
    };
    let Some(csr) = obj.as_certificate_signing_request() else {
        return Err(forbidden(
            "unexpected object type for CertificateSigningRequest",
        ));
    };
    let signer = csr.spec.signer_name.as_str();
    if signer != rk_authn::SIGNER_KUBELET_SERVING
        && signer != rk_authn::SIGNER_KUBE_APISERVER_CLIENT_KUBELET
    {
        return Ok(());
    }
    let request = csr.spec.request.as_deref().unwrap_or_default();
    let parsed = rk_authn::parse_csr_pem_first(request)
        .map_err(|e| forbidden(&format!("unable to parse csr: {e}")))?;
    let want = format!("{NODE_USER_PREFIX}{caller_node}");
    if parsed.subject_cn.as_deref() != Some(want.as_str()) {
        return Err(forbidden(&format!(
            "can only create a node CSR with CN={want}"
        )));
    }
    Ok(())
}

/// Restricts `certificates.k8s.io/podcertificaterequests` operations by node
/// callers (upstream `noderestriction/admission.go`):
/// * `Create`: only allowed when `spec.nodeName == caller_node`, the bound Pod
///   exists in the request namespace scheduled to `caller_node` with matching
///   `podUID` and `serviceAccountName`, is NOT a mirror Pod (a static Pod
///   manifest is node-authored, so it may not mint workload identities), and
///   declares a `podCertificate` projected volume source this request
///   fulfils ([`pod_requests_certificate`]: same `signerName`, a stub key of
///   its `keyType`, and its `maxExpirationSeconds` when set); the
///   ServiceAccount exists with UID `spec.serviceAccountUID`, and the Node
///   exists with UID `spec.nodeUID`. Every lookup fails closed: a node may
///   never mint a request naming an identity, or a signer, it cannot prove.
/// * `Delete`: only allowed when `old_obj` is a typed PCR owned by `caller_node`.
/// * All other operations (`Update`, `Connect`, untyped objects): fail closed `403`.
fn admit_pod_certificate_request(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    old_obj: Option<&AdmissionObject>,
    state: &dyn ClusterStateLookup,
    caller_node: &str,
) -> Result<(), AdmissionError> {
    let name = attrs.effective_name(obj);
    let gr = GroupResource::new("certificates.k8s.io", "podcertificaterequests");
    let forbidden = |msg: &str| AdmissionError::forbidden(PLUGIN_NAME, gr, name, msg);

    if attrs.has_subresource() {
        return Err(forbidden(
            "node is not allowed to modify PodCertificateRequest subresources",
        ));
    }

    match attrs.operation {
        AdmissionOperation::Create => {
            let Some(pcr) = obj.as_pod_certificate_request() else {
                return Err(forbidden(
                    "unexpected object type for PodCertificateRequest",
                ));
            };
            if pcr.spec.node_name != caller_node {
                return Err(forbidden(&format!(
                    "node {caller_node:?} can only create PodCertificateRequests for itself, not {:?}",
                    pcr.spec.node_name
                )));
            }
            let Some(pod) = state.get_pod(&attrs.namespace, &pcr.spec.pod_name) else {
                return Err(forbidden(&format!(
                    "pod {}/{} not found",
                    attrs.namespace, pcr.spec.pod_name
                )));
            };
            if pod.spec.node_name != caller_node {
                return Err(forbidden(&format!(
                    "pod {}/{} is not scheduled to node {caller_node:?}",
                    attrs.namespace, pcr.spec.pod_name
                )));
            }
            if pod.metadata.uid.is_empty() || pod.metadata.uid != pcr.spec.pod_uid {
                return Err(forbidden(
                    "PodCertificateRequest spec.podUID does not match pod UID",
                ));
            }
            pod_certificate_source(&pod, pcr, &attrs.namespace).map_err(|m| forbidden(&m))?;
            let pod_sa = if pod.spec.service_account_name.is_empty() {
                "default"
            } else {
                pod.spec.service_account_name.as_str()
            };
            if pcr.spec.service_account_name != pod_sa {
                return Err(forbidden(
                    "PodCertificateRequest spec.serviceAccountName does not match pod ServiceAccount",
                ));
            }
            match state.get_service_account(&attrs.namespace, pod_sa) {
                Some(sa) if !sa.uid.is_empty() && sa.uid == pcr.spec.service_account_uid => {}
                Some(_) => {
                    return Err(forbidden(
                        "PodCertificateRequest spec.serviceAccountUID does not match ServiceAccount UID",
                    ));
                }
                None => {
                    return Err(forbidden(&format!(
                        "serviceaccount {}/{pod_sa} not found",
                        attrs.namespace
                    )));
                }
            }
            match state.get_node(caller_node) {
                Some(node)
                    if !node.metadata.uid.is_empty() && node.metadata.uid == pcr.spec.node_uid =>
                {
                    Ok(())
                }
                Some(_) => Err(forbidden(
                    "PodCertificateRequest spec.nodeUID does not match node UID",
                )),
                None => Err(forbidden(&format!("node {caller_node:?} not found"))),
            }
        }
        AdmissionOperation::Delete => {
            let Some(old_pcr) = old_obj.and_then(AdmissionObject::as_pod_certificate_request)
            else {
                return Err(forbidden(
                    "node is not allowed to delete unverified PodCertificateRequest",
                ));
            };
            if old_pcr.spec.node_name != caller_node {
                return Err(forbidden(&format!(
                    "node {caller_node:?} can only delete PodCertificateRequests for itself"
                )));
            }
            Ok(())
        }
        AdmissionOperation::Update | AdmissionOperation::Connect => Err(forbidden(
            "node is not allowed to perform this operation on PodCertificateRequest",
        )),
    }
}

/// The bound Pod may receive `pcr`: it is not a mirror Pod (a static Pod
/// manifest is node-authored, so it may not mint workload identities) and
/// [`pod_requests_certificate`] holds. `Err` carries the denial message.
fn pod_certificate_source(
    pod: &Pod,
    pcr: &PodCertificateRequest,
    namespace: &str,
) -> Result<(), String> {
    if is_mirror_pod(pod) {
        return Err(format!(
            "node may not request pod certificates for mirror pod {namespace}/{}",
            pcr.spec.pod_name
        ));
    }
    if !pod_requests_certificate(pod, pcr) {
        return Err(format!(
            "pod {namespace}/{} does not declare a podCertificate projected volume for signer {:?} matching this request's key type and maxExpirationSeconds",
            pcr.spec.pod_name, pcr.spec.signer_name
        ));
    }
    Ok(())
}

/// `true` when `pod` declares a `podCertificate` projected volume source
/// that `pcr` fulfils: the same `signerName`, a (verified) stub key of the
/// projection's `keyType`, and, when the projection sets one, the same
/// `maxExpirationSeconds`. Matching UIDs alone never let a node request a
/// certificate from a signer, or of a shape, the Pod did not ask for.
fn pod_requests_certificate(pod: &Pod, pcr: &PodCertificateRequest) -> bool {
    let key_type = pcr
        .spec
        .stub_pkc_s10_request
        .as_deref()
        .and_then(|der| rk_authn::pkcs10_pod_certificate_key_type(der).ok());
    let Some(key_type) = key_type else {
        return false;
    };
    pod.spec
        .volumes
        .iter()
        .filter_map(|v| v.volume_source.projected.as_deref())
        .flat_map(|p| p.sources.iter().flatten())
        .filter_map(|s| s.pod_certificate.as_deref())
        .any(|pc| {
            pc.signer_name == pcr.spec.signer_name
                && pc.key_type == key_type
                && pc
                    .max_expiration_seconds
                    .is_none_or(|m| pcr.spec.max_expiration_seconds == Some(m))
        })
}
