//! `NamespaceLifecycle` built-in admission plugin.
//!
//! Mirrors upstream `k8s.io/apiserver/pkg/admission/plugin/namespace/lifecycle/admission.go`:
//! * Rejects deleting the 3 upstream immortal system namespaces (`default`,
//!   `kube-system`, `kube-public`) with HTTP `403 Forbidden`.
//! * Exempts `Delete` operations on non-Namespace resources and
//!   `authorization.k8s.io/localsubjectaccessreviews` BEFORE namespace lookup
//!   so missing or terminating namespace existence is never leaked via LSAR.
//! * Rejects creating or updating any namespaced object in a non-existent
//!   namespace with HTTP `404 NotFound` (`namespaces "<ns>" not found`).
//! * Rejects creating any namespaced object in a `Terminating` namespace with
//!   HTTP `403 Forbidden` (`unable to create new content in namespace <ns> because it is being terminated`).
//! * Allows updating or deleting objects inside a `Terminating` namespace (so
//!   finalizers and controllers can drain resources during teardown).

use rk_api_meta::{GroupResource, StatusCause};

use crate::error::AdmissionError;
use crate::lookup::{ClusterStateLookup, NamespaceState};
use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Canonical upstream plugin name.
pub const PLUGIN_NAME: &str = "NamespaceLifecycle";

/// Upstream Kubernetes v1.37.3 immortal system namespaces that cannot be deleted
/// (`default`, `kube-system`, `kube-public`).
pub const IMMORTAL_NAMESPACES: [&str; 3] = ["default", "kube-system", "kube-public"];

/// Known cluster-scoped `(group, resource)` pairs bypassed by namespaced-object checks.
fn is_known_cluster_scoped_resource(group: &str, resource: &str) -> bool {
    matches!(
        (group, resource),
        (
            "",
            "namespaces" | "nodes" | "persistentvolumes" | "componentstatuses"
        ) | (
            "rbac.authorization.k8s.io",
            "clusterroles" | "clusterrolebindings"
        ) | ("scheduling.k8s.io", "priorityclasses")
            | (
                "storage.k8s.io",
                "storageclasses" | "csidrivers" | "csinodes"
            )
            | (
                "admissionregistration.k8s.io",
                "mutatingwebhookconfigurations"
                    | "validatingwebhookconfigurations"
                    | "validatingadmissionpolicies"
                    | "validatingadmissionpolicybindings"
                    | "mutatingadmissionpolicies"
                    | "mutatingadmissionpolicybindings"
            )
            | ("apiextensions.k8s.io", "customresourcedefinitions")
    )
}

/// Access review resources exempted before namespace existence checks so callers
/// cannot probe whether a namespace exists (`lifecycle/admission.go:106, 227-233`).
fn is_access_review(attrs: &AdmissionAttributes) -> bool {
    attrs.gvr.group == "authorization.k8s.io" && attrs.gvr.resource == "localsubjectaccessreviews"
}

/// Evaluates `NamespaceLifecycle` rules (upstream Phase-1 `Admit` plugin).
pub fn check(
    attrs: &AdmissionAttributes,
    obj: &AdmissionObject,
    state: &dyn ClusterStateLookup,
) -> Result<(), AdmissionError> {
    if attrs.operation == AdmissionOperation::Connect {
        return Ok(());
    }

    // 1. Prevent deleting immortal system namespaces; allow all other Namespace operations.
    if attrs.is_core_resource("namespaces") {
        if attrs.operation == AdmissionOperation::Delete && !attrs.has_subresource() {
            let name = attrs.effective_name(obj);
            if IMMORTAL_NAMESPACES.contains(&name) {
                return Err(AdmissionError::forbidden(
                    PLUGIN_NAME,
                    GroupResource::new("", "namespaces"),
                    name,
                    "this namespace may not be deleted",
                ));
            }
        }
        return Ok(());
    }

    // 2. Always allow non-namespaced / cluster-scoped resources.
    if obj.is_known_cluster_scoped()
        || is_known_cluster_scoped_resource(&attrs.gvr.group, &attrs.gvr.resource)
    {
        return Ok(());
    }

    let ns = attrs.effective_namespace(obj);
    if ns.is_empty() {
        return Ok(());
    }

    // 3. Always allow deletion of other resources (even in terminating or vanished namespaces).
    if attrs.operation == AdmissionOperation::Delete {
        return Ok(());
    }

    // 4. Always allow LocalSubjectAccessReview before namespace lookup (never leak existence).
    if is_access_review(attrs) {
        return Ok(());
    }

    // 5. Refuse Create/Update in non-existent namespaces (404 NotFound).
    let Some(ns_state) = state.get_namespace(ns) else {
        return Err(AdmissionError::not_found(
            PLUGIN_NAME,
            GroupResource::new("", "namespaces"),
            ns,
        ));
    };

    // 6. Reject Create in Terminating namespaces; allow Update (finalizer cleanup, status).
    if attrs.operation == AdmissionOperation::Create && ns_state == NamespaceState::Terminating {
        let name = attrs.effective_name(obj);
        let msg = format!(
            "unable to create new content in namespace {ns} because it is being terminated"
        );
        let cause = StatusCause {
            reason: "NamespaceTerminating".to_owned(),
            message: format!("namespace {ns} is being terminated"),
            field: "metadata.namespace".to_owned(),
        };
        return Err(AdmissionError::forbidden_with_causes(
            PLUGIN_NAME,
            attrs.gvr.group_resource(),
            name,
            &msg,
            vec![cause],
        ));
    }

    Ok(())
}
