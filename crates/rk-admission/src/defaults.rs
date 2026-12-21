//! Built-in scheme defaulting hook delegating to `rk-api-core::defaults` and
//! `rk-api-apps::defaults`.
//!
//! Runs idempotently at the beginning of Phase 1 (Mutating) before compiled-in
//! mutating plugins inspect the object, matching upstream `kube-apiserver`'s
//! `scheme.Default(obj)` step.

use crate::object::{AdmissionAttributes, AdmissionObject, AdmissionOperation};

/// Name of the built-in defaulting hook.
pub const PLUGIN_NAME: &str = "BuiltinDefaulting";

/// Applies upstream Kubernetes v1.37.3 `SetObjectDefaults_*` rules to any
/// supported [`AdmissionObject`] on `Create` and `Update`.
///
/// Idempotent: calling twice yields an identical object.
pub fn apply_object_defaults(attrs: &AdmissionAttributes, obj: &mut AdmissionObject) {
    if !matches!(
        attrs.operation,
        AdmissionOperation::Create | AdmissionOperation::Update
    ) {
        return;
    }

    match obj {
        AdmissionObject::Pod(pod) => rk_api_core::defaults::apply_defaults_pod(pod),
        AdmissionObject::Namespace(ns) => {
            rk_api_core::defaults::apply_defaults_namespace(ns);
            if attrs.operation == AdmissionOperation::Create && !attrs.has_subresource() {
                rk_api_core::defaults::prepare_namespace_for_create(ns);
            }
        }
        AdmissionObject::Service(svc) => rk_api_core::defaults::apply_defaults_service(svc),
        AdmissionObject::ConfigMap(cm) => rk_api_core::defaults::apply_defaults_config_map(cm),
        AdmissionObject::Secret(secret) => rk_api_core::defaults::apply_defaults_secret(secret),
        AdmissionObject::Node(node) => rk_api_core::defaults::apply_defaults_node(node),
        AdmissionObject::PersistentVolumeClaim(pvc) => {
            rk_api_core::defaults::apply_defaults_persistent_volume_claim(pvc);
        }
        AdmissionObject::TokenRequest(tr) => {
            rk_api_authentication::defaults::apply_defaults_token_request(tr);
        }
        AdmissionObject::Deployment(d) => rk_api_apps::defaults::apply_defaults_deployment(d),
        AdmissionObject::ReplicaSet(rs) => rk_api_apps::defaults::apply_defaults_replica_set(rs),
        AdmissionObject::DaemonSet(ds) => rk_api_apps::defaults::apply_defaults_daemon_set(ds),
        // Defaulted by their REST strategy (they reached this chain as
        // metadata-only objects before carrying their pod templates).
        AdmissionObject::StatefulSet(_)
        | AdmissionObject::ReplicationController(_)
        | AdmissionObject::PodTemplate(_)
        | AdmissionObject::Job(_)
        | AdmissionObject::CronJob(_)
        | AdmissionObject::ServiceAccount(_)
        | AdmissionObject::Binding(_)
        | AdmissionObject::SelfSubjectReview(_)
        | AdmissionObject::TokenReview(_)
        | AdmissionObject::SelfSubjectAccessReview(_)
        | AdmissionObject::SelfSubjectRulesReview(_)
        | AdmissionObject::SubjectAccessReview(_)
        | AdmissionObject::LocalSubjectAccessReview(_)
        | AdmissionObject::Lease(_)
        | AdmissionObject::Eviction(_)
        | AdmissionObject::PriorityClass(_)
        | AdmissionObject::CertificateSigningRequest(_)
        | AdmissionObject::PodCertificateRequest(_)
        | AdmissionObject::ResourceSlice(_)
        | AdmissionObject::Ingress(_)
        | AdmissionObject::Connect(_)
        | AdmissionObject::Other(_)
        | AdmissionObject::Custom(_)
        | AdmissionObject::Scale(_) => {}
    }
}
