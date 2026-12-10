//! # `rk-admission` — Tier 1 compiled-in Kubernetes admission chain
//!
//! Zero-async, zero-I/O, storage-isolated (`TIER1_EXACT`) implementation of the
//! built-in Phase-1 Kubernetes v1.37.3 mutating and validating admission plugins
//! (Track 04 §2.4):
//!
//! * [`defaults::apply_object_defaults`] — built-in `SetObjectDefaults_*` hook
//!   delegating to `rk-api-core::defaults`, `rk-api-apps::defaults`, and
//!   `rk-api-authentication::defaults`.
//! * [`plugins::namespace_lifecycle`] — prevents creating/updating objects in
//!   missing (`404 NotFound`) or creating in `Terminating` (`403 Forbidden`)
//!   namespaces, exempts `Delete` and `authorization.k8s.io/localsubjectaccessreviews`,
//!   and blocks deletion of the 3 upstream immortal system namespaces (`default`,
//!   `kube-system`, `kube-public`).
//! * [`plugins::service_account`] — leaves mirror Pods unmutated (rejecting
//!   ServiceAccount/Secret/token references), defaults `serviceAccountName` to
//!   `"default"`, verifies SA existence, copies `imagePullSecrets` only when empty,
//!   enforces mountable secrets (including on `pods/ephemeralcontainers` updates),
//!   and idempotently injects the upstream projected ServiceAccount token volume.
//! * [`plugins::default_toleration_seconds`] — injects default `300s`
//!   `node.kubernetes.io/not-ready:NoExecute` and
//!   `node.kubernetes.io/unreachable:NoExecute` tolerations on Pod Create/Update
//!   matching upstream key+effect semantics.
//! * [`plugins::taint_nodes_by_condition`] — adds
//!   `node.kubernetes.io/not-ready:NoSchedule` taint to newly created Nodes.
//! * [`plugins::priority`] — resolves `priorityClassName` or cluster global
//!   default `PriorityClass` into `spec.priority` and `spec.preemptionPolicy`
//!   (defaulting to `0` / `PreemptLowerPriority`), preserves omitted fields on
//!   Pod Update, and enforces unique `globalDefault` across `PriorityClass`es.
//! * [`plugins::limit_ranger`] — applies namespace `LimitRange` container
//!   defaults with `kubernetes.io/limit-ranger` annotation and enforces `Container`,
//!   `Pod` (sidecar init containers + Pod-level `spec.resources`), and
//!   `PersistentVolumeClaim` bounds with overflow-safe exact arithmetic.
//! * [`plugins::node_restriction`] — runs in Phase 1 right after `ServiceAccount`
//!   to isolate `system:node:<node_name>` (`system:nodes`) callers across Nodes,
//!   Pods (mirror create, status, delete, eviction), `serviceaccounts/token`,
//!   `leases`, `persistentvolumeclaims`, `csinodes`, `resourceslices`, and CSRs.
//! * [`plugins::pod_security`] — Pod Security Admission: namespace
//!   `pod-security.kubernetes.io/{enforce,audit,warn}[-version]` labels over
//!   the `privileged` / `baseline` / `restricted` Pod Security Standards
//!   (enforce `403`, `Warning` headers, audit annotations; pod-template
//!   controllers warn / audit only).
//! * [`plugins::resource_quota`] — `ResourceQuota` usage evaluation, scope
//!   matching and the `exceeded quota` check, committed by the API server
//!   atomically with the object write.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod chain;
pub mod defaults;
pub mod error;
pub mod lookup;
pub mod object;
pub mod plugins;
pub mod policy;

pub use chain::{
    AdmissionChain, AdmissionConfig, AdmissionOutcome, AdmissionPhase, BuiltinPlugin, StateNeeds,
};
pub use defaults::apply_object_defaults;
pub use error::{AdmissionError, AdmissionErrorKind};
pub use lookup::{
    ANNOTATION_IS_DEFAULT_INGRESS_CLASS, ClusterStateLookup, ENFORCE_MOUNTABLE_SECRETS_ANNOTATION,
    FakeClusterState, IngressClassInfo, NamespaceState, PriorityClassInfo, RuntimeClassInfo,
    SYSTEM_CLUSTER_CRITICAL_CLASS, SYSTEM_CLUSTER_CRITICAL_PRIORITY, SYSTEM_NODE_CRITICAL_CLASS,
    SYSTEM_NODE_CRITICAL_PRIORITY, ServiceAccountInfo, StorageClassInfo,
    select_default_storage_class,
};
pub use object::{
    AdmissionAttributes, AdmissionObject, AdmissionOperation, ConnectOptions, ConnectRequest,
    CustomObject, PriorityClass, canonicalize_subresource,
};
pub use plugins::MIRROR_POD_ANNOTATION_KEY;
pub use plugins::pod_security::PodSecurityExemptions;

#[cfg(test)]
mod tests {
    use rk_api_core::{LocalObjectReference, Namespace, ServiceAccount};
    use rk_api_meta::{GroupResource, ObjectMeta, Time};
    use rk_client_api::Identity;

    use super::*;

    #[test]
    fn error_size_and_status_conversions() {
        assert!(core::mem::size_of::<AdmissionError>() <= 24);
        assert_eq!(core::mem::size_of::<AdmissionErrorKind>(), 1);
        assert_eq!(core::mem::size_of::<AdmissionOperation>(), 1);
        assert!(core::mem::size_of::<AdmissionObject>() <= 24);

        let err = AdmissionError::forbidden(
            "NodeRestriction",
            GroupResource::new("", "nodes"),
            "n2",
            "denied",
        );
        assert!(err.is_forbidden());
        assert!(!err.is_not_found());
        assert!(!err.is_invalid());
        assert_eq!(err.status_code(), 403);
        assert_eq!(err.plugin(), "NodeRestriction");
        let st = err.to_status();
        assert_eq!(st.code, 403);
        assert_eq!(st.reason, "Forbidden");
        assert!(err.to_string().contains("NodeRestriction"));

        let nf = AdmissionError::not_found(
            "NamespaceLifecycle",
            GroupResource::new("", "namespaces"),
            "missing",
        );
        assert!(nf.is_not_found());
        assert_eq!(nf.into_status().code, 404);

        let inv = AdmissionError::invalid("Test", "", "Pod", "p", Vec::new());
        assert!(inv.is_invalid());
        assert_eq!(inv.status_code(), 422);

        let br = AdmissionError::bad_request("Priority", "bad object");
        assert!(br.is_bad_request());
        assert_eq!(br.status_code(), 400);
        assert_eq!(br.kind(), AdmissionErrorKind::BadRequest);

        let int = AdmissionError::internal("Test", "boom");
        assert_eq!(int.kind(), AdmissionErrorKind::Internal);
        assert_eq!(int.status_code(), 500);
    }

    #[test]
    fn lookup_helpers_and_default_priority_tiebreak() {
        let mut ns = Namespace::default();
        assert_eq!(NamespaceState::from_namespace(&ns), NamespaceState::Active);
        assert!(!NamespaceState::from_namespace(&ns).is_terminating());

        ns.status.phase = "Terminating".to_owned();
        assert_eq!(
            NamespaceState::from_namespace(&ns),
            NamespaceState::Terminating
        );
        assert!(NamespaceState::from_namespace(&ns).is_terminating());

        let mut ns2 = Namespace::default();
        ns2.metadata.deletion_timestamp = Some(Time::default());
        assert_eq!(
            NamespaceState::from_namespace(&ns2),
            NamespaceState::Terminating
        );

        let sa = ServiceAccount {
            metadata: ObjectMeta {
                uid: "u-1".to_owned(),
                ..ObjectMeta::default()
            },
            automount_service_account_token: Some(false),
            image_pull_secrets: vec![LocalObjectReference {
                name: "reg".to_owned(),
            }],
            ..ServiceAccount::default()
        };
        let info = ServiceAccountInfo::from_service_account(&sa);
        assert_eq!(info.uid, "u-1");
        assert_eq!(info.automount_service_account_token, Some(false));
        assert_eq!(info.image_pull_secrets, vec!["reg".to_owned()]);

        // Multiple globalDefault priority classes -> lowest integer value wins.
        let mut state = FakeClusterState::new();
        state.add_priority_class(PriorityClassInfo::new("b-high", 100).with_global_default(true));
        state.add_priority_class(PriorityClassInfo::new("a-low", 10).with_global_default(true));
        let def = state.default_priority_class().expect("default pc");
        assert_eq!(def.name, "a-low");
        assert_eq!(def.value, 10);
    }

    #[test]
    fn config_toggles_and_attributes_helpers() {
        let cfg = AdmissionConfig::only(BuiltinPlugin::Priority)
            .with_plugin(BuiltinPlugin::LimitRanger, true)
            .with_plugin(BuiltinPlugin::Priority, false);
        assert!(cfg.is_enabled(BuiltinPlugin::LimitRanger));
        assert!(!cfg.is_enabled(BuiltinPlugin::Priority));
        assert!(!cfg.is_enabled(BuiltinPlugin::NamespaceLifecycle));

        let attrs = AdmissionAttributes::for_pod(
            "ns1",
            "pod1",
            AdmissionOperation::Create,
            Identity::apiserver(),
        )
        .with_dry_run(true);
        assert!(attrs.dry_run);
        assert_eq!(attrs.operation.to_string(), "CREATE");
        let obj = AdmissionObject::other(ObjectMeta {
            namespace: "ns2".to_owned(),
            name: "pod2".to_owned(),
            ..ObjectMeta::default()
        });
        assert_eq!(attrs.effective_namespace(&obj), "ns1");
        assert_eq!(attrs.effective_name(&obj), "pod1");
    }
}
