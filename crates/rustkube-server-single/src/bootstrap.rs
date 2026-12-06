//! Idempotent cluster object bootstrap over authenticated `Loopback` using
//! least-privilege [`crate::authz::bootstrap_identity`] (`system:rk-bootstrap`,
//! NEVER `system:masters`), ensuring every write passes authz, admission,
//! validation, and audit.
//!
//! Independent creates within each dependency wave are issued concurrently so
//! `RaftStore`'s adaptive group commit batches them into a handful of WAL
//! rounds instead of ~65 sequential `fdatasync`s.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_core::{
    EndpointAddress, EndpointPort as CoreEndpointPort, EndpointSubset, Endpoints, Namespace,
    Service, ServiceAccount, ServicePort, ServiceSpec,
};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding, Subject};
use rk_api_scheduling::{
    PriorityClass,
    defaults::PREEMPT_LOWER_PRIORITY,
    validation::{SYSTEM_CLUSTER_CRITICAL, SYSTEM_CRITICAL_PRIORITY, SYSTEM_NODE_CRITICAL},
};
use rk_authz::{RbacObjectCache, SnapshotStore, bootstrap as rbac_bootstrap};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, GroupVersionKind, GroupVersionResource, ListOptions, NODE_USER_PREFIX,
    NamespaceScope, Preconditions, RequestContext, ResourceObject, RkClient, UpdateOptions,
};
use rk_informer::ShutdownSignal;
use rk_raft_store::RaftStore;
use rk_store_api::{KvStore as _, WatchCursor as _};
use tokio::task::JoinSet;

use crate::authz::{
    BootstrapPlan, LEGACY_ROLE_NODE_CONTROLLER, LEGACY_ROLE_SA_CONTROLLER, MARKER_IN_PROGRESS,
    MARKER_V3_COMPLETE, MIGRATION_V1_BOOTSTRAP_ROLE_NARROW, MIGRATION_V1_CONTROLLER_ROLES,
    MIGRATION_V1_KUBELET_CLIENT, MIGRATION_V3_CONTROLLER_MANAGER, MIGRATION_V4_CONTROLLER_MANAGER,
    MIGRATION_V5_WORKLOAD_CONTROLLERS, ROLE_BOOTSTRAP, ROLE_CLUSTERROLE_AGGREGATION,
    ROLE_CONTROLLER_MANAGER, ROLE_DAEMONSET_CONTROLLER, ROLE_DISRUPTION_CONTROLLER,
    ROLE_NODE_CONTROLLER, ROLE_NODELIFECYCLE_CONTROLLER, ROLE_RBAC_SYNCER, ROLE_SA_CONTROLLER,
    ROLE_STATEFULSET_CONTROLLER, apiserver_kubelet_client_cluster_role_binding,
    bootstrap_cluster_role_bindings, bootstrap_cluster_roles, bootstrap_identity,
    cas_rbac_migration_marker, clusterrole_aggregation_cluster_role,
    clusterrole_aggregation_cluster_role_binding, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, controller_manager_cluster_role_r1,
    legacy_node_controller_cluster_role, legacy_node_controller_cluster_role_binding,
    legacy_sa_controller_cluster_role, legacy_sa_controller_cluster_role_binding,
    narrow_r1_service_account_rules, node_controller_cluster_role,
    node_controller_cluster_role_binding, rbac_syncer_identity,
    read_bootstrap_rbac_migration_marker, read_kubelet_client_migration_marker,
    read_rbac_controller_roles_marker, read_rbac_migration_marker_with_rev,
    sa_controller_cluster_role, sa_controller_cluster_role_binding, strip_node_scoped_resources,
    strip_r1_bootstrap_role_grants, workload_controller_cluster_role_bindings,
    workload_controller_cluster_roles, write_bootstrap_marker,
    write_bootstrap_rbac_migration_marker, write_kubelet_client_migration_marker,
    write_rbac_controller_roles_marker,
};
use crate::config::ServerConfig;
use crate::error::{ServerError, err_bootstrap};

/// Bootstrap namespaces created on every cluster.
pub const BOOTSTRAP_NAMESPACES: [&str; 4] =
    ["default", "kube-system", "kube-public", "kube-node-lease"];

const RBAC_REFRESH_MAX_RETRIES: usize = 8;

// ---------------------------------------------------------------------------
// Thin ResourceObject wrappers over rk-wire (protobuf + JSON)
// ---------------------------------------------------------------------------

macro_rules! wire_object {
    ($wrapper:ident, $inner:ty, $group:expr, $version:expr, $resource:expr, $kind:expr, $namespaced:expr) => {
        #[derive(Clone, Debug, Default)]
        pub(crate) struct $wrapper(pub(crate) $inner);

        impl ResourceObject for $wrapper {
            fn gvr() -> GroupVersionResource {
                GroupVersionResource::new($group, $version, $resource)
            }

            fn gvk() -> GroupVersionKind {
                GroupVersionKind::new($group, $version, $kind)
            }

            fn is_namespaced() -> bool {
                $namespaced
            }

            fn metadata(&self) -> &ObjectMeta {
                &self.0.metadata
            }

            fn metadata_mut(&mut self) -> &mut ObjectMeta {
                &mut self.0.metadata
            }

            fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
                let mut out = Vec::with_capacity(256);
                let r = match format {
                    ContentFormat::Json => rk_wire::encode_json(&self.0, &mut out),
                    ContentFormat::Protobuf | ContentFormat::Cbor => {
                        rk_wire::encode_protobuf(&self.0, &mut out)
                    }
                };
                r.map_err(|e| ClientError::codec(format!("encode {}: {e}", $kind)))?;
                Ok(EncodedBody::new(format, out))
            }

            fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
                let opts = rk_wire::DecodeOptions::default();
                let mut warnings = Vec::new();
                let wf = match body.format {
                    ContentFormat::Json => rk_wire::WireFormat::Json,
                    ContentFormat::Protobuf | ContentFormat::Cbor => rk_wire::WireFormat::Protobuf,
                };
                let inner: $inner = rk_wire::decode(body.as_slice(), wf, &opts, &mut warnings)
                    .map_err(|e| ClientError::codec(format!("decode {}: {e}", $kind)))?;
                Ok(Self(inner))
            }
        }
    };
}

wire_object!(
    NamespaceObj,
    Namespace,
    "",
    "v1",
    "namespaces",
    "Namespace",
    false
);
wire_object!(
    ServiceAccountObj,
    ServiceAccount,
    "",
    "v1",
    "serviceaccounts",
    "ServiceAccount",
    true
);
wire_object!(ServiceObj, Service, "", "v1", "services", "Service", true);
wire_object!(
    EndpointsObj,
    Endpoints,
    "",
    "v1",
    "endpoints",
    "Endpoints",
    true
);
wire_object!(
    EndpointSliceObj,
    EndpointSlice,
    "discovery.k8s.io",
    "v1",
    "endpointslices",
    "EndpointSlice",
    true
);
wire_object!(
    PriorityClassObj,
    PriorityClass,
    "scheduling.k8s.io",
    "v1",
    "priorityclasses",
    "PriorityClass",
    false
);
wire_object!(
    ClusterRoleObj,
    ClusterRole,
    "rbac.authorization.k8s.io",
    "v1",
    "clusterroles",
    "ClusterRole",
    false
);
wire_object!(
    ClusterRoleBindingObj,
    ClusterRoleBinding,
    "rbac.authorization.k8s.io",
    "v1",
    "clusterrolebindings",
    "ClusterRoleBinding",
    false
);
wire_object!(
    RoleObj,
    Role,
    "rbac.authorization.k8s.io",
    "v1",
    "roles",
    "Role",
    true
);
wire_object!(
    RoleBindingObj,
    RoleBinding,
    "rbac.authorization.k8s.io",
    "v1",
    "rolebindings",
    "RoleBinding",
    true
);

async fn create_if_absent<C: RkClient, T: ResourceObject>(
    client: &C,
    ctx: &RequestContext,
    obj: &T,
    label: &str,
) -> Result<(), ServerError> {
    match client
        .create_typed(ctx, obj, &CreateOptions::default())
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_already_exists() => Ok(()),
        Err(e) => Err(err_bootstrap(format!("create {label}: {e}"))),
    }
}

async fn drain_wave(mut set: JoinSet<Result<(), ServerError>>) -> Result<(), ServerError> {
    while let Some(res) = set.join_next().await {
        match res {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(e),
            Err(e) => return Err(err_bootstrap(format!("bootstrap task panicked: {e}"))),
        }
    }
    Ok(())
}

/// Builds the default `ServiceAccount` object for `namespace`.
///
/// When `automount` is `true` (upstream Kubernetes v1.37.3 default),
/// `automountServiceAccountToken` is left unset (`None`), so default pods mount
/// the projected ServiceAccount token unless they explicitly opt out. When
/// `automount` is `false`, `automountServiceAccountToken` is explicitly set to
/// `Some(false)`.
#[must_use]
pub(crate) fn default_service_account(namespace: &str, automount: bool) -> ServiceAccountObj {
    ServiceAccountObj(ServiceAccount {
        type_meta: ServiceAccount::type_meta(),
        metadata: ObjectMeta {
            name: "default".to_owned(),
            namespace: namespace.to_owned(),
            ..ObjectMeta::default()
        },
        automount_service_account_token: (!automount).then_some(false),
        ..ServiceAccount::default()
    })
}

/// Upstream built-in system `PriorityClass` objects
/// (`k8s.io/kubernetes/pkg/apis/scheduling/v1/helpers.go`).
#[must_use]
pub(crate) fn system_priority_classes() -> [PriorityClassObj; 2] {
    let mk = |name: &str, value: i32, description: &str| {
        PriorityClassObj(PriorityClass {
            type_meta: PriorityClass::type_meta(),
            metadata: ObjectMeta {
                name: name.to_owned(),
                ..ObjectMeta::default()
            },
            value,
            global_default: false,
            description: description.to_owned(),
            preemption_policy: Some(PREEMPT_LOWER_PRIORITY.to_owned()),
        })
    };
    [
        mk(
            SYSTEM_NODE_CRITICAL,
            SYSTEM_CRITICAL_PRIORITY + 1000,
            "Used for system critical pods that must not be moved from their current node.",
        ),
        mk(
            SYSTEM_CLUSTER_CRITICAL,
            SYSTEM_CRITICAL_PRIORITY,
            "Used for system critical pods that must run in the cluster, but can be moved to another node if necessary.",
        ),
    ]
}

fn kubernetes_service(config: &ServerConfig, apiserver_port: u16) -> ServiceObj {
    let mut labels = BTreeMap::new();
    labels.insert("component".to_owned(), "apiserver".to_owned());
    labels.insert("provider".to_owned(), "kubernetes".to_owned());
    let cluster_ip = config.kubernetes_service_ip().to_string();
    ServiceObj(Service {
        type_meta: Service::type_meta(),
        metadata: ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        spec: ServiceSpec {
            cluster_ip: cluster_ip.clone(),
            cluster_ips: vec![cluster_ip],
            type_: "ClusterIP".to_owned(),
            session_affinity: "None".to_owned(),
            ports: vec![ServicePort {
                name: "https".to_owned(),
                protocol: "TCP".to_owned(),
                port: 443,
                target_port: IntOrString::from_int(i32::from(apiserver_port)),
                ..ServicePort::default()
            }],
            ..ServiceSpec::default()
        },
        ..Service::default()
    })
}

async fn ensure_kubernetes_service<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    config: &ServerConfig,
    apiserver_port: u16,
) -> Result<(), ServerError> {
    let desired = kubernetes_service(config, apiserver_port);
    let expected_ip = config.kubernetes_service_ip().to_string();
    let existing = match client
        .get_typed::<ServiceObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
    {
        Ok(svc) => Some(svc),
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(err_bootstrap(format!(
                "get default/kubernetes Service: {e}"
            )));
        }
    };

    let Some(mut existing) = existing else {
        return match client
            .create_typed(ctx, &desired, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is_already_exists() => Ok(()),
            Err(e) => Err(err_bootstrap(format!(
                "create default/kubernetes Service: {e}"
            ))),
        };
    };

    // Validate immutable ClusterIP / Service type against active cluster config.
    if existing.0.spec.cluster_ip != expected_ip
        || (!existing.0.spec.cluster_ips.is_empty()
            && existing.0.spec.cluster_ips != vec![expected_ip.clone()])
        || (!existing.0.spec.type_.is_empty() && existing.0.spec.type_ != "ClusterIP")
    {
        return Err(err_bootstrap(format!(
            "persisted default/kubernetes Service has clusterIP={:?} clusterIPs={:?} type={:?}, expected clusterIP={:?} type=\"ClusterIP\"",
            existing.0.spec.cluster_ip,
            existing.0.spec.cluster_ips,
            existing.0.spec.type_,
            expected_ip
        )));
    }

    // Reconcile port, targetPort, protocol, and port name if drifted (e.g. ephemeral port restart).
    let want_port = IntOrString::from_int(i32::from(apiserver_port));
    let current_matches = existing.0.spec.ports.len() == 1
        && existing.0.spec.ports.first().is_some_and(|p| {
            p.name == "https" && p.port == 443 && p.target_port == want_port && p.protocol == "TCP"
        });
    if !current_matches {
        existing.0.spec.ports = desired.0.spec.ports;
        client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
            .map_err(|e| err_bootstrap(format!("update default/kubernetes Service: {e}")))?;
    }
    Ok(())
}

/// `endpointslice.kubernetes.io/managed-by` of the apiserver-owned slice.
const KUBERNETES_SLICE_MANAGER: &str = "rustkube-apiserver";
const LABEL_MANAGED_BY: &str = "endpointslice.kubernetes.io/managed-by";
const LABEL_SERVICE_NAME: &str = "kubernetes.io/service-name";
/// Upstream `discovery.LabelSkipMirror` set on `Endpoints/default/kubernetes`
/// (`pkg/controlplane/reconcilers/endpointsadapter.go`).
const LABEL_SKIP_MIRROR: &str = "endpointslice.kubernetes.io/skip-mirror";

fn kubernetes_endpoints(
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) -> EndpointsObj {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SKIP_MIRROR.to_owned(), "true".to_owned());
    let subsets = match endpoint_ip {
        Some(ip) => vec![EndpointSubset {
            addresses: vec![EndpointAddress {
                ip: ip.to_string(),
                ..EndpointAddress::default()
            }],
            not_ready_addresses: Vec::new(),
            ports: vec![CoreEndpointPort {
                name: "https".to_owned(),
                port: i32::from(apiserver_port),
                protocol: "TCP".to_owned(),
                app_protocol: None,
            }],
        }],
        None => Vec::new(),
    };
    EndpointsObj(Endpoints {
        type_meta: Endpoints::type_meta(),
        metadata: ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        subsets,
    })
}

/// Converges `existing` onto `desired` (`subsets` and the `skip-mirror` label;
/// foreign labels are kept). Returns whether anything changed.
fn reconcile_kubernetes_endpoints(existing: &mut Endpoints, desired: &Endpoints) -> bool {
    let mut changed = false;
    if existing.subsets != desired.subsets {
        existing.subsets.clone_from(&desired.subsets);
        changed = true;
    }
    let labels = existing.metadata.labels.get_or_insert_with(BTreeMap::new);
    for (k, v) in desired.metadata.labels.iter().flatten() {
        if labels.get(k) != Some(v) {
            labels.insert(k.clone(), v.clone());
            changed = true;
        }
    }
    changed
}

/// Publishes and reconciles `Endpoints/default/kubernetes` for the apiserver
/// listener (matching upstream `pkg/controlplane/reconcilers/lease.go`).
async fn ensure_kubernetes_endpoints<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) -> Result<(), ServerError> {
    let desired = kubernetes_endpoints(endpoint_ip, apiserver_port);
    let existing = match client
        .get_typed::<EndpointsObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
    {
        Ok(ep) => Some(ep),
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(err_bootstrap(format!(
                "get default/kubernetes Endpoints: {e}"
            )));
        }
    };
    let Some(mut existing) = existing else {
        return match client
            .create_typed(ctx, &desired, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is_already_exists() => Ok(()),
            Err(e) => Err(err_bootstrap(format!(
                "create default/kubernetes Endpoints: {e}"
            ))),
        };
    };
    if reconcile_kubernetes_endpoints(&mut existing.0, &desired.0) {
        client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
            .map_err(|e| err_bootstrap(format!("update default/kubernetes Endpoints: {e}")))?;
    }
    Ok(())
}

fn kubernetes_endpoint_slice(
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) -> EndpointSliceObj {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), "kubernetes".to_owned());
    labels.insert(
        LABEL_MANAGED_BY.to_owned(),
        KUBERNETES_SLICE_MANAGER.to_owned(),
    );
    let endpoints = match endpoint_ip {
        Some(ip) => vec![Endpoint {
            addresses: Some(vec![ip.to_string()]),
            conditions: EndpointConditions {
                ready: Some(true),
                serving: Some(true),
                terminating: Some(false),
            },
            ..Endpoint::default()
        }],
        None => Vec::new(),
    };
    EndpointSliceObj(EndpointSlice {
        type_meta: EndpointSlice::type_meta(),
        metadata: ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        endpoints: Some(endpoints),
        ports: Some(vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(i32::from(apiserver_port)),
            app_protocol: None,
        }]),
    })
}

/// Returns whether `slice` is managed by this apiserver (`managed-by: rustkube-apiserver`).
/// Foreign/administrator-managed slices (any other value or absent label) are preserved untouched.
#[must_use]
fn is_owned_kubernetes_slice(slice: &EndpointSlice) -> bool {
    slice.metadata.label(LABEL_MANAGED_BY) == Some(KUBERNETES_SLICE_MANAGER)
}

/// Converges an owned, same-`addressType` `existing` slice onto `desired`
/// (`endpoints`, `ports`, and `desired` labels; foreign labels are kept).
/// Returns `false` without mutating `existing` if it is foreign-managed or
/// has a different immutable `addressType` (which requires delete + recreate).
fn reconcile_kubernetes_slice(existing: &mut EndpointSlice, desired: &EndpointSlice) -> bool {
    if !is_owned_kubernetes_slice(existing) || existing.address_type != desired.address_type {
        return false;
    }
    let mut changed = false;
    if existing.endpoints != desired.endpoints || existing.ports != desired.ports {
        existing.endpoints.clone_from(&desired.endpoints);
        existing.ports.clone_from(&desired.ports);
        changed = true;
    }
    let labels = existing.metadata.labels.get_or_insert_with(BTreeMap::new);
    for (k, v) in desired.metadata.labels.iter().flatten() {
        if labels.get(k) != Some(v) {
            labels.insert(k.clone(), v.clone());
            changed = true;
        }
    }
    changed
}

/// `DeleteOptions` whose preconditions pin exactly the observed object:
/// its `uid` and `resourceVersion` (each only when known).
#[must_use]
pub(crate) fn observed_delete_preconditions(meta: &ObjectMeta) -> DeleteOptions {
    let known = |v: &str| (!v.is_empty()).then(|| v.to_owned());
    DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: known(&meta.uid),
            resource_version: known(&meta.resource_version),
        })),
        ..DeleteOptions::default()
    }
}

/// Storage key of `EndpointSlice/default/kubernetes` watched by the background
/// reconciler while an owned slice with mismatched `addressType` is terminating
/// on finalizers.
const KEY_KUBERNETES_ENDPOINTSLICE: &[u8] = b"/registry/endpointslices/default/kubernetes";
const SLICE_RECONCILE_RETRY_INITIAL: Duration = Duration::from_millis(50);
const SLICE_RECONCILE_RETRY_MAX: Duration = Duration::from_secs(2);

/// Outcome of reconciling `EndpointSlice/default/kubernetes` during startup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KubernetesSliceOutcome {
    /// Reconciled (created, updated, already up-to-date, or preserved as foreign).
    Ready,
    /// An owned `default/kubernetes` slice with mismatched `addressType` is
    /// still terminating (pending finalizers): startup must proceed so HTTPS
    /// can serve finalizer removal, and [`run_kubernetes_endpoint_slice_reconciler`]
    /// finishes recreating the `IPv4` slice once deletion completes.
    PendingFinalization,
}

/// Parameters passed to [`run_kubernetes_endpoint_slice_reconciler`] when
/// startup observed an owned terminating `default/kubernetes` EndpointSlice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingKubernetesSlice {
    pub(crate) endpoint_ip: Option<std::net::Ipv4Addr>,
    pub(crate) apiserver_port: u16,
}

/// Outcome of [`bootstrap_cluster_with_outcome`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct BootstrapOutcome {
    /// `Some` when an owned `EndpointSlice/default/kubernetes` with mismatched
    /// immutable `addressType` is terminating on finalizers and requires a
    /// post-HTTPS background reconciler to recreate the `IPv4` slice once
    /// deletion completes.
    pub(crate) pending_kubernetes_slice: Option<PendingKubernetesSlice>,
}

/// Publishes and reconciles `EndpointSlice/default/kubernetes` for the apiserver
/// listener (matching upstream `pkg/controlplane/reconcilers/endpointsadapter.go`):
///
/// * Foreign/administrator-managed slices (`managed-by != rustkube-apiserver`) are
///   preserved untouched.
/// * Owned slices whose immutable `addressType` differs (e.g. `IPv6` -> `IPv4`) are
///   deleted with `uid` + `resourceVersion` preconditions and recreated. If a
///   finalizer keeps the slice terminating (`deletionTimestamp` set), startup
///   returns [`KubernetesSliceOutcome::PendingFinalization`] instead of failing,
///   so HTTPS can start and a background reconciler finishes recreation once
///   finalizers clear.
/// * Owned slices with matching `addressType` are reconciled in place.
async fn ensure_kubernetes_endpoint_slice<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) -> Result<KubernetesSliceOutcome, ServerError> {
    let desired = kubernetes_endpoint_slice(endpoint_ip, apiserver_port);
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<EndpointSliceObj>(
                ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
        {
            Ok(es) => Some(es),
            Err(e) if e.is_not_found() => None,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "get default/kubernetes EndpointSlice: {e}"
                )));
            }
        };
        let Some(mut existing) = existing else {
            match client
                .create_typed(ctx, &desired, &CreateOptions::default())
                .await
            {
                Ok(_) => return Ok(KubernetesSliceOutcome::Ready),
                Err(e) if e.is_already_exists() => continue,
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "create default/kubernetes EndpointSlice: {e}"
                    )));
                }
            }
        };
        if !is_owned_kubernetes_slice(&existing.0) {
            return Ok(KubernetesSliceOutcome::Ready);
        }
        if existing.0.address_type != desired.0.address_type {
            if existing.0.metadata.deletion_timestamp.is_some() {
                return Ok(KubernetesSliceOutcome::PendingFinalization);
            }
            let opts = observed_delete_preconditions(&existing.0.metadata);
            match client
                .delete_typed::<EndpointSliceObj>(
                    ctx,
                    NamespaceScope::Namespaced("default".to_owned()),
                    "kubernetes",
                    &opts,
                )
                .await
            {
                Ok(DeleteResult::Object(obj)) if obj.0.metadata.deletion_timestamp.is_some() => {
                    return Ok(KubernetesSliceOutcome::PendingFinalization);
                }
                Ok(_) => {}
                Err(e) if e.is_not_found() => {}
                Err(e) if e.is_conflict() => continue,
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "delete default/kubernetes EndpointSlice for addressType replacement: {e}"
                    )));
                }
            }
            match client
                .create_typed(ctx, &desired, &CreateOptions::default())
                .await
            {
                Ok(_) => return Ok(KubernetesSliceOutcome::Ready),
                Err(e) if e.is_already_exists() => continue,
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "recreate default/kubernetes EndpointSlice after addressType replacement: {e}"
                    )));
                }
            }
        }
        if !reconcile_kubernetes_slice(&mut existing.0, &desired.0) {
            return Ok(KubernetesSliceOutcome::Ready);
        }
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(KubernetesSliceOutcome::Ready),
            Err(e) if e.is_conflict() || e.is_not_found() => continue,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "update default/kubernetes EndpointSlice: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(
        "reconcile default/kubernetes EndpointSlice: it kept changing (409 Conflict)",
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingSliceStep {
    Done,
    RetryImmediately,
    WaitForChange,
    RetryWithBackoff,
}

async fn try_reconcile_pending_kubernetes_slice<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: &EndpointSliceObj,
) -> PendingSliceStep {
    let existing = match client
        .get_typed::<EndpointSliceObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            "kubernetes",
            &GetOptions::default(),
        )
        .await
    {
        Ok(es) => Some(es),
        Err(e) if e.is_not_found() => None,
        Err(_) => return PendingSliceStep::RetryWithBackoff,
    };
    let Some(mut existing) = existing else {
        return match client
            .create_typed(ctx, desired, &CreateOptions::default())
            .await
        {
            Ok(_) => PendingSliceStep::Done,
            Err(e) if e.is_already_exists() => PendingSliceStep::RetryImmediately,
            Err(_) => PendingSliceStep::RetryWithBackoff,
        };
    };
    if !is_owned_kubernetes_slice(&existing.0) {
        // A foreign/administrator-managed slice replaced it in the meantime; preserve untouched.
        return PendingSliceStep::Done;
    }
    if existing.0.address_type != desired.0.address_type {
        if existing.0.metadata.deletion_timestamp.is_some() {
            // Still waiting for the terminating owned slice to finish finalization.
            return PendingSliceStep::WaitForChange;
        }
        // A live owned slice with mismatched immutable `addressType` replaced
        // the finalized one before we could recreate `IPv4`; delete it with
        // UID + `resourceVersion` preconditions so we never delete a concurrent
        // foreign or `IPv4` replacement.
        let opts = observed_delete_preconditions(&existing.0.metadata);
        return match client
            .delete_typed::<EndpointSliceObj>(
                ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &opts,
            )
            .await
        {
            Ok(DeleteResult::Object(obj)) if obj.0.metadata.deletion_timestamp.is_some() => {
                PendingSliceStep::WaitForChange
            }
            Ok(_) => PendingSliceStep::RetryImmediately,
            Err(e) if e.is_not_found() || e.is_conflict() => PendingSliceStep::RetryImmediately,
            Err(_) => PendingSliceStep::RetryWithBackoff,
        };
    }
    if !reconcile_kubernetes_slice(&mut existing.0, &desired.0) {
        return PendingSliceStep::Done;
    }
    match client
        .update_typed(ctx, &existing, &UpdateOptions::default())
        .await
    {
        Ok(_) => PendingSliceStep::Done,
        Err(e) if e.is_conflict() || e.is_not_found() => PendingSliceStep::RetryImmediately,
        Err(_) => PendingSliceStep::RetryWithBackoff,
    }
}

/// Lightweight, shutdown-cancellable background task spawned when startup
/// initiated deletion of an owned `default/kubernetes` EndpointSlice with a
/// mismatched `addressType` that remained terminating on finalizers.
///
/// Watches `/registry/endpointslices/default/kubernetes` directly on `store`
/// (anchored before each reconcile pass so no delete event is missed) and
/// recreates the `IPv4` `default/kubernetes` slice over `client` once deletion
/// finishes, while preserving any foreign-managed slice untouched if one
/// replaced it in the meantime.
pub(crate) async fn run_kubernetes_endpoint_slice_reconciler<C>(
    store: RaftStore,
    client: C,
    pending: PendingKubernetesSlice,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Send + Sync + 'static,
{
    let ctx = RequestContext::new(bootstrap_identity());
    let desired = kubernetes_endpoint_slice(pending.endpoint_ip, pending.apiserver_port);
    let mut backoff = SLICE_RECONCILE_RETRY_INITIAL;
    let mut watch: Option<<RaftStore as rk_store_api::KvStore>::Watch> = None;

    loop {
        if shutdown.is_triggered() {
            return;
        }
        if watch.is_none() {
            let rev_res = tokio::select! {
                () = shutdown.cancelled() => return,
                r = store.read_index() => r,
            };
            match rev_res.and_then(|rev| store.subscribe(KEY_KUBERNETES_ENDPOINTSLICE, rev)) {
                Ok(w) => {
                    watch = Some(w);
                }
                Err(_) => {
                    let wait = backoff;
                    backoff = (backoff * 2).min(SLICE_RECONCILE_RETRY_MAX);
                    tokio::select! {
                        () = shutdown.cancelled() => return,
                        () = tokio::time::sleep(wait) => continue,
                    }
                }
            }
        }

        let step = tokio::select! {
            () = shutdown.cancelled() => return,
            s = try_reconcile_pending_kubernetes_slice(&client, &ctx, &desired) => s,
        };
        match step {
            PendingSliceStep::Done => return,
            PendingSliceStep::RetryImmediately => {
                backoff = SLICE_RECONCILE_RETRY_INITIAL;
            }
            PendingSliceStep::WaitForChange => {
                backoff = SLICE_RECONCILE_RETRY_INITIAL;
                if let Some(w) = watch.as_mut() {
                    let ev = tokio::select! {
                        () = shutdown.cancelled() => return,
                        r = w.next_event() => r,
                    };
                    if ev.is_err() {
                        watch = None;
                    } else {
                        loop {
                            match w.try_next() {
                                Ok(Some(_)) => {}
                                Ok(None) => break,
                                Err(_) => {
                                    watch = None;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            PendingSliceStep::RetryWithBackoff => {
                let wait = backoff;
                backoff = (backoff * 2).min(SLICE_RECONCILE_RETRY_MAX);
                tokio::select! {
                    () = shutdown.cancelled() => return,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        }
    }
}

/// One-time, idempotent R1-to-R2 upgrade migration for
/// `ClusterRole/system:rk-bootstrap`.
///
/// A durable store initialized by R1 (`711527bc`) already carries the
/// `"v3-complete"` bootstrap marker, so steady-state restarts skip Wave 2's
/// full RBAC upsert. Unless [`MIGRATION_V1_BOOTSTRAP_ROLE_NARROW`] is already
/// recorded under [`crate::authz::KEY_BOOTSTRAP_RBAC_MIGRATION_MARKER`], this
/// strips ONLY the R1-era `endpoints` resource and
/// `scheduling.k8s.io/priorityclasses` rule from `ClusterRole/system:rk-bootstrap`
/// (`resourceVersion`-guarded), preserving any unrelated administrator edits
/// and respecting administrator deletion (never recreating an absent role).
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub(crate) async fn migrate_r1_bootstrap_cluster_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    created_by_full_bootstrap: bool,
) -> Result<(), ServerError> {
    let marker = read_bootstrap_rbac_migration_marker(store).await?;
    if marker.as_deref() == Some(MIGRATION_V1_BOOTSTRAP_ROLE_NARROW) {
        return Ok(());
    }
    if !created_by_full_bootstrap {
        let mut converged = false;
        for _ in 0..RBAC_REFRESH_MAX_RETRIES {
            let mut existing = match client
                .get_typed::<ClusterRoleObj>(
                    ctx,
                    NamespaceScope::Cluster,
                    ROLE_BOOTSTRAP,
                    &GetOptions::default(),
                )
                .await
            {
                Ok(cr) => cr,
                Err(e) if e.is_not_found() => {
                    converged = true;
                    break;
                }
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "get ClusterRole/{ROLE_BOOTSTRAP} for R1 migration: {e}"
                    )));
                }
            };
            let Some(rules) = existing.0.rules.as_mut() else {
                converged = true;
                break;
            };
            if !strip_r1_bootstrap_role_grants(rules) {
                converged = true;
                break;
            }
            match client
                .update_typed(ctx, &existing, &UpdateOptions::default())
                .await
            {
                Ok(_) => {
                    converged = true;
                    break;
                }
                Err(e) if e.is_conflict() => {}
                Err(e) if e.is_not_found() => {
                    converged = true;
                    break;
                }
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "migrate R1 ClusterRole/{ROLE_BOOTSTRAP}: {e}"
                    )));
                }
            }
        }
        if !converged {
            return Err(err_bootstrap(format!(
                "migrate R1 ClusterRole/{ROLE_BOOTSTRAP}: too many resourceVersion conflicts"
            )));
        }
    }
    write_bootstrap_rbac_migration_marker(store, MIGRATION_V1_BOOTSTRAP_ROLE_NARROW).await
}

/// Known states of [`crate::authz::KEY_RBAC_MIGRATION_MARKER`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RbacMigrationMarker {
    /// No marker present yet (pre-v3 store).
    Absent,
    /// `v3-controller-manager`.
    V3,
    /// `v4-controller-manager`.
    V4,
    /// `v5-workload-controllers` (current).
    V5,
    /// Unknown (e.g. written by a newer server binary): never run older
    /// migrations and never overwrite or downgrade the marker.
    UnknownNewer,
}

fn classify_rbac_migration_marker(raw: Option<&[u8]>) -> RbacMigrationMarker {
    match raw {
        None => RbacMigrationMarker::Absent,
        Some(v) if v == MIGRATION_V3_CONTROLLER_MANAGER => RbacMigrationMarker::V3,
        Some(v) if v == MIGRATION_V4_CONTROLLER_MANAGER => RbacMigrationMarker::V4,
        Some(v) if v == MIGRATION_V5_WORKLOAD_CONTROLLERS => RbacMigrationMarker::V5,
        Some(_) => RbacMigrationMarker::UnknownNewer,
    }
}

/// One-time, idempotent `v5-workload-controllers` RBAC migration with
/// compare-and-swap marker commit.
///
/// * **no migration marker** (pre-`12500f7` store): ensures
///   `system:rk-controller-manager` (creating if absent, upgrading exact R1 ->
///   v4) + its binding, plus the four dedicated workload-controller
///   `ClusterRole`s and `ClusterRoleBinding`s (`system:rk-daemon-set-controller`,
///   `system:rk-statefulset-controller`, `system:rk-disruption-controller`,
///   `system:rk-node-lifecycle-controller`).
/// * [`MIGRATION_V3_CONTROLLER_MANAGER`]: upgrades an exact R1
///   `system:rk-controller-manager` if still present (preserving admin
///   deletions/edits), and creates the four dedicated workload-controller roles
///   and bindings if absent.
/// * [`MIGRATION_V4_CONTROLLER_MANAGER`]: leaves `system:rk-controller-manager`
///   untouched and creates the four dedicated workload-controller roles and
///   bindings if absent.
/// * [`MIGRATION_V5_WORKLOAD_CONTROLLERS`] or **any unknown / newer marker**:
///   skips the migration completely and never overwrites or downgrades the
///   marker.
///
/// The marker write uses a compare-and-swap against the observed `mod_rev`
/// (`ExpectRev::Absent` / `ExpectRev::Exact(rev)`), so a newer server writing
/// a newer marker concurrently can never be clobbered.
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub(crate) async fn migrate_controller_manager_rbac<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    created_by_full_bootstrap: bool,
) -> Result<(), ServerError> {
    let mut observed = read_rbac_migration_marker_with_rev(store).await?;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let state = classify_rbac_migration_marker(observed.as_ref().map(|(v, _)| v.as_slice()));
        if matches!(
            state,
            RbacMigrationMarker::V5 | RbacMigrationMarker::UnknownNewer
        ) {
            return Ok(());
        }
        if !created_by_full_bootstrap {
            let granted_before = state != RbacMigrationMarker::Absent;
            let past_v4 = state == RbacMigrationMarker::V4;
            if !past_v4 {
                migrate_controller_manager_role(client, ctx, !granted_before, true).await?;
            }
            if !granted_before {
                let binding = controller_manager_cluster_role_binding();
                let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
                create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
            }
            for role in workload_controller_cluster_roles() {
                let label = format!("ClusterRole/{}", role.metadata.name);
                create_if_absent(client, ctx, &ClusterRoleObj(role), &label).await?;
            }
            for binding in workload_controller_cluster_role_bindings() {
                let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
                create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
            }
        }
        let expect_rev = observed.as_ref().map(|(_, rev)| *rev);
        match cas_rbac_migration_marker(store, expect_rev, MIGRATION_V5_WORKLOAD_CONTROLLERS)
            .await?
        {
            Ok(()) => return Ok(()),
            Err(current) => {
                // Re-classify against the concurrently updated marker; never
                // overwrite V5 or an unknown newer marker.
                observed = current;
            }
        }
    }
    Err(err_bootstrap(
        "compare-and-swap RBAC migration marker: too many concurrent conflicts",
    ))
}

/// What [`migrate_controller_manager_role`] did.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RoleMigration {
    /// The role was absent and has been created.
    Created,
    /// The exact R1 default was replaced in place (`resourceVersion`-guarded).
    UpgradedFromR1,
    /// Already the current least-privilege rules.
    AlreadyCurrent,
    /// Administrator-modified: preserved untouched.
    PreservedCustom,
    /// Absent after an earlier grant (an administrator's deletion): not
    /// recreated.
    PreservedAbsent,
}

/// Creates (only when `create_if_absent`) or upgrades
/// `ClusterRole/system:rk-controller-manager` from the exact R1 default to the
/// least-privilege v4 rule set when `upgrade_r1` is `true`
/// (`resourceVersion`-guarded).
///
/// # Errors
/// [`ServerError`] on API failure or a role that kept changing under us.
pub(crate) async fn migrate_controller_manager_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    create_if_absent: bool,
    upgrade_r1: bool,
) -> Result<RoleMigration, ServerError> {
    let desired = controller_manager_cluster_role();
    let r1 = controller_manager_cluster_role_r1();
    let name = desired.metadata.name.clone();
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<ClusterRoleObj>(
                ctx,
                NamespaceScope::Cluster,
                &name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(cr) => cr,
            Err(e) if e.is_not_found() && !create_if_absent => {
                return Ok(RoleMigration::PreservedAbsent);
            }
            Err(e) if e.is_not_found() => {
                match client
                    .create_typed(
                        ctx,
                        &ClusterRoleObj(desired.clone()),
                        &CreateOptions::default(),
                    )
                    .await
                {
                    Ok(_) => return Ok(RoleMigration::Created),
                    Err(e) if e.is_already_exists() => continue,
                    Err(e) => return Err(err_bootstrap(format!("create ClusterRole/{name}: {e}"))),
                }
            }
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{name}: {e}"))),
        };
        if existing.0.rules == desired.rules && existing.0.aggregation_rule.is_none() {
            return Ok(RoleMigration::AlreadyCurrent);
        }
        let upgraded_from = if existing.0.aggregation_rule.is_some() {
            None
        } else if upgrade_r1 && existing.0.rules == r1.rules {
            Some(RoleMigration::UpgradedFromR1)
        } else {
            None
        };
        let Some(upgraded_from) = upgraded_from else {
            return Ok(RoleMigration::PreservedCustom);
        };
        if existing.0.metadata.resource_version.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRole/{name} has no resourceVersion to guard the migration"
            )));
        }
        // The observed `resourceVersion` stays in `metadata`: the update is a
        // compare-and-swap against exactly the R1 object we just inspected.
        let mut upgraded = existing;
        upgraded.0.rules.clone_from(&desired.rules);
        match client
            .update_typed(ctx, &upgraded, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(upgraded_from),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(e) => {
                return Err(err_bootstrap(format!("migrate ClusterRole/{name}: {e}")));
            }
        }
    }
    Err(err_bootstrap(format!(
        "migrate ClusterRole/{name}: it kept changing (409 Conflict)"
    )))
}

/// Reconciles `ClusterRoleBinding/system:node` so that the server-managed node
/// subject matches ONLY the active `system:node:<node-name>`, replacing any
/// stale previous `system:node:*` subject on node-name change.
async fn reconcile_system_node_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: ClusterRoleBinding,
    create_if_missing: bool,
) -> Result<(), ServerError> {
    let existing = match client
        .get_typed::<ClusterRoleBindingObj>(
            ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await
    {
        Ok(b) => Some(b),
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(err_bootstrap(format!(
                "get ClusterRoleBinding/system:node: {e}"
            )));
        }
    };

    let Some(mut existing) = existing else {
        if !create_if_missing {
            return Ok(());
        }
        let obj = ClusterRoleBindingObj(desired);
        return match client
            .create_typed(ctx, &obj, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is_already_exists() => Ok(()),
            Err(e) => Err(err_bootstrap(format!(
                "create ClusterRoleBinding/system:node: {e}"
            ))),
        };
    };

    // Replace any stale `User("system:node:*")` subjects with ONLY the active node subject,
    // preserving any non-node subjects an operator may have attached.
    let mut reconciled: Vec<Subject> = existing
        .0
        .subjects
        .iter()
        .filter(|s| !(s.kind == "User" && s.name.starts_with(NODE_USER_PREFIX)))
        .cloned()
        .collect();
    for subj in desired.subjects {
        if !reconciled.contains(&subj) {
            reconciled.push(subj);
        }
    }
    if reconciled != existing.0.subjects {
        existing.0.subjects = reconciled;
        client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
            .map_err(|e| err_bootstrap(format!("update ClusterRoleBinding/system:node: {e}")))?;
    }
    Ok(())
}

fn is_server_managed_cluster_role(name: &str) -> bool {
    matches!(
        name,
        "system:node"
            | ROLE_NODE_CONTROLLER
            | ROLE_SA_CONTROLLER
            | ROLE_RBAC_SYNCER
            | ROLE_BOOTSTRAP
            | ROLE_CONTROLLER_MANAGER
            | ROLE_DAEMONSET_CONTROLLER
            | ROLE_STATEFULSET_CONTROLLER
            | ROLE_DISRUPTION_CONTROLLER
            | ROLE_NODELIFECYCLE_CONTROLLER
            | ROLE_CLUSTERROLE_AGGREGATION
    )
}

/// Full (fresh / interrupted first boot) bootstrap only: creates a
/// server-managed internal `ClusterRole` if absent, or reconciles its `rules`
/// to the compiled defaults. Pre-marker upgrades use
/// [`narrow_persisted_system_node_role`] instead.
async fn upsert_server_managed_cluster_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: ClusterRole,
) -> Result<(), ServerError> {
    let name = desired.metadata.name.clone();
    let existing = match client
        .get_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, &name, &GetOptions::default())
        .await
    {
        Ok(cr) => Some(cr),
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(err_bootstrap(format!("get ClusterRole/{name}: {e}")));
        }
    };

    let Some(mut existing) = existing else {
        return create_if_absent(
            client,
            ctx,
            &ClusterRoleObj(desired),
            &format!("ClusterRole/{name}"),
        )
        .await;
    };

    if existing.0.rules != desired.rules {
        existing.0.rules = desired.rules;
        client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
            .map_err(|e| err_bootstrap(format!("update ClusterRole/{name}: {e}")))?;
    }
    Ok(())
}

/// Pre-marker upgrade: applies [`strip_node_scoped_resources`] to the
/// PERSISTED `ClusterRole/system:node` rules (no-op if absent or already
/// narrow), preserving every other admin edit verbatim.
async fn narrow_persisted_system_node_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError> {
    let get = client
        .get_typed::<ClusterRoleObj>(
            ctx,
            NamespaceScope::Cluster,
            "system:node",
            &GetOptions::default(),
        )
        .await;
    let mut existing = match get {
        Ok(cr) => cr,
        Err(e) if e.is_not_found() => return Ok(()),
        Err(e) => return Err(err_bootstrap(format!("get ClusterRole/system:node: {e}"))),
    };
    let Some(rules) = existing.0.rules.as_mut() else {
        return Ok(());
    };
    let before = rules.clone();
    strip_node_scoped_resources(rules);
    if *rules == before {
        return Ok(());
    }
    client
        .update_typed(ctx, &existing, &UpdateOptions::default())
        .await
        .map(|_| ())
        .map_err(|e| err_bootstrap(format!("update ClusterRole/system:node: {e}")))
}

/// v3 migration of a `v2-complete` store: narrows the PERSISTED
/// `ClusterRole/system:node` by removing ONLY the exact R1 default
/// ServiceAccount rules ([`narrow_r1_service_account_rules`]) with an
/// optimistic `resourceVersion` precondition (the GET's version; a conflict
/// re-reads and re-applies), so a concurrent or earlier admin edit of any
/// other rule is preserved verbatim. No-op if the role is absent or narrow.
async fn migrate_v3_system_node_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError> {
    for _ in 0..8 {
        let mut existing = match client
            .get_typed::<ClusterRoleObj>(
                ctx,
                NamespaceScope::Cluster,
                "system:node",
                &GetOptions::default(),
            )
            .await
        {
            Ok(cr) => cr,
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/system:node: {e}"))),
        };
        let Some(rules) = existing.0.rules.as_mut() else {
            return Ok(());
        };
        if !narrow_r1_service_account_rules(rules) {
            return Ok(());
        }
        // `update_typed` carries `metadata.resourceVersion` from the GET:
        // the write only lands on exactly the version that was inspected.
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_conflict() => {}
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "migrate (v3) ClusterRole/system:node: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(
        "migrate (v3) ClusterRole/system:node: too many resourceVersion conflicts",
    ))
}

/// Bootstraps namespaces, default ServiceAccounts, the `kubernetes` Service,
/// and RBAC roles/bindings over authenticated `Loopback` using least-privilege
/// `system:rk-bootstrap` (NEVER `system:masters`), driven by the
/// [`BootstrapPlan`] decided at ONE consistent MVCC revision from the
/// server-private marker ([`crate::authz::KEY_BOOTSTRAP_MARKER`]) and the
/// persisted RBAC object count:
///
/// * [`BootstrapPlan::Full`] (fresh first boot, or interrupted first boot with
///   marker `"in-progress"` / no marker and zero persisted RBAC): writes
///   `"in-progress"` BEFORE Wave 1, runs full idempotent Waves 1-3 (creating
///   any missing roles/bindings and reconciling server-managed internal
///   ClusterRoles), then commits `"v3-complete"`.
/// * [`BootstrapPlan::UpgradePreMarker`] (existing pre-marker store WITH
///   persisted RBAC): NEVER recreates admin-deleted roles/bindings; only
///   narrows `ClusterRole/system:node` (if present), ensures namespaces,
///   default ServiceAccounts and the `default/kubernetes` Service, reconciles
///   the active node subject of `ClusterRoleBinding/system:node` (if present),
///   then commits `"v3-complete"`.
/// * [`BootstrapPlan::Steady`] (`"v3-complete"`): no RBAC recreation at all
///   (admin deletions preserved); namespaces, SAs, Service and the active
///   node subject are still reconciled idempotently.
/// * [`BootstrapPlan::MigrateV3`] (`"v2-complete"`): `Steady` plus the
///   versioned v3 narrowing of the R1 default ServiceAccount rules of the
///   persisted `ClusterRole/system:node` ([`migrate_v3_system_node_role`]),
///   then commits `"v3-complete"`.
///
/// # Errors
/// [`ServerError`] if any bootstrap API call, marker write, or config validation fails.
#[allow(clippy::too_many_lines)]
pub async fn bootstrap_cluster<C>(
    client: &C,
    store: &RaftStore,
    config: &ServerConfig,
    apiserver_port: u16,
    plan: BootstrapPlan,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    bootstrap_cluster_with_outcome(client, store, config, apiserver_port, plan)
        .await
        .map(|_| ())
}

#[allow(clippy::too_many_lines)]
pub(crate) async fn bootstrap_cluster_with_outcome<C>(
    client: &C,
    store: &RaftStore,
    config: &ServerConfig,
    apiserver_port: u16,
    plan: BootstrapPlan,
) -> Result<BootstrapOutcome, ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(bootstrap_identity());
    let needs_full_bootstrap = plan == BootstrapPlan::Full;
    let endpoint_ip = config.kubernetes_endpoint_ip();
    let slice_pending = Arc::new(AtomicBool::new(false));

    // Wave 0: durably record a fresh first boot BEFORE any object is written so
    // an interruption at ANY later point is recognised as an interrupted first
    // boot (never confused with a pre-marker store with admin RBAC deletions).
    if needs_full_bootstrap {
        write_bootstrap_marker(store, MARKER_IN_PROGRESS).await?;
    }

    // Wave 1: bootstrap namespaces concurrently.
    let mut wave1 = JoinSet::new();
    for ns_name in BOOTSTRAP_NAMESPACES {
        let c = client.clone();
        let ctx = ctx.clone();
        wave1.spawn(async move {
            let ns = NamespaceObj(Namespace {
                type_meta: Namespace::type_meta(),
                metadata: ObjectMeta {
                    name: ns_name.to_owned(),
                    ..ObjectMeta::default()
                },
                ..Namespace::default()
            });
            create_if_absent(&c, &ctx, &ns, &format!("Namespace/{ns_name}")).await
        });
    }
    drain_wave(wave1).await?;

    // Wave 2: default ServiceAccounts, `kubernetes` Service, and (on first boot /
    // interrupted recovery / upgrade) ClusterRoles & Roles.
    let mut wave2 = JoinSet::new();
    for ns_name in BOOTSTRAP_NAMESPACES {
        let c = client.clone();
        let ctx = ctx.clone();
        let automount = config.automount_default_sa_token;
        wave2.spawn(async move {
            let sa = default_service_account(ns_name, automount);
            create_if_absent(&c, &ctx, &sa, &format!("ServiceAccount/{ns_name}/default")).await
        });
    }
    {
        let c = client.clone();
        let ctx = ctx.clone();
        let cfg = config.clone();
        let pending_flag = Arc::clone(&slice_pending);
        wave2.spawn(async move {
            ensure_kubernetes_service(&c, &ctx, &cfg, apiserver_port).await?;
            ensure_kubernetes_endpoints(&c, &ctx, endpoint_ip, apiserver_port).await?;
            if ensure_kubernetes_endpoint_slice(&c, &ctx, endpoint_ip, apiserver_port).await?
                == KubernetesSliceOutcome::PendingFinalization
            {
                pending_flag.store(true, Ordering::Release);
            }
            Ok(())
        });
    }
    for pc in system_priority_classes() {
        let c = client.clone();
        let ctx = ctx.clone();
        wave2.spawn(async move {
            let name = pc.0.metadata.name.clone();
            create_if_absent(&c, &ctx, &pc, &format!("PriorityClass/{name}")).await
        });
    }
    if plan == BootstrapPlan::UpgradePreMarker {
        // Narrow ONLY the PERSISTED `ClusterRole/system:node` rules in place (if
        // it still exists); never replace them with compiled defaults (which
        // would restore admin-revoked grants) or resurrect anything else.
        let c = client.clone();
        let ctx = ctx.clone();
        wave2.spawn(async move { narrow_persisted_system_node_role(&c, &ctx).await });
    }
    if plan == BootstrapPlan::MigrateV3 {
        let c = client.clone();
        let ctx = ctx.clone();
        wave2.spawn(async move { migrate_v3_system_node_role(&c, &ctx).await });
    }
    if needs_full_bootstrap {
        for cr in bootstrap_cluster_roles() {
            let c = client.clone();
            let ctx = ctx.clone();
            wave2.spawn(async move {
                let name = cr.metadata.name.clone();
                if is_server_managed_cluster_role(&name) {
                    upsert_server_managed_cluster_role(&c, &ctx, cr).await
                } else {
                    create_if_absent(
                        &c,
                        &ctx,
                        &ClusterRoleObj(cr),
                        &format!("ClusterRole/{name}"),
                    )
                    .await
                }
            });
        }
        for role in rbac_bootstrap::roles() {
            let c = client.clone();
            let ctx = ctx.clone();
            wave2.spawn(async move {
                let label = format!("Role/{}/{}", role.metadata.namespace, role.metadata.name);
                create_if_absent(&c, &ctx, &RoleObj(role), &label).await
            });
        }
    }
    drain_wave(wave2).await?;

    // Wave 3: ClusterRoleBindings and RoleBindings (on steady-state restart or
    // pre-marker upgrade, reconcile only the `system:node` subject if the binding
    // exists so deleted bootstrap bindings are never resurrected).
    let mut wave3 = JoinSet::new();
    for crb in bootstrap_cluster_role_bindings(&config.node_name) {
        let c = client.clone();
        let ctx = ctx.clone();
        if crb.metadata.name == "system:node" {
            wave3.spawn(async move {
                reconcile_system_node_binding(&c, &ctx, crb, needs_full_bootstrap).await
            });
        } else if needs_full_bootstrap {
            wave3.spawn(async move {
                let name = crb.metadata.name.clone();
                create_if_absent(
                    &c,
                    &ctx,
                    &ClusterRoleBindingObj(crb),
                    &format!("ClusterRoleBinding/{name}"),
                )
                .await
            });
        }
    }
    if needs_full_bootstrap {
        for rb in rbac_bootstrap::role_bindings() {
            let c = client.clone();
            let ctx = ctx.clone();
            wave3.spawn(async move {
                let label = format!("RoleBinding/{}/{}", rb.metadata.namespace, rb.metadata.name);
                create_if_absent(&c, &ctx, &RoleBindingObj(rb), &label).await
            });
        }
    }
    drain_wave(wave3).await?;

    // Wave 4: commit the server-private `"v3-complete"` marker directly in
    // RaftStore ONLY AFTER all bootstrap waves succeeded.
    if plan != BootstrapPlan::Steady {
        write_bootstrap_marker(store, MARKER_V3_COMPLETE).await?;
    }

    // Waves 5-6: one-time RBAC migrations + upstream controller RBAC reconcile.
    run_post_bootstrap_rbac_migrations(client, &ctx, store, plan, needs_full_bootstrap).await?;

    let pending_kubernetes_slice =
        slice_pending
            .load(Ordering::Acquire)
            .then_some(PendingKubernetesSlice {
                endpoint_ip,
                apiserver_port,
            });
    Ok(BootstrapOutcome {
        pending_kubernetes_slice,
    })
}

/// Waves 5–6 of startup bootstrap: one-time RBAC migrations (each gated by its
/// own server-private marker) followed by upstream `rbac/bootstrap-roles`
/// reconciliation of the per-controller `system:controller:*` roles and
/// bindings (`storage_rbac.go:208-260`, `reconcile_rolebindings.go:99`).
async fn run_post_bootstrap_rbac_migrations<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    plan: BootstrapPlan,
    needs_full_bootstrap: bool,
) -> Result<(), ServerError> {
    // Wave 5: one-time RBAC migrations for clusters bootstrapped by older
    // servers (before the in-process controller manager existed, before R2
    // narrowed `ClusterRole/system:rk-bootstrap`, before the API server's
    // kubelet client dropped `O=system:masters`, or before upstream controller
    // RBAC + clusterrole-aggregation existed).
    migrate_controller_manager_rbac(client, ctx, store, needs_full_bootstrap).await?;
    migrate_r1_bootstrap_cluster_role(client, ctx, store, needs_full_bootstrap).await?;
    migrate_kubelet_client_rbac(client, ctx, store, needs_full_bootstrap).await?;
    migrate_controller_roles(client, ctx, store, plan).await?;

    // Wave 6: every normal start creates absent upstream controller defaults
    // and union-reconciles existing ones; `UpgradePreMarker` recovery keeps
    // the narrower R7/R8 guarantee of never recreating admin-deleted RBAC
    // while recovering a pre-marker store.
    let create_absent = plan != BootstrapPlan::UpgradePreMarker;
    reconcile_upstream_controller_rbac(client, ctx, create_absent).await
}

/// One-time, idempotent migration creating
/// `ClusterRoleBinding/kubeadm:apiserver-kubelet-client` on persisted stores
/// upgraded from before the API server's kubelet client dropped `O=system:masters`.
/// Once [`MIGRATION_V1_KUBELET_CLIENT`] is committed, admin deletions are preserved
/// across every subsequent restart.
async fn migrate_kubelet_client_rbac<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    created_by_full_bootstrap: bool,
) -> Result<(), ServerError> {
    let marker = read_kubelet_client_migration_marker(store).await?;
    if marker.as_deref() == Some(MIGRATION_V1_KUBELET_CLIENT) {
        return Ok(());
    }
    if !created_by_full_bootstrap {
        let binding = apiserver_kubelet_client_cluster_role_binding();
        let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
        create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
    }
    write_kubelet_client_migration_marker(store, MIGRATION_V1_KUBELET_CLIENT).await
}

/// Lists all four RBAC collections at **one single consistent `resourceVersion`**
/// (`resourceVersionMatch=Exact`) over authenticated `Loopback` using
/// least-privilege `system:rk-rbac-syncer` (NEVER `system:masters`), compiles a
/// fresh [`rk_authz::RbacSnapshot`] from an **empty** [`RbacObjectCache`], and
/// atomically publishes it to `snapshot_store`.
///
/// Retries automatically if the pinned revision is compacted (`410 Gone`) so an
/// older Role can NEVER combine with a newer Binding across inconsistent revisions.
///
/// # Errors
/// [`ServerError`] if listing fails or compaction retries are exhausted.
pub async fn refresh_rbac_snapshot<C: RkClient>(
    client: &C,
    snapshot_store: &SnapshotStore,
) -> Result<RbacObjectCache, ServerError> {
    let ctx = RequestContext::new(rbac_syncer_identity());
    refresh_rbac_snapshot_with_ctx(client, &ctx, snapshot_store).await
}

/// Same as [`refresh_rbac_snapshot`] with an explicit [`RequestContext`].
///
/// # Errors
/// [`ServerError`] if listing fails or compaction retries are exhausted.
pub async fn refresh_rbac_snapshot_with_ctx<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    snapshot_store: &SnapshotStore,
) -> Result<RbacObjectCache, ServerError> {
    let mut last_err: Option<ClientError> = None;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let crs = client
            .list_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
            .await
            .map_err(|e| err_bootstrap(format!("list ClusterRoles for RBAC snapshot: {e}")))?;
        let rv = crs.metadata.resource_version.clone();
        let pinned = if rv.is_empty() || rv == "0" {
            ListOptions::default()
        } else {
            ListOptions {
                resource_version: rv,
                resource_version_match: "Exact".to_owned(),
                ..ListOptions::default()
            }
        };

        let rest = tokio::try_join!(
            client.list_typed::<ClusterRoleBindingObj>(ctx, NamespaceScope::Cluster, &pinned),
            client.list_typed::<RoleObj>(ctx, NamespaceScope::Cluster, &pinned),
            client.list_typed::<RoleBindingObj>(ctx, NamespaceScope::Cluster, &pinned),
        );
        match rest {
            Ok((crbs, roles, rbs)) => {
                let mut cache = RbacObjectCache::new();
                for o in crs.items {
                    cache.upsert_cluster_role(o.0);
                }
                for o in crbs.items {
                    cache.upsert_cluster_role_binding(o.0);
                }
                for o in roles.items {
                    cache.upsert_role(o.0);
                }
                for o in rbs.items {
                    cache.upsert_role_binding(o.0);
                }
                snapshot_store.store(cache.compile());
                return Ok(cache);
            }
            Err(e) if e.status_code() == Some(410) => {
                last_err = Some(e);
            }
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "list pinned RBAC objects for snapshot: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "refresh RBAC snapshot: compaction retries exhausted: {:?}",
        last_err
    )))
}

/// True iff `existing` is byte-identical to `shipped` across every
/// non-server-assigned field (rules, aggregationRule, labels, annotations,
/// finalizers, ownerReferences, deletionTimestamp). Any metadata-only
/// customisation (`autoupdate: "false"`, extra/aggregation labels, custom
/// annotations, finalizers, etc.) returns `false`.
fn is_exact_shipped_legacy_role(existing: &ClusterRole, shipped: &ClusterRole) -> bool {
    existing.metadata.labels == shipped.metadata.labels
        && existing.metadata.annotations == shipped.metadata.annotations
        && existing.metadata.finalizers.is_empty()
        && existing.metadata.owner_references.is_empty()
        && existing.metadata.deletion_timestamp.is_none()
        && existing.rules == shipped.rules
        && existing.aggregation_rule == shipped.aggregation_rule
}

/// True iff `existing` is byte-identical to `shipped` across every
/// non-server-assigned field (subjects, roleRef, labels, annotations,
/// finalizers, ownerReferences, deletionTimestamp). Any metadata-only or
/// subject/roleRef customisation returns `false`.
fn is_exact_shipped_legacy_binding(
    existing: &ClusterRoleBinding,
    shipped: &ClusterRoleBinding,
) -> bool {
    existing.metadata.labels == shipped.metadata.labels
        && existing.metadata.annotations == shipped.metadata.annotations
        && existing.metadata.finalizers.is_empty()
        && existing.metadata.owner_references.is_empty()
        && existing.metadata.deletion_timestamp.is_none()
        && existing.subjects == shipped.subjects
        && existing.role_ref == shipped.role_ref
}

/// True iff `existing` is already the upstream bootstrap `ClusterRole` for its
/// name (e.g. installed by Wave 6 before a crash or by an operator).
fn is_exact_upstream_controller_role(existing: &ClusterRole) -> bool {
    rbac_bootstrap::controller_roles()
        .iter()
        .find(|cr| cr.metadata.name == existing.metadata.name)
        .is_some_and(|expected| is_exact_shipped_legacy_role(existing, expected))
}

/// True iff `existing` is already the upstream bootstrap `ClusterRoleBinding`
/// for its name (bound to `ServiceAccount kube-system/<controller>`).
fn is_exact_upstream_controller_binding(existing: &ClusterRoleBinding) -> bool {
    rbac_bootstrap::controller_role_bindings()
        .iter()
        .find(|crb| crb.metadata.name == existing.metadata.name)
        .is_some_and(|expected| is_exact_shipped_legacy_binding(existing, expected))
}

/// One-time, idempotent, crash-safe [`MIGRATION_V1_CONTROLLER_ROLES`] migration:
///
/// * inspects legacy [`LEGACY_ROLE_NODE_CONTROLLER`] and
///   [`LEGACY_ROLE_SA_CONTROLLER`] objects by exact byte-identical identity
///   against the frozen pre-RB1 shipped objects (rules/subjects/roleRef AND
///   labels/annotations/finalizers/ownerReferences/deletionTimestamp):
///   - any customised object (including metadata-only customisations such as
///     `rbac.authorization.kubernetes.io/autoupdate=false` or extra labels) is
///     left completely untouched — never deleted, never copied, and a
///     customised binding's `roleRef` is never re-pointed;
///   - if a legacy object is untouched AND its peer is not an admin-customised
///     legacy object, its private `system:rk-*` counterpart is created
///     (`create_if_absent`) and the untouched legacy object is removed with
///     `uid` + `resourceVersion` preconditions;
///   - an already-installed upstream `system:controller:*` object (e.g. after
///     a crash) never matches the frozen legacy identity and is never copied to
///     `system:rk-*`;
/// * creates the in-process clusterrole-aggregation controller's private role
///   and binding if absent (skipped on `UpgradePreMarker` break-glass recovery);
/// * commits [`KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER`] **before** Wave 6
///   ([`reconcile_upstream_controller_rbac`]) installs upstream controller
///   roles/bindings, so a crash during Wave 6 never re-enters this migration.
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub(crate) async fn migrate_controller_roles<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    plan: BootstrapPlan,
) -> Result<(), ServerError> {
    let marker = read_rbac_controller_roles_marker(store).await?;
    if marker.as_deref() == Some(MIGRATION_V1_CONTROLLER_ROLES) {
        return Ok(());
    }
    for (legacy, legacy_role, legacy_binding, desired_role, desired_binding) in [
        (
            LEGACY_ROLE_NODE_CONTROLLER,
            legacy_node_controller_cluster_role(),
            legacy_node_controller_cluster_role_binding(),
            node_controller_cluster_role(),
            node_controller_cluster_role_binding(),
        ),
        (
            LEGACY_ROLE_SA_CONTROLLER,
            legacy_sa_controller_cluster_role(),
            legacy_sa_controller_cluster_role_binding(),
            sa_controller_cluster_role(),
            sa_controller_cluster_role_binding(),
        ),
    ] {
        migrate_legacy_controller_pair(
            client,
            ctx,
            legacy,
            &legacy_role,
            &legacy_binding,
            desired_role,
            desired_binding,
        )
        .await?;
    }
    if plan != BootstrapPlan::UpgradePreMarker {
        let role = clusterrole_aggregation_cluster_role();
        let label = format!("ClusterRole/{}", role.metadata.name);
        create_if_absent(client, ctx, &ClusterRoleObj(role), &label).await?;
        let binding = clusterrole_aggregation_cluster_role_binding();
        let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
        create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
    }
    write_rbac_controller_roles_marker(store, MIGRATION_V1_CONTROLLER_ROLES).await
}

/// Migrates one legacy `(ClusterRole, ClusterRoleBinding)` pair at `legacy` to
/// its private `system:rk-*` counterpart ONLY for exact untouched shipped
/// legacy objects (see [`migrate_controller_roles`]).
async fn migrate_legacy_controller_pair<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    legacy: &str,
    legacy_role: &ClusterRole,
    legacy_binding: &ClusterRoleBinding,
    desired_role: ClusterRole,
    desired_binding: ClusterRoleBinding,
) -> Result<(), ServerError> {
    let existing_role = match client
        .get_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, legacy, &GetOptions::default())
        .await
    {
        Ok(cr) => Some(cr.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{legacy}: {e}"))),
    };
    let existing_binding = match client
        .get_typed::<ClusterRoleBindingObj>(
            ctx,
            NamespaceScope::Cluster,
            legacy,
            &GetOptions::default(),
        )
        .await
    {
        Ok(crb) => Some(crb.0),
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(err_bootstrap(format!(
                "get ClusterRoleBinding/{legacy}: {e}"
            )));
        }
    };

    let role_is_exact_legacy = existing_role
        .as_ref()
        .is_some_and(|r| is_exact_shipped_legacy_role(r, legacy_role));
    let binding_is_exact_legacy = existing_binding
        .as_ref()
        .is_some_and(|b| is_exact_shipped_legacy_binding(b, legacy_binding));

    // A peer that exists, is NOT the exact shipped legacy object, and is NOT
    // already upstream's exact controller object is an admin customisation:
    // preserve the pair untouched so we neither re-point a customised binding's
    // roleRef nor swap upstream's broader role underneath it.
    let role_is_custom = existing_role
        .as_ref()
        .is_some_and(|r| !role_is_exact_legacy && !is_exact_upstream_controller_role(r));
    let binding_is_custom = existing_binding
        .as_ref()
        .is_some_and(|b| !binding_is_exact_legacy && !is_exact_upstream_controller_binding(b));

    if role_is_custom || binding_is_custom {
        return Ok(());
    }

    if role_is_exact_legacy {
        if let Some(existing) = existing_role.as_ref() {
            let label = format!("ClusterRole/{}", desired_role.metadata.name);
            create_if_absent(client, ctx, &ClusterRoleObj(desired_role), &label).await?;
            delete_observed::<ClusterRoleObj, _>(client, ctx, legacy, &existing.metadata).await?;
        }
    }
    if binding_is_exact_legacy {
        if let Some(existing) = existing_binding.as_ref() {
            let label = format!("ClusterRoleBinding/{}", desired_binding.metadata.name);
            create_if_absent(client, ctx, &ClusterRoleBindingObj(desired_binding), &label).await?;
            delete_observed::<ClusterRoleBindingObj, _>(client, ctx, legacy, &existing.metadata)
                .await?;
        }
    }
    Ok(())
}

/// Deletes cluster-scoped `name` only if it is still exactly the observed
/// object (`uid` + `resourceVersion`); a concurrent change or deletion
/// (409 / 404) leaves it alone.
async fn delete_observed<T: ResourceObject, C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    observed: &ObjectMeta,
) -> Result<(), ServerError> {
    match client
        .delete_typed::<T>(
            ctx,
            NamespaceScope::Cluster,
            name,
            &observed_delete_preconditions(observed),
        )
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() || e.is_conflict() => Ok(()),
        Err(e) => Err(err_bootstrap(format!("delete {name}: {e}"))),
    }
}

/// Upstream `rbac/bootstrap-roles` post-start hook for the per-controller
/// policy (`pkg/registry/rbac/rest/storage_rbac.go:133-134` +
/// `ensureRBACPolicy`, `:183-260`): every
/// [`rbac_bootstrap::controller_roles`] / [`rbac_bootstrap::controller_role_bindings`]
/// object is reconciled ([`rk_authz::reconcile`]: absent defaults created when
/// `create_absent`, missing permissions / subjects / labels / annotations added
/// in union mode, nothing removed, `autoupdate: "false"` respected, changed
/// `roleRef` recreated), retrying on conflict. Like upstream it attempts every
/// object before reporting the first failure.
///
/// `create_absent` is `true` on every normal start (`BootstrapPlan::Full` and
/// `BootstrapPlan::Steady`), matching upstream `storage_rbac.go:237` and
/// `reconcile_rolebindings.go:99` (including recovery after a crash between
/// deleting a binding to repair its `roleRef` and recreating it). It is `false`
/// ONLY during `BootstrapPlan::UpgradePreMarker` break-glass recovery.
///
/// # Errors
/// [`ServerError`] if any object could not be reconciled.
pub(crate) async fn reconcile_upstream_controller_rbac<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    create_absent: bool,
) -> Result<(), ServerError> {
    let crs = client
        .list_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .map_err(|e| err_bootstrap(format!("list ClusterRoles for reconciliation: {e}")))?;
    let crbs = client
        .list_typed::<ClusterRoleBindingObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .map_err(|e| err_bootstrap(format!("list ClusterRoleBindings for reconciliation: {e}")))?;
    let mut roles: BTreeMap<String, ClusterRole> = crs
        .items
        .into_iter()
        .map(|o| (o.0.metadata.name.clone(), o.0))
        .collect();
    let mut bindings: BTreeMap<String, ClusterRoleBinding> = crbs
        .items
        .into_iter()
        .map(|o| (o.0.metadata.name.clone(), o.0))
        .collect();
    let mut first_err: Option<ServerError> = None;
    for expected in rbac_bootstrap::controller_roles() {
        let existing = roles.remove(&expected.metadata.name);
        if existing.is_none() && !create_absent {
            continue;
        }
        if let Err(e) = reconcile_controller_role(client, ctx, &expected, existing).await {
            first_err.get_or_insert(e);
        }
    }
    for expected in rbac_bootstrap::controller_role_bindings() {
        let existing = bindings.remove(&expected.metadata.name);
        if existing.is_none() && !create_absent {
            continue;
        }
        if let Err(e) = reconcile_controller_binding(client, ctx, &expected, existing).await {
            first_err.get_or_insert(e);
        }
    }
    first_err.map_or(Ok(()), Err)
}

async fn reconcile_controller_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    expected: &ClusterRole,
    mut existing: Option<ClusterRole>,
) -> Result<(), ServerError> {
    use rk_authz::reconcile::{ReconcileOperation, reconcile_cluster_role};
    let name = &expected.metadata.name;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let result = reconcile_cluster_role(existing.as_ref(), expected);
        if result.protected {
            return Ok(());
        }
        let outcome = match result.operation {
            ReconcileOperation::None | ReconcileOperation::Recreate => return Ok(()),
            ReconcileOperation::Create => client
                .create_typed(ctx, &ClusterRoleObj(result.role), &CreateOptions::default())
                .await
                .map(drop),
            ReconcileOperation::Update => client
                .update_typed(ctx, &ClusterRoleObj(result.role), &UpdateOptions::default())
                .await
                .map(drop),
        };
        match outcome {
            Ok(()) => return Ok(()),
            Err(e) if e.is_conflict() || e.is_already_exists() || e.is_not_found() => {
                existing = match client
                    .get_typed::<ClusterRoleObj>(
                        ctx,
                        NamespaceScope::Cluster,
                        name,
                        &GetOptions::default(),
                    )
                    .await
                {
                    Ok(cr) => Some(cr.0),
                    Err(e) if e.is_not_found() => None,
                    Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{name}: {e}"))),
                };
            }
            Err(e) => return Err(err_bootstrap(format!("reconcile ClusterRole/{name}: {e}"))),
        }
    }
    Err(err_bootstrap(format!(
        "reconcile ClusterRole/{name}: too many conflicts"
    )))
}

async fn reconcile_controller_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    expected: &ClusterRoleBinding,
    mut existing: Option<ClusterRoleBinding>,
) -> Result<(), ServerError> {
    use rk_authz::reconcile::{ReconcileOperation, reconcile_cluster_role_binding};
    let name = &expected.metadata.name;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let result = reconcile_cluster_role_binding(existing.as_ref(), expected);
        if result.protected {
            return Ok(());
        }
        let outcome = match result.operation {
            ReconcileOperation::None => return Ok(()),
            ReconcileOperation::Recreate => {
                // `reconcile_rolebindings.go:126-141`: delete (pinned to the
                // observed object), then create.
                let observed = existing
                    .as_ref()
                    .map(|b| b.metadata.clone())
                    .unwrap_or_default();
                match client
                    .delete_typed::<ClusterRoleBindingObj>(
                        ctx,
                        NamespaceScope::Cluster,
                        name,
                        &observed_delete_preconditions(&observed),
                    )
                    .await
                {
                    Ok(_) => {}
                    Err(e) if e.is_not_found() => {}
                    Err(e) if e.is_conflict() => {
                        existing = refetch_binding(client, ctx, name).await?;
                        continue;
                    }
                    Err(e) => {
                        return Err(err_bootstrap(format!(
                            "delete ClusterRoleBinding/{name}: {e}"
                        )));
                    }
                }
                client
                    .create_typed(
                        ctx,
                        &ClusterRoleBindingObj(result.binding),
                        &CreateOptions::default(),
                    )
                    .await
                    .map(drop)
            }
            ReconcileOperation::Create => client
                .create_typed(
                    ctx,
                    &ClusterRoleBindingObj(result.binding),
                    &CreateOptions::default(),
                )
                .await
                .map(drop),
            ReconcileOperation::Update => client
                .update_typed(
                    ctx,
                    &ClusterRoleBindingObj(result.binding),
                    &UpdateOptions::default(),
                )
                .await
                .map(drop),
        };
        match outcome {
            Ok(()) => return Ok(()),
            Err(e) if e.is_conflict() || e.is_already_exists() || e.is_not_found() => {
                existing = refetch_binding(client, ctx, name).await?;
            }
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "reconcile ClusterRoleBinding/{name}: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "reconcile ClusterRoleBinding/{name}: too many conflicts"
    )))
}

async fn refetch_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
) -> Result<Option<ClusterRoleBinding>, ServerError> {
    match client
        .get_typed::<ClusterRoleBindingObj>(
            ctx,
            NamespaceScope::Cluster,
            name,
            &GetOptions::default(),
        )
        .await
    {
        Ok(crb) => Ok(Some(crb.0)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(err_bootstrap(format!("get ClusterRoleBinding/{name}: {e}"))),
    }
}

#[cfg(test)]
mod kubernetes_slice_tests {
    use super::*;

    #[test]
    fn default_sa_leaves_automount_unset_by_default() {
        let default_sa = default_service_account("default", true);
        assert_eq!(default_sa.0.automount_service_account_token, None);
        let opt_out_sa = default_service_account("default", false);
        assert_eq!(opt_out_sa.0.automount_service_account_token, Some(false));
    }

    #[test]
    fn system_priority_classes_match_upstream() {
        let [node_crit, cluster_crit] = system_priority_classes();
        assert_eq!(node_crit.0.metadata.name, "system-node-critical");
        assert_eq!(node_crit.0.value, 2_000_001_000);
        assert!(!node_crit.0.global_default);
        assert_eq!(
            node_crit.0.preemption_policy.as_deref(),
            Some("PreemptLowerPriority")
        );
        assert_eq!(cluster_crit.0.metadata.name, "system-cluster-critical");
        assert_eq!(cluster_crit.0.value, 2_000_000_000);
        assert!(!cluster_crit.0.global_default);
        assert_eq!(
            cluster_crit.0.preemption_policy.as_deref(),
            Some("PreemptLowerPriority")
        );
    }

    #[test]
    fn reconcile_endpoints_restores_skip_mirror_and_keeps_foreign_labels() {
        let desired = kubernetes_endpoints(Some(std::net::Ipv4Addr::new(192, 0, 2, 10)), 6443).0;
        let mut existing = desired.clone();
        assert!(!reconcile_kubernetes_endpoints(&mut existing, &desired));
        let labels = existing.metadata.labels.get_or_insert_with(BTreeMap::new);
        labels.remove(LABEL_SKIP_MIRROR);
        labels.insert("team".to_owned(), "infra".to_owned());
        assert!(reconcile_kubernetes_endpoints(&mut existing, &desired));
        let l = existing.metadata.labels.as_ref().unwrap();
        assert_eq!(l.get(LABEL_SKIP_MIRROR).map(String::as_str), Some("true"));
        assert_eq!(l.get("team").map(String::as_str), Some("infra"));
        let moved = kubernetes_endpoints(Some(std::net::Ipv4Addr::new(192, 0, 2, 11)), 6444).0;
        assert!(reconcile_kubernetes_endpoints(&mut existing, &moved));
        assert_eq!(existing.subsets, moved.subsets);
    }

    #[test]
    fn reconcile_restores_ownership_labels_and_keeps_foreign_ones() {
        let desired =
            kubernetes_endpoint_slice(Some(std::net::Ipv4Addr::new(192, 0, 2, 10)), 6443).0;
        let mut existing = desired.clone();
        assert!(!reconcile_kubernetes_slice(&mut existing, &desired));
        let labels = existing.metadata.labels.get_or_insert_with(BTreeMap::new);
        labels.remove(LABEL_SERVICE_NAME);
        labels.insert("team".to_owned(), "infra".to_owned());
        assert!(reconcile_kubernetes_slice(&mut existing, &desired));
        let l = existing.metadata.labels.as_ref().unwrap();
        assert_eq!(
            l.get(LABEL_SERVICE_NAME).map(String::as_str),
            Some("kubernetes")
        );
        assert_eq!(
            l.get(LABEL_MANAGED_BY).map(String::as_str),
            Some(KUBERNETES_SLICE_MANAGER)
        );
        assert_eq!(l.get("team").map(String::as_str), Some("infra"));
        let moved = kubernetes_endpoint_slice(Some(std::net::Ipv4Addr::new(192, 0, 2, 11)), 6443).0;
        assert!(reconcile_kubernetes_slice(&mut existing, &moved));
        assert_eq!(existing.endpoints, moved.endpoints);
    }

    #[test]
    fn reconcile_preserves_foreign_managed_slice_and_immutable_address_type() {
        let desired =
            kubernetes_endpoint_slice(Some(std::net::Ipv4Addr::new(192, 0, 2, 10)), 6443).0;

        // Foreign-managed IPv6 slice: must not be mutated (neither endpoints, addressType, nor labels).
        let mut foreign_labels = BTreeMap::new();
        foreign_labels.insert(LABEL_SERVICE_NAME.to_owned(), "kubernetes".to_owned());
        foreign_labels.insert(LABEL_MANAGED_BY.to_owned(), "admin-controller".to_owned());
        foreign_labels.insert("custom".to_owned(), "keep".to_owned());
        let mut foreign_v6 = EndpointSlice {
            type_meta: EndpointSlice::type_meta(),
            metadata: ObjectMeta {
                name: "kubernetes".to_owned(),
                namespace: "default".to_owned(),
                labels: Some(foreign_labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv6".to_owned(),
            endpoints: Some(vec![Endpoint {
                addresses: Some(vec!["2001:db8::1".to_owned()]),
                ..Endpoint::default()
            }]),
            ports: Some(vec![EndpointPort {
                name: Some("https".to_owned()),
                protocol: Some("TCP".to_owned()),
                port: Some(8443),
                app_protocol: None,
            }]),
        };
        let foreign_v6_before = foreign_v6.clone();
        assert!(!reconcile_kubernetes_slice(&mut foreign_v6, &desired));
        assert_eq!(foreign_v6, foreign_v6_before);

        // Foreign slice with no managed-by label at all: must also be preserved untouched.
        let mut unlabeled = desired.clone();
        unlabeled.metadata.labels = None;
        unlabeled.endpoints = Some(vec![Endpoint {
            addresses: Some(vec!["198.51.100.99".to_owned()]),
            ..Endpoint::default()
        }]);
        let unlabeled_before = unlabeled.clone();
        assert!(!reconcile_kubernetes_slice(&mut unlabeled, &desired));
        assert_eq!(unlabeled, unlabeled_before);

        // Owned slice with mismatched addressType (IPv6 vs IPv4): reconcile must NOT mutate
        // immutable addressType in place (caller replaces via delete+recreate).
        let mut owned_v6 = desired.clone();
        owned_v6.address_type = "IPv6".to_owned();
        owned_v6.endpoints = Some(vec![Endpoint {
            addresses: Some(vec!["2001:db8::2".to_owned()]),
            ..Endpoint::default()
        }]);
        let owned_v6_before = owned_v6.clone();
        assert!(!reconcile_kubernetes_slice(&mut owned_v6, &desired));
        assert_eq!(owned_v6, owned_v6_before);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn pending_slice_reconciler_preserves_foreign_replacement_and_recreates_when_absent() {
        use rk_apiserver::ApiPipeline;
        use rk_client_api::Identity;
        use rk_raft_store::{MemCheckpointStore, RaftConfig};
        use rk_wal::{Geometry, MemStore};

        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let mem_wal = MemStore::new(geo).unwrap();
        let (store, _) = RaftStore::open(
            mem_wal,
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let pipeline = Arc::new(ApiPipeline::new(store.clone()));
        let client = rk_apiserver::LoopbackClient::new(pipeline);
        let ctx = RequestContext::new(Identity::apiserver());

        // Ensure default namespace exists.
        let ns = NamespaceObj(Namespace {
            type_meta: Namespace::type_meta(),
            metadata: ObjectMeta {
                name: "default".to_owned(),
                ..ObjectMeta::default()
            },
            ..Namespace::default()
        });
        create_if_absent(&client, &ctx, &ns, "Namespace/default")
            .await
            .unwrap();

        let desired = kubernetes_endpoint_slice(Some(std::net::Ipv4Addr::new(192, 0, 2, 10)), 6443);

        // 1. Owned IPv6 slice with finalizer: ensure returns PendingFinalization,
        //    and pending reconciler returns WaitForChange while still terminating.
        let mut owned_v6 = desired.clone();
        owned_v6.0.address_type = "IPv6".to_owned();
        owned_v6.0.metadata.finalizers = vec!["example.com/hold".to_owned()];
        owned_v6.0.endpoints = Some(vec![Endpoint {
            addresses: Some(vec!["2001:db8::9".to_owned()]),
            ..Endpoint::default()
        }]);
        client
            .create_typed(&ctx, &owned_v6, &CreateOptions::default())
            .await
            .unwrap();

        let outcome = Box::pin(ensure_kubernetes_endpoint_slice(
            &client,
            &ctx,
            Some(std::net::Ipv4Addr::new(192, 0, 2, 10)),
            6443,
        ))
        .await
        .unwrap();
        assert_eq!(outcome, KubernetesSliceOutcome::PendingFinalization);
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::WaitForChange
        );

        // 2. Remove finalizer and immediately replace with a foreign IPv6 slice:
        //    reconciler MUST return Done and preserve the foreign slice untouched.
        let mut cur = client
            .get_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        cur.0.metadata.finalizers.clear();
        client
            .update_typed(&ctx, &cur, &UpdateOptions::default())
            .await
            .unwrap();

        let mut foreign_labels = BTreeMap::new();
        foreign_labels.insert(LABEL_SERVICE_NAME.to_owned(), "kubernetes".to_owned());
        foreign_labels.insert(LABEL_MANAGED_BY.to_owned(), "admin-controller".to_owned());
        let foreign_v6 = EndpointSliceObj(EndpointSlice {
            type_meta: EndpointSlice::type_meta(),
            metadata: ObjectMeta {
                name: "kubernetes".to_owned(),
                namespace: "default".to_owned(),
                labels: Some(foreign_labels),
                ..ObjectMeta::default()
            },
            address_type: "IPv6".to_owned(),
            endpoints: Some(vec![Endpoint {
                addresses: Some(vec!["2001:db8::77".to_owned()]),
                ..Endpoint::default()
            }]),
            ports: desired.0.ports.clone(),
        });
        client
            .create_typed(&ctx, &foreign_v6, &CreateOptions::default())
            .await
            .unwrap();
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::Done
        );
        let preserved = client
            .get_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(preserved.0.address_type, "IPv6");
        assert_eq!(
            preserved.0.metadata.label(LABEL_MANAGED_BY),
            Some("admin-controller")
        );

        // 3. Delete the foreign slice so none exists: reconciler recreates owned IPv4 slice.
        client
            .delete_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::Done
        );
        let recreated = client
            .get_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(recreated.0.address_type, "IPv4");
        assert!(is_owned_kubernetes_slice(&recreated.0));

        // 4. Live (non-terminating) replacement owned IPv6 slice without finalizers:
        //    reconciler MUST delete it (returning RetryImmediately) rather than stalling
        //    on WaitForChange, and then recreate the owned IPv4 slice.
        client
            .delete_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        let mut live_owned_v6 = desired.clone();
        live_owned_v6.0.address_type = "IPv6".to_owned();
        live_owned_v6.0.endpoints = Some(vec![Endpoint {
            addresses: Some(vec!["2001:db8::42".to_owned()]),
            ..Endpoint::default()
        }]);
        client
            .create_typed(&ctx, &live_owned_v6, &CreateOptions::default())
            .await
            .unwrap();
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::RetryImmediately,
            "live replacement owned IPv6 slice must be deleted instead of stalling on WaitForChange"
        );
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::Done
        );
        let recreated2 = client
            .get_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(recreated2.0.address_type, "IPv4");
        assert!(is_owned_kubernetes_slice(&recreated2.0));

        // 5. Live replacement owned IPv6 slice WITH a finalizer: reconciler initiates
        //    deletion (sets deletionTimestamp) and returns WaitForChange, then recreates
        //    IPv4 once the finalizer is removed.
        client
            .delete_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &DeleteOptions::default(),
            )
            .await
            .unwrap();
        let mut live_owned_v6_fin = live_owned_v6.clone();
        live_owned_v6_fin.0.metadata.finalizers = vec!["example.com/hold-replacement".to_owned()];
        client
            .create_typed(&ctx, &live_owned_v6_fin, &CreateOptions::default())
            .await
            .unwrap();
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::WaitForChange
        );
        let mut term = client
            .get_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert!(
            term.0.metadata.deletion_timestamp.is_some(),
            "reconciler must initiate deletion on a live replacement owned IPv6 slice with finalizer"
        );
        term.0.metadata.finalizers.clear();
        client
            .update_typed(&ctx, &term, &UpdateOptions::default())
            .await
            .unwrap();
        assert_eq!(
            Box::pin(try_reconcile_pending_kubernetes_slice(
                &client, &ctx, &desired,
            ))
            .await,
            PendingSliceStep::Done
        );
        let recreated3 = client
            .get_typed::<EndpointSliceObj>(
                &ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                "kubernetes",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(recreated3.0.address_type, "IPv4");
        assert!(is_owned_kubernetes_slice(&recreated3.0));
        store.shutdown();
    }
}
