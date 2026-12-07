//! Idempotent cluster object bootstrap over authenticated `Loopback` using
//! least-privilege [`crate::authz::bootstrap_identity`] (`system:rk-bootstrap`,
//! NEVER `system:masters`), ensuring every write passes authz, admission,
//! validation, and audit.
//!
//! Independent creates within each dependency wave are issued concurrently so
//! `RaftStore`'s adaptive group commit batches them into a handful of WAL
//! rounds instead of ~65 sequential `fdatasync`s.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use rk_api_core::{
    EndpointAddress, EndpointPort as CoreEndpointPort, EndpointSubset, Endpoints, Namespace,
    Service, ServiceAccount, ServicePort, ServiceSpec,
};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{Condition, IntOrString, ObjectMeta, Time};
use rk_api_networking::{ServiceCIDR, ServiceCIDRSpec};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, Subject};
use rk_api_scheduling::{
    PriorityClass,
    defaults::PREEMPT_LOWER_PRIORITY,
    validation::{SYSTEM_CLUSTER_CRITICAL, SYSTEM_CRITICAL_PRIORITY, SYSTEM_NODE_CRITICAL},
};
use rk_apiserver::{CreatePreconditions, with_create_preconditions};
use rk_authz::{RbacObjectCache, SnapshotStore, bootstrap as rbac_bootstrap};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, GroupVersionKind, GroupVersionResource, ListOptions, NODE_USER_PREFIX,
    NamespaceScope, Preconditions, RequestContext, ResourceObject, RkClient,
    USER_AGENT_KUBE_APISERVER, USER_AGENT_KUBE_CONTROLLER_MANAGER, UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_informer::ShutdownSignal;
#[cfg(test)]
use rk_raft_store::RaftStore;
use rk_store_api::{ExpectRev, KvStore, Revision, WatchCursor as _};
use tokio::task::JoinSet;

use crate::audit::{AuditingLoopback, atomic_delete_cluster_rbac_pair_in_store};

use crate::authz::{
    BootstrapPlan, LEGACY_ROLE_NODE_CONTROLLER, LEGACY_ROLE_SA_CONTROLLER, MARKER_IN_PROGRESS,
    MARKER_V3_COMPLETE, MIGRATION_V1_BOOTSTRAP_ROLE_NARROW, MIGRATION_V1_CONTROLLER_ROLES,
    MIGRATION_V1_KUBELET_CLIENT, PREFIX_CLUSTERROLEBINDINGS, PREFIX_CLUSTERROLES, ROLE_BOOTSTRAP,
    ROLE_CLUSTERROLE_AGGREGATION, ROLE_NODE_CONTROLLER, ROLE_RBAC_SYNCER,
    ROLE_RESOURCE_CLAIM_CONTROLLER, ROLE_SA_CONTROLLER, WAVE5_IN_PROCESS_CONTROLLER_ROLES,
    apiserver_kubelet_client_cluster_role_binding, bootstrap_cluster_role_bindings_for_mode,
    bootstrap_cluster_roles, bootstrap_identity,
    cas_preserved_legacy_controller_roles_with_marker_check,
    cas_rbac_controller_roles_marker_with_preserved, clusterrole_aggregation_cluster_role,
    clusterrole_aggregation_cluster_role_binding, expected_csr_autoapprove_target_role,
    has_dra_pdb_rbac_migrated, has_persisted_cluster_roles, legacy_node_controller_cluster_role,
    legacy_node_controller_cluster_role_binding, legacy_sa_controller_cluster_role,
    legacy_sa_controller_cluster_role_binding, local_csi_provisioner_cluster_role,
    local_csi_provisioner_cluster_role_binding, narrow_r1_service_account_rules,
    node_controller_cluster_role, node_controller_cluster_role_binding, rbac_syncer_identity,
    read_bootstrap_rbac_migration_marker, read_kubelet_client_migration_marker,
    read_local_csi_rbac_marker, read_preserved_legacy_controller_roles_with_rev,
    read_rbac_controller_roles_marker_with_rev, resourceclaim_controller_cluster_role,
    resourceclaim_controller_cluster_role_binding, sa_controller_cluster_role,
    sa_controller_cluster_role_binding, strip_node_scoped_resources,
    strip_r1_bootstrap_role_grants, write_bootstrap_marker, write_bootstrap_rbac_migration_marker,
    write_dra_pdb_rbac_migrated, write_kubelet_client_migration_marker,
    write_local_csi_rbac_marker,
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
    ServiceCidrObj,
    ServiceCIDR,
    "networking.k8s.io",
    "v1",
    "servicecidrs",
    "ServiceCIDR",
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

/// Refuses to start on a `--service-cidr` configuration that does not contain
/// every persisted Service ClusterIP (both IPv4 and IPv6).
///
/// The allocator only hands out (and only accepts) addresses of the active
/// primary/secondary CIDR(s), so a Service persisted under an earlier range —
/// e.g. a narrowed IPv4 range, a replaced secondary IPv6 range, or a removed
/// dual-stack IPv6 family — would stay outside it for ever: unreachable for
/// the proxy's range-scoped rules and impossible to re-create. The `kubernetes`
/// Service has its own, stricter check ([`ensure_kubernetes_service`]); this
/// one covers narrower or changed ranges that keep the same first IPv4 host as
/// well as dual-stack IPv6 addresses. Headless (`"None"`) and ExternalName
/// (`""`) Services have no ClusterIP and are skipped.
const SERVICE_VALIDATE_PAGE_LIMIT: i64 = 500;

async fn validate_persisted_service_ips<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    config: &ServerConfig,
) -> Result<(), ServerError> {
    let alloc = config.service_alloc_config();
    // Page the scan to bound peak startup memory on clusters with many Services (R19 P2-1).
    let mut continue_token = String::new();
    loop {
        let opts = ListOptions {
            limit: SERVICE_VALIDATE_PAGE_LIMIT,
            continue_: continue_token,
            ..ListOptions::default()
        };
        let listed = client
            .list_typed::<ServiceObj>(ctx, NamespaceScope::Cluster, &opts)
            .await
            .map_err(|e| err_bootstrap(format!("list persisted Services: {e}")))?;
        for svc in listed.items {
            let spec = &svc.0.spec;
            for ip in core::iter::once(&spec.cluster_ip).chain(spec.cluster_ips.iter()) {
                if ip.is_empty() || ip == "None" {
                    continue;
                }
                let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
                    continue;
                };
                let family = match addr {
                    std::net::IpAddr::V4(_) => "IPv4",
                    std::net::IpAddr::V6(_) => "IPv6",
                };
                match alloc.cidr_for_family(family) {
                    None => {
                        return Err(err_bootstrap(format!(
                            "persisted Service {}/{} has {family} clusterIP {addr}, which is outside --service-cidr (no {family} Service CIDR is configured): start the server with a --service-cidr that includes a {family} range containing every persisted Service ClusterIP, or delete the Service before removing that IP family",
                            svc.0.metadata.namespace, svc.0.metadata.name
                        )));
                    }
                    Some(cidr) if !cidr.contains_usable(addr) => {
                        return Err(err_bootstrap(format!(
                            "persisted Service {}/{} has clusterIP {addr}, which is outside --service-cidr {cidr}: the Service range was changed after that address was allocated. Start the server with a --service-cidr that contains every persisted Service ClusterIP (the previous range), or delete the Service before narrowing or changing the range",
                            svc.0.metadata.namespace, svc.0.metadata.name
                        )));
                    }
                    Some(_) => {}
                }
            }
        }
        if listed.metadata.continue_.is_empty() {
            break;
        }
        continue_token = listed.metadata.continue_;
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

fn log_migration_warning(msg: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ignored = writeln!(stderr, "warning: {msg}");
}

fn cluster_role_storage_key(name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(PREFIX_CLUSTERROLES.len() + name.len());
    key.extend_from_slice(PREFIX_CLUSTERROLES);
    key.extend_from_slice(name.as_bytes());
    key
}

fn cluster_role_binding_storage_key(name: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(PREFIX_CLUSTERROLEBINDINGS.len() + name.len());
    key.extend_from_slice(PREFIX_CLUSTERROLEBINDINGS);
    key.extend_from_slice(name.as_bytes());
    key
}

fn storage_decode_options() -> rk_wire::DecodeOptions {
    rk_wire::DecodeOptions {
        validation: rk_wire::FieldValidation::Ignore,
        max_len: usize::MAX,
        ..rk_wire::DecodeOptions::default()
    }
}

/// Storage-level verification of the `ClusterRole` a new binding references.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum FenceTarget {
    /// Exact expected `rules`, no `aggregationRule`, at this storage `mod_rev`.
    Verified(Revision),
    /// The role does not exist.
    Absent,
    /// Custom `rules` or an `aggregationRule`.
    Custom,
}

/// Reads `ClusterRole/role_name` straight from storage and checks it still
/// carries exactly `expected_rules` with no `aggregationRule`, capturing the
/// exact `mod_rev` a fenced binding create must observe.
async fn verify_cluster_role_in_storage<S: KvStore>(
    store: &S,
    role_name: &str,
    expected_rules: Option<&Vec<PolicyRule>>,
) -> Result<FenceTarget, ServerError> {
    let (entry, _) = store
        .get(&cluster_role_storage_key(role_name), None)
        .await
        .map_err(|e| err_bootstrap(format!("get ClusterRole/{role_name}: {e}")))?;
    let Some(entry) = entry else {
        return Ok(FenceTarget::Absent);
    };
    let live = rk_wire::decode_protobuf::<ClusterRole>(&entry.value, &storage_decode_options())
        .map_err(|e| err_bootstrap(format!("decode ClusterRole/{role_name}: {e}")))?;
    if live.aggregation_rule.is_some() || live.rules.as_ref() != expected_rules {
        return Ok(FenceTarget::Custom);
    }
    Ok(FenceTarget::Verified(entry.mod_rev))
}

/// Creates `desired` through the authenticated, audited
/// `ApiPipeline::create` path (RBAC `bind` check, admission, validation and
/// the caller's — `system:rk-bootstrap` — audit record) with the final store
/// transaction atomically fenced on the referenced `ClusterRole` still being
/// at the verified `role_rev` (and the binding key absent) via
/// [`with_create_preconditions`].
///
/// `Ok(true)` once created; `Ok(false)` when the role-revision fence or the
/// binding's absence check failed (`409`), so the caller re-reads and
/// re-verifies. Fails closed if the create committed without the fence
/// (a non-`Loopback` transport).
async fn create_role_fenced_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: &ClusterRoleBinding,
    role_rev: Revision,
) -> Result<bool, ServerError> {
    let name = &desired.metadata.name;
    let fence = Arc::new(CreatePreconditions::new(
        cluster_role_binding_storage_key(name),
        vec![(
            Bytes::from(cluster_role_storage_key(&desired.role_ref.name)),
            ExpectRev::Exact(role_rev),
        )],
    ));
    let res = with_create_preconditions(
        Arc::clone(&fence),
        client.create_typed(
            ctx,
            &ClusterRoleBindingObj(desired.clone()),
            &CreateOptions::default(),
        ),
    )
    .await;
    match res {
        Ok(_) if fence.applied() => Ok(true),
        Ok(_) => Err(err_bootstrap(format!(
            "create ClusterRoleBinding/{name}: the ClusterRole revision fence was not applied \
             (bootstrap requires the in-process Loopback transport)"
        ))),
        Err(e) if e.is_conflict() || e.is_already_exists() => Ok(false),
        Err(e) => Err(err_bootstrap(format!(
            "create ClusterRoleBinding/{name}: {e}"
        ))),
    }
}

/// [`crate::rbac_migration::Step::FencedGrant`]: grants a NEW built-in
/// `ClusterRole` and its `ClusterRoleBinding`.
///
/// * An absent role is created; an existing one must carry exactly
///   `desired_role`'s rules with no `aggregationRule`, and an existing
///   binding exactly `desired_binding`'s `roleRef` / `subjects` — anything
///   else is an administrator's conflict and fails closed (an error, no
///   object touched, the migration marker not recorded).
/// * A missing binding is created ONLY through [`create_role_fenced_binding`]:
///   the authenticated, audited bootstrap create whose store transaction is
///   atomically fenced on the exact storage `mod_rev` at which the role was
///   verified. A concurrent customization between the check and the create
///   aborts the create (`409`), and the re-read then fails closed on the
///   customized role.
///
/// # Errors
/// [`ServerError`] on API or storage failure, or a conflicting role/binding.
pub(crate) async fn ensure_fenced_role_grant<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    desired_role: &ClusterRole,
    desired_binding: &ClusterRoleBinding,
) -> Result<(), ServerError> {
    ensure_fenced_role_grant_with_hook(
        client,
        ctx,
        store,
        desired_role,
        desired_binding,
        || async {},
    )
    .await
}

async fn ensure_fenced_role_grant_with_hook<C, S, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    desired_role: &ClusterRole,
    desired_binding: &ClusterRoleBinding,
    mut before_binding_create: F,
) -> Result<(), ServerError>
where
    C: RkClient,
    S: KvStore,
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let role_name = desired_role.metadata.name.clone();
    let binding_name = desired_binding.metadata.name.clone();

    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing_role = match client
            .get_typed::<ClusterRoleObj>(
                ctx,
                NamespaceScope::Cluster,
                &role_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(cr) => Some(cr),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{role_name}: {e}"))),
        };
        let existing_binding = match client
            .get_typed::<ClusterRoleBindingObj>(
                ctx,
                NamespaceScope::Cluster,
                &binding_name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(crb) => Some(crb.0),
            Err(e) if e.is_not_found() => None,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "get ClusterRoleBinding/{binding_name}: {e}"
                )));
            }
        };

        if let Some(ref crb) = existing_binding {
            if crb.role_ref != desired_binding.role_ref || crb.subjects != desired_binding.subjects
            {
                return Err(err_bootstrap(format!(
                    "RBAC migration conflict: existing ClusterRoleBinding/{binding_name} has \
                     custom roleRef or subjects; leaving ClusterRole/{role_name} and \
                     ClusterRoleBinding/{binding_name} untouched"
                )));
            }
        }

        match existing_role {
            Some(cr) if cr.0.rules == desired_role.rules && cr.0.aggregation_rule.is_none() => {}
            Some(_) => {
                return Err(err_bootstrap(format!(
                    "RBAC migration conflict: existing ClusterRole/{role_name} has custom \
                     rules; leaving ClusterRole/{role_name} and ClusterRoleBinding/{binding_name} \
                     untouched"
                )));
            }
            None => {
                if let Err(e) = client
                    .create_typed(
                        ctx,
                        &ClusterRoleObj(desired_role.clone()),
                        &CreateOptions::default(),
                    )
                    .await
                {
                    if !e.is_already_exists() {
                        return Err(err_bootstrap(format!(
                            "create ClusterRole/{role_name}: {e}"
                        )));
                    }
                }
                // Re-read and verify the created (or concurrently created) role.
                continue;
            }
        }

        if existing_binding.is_some() {
            return Ok(());
        }

        // Capture the exact storage revision of the verified stock role; the
        // binding create is atomically fenced on it.
        let role_rev =
            match verify_cluster_role_in_storage(store, &role_name, desired_role.rules.as_ref())
                .await?
            {
                FenceTarget::Verified(rev) => rev,
                // Changed since the API read: re-read and re-classify.
                FenceTarget::Absent | FenceTarget::Custom => continue,
            };
        before_binding_create().await;
        if create_role_fenced_binding(client, ctx, desired_binding, role_rev).await? {
            return Ok(());
        }
    }
    Err(err_bootstrap(format!(
        "RBAC migration for ClusterRole/{role_name} kept encountering concurrent modifications"
    )))
}

/// [`crate::rbac_migration::Step::VerifiedBinding`]: ensures a
/// `ClusterRoleBinding` to an EXISTING stock bootstrap `ClusterRole` (the CSR
/// auto-approval bindings) exists ONLY when that target role still carries
/// its exact stock rules with no `aggregationRule` at the exact storage
/// revision where the binding commits.
///
/// The binding is created through the authenticated, audited bootstrap API
/// ([`create_role_fenced_binding`]: RBAC `bind` check, admission,
/// validation and a `system:rk-bootstrap` audit record) whose store
/// transaction is atomically fenced on `ExpectRev::Exact(verified_mod_rev)`
/// for the target `ClusterRole` key and `ExpectRev::Absent` for the binding
/// key. Any concurrent admin update (e.g. over HTTPS during degraded
/// recovery) or deletion of the target `ClusterRole` between verification
/// and commit aborts the create with `409 Conflict`, causing a fresh read and
/// re-verification rather than binding a widened or aggregated role.
///
/// If an administrator modified the target `ClusterRole` (widened/changed rules
/// or set `aggregationRule`) or deleted it, or created a custom binding with
/// the same name, creation is skipped with a clear warning rather than
/// widening access to all nodes or bootstrappers.
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub(crate) async fn ensure_verified_csr_autoapprove_binding<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    desired: &ClusterRoleBinding,
) -> Result<(), ServerError> {
    ensure_verified_csr_autoapprove_binding_with_hook(client, ctx, store, desired, || async {})
        .await
}

async fn ensure_verified_csr_autoapprove_binding_with_hook<C, S, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    desired: &ClusterRoleBinding,
    mut before_commit: F,
) -> Result<(), ServerError>
where
    C: RkClient,
    S: KvStore,
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let name = &desired.metadata.name;
    let target_role_name = &desired.role_ref.name;
    let Some(expected_rules) =
        expected_csr_autoapprove_target_role(target_role_name).map(|cr| cr.rules)
    else {
        log_migration_warning(&format!(
            "CSR auto-approval RBAC: skipping ClusterRoleBinding/{name}; unknown stock target ClusterRole/{target_role_name}"
        ));
        return Ok(());
    };

    let binding_key = cluster_role_binding_storage_key(name);
    let decode_opts = storage_decode_options();

    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let (existing_binding, _) = store
            .get(&binding_key, None)
            .await
            .map_err(|e| err_bootstrap(format!("get ClusterRoleBinding/{name}: {e}")))?;
        if let Some(entry) = existing_binding {
            let mut existing =
                rk_wire::decode_protobuf::<ClusterRoleBinding>(&entry.value, &decode_opts)
                    .map_err(|e| err_bootstrap(format!("decode ClusterRoleBinding/{name}: {e}")))?;
            rk_api_rbac::defaults::apply_defaults_cluster_role_binding(&mut existing);
            if existing.role_ref != desired.role_ref || existing.subjects != desired.subjects {
                log_migration_warning(&format!(
                    "CSR auto-approval RBAC: existing ClusterRoleBinding/{name} has custom roleRef or subjects; leaving it untouched"
                ));
            }
            return Ok(());
        }

        // Verify the referenced ClusterRole's live rules and absent
        // aggregationRule and capture its exact storage `mod_rev` so the
        // binding create is atomically fenced against concurrent admin edits.
        let verified_mod_rev = match verify_cluster_role_in_storage(
            store,
            target_role_name,
            expected_rules.as_ref(),
        )
        .await?
        {
            FenceTarget::Verified(rev) => rev,
            FenceTarget::Absent => {
                log_migration_warning(&format!(
                    "CSR auto-approval RBAC: skipping creation of ClusterRoleBinding/{name} because target ClusterRole/{target_role_name} does not exist"
                ));
                return Ok(());
            }
            FenceTarget::Custom => {
                log_migration_warning(&format!(
                    "CSR auto-approval RBAC: skipping creation of ClusterRoleBinding/{name} because target ClusterRole/{target_role_name} has custom rules or an aggregationRule"
                ));
                return Ok(());
            }
        };

        before_commit().await;
        if create_role_fenced_binding(client, ctx, desired, verified_mod_rev).await? {
            return Ok(());
        }
    }
    Err(err_bootstrap(format!(
        "RBAC migration for ClusterRoleBinding/{name} kept encountering concurrent modifications"
    )))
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
pub(crate) async fn run_kubernetes_endpoint_slice_reconciler<C, S>(
    store: S,
    client: C,
    pending: PendingKubernetesSlice,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Send + Sync + 'static,
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let ctx = RequestContext::new(bootstrap_identity()).with_user_agent(USER_AGENT_KUBE_APISERVER);
    let desired = kubernetes_endpoint_slice(pending.endpoint_ip, pending.apiserver_port);
    let mut backoff = SLICE_RECONCILE_RETRY_INITIAL;
    let mut watch: Option<<S as KvStore>::Watch> = None;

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

/// Name of the cluster's default `ServiceCIDR` object (upstream
/// `pkg/controlplane/controller/defaultservicecidr/default_servicecidr_controller.go:47`).
pub const DEFAULT_SERVICE_CIDR_NAME: &str = "kubernetes";
const DEFAULT_SERVICE_CIDR_CONTROLLER_NAME: &str = "kubernetes-service-cidr-controller";
const SERVICE_CIDR_CONDITION_READY: &str = "Ready";
const DEFAULT_SERVICE_CIDR_READY_MESSAGE: &str = "Kubernetes default Service CIDR is ready";
/// Storage key of `ServiceCIDR/kubernetes` watched by
/// [`run_default_service_cidr_reconciler`].
const KEY_DEFAULT_SERVICE_CIDR: &[u8] = b"/registry/servicecidrs/kubernetes";

fn unix_now_seconds() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// Builds the default `ServiceCIDR/kubernetes` object for `cidrs` (upstream
/// `pkg/controlplane/controller/defaultservicecidr/default_servicecidr_controller.go:171-178`).
#[must_use]
pub(crate) fn default_service_cidr(cidrs: &[String]) -> ServiceCidrObj {
    ServiceCidrObj(ServiceCIDR {
        type_meta: ServiceCIDR::type_meta(),
        metadata: ObjectMeta {
            name: DEFAULT_SERVICE_CIDR_NAME.to_owned(),
            ..ObjectMeta::default()
        },
        spec: ServiceCIDRSpec {
            cidrs: cidrs.to_vec(),
        },
        ..ServiceCIDR::default()
    })
}

enum SyncStatusOutcome {
    Done,
    Conflict,
}

/// Ports upstream `defaultservicecidr.Controller.syncStatus`
/// (`pkg/controlplane/controller/defaultservicecidr/default_servicecidr_controller.go:188-248`):
///
/// * skips while `deletionTimestamp` is set (deletion is handled elsewhere);
/// * skips if `spec.cidrs` does not match the configured `cidrs`;
/// * skips if `Ready` is already `True` or explicitly `False`;
/// * sets `Ready=True` (reason `""`, message `"Kubernetes default Service CIDR is ready"`,
///   `observedGeneration` unset / `0`) when `Ready` is missing or `Unknown`.
async fn sync_default_service_cidr_status<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    mut existing: ServiceCidrObj,
    cidrs: &[String],
) -> Result<SyncStatusOutcome, ServerError> {
    if existing.0.metadata.deletion_timestamp.is_some() {
        return Ok(SyncStatusOutcome::Done);
    }
    if existing.0.spec.cidrs != cidrs {
        return Ok(SyncStatusOutcome::Done);
    }
    let current_ready = existing
        .0
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == SERVICE_CIDR_CONDITION_READY);
    if let Some(c) = current_ready {
        if c.status == "False" || c.status == "True" {
            return Ok(SyncStatusOutcome::Done);
        }
    }
    let ready = Condition {
        type_: SERVICE_CIDR_CONDITION_READY.to_owned(),
        status: "True".to_owned(),
        observed_generation: 0,
        last_transition_time: Time::from_unix_seconds(unix_now_seconds()),
        reason: String::new(),
        message: DEFAULT_SERVICE_CIDR_READY_MESSAGE.to_owned(),
    };
    if let Some(slot) = existing
        .0
        .status
        .conditions
        .iter_mut()
        .find(|c| c.type_ == SERVICE_CIDR_CONDITION_READY)
    {
        *slot = ready;
    } else {
        existing.0.status.conditions.push(ready);
    }
    let opts = UpdateOptions {
        field_manager: DEFAULT_SERVICE_CIDR_CONTROLLER_NAME.to_owned(),
        ..UpdateOptions::default()
    };
    match client.update_status(ctx, &existing, &opts).await {
        Ok(_) => Ok(SyncStatusOutcome::Done),
        Err(e) if e.is_conflict() => Ok(SyncStatusOutcome::Conflict),
        Err(e) => Err(err_bootstrap(format!(
            "update default ServiceCIDR/kubernetes status: {e}"
        ))),
    }
}

/// Ensures the default `ServiceCIDR/kubernetes` exists with `cidrs` and
/// `Ready=True` (upstream
/// `pkg/controlplane/controller/defaultservicecidr/default_servicecidr_controller.go:141-186`).
///
/// Handles creation when absent, single-stack to dual-stack upgrade when the
/// primary CIDR matches, and status reconciliation without overwriting
/// inconsistent specs, deleting objects, or `Ready=False`.
pub(crate) async fn ensure_default_service_cidr<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    cidrs: &[String],
) -> Result<(), ServerError> {
    if cidrs.is_empty() {
        return Ok(());
    }
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<ServiceCidrObj>(
                ctx,
                NamespaceScope::Cluster,
                DEFAULT_SERVICE_CIDR_NAME,
                &GetOptions::default(),
            )
            .await
        {
            Ok(sc) => Some(sc),
            Err(e) if e.is_not_found() => None,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "get default ServiceCIDR/kubernetes: {e}"
                )));
            }
        };

        let target = match existing {
            Some(mut sc) => {
                // Single-stack to dual-stack upgrade
                // (`default_servicecidr_controller.go:149-157`).
                if cidrs.len() == 2
                    && sc.0.spec.cidrs.len() == 1
                    && sc.0.spec.cidrs.first() == cidrs.first()
                {
                    sc.0.spec.cidrs = cidrs.to_vec();
                    let opts = UpdateOptions {
                        field_manager: DEFAULT_SERVICE_CIDR_CONTROLLER_NAME.to_owned(),
                        ..UpdateOptions::default()
                    };
                    match client.update_typed(ctx, &sc, &opts).await {
                        Ok(updated) => updated,
                        Err(e) if e.is_conflict() => continue,
                        Err(e) => {
                            return Err(err_bootstrap(format!(
                                "upgrade default ServiceCIDR/kubernetes to dual-stack: {e}"
                            )));
                        }
                    }
                } else {
                    sc
                }
            }
            None => {
                let desired = default_service_cidr(cidrs);
                let opts = CreateOptions {
                    field_manager: DEFAULT_SERVICE_CIDR_CONTROLLER_NAME.to_owned(),
                    ..CreateOptions::default()
                };
                match client.create_typed(ctx, &desired, &opts).await {
                    Ok(created) => created,
                    Err(e) if e.is_already_exists() => continue,
                    Err(e) => {
                        return Err(err_bootstrap(format!(
                            "create default ServiceCIDR/kubernetes: {e}"
                        )));
                    }
                }
            }
        };

        match sync_default_service_cidr_status(client, ctx, target, cidrs).await? {
            SyncStatusOutcome::Done => return Ok(()),
            SyncStatusOutcome::Conflict => {}
        }
    }
    Err(err_bootstrap(
        "reconcile default ServiceCIDR/kubernetes: conflict retries exhausted",
    ))
}

/// Waits for the next store watch event (or shutdown), draining any queued
/// burst events. Returns `false` if the watch stream broke and must be
/// re-anchored.
async fn wait_for_watch_change<W: rk_store_api::WatchCursor>(
    watch: &mut W,
    shutdown: &mut ShutdownSignal,
) -> bool {
    let ev = tokio::select! {
        () = shutdown.cancelled() => return true,
        r = watch.next_event() => r,
    };
    if ev.is_err() {
        return false;
    }
    loop {
        match watch.try_next() {
            Ok(Some(_)) => {}
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

/// Shutdown-cancellable background controller matching upstream
/// `pkg/controlplane/controller/defaultservicecidr`: watches
/// `/registry/servicecidrs/kubernetes` on `store` and recreates
/// `ServiceCIDR/kubernetes` (with `Ready=True`) if it is deleted or its
/// `Ready` condition is cleared.
pub(crate) async fn run_default_service_cidr_reconciler<S, C>(
    store: S,
    client: C,
    cidrs: Vec<String>,
    mut shutdown: ShutdownSignal,
) where
    S: KvStore,
    C: RkClient + Send + Sync + 'static,
{
    if cidrs.is_empty() {
        return;
    }
    let ctx = RequestContext::new(bootstrap_identity());
    let mut backoff = SLICE_RECONCILE_RETRY_INITIAL;
    let mut watch: Option<S::Watch> = None;

    while !shutdown.is_triggered() {
        if watch.is_none() {
            let rev_res = tokio::select! {
                () = shutdown.cancelled() => return,
                r = store.read_index() => r,
            };
            match rev_res.and_then(|rev| store.subscribe(KEY_DEFAULT_SERVICE_CIDR, rev)) {
                Ok(w) => watch = Some(w),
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

        let res = tokio::select! {
            () = shutdown.cancelled() => return,
            r = ensure_default_service_cidr(&client, &ctx, &cidrs) => r,
        };
        if res.is_ok() {
            backoff = SLICE_RECONCILE_RETRY_INITIAL;
            if let Some(w) = watch.as_mut() {
                if !wait_for_watch_change(w, &mut shutdown).await {
                    watch = None;
                }
            }
        } else {
            let wait = backoff;
            backoff = (backoff * 2).min(SLICE_RECONCILE_RETRY_MAX);
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(wait) => {}
            }
        }
    }
}

/// HA Lease takeover: re-publishes `Service`, `Endpoints`, and `EndpointSlice`
/// `default/kubernetes` for THIS voter's apiserver listener so in-cluster
/// clients dialing the `kubernetes` Service reach the surviving leader instead
/// of a dead bootstrap voter, even when the bootstrap marker is already
/// complete. Runs as `system:rk-bootstrap` over a dedicated, Lease-term-fenced
/// loopback.
///
/// # Errors
/// [`ServerError`] on API failure (the caller retries while the term lasts).
pub(crate) async fn reconcile_kubernetes_service_endpoints<C: RkClient>(
    client: &C,
    config: &ServerConfig,
    apiserver_port: u16,
) -> Result<Option<PendingKubernetesSlice>, ServerError> {
    let ctx = RequestContext::new(bootstrap_identity());
    let endpoint_ip = config.kubernetes_endpoint_ip();
    ensure_kubernetes_service(client, &ctx, config, apiserver_port).await?;
    ensure_kubernetes_endpoints(client, &ctx, endpoint_ip, apiserver_port).await?;
    let outcome =
        ensure_kubernetes_endpoint_slice(client, &ctx, endpoint_ip, apiserver_port).await?;
    Ok(
        (outcome == KubernetesSliceOutcome::PendingFinalization).then_some(
            PendingKubernetesSlice {
                endpoint_ip,
                apiserver_port,
            },
        ),
    )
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
pub(crate) async fn migrate_r1_bootstrap_cluster_role<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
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

/// One-time grant of the in-process `local.csi.rustkube.io` provisioner's
/// `ClusterRole` / `ClusterRoleBinding`
/// ([`crate::authz::local_csi_provisioner_cluster_role`]): created if absent
/// on any boot (fresh, restart, or upgrade of a store that predates the
/// provisioner) until [`crate::authz::KEY_LOCAL_CSI_RBAC_MARKER`] records it,
/// then never again — an administrator who later deletes or narrows them
/// keeps that decision (the provisioner then simply gets `403`s).
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub(crate) async fn grant_local_csi_provisioner_rbac<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    enabled: bool,
) -> Result<(), ServerError> {
    if !enabled || read_local_csi_rbac_marker(store).await?.is_some() {
        return Ok(());
    }
    let role = local_csi_provisioner_cluster_role();
    let label = format!("ClusterRole/{}", role.metadata.name);
    create_if_absent(client, ctx, &ClusterRoleObj(role), &label).await?;
    let binding = local_csi_provisioner_cluster_role_binding();
    let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
    create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
    write_local_csi_rbac_marker(store).await
}

/// The built-in `local.csi.rustkube.io` objects: the `local-path`
/// (K3s-compatible default) and `local-csi` StorageClasses plus the
/// CSIDriver, created if absent on every boot (an administrator's edits are
/// kept; like K3s, a deleted one comes back on restart).
///
/// # Errors
/// [`ServerError`] on API failure.
async fn create_local_csi_objects<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError> {
    for sc in crate::csi_provisioner::default_storage_classes() {
        let label = format!("StorageClass/{}", sc.metadata.name);
        create_if_absent(client, ctx, &Kube::new(sc), &label).await?;
    }
    let d = crate::csi_provisioner::csi_driver_object();
    let label = format!("CSIDriver/{}", d.metadata.name);
    create_if_absent(client, ctx, &Kube::new(d), &label).await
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

/// Steady-state (`v3-complete`) HA restart / Lease-less leader takeover:
/// reconciles ONLY `ClusterRoleBinding/system:node` to the mode's desired node
/// subjects (none under `--disable-agent`), stripping every retired
/// `system:node:<name>` subject while preserving operator-added subjects.
/// Never creates the binding. Must run with the bootstrap phase gate active.
///
/// # Errors
/// [`ServerError`] on any read / update failure (the caller retries).
pub(crate) async fn reconcile_steady_system_node_binding<C: RkClient>(
    client: &C,
    config: &ServerConfig,
) -> Result<(), ServerError> {
    let ctx = RequestContext::new(bootstrap_identity());
    for crb in bootstrap_cluster_role_bindings_for_mode(&config.node_name, config.disable_agent) {
        if crb.metadata.name == "system:node" {
            return reconcile_system_node_binding(client, &ctx, crb, false).await;
        }
    }
    Ok(())
}

fn is_server_managed_cluster_role(name: &str) -> bool {
    matches!(
        name,
        "system:node"
            | ROLE_NODE_CONTROLLER
            | ROLE_SA_CONTROLLER
            | ROLE_RESOURCE_CLAIM_CONTROLLER
            | ROLE_RBAC_SYNCER
            | ROLE_BOOTSTRAP
            | ROLE_CLUSTERROLE_AGGREGATION
    )
}

/// Full (fresh / interrupted first boot) bootstrap only: creates a
/// server-managed internal `ClusterRole` if absent, or reconciles its `rules`
/// to the compiled defaults. Pre-marker upgrades use
/// [`narrow_persisted_system_node_role`] instead.
///
/// NOT for the roles of [`crate::rbac_migration::MIGRATIONS`]
/// (`system:rk-controller-manager`, ...): those are only ever created when
/// absent here and changed by the migration table, which preserves an
/// existing role that is not an exact historical default — also when a
/// full bootstrap resumes over a store that already has one.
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

/// Ensures the DRA `ResourceClaim` controller role & binding on stores
/// predating [`crate::authz::KEY_DRA_PDB_RBAC_MIGRATED`], using exact
/// destination verification (checking every `ClusterRoleBinding` and namespaced
/// `RoleBinding` across all namespaces before creating the role so a
/// pre-existing dangling binding can never be activated).
///
/// Returns `Ok(true)` only when both objects were exact-verified (allowing the
/// caller to commit [`crate::authz::KEY_DRA_PDB_RBAC_MIGRATED`]), or `Ok(false)`
/// on a destination conflict (leaving the role uncreated and marker uncommitted).
async fn migrate_dra_pdb_controller_rbac<C>(
    client: &C,
    ctx: &RequestContext,
) -> Result<bool, ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let cr = resourceclaim_controller_cluster_role();
    let crb = resourceclaim_controller_cluster_role_binding();
    let outcome = ensure_exact_role_and_binding_pair(client, ctx, &cr, &crb).await?;
    Ok(outcome == ExactInstallOutcome::Verified)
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
pub async fn bootstrap_cluster<C, S>(
    client: &C,
    store: &S,
    config: &ServerConfig,
    apiserver_port: u16,
    plan: BootstrapPlan,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
    S: KvStore,
{
    bootstrap_cluster_with_outcome(client, store, config, apiserver_port, plan)
        .await
        .map(|_| ())
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) async fn bootstrap_cluster_with_outcome<C, S>(
    client: &C,
    store: &S,
    config: &ServerConfig,
    apiserver_port: u16,
    plan: BootstrapPlan,
) -> Result<BootstrapOutcome, ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
    S: KvStore,
{
    let ctx = RequestContext::new(bootstrap_identity()).with_user_agent(USER_AGENT_KUBE_APISERVER);
    let needs_full_bootstrap = plan == BootstrapPlan::Full;
    let endpoint_ip = config.kubernetes_endpoint_ip();
    let slice_pending = Arc::new(AtomicBool::new(false));
    let needs_dra_pdb_migration =
        !needs_full_bootstrap && !has_dra_pdb_rbac_migrated(store).await?;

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
    // Upstream creates `default` ServiceAccounts only through the ServiceAccount
    // controller (`pkg/controller/serviceaccount/serviceaccounts_controller.go:223`),
    // never from `kube-apiserver` bootstrap. Keep `bootstrap_identity()` so the
    // startup `BootstrapPhaseAuthorizer` authorises Wave 2 without widening RBAC,
    // while stamping `USER_AGENT_KUBE_CONTROLLER_MANAGER` so first-boot and
    // controller-recreated default ServiceAccounts have identical ownership.
    let sa_ctx = RequestContext::new(bootstrap_identity())
        .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER);
    for ns_name in BOOTSTRAP_NAMESPACES {
        let c = client.clone();
        let ctx = sa_ctx.clone();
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
    {
        let c = client.clone();
        let ctx = ctx.clone();
        let service_cidrs = config.default_service_cidrs();
        wave2.spawn(async move { ensure_default_service_cidr(&c, &ctx, &service_cidrs).await });
    }
    // The system PriorityClasses, on EVERY start like upstream's
    // `AddSystemPriorityClasses` post-start hook (created only when absent;
    // they cannot be deleted through the API, so this never overrides an
    // administrator's decision).
    for pc in system_priority_classes() {
        let c = client.clone();
        let ctx = ctx.clone();
        wave2.spawn(async move {
            let label = format!("PriorityClass/{}", pc.0.metadata.name);
            create_if_absent(&c, &ctx, &pc, &label).await
        });
    }
    // Built-in `local.csi.rustkube.io` StorageClasses + CSIDriver.
    if config.local_csi {
        let c = client.clone();
        let ctx = ctx.clone();
        wave2.spawn(async move { create_local_csi_objects(&c, &ctx).await });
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
    // After the `kubernetes` Service check: a `--service-cidr` that no longer
    // contains a persisted ClusterIP is refused with the Service named.
    validate_persisted_service_ips(client, &ctx, config).await?;

    // Wave 3: ClusterRoleBindings and RoleBindings (on steady-state restart or
    // pre-marker upgrade, reconcile only the `system:node` subject if the binding
    // exists so deleted bootstrap bindings are never resurrected).
    let mut wave3 = JoinSet::new();
    for crb in bootstrap_cluster_role_bindings_for_mode(&config.node_name, config.disable_agent) {
        let c = client.clone();
        let ctx = ctx.clone();
        if crb.metadata.name == "system:node" {
            // ALWAYS reconcile, including `--disable-agent` (desired node
            // subjects EMPTY): a server switched to control-plane-only mode must
            // strip the retired `system:node:<name>` subject (Pod / Node mutation
            // grants) while preserving operator-added subjects.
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

    let mut dra_pdb_migrated = true;
    if needs_dra_pdb_migration && has_persisted_cluster_roles(store).await? {
        dra_pdb_migrated = migrate_dra_pdb_controller_rbac(client, &ctx).await?;
    }

    // Wave 4: commit the server-private `"v3-complete"` marker directly in
    // RaftStore ONLY AFTER all bootstrap waves succeeded.
    if plan != BootstrapPlan::Steady {
        write_bootstrap_marker(store, MARKER_V3_COMPLETE).await?;
    }
    if (needs_full_bootstrap || needs_dra_pdb_migration) && dra_pdb_migrated {
        write_dra_pdb_rbac_migrated(store).await?;
    }

    // Waves 5-6: one-time RBAC migrations + upstream controller RBAC reconcile.
    let audit_client = (client as &dyn core::any::Any).downcast_ref::<AuditingLoopback<S>>();
    run_post_bootstrap_rbac_migrations(
        client,
        audit_client,
        &ctx,
        store,
        plan,
        needs_full_bootstrap,
        config.local_csi,
    )
    .await?;

    // Wave 6: one-time narrowing of the persisted `ClusterRole/system:node`
    // (`get volumeattachments` is decided by the Node authorizer only).
    crate::node_role::migrate_node_role(client, &ctx, store, needs_full_bootstrap).await?;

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
async fn run_post_bootstrap_rbac_migrations<C: RkClient, S: KvStore + 'static>(
    client: &C,
    audit_client: Option<&AuditingLoopback<S>>,
    ctx: &RequestContext,
    store: &S,
    plan: BootstrapPlan,
    needs_full_bootstrap: bool,
    enable_local_csi: bool,
) -> Result<(), ServerError> {
    // Wave 5: one-time RBAC migrations for clusters bootstrapped by older
    // servers (before the in-process controller manager existed, before R2
    // narrowed `ClusterRole/system:rk-bootstrap`, before the API server's
    // kubelet client dropped `O=system:masters`, or before upstream controller
    // RBAC + clusterrole-aggregation existed).
    crate::rbac_migration::run(client, ctx, store).await?;
    grant_local_csi_provisioner_rbac(client, ctx, store, enable_local_csi).await?;
    migrate_r1_bootstrap_cluster_role(client, ctx, store, needs_full_bootstrap).await?;
    migrate_kubelet_client_rbac(client, ctx, store, needs_full_bootstrap).await?;
    let ctrl_roles_run = migrate_controller_roles(client, audit_client, ctx, store).await?;

    // Wave 6: every normal start creates absent upstream controller defaults
    // and union-reconciles existing ones; `UpgradePreMarker` recovery keeps
    // the narrower R7/R8 guarantee of never recreating admin-deleted RBAC
    // while recovering a pre-marker store. Any legacy controller name
    // classified by Wave 5 as customised, dangling, or blocked by a destination
    // conflict is skipped so Wave 6 never reconciles it as an upstream default.
    let create_absent = plan != BootstrapPlan::UpgradePreMarker;
    reconcile_upstream_controller_rbac(client, ctx, create_absent, &ctrl_roles_run.skip_wave6)
        .await?;

    // Commit the deferred controller-roles V1 marker ONLY AFTER Wave 6
    // succeeded, so a leader crash between Wave 5 and Wave 6 never leaves the
    // marker committed with missing stock controller bindings.
    if let Some(pending) = ctrl_roles_run.pending_commit {
        commit_controller_roles_marker(store, pending).await?;
    }
    Ok(())
}

/// One-time, idempotent migration creating
/// `ClusterRoleBinding/kubeadm:apiserver-kubelet-client` on persisted stores
/// upgraded from before the API server's kubelet client dropped `O=system:masters`.
/// Once [`MIGRATION_V1_KUBELET_CLIENT`] is committed, admin deletions are preserved
/// across every subsequent restart.
async fn migrate_kubelet_client_rbac<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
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
    let ctx =
        RequestContext::new(rbac_syncer_identity()).with_user_agent(USER_AGENT_KUBE_APISERVER);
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

fn normalized_map(m: &Option<BTreeMap<String, String>>) -> Option<&BTreeMap<String, String>> {
    m.as_ref().filter(|x| !x.is_empty())
}

/// True iff `existing` is byte-identical to `expected` across every
/// non-server-assigned field (name, namespace, rules, aggregationRule,
/// labels, annotations, finalizers, ownerReferences, deletionTimestamp).
/// Any metadata-only customisation (`autoupdate: "false"`, extra/aggregation
/// labels, custom annotations, finalizers, etc.) returns `false`.
fn is_exact_shipped_legacy_role(existing: &ClusterRole, expected: &ClusterRole) -> bool {
    existing.metadata.name == expected.metadata.name
        && existing.metadata.namespace == expected.metadata.namespace
        && normalized_map(&existing.metadata.labels) == normalized_map(&expected.metadata.labels)
        && normalized_map(&existing.metadata.annotations)
            == normalized_map(&expected.metadata.annotations)
        && existing.metadata.finalizers == expected.metadata.finalizers
        && existing.metadata.owner_references == expected.metadata.owner_references
        && existing.metadata.deletion_timestamp.is_none()
        && existing.rules.as_deref().unwrap_or_default()
            == expected.rules.as_deref().unwrap_or_default()
        && existing.aggregation_rule == expected.aggregation_rule
}

/// True iff `existing` is byte-identical to `expected` across every
/// non-server-assigned field (name, namespace, subjects, roleRef, labels,
/// annotations, finalizers, ownerReferences, deletionTimestamp). Any
/// metadata-only or subject/roleRef customisation returns `false`.
fn is_exact_shipped_legacy_binding(
    existing: &ClusterRoleBinding,
    expected: &ClusterRoleBinding,
) -> bool {
    existing.metadata.name == expected.metadata.name
        && existing.metadata.namespace == expected.metadata.namespace
        && normalized_map(&existing.metadata.labels) == normalized_map(&expected.metadata.labels)
        && normalized_map(&existing.metadata.annotations)
            == normalized_map(&expected.metadata.annotations)
        && existing.metadata.finalizers == expected.metadata.finalizers
        && existing.metadata.owner_references == expected.metadata.owner_references
        && existing.metadata.deletion_timestamp.is_none()
        && existing.subjects == expected.subjects
        && existing.role_ref == expected.role_ref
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

/// Classification of [`crate::authz::KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ControllerRolesMigrationMarker {
    /// Never written: run the one-time legacy controller-role migration and
    /// install the clusterrole-aggregation controller's private credentials.
    Absent,
    /// [`MIGRATION_V1_CONTROLLER_ROLES`]: migration already completed.
    V1,
    /// Unknown (e.g. written by a newer server binary): never re-run older
    /// migrations and never overwrite or downgrade the marker.
    UnknownNewer,
}

fn classify_controller_roles_marker(raw: Option<&[u8]>) -> ControllerRolesMigrationMarker {
    match raw {
        None => ControllerRolesMigrationMarker::Absent,
        Some(v) if v == MIGRATION_V1_CONTROLLER_ROLES => ControllerRolesMigrationMarker::V1,
        Some(_) => ControllerRolesMigrationMarker::UnknownNewer,
    }
}

/// Outcome of verifying/installing one or a pair of destination RBAC objects
/// with exact expected content.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ExactInstallOutcome {
    /// Destination object(s) exist with EXACTLY the expected content.
    Verified,
    /// A pre-existing destination object differs from expected (or disappeared
    /// concurrently): nothing was bound to a mismatched role and no legacy
    /// source was deleted.
    DestinationConflict,
}

/// Migration decision for one legacy `system:controller:*` pair.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LegacyPairDecision {
    /// Untouched legacy objects (if any) migrated cleanly to `system:rk-*`
    /// and deleted; Wave 6 may reconcile the upstream default at this name.
    Migrated,
    /// At least one legacy object was classified as admin-customised and
    /// preserved untouched; Wave 6 MUST skip this name on this boot AND across
    /// subsequent restarts.
    PreservedCustom,
    /// A pre-existing destination `system:rk-*` object differed from expected
    /// (or a legacy object changed concurrently before delete); nothing was
    /// bound or deleted, Wave 6 MUST skip this name, and the migration marker
    /// MUST NOT be committed so a later boot can retry.
    DestinationConflict,
}

async fn get_cluster_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
) -> Result<Option<ClusterRole>, ServerError> {
    match client
        .get_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, name, &GetOptions::default())
        .await
    {
        Ok(cr) => Ok(Some(cr.0)),
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(err_bootstrap(format!("get ClusterRole/{name}: {e}"))),
    }
}

async fn get_cluster_role_binding<C: RkClient>(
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

/// True iff `role_ref` targets `ClusterRole/<role_name>` in the RBAC API group.
fn role_ref_targets_cluster_role(role_ref: &rk_api_rbac::RoleRef, role_name: &str) -> bool {
    role_ref.kind == "ClusterRole"
        && role_ref.name == role_name
        && (role_ref.api_group == "rbac.authorization.k8s.io" || role_ref.api_group.is_empty())
}

/// Scans ALL `ClusterRoleBinding`s and all-namespace `RoleBinding`s for any
/// binding whose `roleRef` targets `ClusterRole/<role_name>`.
///
/// Any binding other than the exact `expected_binding` (when provided) is a
/// conflict (`Ok(true)`), so creating a missing private `ClusterRole` can never
/// unexpectedly hand its grants to a pre-existing binding under another name or
/// in any namespace (upstream `pkg/registry/rbac/validation/rule.go:191`).
async fn has_unexpected_binding_to_cluster_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    role_name: &str,
    expected_binding: Option<&ClusterRoleBinding>,
) -> Result<bool, ServerError> {
    let crbs = client
        .list_typed::<ClusterRoleBindingObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .map_err(|e| err_bootstrap(format!("list ClusterRoleBindings for {role_name}: {e}")))?;
    for crb in &crbs.items {
        if role_ref_targets_cluster_role(&crb.0.role_ref, role_name) {
            let is_expected =
                expected_binding.is_some_and(|exp| is_exact_shipped_legacy_binding(&crb.0, exp));
            if !is_expected {
                return Ok(true);
            }
        }
    }
    let rbs = client
        .list_typed::<RoleBindingObj>(ctx, NamespaceScope::Cluster, &ListOptions::default())
        .await
        .map_err(|e| err_bootstrap(format!("list RoleBindings for {role_name}: {e}")))?;
    for rb in &rbs.items {
        if role_ref_targets_cluster_role(&rb.0.role_ref, role_name) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Ensures `desired` `ClusterRole` exists with EXACTLY the expected content:
/// never treats `AlreadyExists` as success when the existing object differs,
/// and before CREATING a missing private role scans all `ClusterRoleBinding`s
/// and `RoleBinding`s for any binding targeting `desired` other than
/// `expected_binding`.
async fn ensure_exact_cluster_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: &ClusterRole,
    expected_binding: Option<&ClusterRoleBinding>,
) -> Result<ExactInstallOutcome, ServerError> {
    let name = &desired.metadata.name;
    if let Some(existing) = get_cluster_role(client, ctx, name).await? {
        return Ok(if is_exact_shipped_legacy_role(&existing, desired) {
            ExactInstallOutcome::Verified
        } else {
            ExactInstallOutcome::DestinationConflict
        });
    }
    if has_unexpected_binding_to_cluster_role(client, ctx, name, expected_binding).await? {
        return Ok(ExactInstallOutcome::DestinationConflict);
    }
    match client
        .create_typed(
            ctx,
            &ClusterRoleObj(desired.clone()),
            &CreateOptions::default(),
        )
        .await
    {
        Ok(_) => Ok(ExactInstallOutcome::Verified),
        Err(e) if e.is_already_exists() => {
            let Some(existing) = get_cluster_role(client, ctx, name).await? else {
                return Ok(ExactInstallOutcome::DestinationConflict);
            };
            Ok(if is_exact_shipped_legacy_role(&existing, desired) {
                ExactInstallOutcome::Verified
            } else {
                ExactInstallOutcome::DestinationConflict
            })
        }
        Err(e) => Err(err_bootstrap(format!("create ClusterRole/{name}: {e}"))),
    }
}

/// Ensures `desired` `ClusterRoleBinding` exists with EXACTLY the expected
/// content: never treats `AlreadyExists` as success when the existing object
/// differs.
async fn ensure_exact_cluster_role_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: &ClusterRoleBinding,
) -> Result<ExactInstallOutcome, ServerError> {
    let name = &desired.metadata.name;
    if let Some(existing) = get_cluster_role_binding(client, ctx, name).await? {
        return Ok(if is_exact_shipped_legacy_binding(&existing, desired) {
            ExactInstallOutcome::Verified
        } else {
            ExactInstallOutcome::DestinationConflict
        });
    }
    match client
        .create_typed(
            ctx,
            &ClusterRoleBindingObj(desired.clone()),
            &CreateOptions::default(),
        )
        .await
    {
        Ok(_) => Ok(ExactInstallOutcome::Verified),
        Err(e) if e.is_already_exists() => {
            let Some(existing) = get_cluster_role_binding(client, ctx, name).await? else {
                return Ok(ExactInstallOutcome::DestinationConflict);
            };
            Ok(if is_exact_shipped_legacy_binding(&existing, desired) {
                ExactInstallOutcome::Verified
            } else {
                ExactInstallOutcome::DestinationConflict
            })
        }
        Err(e) => Err(err_bootstrap(format!(
            "create ClusterRoleBinding/{name}: {e}"
        ))),
    }
}

/// Pre-checks both destination objects and installs/verifies
/// `(desired_role, desired_binding)` with EXACT expected content: never
/// creates the binding unless the role is verified exact, never creates the
/// role if any `ClusterRoleBinding` or `RoleBinding` (under any name or
/// namespace) other than the exact `desired_binding` already references it,
/// and never creates the role if a conflicting binding at `desired_binding`'s
/// name already exists.
async fn ensure_exact_role_and_binding_pair<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired_role: &ClusterRole,
    desired_binding: &ClusterRoleBinding,
) -> Result<ExactInstallOutcome, ServerError> {
    if let Some(existing_role) = get_cluster_role(client, ctx, &desired_role.metadata.name).await? {
        if !is_exact_shipped_legacy_role(&existing_role, desired_role) {
            return Ok(ExactInstallOutcome::DestinationConflict);
        }
    }
    if let Some(existing_binding) =
        get_cluster_role_binding(client, ctx, &desired_binding.metadata.name).await?
    {
        if !is_exact_shipped_legacy_binding(&existing_binding, desired_binding) {
            return Ok(ExactInstallOutcome::DestinationConflict);
        }
    }
    if ensure_exact_cluster_role(client, ctx, desired_role, Some(desired_binding)).await?
        != ExactInstallOutcome::Verified
    {
        return Ok(ExactInstallOutcome::DestinationConflict);
    }
    ensure_exact_cluster_role_binding(client, ctx, desired_binding).await
}

/// Loads the persisted preserved-legacy skip set and expires any name whose
/// legacy `ClusterRole` AND `ClusterRoleBinding` are both gone (persisting the
/// narrowed set via CAS checked against `marker_rev`), so Wave 6 recreates
/// deleted upstream defaults like upstream `ensureRBACPolicy`
/// (`pkg/registry/rbac/rest/storage_rbac.go:208`).
///
/// Returns `Ok(Ok(skip_set))` on success, or `Ok(Err(current_marker))` on CAS
/// conflict so the caller can re-classify and retry.
async fn load_and_expire_preserved_legacy_roles<C: RkClient, S: KvStore>(
    client: &C,
    ctx: &RequestContext,
    store: &S,
    marker_rev: rk_store_api::Revision,
) -> Result<Result<BTreeSet<String>, Option<(Vec<u8>, rk_store_api::Revision)>>, ServerError> {
    let (preserved, preserved_rev) = read_preserved_legacy_controller_roles_with_rev(store).await?;
    if preserved.is_empty() {
        return Ok(Ok(preserved));
    }
    let mut still_preserved = BTreeSet::new();
    for name in &preserved {
        let role_exists = get_cluster_role(client, ctx, name).await?.is_some();
        let binding_exists = get_cluster_role_binding(client, ctx, name).await?.is_some();
        if role_exists || binding_exists {
            still_preserved.insert(name.clone());
        }
    }
    if still_preserved == preserved {
        return Ok(Ok(still_preserved));
    }
    match cas_preserved_legacy_controller_roles_with_marker_check(
        store,
        marker_rev,
        preserved_rev,
        &still_preserved,
    )
    .await?
    {
        Ok(()) => Ok(Ok(still_preserved)),
        Err(current) => Ok(Err(current)),
    }
}

/// Result of [`migrate_controller_roles`]: Wave 6 skip names plus an optional
/// deferred marker commit applied ONLY AFTER Wave 6 finishes reconciling
/// upstream controller RBAC.
pub(crate) struct ControllerRolesMigrationOutcome {
    pub(crate) skip_wave6: BTreeSet<String>,
    pub(crate) pending_commit: Option<PendingControllerRolesCommit>,
}

/// Deferred CAS commit for [`crate::authz::KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER`].
pub(crate) struct PendingControllerRolesCommit {
    expect_rev: Option<rk_store_api::Revision>,
    preserved_custom: BTreeSet<String>,
}

/// Commits [`crate::authz::KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER`]
/// atomically with any preserved legacy names after Wave 6 completes, never
/// overwriting `V1` or an unknown newer marker written concurrently.
async fn commit_controller_roles_marker<S: KvStore>(
    store: &S,
    pending: PendingControllerRolesCommit,
) -> Result<(), ServerError> {
    match cas_rbac_controller_roles_marker_with_preserved(
        store,
        pending.expect_rev,
        MIGRATION_V1_CONTROLLER_ROLES,
        &pending.preserved_custom,
    )
    .await?
    {
        Ok(()) => Ok(()),
        Err(current) => {
            let state =
                classify_controller_roles_marker(current.as_ref().map(|(v, _)| v.as_slice()));
            if matches!(
                state,
                ControllerRolesMigrationMarker::V1 | ControllerRolesMigrationMarker::UnknownNewer
            ) {
                return Ok(());
            }
            Err(err_bootstrap(
                "compare-and-swap deferred RBAC controller-roles migration marker conflicted",
            ))
        }
    }
}

/// One-time, idempotent, crash-safe [`MIGRATION_V1_CONTROLLER_ROLES`] migration
/// with deferred compare-and-swap marker commit:
///
/// * inspects legacy [`LEGACY_ROLE_NODE_CONTROLLER`] and
///   [`LEGACY_ROLE_SA_CONTROLLER`] objects by exact byte-identical identity
///   against the frozen pre-RB1 shipped objects (rules/subjects/roleRef AND
///   labels/annotations/finalizers/ownerReferences/deletionTimestamp):
///   - any customised object (including metadata-only customisations such as
///     `rbac.authorization.kubernetes.io/autoupdate=false` or extra labels) or
///     dangling legacy binding (missing source role) is left completely untouched
///     — never deleted, never copied, never re-pointed, and its name is recorded
///     in the returned skip set (and persisted atomically with the marker) so
///     Wave 6 never reconciles it as an upstream default;
///   - if a legacy object is untouched AND its peer is not an admin-customised
///     legacy object, each destination `system:rk-*` object is verified to exist
///     with EXACTLY the expected content BEFORE creating any binding or deleting
///     any legacy source; a conflicting pre-existing destination leaves legacy
///     objects intact, skips Wave 6 for that name, and withholds the marker so
///     the migration remains consistent and retryable;
///   - an already-installed upstream `system:controller:*` object (e.g. after
///     a crash) never matches the frozen legacy identity and is never copied to
///     `system:rk-*`;
/// * creates and exact-verifies the in-process clusterrole-aggregation
///   controller's private role and binding on every migration path (including
///   `UpgradePreMarker`, since these credentials never existed in pre-marker
///   stores and `admin`/`edit`/`view` rely on stored aggregated rules);
/// * returns a [`PendingControllerRolesCommit`] that the caller commits **after**
///   Wave 6 ([`reconcile_upstream_controller_rbac`]) succeeds, never overwriting
///   `V1` or an unknown newer marker written by a future binary.
///
/// # Errors
/// [`ServerError`] on API or storage failure.
pub(crate) async fn migrate_controller_roles<C: RkClient, S: KvStore + 'static>(
    client: &C,
    audit_client: Option<&AuditingLoopback<S>>,
    ctx: &RequestContext,
    store: &S,
) -> Result<ControllerRolesMigrationOutcome, ServerError> {
    let mut observed = read_rbac_controller_roles_marker_with_rev(store).await?;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let state = classify_controller_roles_marker(observed.as_ref().map(|(v, _)| v.as_slice()));
        if matches!(
            state,
            ControllerRolesMigrationMarker::V1 | ControllerRolesMigrationMarker::UnknownNewer
        ) {
            let Some((_, marker_rev)) = observed else {
                return Ok(ControllerRolesMigrationOutcome {
                    skip_wave6: BTreeSet::new(),
                    pending_commit: None,
                });
            };
            match load_and_expire_preserved_legacy_roles(client, ctx, store, marker_rev).await? {
                Ok(skip) => {
                    return Ok(ControllerRolesMigrationOutcome {
                        skip_wave6: skip,
                        pending_commit: None,
                    });
                }
                Err(current) => {
                    observed = current;
                    continue;
                }
            }
        }

        let mut skip_wave6 = BTreeSet::new();
        let mut preserved_custom = BTreeSet::new();
        let mut had_destination_conflict = false;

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
            let pair = LegacyControllerPair {
                legacy,
                legacy_role: &legacy_role,
                legacy_binding: &legacy_binding,
                desired_role: &desired_role,
                desired_binding: &desired_binding,
            };
            match migrate_legacy_controller_pair(client, audit_client, ctx, store, &pair).await? {
                LegacyPairDecision::Migrated => {}
                LegacyPairDecision::PreservedCustom => {
                    skip_wave6.insert(legacy.to_owned());
                    preserved_custom.insert(legacy.to_owned());
                }
                LegacyPairDecision::DestinationConflict => {
                    skip_wave6.insert(legacy.to_owned());
                    had_destination_conflict = true;
                }
            }
        }

        let agg_role = clusterrole_aggregation_cluster_role();
        let agg_binding = clusterrole_aggregation_cluster_role_binding();
        if ensure_exact_role_and_binding_pair(client, ctx, &agg_role, &agg_binding).await?
            != ExactInstallOutcome::Verified
        {
            had_destination_conflict = true;
        }

        if had_destination_conflict {
            // Leave the marker uncommitted so the next boot retries cleanly
            // once the conflicting destination object is resolved.
            return Ok(ControllerRolesMigrationOutcome {
                skip_wave6,
                pending_commit: None,
            });
        }

        let expect_rev = observed.as_ref().map(|(_, rev)| *rev);
        return Ok(ControllerRolesMigrationOutcome {
            skip_wave6,
            pending_commit: Some(PendingControllerRolesCommit {
                expect_rev,
                preserved_custom,
            }),
        });
    }
    Err(err_bootstrap(
        "compare-and-swap RBAC controller-roles migration marker: too many concurrent conflicts",
    ))
}

struct LegacyControllerPair<'a> {
    legacy: &'a str,
    legacy_role: &'a ClusterRole,
    legacy_binding: &'a ClusterRoleBinding,
    desired_role: &'a ClusterRole,
    desired_binding: &'a ClusterRoleBinding,
}

fn parse_observed_rev(meta: &ObjectMeta, kind: &str, name: &str) -> Result<Revision, ServerError> {
    meta.resource_version
        .parse::<u64>()
        .ok()
        .filter(|&v| v != 0)
        .map(Revision)
        .ok_or_else(|| {
            err_bootstrap(format!(
                "{kind}/{name} has invalid resourceVersion {:?}",
                meta.resource_version
            ))
        })
}

/// Atomically deletes BOTH legacy `ClusterRole/<legacy>` and
/// `ClusterRoleBinding/<legacy>` in ONE single Raft MVCC `BatchTxnRequest`
/// guarded by `ExpectRev::Exact(mod_rev)` on both objects at their observed
/// revisions, emitting attributed `delete` audit events for BOTH resources via
/// [`AuditingLoopback::atomic_delete_cluster_rbac_pair`] on commit (and NO
/// false `"delete"` audit entry on conflict abort).
///
/// Returns `Ok(Some(commit_rev))` on commit, or `Ok(None)` on precondition
/// conflict so the caller re-reads and reclassifies the pair.
async fn delete_observed_legacy_pair_atomic<S: KvStore + 'static>(
    audit_client: Option<&AuditingLoopback<S>>,
    ctx: &RequestContext,
    store: &S,
    legacy: &str,
    role_meta: &ObjectMeta,
    binding_meta: &ObjectMeta,
) -> Result<Option<Revision>, ServerError> {
    let role_rev = parse_observed_rev(role_meta, "ClusterRole", legacy)?;
    let binding_rev = parse_observed_rev(binding_meta, "ClusterRoleBinding", legacy)?;
    match audit_client {
        Some(auditing) => {
            auditing
                .atomic_delete_cluster_rbac_pair(ctx, store, legacy, role_rev, binding_rev)
                .await
        }
        None => {
            atomic_delete_cluster_rbac_pair_in_store(store, legacy, role_rev, binding_rev).await
        }
    }
}

/// Migrates one legacy `(ClusterRole, ClusterRoleBinding)` pair at `pair.legacy`
/// to its private `system:rk-*` counterpart ONLY for exact untouched shipped
/// legacy objects, verifying exact expected content of every destination object
/// before creating a binding or atomically deleting both legacy sources in one
/// `BatchTxnRequest` (re-reading and reclassifying on precondition conflict;
/// see [`migrate_controller_roles`]).
async fn migrate_legacy_controller_pair<C: RkClient, S: KvStore + 'static>(
    client: &C,
    audit_client: Option<&AuditingLoopback<S>>,
    ctx: &RequestContext,
    store: &S,
    pair: &LegacyControllerPair<'_>,
) -> Result<LegacyPairDecision, ServerError> {
    let legacy = pair.legacy;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing_role = get_cluster_role(client, ctx, legacy).await?;
        let existing_binding = get_cluster_role_binding(client, ctx, legacy).await?;

        let role_is_exact_legacy = existing_role
            .as_ref()
            .is_some_and(|r| is_exact_shipped_legacy_role(r, pair.legacy_role));
        let binding_is_exact_legacy = existing_binding
            .as_ref()
            .is_some_and(|b| is_exact_shipped_legacy_binding(b, pair.legacy_binding));

        // A peer that exists, is NOT the exact shipped legacy object, and is NOT
        // already upstream's exact controller object is an admin customisation:
        // preserve the pair untouched so we neither re-point a customised binding's
        // roleRef nor swap upstream's broader role underneath it, and instruct
        // Wave 6 to skip this name.
        let role_is_custom = existing_role
            .as_ref()
            .is_some_and(|r| !role_is_exact_legacy && !is_exact_upstream_controller_role(r));
        let binding_is_custom = existing_binding
            .as_ref()
            .is_some_and(|b| !binding_is_exact_legacy && !is_exact_upstream_controller_binding(b));

        if role_is_custom || binding_is_custom {
            return Ok(LegacyPairDecision::PreservedCustom);
        }

        match (role_is_exact_legacy, binding_is_exact_legacy) {
            (true, true) => {
                if ensure_exact_role_and_binding_pair(
                    client,
                    ctx,
                    pair.desired_role,
                    pair.desired_binding,
                )
                .await?
                    != ExactInstallOutcome::Verified
                {
                    return Ok(LegacyPairDecision::DestinationConflict);
                }
                if let (Some(role_existing), Some(binding_existing)) =
                    (existing_role.as_ref(), existing_binding.as_ref())
                {
                    if delete_observed_legacy_pair_atomic(
                        audit_client,
                        ctx,
                        store,
                        legacy,
                        &role_existing.metadata,
                        &binding_existing.metadata,
                    )
                    .await?
                    .is_none()
                    {
                        // Precondition failed on one or both objects: zero
                        // mutations were applied; re-read and reclassify.
                        continue;
                    }
                }
                return Ok(LegacyPairDecision::Migrated);
            }
            (true, false) => {
                if ensure_exact_cluster_role(client, ctx, pair.desired_role, None).await?
                    != ExactInstallOutcome::Verified
                {
                    return Ok(LegacyPairDecision::DestinationConflict);
                }
                if let Some(existing) = existing_role.as_ref() {
                    if !delete_observed::<ClusterRoleObj, _>(
                        client,
                        ctx,
                        legacy,
                        &existing.metadata,
                    )
                    .await?
                    {
                        continue;
                    }
                }
                return Ok(LegacyPairDecision::Migrated);
            }
            (false, true) => {
                // Legacy source role missing (or already replaced by upstream)
                // while the legacy User binding remains (upstream
                // `pkg/registry/rbac/validation/rule.go:191,249`: a missing
                // role grants no rules and does not block other bindings).
                // Never create a private binding whose effect exceeds what the
                // legacy pair granted, and never let Wave 6 recreate a missing
                // role under the dangling legacy User binding. Preserve it as
                // skipped and warn so V1 commits cleanly without stalling HA;
                // once the operator deletes the dangling binding, the skip
                // entry expires on the next restart and Wave 6 reconciles
                // upstream defaults.
                crate::log::warn(
                    "rbac-migration",
                    "dangling_legacy_binding",
                    format!(
                        "ClusterRoleBinding/{legacy} references missing or non-legacy \
                         ClusterRole/{legacy}; preserving binding without activating private \
                         controller role until resolved"
                    ),
                );
                return Ok(LegacyPairDecision::PreservedCustom);
            }
            (false, false) => return Ok(LegacyPairDecision::Migrated),
        }
    }
    Ok(LegacyPairDecision::DestinationConflict)
}

/// Deletes cluster-scoped `name` only if it is still exactly the observed
/// object (`uid` + `resourceVersion`). Returns `Ok(true)` if deleted or
/// already gone (`404`), and `Ok(false)` on `409 Conflict` (meaning the object
/// was concurrently modified and must not be treated as deleted).
async fn delete_observed<T: ResourceObject, C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    observed: &ObjectMeta,
) -> Result<bool, ServerError> {
    match client
        .delete_typed::<T>(
            ctx,
            NamespaceScope::Cluster,
            name,
            &observed_delete_preconditions(observed),
        )
        .await
    {
        Ok(_) => Ok(true),
        Err(e) if e.is_not_found() => Ok(true),
        Err(e) if e.is_conflict() => Ok(false),
        Err(e) => Err(err_bootstrap(format!("delete {name}: {e}"))),
    }
}

/// Upstream `rbac/bootstrap-roles` post-start hook for the per-controller
/// policy (`pkg/registry/rbac/rest/storage_rbac.go:133-134` +
/// `ensureRBACPolicy`, `:183-260`): every
/// [`rbac_bootstrap::controller_roles`] / [`rbac_bootstrap::controller_role_bindings`]
/// object (except any legacy name in `skip_names` preserved by Wave 5) is
/// reconciled ([`rk_authz::reconcile`]: absent defaults created when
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
    skip_names: &BTreeSet<String>,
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
        if skip_names.contains(&expected.metadata.name)
            || WAVE5_IN_PROCESS_CONTROLLER_ROLES.contains(&expected.metadata.name.as_str())
        {
            continue;
        }
        let existing = roles.remove(&expected.metadata.name);
        if existing.is_none() && !create_absent {
            continue;
        }
        if let Err(e) = reconcile_controller_role(client, ctx, &expected, existing).await {
            first_err.get_or_insert(e);
        }
    }
    for expected in rbac_bootstrap::controller_role_bindings() {
        if skip_names.contains(&expected.metadata.name)
            || WAVE5_IN_PROCESS_CONTROLLER_ROLES.contains(&expected.metadata.name.as_str())
        {
            continue;
        }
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

    fn mem_pipeline_client() -> (RaftStore, rk_apiserver::LoopbackClient<RaftStore>) {
        use rk_apiserver::ApiPipeline;
        use rk_raft_store::{MemCheckpointStore, RaftConfig};
        use rk_wal::{Geometry, MemStore};

        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open(
            MemStore::new(geo).unwrap(),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .unwrap();
        let client = rk_apiserver::LoopbackClient::new(Arc::new(ApiPipeline::new(store.clone())));
        (store, client)
    }

    #[tokio::test]
    async fn switching_to_disable_agent_strips_retired_node_subject_but_keeps_operator_subjects() {
        let (store, client) = mem_pipeline_client();
        let ctx = RequestContext::new(bootstrap_identity());

        // 1. First boot WITH the local agent: `system:node:cp-1` is bound.
        let mut cfg = ServerConfig::for_tests("/tmp/rk-unused");
        cfg.node_name = "cp-1".to_owned();
        Box::pin(bootstrap_cluster_with_outcome(
            &client,
            &store,
            &cfg,
            6443,
            BootstrapPlan::Full,
        ))
        .await
        .unwrap();
        async fn get_binding(
            client: &rk_apiserver::LoopbackClient<RaftStore>,
            ctx: &RequestContext,
        ) -> ClusterRoleBindingObj {
            client
                .get_typed::<ClusterRoleBindingObj>(
                    ctx,
                    NamespaceScope::Cluster,
                    "system:node",
                    &GetOptions::default(),
                )
                .await
                .unwrap()
        }
        let mut binding = get_binding(&client, &ctx).await;
        let node_subject = format!("{NODE_USER_PREFIX}cp-1");
        assert!(binding.0.subjects.iter().any(|s| s.name == node_subject));

        // An operator attaches their own subject.
        let operator = Subject {
            kind: "Group".to_owned(),
            api_group: "rbac.authorization.k8s.io".to_owned(),
            name: "ops:node-debuggers".to_owned(),
            namespace: String::new(),
        };
        binding.0.subjects.push(operator.clone());
        client
            .update_typed(&ctx, &binding, &UpdateOptions::default())
            .await
            .unwrap();

        // 2. Restart (steady state) with `--disable-agent`.
        cfg.disable_agent = true;
        Box::pin(bootstrap_cluster_with_outcome(
            &client,
            &store,
            &cfg,
            6443,
            BootstrapPlan::Steady,
        ))
        .await
        .unwrap();
        let after = get_binding(&client, &ctx).await;
        assert!(
            !after
                .0
                .subjects
                .iter()
                .any(|s| s.kind == "User" && s.name.starts_with(NODE_USER_PREFIX)),
            "retired node subject must be removed: {:?}",
            after.0.subjects
        );
        assert!(
            after.0.subjects.contains(&operator),
            "operator-added subject must survive: {:?}",
            after.0.subjects
        );
    }

    #[tokio::test]
    async fn takeover_reconcile_republishes_kubernetes_endpoints_for_the_new_leader() {
        let (store, client) = mem_pipeline_client();
        let ctx = RequestContext::new(bootstrap_identity());

        // Voter 1 bootstraps the cluster and publishes ITS address.
        let mut v1 = ServerConfig::for_tests("/tmp/rk-unused");
        v1.disable_agent = true;
        v1.bind_addr = "192.0.2.11:6443".parse().unwrap();
        Box::pin(bootstrap_cluster_with_outcome(
            &client,
            &store,
            &v1,
            6443,
            BootstrapPlan::Full,
        ))
        .await
        .unwrap();

        // Voter 2 takes over the Lease after voter 1 died (bootstrap marker complete).
        let mut v2 = v1.clone();
        v2.bind_addr = "192.0.2.12:7443".parse().unwrap();
        let pending = Box::pin(reconcile_kubernetes_service_endpoints(&client, &v2, 7443))
            .await
            .unwrap();
        assert!(pending.is_none());

        let ns = || NamespaceScope::Namespaced("default".to_owned());
        let ep = client
            .get_typed::<EndpointsObj>(&ctx, ns(), "kubernetes", &GetOptions::default())
            .await
            .unwrap();
        let subset = ep.0.subsets.first().unwrap();
        assert_eq!(
            subset
                .addresses
                .iter()
                .map(|a| a.ip.as_str())
                .collect::<Vec<_>>(),
            vec!["192.0.2.12"]
        );
        assert_eq!(subset.ports.first().unwrap().port, 7443);
        let slice = client
            .get_typed::<EndpointSliceObj>(&ctx, ns(), "kubernetes", &GetOptions::default())
            .await
            .unwrap();
        let addrs = slice
            .0
            .endpoints
            .iter()
            .flatten()
            .flat_map(|e| e.addresses.iter().flatten())
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(addrs, vec!["192.0.2.12".to_owned()]);
        let svc = client
            .get_typed::<ServiceObj>(&ctx, ns(), "kubernetes", &GetOptions::default())
            .await
            .unwrap();
        assert_eq!(
            svc.0.spec.ports.first().unwrap().target_port,
            IntOrString::from_int(7443)
        );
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

    #[tokio::test]
    async fn controller_roles_marker_cas_preserves_unknown_newer_and_is_atomic() {
        use crate::authz::{
            KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER, KEY_RBAC_PRESERVED_LEGACY_CONTROLLER_ROLES,
        };
        use rk_raft_store::{MemCheckpointStore, RaftConfig};
        use rk_store_api::TxnRequest;
        use rk_wal::{Geometry, MemStore};

        assert_eq!(
            classify_controller_roles_marker(None),
            ControllerRolesMigrationMarker::Absent
        );
        assert_eq!(
            classify_controller_roles_marker(Some(MIGRATION_V1_CONTROLLER_ROLES)),
            ControllerRolesMigrationMarker::V1
        );
        assert_eq!(
            classify_controller_roles_marker(Some(b"v99-future")),
            ControllerRolesMigrationMarker::UnknownNewer
        );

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

        // Simulate a newer binary writing a future marker before our CAS commits.
        const FUTURE: &[u8] = b"v99-future-controller-roles";
        store
            .txn(TxnRequest::put(
                KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER,
                FUTURE.to_vec(),
            ))
            .await
            .unwrap();

        let mut preserved = BTreeSet::new();
        preserved.insert(LEGACY_ROLE_NODE_CONTROLLER.to_owned());
        let cas = cas_rbac_controller_roles_marker_with_preserved(
            &store,
            None,
            MIGRATION_V1_CONTROLLER_ROLES,
            &preserved,
        )
        .await
        .unwrap();
        assert!(
            matches!(cas, Err(Some((ref v, _))) if v.as_slice() == FUTURE),
            "stale CAS must report conflict with future marker: {cas:?}"
        );
        assert_eq!(
            store
                .get(KEY_RBAC_CONTROLLER_ROLES_MIGRATION_MARKER, None)
                .await
                .unwrap()
                .0
                .map(|e| e.value.to_vec()),
            Some(FUTURE.to_vec()),
            "future marker must not be overwritten"
        );
        assert!(
            store
                .get(KEY_RBAC_PRESERVED_LEGACY_CONTROLLER_ROLES, None)
                .await
                .unwrap()
                .0
                .is_none(),
            "conflicting CAS batch must not write preserved-legacy key"
        );
        store.shutdown();
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn atomic_legacy_pair_delete_aborts_on_stale_rev_and_reclassifies() {
        use crate::audit::{AuditSink, AuditingLoopback};
        use rk_apiserver::ApiPipeline;
        use rk_client_api::{
            CollectionRef, DeleteCollectionOptions, DeleteCollectionResult, Identity, ObjectRef,
            PatchBody, PatchOptions, RawObject, Subresource, WatchOptions,
        };
        use rk_raft_store::{MemCheckpointStore, RaftConfig};
        use rk_wal::{Geometry, MemStore};
        use std::sync::atomic::AtomicBool;

        /// Test wrapper that mutates the legacy `ClusterRoleBinding` in storage
        /// right after the FIRST `get` returns the stale revision, so
        /// `migrate_legacy_controller_pair` hits its REAL production conflict
        /// `continue` branch in one single invocation.
        struct MutateBindingOnFirstGet {
            inner: AuditingLoopback,
            mutated: AtomicBool,
        }

        impl RkClient for MutateBindingOnFirstGet {
            type Watch = <AuditingLoopback as RkClient>::Watch;
            type TypedWatch<T: ResourceObject> = <AuditingLoopback as RkClient>::TypedWatch<T>;

            fn preferred_format(&self) -> ContentFormat {
                self.inner.preferred_format()
            }

            async fn get(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &GetOptions,
            ) -> Result<RawObject, ClientError> {
                let raw = self.inner.get(ctx, target, opts).await?;
                if target.gvr.resource == "clusterrolebindings"
                    && target.name == LEGACY_ROLE_NODE_CONTROLLER
                    && !self.mutated.swap(true, Ordering::AcqRel)
                {
                    let mut cur = ClusterRoleBindingObj::decode(&raw.body)?;
                    cur.0.subjects.push(rbac_bootstrap::user("alice"));
                    self.inner
                        .update_typed(ctx, &cur, &UpdateOptions::default())
                        .await?;
                }
                Ok(raw)
            }

            async fn list(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &ListOptions,
            ) -> Result<rk_client_api::ListResult<RawObject>, ClientError> {
                self.inner.list(ctx, collection, opts).await
            }

            async fn create(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner.create(ctx, collection, body, opts).await
            }

            async fn update(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner.update(ctx, target, body, opts).await
            }

            async fn patch(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner.patch(ctx, target, patch, opts).await
            }

            async fn delete(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                opts: &DeleteOptions,
            ) -> Result<DeleteResult<RawObject>, ClientError> {
                self.inner.delete(ctx, target, opts).await
            }

            async fn delete_collection(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &DeleteCollectionOptions,
            ) -> Result<DeleteCollectionResult, ClientError> {
                self.inner.delete_collection(ctx, collection, opts).await
            }

            async fn watch(
                &self,
                ctx: &RequestContext,
                collection: &CollectionRef,
                opts: &WatchOptions,
            ) -> Result<Self::Watch, ClientError> {
                self.inner.watch(ctx, collection, opts).await
            }

            async fn watch_typed<T: ResourceObject>(
                &self,
                ctx: &RequestContext,
                scope: NamespaceScope,
                opts: &WatchOptions,
            ) -> Result<Self::TypedWatch<T>, ClientError> {
                self.inner.watch_typed(ctx, scope, opts).await
            }

            async fn get_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                opts: &GetOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner.get_subresource(ctx, target, sub, opts).await
            }

            async fn update_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                body: EncodedBody,
                opts: &UpdateOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner
                    .update_subresource(ctx, target, sub, body, opts)
                    .await
            }

            async fn patch_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                patch: PatchBody,
                opts: &PatchOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner
                    .patch_subresource(ctx, target, sub, patch, opts)
                    .await
            }

            async fn create_subresource(
                &self,
                ctx: &RequestContext,
                target: &ObjectRef,
                sub: &Subresource,
                body: EncodedBody,
                opts: &CreateOptions,
            ) -> Result<RawObject, ClientError> {
                self.inner
                    .create_subresource(ctx, target, sub, body, opts)
                    .await
            }
        }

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
        let dir = tempfile::TempDir::new().unwrap();
        let audit_path = dir.path().join("abort-audit.jsonl");
        let sink = Arc::new(AuditSink::new(128, Some(&audit_path)).unwrap());
        let auditing = AuditingLoopback::new(rk_apiserver::LoopbackClient::new(pipeline), sink);
        let ctx = RequestContext::new(Identity::apiserver());

        let legacy_role = legacy_node_controller_cluster_role();
        let legacy_binding = legacy_node_controller_cluster_role_binding();
        auditing
            .create_typed(
                &ctx,
                &ClusterRoleObj(legacy_role.clone()),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        auditing
            .create_typed(
                &ctx,
                &ClusterRoleBindingObj(legacy_binding.clone()),
                &CreateOptions::default(),
            )
            .await
            .unwrap();

        // Drive the REAL production conflict branch inside
        // `migrate_legacy_controller_pair` in ONE call: iteration 1 observes
        // `(true, true)`, concurrent mutation advances `binding` mod_rev,
        // atomic `BatchTxnRequest` aborts with conflict (emitting ZERO delete
        // audit records and deleting NEITHER object), `continue` re-reads both
        // objects, and iteration 2 returns `PreservedCustom`.
        let racing = MutateBindingOnFirstGet {
            inner: auditing.clone(),
            mutated: AtomicBool::new(false),
        };
        let desired_role = node_controller_cluster_role();
        let desired_binding = node_controller_cluster_role_binding();
        let pair = LegacyControllerPair {
            legacy: LEGACY_ROLE_NODE_CONTROLLER,
            legacy_role: &legacy_role,
            legacy_binding: &legacy_binding,
            desired_role: &desired_role,
            desired_binding: &desired_binding,
        };
        let decision = Box::pin(migrate_legacy_controller_pair(
            &racing,
            Some(&auditing),
            &ctx,
            &store,
            &pair,
        ))
        .await
        .unwrap();
        assert!(racing.mutated.load(Ordering::Acquire));
        assert_eq!(
            decision,
            LegacyPairDecision::PreservedCustom,
            "production conflict branch must re-read and reclassify as PreservedCustom"
        );
        assert!(
            get_cluster_role(&auditing, &ctx, LEGACY_ROLE_NODE_CONTROLLER)
                .await
                .unwrap()
                .is_some(),
            "aborted atomic batch must NOT delete the legacy ClusterRole"
        );
        assert!(
            get_cluster_role_binding(&auditing, &ctx, LEGACY_ROLE_NODE_CONTROLLER)
                .await
                .unwrap()
                .is_some(),
            "aborted atomic batch must keep the modified legacy ClusterRoleBinding"
        );
        assert!(
            !auditing
                .sink()
                .any(|r| r.verb == "delete" && r.name == LEGACY_ROLE_NODE_CONTROLLER),
            "aborted atomic batch must NOT emit any false delete audit record"
        );
        let audit_log = std::fs::read_to_string(&audit_path).unwrap_or_default();
        assert!(
            !audit_log.contains("\"verb\":\"delete\""),
            "aborted atomic batch must NOT write any delete line to --audit-log: {audit_log}"
        );
        store.shutdown();
    }
}

#[cfg(test)]
mod default_service_cidr_tests {
    use super::*;
    use crate::authz::DefaultServiceCidrReconcilerAuthorizer;
    use rk_apiserver::{ApiPipeline, LoopbackClient, PipelineConfig};
    use rk_raft_store::{MemCheckpointStore, RaftConfig};
    use rk_wal::{Geometry, MemStore};

    fn test_client() -> (RaftStore, LoopbackClient<RaftStore>, RequestContext) {
        let geo = Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        let (store, _) = RaftStore::open(
            MemStore::new(geo).expect("open mem wal"),
            MemCheckpointStore::default(),
            RaftConfig::default(),
        )
        .expect("open in-memory RaftStore");
        let pipeline = Arc::new(
            ApiPipeline::new(store.clone())
                .with_config(PipelineConfig {
                    elide_noop_updates: true,
                    admission: None,
                })
                .with_authorizer(DefaultServiceCidrReconcilerAuthorizer),
        );
        (
            store,
            LoopbackClient::new(pipeline),
            RequestContext::new(bootstrap_identity()),
        )
    }

    #[tokio::test]
    async fn creates_default_service_cidr_and_sets_ready_condition_matching_upstream() {
        let (store, client, ctx) = test_client();
        let cidrs = vec!["10.96.0.0/12".to_owned()];

        ensure_default_service_cidr(&client, &ctx, &cidrs)
            .await
            .expect("ensure default ServiceCIDR");

        let sc = client
            .get_typed::<ServiceCidrObj>(
                &ctx,
                NamespaceScope::Cluster,
                DEFAULT_SERVICE_CIDR_NAME,
                &GetOptions::default(),
            )
            .await
            .expect("get kubernetes ServiceCIDR");
        assert_eq!(sc.0.metadata.name, "kubernetes");
        assert_eq!(sc.0.spec.cidrs, vec!["10.96.0.0/12"]);
        assert_eq!(sc.0.status.conditions.len(), 1);
        let cond = &sc.0.status.conditions[0];
        assert_eq!(cond.type_, "Ready");
        assert_eq!(cond.status, "True");
        assert_eq!(cond.reason, "");
        assert_eq!(cond.message, "Kubernetes default Service CIDR is ready");
        assert_eq!(cond.observed_generation, 0);
        assert!(!cond.last_transition_time.is_zero());

        // Idempotent second call leaves resourceVersion unchanged.
        let rv_before = sc.0.metadata.resource_version.clone();
        ensure_default_service_cidr(&client, &ctx, &cidrs)
            .await
            .expect("second ensure is no-op");
        let sc2 = client
            .get_typed::<ServiceCidrObj>(
                &ctx,
                NamespaceScope::Cluster,
                DEFAULT_SERVICE_CIDR_NAME,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(sc2.0.metadata.resource_version, rv_before);

        // Single-stack to dual-stack upgrade preserves primary and appends secondary.
        let dual = vec!["10.96.0.0/12".to_owned(), "fd00:10:96::/112".to_owned()];
        ensure_default_service_cidr(&client, &ctx, &dual)
            .await
            .expect("upgrade to dual-stack");
        let sc3 = client
            .get_typed::<ServiceCidrObj>(
                &ctx,
                NamespaceScope::Cluster,
                DEFAULT_SERVICE_CIDR_NAME,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(sc3.0.spec.cidrs, dual);
        assert_eq!(sc3.0.status.conditions[0].status, "True");

        // Inconsistent CIDR config does not overwrite status.
        let other = vec!["192.168.0.0/16".to_owned()];
        let rv_before = sc3.0.metadata.resource_version.clone();
        ensure_default_service_cidr(&client, &ctx, &other)
            .await
            .expect("inconsistent cidrs is non-fatal no-op");
        let sc4 = client
            .get_typed::<ServiceCidrObj>(
                &ctx,
                NamespaceScope::Cluster,
                DEFAULT_SERVICE_CIDR_NAME,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(sc4.0.metadata.resource_version, rv_before);

        // Ready=False is preserved without overwriting (upstream default_servicecidr_controller.go:221).
        let mut not_ready = sc4;
        not_ready.0.status.conditions[0].status = "False".to_owned();
        not_ready.0.status.conditions[0].reason = "AdminOverride".to_owned();
        let saved = client
            .update_status(&ctx, &not_ready, &UpdateOptions::default())
            .await
            .unwrap();
        ensure_default_service_cidr(&client, &ctx, &dual)
            .await
            .expect("Ready=False preserved");
        let sc5 = client
            .get_typed::<ServiceCidrObj>(
                &ctx,
                NamespaceScope::Cluster,
                DEFAULT_SERVICE_CIDR_NAME,
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            sc5.0.metadata.resource_version,
            saved.0.metadata.resource_version
        );
        assert_eq!(sc5.0.status.conditions[0].status, "False");
        store.shutdown();
    }
}

#[cfg(test)]
mod r4_csr_bootstrap_tests {
    use super::*;
    use crate::authz::{
        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP, BINDING_NODE_AUTOAPPROVE_ROTATION,
        KEY_BOOTSTRAP_MARKER, KEY_RBAC_MIGRATION_MARKER, MIGRATION_V9_VOLUME_CONTROLLERS,
        ROLE_CONTROLLER_MANAGER_REST, controller_manager_rest_cluster_role,
        controller_manager_rest_cluster_role_binding,
        node_autoapprove_bootstrap_cluster_role_binding,
        node_autoapprove_rotation_cluster_role_binding,
    };
    use crate::config::StorageMode;
    use crate::rbac_migration::{Position, latest_marker, position};
    use crate::server::SingleNodeServer;
    use rk_api_meta::LabelSelector;
    use rk_api_rbac::{AggregationRule, PolicyRule};
    use rk_client_api::Identity;
    use rk_client_remote::RemoteClient;
    use rk_store_api::TxnRequest;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tempfile::TempDir;

    const ROLE_NODECLIENT: &str =
        "system:certificates.k8s.io:certificatesigningrequests:nodeclient";
    const ROLE_SELFNODECLIENT: &str =
        "system:certificates.k8s.io:certificatesigningrequests:selfnodeclient";

    async fn stored_marker(store: &RaftStore, key: &[u8]) -> Option<Vec<u8>> {
        store
            .get(key, None)
            .await
            .unwrap()
            .0
            .map(|kv| kv.value.to_vec())
    }

    /// Astra R3 P1-2: Resuming an interrupted full bootstrap (`in-progress`
    /// marker) where a CSR auto-approval target `ClusterRole` (`nodeclient` or
    /// `selfnodeclient`) already exists with customized rules or an
    /// `aggregationRule` and its binding is absent MUST preserve the customized
    /// role and skip creating the corresponding auto-approval binding in Wave 3.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r4_p1_2_interrupted_full_bootstrap_verifies_csr_target_roles() {
        let ctx = RequestContext::new(Identity::apiserver());

        // Subcase 1: `nodeclient` has widened rules, `selfnodeclient` is stock,
        // both bindings absent, bootstrap marker is `in-progress`.
        {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

            for b in [
                BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                BINDING_NODE_AUTOAPPROVE_ROTATION,
            ] {
                remote
                    .delete_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        b,
                        &DeleteOptions::default(),
                    )
                    .await
                    .unwrap();
            }
            let mut nc = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_NODECLIENT,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            nc.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
                verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                api_groups: vec![String::new()],
                resources: vec!["secrets".to_owned()],
                resource_names: Vec::new(),
                non_resource_urls: Vec::new(),
            });
            let custom_nc_rules = nc.0.rules.clone();
            remote
                .update_typed(&ctx, &nc, &UpdateOptions::default())
                .await
                .unwrap();

            h.store()
                .txn(TxnRequest::put(
                    KEY_BOOTSTRAP_MARKER,
                    MARKER_IN_PROGRESS.to_vec(),
                ))
                .await
                .unwrap();
            h.store()
                .txn(TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            // Interrupted full bootstrap recovery.
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

            let nc_after = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_NODECLIENT,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                nc_after.0.rules, custom_nc_rules,
                "Wave 2 must preserve customized nodeclient role"
            );
            assert!(
                remote
                    .get_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err(),
                "Wave 3 must NOT bind system:bootstrappers to customized nodeclient role during interrupted bootstrap recovery"
            );
            assert!(
                remote
                    .get_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        BINDING_NODE_AUTOAPPROVE_ROTATION,
                        &GetOptions::default(),
                    )
                    .await
                    .is_ok(),
                "Wave 3 must still bind stock selfnodeclient role during interrupted bootstrap recovery"
            );
            h.shutdown().await.unwrap();
        }

        // Subcase 2: `selfnodeclient` carries an `aggregationRule` during
        // `in-progress` bootstrap recovery -> rotation binding MUST be skipped.
        {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            let mut snc = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_SELFNODECLIENT,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            let mut match_labels = BTreeMap::new();
            match_labels.insert("rbac.example.com/aggregate".to_owned(), "true".to_owned());
            snc.0.aggregation_rule = Some(Box::new(AggregationRule {
                cluster_role_selectors: vec![LabelSelector {
                    match_labels: Some(match_labels),
                    match_expressions: Vec::new(),
                }],
            }));
            remote
                .update_typed(&ctx, &snc, &UpdateOptions::default())
                .await
                .unwrap();

            h.store()
                .txn(TxnRequest::put(
                    KEY_BOOTSTRAP_MARKER,
                    MARKER_IN_PROGRESS.to_vec(),
                ))
                .await
                .unwrap();
            h.store()
                .txn(TxnRequest::delete(KEY_RBAC_MIGRATION_MARKER, None))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            assert!(
                remote
                    .get_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        BINDING_NODE_AUTOAPPROVE_ROTATION,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err(),
                "Wave 3 must NOT bind system:nodes to aggregated selfnodeclient role during interrupted bootstrap recovery"
            );
            h.shutdown().await.unwrap();
        }
    }

    /// Astra R4 P1-2: Interrupting the `v11` / `v12` upgrade of a `v9` store
    /// at EITHER (1) right after the first write (`controllers-rest` role
    /// written, rest binding and both CSR bindings still absent, marker still
    /// `v9`) OR (2) after partial CSR binding creation (role + rest binding +
    /// only one CSR binding created, sibling CSR binding absent, marker still
    /// `v9`) MUST resume on restart and install ALL missing eligible grants
    /// before recording the latest marker.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r5_p1_2_interrupted_eligible_upgrade_completes_all_grants_before_marker() {
        let ctx = RequestContext::new(Identity::apiserver());

        // Interruption point 1: crashed immediately after writing the R2
        // `controllers-rest` ClusterRole (before creating its binding or either
        // CSR auto-approval binding; marker still `v4`).
        {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

            // Keep R2 `controllers-rest` ClusterRole in place; remove its
            // binding and BOTH CSR bindings; rewind marker to pre-v5 (`v4`).
            for b in [
                ROLE_CONTROLLER_MANAGER_REST,
                BINDING_NODE_AUTOAPPROVE_ROTATION,
                BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
            ] {
                remote
                    .delete_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        b,
                        &DeleteOptions::default(),
                    )
                    .await
                    .unwrap();
            }
            h.store()
                .txn(TxnRequest::put(
                    KEY_RBAC_MIGRATION_MARKER,
                    MIGRATION_V9_VOLUME_CONTROLLERS.to_vec(),
                ))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            // Restart must install rest binding + BOTH CSR bindings + commit v6.
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            let role = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(role.0.rules, controller_manager_rest_cluster_role().rules);
            for b in [
                ROLE_CONTROLLER_MANAGER_REST,
                BINDING_NODE_AUTOAPPROVE_ROTATION,
                BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
            ] {
                assert!(
                    remote
                        .get_typed::<ClusterRoleBindingObj>(
                            &ctx,
                            NamespaceScope::Cluster,
                            b,
                            &GetOptions::default(),
                        )
                        .await
                        .is_ok(),
                    "restart after first-write interruption must create missing binding {b}"
                );
            }
            assert_eq!(
                stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
                Some(latest_marker().to_vec())
            );
            h.shutdown().await.unwrap();
        }

        // Interruption point 2 (both orderings): crashed after creating R2 role
        // + rest binding + ONLY ONE CSR binding (`rotation` or `bootstrap`),
        // leaving the sibling CSR binding absent while marker is still `v4`.
        for missing_binding in [
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
            BINDING_NODE_AUTOAPPROVE_ROTATION,
        ] {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    missing_binding,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            h.store()
                .txn(TxnRequest::put(
                    KEY_RBAC_MIGRATION_MARKER,
                    MIGRATION_V9_VOLUME_CONTROLLERS.to_vec(),
                ))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            // Restart must install the remaining CSR binding before recording v6.
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            for b in [
                ROLE_CONTROLLER_MANAGER_REST,
                BINDING_NODE_AUTOAPPROVE_ROTATION,
                BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
            ] {
                assert!(
                    remote
                        .get_typed::<ClusterRoleBindingObj>(
                            &ctx,
                            NamespaceScope::Cluster,
                            b,
                            &GetOptions::default(),
                        )
                        .await
                        .is_ok(),
                    "restart after partial binding interruption (missing {missing_binding}) must ensure {b} exists"
                );
            }
            assert_eq!(
                stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
                Some(latest_marker().to_vec())
            );
            h.shutdown().await.unwrap();
        }
    }

    /// Astra R4 P1-3: Mutating the target `ClusterRole` (`nodeclient` or
    /// `selfnodeclient`) between stock-rule verification and binding commit
    /// (as can happen via concurrent HTTPS admin writes during degraded
    /// recovery) MUST abort the audited, role-revision-fenced bootstrap
    /// create (`409`, `mod_rev` CAS mismatch),
    /// re-read and re-verify the target role, and leave the CSR auto-approval
    /// `ClusterRoleBinding` absent if the role was widened, aggregated, or
    /// deleted (while still succeeding on a benign metadata-only change).
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r5_p1_3_concurrent_target_role_mutation_aborts_csr_binding_commit() {
        let dir = TempDir::new().unwrap();
        let cfg = ServerConfig::for_tests(dir.path());
        let h = SingleNodeServer::start(cfg).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let ctx = RequestContext::new(Identity::apiserver());
        // The audited in-process Loopback: every binding create runs the full
        // `ApiPipeline::create` path (RBAC, admission, audit) with the
        // role-revision fence.
        let lb = h.loopback();
        let fenced_create_conflicts = || {
            h.audit()
                .snapshot()
                .iter()
                .filter(|r| {
                    r.username == ctx.identity.username
                        && r.verb == "create"
                        && r.resource == "clusterrolebindings"
                        && r.status_code == 409
                })
                .count()
        };

        // Subcase 1: Admin widens `nodeclient` rules between verification and
        // commit -> CAS fails, retry sees widened rules, binding stays absent.
        {
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();

            let fired = Arc::new(AtomicBool::new(false));
            let hook_calls = Arc::new(AtomicUsize::new(0));
            let remote_c = remote.clone();
            let ctx_c = ctx.clone();
            let fired_c = Arc::clone(&fired);
            let calls_c = Arc::clone(&hook_calls);

            Box::pin(ensure_verified_csr_autoapprove_binding_with_hook(
                &lb,
                &ctx,
                h.store(),
                &node_autoapprove_bootstrap_cluster_role_binding(),
                move || {
                    let remote = remote_c.clone();
                    let ctx = ctx_c.clone();
                    let fired = Arc::clone(&fired_c);
                    let calls = Arc::clone(&calls_c);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !fired.swap(true, Ordering::SeqCst) {
                            let mut nc = remote
                                .get_typed::<ClusterRoleObj>(
                                    &ctx,
                                    NamespaceScope::Cluster,
                                    ROLE_NODECLIENT,
                                    &GetOptions::default(),
                                )
                                .await
                                .unwrap();
                            nc.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
                                verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                                api_groups: vec![String::new()],
                                resources: vec!["secrets".to_owned()],
                                resource_names: Vec::new(),
                                non_resource_urls: Vec::new(),
                            });
                            remote
                                .update_typed(&ctx, &nc, &UpdateOptions::default())
                                .await
                                .unwrap();
                        }
                    }
                },
            ))
            .await
            .unwrap();

            assert_eq!(
                hook_calls.load(Ordering::SeqCst),
                1,
                "CAS conflict must re-verify and abort before a second commit attempt"
            );
            assert_eq!(
                fenced_create_conflicts(),
                1,
                "the fenced audited create must surface the role mutation as one audited 409"
            );
            assert!(
                remote
                    .get_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err(),
                "concurrently widened nodeclient ClusterRole must NOT be bound"
            );
            assert!(
                h.store()
                    .get(
                        &cluster_role_binding_storage_key(BINDING_NODE_AUTOAPPROVE_BOOTSTRAP),
                        None,
                    )
                    .await
                    .unwrap()
                    .0
                    .is_none(),
                "binding key must stay absent in RaftStore after concurrent target-role widening"
            );
        }

        // Subcase 2: Admin attaches `aggregationRule` to `selfnodeclient`
        // between verification and commit -> binding stays absent.
        {
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();

            let fired = Arc::new(AtomicBool::new(false));
            let remote_c = remote.clone();
            let ctx_c = ctx.clone();
            let fired_c = Arc::clone(&fired);

            Box::pin(ensure_verified_csr_autoapprove_binding_with_hook(
                &lb,
                &ctx,
                h.store(),
                &node_autoapprove_rotation_cluster_role_binding(),
                move || {
                    let remote = remote_c.clone();
                    let ctx = ctx_c.clone();
                    let fired = Arc::clone(&fired_c);
                    async move {
                        if !fired.swap(true, Ordering::SeqCst) {
                            let mut snc = remote
                                .get_typed::<ClusterRoleObj>(
                                    &ctx,
                                    NamespaceScope::Cluster,
                                    ROLE_SELFNODECLIENT,
                                    &GetOptions::default(),
                                )
                                .await
                                .unwrap();
                            let mut match_labels = BTreeMap::new();
                            match_labels
                                .insert("rbac.example.com/aggregate".to_owned(), "true".to_owned());
                            snc.0.aggregation_rule = Some(Box::new(AggregationRule {
                                cluster_role_selectors: vec![LabelSelector {
                                    match_labels: Some(match_labels),
                                    match_expressions: Vec::new(),
                                }],
                            }));
                            remote
                                .update_typed(&ctx, &snc, &UpdateOptions::default())
                                .await
                                .unwrap();
                        }
                    }
                },
            ))
            .await
            .unwrap();

            assert!(
                remote
                    .get_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        BINDING_NODE_AUTOAPPROVE_ROTATION,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err(),
                "concurrently aggregated selfnodeclient ClusterRole must NOT be bound"
            );
        }

        // Subcase 3: Benign metadata-only annotation update bumps target
        // `mod_rev` while keeping exact stock rules and absent
        // `aggregationRule` -> CAS conflicts once, re-verifies at new mod_rev,
        // and commits a valid API-readable ClusterRoleBinding.
        {
            let mut snc = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_SELFNODECLIENT,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            snc.0.aggregation_rule = None;
            remote
                .update_typed(&ctx, &snc, &UpdateOptions::default())
                .await
                .unwrap();

            let fired = Arc::new(AtomicBool::new(false));
            let hook_calls = Arc::new(AtomicUsize::new(0));
            let remote_c = remote.clone();
            let ctx_c = ctx.clone();
            let fired_c = Arc::clone(&fired);
            let calls_c = Arc::clone(&hook_calls);

            Box::pin(ensure_verified_csr_autoapprove_binding_with_hook(
                &lb,
                &ctx,
                h.store(),
                &node_autoapprove_rotation_cluster_role_binding(),
                move || {
                    let remote = remote_c.clone();
                    let ctx = ctx_c.clone();
                    let fired = Arc::clone(&fired_c);
                    let calls = Arc::clone(&calls_c);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !fired.swap(true, Ordering::SeqCst) {
                            let mut snc = remote
                                .get_typed::<ClusterRoleObj>(
                                    &ctx,
                                    NamespaceScope::Cluster,
                                    ROLE_SELFNODECLIENT,
                                    &GetOptions::default(),
                                )
                                .await
                                .unwrap();
                            snc.0
                                .metadata
                                .annotations
                                .get_or_insert_with(BTreeMap::new)
                                .insert("test.rustkube.io/benign".to_owned(), "1".to_owned());
                            remote
                                .update_typed(&ctx, &snc, &UpdateOptions::default())
                                .await
                                .unwrap();
                        }
                    }
                },
            ))
            .await
            .unwrap();

            let conflicts_so_far = fenced_create_conflicts();
            assert_eq!(
                hook_calls.load(Ordering::SeqCst),
                2,
                "benign mod_rev bump must conflict once and succeed on second attempt"
            );
            assert!(
                conflicts_so_far >= 3,
                "each concurrent target-role mutation must abort the audited create with 409"
            );
            let created = remote
                .get_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_ROTATION,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert!(!created.0.metadata.uid.is_empty());
            assert!(!created.0.metadata.resource_version.is_empty());
            assert_eq!(
                created.0.role_ref,
                node_autoapprove_rotation_cluster_role_binding().role_ref
            );
            assert_eq!(
                created.0.subjects,
                node_autoapprove_rotation_cluster_role_binding().subjects
            );
        }

        // Subcase 4: Admin deletes `nodeclient` between verification and commit
        // -> CAS conflicts, retry sees absent target role, binding stays absent.
        {
            let mut nc = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_NODECLIENT,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            nc.0.rules = expected_csr_autoapprove_target_role(ROLE_NODECLIENT)
                .unwrap()
                .rules;
            nc.0.aggregation_rule = None;
            remote
                .update_typed(&ctx, &nc, &UpdateOptions::default())
                .await
                .unwrap();

            let fired = Arc::new(AtomicBool::new(false));
            let remote_c = remote.clone();
            let ctx_c = ctx.clone();
            let fired_c = Arc::clone(&fired);

            Box::pin(ensure_verified_csr_autoapprove_binding_with_hook(
                &lb,
                &ctx,
                h.store(),
                &node_autoapprove_bootstrap_cluster_role_binding(),
                move || {
                    let remote = remote_c.clone();
                    let ctx = ctx_c.clone();
                    let fired = Arc::clone(&fired_c);
                    async move {
                        if !fired.swap(true, Ordering::SeqCst) {
                            remote
                                .delete_typed::<ClusterRoleObj>(
                                    &ctx,
                                    NamespaceScope::Cluster,
                                    ROLE_NODECLIENT,
                                    &DeleteOptions::default(),
                                )
                                .await
                                .unwrap();
                        }
                    }
                },
            ))
            .await
            .unwrap();

            assert!(
                remote
                    .get_typed::<ClusterRoleBindingObj>(
                        &ctx,
                        NamespaceScope::Cluster,
                        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err(),
                "concurrently deleted nodeclient ClusterRole must NOT be bound"
            );
        }

        h.shutdown().await.unwrap();
    }

    async fn binding_absent_in_storage(store: &RaftStore, name: &str) -> bool {
        store
            .get(&cluster_role_binding_storage_key(name), None)
            .await
            .unwrap()
            .0
            .is_none()
    }

    /// Successful (`201`) `system:rk-bootstrap` `create clusterrolebindings`
    /// audit records captured by `sink`.
    fn bootstrap_crb_creates(sink: &crate::audit::AuditSink) -> usize {
        sink.snapshot()
            .iter()
            .filter(|r| {
                r.username == crate::authz::USER_BOOTSTRAP
                    && r.verb == "create"
                    && r.resource == "clusterrolebindings"
                    && r.status_code == 201
            })
            .count()
    }

    /// Astra R5 P1-1 / P1-2: fresh bootstrap AND the `v11` / `v12` migrations
    /// of a `v9` store create the CSR auto-approval and `controllers-rest`
    /// bindings ONLY through the authenticated, audited bootstrap API (RBAC
    /// `bind` check, admission, `system:rk-bootstrap` audit record) — never a
    /// raw `RaftStore` put.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r6_p1_1_csr_and_rest_bindings_created_through_audited_bootstrap_api() {
        let ctx = RequestContext::new(Identity::apiserver());
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };

        // Fresh bootstrap: the migration table grants the `controllers-rest`
        // binding (`v11`) and both CSR auto-approval bindings (`v12`).
        let h = SingleNodeServer::start(durable()).await.unwrap();
        assert_eq!(
            stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
        );
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        for b in [
            ROLE_CONTROLLER_MANAGER_REST,
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .get_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    b,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
        }
        for b in [
            ROLE_CONTROLLER_MANAGER_REST,
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    b,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
        }
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                MIGRATION_V9_VOLUME_CONTROLLERS.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        // `v9` store: the `v11` / `v12` migrations recreate the rest binding
        // and both CSR bindings as three audited `system:rk-bootstrap` creates.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        assert_eq!(
            bootstrap_crb_creates(h.audit()),
            3,
            "the v11/v12 migrations must audit one system:rk-bootstrap create per binding"
        );
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        for b in [
            ROLE_CONTROLLER_MANAGER_REST,
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            let crb = remote
                .get_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    b,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert!(!crb.0.metadata.uid.is_empty());
        }
        assert_eq!(
            stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(latest_marker().to_vec())
        );
        h.shutdown().await.unwrap();
    }

    /// Astra R5 P1-2: an administrator customizing
    /// `ClusterRole/system:rk-controller-manager:controllers-rest` between the
    /// pre-v5 migration's stock-role check and its binding create MUST abort
    /// the role-revision-fenced create (`409`), and the re-read MUST fail
    /// closed WITHOUT binding the customized role. A benign metadata-only
    /// change merely retries and binds the still-stock role.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r6_p1_2_concurrent_rest_role_customization_blocks_pre_v5_binding() {
        let dir = TempDir::new().unwrap();
        let h = SingleNodeServer::start(ServerConfig::for_tests(dir.path()))
            .await
            .unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        let ctx = RequestContext::new(Identity::apiserver());
        let lb = h.loopback();
        // Subcase 1: concurrent customization (a widened rule) -> no binding.
        {
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            let fired = Arc::new(AtomicBool::new(false));
            let hook_calls = Arc::new(AtomicUsize::new(0));
            let (remote_c, ctx_c) = (remote.clone(), ctx.clone());
            let (fired_c, calls_c) = (Arc::clone(&fired), Arc::clone(&hook_calls));
            let res = Box::pin(ensure_fenced_role_grant_with_hook(
                &lb,
                &ctx,
                h.store(),
                &controller_manager_rest_cluster_role(),
                &controller_manager_rest_cluster_role_binding(),
                move || {
                    let remote = remote_c.clone();
                    let ctx = ctx_c.clone();
                    let fired = Arc::clone(&fired_c);
                    let calls = Arc::clone(&calls_c);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !fired.swap(true, Ordering::SeqCst) {
                            let mut role = remote
                                .get_typed::<ClusterRoleObj>(
                                    &ctx,
                                    NamespaceScope::Cluster,
                                    ROLE_CONTROLLER_MANAGER_REST,
                                    &GetOptions::default(),
                                )
                                .await
                                .unwrap();
                            role.0.rules.get_or_insert_with(Vec::new).push(PolicyRule {
                                verbs: Some(vec!["get".to_owned(), "list".to_owned()]),
                                api_groups: vec![String::new()],
                                resources: vec!["secrets".to_owned()],
                                resource_names: Vec::new(),
                                non_resource_urls: Vec::new(),
                            });
                            remote
                                .update_typed(&ctx, &role, &UpdateOptions::default())
                                .await
                                .unwrap();
                        }
                    }
                },
            ))
            .await;
            assert!(
                res.is_err(),
                "a concurrently customized controllers-rest role must fail the migration closed"
            );
            assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
            assert!(
                binding_absent_in_storage(h.store(), ROLE_CONTROLLER_MANAGER_REST).await,
                "the customized controllers-rest role must NOT be bound"
            );
            assert!(
                h.audit().any(|r| r.username == ctx.identity.username
                    && r.verb == "create"
                    && r.resource == "clusterrolebindings"
                    && r.status_code == 409),
                "the role-revision fence must abort the audited binding create with 409"
            );
            let role = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_ne!(
                role.0.rules,
                controller_manager_rest_cluster_role().rules,
                "the administrator's customization must be preserved"
            );
        }

        // Subcase 2: restore the stock role; a benign annotation-only change
        // in the window conflicts once and the retry binds the stock role.
        {
            let mut role = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            role.0.rules = controller_manager_rest_cluster_role().rules;
            remote
                .update_typed(&ctx, &role, &UpdateOptions::default())
                .await
                .unwrap();
            let fired = Arc::new(AtomicBool::new(false));
            let hook_calls = Arc::new(AtomicUsize::new(0));
            let (remote_c, ctx_c) = (remote.clone(), ctx.clone());
            let (fired_c, calls_c) = (Arc::clone(&fired), Arc::clone(&hook_calls));
            Box::pin(ensure_fenced_role_grant_with_hook(
                &lb,
                &ctx,
                h.store(),
                &controller_manager_rest_cluster_role(),
                &controller_manager_rest_cluster_role_binding(),
                move || {
                    let remote = remote_c.clone();
                    let ctx = ctx_c.clone();
                    let fired = Arc::clone(&fired_c);
                    let calls = Arc::clone(&calls_c);
                    async move {
                        calls.fetch_add(1, Ordering::SeqCst);
                        if !fired.swap(true, Ordering::SeqCst) {
                            let mut role = remote
                                .get_typed::<ClusterRoleObj>(
                                    &ctx,
                                    NamespaceScope::Cluster,
                                    ROLE_CONTROLLER_MANAGER_REST,
                                    &GetOptions::default(),
                                )
                                .await
                                .unwrap();
                            role.0
                                .metadata
                                .annotations
                                .get_or_insert_with(BTreeMap::new)
                                .insert("test.rustkube.io/benign".to_owned(), "1".to_owned());
                            remote
                                .update_typed(&ctx, &role, &UpdateOptions::default())
                                .await
                                .unwrap();
                        }
                    }
                },
            ))
            .await
            .unwrap();
            assert_eq!(hook_calls.load(Ordering::SeqCst), 2);
            assert!(
                !binding_absent_in_storage(h.store(), ROLE_CONTROLLER_MANAGER_REST).await,
                "the still-stock controllers-rest role must be bound after the retry"
            );
        }

        h.shutdown().await.unwrap();
    }

    /// Astra R5 P2: an unrecognized (e.g. newer) RBAC migration marker MUST
    /// NOT run any migration row: it is preserved untouched and deleted CSR
    /// auto-approval bindings are NOT recreated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r6_p2_unrecognized_migration_marker_preserved_untouched() {
        const FUTURE_MARKER: &[u8] = b"v99-controllers-future";
        assert_eq!(position(Some(FUTURE_MARKER)), Position::Unknown);
        assert_eq!(position(Some(b"99".as_slice())), Position::Unknown);
        // The markers of the unmerged `rk-controllers-rest` drafts were never
        // shipped on this line: unknown, so nothing runs over them.
        for draft in [
            &b"v5-controller-manager-rest"[..],
            b"v6-controllers-rest-rbac",
            b"v7-controller-manager-gc",
        ] {
            assert_eq!(position(Some(draft)), Position::Unknown);
        }
        assert_eq!(position(None), Position::Next(0));

        let ctx = RequestContext::new(Identity::apiserver());
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    b,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
        }
        h.store()
            .txn(TxnRequest::put(
                KEY_RBAC_MIGRATION_MARKER,
                FUTURE_MARKER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        let h = SingleNodeServer::start(durable()).await.unwrap();
        assert_eq!(
            stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
            Some(FUTURE_MARKER.to_vec()),
            "an unrecognized marker must never be downgraded or overwritten"
        );
        for b in [
            BINDING_NODE_AUTOAPPROVE_ROTATION,
            BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
        ] {
            assert!(
                h.store()
                    .get(&cluster_role_binding_storage_key(b), None)
                    .await
                    .unwrap()
                    .0
                    .is_none(),
                "an unrecognized marker must not recreate deleted CSR binding {b}"
            );
        }
        h.shutdown().await.unwrap();
    }
}
