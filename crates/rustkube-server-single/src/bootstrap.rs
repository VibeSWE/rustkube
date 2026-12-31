//! Idempotent cluster object bootstrap over authenticated `Loopback` using
//! least-privilege [`crate::authz::bootstrap_identity`] (`system:rk-bootstrap`,
//! NEVER `system:masters`), ensuring every write passes authz, admission,
//! validation, and audit.
//!
//! Independent creates within each dependency wave are issued concurrently so
//! `RaftStore`'s adaptive group commit batches them into a handful of WAL
//! rounds instead of ~65 sequential `fdatasync`s.

use std::collections::BTreeMap;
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

use crate::authz::{
    BootstrapPlan, MARKER_IN_PROGRESS, MARKER_V3_COMPLETE, MIGRATION_V1_BOOTSTRAP_ROLE_NARROW,
    MIGRATION_V1_KUBELET_CLIENT, PREFIX_CLUSTERROLEBINDINGS, PREFIX_CLUSTERROLES, ROLE_BOOTSTRAP,
    ROLE_NODE_CONTROLLER, ROLE_RBAC_SYNCER, ROLE_RESOURCE_CLAIM_CONTROLLER, ROLE_SA_CONTROLLER,
    apiserver_kubelet_client_cluster_role_binding, bootstrap_cluster_role_bindings_for_mode,
    bootstrap_cluster_roles, bootstrap_identity, expected_csr_autoapprove_target_role,
    has_dra_pdb_rbac_migrated, has_persisted_cluster_roles, local_csi_provisioner_cluster_role,
    local_csi_provisioner_cluster_role_binding, narrow_r1_service_account_rules,
    rbac_syncer_identity, read_bootstrap_rbac_migration_marker,
    read_kubelet_client_migration_marker, read_local_csi_rbac_marker,
    resourceclaim_controller_cluster_role, resourceclaim_controller_cluster_role_binding,
    strip_node_scoped_resources, strip_r1_bootstrap_role_grants, write_bootstrap_marker,
    write_bootstrap_rbac_migration_marker, write_dra_pdb_rbac_migrated,
    write_kubelet_client_migration_marker, write_local_csi_rbac_marker,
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

pub(crate) async fn create_if_absent<C: RkClient, T: ResourceObject>(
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

pub(crate) async fn drain_wave(
    mut set: JoinSet<Result<(), ServerError>>,
) -> Result<(), ServerError> {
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
    kubernetes_endpoints_for(endpoint_ip.as_slice(), apiserver_port)
}

/// `Endpoints/default/kubernetes` listing every address of `ips` (in the given
/// order) on `apiserver_port`; no subset at all when `ips` is empty.
pub(crate) fn kubernetes_endpoints_for(
    ips: &[std::net::Ipv4Addr],
    apiserver_port: u16,
) -> EndpointsObj {
    kubernetes_endpoints_grouped(&[(apiserver_port, ips)])
}

/// `Endpoints/default/kubernetes` with one subset per `(port, ips)` group, in
/// the given order (the HA lease reconciler passes them ascending by port);
/// groups without an address are left out. One group is exactly
/// [`kubernetes_endpoints_for`].
pub(crate) fn kubernetes_endpoints_grouped(
    groups: &[(u16, &[std::net::Ipv4Addr])],
) -> EndpointsObj {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SKIP_MIRROR.to_owned(), "true".to_owned());
    let subsets = groups
        .iter()
        .filter(|(_, ips)| !ips.is_empty())
        .map(|&(port, ips)| EndpointSubset {
            addresses: ips
                .iter()
                .map(|ip| EndpointAddress {
                    ip: ip.to_string(),
                    ..EndpointAddress::default()
                })
                .collect(),
            not_ready_addresses: Vec::new(),
            ports: vec![CoreEndpointPort {
                name: "https".to_owned(),
                port: i32::from(port),
                protocol: "TCP".to_owned(),
                app_protocol: None,
            }],
        })
        .collect();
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

/// F-209: converges the [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`]
/// annotation of `ep` on `vteps` (empty: removed); other annotations are
/// kept. Returns whether anything changed.
fn reconcile_vxlan_vteps(ep: &mut Endpoints, vteps: &str) -> bool {
    reconcile_owned_annotation(ep, crate::pod_overlay::ANNOTATION_VXLAN_VTEPS, vteps)
}

/// Converges the annotation `key` of `ep` on `value` (empty: removed);
/// other annotations are kept. Returns whether anything changed.
fn reconcile_owned_annotation(ep: &mut Endpoints, key: &str, value: &str) -> bool {
    let current = ep
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(key))
        .map(String::as_str);
    match (current, value.is_empty()) {
        (None, true) => false,
        (Some(c), false) if c == value => false,
        (_, true) => {
            if let Some(a) = ep.metadata.annotations.as_mut() {
                a.remove(key);
                if a.is_empty() {
                    ep.metadata.annotations = None;
                }
            }
            true
        }
        (_, false) => {
            ep.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert(key.to_owned(), value.to_owned());
            true
        }
    }
}

/// Publishes and reconciles `Endpoints/default/kubernetes` for the apiserver
/// listener (matching upstream `pkg/controlplane/reconcilers/lease.go`).
async fn ensure_kubernetes_endpoints<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) -> Result<(), ServerError> {
    ensure_kubernetes_endpoints_for(client, ctx, endpoint_ip.as_slice(), apiserver_port, None).await
}

/// [`ensure_kubernetes_endpoints`] for a whole backend set (the HA lease
/// reconciler, [`crate::apiserver_leases`]): writes only when `subsets`, the
/// `skip-mirror` label or (with `vxlan`, F-209 / F-248: the caller owns
/// them; empty removes one) the
/// [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`] and
/// [`crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS`] annotations differ
/// from the stored object.
pub(crate) async fn ensure_kubernetes_endpoints_for<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ips: &[std::net::Ipv4Addr],
    apiserver_port: u16,
    vxlan: Option<VxlanAnnotations<'_>>,
) -> Result<(), ServerError> {
    ensure_kubernetes_endpoints_grouped(client, ctx, &[(apiserver_port, ips)], vxlan).await
}

/// The overlay annotations of `Endpoints/default/kubernetes` (F-209,
/// F-248): the VTEP records and the routed-peer lists (each empty: removed).
#[derive(Clone, Copy, Debug)]
pub(crate) struct VxlanAnnotations<'a> {
    /// [`crate::pod_overlay::ANNOTATION_VXLAN_VTEPS`].
    pub(crate) vteps: &'a str,
    /// [`crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS`].
    pub(crate) peers: &'a str,
}

impl VxlanAnnotations<'_> {
    /// Converges both on `ep`; whether anything changed.
    fn reconcile(self, ep: &mut Endpoints) -> bool {
        let vteps = reconcile_vxlan_vteps(ep, self.vteps);
        let key = crate::pod_overlay::ANNOTATION_VXLAN_VTEP_PEERS;
        reconcile_owned_annotation(ep, key, self.peers) || vteps
    }
}

/// [`ensure_kubernetes_endpoints_for`] with one subset per `(port, ips)` group
/// ([`kubernetes_endpoints_grouped`]).
pub(crate) async fn ensure_kubernetes_endpoints_grouped<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    groups: &[(u16, &[std::net::Ipv4Addr])],
    vxlan: Option<VxlanAnnotations<'_>>,
) -> Result<(), ServerError> {
    let mut desired = kubernetes_endpoints_grouped(groups);
    if let Some(v) = vxlan {
        v.reconcile(&mut desired.0);
    }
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
    let mut changed = reconcile_kubernetes_endpoints(&mut existing.0, &desired.0);
    if let Some(v) = vxlan {
        changed |= v.reconcile(&mut existing.0);
    }
    if changed {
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
    kubernetes_endpoint_slice_for(endpoint_ip.as_slice(), apiserver_port)
}

/// `EndpointSlice/default/kubernetes` with one ready endpoint per address of
/// `ips` (in the given order, as upstream `endpointsadapter.go` converts each
/// `Endpoints` address).
pub(crate) fn kubernetes_endpoint_slice_for(
    ips: &[std::net::Ipv4Addr],
    apiserver_port: u16,
) -> EndpointSliceObj {
    kubernetes_endpoint_slice_named(KUBERNETES_SLICE_NAME, ips, apiserver_port)
}

/// Name of the main apiserver-owned slice of `Service/default/kubernetes`.
pub(crate) const KUBERNETES_SLICE_NAME: &str = "kubernetes";

/// Label selector of every apiserver-owned slice of `Service/default/kubernetes`
/// (the only `list` the private endpoints loopback may run,
/// [`crate::authz::KubernetesServiceEndpointsAuthorizer`]).
pub(crate) const KUBERNETES_OWNED_SLICES_SELECTOR: &str = "kubernetes.io/service-name=kubernetes,endpointslice.kubernetes.io/managed-by=rustkube-apiserver";

/// Name of the extra apiserver-owned slice listing the HA voters that serve on
/// `port` when that is not the voters' common port
/// ([`crate::apiserver_leases`]); the common port keeps `kubernetes`.
#[must_use]
pub(crate) fn kubernetes_port_slice_name(port: u16) -> String {
    format!("{KUBERNETES_SLICE_NAME}-{port}")
}

/// The port of a [`kubernetes_port_slice_name`] (canonical form only).
#[must_use]
pub(crate) fn kubernetes_port_slice_port(name: &str) -> Option<u16> {
    let port = name
        .strip_prefix(KUBERNETES_SLICE_NAME)?
        .strip_prefix('-')?
        .parse::<u16>()
        .ok()?;
    (port != 0 && kubernetes_port_slice_name(port) == name).then_some(port)
}

/// [`kubernetes_endpoint_slice_for`] under slice name `name`.
fn kubernetes_endpoint_slice_named(
    name: &str,
    ips: &[std::net::Ipv4Addr],
    apiserver_port: u16,
) -> EndpointSliceObj {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), "kubernetes".to_owned());
    labels.insert(
        LABEL_MANAGED_BY.to_owned(),
        KUBERNETES_SLICE_MANAGER.to_owned(),
    );
    let endpoints = ips
        .iter()
        .map(|ip| Endpoint {
            addresses: Some(vec![ip.to_string()]),
            conditions: EndpointConditions {
                ready: Some(true),
                serving: Some(true),
                terminating: Some(false),
            },
            ..Endpoint::default()
        })
        .collect();
    EndpointSliceObj(EndpointSlice {
        type_meta: EndpointSlice::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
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

/// Returns `true` when `rbac.authorization.kubernetes.io/autoupdate` is
/// explicitly `"false"` (upstream `pkg/registry/rbac/reconciliation`).
fn autoupdate_disabled(meta: &ObjectMeta) -> bool {
    meta.annotations
        .as_ref()
        .and_then(|a| a.get(rbac_bootstrap::AUTOUPDATE_ANNOTATION))
        .is_some_and(|v| v == "false")
}

fn verb_covered(owner_verbs: &[String], verb: &str) -> bool {
    owner_verbs.iter().any(|v| v == "*" || v == verb)
}

fn api_group_covered(owner_groups: &[String], group: &str) -> bool {
    owner_groups.iter().any(|g| g == "*" || g == group)
}

fn resource_covered(owner_resources: &[String], resource: &str) -> bool {
    let sub = resource.split_once('/').map(|(_, s)| s);
    owner_resources.iter().any(|o| {
        o == "*"
            || o == resource
            || sub.is_some_and(|s| o.strip_prefix("*/").is_some_and(|os| os == s))
    })
}

fn non_resource_url_covered(owner_urls: &[String], url: &str) -> bool {
    owner_urls.iter().any(|o| {
        o == "*"
            || o == url
            || o.strip_suffix('*')
                .is_some_and(|prefix| url.starts_with(prefix))
    })
}

/// Upstream `rbacvalidation.Covers` check for one desired [`PolicyRule`]:
/// returns `true` when every atomic `(verb, apiGroup, resource, resourceName)`
/// and `(verb, nonResourceURL)` tuple in `desired` is already granted by
/// `existing` (or `existing` contains `desired` verbatim).
fn policy_rule_covered(existing: &[PolicyRule], desired: &PolicyRule) -> bool {
    if existing.contains(desired) {
        return true;
    }
    let desired_verbs = desired.verbs.as_deref().unwrap_or(&[]);
    if desired_verbs.is_empty() {
        return false;
    }
    let has_resource_part = !desired.api_groups.is_empty() && !desired.resources.is_empty();
    let has_url_part = !desired.non_resource_urls.is_empty();
    if !has_resource_part && !has_url_part {
        return false;
    }

    if has_resource_part {
        for verb in desired_verbs {
            for group in &desired.api_groups {
                for res in &desired.resources {
                    if desired.resource_names.is_empty() {
                        let ok = existing.iter().any(|o| {
                            verb_covered(o.verbs.as_deref().unwrap_or(&[]), verb)
                                && api_group_covered(&o.api_groups, group)
                                && resource_covered(&o.resources, res)
                                && o.resource_names.is_empty()
                        });
                        if !ok {
                            return false;
                        }
                    } else {
                        for rn in &desired.resource_names {
                            let ok = existing.iter().any(|o| {
                                verb_covered(o.verbs.as_deref().unwrap_or(&[]), verb)
                                    && api_group_covered(&o.api_groups, group)
                                    && resource_covered(&o.resources, res)
                                    && (o.resource_names.is_empty()
                                        || o.resource_names.iter().any(|orn| orn == rn))
                            });
                            if !ok {
                                return false;
                            }
                        }
                    }
                }
            }
        }
    }

    if has_url_part {
        for verb in desired_verbs {
            for url in &desired.non_resource_urls {
                let ok = existing.iter().any(|o| {
                    verb_covered(o.verbs.as_deref().unwrap_or(&[]), verb)
                        && non_resource_url_covered(&o.non_resource_urls, url)
                });
                if !ok {
                    return false;
                }
            }
        }
    }

    true
}

/// Upstream additive `ClusterRole` reconciliation
/// (`pkg/registry/rbac/reconciliation/reconcile_role.go`,
/// `RemoveExtraPermissions = false`, `Confirm = true`):
///
/// * Absent: creates `desired`.
/// * Present with `rbac.authorization.kubernetes.io/autoupdate: "false"`:
///   left untouched.
/// * Otherwise: appends every rule from `desired` not already covered by the
///   existing rules (never removes existing rules; leaves `aggregationRule`
///   untouched) using the observed `resourceVersion` as an optimistic CAS
///   precondition.
///
/// # Errors
/// [`ServerError`] on API failure or exhausted concurrent-update retries.
pub(crate) async fn reconcile_cluster_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: &ClusterRole,
) -> Result<(), ServerError> {
    let name = &desired.metadata.name;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<ClusterRoleObj>(ctx, NamespaceScope::Cluster, name, &GetOptions::default())
            .await
        {
            Ok(cr) => Some(cr),
            Err(e) if e.is_not_found() => None,
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{name}: {e}"))),
        };

        let Some(mut existing) = existing else {
            match client
                .create_typed(
                    ctx,
                    &ClusterRoleObj(desired.clone()),
                    &CreateOptions::default(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if e.is_already_exists() => continue,
                Err(e) => return Err(err_bootstrap(format!("create ClusterRole/{name}: {e}"))),
            }
        };

        if autoupdate_disabled(&existing.0.metadata) {
            return Ok(());
        }

        let mut rules = existing.0.rules.clone().unwrap_or_default();
        let mut changed = false;
        for rule in desired.rules.iter().flatten() {
            if !policy_rule_covered(&rules, rule) {
                rules.push(rule.clone());
                changed = true;
            }
        }
        if !changed {
            return Ok(());
        }
        if existing.0.metadata.resource_version.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRole/{name} has no resourceVersion to guard reconciliation"
            )));
        }
        existing.0.rules = Some(rules);
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(e) => return Err(err_bootstrap(format!("reconcile ClusterRole/{name}: {e}"))),
        }
    }
    Err(err_bootstrap(format!(
        "reconcile ClusterRole/{name}: too many concurrent modifications"
    )))
}

/// The node-wide native-NetworkPolicy read grant (F-085) follows
/// `--network-policy` with upstream bootstrap-RBAC `autoupdate` semantics:
///
/// * `native`: the role and its `system:nodes` binding (both labelled
///   `kubernetes.io/bootstrapping: rbac-defaults`, annotated `autoupdate:
///   "true"`) are reconciled on every start, so a deleted or edited one is
///   recreated or repaired ([`reconcile_cluster_role`],
///   [`reconcile_cluster_role_binding`]).
/// * `off`: the binding is removed (the supported opt-out); the role stays
///   (it grants nothing unbound).
/// * Either mode: an object an administrator annotated `autoupdate: "false"`
///   is left untouched.
async fn reconcile_netpol_node_grant<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    native: bool,
) -> Result<(), ServerError> {
    if native {
        reconcile_cluster_role(
            client,
            ctx,
            &crate::authz::network_policy_agent_cluster_role(),
        )
        .await?;
        return reconcile_cluster_role_binding(
            client,
            ctx,
            &crate::authz::network_policy_agent_cluster_role_binding(),
        )
        .await;
    }
    let name = crate::authz::ROLE_NETWORK_POLICY_AGENT;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<ClusterRoleBindingObj>(
                ctx,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(crb) => crb,
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) => {
                return Err(err_bootstrap(format!("get ClusterRoleBinding/{name}: {e}")));
            }
        };
        if autoupdate_disabled(&existing.0.metadata) {
            return Ok(());
        }
        let opts = observed_delete_preconditions(&existing.0.metadata);
        match client
            .delete_typed::<ClusterRoleBindingObj>(ctx, NamespaceScope::Cluster, name, &opts)
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) if e.is_conflict() => {}
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "delete ClusterRoleBinding/{name}: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "delete ClusterRoleBinding/{name}: too many concurrent modifications"
    )))
}

/// The binding that replaces `desired`'s namesake when its `roleRef` differs:
/// upstream `computeReconciledRoleBinding` (`reconcile_rolebindings.go`) uses
/// the expected binding IN FULL (its subjects, labels and annotations only).
/// The displaced binding's subjects never inherit the new role (F-041): a
/// subject bound to some other role must not gain the controller's grant.
fn build_recreated_binding(desired: &ClusterRoleBinding) -> ClusterRoleBinding {
    ClusterRoleBinding {
        type_meta: ClusterRoleBinding::type_meta(),
        metadata: ObjectMeta {
            name: desired.metadata.name.clone(),
            labels: desired.metadata.labels.clone(),
            annotations: desired.metadata.annotations.clone(),
            ..ObjectMeta::default()
        },
        subjects: desired.subjects.clone(),
        role_ref: desired.role_ref.clone(),
    }
}

/// Upstream additive `ClusterRoleBinding` reconciliation
/// (`pkg/registry/rbac/reconciliation/reconcile_rolebindings.go`,
/// `RemoveExtraSubjects = false`, `Confirm = true`):
///
/// * Absent: creates `desired`.
/// * Present with `rbac.authorization.kubernetes.io/autoupdate: "false"`:
///   left untouched.
/// * Present with matching `roleRef`: appends any missing desired subjects
///   (never removes existing subjects; guarded by `resourceVersion`).
/// * Present with differing immutable `roleRef`: deletes with the observed
///   `uid` + `resourceVersion` precondition and recreates it as exactly
///   `desired` (upstream: the expected binding in full). The displaced
///   subjects are dropped, never granted the new role (F-041).
///
/// # Errors
/// [`ServerError`] on API failure or exhausted concurrent-update retries.
pub(crate) async fn reconcile_cluster_role_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired: &ClusterRoleBinding,
) -> Result<(), ServerError> {
    let name = &desired.metadata.name;
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<ClusterRoleBindingObj>(
                ctx,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(crb) => Some(crb),
            Err(e) if e.is_not_found() => None,
            Err(e) => {
                return Err(err_bootstrap(format!("get ClusterRoleBinding/{name}: {e}")));
            }
        };

        let Some(mut existing) = existing else {
            match client
                .create_typed(
                    ctx,
                    &ClusterRoleBindingObj(desired.clone()),
                    &CreateOptions::default(),
                )
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if e.is_already_exists() => continue,
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "create ClusterRoleBinding/{name}: {e}"
                    )));
                }
            }
        };

        if autoupdate_disabled(&existing.0.metadata) {
            return Ok(());
        }

        let mut merged_subjects = existing.0.subjects.clone();
        for subj in &desired.subjects {
            if !merged_subjects.contains(subj) {
                merged_subjects.push(subj.clone());
            }
        }

        if existing.0.role_ref == desired.role_ref {
            if merged_subjects == existing.0.subjects {
                return Ok(());
            }
            if existing.0.metadata.resource_version.is_empty() {
                return Err(err_bootstrap(format!(
                    "ClusterRoleBinding/{name} has no resourceVersion to guard reconciliation"
                )));
            }
            existing.0.subjects = merged_subjects;
            match client
                .update_typed(ctx, &existing, &UpdateOptions::default())
                .await
            {
                Ok(_) => return Ok(()),
                Err(e) if e.is_conflict() || e.is_not_found() => continue,
                Err(e) => {
                    return Err(err_bootstrap(format!(
                        "reconcile ClusterRoleBinding/{name}: {e}"
                    )));
                }
            }
        }

        // `roleRef` is immutable in Kubernetes: recreate with a UID
        // precondition as exactly the desired binding (upstream; F-041).
        if existing.0.metadata.uid.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRoleBinding/{name} has no uid to guard roleRef recreation"
            )));
        }
        let delete_opts = observed_delete_preconditions(&existing.0.metadata);
        match client
            .delete_typed::<ClusterRoleBindingObj>(ctx, NamespaceScope::Cluster, name, &delete_opts)
            .await
        {
            Ok(_) => {}
            Err(e) if e.is_conflict() || e.is_not_found() => continue,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "delete ClusterRoleBinding/{name} for roleRef reconciliation: {e}"
                )));
            }
        }

        let recreated = build_recreated_binding(desired);
        match client
            .create_typed(
                ctx,
                &ClusterRoleBindingObj(recreated),
                &CreateOptions::default(),
            )
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_already_exists() => continue,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "recreate ClusterRoleBinding/{name}: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "reconcile ClusterRoleBinding/{name}: too many concurrent modifications"
    )))
}

/// [`crate::rbac_migration::Step::Reconcile`]: reconciles a stock built-in
/// `ClusterRole` and `ClusterRoleBinding` using upstream additive semantics
/// ([`reconcile_cluster_role`] + [`reconcile_cluster_role_binding`]).
///
/// # Errors
/// [`ServerError`] on API failure or exhausted concurrent-update retries.
pub(crate) async fn reconcile_stock_grant<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    desired_role: &ClusterRole,
    desired_binding: &ClusterRoleBinding,
) -> Result<(), ServerError> {
    reconcile_cluster_role(client, ctx, desired_role).await?;
    reconcile_cluster_role_binding(client, ctx, desired_binding).await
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
    /// Reconciled (created, updated, or already up-to-date).
    Ready,
    /// A slice under that name is managed by someone else
    /// (`endpointslice.kubernetes.io/managed-by` is not this apiserver): it
    /// is preserved untouched and the backends are NOT published in it
    /// (F-221: the HA lease reconciler reports it as a Warning Event).
    ForeignManaged,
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
    /// F-252: single-node only — the startup clean-up of the per-port slices
    /// an earlier HA voter set left ([`cleanup_standalone_port_slices`]) was
    /// skipped (`kubernetes` still terminating), failed, or kept conflicting,
    /// so an owned per-port slice may still advertise retired HA addresses:
    /// [`run_kubernetes_endpoint_slice_reconciler`] retries it.
    pub(crate) stale_port_slices: bool,
}

impl BootstrapOutcome {
    /// Whether the standalone follow-up reconciler
    /// ([`run_kubernetes_endpoint_slice_reconciler`]) has work to do.
    #[must_use]
    pub(crate) const fn needs_slice_follow_up(&self) -> bool {
        self.pending_kubernetes_slice.is_some() || self.stale_port_slices
    }
}

/// Outcome of [`publish_boot_endpoints`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BootEndpoints {
    /// How `EndpointSlice/default/kubernetes` was reconciled.
    pub(crate) slice: KubernetesSliceOutcome,
    /// See [`BootstrapOutcome::stale_port_slices`].
    pub(crate) stale_port_slices: bool,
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
    ensure_kubernetes_endpoint_slice_for(client, ctx, endpoint_ip.as_slice(), apiserver_port).await
}

/// [`ensure_kubernetes_endpoint_slice`] for a whole backend set (the HA lease
/// reconciler, [`crate::apiserver_leases`]).
pub(crate) async fn ensure_kubernetes_endpoint_slice_for<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ips: &[std::net::Ipv4Addr],
    apiserver_port: u16,
) -> Result<KubernetesSliceOutcome, ServerError> {
    ensure_kubernetes_endpoint_slice_named(client, ctx, KUBERNETES_SLICE_NAME, ips, apiserver_port)
        .await
}

/// [`ensure_kubernetes_endpoint_slice_for`] for the slice named `name` (the
/// HA lease reconciler's per-port slices, [`kubernetes_port_slice_name`]);
/// same ownership, `addressType` and conflict rules.
pub(crate) async fn ensure_kubernetes_endpoint_slice_named<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    name: &str,
    ips: &[std::net::Ipv4Addr],
    apiserver_port: u16,
) -> Result<KubernetesSliceOutcome, ServerError> {
    let desired = kubernetes_endpoint_slice_named(name, ips, apiserver_port);
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let existing = match client
            .get_typed::<EndpointSliceObj>(
                ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(es) => Some(es),
            Err(e) if e.is_not_found() => None,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "get default/{name} EndpointSlice: {e}"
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
                        "create default/{name} EndpointSlice: {e}"
                    )));
                }
            }
        };
        if !is_owned_kubernetes_slice(&existing.0) {
            return Ok(KubernetesSliceOutcome::ForeignManaged);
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
                    name,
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
                        "delete default/{name} EndpointSlice for addressType replacement: {e}"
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
                        "recreate default/{name} EndpointSlice after addressType replacement: {e}"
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
                    "update default/{name} EndpointSlice: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "reconcile default/{name} EndpointSlice: it kept changing (409 Conflict)"
    )))
}

/// Deletes every apiserver-owned per-port slice ([`kubernetes_port_slice_name`])
/// whose port is not in `keep_ports` (a port group of HA voters that went
/// away). Foreign-managed, terminating and differently named slices are never
/// touched; each delete is pinned to the observed `uid` + `resourceVersion`,
/// so a slice another voter rewrote meanwhile survives until the next pass.
///
/// # Errors
/// [`ServerError`] on an API failure (the caller retries).
pub(crate) async fn delete_stale_kubernetes_port_slices<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    keep_ports: &[u16],
) -> Result<(), ServerError> {
    let _conflicted = delete_stale_port_slices_once(client, ctx, keep_ports).await?;
    Ok(())
}

/// One pass of [`delete_stale_kubernetes_port_slices`]: lists with exactly
/// [`KUBERNETES_OWNED_SLICES_SELECTOR`], re-checks the canonical name and the
/// owned label of every listed slice, and deletes each stale one pinned to
/// its observed `uid` + `resourceVersion`. Returns whether a pinned delete hit
/// a precondition conflict (the slice changed after the list).
async fn delete_stale_port_slices_once<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    keep_ports: &[u16],
) -> Result<bool, ServerError> {
    let opts = ListOptions {
        label_selector: KUBERNETES_OWNED_SLICES_SELECTOR.to_owned(),
        ..ListOptions::default()
    };
    let listed = client
        .list_typed::<EndpointSliceObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            &opts,
        )
        .await
        .map_err(|e| err_bootstrap(format!("list default/kubernetes EndpointSlices: {e}")))?;
    let mut conflicted = false;
    for slice in listed.items {
        let meta = &slice.0.metadata;
        let stale =
            kubernetes_port_slice_port(&meta.name).is_some_and(|p| !keep_ports.contains(&p));
        if !stale || !is_owned_kubernetes_slice(&slice.0) || meta.deletion_timestamp.is_some() {
            continue;
        }
        match client
            .delete_typed::<EndpointSliceObj>(
                ctx,
                NamespaceScope::Namespaced("default".to_owned()),
                &meta.name,
                &observed_delete_preconditions(meta),
            )
            .await
        {
            Ok(_) => {}
            Err(e) if e.is_not_found() => {}
            Err(e) if e.is_conflict() => conflicted = true,
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "delete stale default/{} EndpointSlice: {e}",
                    meta.name
                )));
            }
        }
    }
    Ok(conflicted)
}

/// Outcome of [`cleanup_standalone_port_slices`] (F-252).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PortSliceCleanup {
    /// No owned, live per-port slice is left (an owned one already
    /// terminating has had its delete accepted; there is nothing more to do).
    Complete,
    /// An owned per-port slice kept changing between list and delete through
    /// every re-list: the standalone follow-up retries later.
    Retry,
}

/// Single-node (standalone) clean-up of EVERY apiserver-owned per-port slice
/// an earlier HA voter set left (F-220). Unlike the HA pass (where a slice
/// another voter rewrote is left to the next lease pass), a precondition
/// conflict here re-lists with exactly [`KUBERNETES_OWNED_SLICES_SELECTOR`],
/// re-checks the name and owned label, and deletes again pinned to the newly
/// observed `uid` + `resourceVersion` (F-252) — a slice relabelled foreign
/// meanwhile drops out of the list and is never touched.
///
/// # Errors
/// [`ServerError`] on an API failure: the caller retries later (never
/// "done").
pub(crate) async fn cleanup_standalone_port_slices<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<PortSliceCleanup, ServerError> {
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        if !delete_stale_port_slices_once(client, ctx, &[]).await? {
            return Ok(PortSliceCleanup::Complete);
        }
    }
    Ok(PortSliceCleanup::Retry)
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

/// Lightweight, shutdown-cancellable standalone (single-node) follow-up
/// reconciler, spawned when [`BootstrapOutcome::needs_slice_follow_up`]:
///
/// 1. When startup initiated deletion of an owned `default/kubernetes`
///    EndpointSlice with a mismatched `addressType` that remained terminating
///    on finalizers (`pending`), it watches
///    `/registry/endpointslices/default/kubernetes` directly on `store`
///    (anchored before each reconcile pass so no delete event is missed) and
///    recreates the `IPv4` `default/kubernetes` slice over `client` once
///    deletion finishes, while preserving any foreign-managed slice untouched
///    if one replaced it in the meantime.
/// 2. Then (F-252), once `kubernetes` has settled, it retries the clean-up of
///    the apiserver-owned per-port slices an earlier HA voter set left
///    ([`cleanup_standalone_port_slices`], over `cleanup_client`) with the
///    same capped backoff until nothing owned is left, then stops.
///
/// `client` is the private `default/kubernetes`-only loopback;
/// `cleanup_client` is the private endpoints loopback whose authorizer
/// already grants exactly the owned-slice `list` and the canonical per-port
/// deletes ([`crate::authz::KubernetesServiceEndpointsAuthorizer`]); both run
/// as `system:rk-bootstrap`.
pub(crate) async fn run_kubernetes_endpoint_slice_reconciler<C, D, S>(
    store: S,
    client: C,
    cleanup_client: D,
    pending: Option<PendingKubernetesSlice>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Send + Sync + 'static,
    D: RkClient + Send + Sync + 'static,
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let ctx = RequestContext::new(bootstrap_identity()).with_user_agent(USER_AGENT_KUBE_APISERVER);
    if let Some(pending) = pending {
        let settled = Box::pin(settle_pending_kubernetes_slice(
            &store,
            &client,
            &ctx,
            pending,
            &mut shutdown,
        ))
        .await;
        if !settled {
            return;
        }
    }
    Box::pin(retry_standalone_port_slice_cleanup(
        &cleanup_client,
        &ctx,
        &mut shutdown,
    ))
    .await;
}

/// Step 1 of [`run_kubernetes_endpoint_slice_reconciler`]: returns `true`
/// once `default/kubernetes` settled, `false` on shutdown.
async fn settle_pending_kubernetes_slice<C, S>(
    store: &S,
    client: &C,
    ctx: &RequestContext,
    pending: PendingKubernetesSlice,
    shutdown: &mut ShutdownSignal,
) -> bool
where
    C: RkClient,
    S: KvStore,
{
    let desired = kubernetes_endpoint_slice(pending.endpoint_ip, pending.apiserver_port);
    let mut backoff = SLICE_RECONCILE_RETRY_INITIAL;
    let mut watch: Option<<S as KvStore>::Watch> = None;

    loop {
        if shutdown.is_triggered() {
            return false;
        }
        if watch.is_none() {
            let rev_res = tokio::select! {
                () = shutdown.cancelled() => return false,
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
                        () = shutdown.cancelled() => return false,
                        () = tokio::time::sleep(wait) => continue,
                    }
                }
            }
        }

        let step = tokio::select! {
            () = shutdown.cancelled() => return false,
            s = try_reconcile_pending_kubernetes_slice(client, ctx, &desired) => s,
        };
        match step {
            PendingSliceStep::Done => return true,
            PendingSliceStep::RetryImmediately => {
                backoff = SLICE_RECONCILE_RETRY_INITIAL;
            }
            PendingSliceStep::WaitForChange => {
                backoff = SLICE_RECONCILE_RETRY_INITIAL;
                if let Some(w) = watch.as_mut() {
                    let ev = tokio::select! {
                        () = shutdown.cancelled() => return false,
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
                    () = shutdown.cancelled() => return false,
                    () = tokio::time::sleep(wait) => {}
                }
            }
        }
    }
}

/// Step 2 of [`run_kubernetes_endpoint_slice_reconciler`] (F-252): retries
/// [`cleanup_standalone_port_slices`] — a failure or a slice still
/// conflicting is retry-later, never done — with the reconciler's capped
/// backoff, until nothing owned is left or shutdown.
async fn retry_standalone_port_slice_cleanup<D: RkClient>(
    client: &D,
    ctx: &RequestContext,
    shutdown: &mut ShutdownSignal,
) {
    let mut backoff = SLICE_RECONCILE_RETRY_INITIAL;
    let mut warned = false;
    loop {
        let res = tokio::select! {
            () = shutdown.cancelled() => return,
            r = cleanup_standalone_port_slices(client, ctx) => r,
        };
        match res {
            Ok(PortSliceCleanup::Complete) => {
                crate::log::info(
                    "kubernetes-slice-reconciler",
                    "stale_port_slices_cleaned",
                    "",
                );
                return;
            }
            Ok(PortSliceCleanup::Retry) => {}
            Err(e) => {
                if !warned {
                    warned = true;
                    crate::log::warn(
                        "kubernetes-slice-reconciler",
                        "stale_port_slices_cleanup_failed",
                        format!("error={}", crate::log::quote_value(&e.to_string())),
                    );
                }
            }
        }
        let wait = backoff;
        backoff = (backoff * 2).min(SLICE_RECONCILE_RETRY_MAX);
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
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

/// HA controller-manager term: re-publishes `Service/default/kubernetes`
/// (its `targetPort` follows THIS voter's listener) at the start of every term.
///
/// The backend set (`Endpoints` / `EndpointSlice` `default/kubernetes`) is NOT
/// touched here: every HA voter publishes the union of the live apiserver
/// leases ([`crate::apiserver_leases`]), so a new term never shrinks it to the
/// new holder. Runs as `system:rk-bootstrap` over a dedicated,
/// Lease-term-fenced loopback.
///
/// # Errors
/// [`ServerError`] on API failure (the caller retries while the term lasts).
pub(crate) async fn reconcile_kubernetes_service<C: RkClient>(
    client: &C,
    config: &ServerConfig,
    apiserver_port: u16,
) -> Result<(), ServerError> {
    let ctx = RequestContext::new(bootstrap_identity());
    ensure_kubernetes_service(client, &ctx, config, apiserver_port).await
}

/// Startup publication of `Endpoints` / `EndpointSlice` `default/kubernetes`.
///
/// Single-node (`ha == false`): reconciled to exactly this server's address,
/// as always, and (F-220) every apiserver-owned per-port slice an earlier HA
/// voter set left behind ([`kubernetes_port_slice_name`]) is deleted once
/// `kubernetes` is settled, through [`delete_stale_kubernetes_port_slices`]
/// (canonical name + owned labels only, pinned to `uid` + `resourceVersion`;
/// a user-created slice is never touched; a conflict re-lists, F-252). A
/// skipped, failed or still-conflicting clean-up is a WARN, never a failed
/// start, and is reported in [`BootEndpoints::stale_port_slices`] so the
/// standalone follow-up reconciler retries it (F-252). HA: only created when absent
/// (first boot) — the live backend set belongs to the lease reconciler
/// ([`crate::apiserver_leases`]), and a voter restarting or applying
/// migrations must never shrink it to itself.
pub(crate) async fn publish_boot_endpoints<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    ha: bool,
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) -> Result<BootEndpoints, ServerError> {
    if ha {
        let ep = kubernetes_endpoints(endpoint_ip, apiserver_port);
        create_if_absent(client, ctx, &ep, "Endpoints/default/kubernetes").await?;
        let slice = kubernetes_endpoint_slice(endpoint_ip, apiserver_port);
        create_if_absent(client, ctx, &slice, "EndpointSlice/default/kubernetes").await?;
        return Ok(BootEndpoints {
            slice: KubernetesSliceOutcome::Ready,
            stale_port_slices: false,
        });
    }
    ensure_kubernetes_endpoints(client, ctx, endpoint_ip, apiserver_port).await?;
    let outcome =
        ensure_kubernetes_endpoint_slice(client, ctx, endpoint_ip, apiserver_port).await?;
    if outcome == KubernetesSliceOutcome::ForeignManaged {
        // F-234: an administrator's `kubernetes` slice is kept, so this
        // server is in no EndpointSlice: never silently.
        Box::pin(report_foreign_kubernetes_slice(
            client,
            ctx,
            endpoint_ip,
            apiserver_port,
        ))
        .await;
    }
    // F-220: only after `kubernetes` lists this server (an address that
    // moves slice is never in none) or is an administrator's; a terminating
    // `kubernetes` hands the clean-up to the follow-up reconciler (F-252).
    let cleanup = if outcome == KubernetesSliceOutcome::PendingFinalization {
        Ok(PortSliceCleanup::Retry)
    } else {
        Box::pin(cleanup_standalone_port_slices(client, ctx)).await
    };
    let stale_port_slices = match cleanup {
        Ok(PortSliceCleanup::Complete) => false,
        Ok(PortSliceCleanup::Retry) => true,
        Err(e) => {
            crate::log::warn(
                "bootstrap",
                "stale_port_slices_cleanup_failed",
                format!("error={}", crate::log::quote_value(&e.to_string())),
            );
            true
        }
    };
    Ok(BootEndpoints {
        slice: outcome,
        stale_port_slices,
    })
}

/// F-234: the single-node start's report of a foreign-managed
/// `default/kubernetes` slice (WARN + one `EndpointSliceConflict` Warning
/// Event per slice `uid`, deterministic name: a restart gets
/// `AlreadyExists`). Best-effort: an unreadable slice is skipped.
async fn report_foreign_kubernetes_slice<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    endpoint_ip: Option<std::net::Ipv4Addr>,
    apiserver_port: u16,
) {
    let get = client
        .get_typed::<EndpointSliceObj>(
            ctx,
            NamespaceScope::Namespaced("default".to_owned()),
            KUBERNETES_SLICE_NAME,
            &GetOptions::default(),
        )
        .await;
    if let Ok(slice) = get {
        let _delivery = Box::pin(crate::apiserver_leases::report_slice_conflict(
            client,
            ctx,
            &slice.0.metadata,
            KUBERNETES_SLICE_NAME,
            apiserver_port,
            endpoint_ip.as_slice(),
        ))
        .await;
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
    if !enabled {
        return Ok(());
    }
    match read_local_csi_rbac_marker(store).await?.as_deref() {
        None => {
            let role = local_csi_provisioner_cluster_role();
            let label = format!("ClusterRole/{}", role.metadata.name);
            create_if_absent(client, ctx, &ClusterRoleObj(role), &label).await?;
            let binding = local_csi_provisioner_cluster_role_binding();
            let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
            create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
        }
        Some(crate::authz::MIGRATION_V1_LOCAL_CSI_PROVISIONER) => {}
        Some(_) => return Ok(()),
    }
    let (role, binding) = crate::authz::local_csi_source_reader();
    let label = format!("ClusterRole/{}", role.metadata.name);
    create_if_absent(client, ctx, &ClusterRoleObj(role), &label).await?;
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
    use rk_client_api::publication::{Operation, Writer, publish as with_publication};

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
        return match with_publication(
            Writer::SystemNodeBinding,
            Operation::Create,
            &obj.0,
            client.create_typed(ctx, &obj, &CreateOptions::default()),
        )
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
        with_publication(
            Writer::SystemNodeBinding,
            Operation::Update,
            &existing.0,
            client.update_typed(ctx, &existing, &UpdateOptions::default()),
        )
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

fn is_stock_controller_rbac(name: &str) -> bool {
    matches!(
        name,
        ROLE_NODE_CONTROLLER | ROLE_SA_CONTROLLER | ROLE_RESOURCE_CLAIM_CONTROLLER
    )
}

fn is_server_managed_cluster_role(name: &str) -> bool {
    matches!(name, "system:node" | ROLE_RBAC_SYNCER | ROLE_BOOTSTRAP)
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

async fn migrate_dra_pdb_controller_rbac<C>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    reconcile_stock_grant(
        client,
        ctx,
        &resourceclaim_controller_cluster_role(),
        &resourceclaim_controller_cluster_role_binding(),
    )
    .await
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
    let port_slices_pending = Arc::new(AtomicBool::new(false));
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
        let port_flag = Arc::clone(&port_slices_pending);
        wave2.spawn(async move {
            ensure_kubernetes_service(&c, &ctx, &cfg, apiserver_port).await?;
            let ha = cfg.ha.is_some();
            let boot = publish_boot_endpoints(&c, &ctx, ha, endpoint_ip, apiserver_port).await?;
            if boot.slice == KubernetesSliceOutcome::PendingFinalization {
                pending_flag.store(true, Ordering::Release);
            }
            if boot.stale_port_slices {
                port_flag.store(true, Ordering::Release);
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
                if is_stock_controller_rbac(&name) {
                    reconcile_cluster_role(&c, &ctx, &cr).await
                } else if is_server_managed_cluster_role(&name) {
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
                if is_stock_controller_rbac(&name) {
                    reconcile_cluster_role_binding(&c, &ctx, &crb).await
                } else {
                    create_if_absent(
                        &c,
                        &ctx,
                        &ClusterRoleBindingObj(crb),
                        &format!("ClusterRoleBinding/{name}"),
                    )
                    .await
                }
            });
        }
    }
    {
        let c = client.clone();
        let ctx = ctx.clone();
        let native = config.network_policy == rk_proxy::NetworkPolicyMode::Native;
        wave3.spawn(async move { reconcile_netpol_node_grant(&c, &ctx, native).await });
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

    // Wave 3a: the built-in CoreDNS add-on, created when absent on every
    // start (`crate::coredns`; `--no-coredns` opts out). HA: never here — the
    // elected controller manager reconciles it on every term.
    if crate::coredns::at_bootstrap(config) {
        crate::coredns::ensure(client, &ctx, config).await?;
    }
    // The settings joined workers read (`crate::node_config`, F-124), with
    // DNS values the add-on serves (F-164).
    if crate::node_config::at_bootstrap(config) {
        crate::coredns::publish_node_config(client, &ctx, config).await?;
    }

    if needs_dra_pdb_migration && has_persisted_cluster_roles(store).await? {
        migrate_dra_pdb_controller_rbac(client, &ctx).await?;
    }

    // Wave 4: commit the server-private `"v3-complete"` marker directly in
    // RaftStore ONLY AFTER all bootstrap waves succeeded.
    if plan != BootstrapPlan::Steady {
        write_bootstrap_marker(store, MARKER_V3_COMPLETE).await?;
    }
    if needs_full_bootstrap || needs_dra_pdb_migration {
        write_dra_pdb_rbac_migrated(store).await?;
    }

    // Wave 5: the ordered one-time RBAC migrations, on EVERY plan (a full
    // bootstrap included: it only created what was absent above).
    crate::rbac_migration::run(client, &ctx, store).await?;
    // Wave 5a: the built-in `local.csi.rustkube.io` provisioner's own
    // one-time grant, on its own marker (`KEY_LOCAL_CSI_RBAC_MARKER`).
    grant_local_csi_provisioner_rbac(client, &ctx, store, config.local_csi).await?;

    // Wave 5b: independent one-time RBAC migrations for clusters bootstrapped
    // before R2 narrowed `ClusterRole/system:rk-bootstrap` or before the API
    // server's kubelet client dropped `O=system:masters`.
    migrate_r1_bootstrap_cluster_role(client, &ctx, store, needs_full_bootstrap).await?;
    migrate_kubelet_client_rbac(client, &ctx, store, needs_full_bootstrap).await?;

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
        stale_port_slices: port_slices_pending.load(Ordering::Acquire),
    })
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

#[cfg(test)]
mod kubernetes_slice_tests {
    use super::*;

    /// Upgrades never rewrite a built-in StorageClass: an existing
    /// `local-path` (an operator's `allowVolumeExpansion: false`, or one
    /// created before expansion was the default) is kept as is on every boot;
    /// only a missing class is created, with the current defaults.
    #[tokio::test]
    async fn local_csi_bootstrap_never_rewrites_an_existing_class() {
        use rk_api_storage::StorageClass;
        let client =
            rk_client_api::mock::MockClient::with_format(rk_client_api::ContentFormat::Json);
        let ctx = RequestContext::default();
        let [mut lp, _] = crate::csi_provisioner::default_storage_classes();
        lp.allow_volume_expansion = Some(false);
        client
            .create_typed(&ctx, &Kube::new(lp), &CreateOptions::default())
            .await
            .expect("seed operator class");
        for _boot in 0..2 {
            create_local_csi_objects(&client, &ctx)
                .await
                .expect("bootstrap");
        }
        let get = |name: &'static str| {
            let (client, ctx) = (&client, &ctx);
            async move {
                client
                    .get_typed::<Kube<StorageClass>>(
                        ctx,
                        NamespaceScope::Cluster,
                        name,
                        &GetOptions::default(),
                    )
                    .await
                    .expect("class")
                    .0
            }
        };
        assert_eq!(get("local-path").await.allow_volume_expansion, Some(false));
        assert_eq!(get("local-csi").await.allow_volume_expansion, Some(true));
    }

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
    fn the_vxlan_vteps_annotation_is_set_replaced_and_removed_keeping_others() {
        use crate::pod_overlay::ANNOTATION_VXLAN_VTEPS as KEY;
        let mut ep = kubernetes_endpoints(Some(std::net::Ipv4Addr::new(192, 0, 2, 10)), 6443).0;
        assert!(!reconcile_vxlan_vteps(&mut ep, ""));
        assert!(reconcile_vxlan_vteps(&mut ep, "192.0.2.10=1:8472"));
        assert!(!reconcile_vxlan_vteps(&mut ep, "192.0.2.10=1:8472"));
        let a = ep.metadata.annotations.get_or_insert_with(BTreeMap::new);
        a.insert("team".to_owned(), "infra".to_owned());
        assert!(reconcile_vxlan_vteps(&mut ep, "192.0.2.10=2:8472"));
        let get = |ep: &Endpoints, k: &str| {
            ep.metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get(k))
                .cloned()
        };
        assert_eq!(get(&ep, KEY).as_deref(), Some("192.0.2.10=2:8472"));
        assert!(reconcile_vxlan_vteps(&mut ep, ""));
        assert_eq!(get(&ep, KEY), None);
        assert_eq!(get(&ep, "team").as_deref(), Some("infra"));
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
    async fn takeover_reconcile_repoints_the_service_but_keeps_the_backend_set() {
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

        // Voter 2 takes over the Lease after voter 1 died (bootstrap marker
        // complete): its term re-points the Service at its listener port;
        // the backends belong to the apiserver lease reconcilers
        // (`crate::apiserver_leases`), so the term leaves them alone.
        let mut v2 = v1.clone();
        v2.bind_addr = "192.0.2.12:7443".parse().unwrap();
        Box::pin(reconcile_kubernetes_service(&client, &v2, 7443))
            .await
            .unwrap();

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
            vec!["192.0.2.11"]
        );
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

#[cfg(test)]
mod reconcile_cover_tests {
    use super::*;

    fn r(verbs: &[&str], groups: &[&str], resources: &[&str], names: &[&str]) -> PolicyRule {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        PolicyRule {
            verbs: Some(s(verbs)),
            api_groups: s(groups),
            resources: s(resources),
            resource_names: s(names),
            non_resource_urls: Vec::new(),
        }
    }

    fn url(verbs: &[&str], urls: &[&str]) -> PolicyRule {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        PolicyRule {
            verbs: Some(s(verbs)),
            api_groups: Vec::new(),
            resources: Vec::new(),
            resource_names: Vec::new(),
            non_resource_urls: s(urls),
        }
    }

    /// Upstream `rbacvalidation.Covers`: a desired rule is only skipped when
    /// every atomic request it grants is already granted.
    #[test]
    fn covers_matches_upstream_atomic_semantics() {
        let have = vec![
            r(&["get", "list"], &[""], &["pods"], &[]),
            r(&["*"], &["apps"], &["*/scale"], &[]),
            r(&["update"], &[""], &["configmaps"], &["leader"]),
            url(&["get"], &["/healthz/*"]),
        ];
        assert!(policy_rule_covered(
            &have,
            &r(&["get"], &[""], &["pods"], &[])
        ));
        assert!(policy_rule_covered(
            &have,
            &r(&["list"], &[""], &["pods"], &["a"])
        ));
        assert!(policy_rule_covered(
            &have,
            &r(&["patch"], &["apps"], &["deployments/scale"], &[])
        ));
        assert!(policy_rule_covered(
            &have,
            &r(&["update"], &[""], &["configmaps"], &["leader"])
        ));
        assert!(policy_rule_covered(
            &have,
            &url(&["get"], &["/healthz/ready"])
        ));
        // Any atomic tuple not granted makes the rule uncovered.
        assert!(!policy_rule_covered(
            &have,
            &r(&["get", "watch"], &[""], &["pods"], &[])
        ));
        assert!(!policy_rule_covered(
            &have,
            &r(&["get"], &["", "apps"], &["pods"], &[])
        ));
        assert!(!policy_rule_covered(
            &have,
            &r(&["patch"], &["apps"], &["deployments"], &[])
        ));
        // A resourceNames-restricted grant never covers an unrestricted rule.
        assert!(!policy_rule_covered(
            &have,
            &r(&["update"], &[""], &["configmaps"], &[])
        ));
        assert!(!policy_rule_covered(
            &have,
            &r(&["update"], &[""], &["configmaps"], &["leader", "other"])
        ));
        assert!(!policy_rule_covered(&have, &url(&["get"], &["/livez"])));
        assert!(!policy_rule_covered(
            &have,
            &url(&["post"], &["/healthz/x"])
        ));
    }

    #[test]
    fn autoupdate_opt_out_is_only_the_literal_false() {
        let with = |v: &str| ObjectMeta {
            annotations: Some(std::collections::BTreeMap::from([(
                rbac_bootstrap::AUTOUPDATE_ANNOTATION.to_owned(),
                v.to_owned(),
            )])),
            ..ObjectMeta::default()
        };
        assert!(autoupdate_disabled(&with("false")));
        assert!(!autoupdate_disabled(&with("true")));
        assert!(!autoupdate_disabled(&with("False")));
        assert!(!autoupdate_disabled(&ObjectMeta::default()));
    }
}
