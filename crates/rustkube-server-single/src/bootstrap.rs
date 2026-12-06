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

use bytes::Bytes;
use rk_api_core::{Namespace, Service, ServiceAccount, ServicePort, ServiceSpec};
use rk_api_discovery::{Endpoint, EndpointConditions, EndpointPort, EndpointSlice};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, PolicyRule, Role, RoleBinding, Subject};
use rk_apiserver::{CreatePreconditions, with_create_preconditions};
use rk_authz::{RbacObjectCache, SnapshotStore, bootstrap as rbac_bootstrap};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionKind, GroupVersionResource, ListOptions, NODE_USER_PREFIX, NamespaceScope,
    Preconditions, RequestContext, ResourceObject, RkClient, UpdateOptions,
};
use rk_raft_store::RaftStore;
use rk_store_api::{ExpectRev, KvStore as _, Revision};
use tokio::task::JoinSet;

use crate::authz::{
    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP, BINDING_NODE_AUTOAPPROVE_ROTATION, BootstrapPlan,
    MARKER_IN_PROGRESS, MARKER_V3_COMPLETE, MIGRATION_V3_CONTROLLER_MANAGER,
    MIGRATION_V4_CONTROLLER_MANAGER, MIGRATION_V5_CONTROLLER_MANAGER,
    MIGRATION_V6_CONTROLLER_MANAGER, MIGRATION_V7_CONTROLLER_MANAGER, PREFIX_CLUSTERROLEBINDINGS,
    PREFIX_CLUSTERROLES, ROLE_BOOTSTRAP, ROLE_CONTROLLER_MANAGER, ROLE_CONTROLLER_MANAGER_REST,
    ROLE_NODE_CONTROLLER, ROLE_RBAC_SYNCER, ROLE_SA_CONTROLLER, bootstrap_cluster_role_bindings,
    bootstrap_cluster_roles, bootstrap_identity, controller_manager_cluster_role,
    controller_manager_cluster_role_binding, controller_manager_cluster_role_r1,
    controller_manager_cluster_role_r6, controller_manager_cluster_role_r7,
    controller_manager_rest_cluster_role, controller_manager_rest_cluster_role_binding,
    controller_manager_rest_cluster_role_r1, expected_csr_autoapprove_target_role,
    narrow_r1_service_account_rules, node_autoapprove_bootstrap_cluster_role_binding,
    node_autoapprove_rotation_cluster_role_binding, rbac_syncer_identity,
    read_rbac_migration_marker, strip_node_scoped_resources, write_bootstrap_marker,
    write_rbac_migration_marker,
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
    EndpointSliceObj,
    EndpointSlice,
    "discovery.k8s.io",
    "v1",
    "endpointslices",
    "EndpointSlice",
    true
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
#[must_use]
pub(crate) fn default_service_account(namespace: &str, automount: bool) -> ServiceAccountObj {
    ServiceAccountObj(ServiceAccount {
        type_meta: ServiceAccount::type_meta(),
        metadata: ObjectMeta {
            name: "default".to_owned(),
            namespace: namespace.to_owned(),
            ..ObjectMeta::default()
        },
        automount_service_account_token: Some(automount),
        ..ServiceAccount::default()
    })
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

fn kubernetes_endpoint_slice(
    endpoint_ip: std::net::Ipv4Addr,
    apiserver_port: u16,
) -> EndpointSliceObj {
    let mut labels = BTreeMap::new();
    labels.insert(LABEL_SERVICE_NAME.to_owned(), "kubernetes".to_owned());
    labels.insert(
        LABEL_MANAGED_BY.to_owned(),
        KUBERNETES_SLICE_MANAGER.to_owned(),
    );
    let ip = endpoint_ip.to_string();
    EndpointSliceObj(EndpointSlice {
        type_meta: EndpointSlice::type_meta(),
        metadata: ObjectMeta {
            name: "kubernetes".to_owned(),
            namespace: "default".to_owned(),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        address_type: "IPv4".to_owned(),
        endpoints: Some(vec![Endpoint {
            addresses: Some(vec![ip]),
            conditions: EndpointConditions {
                ready: Some(true),
                serving: Some(true),
                terminating: Some(false),
            },
            ..Endpoint::default()
        }]),
        ports: Some(vec![EndpointPort {
            name: Some("https".to_owned()),
            protocol: Some("TCP".to_owned()),
            port: Some(i32::from(apiserver_port)),
            app_protocol: None,
        }]),
    })
}

/// Converges `existing` onto `desired` (endpoints, ports, address type,
/// and the two ownership labels; foreign labels are kept). Returns whether
/// anything changed.
fn reconcile_kubernetes_slice(existing: &mut EndpointSlice, desired: &EndpointSlice) -> bool {
    let mut changed = false;
    if existing.endpoints != desired.endpoints
        || existing.ports != desired.ports
        || existing.address_type != desired.address_type
    {
        existing.address_type.clone_from(&desired.address_type);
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

/// Publishes `EndpointSlice/default/kubernetes` for the apiserver listener.
///
/// Only an address the listener is actually reachable on is advertised
/// ([`ServerConfig::kubernetes_endpoint_ip`]). When there is none (a
/// loopback-only restart), a slice WE manage is deleted instead of leaving
/// pods pointed at a stale, unreachable endpoint.
async fn ensure_kubernetes_endpoint_slice<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    config: &ServerConfig,
    apiserver_port: u16,
) -> Result<(), ServerError> {
    let Some(endpoint_ip) = config.kubernetes_endpoint_ip() else {
        return delete_stale_kubernetes_endpoint_slice(client, ctx).await;
    };
    let desired = kubernetes_endpoint_slice(endpoint_ip, apiserver_port);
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
        return match client
            .create_typed(ctx, &desired, &CreateOptions::default())
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is_already_exists() => Ok(()),
            Err(e) => Err(err_bootstrap(format!(
                "create default/kubernetes EndpointSlice: {e}"
            ))),
        };
    };
    if reconcile_kubernetes_slice(&mut existing.0, &desired.0) {
        client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
            .map_err(|e| err_bootstrap(format!("update default/kubernetes EndpointSlice: {e}")))?;
    }
    Ok(())
}

/// Deletes the server-managed `default/kubernetes` EndpointSlice when the
/// apiserver is not reachable from pods. The delete carries the observed
/// `uid` **and** `resourceVersion` as preconditions, so a slice recreated or
/// re-labelled (e.g. adopted by an administrator) after the read is never
/// deleted; a 409 Conflict re-reads and re-decides.
async fn delete_stale_kubernetes_endpoint_slice<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError> {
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
            Ok(es) => es,
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "get default/kubernetes EndpointSlice: {e}"
                )));
            }
        };
        if existing.0.metadata.label(LABEL_MANAGED_BY) != Some(KUBERNETES_SLICE_MANAGER) {
            return Ok(());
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
            Ok(_) => return Ok(()),
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) if e.is_conflict() => {}
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "delete stale default/kubernetes EndpointSlice: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(
        "delete stale default/kubernetes EndpointSlice: it kept changing (409 Conflict)",
    ))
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

/// One-time, idempotent controller-manager RBAC migrations (`v4`, then `v5` ->
/// `v6`: [`MIGRATION_V6_CONTROLLER_MANAGER`], then `v7`:
/// [`MIGRATION_V7_CONTROLLER_MANAGER`]).
///
/// A cluster first bootstrapped by an older server (marker `"v2-complete"`)
/// never ran the full Waves 2-3 again. Unless
/// [`MIGRATION_V6_CONTROLLER_MANAGER`] (or `v7`) is already recorded:
///
/// * **no migration marker** (pre-`12500f7` store) — runs the v4 core grant +
///   v6 rest/CSR migration;
/// * **older marker before `v4`** (e.g.
///   [`crate::authz::MIGRATION_V3_CONTROLLER_MANAGER`]) — upgrades an exact R1
///   core role in place without recreating deleted core objects, then runs the
///   v6 rest/CSR migration;
/// * **`v4` marker** (or an interrupted R1 migration that wrote the R1 rest
///   role before recording `v5`) — durably proven to predate `v5` and the CSR
///   auto-approval grants: creates or upgrades an exact stock R1
///   [`ROLE_CONTROLLER_MANAGER_REST`] role in place (`resourceVersion`-guarded)
///   and creates its binding if absent (refusing conflicting admin-customized
///   objects), then creates each missing CSR auto-approval binding ONLY after
///   atomically verifying (`mod_rev`-fenced) its referenced `ClusterRole` still
///   carries its exact stock rules with no `aggregationRule`;
/// * **`v5` marker** (R1 / R1-fixes / R2 -> R3+ upgrade) — never recreates an
///   admin-deleted [`ROLE_CONTROLLER_MANAGER_REST`] role or binding and never
///   overwrites an admin-customized role; upgrades ONLY an exact untouched R1
///   rest role in place (`resourceVersion`-guarded) to add `endpoints` and
///   `replicationcontrollers/status`, and **never** recreates absent CSR
///   auto-approval bindings (because `v5` was shared by both pre-CSR R1 and
///   post-CSR R1-fixes/R2, so without durable pre-grant history both absences
///   must be preserved as operator revocations).
///
/// THEN — and directly on a **`v6` marker** (`rk-controllers-rest` R3a..R7
/// stores) — the `v7` step ([`migrate_v7_controller_manager_role`]) upgrades
/// ONLY an exact stock `v6`-era or R7 `ClusterRole/system:rk-controller-manager`
/// in place (`resourceVersion`-guarded) to the current rules (GC-only RBAC
/// `patch`, GC monitor permissions on every served deletable kind), never
/// recreating an admin-deleted role and never touching a customized one, and
/// [`MIGRATION_V7_CONTROLLER_MANAGER`] is committed. Once committed, nothing
/// is ever recreated or rewritten, so an admin who later deletes or narrows
/// the objects keeps that decision across every restart.
///
/// Only the exact known markers (`None`, `v3`, `v4`, `v5`, `v6`, `v7`) are
/// dispatched; any **unrecognized** marker value (e.g. one written by a newer
/// server) is preserved untouched: no grant is created or recreated and the
/// marker is never downgraded or overwritten.
///
/// # Errors
/// [`ServerError`] on API or storage failure, or a conflicting pre-v5 rest
/// role/binding.
pub(crate) async fn migrate_controller_manager_rbac<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    created_by_full_bootstrap: bool,
) -> Result<(), ServerError> {
    let marker = read_rbac_migration_marker(store).await?;
    let state = RbacMigrationMarker::classify(marker.as_deref());
    match state {
        RbacMigrationMarker::V7 => return Ok(()),
        RbacMigrationMarker::Unrecognized => {
            // A newer (or foreign) server recorded a marker this binary does
            // not know: never treat it as pre-v5, never recreate grants and
            // never downgrade/overwrite it.
            log_migration_warning(&format!(
                "RBAC migration: unrecognized controller-manager migration marker {:?}; \
                 leaving RBAC objects and the marker untouched",
                String::from_utf8_lossy(marker.as_deref().unwrap_or_default())
            ));
            return Ok(());
        }
        RbacMigrationMarker::Never
        | RbacMigrationMarker::V3
        | RbacMigrationMarker::V4
        | RbacMigrationMarker::V5
        | RbacMigrationMarker::V6 => {}
    }
    if !created_by_full_bootstrap && state != RbacMigrationMarker::V6 {
        let already_v5 = state == RbacMigrationMarker::V5;
        let already_v4_or_v5 = already_v5 || state == RbacMigrationMarker::V4;
        if !already_v4_or_v5 {
            // Only a store that never recorded any migration was never granted.
            let granted_before = state != RbacMigrationMarker::Never;
            migrate_controller_manager_role(client, ctx, !granted_before).await?;
            if !granted_before {
                let binding = controller_manager_cluster_role_binding();
                let label = format!("ClusterRoleBinding/{}", binding.metadata.name);
                create_if_absent(client, ctx, &ClusterRoleBindingObj(binding), &label).await?;
            }
        }
        // `v6`: migrate `rk-controllers-rest` grants (including R1 -> R2
        // stores that already recorded `v5` and interrupted pre-v5 migrations)
        // and, ONLY on durably pre-v5 stores, the revocable CSR auto-approval
        // bindings.
        migrate_v6_rest_rbac(client, store, ctx, already_v5).await?;
    }
    if !created_by_full_bootstrap {
        // `v7`: the exact stock `v6`-era / R7 controller-manager role gains
        // the GC-only RBAC `patch` and the new GC monitor permissions.
        migrate_v7_controller_manager_role(client, ctx).await?;
    }
    write_rbac_migration_marker(store, MIGRATION_V7_CONTROLLER_MANAGER).await
}

/// `v7` migration of `ClusterRole/system:rk-controller-manager`: upgrades
/// ONLY an **exact** stock role of a `v6`-era release
/// ([`controller_manager_cluster_role_r6`]: `rk-controllers-rest` R3a..R6)
/// or of R7 ([`controller_manager_cluster_role_r7`]) — rules equal exactly,
/// no `aggregationRule` — in place (`resourceVersion`-guarded) to the current
/// [`controller_manager_cluster_role`]. An absent role (an administrator's
/// deletion), an `aggregationRule` or any other rule set (an
/// administrator's revocation or customization) is preserved untouched.
async fn migrate_v7_controller_manager_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError> {
    let desired = controller_manager_cluster_role();
    let stock_priors = [
        controller_manager_cluster_role_r6(),
        controller_manager_cluster_role_r7(),
    ];
    let name = desired.metadata.name.clone();
    for _ in 0..RBAC_REFRESH_MAX_RETRIES {
        let mut existing = match client
            .get_typed::<ClusterRoleObj>(
                ctx,
                NamespaceScope::Cluster,
                &name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(cr) => cr,
            // Deleted by an administrator: never recreated.
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) => return Err(err_bootstrap(format!("get ClusterRole/{name}: {e}"))),
        };
        if existing.0.aggregation_rule.is_some()
            || existing.0.rules == desired.rules
            || !stock_priors.iter().any(|p| p.rules == existing.0.rules)
        {
            // Customized / revoked by an administrator, or already current.
            return Ok(());
        }
        if existing.0.metadata.resource_version.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRole/{name} has no resourceVersion to guard the v7 migration"
            )));
        }
        // The observed `resourceVersion` stays in `metadata`: a
        // compare-and-swap against exactly the stock role just inspected.
        existing.0.rules.clone_from(&desired.rules);
        match client
            .update_typed(ctx, &existing, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "migrate (v7) ClusterRole/{name}: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "v7 RBAC migration for ClusterRole/{name} kept encountering concurrent modifications"
    )))
}

/// The durable controller-manager RBAC migration markers this server knows.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RbacMigrationMarker {
    /// No marker: never migrated (pre-`12500f7` store).
    Never,
    /// [`crate::authz::MIGRATION_V3_CONTROLLER_MANAGER`].
    V3,
    /// [`MIGRATION_V4_CONTROLLER_MANAGER`].
    V4,
    /// [`MIGRATION_V5_CONTROLLER_MANAGER`].
    V5,
    /// [`MIGRATION_V6_CONTROLLER_MANAGER`].
    V6,
    /// [`MIGRATION_V7_CONTROLLER_MANAGER`] (current).
    V7,
    /// Any other value (e.g. written by a newer server): preserved untouched.
    Unrecognized,
}

impl RbacMigrationMarker {
    fn classify(marker: Option<&[u8]>) -> Self {
        match marker {
            None => Self::Never,
            Some(MIGRATION_V3_CONTROLLER_MANAGER) => Self::V3,
            Some(MIGRATION_V4_CONTROLLER_MANAGER) => Self::V4,
            Some(MIGRATION_V5_CONTROLLER_MANAGER) => Self::V5,
            Some(MIGRATION_V6_CONTROLLER_MANAGER) => Self::V6,
            Some(MIGRATION_V7_CONTROLLER_MANAGER) => Self::V7,
            Some(_) => Self::Unrecognized,
        }
    }
}

fn log_migration_warning(msg: &str) {
    let mut stderr = std::io::stderr().lock();
    let _ignored = writeln!(stderr, "warning: {msg}");
}

fn is_csr_autoapprove_binding(name: &str) -> bool {
    matches!(
        name,
        BINDING_NODE_AUTOAPPROVE_ROTATION | BINDING_NODE_AUTOAPPROVE_BOOTSTRAP
    )
}

/// Migrates `system:rk-controller-manager:controllers-rest` and (for durably
/// pre-`v5` stores only) the revocable CSR auto-approval bindings under `v6`.
///
/// When `already_v5` is `true` (a store that already completed `v5` under R1,
/// R1-fixes, or R2):
/// * an absent `ROLE_CONTROLLER_MANAGER_REST` role or binding is an
///   administrator's deletion and is **never** recreated;
/// * a customized `ROLE_CONTROLLER_MANAGER_REST` role (or one with an
///   `aggregationRule`) is preserved untouched;
/// * an **exact** untouched R1 role is upgraded in place (`resourceVersion`-
///   guarded) to include R2's `endpoints` + `replicationcontrollers/status`
///   grants;
/// * CSR auto-approval bindings are **never** created or recreated: `v5` was
///   written by both pre-CSR R1 (`f28ebc48`) and post-CSR R1-fixes (`64ed21a6`)
///   / R2 (`38d0881d`), so without durable pre-grant history an operator's
///   revocation of one or both bindings must be strictly preserved.
///
/// When `already_v5` is `false` (durably pre-`v5` store: marker is `None`,
/// `v3`, or `v4`, including an interrupted R1 migration):
/// * an absent role or binding is created;
/// * an **exact** untouched R1 role (from an interrupted R1 migration) is
///   upgraded in place (`resourceVersion`-guarded) before creating any missing
///   binding;
/// * an already-upgraded exact R2 role (from an interrupted `v6` migration
///   before `MIGRATION_V6_CONTROLLER_MANAGER` committed) is kept while any
///   missing rest binding or CSR auto-approval binding is installed;
/// * any other existing role rules, `aggregationRule`, or binding
///   `roleRef`/`subjects` is an administrator's conflict and fails closed
///   without touching any object or recording the marker;
/// * both CSR auto-approval bindings are installed via
///   [`ensure_verified_csr_autoapprove_binding`] BEFORE `v6` is recorded, so
///   interruption after the role write or after creating only one binding
///   always resumes cleanly on restart.
///
/// Whenever the `controllers-rest` or a CSR auto-approval
/// `ClusterRoleBinding` is created, it goes through the authenticated,
/// audited bootstrap API ([`create_role_fenced_binding`]: RBAC `bind` check,
/// admission, validation, `system:rk-bootstrap` audit record) with the store
/// transaction atomically fenced on the referenced `ClusterRole`'s exact
/// verified `mod_rev` (exact stock `rules`, absent `aggregationRule`).
async fn migrate_v6_rest_rbac<C: RkClient>(
    client: &C,
    store: &RaftStore,
    ctx: &RequestContext,
    already_v5: bool,
) -> Result<(), ServerError> {
    if already_v5 {
        upgrade_r1_rest_role_in_place_if_stock(client, ctx).await?;
        return Ok(());
    }

    migrate_pre_v5_rest_role_and_binding(client, ctx, store).await?;
    for desired in [
        node_autoapprove_rotation_cluster_role_binding(),
        node_autoapprove_bootstrap_cluster_role_binding(),
    ] {
        ensure_verified_csr_autoapprove_binding(client, ctx, store, &desired).await?;
    }
    Ok(())
}

/// R1 (`v5`) -> R2 (`v6`) upgrade of `ROLE_CONTROLLER_MANAGER_REST`: never
/// recreates an admin-deleted role/binding and never overwrites a customized
/// role; upgrades ONLY an exact untouched R1 role in place (`resourceVersion`-
/// guarded).
async fn upgrade_r1_rest_role_in_place_if_stock<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
) -> Result<(), ServerError> {
    let desired_role = controller_manager_rest_cluster_role();
    let r1_role = controller_manager_rest_cluster_role_r1();
    let role_name = desired_role.metadata.name.clone();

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
        let Some(mut cr) = existing_role else {
            // Admin deleted the rest role after v5: preserve deletion.
            return Ok(());
        };
        if cr.0.rules != r1_role.rules || cr.0.aggregation_rule.is_some() {
            // Already upgraded to R2 or customized by an admin: leave untouched.
            return Ok(());
        }
        if cr.0.metadata.resource_version.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRole/{role_name} has no resourceVersion to guard the R1->R2 migration"
            )));
        }
        cr.0.rules.clone_from(&desired_role.rules);
        match client
            .update_typed(ctx, &cr, &UpdateOptions::default())
            .await
        {
            Ok(_) => return Ok(()),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(e) => {
                return Err(err_bootstrap(format!(
                    "migrate R1 ClusterRole/{role_name}: {e}"
                )));
            }
        }
    }
    Err(err_bootstrap(format!(
        "v6 RBAC migration for {role_name} kept encountering concurrent modifications"
    )))
}

/// Pre-v5 (or interrupted R1) migration of `ROLE_CONTROLLER_MANAGER_REST` and
/// its binding: creates missing objects, upgrades an exact stock R1 role left
/// behind by an interrupted R1 migration (`resourceVersion`-guarded), and fails
/// closed on conflicting admin-customized roles or bindings.
///
/// A missing binding is created ONLY through [`create_role_fenced_binding`]:
/// the authenticated, audited bootstrap create whose store transaction is
/// atomically fenced on the exact storage `mod_rev` at which the role was
/// verified to carry the stock R2 rules (no `aggregationRule`). A concurrent
/// admin customization between the check and the binding create aborts the
/// create (`409`), and the re-read then fails closed on the customized role.
async fn migrate_pre_v5_rest_role_and_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
) -> Result<(), ServerError> {
    migrate_pre_v5_rest_role_and_binding_with_hook(client, ctx, store, || async {}).await
}

#[allow(clippy::too_many_lines)]
async fn migrate_pre_v5_rest_role_and_binding_with_hook<C, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    mut before_binding_create: F,
) -> Result<(), ServerError>
where
    C: RkClient,
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = ()>,
{
    let desired_role = controller_manager_rest_cluster_role();
    let r1_role = controller_manager_rest_cluster_role_r1();
    let desired_binding = controller_manager_rest_cluster_role_binding();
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
                    "v6 RBAC migration conflict: existing ClusterRoleBinding/{binding_name} has \
                     custom roleRef or subjects; leaving ClusterRole/{role_name} and \
                     ClusterRoleBinding/{binding_name} untouched"
                )));
            }
        }

        match existing_role {
            Some(cr) if cr.0.rules == desired_role.rules && cr.0.aggregation_rule.is_none() => {}
            Some(mut cr) if cr.0.rules == r1_role.rules && cr.0.aggregation_rule.is_none() => {
                if cr.0.metadata.resource_version.is_empty() {
                    return Err(err_bootstrap(format!(
                        "ClusterRole/{role_name} has no resourceVersion to guard the R1->R2 migration"
                    )));
                }
                cr.0.rules.clone_from(&desired_role.rules);
                // Success, conflict or deletion: re-read. The binding is
                // only ever created against a role verified (and fenced) at
                // its exact storage revision.
                if let Err(e) = client
                    .update_typed(ctx, &cr, &UpdateOptions::default())
                    .await
                {
                    if !(e.is_conflict() || e.is_not_found()) {
                        return Err(err_bootstrap(format!(
                            "migrate R1 ClusterRole/{role_name}: {e}"
                        )));
                    }
                }
                continue;
            }
            Some(_) => {
                return Err(err_bootstrap(format!(
                    "v6 RBAC migration conflict: existing ClusterRole/{role_name} has custom \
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

        // Capture the exact storage revision of the verified stock R2 role;
        // the binding create is atomically fenced on it.
        let role_rev =
            match verify_cluster_role_in_storage(store, &role_name, desired_role.rules.as_ref())
                .await?
            {
                FenceTarget::Verified(rev) => rev,
                // Changed since the API read: re-read and re-classify.
                FenceTarget::Absent | FenceTarget::Custom => continue,
            };
        before_binding_create().await;
        if create_role_fenced_binding(client, ctx, &desired_binding, role_rev).await? {
            return Ok(());
        }
    }
    Err(err_bootstrap(format!(
        "v6 RBAC migration for {role_name} kept encountering concurrent modifications"
    )))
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
async fn verify_cluster_role_in_storage(
    store: &RaftStore,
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

/// Ensures a CSR auto-approval `ClusterRoleBinding` exists ONLY when its
/// referenced target `ClusterRole` still carries its exact stock rules with no
/// `aggregationRule` at the exact storage revision where the binding commits.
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
async fn ensure_verified_csr_autoapprove_binding<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    desired: &ClusterRoleBinding,
) -> Result<(), ServerError> {
    ensure_verified_csr_autoapprove_binding_with_hook(client, ctx, store, desired, || async {})
        .await
}

async fn ensure_verified_csr_autoapprove_binding_with_hook<C, F, Fut>(
    client: &C,
    ctx: &RequestContext,
    store: &RaftStore,
    desired: &ClusterRoleBinding,
    mut before_commit: F,
) -> Result<(), ServerError>
where
    C: RkClient,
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
        "v6 RBAC migration for ClusterRoleBinding/{name} kept encountering concurrent modifications"
    )))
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
/// `ClusterRole/system:rk-controller-manager` (see
/// [`migrate_controller_manager_rbac`]).
///
/// # Errors
/// [`ServerError`] on API failure or a role that kept changing under us.
pub(crate) async fn migrate_controller_manager_role<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    create_if_absent: bool,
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
        if existing.0.rules != r1.rules || existing.0.aggregation_rule.is_some() {
            return Ok(RoleMigration::PreservedCustom);
        }
        if existing.0.metadata.resource_version.is_empty() {
            return Err(err_bootstrap(format!(
                "ClusterRole/{name} has no resourceVersion to guard the R1 migration"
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
            Ok(_) => return Ok(RoleMigration::UpgradedFromR1),
            Err(e) if e.is_conflict() || e.is_not_found() => {}
            Err(e) => {
                return Err(err_bootstrap(format!("migrate R1 ClusterRole/{name}: {e}")));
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
            | ROLE_CONTROLLER_MANAGER_REST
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
    let ctx = RequestContext::new(bootstrap_identity());
    let needs_full_bootstrap = plan == BootstrapPlan::Full;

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
        wave2.spawn(async move {
            ensure_kubernetes_service(&c, &ctx, &cfg, apiserver_port).await?;
            ensure_kubernetes_endpoint_slice(&c, &ctx, &cfg, apiserver_port).await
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
        if crb.metadata.name == "system:node" {
            let c = client.clone();
            let ctx = ctx.clone();
            wave3.spawn(async move {
                reconcile_system_node_binding(&c, &ctx, crb, needs_full_bootstrap).await
            });
        } else if needs_full_bootstrap {
            if is_csr_autoapprove_binding(&crb.metadata.name) {
                let c = client.clone();
                let ctx = ctx.clone();
                let store = store.clone();
                wave3.spawn(async move {
                    ensure_verified_csr_autoapprove_binding(&c, &ctx, &store, &crb).await
                });
            } else {
                let c = client.clone();
                let ctx = ctx.clone();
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

    // Wave 5: one-time RBAC migrations for clusters bootstrapped before the
    // in-process controller manager existed.
    migrate_controller_manager_rbac(client, &ctx, store, needs_full_bootstrap).await?;

    Ok(())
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

#[cfg(test)]
mod kubernetes_slice_tests {
    use super::*;

    #[test]
    fn reconcile_restores_ownership_labels_and_keeps_foreign_ones() {
        let desired = kubernetes_endpoint_slice(std::net::Ipv4Addr::new(192, 0, 2, 10), 6443).0;
        let mut existing = desired.clone();
        assert!(!reconcile_kubernetes_slice(&mut existing, &desired));
        let labels = existing.metadata.labels.get_or_insert_with(BTreeMap::new);
        labels.remove(LABEL_SERVICE_NAME);
        labels.insert(LABEL_MANAGED_BY.to_owned(), "someone-else".to_owned());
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
        existing.metadata.labels = None;
        assert!(reconcile_kubernetes_slice(&mut existing, &desired));
        assert_eq!(existing.metadata.labels, desired.metadata.labels);
        let moved = kubernetes_endpoint_slice(std::net::Ipv4Addr::new(192, 0, 2, 11), 6443).0;
        assert!(reconcile_kubernetes_slice(&mut existing, &moved));
        assert_eq!(existing.endpoints, moved.endpoints);
    }
}

#[cfg(test)]
mod r4_csr_bootstrap_tests {
    use super::*;
    use crate::authz::{KEY_BOOTSTRAP_MARKER, KEY_RBAC_MIGRATION_MARKER};
    use crate::config::StorageMode;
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

    /// Astra R3 P1-1: Upgrading an R2 (`38d0881d`) store (marker `v5`, R2
    /// `controllers-rest` role, stock CSR target roles) where an operator
    /// revoked `system:rk-node-autoapprove-bootstrap` (or both CSR bindings)
    /// MUST NEVER recreate the revoked binding(s). Likewise an R1-fixes
    /// (`64ed21a6`) store (marker `v5`, R1 rest role, `rotation` still present
    /// after revoking `bootstrap`) upgrades the rest role without restoring
    /// `bootstrap`.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r4_p1_1_r2_v5_store_revoked_csr_autoapprove_binding_not_restored() {
        let ctx = RequestContext::new(Identity::apiserver());

        // Case 1 (Astra's exact R2 revocation scenario): R2 store (v5 marker,
        // R2 controllers-rest role, stock target roles) where operator deleted
        // `system:rk-node-autoapprove-bootstrap`.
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
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            h.store()
                .txn(TxnRequest::put(
                    KEY_RBAC_MIGRATION_MARKER,
                    MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
                ))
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
                        BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                        &GetOptions::default(),
                    )
                    .await
                    .is_err(),
                "revoked bootstrap CSR auto-approval binding on R2 v5 store must NOT be restored"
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
                "unrevoked rotation CSR auto-approval binding must remain intact"
            );
            assert_eq!(
                stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
            );
            h.shutdown().await.unwrap();
        }

        // Case 2: R2 store (v5 marker, R2 rest role) where operator revoked
        // BOTH CSR auto-approval bindings -> NEITHER may be restored.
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
            h.store()
                .txn(TxnRequest::put(
                    KEY_RBAC_MIGRATION_MARKER,
                    MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
                ))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            for b in [
                BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                BINDING_NODE_AUTOAPPROVE_ROTATION,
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
                        .is_err(),
                    "revoked CSR binding {b} on R2 v5 store must NOT be restored"
                );
            }
            assert_eq!(
                stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
            );
            h.shutdown().await.unwrap();
        }

        // Case 3: R1-fixes (`64ed21a6`) store (v5 marker, R1 rest role,
        // `rotation` present while `bootstrap` was revoked) -> rest role
        // upgrades to R2, `bootstrap` stays revoked.
        {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            let mut role = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            role.0.rules = controller_manager_rest_cluster_role_r1().rules;
            remote
                .update_typed(&ctx, &role, &UpdateOptions::default())
                .await
                .unwrap();
            remote
                .delete_typed::<ClusterRoleBindingObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    BINDING_NODE_AUTOAPPROVE_BOOTSTRAP,
                    &DeleteOptions::default(),
                )
                .await
                .unwrap();
            h.store()
                .txn(TxnRequest::put(
                    KEY_RBAC_MIGRATION_MARKER,
                    MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
                ))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            let upgraded = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                upgraded.0.rules,
                controller_manager_rest_cluster_role().rules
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
                "revoked bootstrap binding on 64ed21a6 v5 store must NOT be restored when sibling rotation binding exists"
            );
            h.shutdown().await.unwrap();
        }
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

    /// Astra R4 P1-1: Upgrading an R1-fixes (`64ed21a6`) store (marker `v5`,
    /// R1 `controllers-rest` role) where an operator revoked **BOTH** CSR
    /// auto-approval bindings MUST upgrade the rest role to R2 while strictly
    /// preserving BOTH CSR binding absences (never guessing and restoring
    /// revoked bindings when durable pre-grant history is unavailable).
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r5_p1_1_r1_fixes_v5_store_both_revoked_csr_bindings_stay_absent() {
        let ctx = RequestContext::new(Identity::apiserver());

        // Case 1: Realistic R1-fixes sequence — R1 rest role + v5 marker
        // recorded with both CSR bindings present, THEN operator revokes BOTH.
        {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

            let mut role = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            role.0.rules = controller_manager_rest_cluster_role_r1().rules;
            remote
                .update_typed(&ctx, &role, &UpdateOptions::default())
                .await
                .unwrap();
            h.store()
                .txn(TxnRequest::put(
                    KEY_RBAC_MIGRATION_MARKER,
                    MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
                ))
                .await
                .unwrap();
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
            h.shutdown().await.unwrap();

            // Upgrade boot: rest role upgrades to R2, BOTH revoked CSR bindings
            // stay absent, and v6 marker is recorded.
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            let upgraded = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                upgraded.0.rules,
                controller_manager_rest_cluster_role().rules,
                "exact untouched R1 rest role on v5 store must still upgrade to R2"
            );
            for b in [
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
                        .is_err(),
                    "revoked CSR binding {b} on R1-fixes v5 store must stay absent after upgrade"
                );
            }
            assert_eq!(
                stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
            );
            h.shutdown().await.unwrap();
        }

        // Case 2: v5 marker written with R1 rest role and neither CSR binding
        // present (no durable pre-grant history) -> BOTH absences preserved.
        {
            let dir = TempDir::new().unwrap();
            let durable = || {
                let mut cfg = ServerConfig::for_tests(dir.path());
                cfg.storage = StorageMode::Durable;
                cfg
            };
            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();

            let mut role = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            role.0.rules = controller_manager_rest_cluster_role_r1().rules;
            remote
                .update_typed(&ctx, &role, &UpdateOptions::default())
                .await
                .unwrap();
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
                    MIGRATION_V5_CONTROLLER_MANAGER.to_vec(),
                ))
                .await
                .unwrap();
            h.shutdown().await.unwrap();

            let h = SingleNodeServer::start(durable()).await.unwrap();
            let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
            let upgraded = remote
                .get_typed::<ClusterRoleObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    ROLE_CONTROLLER_MANAGER_REST,
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(
                upgraded.0.rules,
                controller_manager_rest_cluster_role().rules
            );
            for b in [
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
                        .is_err(),
                    "v5 store without durable pre-grant history must preserve absent CSR binding {b}"
                );
            }
            assert_eq!(
                stored_marker(h.store(), KEY_RBAC_MIGRATION_MARKER).await,
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
            );
            h.shutdown().await.unwrap();
        }
    }

    /// Astra R4 P1-2: Interrupting an eligible pre-`v5` upgrade at EITHER
    /// (1) right after the first write (R2 `controllers-rest` role written,
    /// rest binding and both CSR bindings still absent, marker still `v4`) OR
    /// (2) after partial CSR binding creation (R2 role + rest binding + only
    /// one CSR binding created, sibling CSR binding absent, marker still `v4`)
    /// MUST resume on restart and install ALL missing eligible grants before
    /// recording `MIGRATION_V6_CONTROLLER_MANAGER`.
    #[allow(clippy::too_many_lines)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r5_p1_2_interrupted_eligible_upgrade_completes_all_grants_before_v6() {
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
                    MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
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
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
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
                    MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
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
                Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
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

    /// Astra R5 P1-1 / P1-2: fresh bootstrap AND pre-v5 migration create the
    /// CSR auto-approval and `controllers-rest` bindings ONLY through the
    /// authenticated, audited bootstrap API (RBAC `bind` check, admission,
    /// `system:rk-bootstrap` audit record) — never a raw `RaftStore` put.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r6_p1_1_csr_and_rest_bindings_created_through_audited_bootstrap_api() {
        let ctx = RequestContext::new(Identity::apiserver());
        let dir = TempDir::new().unwrap();
        let durable = || {
            let mut cfg = ServerConfig::for_tests(dir.path());
            cfg.storage = StorageMode::Durable;
            cfg
        };

        // Fresh bootstrap: EVERY bootstrap ClusterRoleBinding (including both
        // CSR auto-approval bindings) is one audited `system:rk-bootstrap`
        // create.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        let expected: std::collections::BTreeSet<String> =
            bootstrap_cluster_role_bindings(h.node_name())
                .into_iter()
                .map(|b| b.metadata.name)
                .collect();
        assert!(expected.contains(BINDING_NODE_AUTOAPPROVE_ROTATION));
        assert!(expected.contains(BINDING_NODE_AUTOAPPROVE_BOOTSTRAP));
        assert_eq!(
            bootstrap_crb_creates(h.audit()),
            expected.len(),
            "fresh bootstrap must audit one system:rk-bootstrap create per ClusterRoleBinding \
             (including both CSR auto-approval bindings)"
        );
        let remote = RemoteClient::from_kubeconfig_file(h.kubeconfig_path()).unwrap();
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
                MIGRATION_V4_CONTROLLER_MANAGER.to_vec(),
            ))
            .await
            .unwrap();
        h.shutdown().await.unwrap();

        // Pre-v5 migration: the rest binding and both CSR bindings are three
        // audited `system:rk-bootstrap` creates.
        let h = SingleNodeServer::start(durable()).await.unwrap();
        assert_eq!(
            bootstrap_crb_creates(h.audit()),
            3,
            "pre-v5 migration must audit one system:rk-bootstrap create per recreated binding"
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
            Some(MIGRATION_V7_CONTROLLER_MANAGER.to_vec())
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
            let res = Box::pin(migrate_pre_v5_rest_role_and_binding_with_hook(
                &lb,
                &ctx,
                h.store(),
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
            Box::pin(migrate_pre_v5_rest_role_and_binding_with_hook(
                &lb,
                &ctx,
                h.store(),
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
    /// NOT take the pre-v5 path: it is preserved untouched and deleted CSR
    /// auto-approval bindings are NOT recreated.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r6_p2_unrecognized_migration_marker_preserved_untouched() {
        const FUTURE_MARKER: &[u8] = b"v99-controllers-future";
        assert_eq!(
            RbacMigrationMarker::classify(Some(FUTURE_MARKER)),
            RbacMigrationMarker::Unrecognized
        );
        assert_eq!(
            RbacMigrationMarker::classify(Some(b"99".as_slice())),
            RbacMigrationMarker::Unrecognized
        );
        assert_eq!(
            RbacMigrationMarker::classify(None),
            RbacMigrationMarker::Never
        );
        assert_eq!(
            RbacMigrationMarker::classify(Some(MIGRATION_V3_CONTROLLER_MANAGER)),
            RbacMigrationMarker::V3
        );
        assert_eq!(
            RbacMigrationMarker::classify(Some(MIGRATION_V4_CONTROLLER_MANAGER)),
            RbacMigrationMarker::V4
        );
        assert_eq!(
            RbacMigrationMarker::classify(Some(MIGRATION_V5_CONTROLLER_MANAGER)),
            RbacMigrationMarker::V5
        );
        assert_eq!(
            RbacMigrationMarker::classify(Some(MIGRATION_V6_CONTROLLER_MANAGER)),
            RbacMigrationMarker::V6
        );
        assert_eq!(
            RbacMigrationMarker::classify(Some(MIGRATION_V7_CONTROLLER_MANAGER)),
            RbacMigrationMarker::V7
        );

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
