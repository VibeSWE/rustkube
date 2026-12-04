//! Idempotent cluster object bootstrap over authenticated `Loopback` using
//! least-privilege [`crate::authz::bootstrap_identity`] (`system:rk-bootstrap`,
//! NEVER `system:masters`), ensuring every write passes authz, admission,
//! validation, and audit.
//!
//! Independent creates within each dependency wave are issued concurrently so
//! `RaftStore`'s adaptive group commit batches them into a handful of WAL
//! rounds instead of ~65 sequential `fdatasync`s.

use std::collections::BTreeMap;

use rk_api_core::{ConfigMap, Namespace, Service, ServiceAccount, ServicePort, ServiceSpec};
use rk_api_meta::{IntOrString, ObjectMeta};
use rk_api_rbac::{ClusterRole, ClusterRoleBinding, Role, RoleBinding, Subject};
use rk_authz::{RbacObjectCache, SnapshotStore, bootstrap as rbac_bootstrap};
use rk_client_api::{
    ClientError, ContentFormat, CreateOptions, EncodedBody, GetOptions, GroupVersionKind,
    GroupVersionResource, ListOptions, NODE_USER_PREFIX, NamespaceScope, RequestContext,
    ResourceObject, RkClient, UpdateOptions,
};
use tokio::task::JoinSet;

use crate::authz::{
    BOOTSTRAP_MARKER_NAME, BOOTSTRAP_MARKER_NAMESPACE, BOOTSTRAP_VERSION_KEY,
    CURRENT_BOOTSTRAP_VERSION, ROLE_BOOTSTRAP, ROLE_NODE_CONTROLLER, ROLE_RBAC_SYNCER,
    ROLE_SA_CONTROLLER, bootstrap_cluster_role_bindings, bootstrap_cluster_roles,
    bootstrap_identity, rbac_syncer_identity,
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
    ConfigMapObj,
    ConfigMap,
    "",
    "v1",
    "configmaps",
    "ConfigMap",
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
    )
}

/// Creates a server-managed internal `ClusterRole` if absent, or reconciles its
/// `rules` when upgrading from an older bootstrap version (e.g. narrowing
/// `ClusterRole/system:node` from v1 to v2).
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

/// Persists the durable versioned bootstrap completion marker ConfigMap
/// (`kube-system/rustkube-single-bootstrap`) ONLY AFTER all bootstrap waves
/// have completed cleanly.
async fn write_bootstrap_marker<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    version: u32,
) -> Result<(), ServerError> {
    let version_str = version.to_string();
    let existing = match client
        .get_typed::<ConfigMapObj>(
            ctx,
            NamespaceScope::Namespaced(BOOTSTRAP_MARKER_NAMESPACE.to_owned()),
            BOOTSTRAP_MARKER_NAME,
            &GetOptions::default(),
        )
        .await
    {
        Ok(cm) => Some(cm),
        Err(e) if e.is_not_found() => None,
        Err(e) => {
            return Err(err_bootstrap(format!(
                "get ConfigMap/{BOOTSTRAP_MARKER_NAMESPACE}/{BOOTSTRAP_MARKER_NAME}: {e}"
            )));
        }
    };

    match existing {
        None => {
            let mut data = BTreeMap::new();
            data.insert(BOOTSTRAP_VERSION_KEY.to_owned(), version_str);
            let marker = ConfigMapObj(ConfigMap {
                type_meta: ConfigMap::type_meta(),
                metadata: ObjectMeta {
                    name: BOOTSTRAP_MARKER_NAME.to_owned(),
                    namespace: BOOTSTRAP_MARKER_NAMESPACE.to_owned(),
                    ..ObjectMeta::default()
                },
                data: Some(data),
                ..ConfigMap::default()
            });
            client
                .create_typed(ctx, &marker, &CreateOptions::default())
                .await
                .map_err(|e| {
                    err_bootstrap(format!(
                        "create ConfigMap/{BOOTSTRAP_MARKER_NAMESPACE}/{BOOTSTRAP_MARKER_NAME}: {e}"
                    ))
                })?;
        }
        Some(mut cm) => {
            let data = cm.0.data.get_or_insert_with(BTreeMap::new);
            if data.get(BOOTSTRAP_VERSION_KEY).map(String::as_str) != Some(version_str.as_str()) {
                data.insert(BOOTSTRAP_VERSION_KEY.to_owned(), version_str);
                client
                    .update_typed(ctx, &cm, &UpdateOptions::default())
                    .await
                    .map_err(|e| {
                        err_bootstrap(format!(
                            "update ConfigMap/{BOOTSTRAP_MARKER_NAMESPACE}/{BOOTSTRAP_MARKER_NAME}: {e}"
                        ))
                    })?;
            }
        }
    }
    Ok(())
}

/// Bootstraps namespaces, default ServiceAccounts, the `kubernetes` Service,
/// and RBAC roles/bindings over authenticated `Loopback` using least-privilege
/// `system:rk-bootstrap` (NEVER `system:masters`).
///
/// When `persisted_bootstrap_version` is `Some(v)` with
/// `v >= CURRENT_BOOTSTRAP_VERSION` (steady-state cluster restart), user-deleted
/// bootstrap RBAC roles/bindings are NOT resurrected; namespaces, default SAs,
/// the `default/kubernetes` Service (validated against config), and the active
/// `system:node:<node-name>` subject in `ClusterRoleBinding/system:node` are
/// still reconciled idempotently.
///
/// When the marker is absent (fresh start or interrupted earlier bootstrap) or
/// has version `< CURRENT_BOOTSTRAP_VERSION` (upgrade from an earlier store),
/// full idempotent bootstrap runs — creating any missing roles/bindings,
/// reconciling server-managed internal ClusterRoles (such as `system:node`),
/// and writing the durable versioned marker ConfigMap ONLY AFTER all waves
/// succeed.
///
/// # Errors
/// [`ServerError`] if any bootstrap API call or config validation fails.
pub async fn bootstrap_cluster<C>(
    client: &C,
    config: &ServerConfig,
    apiserver_port: u16,
    persisted_bootstrap_version: Option<u32>,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(bootstrap_identity());
    let needs_full_bootstrap =
        persisted_bootstrap_version.is_none_or(|v| v < CURRENT_BOOTSTRAP_VERSION);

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
        wave2.spawn(async move { ensure_kubernetes_service(&c, &ctx, &cfg, apiserver_port).await });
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

    // Wave 3: ClusterRoleBindings and RoleBindings (on steady-state restart with
    // current marker version, reconcile only `system:node` subject if the binding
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

    // Wave 4: persist the durable completion marker ONLY AFTER all bootstrap waves succeeded.
    if needs_full_bootstrap {
        write_bootstrap_marker(client, &ctx, CURRENT_BOOTSTRAP_VERSION).await?;
    }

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
