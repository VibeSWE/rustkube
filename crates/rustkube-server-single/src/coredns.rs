//! Built-in CoreDNS add-on: the stock objects the conformance tooling
//! deploys (`tools/nightly-conformance/coredns.json`, the same pinned
//! `registry.k8s.io/coredns/coredns` image as `tools/coredns-stock`),
//! created in `kube-system` when absent: by startup bootstrap on a
//! single-node server ([`at_bootstrap`]), and by the elected
//! `kube-controller-manager` Lease holder at the start of every term on an HA
//! control plane ([`per_leader_term`], [`reconcile_for_term`]), so exactly one
//! voter writes it and a voter that takes over later repairs a missing one.
//!
//! Create-if-absent only: an object a user changed is never overwritten or
//! "fixed"; like K3s, a deleted one comes back on the next start (HA: the next
//! controller-manager term). Every object carries [`ADDON_LABEL`]. The
//! `kube-dns` Service's ClusterIP is `--cluster-dns`, the Corefile's zone
//! `--cluster-domain`. Opt out with `--no-coredns` ([`ServerConfig::coredns`]).

use rk_api_apps::Deployment;
use rk_api_core::{ConfigMap, Service, ServiceAccount};
use rk_client_api::{
    ContentFormat, EncodedBody, GetOptions, NamespaceScope, RequestContext, ResourceObject,
    RkClient, UpdateOptions,
};
use rk_controller_manager::Kube;
use rk_informer::ShutdownSignal;
use serde_json::Value;
use tokio::task::JoinSet;

use crate::bootstrap::{ClusterRoleBindingObj, ClusterRoleObj, create_if_absent, drain_wave};
use crate::config::{RuntimeMode, ServerConfig};
use crate::error::{ErrorCode, ServerError, err_bootstrap};

/// The manifest, shared with the conformance harness.
const MANIFEST: &str = include_str!("../../../tools/nightly-conformance/coredns.json");
/// Label stamped on every add-on object.
pub(crate) const ADDON_LABEL: (&str, &str) = ("rustkube.io/addon", "coredns");
/// Namespaced add-on objects (`resource`, `name`) in `kube-system`; the
/// startup-only bootstrap authorizer and the HA term authorizer
/// (`authz::CorednsAddonAuthorizer`) allow creating exactly these.
pub(crate) const NAMESPACED_OBJECTS: [(&str, &str); 4] = [
    ("serviceaccounts", "coredns"),
    ("configmaps", "coredns"),
    ("deployments", "coredns"),
    ("services", "kube-dns"),
];
/// Cluster-scoped add-on RBAC objects (`resource`, `name`).
pub(crate) const CLUSTER_OBJECTS: [(&str, &str); 2] = [
    ("clusterroles", "system:coredns"),
    ("clusterrolebindings", "system:coredns"),
];
/// Backoff bounds of [`reconcile_for_term`].
const TERM_RETRY_INITIAL: std::time::Duration = std::time::Duration::from_millis(200);
const TERM_RETRY_MAX: std::time::Duration = std::time::Duration::from_secs(5);

/// `true` when the cluster wants the add-on: controllers on, no
/// `--no-coredns`, and pods can run — an in-process agent on a real runtime
/// (not `--fake-runtime`), or a control-plane-only server whose workers join
/// later (`--ha-cluster` voters, or `--disable-agent` with agent join).
#[must_use]
pub(crate) fn enabled(cfg: &ServerConfig) -> bool {
    if !cfg.coredns || !cfg.enable_controllers {
        return false;
    }
    if cfg.disable_agent {
        cfg.ha.is_some() || cfg.agent_join.is_some()
    } else {
        cfg.runtime != RuntimeMode::Fake
    }
}

/// `true` when startup bootstrap creates the add-on (single-node servers).
#[must_use]
pub(crate) fn at_bootstrap(cfg: &ServerConfig) -> bool {
    enabled(cfg) && cfg.ha.is_none()
}

/// `true` when the elected HA controller-manager reconciles the add-on on
/// every term (never bootstrap, so exactly one voter writes it).
#[must_use]
pub(crate) fn per_leader_term(cfg: &ServerConfig) -> bool {
    enabled(cfg) && cfg.ha.is_some()
}

/// `true` when (`resource`, `name`) is a cluster-scoped add-on object.
#[must_use]
pub(crate) fn is_addon_cluster_object(resource: &str, name: &str) -> bool {
    CLUSTER_OBJECTS.contains(&(resource, name))
}

/// `true` when `(resource, name)` is a namespaced add-on object, or the
/// worker settings ConfigMap ([`crate::node_config`]) written alongside it.
#[must_use]
pub(crate) fn is_addon_object(resource: &str, name: &str) -> bool {
    NAMESPACED_OBJECTS.contains(&(resource, name))
        || (resource, name) == ("configmaps", crate::node_config::NAME)
}

/// One manifest object, ready to create.
#[derive(Debug)]
pub(crate) struct Item {
    pub(crate) kind: String,
    pub(crate) name: String,
    pub(crate) json: Vec<u8>,
}

/// The manifest's objects with [`ADDON_LABEL`] and the `kube-dns`
/// ClusterIP set from `cfg`.
pub(crate) fn items(cfg: &ServerConfig) -> Result<Vec<Item>, ServerError> {
    let list: Value =
        serde_json::from_str(MANIFEST).map_err(|e| addon_err(format!("parse manifest: {e}")))?;
    let Some(objs) = list.get("items").and_then(Value::as_array) else {
        return Err(addon_err("manifest has no items"));
    };
    let mut out = Vec::with_capacity(objs.len());
    for obj in objs {
        let mut obj = obj.clone();
        let kind = obj
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let name = obj
            .pointer("/metadata/name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        if let Some(meta) = obj.get_mut("metadata").and_then(Value::as_object_mut) {
            let labels = meta
                .entry("labels")
                .or_insert_with(|| Value::Object(serde_json::Map::new()));
            if let Some(l) = labels.as_object_mut() {
                l.insert(ADDON_LABEL.0.to_owned(), Value::from(ADDON_LABEL.1));
            }
        }
        if kind == "Service" {
            if let Some(spec) = obj.get_mut("spec").and_then(Value::as_object_mut) {
                spec.insert(
                    "clusterIP".to_owned(),
                    Value::from(cfg.cluster_dns_ip().to_string()),
                );
            }
        }
        if let Some(corefile) = obj.pointer_mut("/data/Corefile") {
            let text = corefile.as_str().unwrap_or_default().replace(
                "kubernetes cluster.local ",
                &format!("kubernetes {} ", cfg.cluster_domain),
            );
            *corefile = Value::from(text);
        }
        let json =
            serde_json::to_vec(&obj).map_err(|e| addon_err(format!("encode {kind}: {e}")))?;
        out.push(Item { kind, name, json });
    }
    Ok(out)
}

/// Creates every absent add-on object (concurrently; an existing one is
/// left exactly as it is, never re-created or updated).
///
/// # Errors
/// [`ServerError`] (`startup.coredns-addon-failed`) when a create fails for
/// any reason other than `AlreadyExists`.
pub(crate) async fn ensure<C>(
    client: &C,
    ctx: &RequestContext,
    cfg: &ServerConfig,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut set = JoinSet::new();
    for item in items(cfg)? {
        let c = client.clone();
        let ctx = ctx.clone();
        set.spawn(async move { create(&c, &ctx, &item).await });
    }
    drain_wave(set)
        .await
        .map_err(|e| e.with_code(ErrorCode::CorednsAddonFailed))
}

/// The objects one controller-manager term writes: [`crate::node_config`]
/// when its own `per_leader_term` (also with `--no-coredns`), then the
/// add-on unless `--no-coredns` / `--no-controllers`.
async fn ensure_for_term<C>(
    client: &C,
    ctx: &RequestContext,
    cfg: &ServerConfig,
) -> Result<(), ServerError>
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    if crate::node_config::per_leader_term(cfg) {
        crate::node_config::ensure(client, ctx, cfg).await?;
    }
    if cfg.coredns && cfg.enable_controllers {
        ensure(client, ctx, cfg).await?;
    }
    Ok(())
}

/// `true` when an HA controller-manager term has anything to write
/// ([`reconcile_for_term`]).
#[must_use]
pub(crate) fn term_reconcile_needed(cfg: &ServerConfig) -> bool {
    per_leader_term(cfg) || crate::node_config::per_leader_term(cfg)
}

/// One controller-manager term's reconcile: [`ensure_for_term`] as `system:rk-bootstrap`
/// through `client` (the Lease-fenced private add-on loopback), retried with
/// backoff until it succeeds once or `shutdown` (the term ends) fires.
/// Returns `true` once every object exists.
pub(crate) async fn reconcile_for_term<C>(
    client: C,
    cfg: ServerConfig,
    mut shutdown: ShutdownSignal,
) -> bool
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(crate::authz::bootstrap_identity());
    let mut backoff = TERM_RETRY_INITIAL;
    while !shutdown.is_triggered() {
        let res = tokio::select! {
            biased;
            () = shutdown.cancelled() => return false,
            r = Box::pin(ensure_for_term(&client, &ctx, &cfg)) => r,
        };
        match res {
            Ok(()) => {
                crate::log::info("coredns-addon", "reconciled", "kube-system/coredns");
                return true;
            }
            Err(e) => crate::log::warn("coredns-addon", "reconcile_failed", e.to_string()),
        }
        tokio::select! {
            () = shutdown.cancelled() => return false,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(TERM_RETRY_MAX);
    }
    false
}

async fn create<C: RkClient>(c: &C, ctx: &RequestContext, item: &Item) -> Result<(), ServerError> {
    let label = format!("{}/{}", item.kind, item.name);
    match item.kind.as_str() {
        "ServiceAccount" => create_decoded::<C, Kube<ServiceAccount>>(c, ctx, item, &label).await,
        "ClusterRole" => create_decoded::<C, ClusterRoleObj>(c, ctx, item, &label).await,
        "ClusterRoleBinding" => {
            create_decoded::<C, ClusterRoleBindingObj>(c, ctx, item, &label).await
        }
        "ConfigMap" => create_decoded::<C, Kube<ConfigMap>>(c, ctx, item, &label).await,
        "Deployment" => create_decoded::<C, Kube<Deployment>>(c, ctx, item, &label).await,
        "Service" => create_decoded::<C, Kube<Service>>(c, ctx, item, &label).await,
        _ => Err(addon_err(format!("unsupported manifest kind {label}"))),
    }
}

pub(crate) fn decode<T: ResourceObject>(item: &Item) -> Result<T, ServerError> {
    T::decode(&EncodedBody::new(ContentFormat::Json, item.json.clone()))
        .map_err(|e| addon_err(format!("decode {}/{}: {e}", item.kind, item.name)))
}

async fn create_decoded<C: RkClient, T: ResourceObject>(
    c: &C,
    ctx: &RequestContext,
    item: &Item,
    label: &str,
) -> Result<(), ServerError> {
    let obj = decode::<T>(item)?;
    // Look first: a re-create of `kube-dns` fails on its taken ClusterIP
    // (422) before the apiserver reports `AlreadyExists`.
    let scope = if T::is_namespaced() {
        NamespaceScope::Namespaced(obj.metadata().namespace.clone())
    } else {
        NamespaceScope::Cluster
    };
    match c
        .get_typed::<T>(ctx, scope, &item.name, &GetOptions::default())
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_not_found() && T::is_namespaced() => {
            create_if_absent(c, ctx, &obj, label).await
        }
        Err(e) if e.is_not_found() => put_create(c, ctx, obj, label).await,
        Err(e) => Err(addon_err(format!("get {label}: {e}"))),
    }
}

/// `resourceVersion` no stored object can carry: a create-on-update `PUT`
/// ignores it, an update of an existing object answers `409`.
const UNREACHABLE_RV: u64 = u64::MAX;

/// Creates a cluster-scoped RBAC object (`system:coredns`) by a named
/// create-on-update `PUT`, so every authorization check (`update`, `create`,
/// and the `escalate` / `bind` shortcut) carries its exact name — a
/// collection `POST` authorizes `create` and `escalate` with an empty name
/// (upstream `RequestInfo.Name`). The body's [`UNREACHABLE_RV`] makes an
/// object that appeared since the `GET` (e.g. a user's) a `409`, left exactly
/// as it is.
pub(crate) async fn put_create<C: RkClient, T: ResourceObject>(
    c: &C,
    ctx: &RequestContext,
    mut obj: T,
    label: &str,
) -> Result<(), ServerError> {
    obj.metadata_mut().resource_version = UNREACHABLE_RV.to_string();
    match c.update_typed(ctx, &obj, &UpdateOptions::default()).await {
        Ok(_) => Ok(()),
        Err(e) if e.is_conflict() || e.is_already_exists() => Ok(()),
        Err(e) => Err(addon_err(format!("create {label}: {e}"))),
    }
}

#[cold]
#[inline(never)]
fn addon_err(msg: impl Into<String>) -> ServerError {
    err_bootstrap(format!("coredns add-on: {}", msg.into()))
        .with_code(ErrorCode::CorednsAddonFailed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_is_the_stock_set_labelled_with_the_cluster_dns_ip() {
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.cluster_dns = Some("10.96.0.53".parse().unwrap_or_else(|e| panic!("{e}")));
        "rk.test".clone_into(&mut cfg.cluster_domain);
        let items = items(&cfg).unwrap_or_else(|e| panic!("{e}"));
        let got: Vec<_> = items
            .iter()
            .map(|i| (i.kind.as_str(), i.name.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("ServiceAccount", "coredns"),
                ("ClusterRole", "system:coredns"),
                ("ClusterRoleBinding", "system:coredns"),
                ("ConfigMap", "coredns"),
                ("Deployment", "coredns"),
                ("Service", "kube-dns"),
            ]
        );
        for i in &items {
            let v: Value = serde_json::from_slice(&i.json).unwrap_or_default();
            assert_eq!(
                v["metadata"]["labels"][ADDON_LABEL.0], ADDON_LABEL.1,
                "{}",
                i.kind
            );
            if let Some(res) = match i.kind.as_str() {
                "ClusterRole" => Some("clusterroles"),
                "ClusterRoleBinding" => Some("clusterrolebindings"),
                _ => None,
            } {
                assert!(is_addon_cluster_object(res, &i.name), "{res}/{}", i.name);
            }
            if v["metadata"]["namespace"] == "kube-system" {
                let res = match i.kind.as_str() {
                    "ServiceAccount" => "serviceaccounts",
                    "ConfigMap" => "configmaps",
                    "Deployment" => "deployments",
                    _ => "services",
                };
                assert!(is_addon_object(res, &i.name), "{res}/{}", i.name);
            }
        }
        let svc = decode::<Kube<Service>>(&items[5]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(svc.0.spec.cluster_ip, "10.96.0.53");
        let dep = decode::<Kube<Deployment>>(&items[4]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(dep.0.metadata.namespace, "kube-system");
        let _ = decode::<Kube<ServiceAccount>>(&items[0]).unwrap_or_else(|e| panic!("{e}"));
        let _ = decode::<ClusterRoleObj>(&items[1]).unwrap_or_else(|e| panic!("{e}"));
        let _ = decode::<ClusterRoleBindingObj>(&items[2]).unwrap_or_else(|e| panic!("{e}"));
        let cm = decode::<Kube<ConfigMap>>(&items[3]).unwrap_or_else(|e| panic!("{e}"));
        let corefile =
            cm.0.data
                .as_ref()
                .and_then(|d| d.get("Corefile"))
                .cloned()
                .unwrap_or_default();
        assert!(
            corefile.contains("forward . /etc/resolv.conf"),
            "{corefile}"
        );
        assert!(
            corefile.contains("kubernetes rk.test in-addr.arpa"),
            "{corefile}"
        );
    }

    #[test]
    fn image_is_the_one_coredns_stock_pins() {
        let harness = include_str!("../../../tools/coredns-stock/test_coredns_stock.py");
        let field = |key: &str| {
            let rest = harness
                .split_once(key)
                .map_or("", |(_, r)| r)
                .trim_start_matches([' ', '=', '(', '\n']);
            rest.trim_start()
                .split('"')
                .nth(1)
                .unwrap_or_default()
                .to_owned()
        };
        let image = format!(
            "registry.k8s.io/coredns/coredns:{}@{}",
            field("DEFAULT_COREDNS_VERSION"),
            field("DEFAULT_COREDNS_DIGEST")
        );
        assert!(image.contains("@sha256:"), "{image}");
        assert!(
            MANIFEST.contains(&format!("\"{image}\"")),
            "manifest image != coredns-stock {image}"
        );
    }

    #[tokio::test]
    async fn ensure_is_create_if_absent_and_keeps_user_edits_across_restarts() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity, UpdateOptions};
        use rk_raft_store::{MemCheckpointStore, RaftConfig, RaftStore};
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
        let client =
            rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(store)));
        let ctx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        client
            .create_typed(&ctx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let cfg = ServerConfig::new("/var/lib/rustkube");
        ensure(&client, &ctx, &cfg).await.unwrap();

        // A user edit, then a "restart": nothing is re-created or overwritten.
        let kube_system = || NamespaceScope::Namespaced("kube-system".to_owned());
        let get_opts = GetOptions::default();
        let get_cm =
            || client.get_typed::<Kube<ConfigMap>>(&ctx, kube_system(), "coredns", &get_opts);
        let mut cm = get_cm().await.unwrap();
        let data = cm.0.data.get_or_insert_with(Default::default);
        data.insert("Corefile".to_owned(), ".:53 { whoami }\n".to_owned());
        client
            .update_typed(&ctx, &cm, &UpdateOptions::default())
            .await
            .unwrap();
        let svc_uid = |s: Kube<Service>| s.0.metadata.uid;
        let get_svc =
            || client.get_typed::<Kube<Service>>(&ctx, kube_system(), "kube-dns", &get_opts);
        let uid_before = svc_uid(get_svc().await.unwrap());
        ensure(&client, &ctx, &cfg).await.unwrap();
        let cm = get_cm().await.unwrap();
        let corefile = cm.0.data.and_then(|d| d.get("Corefile").cloned());
        assert_eq!(corefile.as_deref(), Some(".:53 { whoami }\n"));
        assert_eq!(svc_uid(get_svc().await.unwrap()), uid_before);
        let svc = get_svc().await.unwrap();
        assert_eq!(svc.0.spec.cluster_ip, "10.96.0.10");
        assert_eq!(
            svc.0
                .metadata
                .labels
                .unwrap_or_default()
                .get(ADDON_LABEL.0)
                .map(String::as_str),
            Some(ADDON_LABEL.1)
        );
    }

    #[test]
    fn enabled_needs_controllers_no_opt_out_and_a_way_to_run_pods() {
        use crate::config::{AgentJoin, HaClusterConfig};

        // Single node: the in-process agent on a real runtime, at bootstrap.
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        assert!(enabled(&cfg) && at_bootstrap(&cfg) && !per_leader_term(&cfg));
        cfg.coredns = false;
        assert!(!enabled(&cfg));
        cfg.coredns = true;
        cfg.enable_controllers = false;
        assert!(!enabled(&cfg));
        cfg.enable_controllers = true;
        cfg.runtime = RuntimeMode::Fake;
        assert!(!enabled(&cfg), "--fake-runtime single node stays off");
        // Control plane only: off without workers, on once workers can join.
        cfg.disable_agent = true;
        assert!(!enabled(&cfg));
        cfg.agent_join = Some(AgentJoin::default());
        assert!(enabled(&cfg) && at_bootstrap(&cfg) && !per_leader_term(&cfg));
        cfg.agent_join = None;
        // HA voters (always `--disable-agent`): the elected controller
        // manager reconciles it, never bootstrap; the voters' own runtime
        // setting is irrelevant.
        cfg.ha = Some(HaClusterConfig::default());
        assert!(enabled(&cfg) && per_leader_term(&cfg) && !at_bootstrap(&cfg));
        cfg.coredns = false;
        assert!(
            !enabled(&cfg) && !per_leader_term(&cfg),
            "--no-coredns opts out"
        );
        cfg.coredns = true;
        cfg.enable_controllers = false;
        assert!(!per_leader_term(&cfg));
    }

    fn mem_store() -> rk_raft_store::RaftStore {
        let geo = rk_wal::Geometry {
            segment_len: 4 << 20,
            slots: 4,
        };
        rk_raft_store::RaftStore::open(
            rk_wal::MemStore::new(geo).unwrap(),
            rk_raft_store::MemCheckpointStore::default(),
            rk_raft_store::RaftConfig::default(),
        )
        .unwrap()
        .0
    }

    /// The term reconcile succeeds through a pipeline authorized ONLY by
    /// [`crate::authz::CorednsAddonAuthorizer`] (RBAC included: named PUT +
    /// `escalate` / `bind`), creates each object once, and a later term
    /// leaves them as they are.
    #[tokio::test]
    async fn term_reconcile_creates_once_through_the_scoped_authorizer() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity};
        use rk_informer::ShutdownController;

        use crate::bootstrap::ClusterRoleObj;

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let ctl = ShutdownController::new();
        assert!(
            Box::pin(reconcile_for_term(
                scoped.clone(),
                cfg.clone(),
                ctl.signal()
            ))
            .await
        );

        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let dep = admin
            .get_typed::<Kube<Deployment>>(&actx, ks(), "coredns", &opts)
            .await
            .unwrap();
        let svc = admin
            .get_typed::<Kube<Service>>(&actx, ks(), "kube-dns", &opts)
            .await
            .unwrap();
        assert_eq!(svc.0.spec.cluster_ip, cfg.cluster_dns_ip().to_string());
        // The worker settings (F-124) through the same scoped authorizer.
        let node_cfg = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        let published = crate::node_config::NodeClusterConfig::from_data(
            &node_cfg.0.data.clone().unwrap_or_default(),
        );
        assert_eq!(
            published,
            crate::node_config::NodeClusterConfig::from_server(&cfg)
        );
        let cr = admin
            .get_typed::<ClusterRoleObj>(&actx, NamespaceScope::Cluster, "system:coredns", &opts)
            .await
            .unwrap();
        assert_eq!(
            cr.0.metadata
                .labels
                .clone()
                .unwrap_or_default()
                .get(ADDON_LABEL.0)
                .map(String::as_str),
            Some(ADDON_LABEL.1)
        );

        // A later term (failover): every object present, nothing re-created.
        assert!(Box::pin(reconcile_for_term(scoped, cfg, ctl.signal())).await);
        let dep2 = admin
            .get_typed::<Kube<Deployment>>(&actx, ks(), "coredns", &opts)
            .await
            .unwrap();
        assert_eq!(dep2.0.metadata.uid, dep.0.metadata.uid);
        assert_eq!(
            dep2.0.metadata.resource_version,
            dep.0.metadata.resource_version
        );
        let cr2 = admin
            .get_typed::<ClusterRoleObj>(&actx, NamespaceScope::Cluster, "system:coredns", &opts)
            .await
            .unwrap();
        assert_eq!(
            cr2.0.metadata.resource_version,
            cr.0.metadata.resource_version
        );
        let node_cfg2 = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        assert_eq!(
            node_cfg2.0.metadata.resource_version,
            node_cfg.0.metadata.resource_version
        );
    }

    /// F-139: a term restores a tampered worker-settings ConfigMap to this
    /// server's flags (the CoreDNS objects stay user-owned).
    #[tokio::test]
    async fn term_reconcile_restores_tampered_node_config() {
        use std::sync::Arc;

        use rk_api_core::Namespace;
        use rk_client_api::{CreateOptions, Identity, UpdateOptions};
        use rk_informer::ShutdownController;

        let store = mem_store();
        let admin = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            store.clone(),
        )));
        let actx = RequestContext::new(Identity::apiserver());
        let mut ns = Namespace::default();
        "kube-system".clone_into(&mut ns.metadata.name);
        admin
            .create_typed(&actx, &Kube::new(ns), &CreateOptions::default())
            .await
            .unwrap();
        let scoped = rk_apiserver::LoopbackClient::new(Arc::new(
            rk_apiserver::ApiPipeline::new(store)
                .with_authorizer(crate::authz::CorednsAddonAuthorizer),
        ));
        let mut cfg = ServerConfig::new("/var/lib/rustkube");
        cfg.ha = Some(crate::config::HaClusterConfig::default());
        cfg.disable_agent = true;
        let want = crate::node_config::NodeClusterConfig::from_server(&cfg).unwrap();
        let ctl = ShutdownController::new();
        assert!(
            Box::pin(reconcile_for_term(
                scoped.clone(),
                cfg.clone(),
                ctl.signal()
            ))
            .await
        );

        let ks = || NamespaceScope::Namespaced("kube-system".to_owned());
        let opts = GetOptions::default();
        let mut tampered = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        let uid = tampered.0.metadata.uid.clone();
        let data = tampered.0.data.get_or_insert_with(Default::default);
        data.insert("clusterCIDR".to_owned(), "10.0.0.0/8".to_owned());
        data.insert("clusterDomain".to_owned(), "evil.example".to_owned());
        admin
            .update_typed(&actx, &tampered, &UpdateOptions::default())
            .await
            .unwrap();

        assert!(Box::pin(reconcile_for_term(scoped, cfg, ctl.signal())).await);
        let restored = admin
            .get_typed::<Kube<ConfigMap>>(&actx, ks(), crate::node_config::NAME, &opts)
            .await
            .unwrap();
        assert_eq!(restored.0.metadata.uid, uid, "updated in place");
        assert_eq!(
            crate::node_config::NodeClusterConfig::from_data(&restored.0.data.unwrap_or_default()),
            Ok(want)
        );
    }

    /// A term that ended before the reconcile writes nothing.
    #[tokio::test]
    async fn term_reconcile_stops_with_the_term() {
        use std::sync::Arc;

        use rk_client_api::Identity;
        use rk_informer::ShutdownController;

        let store = mem_store();
        let client =
            rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(store)));
        let ctl = ShutdownController::new();
        let sig = ctl.signal();
        ctl.shutdown();
        let cfg = ServerConfig::new("/var/lib/rustkube");
        assert!(!Box::pin(reconcile_for_term(client.clone(), cfg, sig)).await);
        let ctx = RequestContext::new(Identity::apiserver());
        let got = client
            .get_typed::<Kube<Deployment>>(
                &ctx,
                NamespaceScope::Namespaced("kube-system".to_owned()),
                "coredns",
                &GetOptions::default(),
            )
            .await;
        assert!(got.is_err_and(|e| e.is_not_found()));
    }

    /// The named `PUT` create never overwrites an object that exists by then
    /// (a user's, created after the add-on's `GET`).
    #[tokio::test]
    async fn put_create_leaves_an_existing_role_alone() {
        use std::sync::Arc;

        use rk_client_api::{CreateOptions, Identity};

        use crate::bootstrap::ClusterRoleObj;

        let client = rk_apiserver::LoopbackClient::new(Arc::new(rk_apiserver::ApiPipeline::new(
            mem_store(),
        )));
        let ctx = RequestContext::new(Identity::apiserver());
        let cfg = ServerConfig::new("/var/lib/rustkube");
        let stock = items(&cfg)
            .unwrap()
            .into_iter()
            .find(|i| i.kind == "ClusterRole")
            .unwrap();
        let stock = decode::<ClusterRoleObj>(&stock).unwrap();
        let mut user = stock.clone();
        user.0.rules = Some(Vec::new());
        user.0.metadata.labels = None;
        let user = client
            .create_typed(&ctx, &user, &CreateOptions::default())
            .await
            .unwrap();
        put_create(&client, &ctx, stock, "ClusterRole/system:coredns")
            .await
            .unwrap();
        let now = client
            .get_typed::<ClusterRoleObj>(
                &ctx,
                NamespaceScope::Cluster,
                "system:coredns",
                &GetOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            now.0.metadata.resource_version,
            user.0.metadata.resource_version
        );
        assert!(now.0.rules.unwrap_or_default().is_empty());
    }
}
