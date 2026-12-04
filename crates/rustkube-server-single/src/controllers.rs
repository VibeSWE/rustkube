//! Lightweight in-process single-node controllers, every one running over
//! authenticated `Loopback` with its own least-privilege component identity:
//!
//! * **RBAC Snapshot Syncer** (`system:apiserver`): watches `ClusterRole`,
//!   `ClusterRoleBinding`, `Role`, and `RoleBinding` and recompiles the live
//!   [`rk_authz::SnapshotStore`] on every mutation.
//! * **Node Lifecycle / Taint Reconciler** (`system:controller:node-controller`):
//!   reconciles `node.kubernetes.io/not-ready:NoSchedule` (added on Node create
//!   by `TaintNodesByCondition`) once `Ready=True`, and assigns `spec.podCIDR`
//!   from `--pod-cidr`.
//! * **Default ServiceAccount Controller** (`system:kube-controller-manager`):
//!   ensures every active `Namespace` has a `default` `ServiceAccount`.

use std::sync::Arc;

use rk_api_core::Node;
use rk_authz::{RbacObjectCache, SnapshotStore};
use rk_client_api::{
    CreateOptions, GROUP_SYSTEM_AUTHENTICATED, GetOptions, Identity, NamespaceScope,
    RequestContext, RkClient, UpdateOptions,
};
use rk_informer::{
    InformerConfig, InformerEvent, OverflowPolicy, SharedInformerFactory, ShutdownSignal,
    SubscriptionConfig,
};
use rk_kubelet::api::{NodeObj, Typed};

use crate::authz::USER_NODE_CONTROLLER;
use crate::bootstrap::{
    ClusterRoleBindingObj, ClusterRoleObj, NamespaceObj, RoleBindingObj, RoleObj,
    default_service_account,
};
use crate::config::Ipv4Cidr;

const TAINT_NOT_READY: &str = "node.kubernetes.io/not-ready";
const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";
const EFFECT_NO_SCHEDULE: &str = "NoSchedule";

/// Identity of the in-process node-lifecycle controller.
#[must_use]
pub fn node_controller_identity() -> Identity {
    Identity::new(USER_NODE_CONTROLLER).with_group(GROUP_SYSTEM_AUTHENTICATED)
}

/// Runs the live RBAC snapshot syncer (`system:apiserver`) until `shutdown`.
pub async fn run_rbac_syncer<C>(
    client: C,
    initial: RbacObjectCache,
    store: Arc<SnapshotStore>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(Identity::apiserver());
    let factory = SharedInformerFactory::with_default_config(
        client,
        InformerConfig::new().with_request_context(ctx),
    );
    let sub = SubscriptionConfig::new(512)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let (Ok(cr_inf), Ok(crb_inf), Ok(r_inf), Ok(rb_inf)) = (
        factory.informer::<ClusterRoleObj>(),
        factory.informer::<ClusterRoleBindingObj>(),
        factory.informer::<RoleObj>(),
        factory.informer::<RoleBindingObj>(),
    ) else {
        return;
    };
    let (Ok(mut cr_sub), Ok(mut crb_sub), Ok(mut r_sub), Ok(mut rb_sub)) = (
        cr_inf.subscribe(sub),
        crb_inf.subscribe(sub),
        r_inf.subscribe(sub),
        rb_inf.subscribe(sub),
    ) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        handle.shutdown_and_join().await;
        return;
    }

    let mut cache = initial;
    // Re-seed from synced listers so nothing written between bootstrap and watch start is missed.
    for o in cr_inf.lister().snapshot().list_all() {
        cache.upsert_cluster_role(o.0.clone());
    }
    for o in crb_inf.lister().snapshot().list_all() {
        cache.upsert_cluster_role_binding(o.0.clone());
    }
    for o in r_inf.lister().snapshot().list_all() {
        cache.upsert_role(o.0.clone());
    }
    for o in rb_inf.lister().snapshot().list_all() {
        cache.upsert_role_binding(o.0.clone());
    }
    store.store(cache.compile());

    loop {
        let dirty = tokio::select! {
            () = shutdown.cancelled() => break,
            Some(ev) = cr_sub.recv() => apply_cr(&mut cache, ev),
            Some(ev) = crb_sub.recv() => apply_crb(&mut cache, ev),
            Some(ev) = r_sub.recv() => apply_role(&mut cache, ev),
            Some(ev) = rb_sub.recv() => apply_rb(&mut cache, ev),
            else => break,
        };
        if dirty {
            store.store(cache.compile());
        }
    }
    handle.shutdown_and_join().await;
}

fn apply_cr(cache: &mut RbacObjectCache, ev: InformerEvent<ClusterRoleObj>) -> bool {
    match ev {
        InformerEvent::Added(o) | InformerEvent::Resync(o) => {
            cache.upsert_cluster_role(o.0.clone());
            true
        }
        InformerEvent::Modified { new, .. } => {
            cache.upsert_cluster_role(new.0.clone());
            true
        }
        InformerEvent::Deleted(o) => {
            cache.remove_cluster_role(&o.0.metadata.name);
            true
        }
    }
}

fn apply_crb(cache: &mut RbacObjectCache, ev: InformerEvent<ClusterRoleBindingObj>) -> bool {
    match ev {
        InformerEvent::Added(o) | InformerEvent::Resync(o) => {
            cache.upsert_cluster_role_binding(o.0.clone());
            true
        }
        InformerEvent::Modified { new, .. } => {
            cache.upsert_cluster_role_binding(new.0.clone());
            true
        }
        InformerEvent::Deleted(o) => {
            cache.remove_cluster_role_binding(&o.0.metadata.name);
            true
        }
    }
}

fn apply_role(cache: &mut RbacObjectCache, ev: InformerEvent<RoleObj>) -> bool {
    match ev {
        InformerEvent::Added(o) | InformerEvent::Resync(o) => {
            cache.upsert_role(o.0.clone());
            true
        }
        InformerEvent::Modified { new, .. } => {
            cache.upsert_role(new.0.clone());
            true
        }
        InformerEvent::Deleted(o) => {
            cache.remove_role(&o.0.metadata.namespace, &o.0.metadata.name);
            true
        }
    }
}

fn apply_rb(cache: &mut RbacObjectCache, ev: InformerEvent<RoleBindingObj>) -> bool {
    match ev {
        InformerEvent::Added(o) | InformerEvent::Resync(o) => {
            cache.upsert_role_binding(o.0.clone());
            true
        }
        InformerEvent::Modified { new, .. } => {
            cache.upsert_role_binding(new.0.clone());
            true
        }
        InformerEvent::Deleted(o) => {
            cache.remove_role_binding(&o.0.metadata.namespace, &o.0.metadata.name);
            true
        }
    }
}

/// Returns `true` when `node` reports condition `Ready=True`.
#[must_use]
pub fn node_is_ready(node: &Node) -> bool {
    node.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

/// Returns `true` when `node` carries the `node.kubernetes.io/not-ready:NoSchedule` taint.
#[must_use]
pub fn node_has_not_ready_taint(node: &Node) -> bool {
    node.spec
        .taints
        .iter()
        .any(|t| t.key == TAINT_NOT_READY && t.effect == EFFECT_NO_SCHEDULE)
}

async fn reconcile_node<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    node_name: &str,
    local_node_name: &str,
    pod_cidr: Ipv4Cidr,
) {
    let cidr_str = pod_cidr.to_string();
    for _ in 0..5 {
        let Ok(mut node) = client
            .get_typed::<NodeObj>(
                ctx,
                NamespaceScope::Cluster,
                node_name,
                &GetOptions::default(),
            )
            .await
        else {
            return;
        };

        let mut changed = false;
        if node_name == local_node_name && node.0.spec.pod_cidr.is_empty() {
            node.0.spec.pod_cidr = cidr_str.clone();
            node.0.spec.pod_cidrs = vec![cidr_str.clone()];
            changed = true;
        }
        if node_is_ready(&node.0) {
            let before = node.0.spec.taints.len();
            node.0.spec.taints.retain(|t| {
                !((t.key == TAINT_NOT_READY || t.key == TAINT_UNREACHABLE)
                    && t.effect == EFFECT_NO_SCHEDULE)
            });
            if node.0.spec.taints.len() != before {
                changed = true;
            }
        }
        if !changed {
            return;
        }
        match client
            .update_typed(ctx, &Typed(node.0), &UpdateOptions::default())
            .await
        {
            Err(e) if e.is_conflict() => {}
            Ok(_) | Err(_) => return,
        }
    }
}

/// Runs the in-process node-lifecycle controller (`system:controller:node-controller`)
/// reconciling `not-ready` taints and `spec.podCIDR` until `shutdown`.
pub async fn run_node_controller<C>(
    client: C,
    local_node_name: String,
    pod_cidr: Ipv4Cidr,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(node_controller_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let Ok(node_inf) = factory.informer::<NodeObj>() else {
        return;
    };
    let Ok(mut node_sub) = node_inf.subscribe(sub) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        handle.shutdown_and_join().await;
        return;
    }

    for node in node_inf.lister().snapshot().list_all() {
        reconcile_node(
            &client,
            &ctx,
            &node.0.metadata.name,
            &local_node_name,
            pod_cidr,
        )
        .await;
    }

    loop {
        let name = tokio::select! {
            () = shutdown.cancelled() => break,
            Some(ev) = node_sub.recv() => match ev {
                InformerEvent::Added(n) | InformerEvent::Resync(n) => Some(n.0.metadata.name.clone()),
                InformerEvent::Modified { new, .. } => Some(new.0.metadata.name.clone()),
                InformerEvent::Deleted(_) => None,
            },
            else => break,
        };
        if let Some(name) = name {
            reconcile_node(&client, &ctx, &name, &local_node_name, pod_cidr).await;
        }
    }
    handle.shutdown_and_join().await;
}

/// Runs the in-process default-ServiceAccount controller
/// (`system:kube-controller-manager`) until `shutdown`.
pub async fn run_default_sa_controller<C>(client: C, automount: bool, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let Ok(ns_inf) = factory.informer::<NamespaceObj>() else {
        return;
    };
    let Ok(mut ns_sub) = ns_inf.subscribe(sub) else {
        return;
    };
    let Ok(handle) = factory.start() else {
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        handle.shutdown_and_join().await;
        return;
    }

    for ns in ns_inf.lister().snapshot().list_all() {
        if ns.0.metadata.deletion_timestamp.is_none() {
            ensure_default_sa(&client, &ctx, &ns.0.metadata.name, automount).await;
        }
    }

    loop {
        let ns_name = tokio::select! {
            () = shutdown.cancelled() => break,
            Some(ev) = ns_sub.recv() => match ev {
                InformerEvent::Added(n) | InformerEvent::Resync(n)
                    if n.0.metadata.deletion_timestamp.is_none() =>
                {
                    Some(n.0.metadata.name.clone())
                }
                InformerEvent::Modified { new, .. }
                    if new.0.metadata.deletion_timestamp.is_none() =>
                {
                    Some(new.0.metadata.name.clone())
                }
                _ => None,
            },
            else => break,
        };
        if let Some(ns_name) = ns_name {
            ensure_default_sa(&client, &ctx, &ns_name, automount).await;
        }
    }
    handle.shutdown_and_join().await;
}

async fn ensure_default_sa<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    namespace: &str,
    automount: bool,
) {
    let sa = default_service_account(namespace, automount);
    let _ignored = client
        .create_typed(ctx, &sa, &CreateOptions::default())
        .await;
}
