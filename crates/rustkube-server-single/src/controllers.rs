//! Lightweight in-process single-node controllers, every one running over
//! authenticated `Loopback` with its own least-privilege component identity
//! (never `system:masters`):
//!
//! * **RBAC Snapshot Syncer** (`system:rk-rbac-syncer`): watches `ClusterRole`,
//!   `ClusterRoleBinding`, `Role`, and `RoleBinding` and atomically recompiles
//!   the live [`rk_authz::SnapshotStore`] from an empty cache at ONE consistent
//!   `resourceVersion` on initial sync and on every mutation.
//! * **Node Lifecycle / Taint Reconciler** (`system:controller:node-controller`):
//!   bidirectionally reconciles `node.kubernetes.io/not-ready:NoSchedule`
//!   (removing when `Ready=True`, adding when `Ready=False` or `Unknown`) and
//!   assigns `spec.podCIDR` from `--pod-cidr`.
//! * **Default ServiceAccount Controller** (`system:controller:serviceaccount-controller`):
//!   watches BOTH `Namespaces` and `ServiceAccounts` (recreating `default` if
//!   deleted in an active namespace) and retries failed creates with bounded
//!   exponential backoff.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rk_api_core::{Node, Taint};
use rk_authz::SnapshotStore;
use rk_client_api::{
    CreateOptions, GetOptions, NamespaceScope, RequestContext, RkClient, UpdateOptions,
};
use rk_informer::{
    InformerConfig, InformerEvent, OverflowPolicy, SharedInformerFactory, ShutdownSignal,
    SubscriptionConfig,
};
use rk_kubelet::api::{NodeObj, Typed};
use tokio::sync::oneshot;
use tokio::time::Instant;

pub use crate::authz::{
    node_controller_identity, rbac_syncer_identity, serviceaccount_controller_identity,
};
use crate::bootstrap::{
    ClusterRoleBindingObj, ClusterRoleObj, NamespaceObj, RoleBindingObj, RoleObj,
    ServiceAccountObj, default_service_account, refresh_rbac_snapshot_with_ctx,
};
use crate::config::Ipv4Cidr;

const TAINT_NOT_READY: &str = "node.kubernetes.io/not-ready";
const TAINT_UNREACHABLE: &str = "node.kubernetes.io/unreachable";
const EFFECT_NO_SCHEDULE: &str = "NoSchedule";

const SA_RETRY_INITIAL: Duration = Duration::from_millis(50);
const SA_RETRY_MAX: Duration = Duration::from_secs(2);

/// Runs the live RBAC snapshot syncer (`system:rk-rbac-syncer`, read-only on
/// `rbac.authorization.k8s.io`) until `shutdown`.
///
/// Builds every snapshot from an **empty** cache pinned at ONE single
/// consistent `resourceVersion` across all four RBAC collections, ensuring
/// deleted bootstrap bindings never survive and updates never combine an older
/// Role with a newer Binding across inconsistent revisions.
#[allow(clippy::cognitive_complexity)]
pub async fn run_rbac_syncer<C>(
    client: C,
    store: Arc<SnapshotStore>,
    ready_tx: Option<oneshot::Sender<bool>>,
    mut shutdown: ShutdownSignal,
) where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let mut ready_tx = ready_tx;
    let ctx = RequestContext::new(rbac_syncer_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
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
        if let Some(tx) = ready_tx.take() {
            let _sent = tx.send(false);
        }
        return;
    };
    let (Ok(mut cr_sub), Ok(mut crb_sub), Ok(mut r_sub), Ok(mut rb_sub)) = (
        cr_inf.subscribe(sub),
        crb_inf.subscribe(sub),
        r_inf.subscribe(sub),
        rb_inf.subscribe(sub),
    ) else {
        if let Some(tx) = ready_tx.take() {
            let _sent = tx.send(false);
        }
        return;
    };
    let Ok(handle) = factory.start() else {
        if let Some(tx) = ready_tx.take() {
            let _sent = tx.send(false);
        }
        return;
    };
    let synced = tokio::select! {
        () = shutdown.cancelled() => false,
        res = handle.wait_for_cache_sync() => res.is_ok(),
    };
    if !synced {
        if let Some(tx) = ready_tx.take() {
            let _sent = tx.send(false);
        }
        handle.shutdown_and_join().await;
        return;
    }

    // Publish initial authoritative snapshot from an EMPTY cache at ONE consistent revision.
    let initial_ok = tokio::select! {
        () = shutdown.cancelled() => false,
        res = refresh_rbac_snapshot_with_ctx(&client, &ctx, &store) => res.is_ok(),
    };
    if let Some(tx) = ready_tx.take() {
        let _sent = tx.send(initial_ok);
    }
    if !initial_ok {
        handle.shutdown_and_join().await;
        return;
    }

    loop {
        let triggered = tokio::select! {
            () = shutdown.cancelled() => break,
            ev = cr_sub.recv() => ev.is_some(),
            ev = crb_sub.recv() => ev.is_some(),
            ev = r_sub.recv() => ev.is_some(),
            ev = rb_sub.recv() => ev.is_some(),
        };
        if !triggered {
            break;
        }
        // Coalesce any burst events already queued before taking one atomic snapshot.
        while cr_sub.try_recv().is_ok() {}
        while crb_sub.try_recv().is_ok() {}
        while r_sub.try_recv().is_ok() {}
        while rb_sub.try_recv().is_ok() {}

        let _refreshed = tokio::select! {
            () = shutdown.cancelled() => break,
            res = refresh_rbac_snapshot_with_ctx(&client, &ctx, &store) => res.is_ok(),
        };
    }
    handle.shutdown_and_join().await;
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
        } else if !node_has_not_ready_taint(&node.0) {
            // Bidirectional reconciliation: re-add `not-ready:NoSchedule` when
            // Ready is False, Unknown, or absent so `rk-scheduler` stops binding pods.
            node.0.spec.taints.push(Taint {
                key: TAINT_NOT_READY.to_owned(),
                value: String::new(),
                effect: EFFECT_NO_SCHEDULE.to_owned(),
                time_added: None,
            });
            changed = true;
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
/// bidirectionally reconciling `not-ready` taints and `spec.podCIDR` until `shutdown`.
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
/// (`system:controller:serviceaccount-controller`) watching BOTH `Namespaces`
/// and `ServiceAccounts` with bounded exponential backoff retries until `shutdown`.
#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
pub async fn run_default_sa_controller<C>(client: C, automount: bool, mut shutdown: ShutdownSignal)
where
    C: RkClient + Clone + Send + Sync + 'static,
{
    let ctx = RequestContext::new(serviceaccount_controller_identity());
    let factory = SharedInformerFactory::with_default_config(
        client.clone(),
        InformerConfig::new().with_request_context(ctx.clone()),
    );
    let sub = SubscriptionConfig::new(256)
        .with_overflow_policy(OverflowPolicy::Wait)
        .with_initial_snapshot(false);

    let (Ok(ns_inf), Ok(sa_inf)) = (
        factory.informer::<NamespaceObj>(),
        factory.informer::<ServiceAccountObj>(),
    ) else {
        return;
    };
    let (Ok(mut ns_sub), Ok(mut sa_sub)) = (ns_inf.subscribe(sub), sa_inf.subscribe(sub)) else {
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

    // `namespace -> (next_due, current_backoff)` for bounded exponential retry.
    let mut retries: BTreeMap<String, (Instant, Duration)> = BTreeMap::new();

    for ns in ns_inf.lister().snapshot().list_all() {
        if ns.0.metadata.deletion_timestamp.is_none() {
            let ns_name = &ns.0.metadata.name;
            let has_default = sa_inf.lister().snapshot().get(ns_name, "default").is_some();
            if !has_default {
                try_ensure_default_sa(&client, &ctx, ns_name, automount, &mut retries).await;
            }
        }
    }

    loop {
        let next_due = retries.values().map(|(at, _)| *at).min();
        enum Trigger {
            Ns(String),
            NsGone(String),
            SaDeleted(String),
            RetryDue,
            Stop,
        }
        let trigger = tokio::select! {
            () = shutdown.cancelled() => Trigger::Stop,
            ev = ns_sub.recv() => match ev {
                Some(InformerEvent::Added(n) | InformerEvent::Resync(n)) => {
                    if n.0.metadata.deletion_timestamp.is_none() {
                        Trigger::Ns(n.0.metadata.name.clone())
                    } else {
                        Trigger::NsGone(n.0.metadata.name.clone())
                    }
                }
                Some(InformerEvent::Modified { new, .. }) => {
                    if new.0.metadata.deletion_timestamp.is_none() {
                        Trigger::Ns(new.0.metadata.name.clone())
                    } else {
                        Trigger::NsGone(new.0.metadata.name.clone())
                    }
                }
                Some(InformerEvent::Deleted(n)) => Trigger::NsGone(n.0.metadata.name.clone()),
                None => Trigger::Stop,
            },
            ev = sa_sub.recv() => match ev {
                Some(InformerEvent::Deleted(sa)) if sa.0.metadata.name == "default" => {
                    Trigger::SaDeleted(sa.0.metadata.namespace.clone())
                }
                Some(_) => continue,
                None => Trigger::Stop,
            },
            () = async {
                match next_due {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => core::future::pending::<()>().await,
                }
            } => Trigger::RetryDue,
        };

        match trigger {
            Trigger::Stop => break,
            Trigger::NsGone(ns_name) => {
                retries.remove(&ns_name);
            }
            Trigger::Ns(ns_name) => {
                try_ensure_default_sa(&client, &ctx, &ns_name, automount, &mut retries).await;
            }
            Trigger::SaDeleted(ns_name) => {
                let ns_active = ns_inf
                    .lister()
                    .snapshot()
                    .get_cluster(&ns_name)
                    .is_some_and(|n| n.0.metadata.deletion_timestamp.is_none());
                if ns_active {
                    try_ensure_default_sa(&client, &ctx, &ns_name, automount, &mut retries).await;
                } else {
                    retries.remove(&ns_name);
                }
            }
            Trigger::RetryDue => {
                let now = Instant::now();
                let due: Vec<String> = retries
                    .iter()
                    .filter(|&(_, (at, _))| *at <= now)
                    .map(|(ns, _)| ns.clone())
                    .collect();
                for ns_name in due {
                    let ns_active = ns_inf
                        .lister()
                        .snapshot()
                        .get_cluster(&ns_name)
                        .is_some_and(|n| n.0.metadata.deletion_timestamp.is_none());
                    if ns_active {
                        try_ensure_default_sa(&client, &ctx, &ns_name, automount, &mut retries)
                            .await;
                    } else {
                        retries.remove(&ns_name);
                    }
                }
            }
        }
    }
    handle.shutdown_and_join().await;
}

async fn try_ensure_default_sa<C: RkClient>(
    client: &C,
    ctx: &RequestContext,
    namespace: &str,
    automount: bool,
    retries: &mut BTreeMap<String, (Instant, Duration)>,
) {
    let sa = default_service_account(namespace, automount);
    match client
        .create_typed(ctx, &sa, &CreateOptions::default())
        .await
    {
        Ok(_) => {
            retries.remove(namespace);
        }
        Err(e) if e.is_already_exists() || e.is_not_found() => {
            retries.remove(namespace);
        }
        Err(_) => {
            let next_backoff = retries
                .get(namespace)
                .map_or(SA_RETRY_INITIAL, |(_, cur)| (*cur * 2).min(SA_RETRY_MAX));
            retries.insert(
                namespace.to_owned(),
                (Instant::now() + next_backoff, next_backoff),
            );
        }
    }
}
