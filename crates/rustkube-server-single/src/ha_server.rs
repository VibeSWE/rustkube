//! 3-voter HA control-plane bringup and Lease-fenced controller/scheduler loops
//! (`kube-system/kube-controller-manager` and `kube-system/kube-scheduler`).
//!
//! Every HA voter runs its own HTTPS API server (`ApiPipeline<ServerStore>` with
//! `with_crds()`), RBAC syncer, and NodeGraph feeder against its local replicated
//! [`HaRaftStore`]. Cluster bootstrap runs ONLY on the Raft leader (with
//! automatic failover if the initial leader dies mid-bootstrap); followers observe
//! `MARKER_V3_COMPLETE`, publish the replicated RBAC snapshot, and flip `/readyz`
//! to `200 ok`.
//!
//! Cluster-wide controllers and `rk-scheduler` are strictly Lease-fenced via
//! `rk_controller_runtime::LeaseElector`: only the single active holder of
//! `coordination.k8s.io/v1` `Lease/kube-system/kube-controller-manager` runs
//! controllers, and only the single active holder of
//! `Lease/kube-system/kube-scheduler` runs `rk-scheduler`. Every mutation they
//! issue goes through a [`LeaseFencedClient`] bound to the active term, so a
//! reconciliation already in flight when the term is revoked can never commit.
//! On every controller-manager term (bootstrap or takeover) the holder
//! re-publishes `default/kubernetes` Service / Endpoints / EndpointSlice for
//! its own apiserver listener.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_apiserver::ApiPipeline;
use rk_authn::ClusterCa;
use rk_authz::RbacObjectCache;
use rk_client_api::{
    Identity, NODE_USER_PREFIX, RequestContext, USER_AGENT_KUBE_CONTROLLER_MANAGER,
};
use rk_controller_manager::csr::run_csr_controller;
use rk_controller_manager::endpointslice::{
    endpointslice_controller_identity, run_endpointslice_controller,
};
use rk_controller_runtime::{LeaseElector, LeaseTerm};
use rk_informer::{ShutdownController, ShutdownSignal};
use rk_raft_store::ha::HaRaftStore;
use rk_scheduler::{
    DraOptions, PreemptionOptions, Scheduler, SchedulerOptions, VolumeBindingOptions,
};
use rk_store_api::KvStore as _;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::admission_sync::run_admission_config_sync;
use crate::audit::{AuditSink, AuditingLoopback};
use crate::authz::{
    BootstrapPhaseGate, BootstrapPlan, MIGRATION_V1_CONTROLLER_ROLES, StartupRbac,
    WAVE5_IN_PROCESS_CONTROLLER_ROLES, load_rbac_for_startup, load_rbac_snapshot_from_store,
    read_preserved_legacy_controller_roles, read_rbac_controller_roles_marker,
    read_rbac_migration_marker,
};
use crate::bootstrap::{
    bootstrap_cluster_with_outcome, reconcile_kubernetes_service_endpoints,
    reconcile_steady_system_node_binding, run_default_service_cidr_reconciler,
    run_kubernetes_endpoint_slice_reconciler,
};
use crate::config::{HaClusterConfig, ServerConfig};
use crate::controllers::{
    NodeHealthOwner, RbacSnapshotPublisher, run_clusterrole_aggregation_controller,
    run_default_sa_controller, run_device_taint_eviction_controller, run_node_controller_with_join,
    run_rbac_syncer_with_source, run_resourceclaim_controller,
};
use crate::error::{ServerError, err_cancelled, err_config, err_storage};
use crate::lease_fence::LeaseFencedClient;
use crate::server::{
    ComponentHealthTracker, ComponentTaskGuard, ENDPOINTSLICE_WORKERS,
    default_service_cidr_reconciler_loopback, kubernetes_service_endpoints_loopback,
    run_flowcontrol, start_core_controllers,
};
use crate::storage_protection::{StorageProtectionHandle, start_storage_protection_controllers};
use crate::store::{EncryptionMarkerCheck, ServerStore, check_or_init_encryption_marker};
use crate::volume_controllers::{VolumeControllersHandle, start_volume_controllers};

/// `true` while the store's RBAC migrations or upstream controller RBAC
/// reconciliation are behind this binary (an unreadable marker or preserved
/// skip set counts as pending: the caller re-checks after its backoff).
///
/// Checks both the numbered RBAC migration marker and the controller-roles
/// migration marker, and — unless either marker is from a newer unknown binary
/// — verifies that:
/// 1. any persisted preserved-legacy skip entry whose legacy `ClusterRole` AND
///    `ClusterRoleBinding` are both gone triggers a steady reconcile to expire
///    the skip entry (matching single-node startup);
/// 2. every non-skipped, non-wave5-shared upstream controller `ClusterRole`
///    and `ClusterRoleBinding` is present in `rbac` before flipping `/readyz`
///    ready (preventing a crash after marker commit before Wave 6 from letting
///    a successor report ready with missing stock controller bindings).
async fn rbac_migrations_pending<S: rk_store_api::KvStore>(
    store: &S,
    rbac: &RbacObjectCache,
) -> bool {
    let Ok(marker) = read_rbac_migration_marker(store).await else {
        return true;
    };
    if crate::rbac_migration::pending(marker.as_deref()) {
        return true;
    }
    let rbac_marker_unknown = matches!(
        crate::rbac_migration::position(marker.as_deref()),
        crate::rbac_migration::Position::Unknown
    );

    let Ok(ctrl_marker) = read_rbac_controller_roles_marker(store).await else {
        return true;
    };
    let ctrl_marker_unknown = match ctrl_marker.as_deref() {
        None => return true,
        Some(v) if v == MIGRATION_V1_CONTROLLER_ROLES => false,
        Some(_) => true,
    };

    if rbac_marker_unknown || ctrl_marker_unknown {
        return false;
    }

    let Ok(skip) = read_preserved_legacy_controller_roles(store).await else {
        return true;
    };
    // If an operator deleted both preserved legacy objects, trigger a steady
    // bootstrap pass to expire the skip entry and reconcile upstream defaults.
    for name in &skip {
        if !rbac.contains_cluster_role(name) && !rbac.contains_cluster_role_binding(name) {
            return true;
        }
    }

    for expected in rk_authz::bootstrap::controller_roles() {
        if !skip.contains(&expected.metadata.name)
            && !WAVE5_IN_PROCESS_CONTROLLER_ROLES.contains(&expected.metadata.name.as_str())
            && !rbac.contains_cluster_role(&expected.metadata.name)
        {
            return true;
        }
    }
    for expected in rk_authz::bootstrap::controller_role_bindings() {
        if !skip.contains(&expected.metadata.name)
            && !WAVE5_IN_PROCESS_CONTROLLER_ROLES.contains(&expected.metadata.name.as_str())
            && !rbac.contains_cluster_role_binding(&expected.metadata.name)
        {
            return true;
        }
    }
    false
}

/// Lease name for the HA controller-manager (upstream Kubernetes standard).
pub const CONTROLLER_MANAGER_LEASE_NAME: &str = "kube-controller-manager";
/// Lease name for the HA scheduler (upstream Kubernetes standard).
pub const SCHEDULER_LEASE_NAME: &str = "kube-scheduler";
/// Namespace of both HA leader-election Leases
/// (`LeaderElectionConfig::kube_system`).
const LEASE_NAMESPACE: &str = "kube-system";

const HA_BOOTSTRAP_POLL: Duration = Duration::from_millis(100);
const HA_BOOTSTRAP_RETRY_MAX: Duration = Duration::from_millis(500);
/// Consecutive completed pre-marker audits whose head-fenced marker create
/// lost to a concurrent write before admission fails closed (each one already
/// scanned every Secret; a store that never stops moving needs an operator).
const HA_MARKER_MAX_REAUDITS: u32 = 8;
/// Backoff ceiling of the per-term `default/kubernetes` endpoint reconciler.
const ENDPOINTS_RETRY_MAX: Duration = Duration::from_secs(2);

/// Blocks HA startup (cancellably) until the durable cluster Secrets
/// encryption marker exists in the replicated store and MATCHES this voter's
/// KMS configuration; the Raft leader of a brand-new cluster compare-and-creates
/// it from its own configuration first.
///
/// # Errors
/// Fails closed with [`crate::ErrorKind::Config`] on any encryption drift (KMS
/// dropped, different key / provider, or KMS added to a plaintext cluster), or
/// [`crate::ErrorKind::Cancelled`] when `shutdown` fires first.
pub(crate) async fn admit_encryption_marker(
    store: &ServerStore,
    ha_store: &HaRaftStore,
    shutdown: &mut ShutdownSignal,
) -> Result<(), ServerError> {
    let mut backoff = HA_BOOTSTRAP_POLL;
    let mut reaudits = 0_u32;
    loop {
        if shutdown.is_triggered() {
            return Err(err_cancelled(
                "startup cancelled while verifying the cluster Secrets encryption marker",
            ));
        }
        let is_leader = ha_store.leader_hint() == ha_store.id();
        // Every store call inside the attempt (each Secret audit page included)
        // is individually bounded by `MARKER_RPC_TIMEOUT`; the multi-page
        // audit as a whole is NOT, so a large healthy R1 store always finishes.
        let attempt = tokio::select! {
            () = shutdown.cancelled() => {
                return Err(err_cancelled(
                    "startup cancelled while verifying the cluster Secrets encryption marker",
                ));
            }
            r = Box::pin(check_or_init_encryption_marker(store, is_leader)) => r?,
        };
        match attempt {
            EncryptionMarkerCheck::Verified => return Ok(()),
            EncryptionMarkerCheck::Pending => reaudits = 0,
            EncryptionMarkerCheck::Raced => {
                reaudits += 1;
                if reaudits >= HA_MARKER_MAX_REAUDITS {
                    return Err(err_storage(format!(
                        "Secrets encryption upgrade: {reaudits} consecutive pre-marker Secret audits completed but every head-fenced marker create lost to a concurrent store write; refusing to start (stop writers to the store, then restart)"
                    )));
                }
            }
        }
        tokio::select! {
            () = shutdown.cancelled() => {
                return Err(err_cancelled(
                    "startup cancelled while verifying the cluster Secrets encryption marker",
                ));
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(HA_BOOTSTRAP_RETRY_MAX);
    }
}

/// Both HA Lease electors plus validated scheduler options, constructed BEFORE
/// startup returns so construction errors fail startup.
pub(crate) struct HaElectors {
    controller_manager: LeaseElector<AuditingLoopback<ServerStore>>,
    scheduler: LeaseElector<AuditingLoopback<ServerStore>>,
    scheduler_options: SchedulerOptions,
}

/// Builds the `kube-system/kube-controller-manager` and
/// `kube-system/kube-scheduler` [`LeaseElector`]s and the scheduler options,
/// propagating every construction / validation error.
///
/// # Errors
/// [`crate::ErrorKind::Config`] if either elector or the scheduler options
/// reject the configuration.
pub(crate) fn build_ha_electors(
    config: &ServerConfig,
    ha_cfg: &HaClusterConfig,
    loopback: &AuditingLoopback<ServerStore>,
) -> Result<HaElectors, ServerError> {
    let holder_id = format!("node-{}-{}", ha_cfg.node_id, config.node_name);
    let jitter_base = ha_cfg
        .node_id
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(u64::from(std::process::id()));
    let cm_cfg = ha_cfg
        .leader_election_config(CONTROLLER_MANAGER_LEASE_NAME, holder_id.clone())
        .with_release_on_cancel(false)
        .with_request_context(RequestContext::new(Identity::kube_controller_manager()))
        .with_jitter_seed(jitter_base ^ 0x1111_2222_3333_4444);
    let controller_manager = LeaseElector::new(loopback.clone(), cm_cfg).map_err(|e| {
        err_config(format!(
            "construct Lease elector kube-system/{CONTROLLER_MANAGER_LEASE_NAME}: {e}"
        ))
    })?;
    let sched_cfg = ha_cfg
        .leader_election_config(SCHEDULER_LEASE_NAME, holder_id)
        .with_release_on_cancel(false)
        .with_request_context(RequestContext::new(Identity::kube_scheduler()))
        .with_jitter_seed(jitter_base ^ 0x5555_6666_7777_8888);
    let scheduler = LeaseElector::new(loopback.clone(), sched_cfg).map_err(|e| {
        err_config(format!(
            "construct Lease elector kube-system/{SCHEDULER_LEASE_NAME}: {e}"
        ))
    })?;
    let allowed_node =
        (!config.disable_agent && config.agent_join.is_none()).then(|| config.node_name.clone());
    let scheduler_options = SchedulerOptions {
        allowed_node,
        volume_binding: Some(VolumeBindingOptions::default()),
        preemption: Some(PreemptionOptions {
            watch_pdbs: true,
            watch_priority_classes: false,
        }),
        dra: Some(DraOptions::default()),
        ..SchedulerOptions::default()
    };
    scheduler_options
        .validate()
        .map_err(|e| err_config(format!("invalid HA scheduler options: {e}")))?;
    Ok(HaElectors {
        controller_manager,
        scheduler,
        scheduler_options,
    })
}

/// `--disable-agent` only: the number of `User` `system:node:*` subjects (node
/// credentials, e.g. the retired local node of an R1 cluster first booted WITH
/// the agent) still bound by `ClusterRoleBinding/system:node` in `rbac`. Always
/// `0` when the local agent is enabled. `rbac` is left unchanged.
fn retired_node_subjects(rbac: &mut RbacObjectCache, config: &ServerConfig) -> usize {
    if !config.disable_agent {
        return 0;
    }
    let Some(crb) = rbac.remove_cluster_role_binding("system:node") else {
        return 0;
    };
    let retired = crb
        .subjects
        .iter()
        .filter(|s| s.kind == "User" && s.name.starts_with(NODE_USER_PREFIX))
        .count();
    rbac.upsert_cluster_role_binding(crb);
    retired
}

/// RAII flag guard: sets `flag` to `true` while a leadership term is active and
/// resets it to `false` on every exit path (normal return, cancellation, panic).
struct LeadingGuard(Arc<AtomicBool>);

impl LeadingGuard {
    fn enter(flag: Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for LeadingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Inputs for [`run_ha_bringup`].
pub(crate) struct HaBringupArgs {
    pub(crate) config: ServerConfig,
    pub(crate) ha_store: Arc<HaRaftStore>,
    pub(crate) store: ServerStore,
    pub(crate) pipeline: Arc<ApiPipeline<ServerStore>>,
    pub(crate) loopback: AuditingLoopback<ServerStore>,
    pub(crate) bootstrap_loopback: AuditingLoopback<ServerStore>,
    pub(crate) audit: Arc<AuditSink>,
    pub(crate) bootstrap_gate: BootstrapPhaseGate,
    pub(crate) rbac_publisher: Arc<RbacSnapshotPublisher>,
    pub(crate) rbac_syncer_healthy: Arc<AtomicBool>,
    pub(crate) admission_syncer_healthy: Arc<AtomicBool>,
    pub(crate) bootstrap_reconciled: Arc<AtomicBool>,
    pub(crate) controllers_leading: Arc<AtomicBool>,
    pub(crate) scheduler_leading: Arc<AtomicBool>,
    pub(crate) component_health: Arc<ComponentHealthTracker>,
    pub(crate) root_ca_pem: String,
    pub(crate) csr_ca: Option<Arc<ClusterCa>>,
    pub(crate) apiserver_port: u16,
    pub(crate) electors: HaElectors,
    pub(crate) bg_signal: ShutdownSignal,
}

/// Coordinates HA cluster bootstrap, RBAC snapshot sync, `/readyz` readiness,
/// and Lease-fenced controller-manager & scheduler tasks until `args.bg_signal`
/// triggers, then drains every spawned task and releases any held Leases cleanly.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) async fn run_ha_bringup(args: Box<HaBringupArgs>) {
    let HaBringupArgs {
        config,
        ha_store,
        store,
        pipeline,
        loopback,
        bootstrap_loopback,
        audit,
        bootstrap_gate,
        rbac_publisher,
        rbac_syncer_healthy,
        admission_syncer_healthy,
        bootstrap_reconciled,
        controllers_leading,
        scheduler_leading,
        component_health,
        root_ca_pem,
        csr_ca,
        apiserver_port,
        electors,
        mut bg_signal,
    } = *args;

    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut rbac_syncer_started = false;
    let mut rbac_ready_rx: Option<oneshot::Receiver<bool>> = None;

    // Phase 1: Wait for Raft quorum, reconcile bootstrap (leader writes; followers
    // observe `BootstrapPlan::Steady`), and publish the initial authoritative RBAC
    // snapshot.
    let mut backoff = HA_BOOTSTRAP_POLL;
    loop {
        if bg_signal.is_triggered() {
            drain_join_set(&mut tasks).await;
            return;
        }
        let startup_rbac = tokio::select! {
            () = bg_signal.cancelled() => {
                drain_join_set(&mut tasks).await;
                return;
            }
            res = Box::pin(load_rbac_for_startup(&store)) => res,
        };
        let migrations_pending = match &startup_rbac {
            Ok(StartupRbac::Loaded(rbac, BootstrapPlan::Steady)) => {
                Box::pin(rbac_migrations_pending(&store, rbac)).await
            }
            _ => false,
        };
        match startup_rbac {
            Ok(StartupRbac::Loaded(_rbac, BootstrapPlan::Steady)) if migrations_pending => {
                // An already bootstrapped cluster restarted on a binary with
                // newer one-time RBAC migrations (`rbac_migration::MIGRATIONS`,
                // e.g. the grants of controllers this binary runs): ONLY the
                // Raft leader applies them, through the same `Steady`
                // bootstrap a single-node server runs on every boot (it
                // creates nothing else that is absent). EVERY voter keeps
                // re-checking until the replicated marker is current before
                // publishing its snapshot / readiness, so no controller runs
                // without its grant. A leader on an older binary leaves the
                // marker alone; the voters wait for the next leader.
                if ha_store.leader_hint() == ha_store.id() {
                    let _active = bootstrap_gate.activate();
                    let _outcome = tokio::select! {
                        () = bg_signal.cancelled() => {
                            drain_join_set(&mut tasks).await;
                            return;
                        }
                        res = Box::pin(bootstrap_cluster_with_outcome(
                            &bootstrap_loopback,
                            &store,
                            &config,
                            apiserver_port,
                            BootstrapPlan::Steady,
                        )) => res,
                    };
                }
            }
            Ok(StartupRbac::Loaded(mut rbac, BootstrapPlan::Steady)) => {
                // Already bootstrapped (steady-state follower or cluster restart).
                // Under `--disable-agent` the loaded snapshot must NOT still bind
                // a retired `system:node:<name>` credential (an R1 cluster first
                // booted WITH the local agent): the Raft leader strips it, and
                // EVERY voter (leader included) re-loads until the replicated
                // binding is observed clean before publishing / readiness.
                if retired_node_subjects(&mut rbac, &config) == 0 {
                    let loaded_rev = store.current_revision();
                    rbac_publisher.publish(&rbac, loaded_rev);
                    bootstrap_reconciled.store(true, Ordering::Release);
                    break;
                }
                if ha_store.leader_hint() == ha_store.id() {
                    let _active = bootstrap_gate.activate();
                    let _stripped = tokio::select! {
                        () = bg_signal.cancelled() => {
                            drain_join_set(&mut tasks).await;
                            return;
                        }
                        res = Box::pin(reconcile_steady_system_node_binding(
                            &bootstrap_loopback,
                            &config,
                        )) => res,
                    };
                }
            }
            Ok(StartupRbac::Loaded(_rbac, plan)) => {
                // Cluster needs first-boot / upgrade bootstrap: ONLY the Raft leader
                // writes so followers never race or error with NotLeader.
                if ha_store.leader_hint() == ha_store.id() {
                    let outcome = {
                        let _active = bootstrap_gate.activate();
                        tokio::select! {
                            () = bg_signal.cancelled() => {
                                drain_join_set(&mut tasks).await;
                                return;
                            }
                            res = Box::pin(bootstrap_cluster_with_outcome(
                                &bootstrap_loopback,
                                &store,
                                &config,
                                apiserver_port,
                                plan,
                            )) => res,
                        }
                    };
                    // A pending `default/kubernetes` slice finalization is
                    // finished by the controller-manager term's endpoint
                    // reconciler (which re-runs on every term).
                    if outcome.is_ok() {
                        if let Ok((cache, rev)) =
                            Box::pin(load_rbac_snapshot_from_store(&store)).await
                        {
                            rbac_publisher.publish(&cache, rev);
                            bootstrap_reconciled.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            }
            Ok(StartupRbac::Corrupt { .. }) => {
                // Corrupt persisted RBAC: start the live RBAC syncer once so a
                // `system:masters` admin can repair it over HTTPS, then re-check.
                if !rbac_syncer_started {
                    let (tx, rx) = oneshot::channel();
                    rbac_ready_rx = Some(rx);
                    tasks.spawn(run_rbac_syncer_with_source(
                        store.clone(),
                        store.clone(),
                        Arc::clone(&rbac_publisher),
                        Arc::clone(&rbac_syncer_healthy),
                        Some(tx),
                        bg_signal.clone(),
                    ));
                    rbac_syncer_started = true;
                }
            }
            Err(_) => {
                // Quorum still forming or leader election in progress.
            }
        }
        tokio::select! {
            () = bg_signal.cancelled() => {
                drain_join_set(&mut tasks).await;
                return;
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(HA_BOOTSTRAP_RETRY_MAX);
    }
    drop(bootstrap_loopback);

    // Phase 2: Ensure live RBAC syncer is running and wait for its first healthy
    // consistent snapshot + watch subscription before flipping `/readyz` to `200`.
    if !rbac_syncer_started {
        let (tx, rx) = oneshot::channel();
        rbac_ready_rx = Some(rx);
        tasks.spawn(run_rbac_syncer_with_source(
            store.clone(),
            store.clone(),
            Arc::clone(&rbac_publisher),
            Arc::clone(&rbac_syncer_healthy),
            Some(tx),
            bg_signal.clone(),
        ));
    }
    if let Some(rx) = rbac_ready_rx {
        let ok = tokio::select! {
            () = bg_signal.cancelled() => false,
            res = rx => matches!(res, Ok(true)),
        };
        if !ok {
            drain_join_set(&mut tasks).await;
            return;
        }
    }

    let (admission_tx, admission_rx) = oneshot::channel();
    tasks.spawn(run_admission_config_sync(
        store.clone(),
        Arc::clone(&pipeline),
        Arc::clone(&admission_syncer_healthy),
        Some(admission_tx),
        bg_signal.clone(),
    ));
    let admission_ok = tokio::select! {
        () = bg_signal.cancelled() => false,
        res = admission_rx => matches!(res, Ok(true)),
    };
    if !admission_ok {
        drain_join_set(&mut tasks).await;
        return;
    }

    // Reload persisted CRDs and reconcile any uninitialized ResourceQuotas
    // before flipping `/readyz` to `200 ok`.
    let _retried_lazily = pipeline.load_crds().await;
    if ha_store.leader_hint() == ha_store.id() {
        let _ignored = Box::pin(pipeline.reconcile_uninitialized_quotas()).await;
    }

    // Bootstrap local APIServices and `kube-system/extension-apiserver-authentication`
    // before flipping `/readyz` to `200 ok`, retrying across transient leader
    // elections until cancelled.
    if config.enable_aggregation {
        let mut agg_backoff = HA_BOOTSTRAP_POLL;
        loop {
            let agg_res = tokio::select! {
                () = bg_signal.cancelled() => {
                    drain_join_set(&mut tasks).await;
                    return;
                }
                r = Box::pin(pipeline.bootstrap_aggregation()) => r,
            };
            if agg_res.is_ok() {
                break;
            }
            tokio::select! {
                () = bg_signal.cancelled() => {
                    drain_join_set(&mut tasks).await;
                    return;
                }
                () = tokio::time::sleep(agg_backoff) => {}
            }
            agg_backoff = (agg_backoff * 2).min(HA_BOOTSTRAP_RETRY_MAX);
        }
    }

    // Maintain bootstrap FlowSchemas / PriorityLevelConfigurations and load
    // them into live APF before flipping `/readyz` to `200 ok`, retrying across
    // transient leader elections until cancelled.
    {
        let mut apf_backoff = HA_BOOTSTRAP_POLL;
        loop {
            let apf_res = tokio::select! {
                () = bg_signal.cancelled() => {
                    drain_join_set(&mut tasks).await;
                    return;
                }
                r = Box::pin(pipeline.flowcontrol_pass(true)) => r,
            };
            if apf_res.is_ok() {
                break;
            }
            tokio::select! {
                () = bg_signal.cancelled() => {
                    drain_join_set(&mut tasks).await;
                    return;
                }
                () = tokio::time::sleep(apf_backoff) => {}
            }
            apf_backoff = (apf_backoff * 2).min(HA_BOOTSTRAP_RETRY_MAX);
        }
    }
    tasks.spawn(run_flowcontrol(Arc::clone(&pipeline), bg_signal.clone()));

    // Flip `/readyz` from `503` -> `200 ok` on this voter (both leader and
    // followers serve linearizable ReadIndex reads and watches).
    pipeline.mark_ready();

    // Phase 3: Start Lease-fenced controller-manager (`kube-system/kube-controller-manager`)
    // and Lease-fenced scheduler (`kube-system/kube-scheduler`) with the electors
    // constructed (and validated) before startup returned.
    let HaElectors {
        controller_manager: cm_elector,
        scheduler: sched_elector,
        scheduler_options,
    } = electors;
    let service_alloc = config.service_alloc_config();
    let cm_args = Arc::new(ControllerTermArgs {
        endpoints_loopback: kubernetes_service_endpoints_loopback(&store, service_alloc, &audit),
        cidr_loopback: default_service_cidr_reconciler_loopback(&store, &audit),
        pipeline: Arc::clone(&pipeline),
        config,
        store,
        loopback: loopback.clone(),
        component_health: Arc::clone(&component_health),
        root_ca_pem,
        csr_ca,
        apiserver_port,
        leading_flag: Arc::clone(&controllers_leading),
    });
    let cm_sig = bg_signal.clone();
    tasks.spawn(async move {
        let _res = cm_elector
            .run_loop(cm_sig, move |term| {
                let args = Arc::clone(&cm_args);
                async move {
                    Box::pin(run_controller_manager_term(term, args)).await;
                }
            })
            .await;
        let _released = cm_elector.release().await;
    });

    let sched_sig = bg_signal.clone();
    tasks.spawn(async move {
        let _res = sched_elector
            .run_loop(sched_sig, move |term| {
                let fenced = LeaseFencedClient::new(
                    loopback.clone(),
                    term.clone(),
                    LEASE_NAMESPACE,
                    SCHEDULER_LEASE_NAME,
                );
                let opts = scheduler_options.clone();
                let leading_flag = Arc::clone(&scheduler_leading);
                let health = Arc::clone(&component_health);
                async move {
                    let _guard = LeadingGuard::enter(leading_flag);
                    let sched_alive = health.start_scheduler();
                    let _health_guard = ComponentTaskGuard(sched_alive);
                    match Scheduler::new(fenced, opts) {
                        Ok(scheduler) => {
                            let _stats = scheduler.run(term.shutdown_signal()).await;
                        }
                        // Options were validated before startup; never hold the
                        // Lease without scheduling.
                        Err(_invalid) => term.revoke(),
                    }
                }
            })
            .await;
        let _released = sched_elector.release().await;
    });

    bg_signal.cancelled().await;
    drain_join_set(&mut tasks).await;
}

struct ControllerTermArgs {
    config: ServerConfig,
    store: ServerStore,
    pipeline: Arc<ApiPipeline<ServerStore>>,
    loopback: AuditingLoopback<ServerStore>,
    /// Private loopback authorized ONLY for `default/kubernetes` Service /
    /// Endpoints / EndpointSlice (see `KubernetesServiceEndpointsAuthorizer`).
    endpoints_loopback: AuditingLoopback<ServerStore>,
    /// Private loopback authorized ONLY for `ServiceCIDR/kubernetes`
    /// (see `DefaultServiceCidrReconcilerAuthorizer`).
    cidr_loopback: AuditingLoopback<ServerStore>,
    component_health: Arc<ComponentHealthTracker>,
    root_ca_pem: String,
    csr_ca: Option<Arc<ClusterCa>>,
    apiserver_port: u16,
    leading_flag: Arc<AtomicBool>,
}

/// Re-publishes `default/kubernetes` Service / Endpoints / EndpointSlice for
/// this voter's listener at the start of every controller-manager term
/// (retrying while the term lasts), then finishes any pending owned-slice
/// finalization.
async fn reconcile_kubernetes_endpoints_for_term(
    client: LeaseFencedClient<AuditingLoopback<ServerStore>>,
    store: ServerStore,
    config: ServerConfig,
    apiserver_port: u16,
    mut shutdown: ShutdownSignal,
) {
    let mut backoff = HA_BOOTSTRAP_POLL;
    let pending = loop {
        let res = tokio::select! {
            () = shutdown.cancelled() => return,
            r = Box::pin(reconcile_kubernetes_service_endpoints(&client, &config, apiserver_port)) => r,
        };
        if let Ok(pending) = res {
            break pending;
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(ENDPOINTS_RETRY_MAX);
    };
    if let Some(pending) = pending {
        Box::pin(run_kubernetes_endpoint_slice_reconciler(
            store, client, pending, shutdown,
        ))
        .await;
    }
}

async fn run_controller_manager_term(term: LeaseTerm, args: Arc<ControllerTermArgs>) {
    let _guard = LeadingGuard::enter(Arc::clone(&args.leading_flag));
    let term_ctl = ShutdownController::new();
    let term_sig = term_ctl.signal();
    let mut term_tasks: JoinSet<()> = JoinSet::new();
    // Every mutation of every term task is checked against THIS term
    // immediately before dispatch (fails closed once revoked / expired) AND
    // fenced on the term's Lease `mod_rev` atomically at the store commit.
    let fenced = LeaseFencedClient::new(
        args.loopback.clone(),
        term.clone(),
        LEASE_NAMESPACE,
        CONTROLLER_MANAGER_LEASE_NAME,
    );

    // Publish THIS voter's apiserver address behind `default/kubernetes` so
    // in-cluster clients follow Lease takeover.
    term_tasks.spawn(Box::pin(reconcile_kubernetes_endpoints_for_term(
        LeaseFencedClient::new(
            args.endpoints_loopback.clone(),
            term.clone(),
            LEASE_NAMESPACE,
            CONTROLLER_MANAGER_LEASE_NAME,
        ),
        args.store.clone(),
        args.config.clone(),
        args.apiserver_port,
        term_sig.clone(),
    )));

    // Maintain the cluster's default `ServiceCIDR/kubernetes` under the
    // active controller-manager Lease term.
    term_tasks.spawn(run_default_service_cidr_reconciler(
        args.store.clone(),
        LeaseFencedClient::new(
            args.cidr_loopback.clone(),
            term.clone(),
            LEASE_NAMESPACE,
            CONTROLLER_MANAGER_LEASE_NAME,
        ),
        args.config.default_service_cidrs(),
        term_sig.clone(),
    ));

    // Default ServiceAccount controller.
    term_tasks.spawn(run_default_sa_controller(
        fenced.clone(),
        args.config.automount_default_sa_token,
        term_sig.clone(),
    ));

    // DRA ResourceClaim lifecycle controller.
    term_tasks.spawn(run_resourceclaim_controller(
        fenced.clone(),
        term_sig.clone(),
    ));

    // DRA device taint eviction controller (KEP-5055, default-on upstream).
    term_tasks.spawn(run_device_taint_eviction_controller(
        fenced.clone(),
        term_sig.clone(),
    ));

    // ClusterRole aggregation controller (upstream default-on).
    term_tasks.spawn(run_clusterrole_aggregation_controller(
        fenced.clone(),
        term_sig.clone(),
    ));

    // Node lifecycle controller (only when managing a local node or joined agents;
    // skipped in `--disable-agent` control-plane-only mode without agent join so
    // externally mirrored Nodes are never cordoned as abandoned single-node).
    if !args.config.disable_agent || args.config.agent_join.is_some() {
        let local_name = if args.config.disable_agent {
            String::new()
        } else {
            args.config.node_name.clone()
        };
        let health = if args.config.enable_controllers {
            NodeHealthOwner::NodeLifecycle
        } else {
            NodeHealthOwner::Server
        };
        term_tasks.spawn(run_node_controller_with_join(
            fenced.clone(),
            local_name,
            args.config.pod_cidr,
            args.config.agent_join.as_ref().map(|j| j.node_lease_grace),
            health,
            None,
            term_sig.clone(),
        ));
    }

    if let (Some(ca), Some(csr_cfg)) = (args.csr_ca.clone(), args.config.csr_controller_config()) {
        term_tasks.spawn(run_csr_controller(
            fenced.clone(),
            ca,
            csr_cfg,
            None,
            term_sig.clone(),
        ));
    }

    if args.config.agent_join.is_some() {
        term_tasks.spawn(run_endpointslice_controller(
            fenced.clone(),
            RequestContext::new(endpointslice_controller_identity())
                .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ENDPOINTSLICE_WORKERS,
            None,
            term_sig.clone(),
        ));
    }

    let controllers = TermControllers::start(&args, &fenced, &term).await;

    // Wait until this Lease term is revoked, expires, or server shutdown fires.
    term.wait_until_lost().await;
    term_ctl.shutdown();
    controllers.shutdown().await;
    while term_tasks.join_next().await.is_some() {}
}

type HaFencedClient = LeaseFencedClient<AuditingLoopback<ServerStore>>;

#[derive(Default)]
struct TermControllers {
    core_mgr: Option<rk_controller_manager::ManagerHandle>,
    storage_protection: Option<StorageProtectionHandle<HaFencedClient>>,
    volume_controllers: Option<VolumeControllersHandle<HaFencedClient>>,
}

impl TermControllers {
    async fn start(args: &ControllerTermArgs, fenced: &HaFencedClient, term: &LeaseTerm) -> Self {
        if !args.config.enable_controllers {
            return Self::default();
        }
        let Ok(mgr) = start_core_controllers(
            &args.config,
            fenced,
            &args.pipeline,
            &args.root_ca_pem,
            args.config.hpa_metrics.clone(),
        ) else {
            // Never hold the Lease without running the controllers: give
            // it up so a healthy standby can take over.
            term.revoke();
            return Self::default();
        };
        let Ok(sp) = start_storage_protection_controllers(fenced) else {
            let _report = Box::pin(mgr.shutdown()).await;
            term.revoke();
            return Self::default();
        };
        let Ok(vc) = start_volume_controllers(fenced) else {
            Box::pin(sp.shutdown()).await;
            let _report = Box::pin(mgr.shutdown()).await;
            term.revoke();
            return Self::default();
        };
        args.component_health.attach_controller_manager(vec![
            mgr.liveness(),
            sp.liveness(),
            vc.liveness(),
        ]);
        Self {
            core_mgr: Some(mgr),
            storage_protection: Some(sp),
            volume_controllers: Some(vc),
        }
    }

    async fn shutdown(self) {
        if let Some(vc) = self.volume_controllers {
            Box::pin(vc.shutdown()).await;
        }
        if let Some(sp) = self.storage_protection {
            Box::pin(sp.shutdown()).await;
        }
        if let Some(mgr) = self.core_mgr {
            let _report = Box::pin(mgr.shutdown()).await;
        }
    }
}

async fn drain_join_set(tasks: &mut JoinSet<()>) {
    while tasks.join_next().await.is_some() {}
}
