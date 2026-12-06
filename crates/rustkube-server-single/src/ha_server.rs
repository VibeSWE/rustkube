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
//! `Lease/kube-system/kube-scheduler` runs `rk-scheduler`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_apiserver::ApiPipeline;
use rk_authn::ClusterCa;
use rk_client_api::{Identity, RequestContext};
use rk_controller_manager::csr::run_csr_controller;
use rk_controller_manager::endpointslice::{
    endpointslice_controller_identity, run_endpointslice_controller,
};
use rk_controller_runtime::{LeaderElectionConfig, LeaseElector, LeaseTerm};
use rk_informer::{ShutdownController, ShutdownSignal};
use rk_raft_store::ha::HaRaftStore;
use rk_scheduler::{Scheduler, SchedulerOptions};
use rk_store_api::KvStore as _;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

use crate::audit::{AuditSink, AuditingLoopback};
use crate::authz::{
    BootstrapPhaseGate, BootstrapPlan, StartupRbac, load_rbac_for_startup,
    load_rbac_snapshot_from_store,
};
use crate::bootstrap::{
    BootstrapOutcome, bootstrap_cluster_with_outcome, run_kubernetes_endpoint_slice_reconciler,
};
use crate::config::{HaClusterConfig, ServerConfig};
use crate::controllers::{
    RbacSnapshotPublisher, run_default_sa_controller, run_node_controller_with_join,
    run_rbac_syncer_with_source,
};
use crate::server::{
    ENDPOINTSLICE_WORKERS, kubernetes_slice_reconciler_loopback, start_core_controllers,
};
use crate::store::ServerStore;

/// Lease name for the HA controller-manager (upstream Kubernetes standard).
pub const CONTROLLER_MANAGER_LEASE_NAME: &str = "kube-controller-manager";
/// Lease name for the HA scheduler (upstream Kubernetes standard).
pub const SCHEDULER_LEASE_NAME: &str = "kube-scheduler";

const HA_BOOTSTRAP_POLL: Duration = Duration::from_millis(100);
const HA_BOOTSTRAP_RETRY_MAX: Duration = Duration::from_millis(500);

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
    pub(crate) ha_cfg: HaClusterConfig,
    pub(crate) ha_store: Arc<HaRaftStore>,
    pub(crate) store: ServerStore,
    pub(crate) pipeline: Arc<ApiPipeline<ServerStore>>,
    pub(crate) loopback: AuditingLoopback<ServerStore>,
    pub(crate) bootstrap_loopback: AuditingLoopback<ServerStore>,
    pub(crate) audit: Arc<AuditSink>,
    pub(crate) bootstrap_gate: BootstrapPhaseGate,
    pub(crate) rbac_publisher: Arc<RbacSnapshotPublisher>,
    pub(crate) rbac_syncer_healthy: Arc<AtomicBool>,
    pub(crate) bootstrap_reconciled: Arc<AtomicBool>,
    pub(crate) controllers_leading: Arc<AtomicBool>,
    pub(crate) scheduler_leading: Arc<AtomicBool>,
    pub(crate) root_ca_pem: String,
    pub(crate) csr_ca: Option<Arc<ClusterCa>>,
    pub(crate) apiserver_port: u16,
    pub(crate) bg_signal: ShutdownSignal,
}

/// Coordinates HA cluster bootstrap, RBAC snapshot sync, `/readyz` readiness,
/// and Lease-fenced controller-manager & scheduler tasks until `args.bg_signal`
/// triggers, then drains every spawned task and releases any held Leases cleanly.
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
pub(crate) async fn run_ha_bringup(args: Box<HaBringupArgs>) {
    let HaBringupArgs {
        config,
        ha_cfg,
        ha_store,
        store,
        pipeline,
        loopback,
        bootstrap_loopback,
        audit,
        bootstrap_gate,
        rbac_publisher,
        rbac_syncer_healthy,
        bootstrap_reconciled,
        controllers_leading,
        scheduler_leading,
        root_ca_pem,
        csr_ca,
        apiserver_port,
        mut bg_signal,
    } = *args;

    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut rbac_syncer_started = false;
    let mut rbac_ready_rx: Option<oneshot::Receiver<bool>> = None;

    // Phase 1: Wait for Raft quorum, reconcile bootstrap (leader writes; followers
    // observe `BootstrapPlan::Steady`), and publish the initial authoritative RBAC
    // snapshot.
    let mut backoff = HA_BOOTSTRAP_POLL;
    let bootstrap_outcome: BootstrapOutcome = loop {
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
        match startup_rbac {
            Ok(StartupRbac::Loaded(rbac, BootstrapPlan::Steady)) => {
                // Already bootstrapped (steady-state follower or cluster restart).
                let loaded_rev = store.current_revision();
                rbac_publisher.publish(&rbac, loaded_rev);
                bootstrap_reconciled.store(true, Ordering::Release);
                break BootstrapOutcome::default();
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
                    if let Ok(outcome) = outcome {
                        if let Ok((cache, rev)) =
                            Box::pin(load_rbac_snapshot_from_store(&store)).await
                        {
                            rbac_publisher.publish(&cache, rev);
                            bootstrap_reconciled.store(true, Ordering::Release);
                            break outcome;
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
    };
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

    // Flip `/readyz` from `503` -> `200 ok` on this voter (both leader and
    // followers serve linearizable ReadIndex reads and watches).
    pipeline.mark_ready();

    // Phase 3: Start Lease-fenced controller-manager (`kube-system/kube-controller-manager`)
    // and Lease-fenced scheduler (`kube-system/kube-scheduler`).
    let holder_id = format!("node-{}-{}", ha_cfg.node_id, config.node_name);
    let jitter_base = ha_cfg
        .node_id
        .wrapping_mul(0x9e37_79b9_7f4a_7c15)
        .wrapping_add(u64::from(std::process::id()));

    let cm_cfg =
        LeaderElectionConfig::kube_system(CONTROLLER_MANAGER_LEASE_NAME, holder_id.clone())
            .with_timings(
                ha_cfg.lease_duration,
                ha_cfg.renew_deadline,
                ha_cfg.retry_period,
            )
            .with_release_on_cancel(false)
            .with_request_context(RequestContext::new(Identity::kube_controller_manager()))
            .with_jitter_seed(jitter_base ^ 0x1111_2222_3333_4444);

    if let Ok(cm_elector) = LeaseElector::new(loopback.clone(), cm_cfg) {
        let cm_args = ControllerTermArgs {
            config: config.clone(),
            store: store.clone(),
            loopback: loopback.clone(),
            audit: Arc::clone(&audit),
            root_ca_pem,
            csr_ca,
            pending_kubernetes_slice: bootstrap_outcome.pending_kubernetes_slice,
            leading_flag: Arc::clone(&controllers_leading),
        };
        let cm_sig = bg_signal.clone();
        tasks.spawn(async move {
            let cm_args = Arc::new(cm_args);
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
    }

    let sched_cfg = LeaderElectionConfig::kube_system(SCHEDULER_LEASE_NAME, holder_id)
        .with_timings(
            ha_cfg.lease_duration,
            ha_cfg.renew_deadline,
            ha_cfg.retry_period,
        )
        .with_release_on_cancel(false)
        .with_request_context(RequestContext::new(Identity::kube_scheduler()))
        .with_jitter_seed(jitter_base ^ 0x5555_6666_7777_8888);

    if let Ok(sched_elector) = LeaseElector::new(loopback.clone(), sched_cfg) {
        let agent_join = config.agent_join.is_some();
        let allowed_node = (!config.disable_agent && !agent_join).then(|| config.node_name.clone());
        let sched_sig = bg_signal.clone();
        tasks.spawn(async move {
            let _res = sched_elector
                .run_loop(sched_sig, move |term| {
                    let loopback = loopback.clone();
                    let allowed_node = allowed_node.clone();
                    let leading_flag = Arc::clone(&scheduler_leading);
                    async move {
                        let _guard = LeadingGuard::enter(leading_flag);
                        let opts = SchedulerOptions {
                            allowed_node,
                            ..SchedulerOptions::default()
                        };
                        if let Ok(scheduler) = Scheduler::new(loopback, opts) {
                            let _stats = scheduler.run(term.shutdown_signal()).await;
                        }
                    }
                })
                .await;
            let _released = sched_elector.release().await;
        });
    }

    bg_signal.cancelled().await;
    drain_join_set(&mut tasks).await;
}

struct ControllerTermArgs {
    config: ServerConfig,
    store: ServerStore,
    loopback: AuditingLoopback<ServerStore>,
    audit: Arc<AuditSink>,
    root_ca_pem: String,
    csr_ca: Option<Arc<ClusterCa>>,
    pending_kubernetes_slice: Option<crate::bootstrap::PendingKubernetesSlice>,
    leading_flag: Arc<AtomicBool>,
}

async fn run_controller_manager_term(term: LeaseTerm, args: Arc<ControllerTermArgs>) {
    let _guard = LeadingGuard::enter(Arc::clone(&args.leading_flag));
    let term_ctl = ShutdownController::new();
    let term_sig = term_ctl.signal();
    let mut term_tasks: JoinSet<()> = JoinSet::new();

    // Default ServiceAccount controller.
    term_tasks.spawn(run_default_sa_controller(
        args.loopback.clone(),
        args.config.automount_default_sa_token,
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
        term_tasks.spawn(run_node_controller_with_join(
            args.loopback.clone(),
            local_name,
            args.config.pod_cidr,
            args.config.agent_join.as_ref().map(|j| j.node_lease_grace),
            None,
            term_sig.clone(),
        ));
    }

    if let Some(pending) = args.pending_kubernetes_slice {
        let slice_loopback = kubernetes_slice_reconciler_loopback(&args.store, &args.audit);
        term_tasks.spawn(run_kubernetes_endpoint_slice_reconciler(
            args.store.clone(),
            slice_loopback,
            pending,
            term_sig.clone(),
        ));
    }

    if let (Some(ca), Some(csr_cfg)) = (args.csr_ca.clone(), args.config.csr_controller_config()) {
        term_tasks.spawn(run_csr_controller(
            args.loopback.clone(),
            ca,
            csr_cfg,
            None,
            term_sig.clone(),
        ));
    }

    if args.config.agent_join.is_some() {
        term_tasks.spawn(run_endpointslice_controller(
            args.loopback.clone(),
            RequestContext::new(endpointslice_controller_identity()),
            ENDPOINTSLICE_WORKERS,
            None,
            term_sig.clone(),
        ));
    }

    let core_mgr = if args.config.enable_controllers {
        start_core_controllers(&args.loopback, &args.root_ca_pem).ok()
    } else {
        None
    };

    // Wait until this Lease term is revoked, expires, or server shutdown fires.
    term.wait_until_lost().await;
    term_ctl.shutdown();
    if let Some(mgr) = core_mgr {
        let _report = Box::pin(mgr.shutdown()).await;
    }
    while term_tasks.join_next().await.is_some() {}
}

async fn drain_join_set(tasks: &mut JoinSet<()>) {
    while tasks.join_next().await.is_some() {}
}
