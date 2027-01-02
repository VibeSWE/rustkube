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
//! issue goes through an [`AuditingLoopback::with_lease_fence`] client bound to
//! the active term, so a reconciliation already in flight when the term is
//! revoked can never commit.
//! On every controller-manager term (bootstrap or takeover) the holder
//! re-publishes `Service/default/kubernetes` for its own apiserver listener
//! and creates any missing CoreDNS add-on object
//! (`crate::coredns::reconcile_for_term`). The Service's backends
//! (`Endpoints` / `EndpointSlice` `default/kubernetes`) list EVERY live
//! apiserver: each voter renews its own lease and reconciles them to the
//! union of the live leases ([`crate::apiserver_leases`]), independent of
//! any Lease term.
//!
//! Both electors campaign ONLY while this voter is the Raft leader
//! (`campaign_while_raft_leader`): voters forward follower writes to the
//! leader, so without this gate a follower could win a Lease and run every
//! controller write through an extra forwarding hop. When Raft leadership moves
//! (graceful hand-off on SIGTERM, check-quorum step-down) the old holder ends
//! its term and releases the Lease at once, so the new leader takes over after
//! one retry period instead of a full Lease duration. Correctness never depends
//! on this placement: every fenced write is still checked against the Lease
//! term on the Raft leader.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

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
use rk_store_api::{KvStore as _, Revision};
use tokio::sync::{oneshot, watch};
use tokio::task::JoinSet;

use crate::admission_sync::run_admission_config_sync_with_mask;
use crate::apiserver_leases::{ApiserverLeaseReconciler, run_apiserver_lease_reconciler};
use crate::audit::{AuditSink, AuditingLoopback};
use crate::authz::{
    BootstrapPhaseGate, BootstrapPlan, PREFIX_CLUSTERROLEBINDINGS, PREFIX_CLUSTERROLES,
    PREFIX_ROLEBINDINGS, PREFIX_ROLES, StartupRbac, load_rbac_for_startup,
    load_rbac_snapshot_from_store, read_rbac_migration_marker,
};
use crate::bootstrap::{
    bootstrap_cluster_with_outcome, reconcile_kubernetes_service,
    reconcile_steady_system_node_binding, run_default_service_cidr_reconciler,
};
use crate::config::{HaClusterConfig, ServerConfig};
use crate::controllers::{
    NodeHealthOwner, RbacSnapshotPublisher, RbacSnapshotSource, run_default_sa_controller,
    run_dra_controllers, run_node_controller_with_join, run_rbac_syncer_with_source,
};
use crate::error::{ServerError, err_cancelled, err_config, err_storage};
use crate::kubelet_env::NodeClient;
use crate::server::{
    ComponentHealthTracker, ComponentTaskGuard, ENDPOINTSLICE_WORKERS, coredns_addon_loopback,
    default_service_cidr_reconciler_loopback, kubernetes_service_endpoints_loopback_shared,
    run_flowcontrol, run_legacy_token_tracking_controller, runs_standalone_endpointslice,
    start_core_controllers,
};
use crate::storage_protection::{StorageProtectionHandle, start_storage_protection_controllers};
use crate::store::{EncryptionMarkerCheck, ServerStore, check_ha_encryption_marker};
use crate::volume_controllers::{
    StorageSnapshotSlot, VolumeControllersHandle, start_volume_controllers,
};

/// Shared diagnostic detail reported by `/readyz` while `!pipeline.is_ready()`.
///
/// Steady-state ready requests never touch the lock (`readyz_degraded_reason`
/// checks `pipeline.is_ready()` first).
#[derive(Debug, Default)]
pub(crate) struct StartupStatus(RwLock<Option<String>>);

impl StartupStatus {
    pub(crate) fn new() -> Self {
        Self(RwLock::new(None))
    }

    /// Updates the current startup diagnostic detail (no-op when unchanged).
    pub(crate) fn set(&self, reason: impl Into<String>) {
        let next = reason.into();
        if let Ok(guard) = self.0.read() {
            if guard.as_deref() == Some(next.as_str()) {
                return;
            }
        }
        if let Ok(mut guard) = self.0.write() {
            *guard = Some(next);
        }
    }

    /// Clears the diagnostic detail once startup completes.
    pub(crate) fn clear(&self) {
        if let Ok(guard) = self.0.read() {
            if guard.is_none() {
                return;
            }
        }
        if let Ok(mut guard) = self.0.write() {
            *guard = None;
        }
    }

    /// Current startup diagnostic detail, if any.
    pub(crate) fn get(&self) -> Option<String> {
        self.0.read().ok().and_then(|g| g.clone())
    }
}

/// Result of inspecting the store's persisted RBAC migration marker against
/// this binary's [`crate::rbac_migration::MIGRATIONS`].
#[derive(Debug, PartialEq, Eq)]
enum PendingRbacMigrations {
    /// Store is already at (or ahead of) this binary's latest migration marker.
    None,
    /// Ordered migration markers still to be applied by an upgraded Raft leader.
    Pending(Vec<&'static str>),
    /// Reading the migration marker failed (fail closed and retry).
    ReadError,
}

impl PendingRbacMigrations {
    const fn is_pending(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Inspects the store's RBAC migration marker against this binary's
/// [`crate::rbac_migration::MIGRATIONS`] (an unreadable marker counts as
/// pending: the caller re-checks after its backoff).
async fn pending_rbac_migrations<S: rk_store_api::KvStore>(store: &S) -> PendingRbacMigrations {
    match read_rbac_migration_marker(store).await {
        Ok(marker) => {
            let names = crate::rbac_migration::pending_markers(marker.as_deref());
            if names.is_empty() {
                PendingRbacMigrations::None
            } else {
                PendingRbacMigrations::Pending(names)
            }
        }
        Err(_) => PendingRbacMigrations::ReadError,
    }
}

/// Human-readable `/readyz` diagnostic when HA bringup is waiting on pending
/// RBAC migrations.
fn format_pending_migrations_reason(
    self_id: u64,
    leader: u64,
    pending: &PendingRbacMigrations,
) -> String {
    match pending {
        PendingRbacMigrations::Pending(names) => {
            let list = names.join(", ");
            if leader == self_id {
                format!("applying pending RBAC migrations as Raft leader (node {self_id}): {list}")
            } else if leader == 0 {
                format!("waiting for Raft leader election to apply pending RBAC migrations: {list}")
            } else {
                format!(
                    "waiting for leader (node {leader}) to apply pending RBAC migrations: {list}"
                )
            }
        }
        PendingRbacMigrations::ReadError => {
            if leader == self_id {
                "reading RBAC migration marker from Raft store".to_owned()
            } else if leader == 0 {
                "waiting for Raft leader election (RBAC migration marker unreadable)".to_owned()
            } else {
                format!(
                    "waiting for leader (node {leader}) to reconcile RBAC migration marker (store read failed)"
                )
            }
        }
        PendingRbacMigrations::None => "server not ready".to_owned(),
    }
}

/// Human-readable `/readyz` diagnostic when HA bringup is waiting for retired
/// `system:node:*` subjects to be stripped under `--disable-agent`.
fn format_retired_node_reason(self_id: u64, leader: u64, retired: usize) -> String {
    if leader == self_id {
        format!(
            "stripping {retired} retired system:node subject(s) from ClusterRoleBinding/system:node as Raft leader (node {self_id})"
        )
    } else if leader == 0 {
        format!(
            "waiting for Raft leader election to strip {retired} retired system:node subject(s) from ClusterRoleBinding/system:node"
        )
    } else {
        format!(
            "waiting for leader (node {leader}) to strip {retired} retired system:node subject(s) from ClusterRoleBinding/system:node"
        )
    }
}

/// Minimum interval between repeated HA bringup wait logs carrying the same
/// diagnostic message (any state change logs immediately).
const HA_WAIT_LOG_INTERVAL: Duration = Duration::from_secs(30);

/// Rate-limits repeated HA bringup wait logs: emits immediately on first
/// observation or whenever the wait reason changes, and at most once per
/// `interval` while the same wait persists.
struct WaitLogThrottle {
    interval: Duration,
    last_message: Option<String>,
    last_logged_at: Option<tokio::time::Instant>,
}

impl WaitLogThrottle {
    const fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_message: None,
            last_logged_at: None,
        }
    }

    fn should_log(&mut self, message: &str, now: tokio::time::Instant) -> bool {
        let same_msg = self.last_message.as_deref() == Some(message);
        let due = self
            .last_logged_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= self.interval);
        if !same_msg || due {
            self.last_message = Some(message.to_owned());
            self.last_logged_at = Some(now);
            true
        } else {
            false
        }
    }

    const fn had_wait(&self) -> bool {
        self.last_logged_at.is_some()
    }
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
/// Backoff ceiling of the per-term `Service/default/kubernetes` reconciler.
const ENDPOINTS_RETRY_MAX: Duration = Duration::from_secs(2);

/// Blocks HA startup (cancellably) until the durable cluster Secrets
/// encryption marker exists in the replicated store and MATCHES this voter's
/// KMS configuration; the Raft leader of a brand-new cluster compare-and-creates
/// it from its own configuration first.
///
/// # Errors
/// Fails closed with [`crate::ErrorKind::Config`] on any encryption drift (KMS
/// dropped, different key / provider, or KMS added to a plaintext cluster),
/// [`crate::ErrorKind::Cancelled`] when `shutdown` fires first, or
/// [`crate::ErrorKind::Storage`] when the replica stopped after a fatal error
/// (its store would answer "retry" forever).
pub(crate) async fn admit_encryption_marker(
    store: &ServerStore,
    ha_store: &HaRaftStore,
    unseeded: bool,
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
        if let Some(why) = ha_store.poison_reason() {
            return Err(err_storage(format!(
                "the Raft replica stopped during startup: {why}"
            )));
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
            r = Box::pin(check_ha_encryption_marker(store, is_leader, unseeded)) => r?,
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

/// The HA RBAC syncer's snapshot source: `store`, plus the
/// `--fault-rbac-publish-delay-ms` chaos hook
/// ([`HaClusterConfig::fault_rbac_publish_delay`]): every load after the first
/// returns only `delay` later, so the syncer publishes what it loaded late while this
/// voter keeps applying newer revisions — a lagging policy publisher (F-042).
struct HaRbacSource {
    store: ServerStore,
    delay: Option<Duration>,
    loaded_once: AtomicBool,
}

impl HaRbacSource {
    fn new(store: &ServerStore, config: &ServerConfig) -> Self {
        Self {
            store: store.clone(),
            delay: config.ha.as_ref().and_then(|h| h.fault_rbac_publish_delay),
            loaded_once: AtomicBool::new(false),
        }
    }
}

impl RbacSnapshotSource for HaRbacSource {
    async fn load_snapshot(&self) -> Result<(RbacObjectCache, Revision), ServerError> {
        let loaded = Box::pin(load_rbac_snapshot_from_store(&self.store)).await;
        if let Some(delay) = self.delay {
            if self.loaded_once.swap(true, Ordering::AcqRel) {
                let rev = loaded.as_ref().map_or(0, |(_, rev)| rev.0);
                crate::log::warn(
                    "rbac-syncer",
                    "fault_publish_delay",
                    format!("rev={rev} delay_ms={}", delay.as_millis()),
                );
                tokio::time::sleep(delay).await;
            }
        }
        loaded
    }
}

/// Number of HA Lease electors coordinated during shutdown
/// (`kube-controller-manager` and `kube-scheduler`).
const HA_ELECTOR_COUNT: u8 = 2;

/// Bound on waiting for the stopping HA leader's controller-manager and
/// scheduler electors to drain and release their Leases locally before Raft
/// leadership is transferred. Fits inside
/// `rk_kubelet::logind::RUNTIME_STOP_ALLOWANCE` alongside `HA_STEP_DOWN_TIMEOUT`,
/// `STOP_GRACE`, and `KILL_CONFIRM` (const-asserted in `server.rs`).
pub(crate) const HA_LEADER_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Shutdown handle for the HA controller-manager and scheduler Lease electors.
///
/// Triggered **before** [`crate::server::step_down_ha_leader`] so the stopping
/// leader revokes both `LeaseTerm`s immediately (no `RAFT_LEADER_POLL` lag) and
/// commits both Lease releases locally on the Raft leader rather than
/// forwarding them after handoff, allowing the successor Raft leader to acquire
/// both Leases on its first attempt instead of sleeping a `retry_period`.
pub(crate) struct HaLeadersShutdown {
    controller: ShutdownController,
    started: Arc<AtomicBool>,
    done: watch::Receiver<u8>,
}

/// Companion passed into [`run_ha_bringup`] for the two Lease electors.
pub(crate) struct HaLeadersTracker {
    signal: ShutdownSignal,
    started: Arc<AtomicBool>,
    done: watch::Sender<u8>,
}

struct ElectorDoneGuard(watch::Sender<u8>);

impl Drop for ElectorDoneGuard {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n = n.saturating_add(1));
    }
}

impl HaLeadersShutdown {
    pub(crate) fn new() -> (Self, HaLeadersTracker) {
        let controller = ShutdownController::new();
        let signal = controller.signal();
        let started = Arc::new(AtomicBool::new(false));
        let (done_tx, done_rx) = watch::channel(0u8);
        (
            Self {
                controller,
                started: Arc::clone(&started),
                done: done_rx,
            },
            HaLeadersTracker {
                signal,
                started,
                done: done_tx,
            },
        )
    }

    /// Cancels both HA Lease electors and, when `wait_for_release` is `true`
    /// (this voter is currently the live Raft leader) and Phase 3 has started
    /// them, waits up to [`HA_LEADER_RELEASE_TIMEOUT`] for both to finish
    /// draining and releasing their Leases.
    pub(crate) async fn shutdown_and_wait(mut self, wait_for_release: bool) {
        self.controller.shutdown();
        if !wait_for_release || !self.started.load(Ordering::Acquire) {
            return;
        }
        let started = Instant::now();
        match tokio::time::timeout(
            HA_LEADER_RELEASE_TIMEOUT,
            self.done.wait_for(|&finished| finished >= HA_ELECTOR_COUNT),
        )
        .await
        {
            Ok(_) => crate::log::info(
                "raft-ha",
                "leaders_released",
                format!("elapsed_ms={}", started.elapsed().as_millis()),
            ),
            Err(_elapsed) => crate::log::warn(
                "raft-ha",
                "leaders_release_timeout",
                format!("timeout_ms={}", HA_LEADER_RELEASE_TIMEOUT.as_millis()),
            ),
        }
    }
}

impl Drop for HaLeadersShutdown {
    fn drop(&mut self) {
        self.controller.shutdown();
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
    /// Shared diagnostic detail surfaced on `/readyz` while `!pipeline.is_ready()`.
    pub(crate) startup_status: Arc<StartupStatus>,
    /// Latched once the initial persisted admission configuration is installed (gates
    /// mutations, [`RbacFreshness`]).
    pub(crate) admission_installed: Arc<AtomicBool>,
    pub(crate) controllers_leading: Arc<AtomicBool>,
    pub(crate) scheduler_leading: Arc<AtomicBool>,
    pub(crate) component_health: Arc<ComponentHealthTracker>,
    pub(crate) root_ca_pem: String,
    pub(crate) csr_ca: Option<Arc<ClusterCa>>,
    pub(crate) apiserver_port: u16,
    pub(crate) electors: HaElectors,
    pub(crate) storage_snapshot: StorageSnapshotSlot,
    pub(crate) bg_signal: ShutdownSignal,
    pub(crate) leaders: HaLeadersTracker,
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
        startup_status,
        admission_installed,
        controllers_leading,
        scheduler_leading,
        component_health,
        root_ca_pem,
        csr_ca,
        apiserver_port,
        electors,
        storage_snapshot,
        mut bg_signal,
        leaders,
    } = *args;

    let mut tasks: JoinSet<()> = JoinSet::new();
    let mut rbac_syncer_started = false;
    let mut rbac_ready_rx: Option<oneshot::Receiver<bool>> = None;
    let mut wait_log = WaitLogThrottle::new(HA_WAIT_LOG_INTERVAL);
    let self_id = ha_store.id();

    // Phase 1: Wait for Raft quorum, reconcile bootstrap (leader writes; followers
    // observe `BootstrapPlan::Steady`), and publish the initial authoritative RBAC
    // snapshot.
    startup_status.set("waiting for Raft quorum and cluster bootstrap");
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
        let pending_migrations = if matches!(
            startup_rbac,
            Ok(StartupRbac::Loaded(_, BootstrapPlan::Steady, _))
        ) {
            Box::pin(pending_rbac_migrations(&store)).await
        } else {
            PendingRbacMigrations::None
        };
        let leader = ha_store.leader_hint();
        let (commit, applied) = ha_store.raft_indices();
        let now = tokio::time::Instant::now();
        match startup_rbac {
            Ok(StartupRbac::Loaded(_rbac, BootstrapPlan::Steady, _))
                if pending_migrations.is_pending() =>
            {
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
                let reason = format_pending_migrations_reason(self_id, leader, &pending_migrations);
                startup_status.set(reason.clone());
                if leader == self_id {
                    if let PendingRbacMigrations::Pending(ref names) = pending_migrations {
                        if wait_log.should_log(&reason, now) {
                            crate::log::info(
                                "ha-bringup",
                                "rbac_migrations_applying",
                                format!(
                                    "node={self_id} pending={}",
                                    crate::log::quote_value(&names.join(","))
                                ),
                            );
                        }
                    }
                    let _active = bootstrap_gate.activate();
                    let outcome = tokio::select! {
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
                    if let Err(err) = outcome {
                        let fail_msg = format!("applying pending RBAC migrations failed: {err}");
                        startup_status.set(fail_msg.clone());
                        if wait_log.should_log(&fail_msg, tokio::time::Instant::now()) {
                            crate::log::warn(
                                "ha-bringup",
                                "rbac_migrations_failed",
                                format!(
                                    "node={self_id} error={}",
                                    crate::log::quote_value(&err.to_string())
                                ),
                            );
                        }
                    }
                } else if leader != 0 && wait_log.should_log(&reason, now) {
                    let detail = match &pending_migrations {
                        PendingRbacMigrations::Pending(names) => format!(
                            "node={self_id} leader={leader} commit={commit} applied={applied} pending={} hint={}",
                            crate::log::quote_value(&names.join(",")),
                            crate::log::quote_value(
                                "upgrade or restart the older Raft leader so an upgraded voter can apply pending migrations"
                            ),
                        ),
                        PendingRbacMigrations::ReadError | PendingRbacMigrations::None => format!(
                            "node={self_id} leader={leader} commit={commit} applied={applied} reason={}",
                            crate::log::quote_value(&reason),
                        ),
                    };
                    crate::log::warn("ha-bringup", "rbac_migrations_waiting", detail);
                }
            }
            Ok(StartupRbac::Loaded(mut rbac, BootstrapPlan::Steady, loaded_rev)) => {
                // Already bootstrapped (steady-state follower or cluster restart).
                // Under `--disable-agent` the loaded snapshot must NOT still bind
                // a retired `system:node:<name>` credential (an R1 cluster first
                // booted WITH the local agent): the Raft leader strips it, and
                // EVERY voter (leader included) re-loads until the replicated
                // binding is observed clean before publishing / readiness.
                let retired = retired_node_subjects(&mut rbac, &config);
                if retired == 0 {
                    // Published under the exact revision the loader pinned (never a
                    // later head it did not read).
                    rbac_publisher.publish(&rbac, loaded_rev);
                    bootstrap_reconciled.store(true, Ordering::Release);
                    if wait_log.had_wait() {
                        crate::log::info(
                            "ha-bringup",
                            "bootstrap_reconciled",
                            format!("node={self_id} leader={leader} rev={}", loaded_rev.get()),
                        );
                    }
                    break;
                }
                let reason = format_retired_node_reason(self_id, leader, retired);
                startup_status.set(reason.clone());
                if leader == self_id {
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
                } else if leader != 0 && wait_log.should_log(&reason, now) {
                    crate::log::warn(
                        "ha-bringup",
                        "retired_node_cleanup_waiting",
                        format!(
                            "node={self_id} leader={leader} commit={commit} applied={applied} retired_subjects={retired}"
                        ),
                    );
                }
            }
            Ok(StartupRbac::Loaded(_rbac, plan, _)) => {
                // Cluster needs first-boot / upgrade bootstrap: ONLY the Raft leader
                // writes so followers never race or error with NotLeader.
                if leader == self_id {
                    startup_status.set(format!(
                        "running cluster bootstrap as Raft leader (node {self_id})"
                    ));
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
                    // finished by every voter's lease endpoint reconciler
                    // (which retries on every pass).
                    if outcome.is_ok() {
                        if let Ok((cache, rev)) =
                            Box::pin(load_rbac_snapshot_from_store(&store)).await
                        {
                            rbac_publisher.publish(&cache, rev);
                            bootstrap_reconciled.store(true, Ordering::Release);
                            break;
                        }
                    }
                } else if leader == 0 {
                    startup_status.set("waiting for Raft leader election to run cluster bootstrap");
                } else {
                    startup_status.set(format!(
                        "waiting for leader (node {leader}) to complete cluster bootstrap"
                    ));
                }
            }
            Ok(StartupRbac::Corrupt { .. }) => {
                let reason = "corrupt persisted RBAC; waiting for system:masters repair";
                startup_status.set(reason);
                if wait_log.should_log(reason, now) {
                    crate::log::warn(
                        "ha-bringup",
                        "corrupt_rbac_waiting",
                        format!("node={self_id} leader={leader}"),
                    );
                }
                // Corrupt persisted RBAC: start the live RBAC syncer once so a
                // `system:masters` admin can repair it over HTTPS, then re-check.
                if !rbac_syncer_started {
                    let (tx, rx) = oneshot::channel();
                    rbac_ready_rx = Some(rx);
                    tasks.spawn(run_rbac_syncer_with_source(
                        store.clone(),
                        HaRbacSource::new(&store, &config),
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
                if leader == 0 {
                    startup_status.set("waiting for Raft quorum and leader election");
                } else {
                    startup_status.set(format!(
                        "waiting for replicated store to catch up with leader (node {leader})"
                    ));
                }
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
    startup_status.set("waiting for initial RBAC snapshot sync");
    if !rbac_syncer_started {
        let (tx, rx) = oneshot::channel();
        rbac_ready_rx = Some(rx);
        tasks.spawn(run_rbac_syncer_with_source(
            store.clone(),
            HaRbacSource::new(&store, &config),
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

    startup_status.set("waiting for initial admission configuration sync");
    let (admission_tx, admission_rx) = oneshot::channel();
    let admission_mask = config.resolved_admission_config().map_or_else(
        |_| crate::config::DynamicAdmissionMask::all_enabled(),
        |(_, m)| m,
    );
    tasks.spawn(run_admission_config_sync_with_mask(
        store.clone(),
        Arc::clone(&pipeline),
        Arc::clone(&admission_syncer_healthy),
        Some(admission_tx),
        bg_signal.clone(),
        admission_mask,
    ));
    let admission_ok = tokio::select! {
        () = bg_signal.cancelled() => false,
        res = admission_rx => matches!(res, Ok(true)),
    };
    if !admission_ok {
        drain_join_set(&mut tasks).await;
        return;
    }
    admission_installed.store(true, Ordering::Release);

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
        startup_status.set("waiting for local APIService aggregation bootstrap");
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
        startup_status.set("waiting for initial API Priority and Fairness policy load");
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
    tasks.spawn(run_legacy_token_tracking_controller(
        Arc::clone(&pipeline),
        bg_signal.clone(),
    ));
    // Every voter (not only the leader) routes worker pod CIDRs so
    // webhooks / aggregated APIs / port-forwards reach worker pods.
    // F-209: its lease carries its VXLAN VTEP record while its overlay is up
    // (workers only peer with a voter that advertises theirs).
    let mut advert = None;
    if crate::node_network::route_only_peer(&config) {
        let net = crate::node_network::route_only_config(&config);
        advert.clone_from(&net.advert);
        tasks.spawn(Box::pin(crate::node_network::run(
            NodeClient::Loopback(loopback.clone()),
            net,
            bg_signal.clone(),
        )));
    }

    // Flip `/readyz` from `503` -> `200 ok` on this voter (both leader and
    // followers serve linearizable ReadIndex reads and watches).
    startup_status.clear();
    pipeline.mark_ready();
    crate::component_metrics::ensure_control_plane(&loopback, &config).await;

    // Every voter with a reachable address renews its own apiserver lease
    // and keeps `default/kubernetes` listing every live voter (upstream
    // `--endpoint-reconciler-type=lease`); on shutdown it removes itself.
    if let Some(ip) = config.kubernetes_endpoint_ip() {
        let reconciler = ApiserverLeaseReconciler::new(
            store.clone(),
            kubernetes_service_endpoints_loopback_shared(&loopback, &audit),
            ip,
            apiserver_port,
        )
        .with_event_ttl(config.event_ttl)
        .with_advert(advert)
        .with_fingerprint(crate::node_config::voter_settings_fingerprint(&config));
        tasks.spawn(Box::pin(run_apiserver_lease_reconciler(
            reconciler,
            bg_signal.clone(),
        )));
    }

    // Phase 3: Start Lease-fenced controller-manager (`kube-system/kube-controller-manager`)
    // and Lease-fenced scheduler (`kube-system/kube-scheduler`) with the electors
    // constructed (and validated) before startup returned.
    let HaElectors {
        controller_manager: cm_elector,
        scheduler: sched_elector,
        scheduler_options,
    } = electors;
    let cm_args = Arc::new(ControllerTermArgs {
        endpoints_loopback: kubernetes_service_endpoints_loopback_shared(&loopback, &audit),
        cidr_loopback: default_service_cidr_reconciler_loopback(&loopback, &audit),
        coredns_loopback: crate::coredns::term_reconcile_needed(&config)
            .then(|| coredns_addon_loopback(&loopback, &audit)),
        pipeline: Arc::clone(&pipeline),
        config,
        store,
        loopback: loopback.clone(),
        component_health: Arc::clone(&component_health),
        root_ca_pem,
        csr_ca,
        apiserver_port,
        leading_flag: Arc::clone(&controllers_leading),
        storage_snapshot,
    });
    let cm_sig = leaders.signal.clone();
    let sched_sig = leaders.signal;
    let cm_done = leaders.done.clone();
    let sched_done = leaders.done;
    leaders.started.store(true, Ordering::Release);
    if !cm_sig.is_triggered() {
        let cm_raft = Arc::clone(&ha_store);
        tasks.spawn(async move {
            let _done = ElectorDoneGuard(cm_done);
            campaign_while_raft_leader(&cm_elector, &cm_raft, cm_sig, move |term| {
                let args = Arc::clone(&cm_args);
                async move {
                    Box::pin(run_controller_manager_term(term, args)).await;
                }
            })
            .await;
        });

        let sched_raft = Arc::clone(&ha_store);
        tasks.spawn(async move {
            let _done = ElectorDoneGuard(sched_done);
            campaign_while_raft_leader(&sched_elector, &sched_raft, sched_sig, move |term| {
                let fenced =
                    loopback.with_lease_fence(term.clone(), LEASE_NAMESPACE, SCHEDULER_LEASE_NAME);
                let opts = scheduler_options.clone();
                let leading_flag = Arc::clone(&scheduler_leading);
                let health = Arc::clone(&component_health);
                async move {
                    let _guard = LeadingGuard::enter(leading_flag);
                    let sched_alive = health.start_scheduler();
                    let _health_guard = ComponentTaskGuard(sched_alive);
                    match Scheduler::new(NodeClient::Loopback(fenced), opts) {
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
        });
    } else {
        drop(cm_done);
        drop(sched_done);
    }

    bg_signal.cancelled().await;
    drain_join_set(&mut tasks).await;
}

/// How often [`campaign_while_raft_leader`] re-checks Raft leadership.
const RAFT_LEADER_POLL: Duration = Duration::from_millis(50);

/// Bound on one Lease release by [`campaign_while_raft_leader`] (without a
/// reachable Raft leader the release cannot commit; the Lease then simply
/// expires).
const LEASE_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);

/// Runs `elector` (campaign, then lead terms via `on_leading`) only while this
/// voter is the Raft leader, until `shutdown` triggers.
///
/// Losing Raft leadership ends the elector's run (revoking and draining the
/// active term, so no controller write of that term is issued afterwards) and
/// releases the Lease (a compare-and-swap update forwarded to the new Raft
/// leader, bounded by [`LEASE_RELEASE_TIMEOUT`]), which the new leader's elector
/// then acquires within one retry period. The elector re-campaigns when this
/// voter becomes leader again. On shutdown the Lease is released last, after
/// the term drained.
async fn campaign_while_raft_leader<F, Fut>(
    elector: &LeaseElector<AuditingLoopback<ServerStore>>,
    ha: &HaRaftStore,
    mut shutdown: ShutdownSignal,
    mut on_leading: F,
) where
    F: FnMut(LeaseTerm) -> Fut + Send,
    Fut: Future<Output = ()> + Send,
{
    loop {
        if shutdown.is_triggered() {
            return;
        }
        while ha.leader_hint() != ha.id() {
            tokio::select! {
                () = shutdown.cancelled() => return,
                () = tokio::time::sleep(RAFT_LEADER_POLL) => {}
            }
        }
        let gate = ShutdownController::new();
        let run = elector.run_loop(gate.signal(), &mut on_leading);
        let watch = async {
            while ha.leader_hint() == ha.id() {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    () = tokio::time::sleep(RAFT_LEADER_POLL) => {}
                }
            }
            gate.shutdown();
        };
        let (_res, ()) = tokio::join!(run, watch);
        let _released = tokio::time::timeout(LEASE_RELEASE_TIMEOUT, elector.release()).await;
        if shutdown.is_triggered() {
            return;
        }
    }
}

struct ControllerTermArgs {
    config: ServerConfig,
    store: ServerStore,
    pipeline: Arc<ApiPipeline<ServerStore>>,
    loopback: AuditingLoopback<ServerStore>,
    /// Private loopback authorized ONLY for `default/kubernetes` Service /
    /// Endpoints / EndpointSlice (see `KubernetesServiceEndpointsAuthorizer`);
    /// the term uses it for the Service alone.
    endpoints_loopback: AuditingLoopback<ServerStore>,
    /// Private loopback authorized ONLY for `ServiceCIDR/kubernetes`
    /// (see `DefaultServiceCidrReconcilerAuthorizer`).
    cidr_loopback: AuditingLoopback<ServerStore>,
    /// Private loopback authorized ONLY for the CoreDNS add-on objects (see
    /// `CorednsAddonAuthorizer`) and the worker settings ConfigMap; `None`
    /// unless [`crate::coredns::term_reconcile_needed`].
    coredns_loopback: Option<AuditingLoopback<ServerStore>>,
    component_health: Arc<ComponentHealthTracker>,
    root_ca_pem: String,
    csr_ca: Option<Arc<ClusterCa>>,
    apiserver_port: u16,
    leading_flag: Arc<AtomicBool>,
    storage_snapshot: StorageSnapshotSlot,
}

/// Re-publishes `Service/default/kubernetes` for this voter's listener at the
/// start of every controller-manager term (retrying while the term lasts).
/// The backends are NOT touched: they list every live apiserver lease
/// ([`crate::apiserver_leases`]), so a takeover never shrinks them.
async fn reconcile_kubernetes_service_for_term(
    client: AuditingLoopback<ServerStore>,
    config: ServerConfig,
    apiserver_port: u16,
    mut shutdown: ShutdownSignal,
) {
    let mut backoff = HA_BOOTSTRAP_POLL;
    loop {
        let res = tokio::select! {
            () = shutdown.cancelled() => return,
            r = Box::pin(reconcile_kubernetes_service(&client, &config, apiserver_port)) => r,
        };
        if res.is_ok() {
            return;
        }
        tokio::select! {
            () = shutdown.cancelled() => return,
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(ENDPOINTS_RETRY_MAX);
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
    let fenced = args.loopback.with_lease_fence(
        term.clone(),
        LEASE_NAMESPACE,
        CONTROLLER_MANAGER_LEASE_NAME,
    );

    // Point `Service/default/kubernetes` at THIS voter's listener port.
    term_tasks.spawn(Box::pin(reconcile_kubernetes_service_for_term(
        args.endpoints_loopback.with_lease_fence(
            term.clone(),
            LEASE_NAMESPACE,
            CONTROLLER_MANAGER_LEASE_NAME,
        ),
        args.config.clone(),
        args.apiserver_port,
        term_sig.clone(),
    )));

    // Maintain the cluster's default `ServiceCIDR/kubernetes` under the
    // active controller-manager Lease term.
    term_tasks.spawn(run_default_service_cidr_reconciler(
        args.store.clone(),
        args.cidr_loopback.with_lease_fence(
            term.clone(),
            LEASE_NAMESPACE,
            CONTROLLER_MANAGER_LEASE_NAME,
        ),
        args.config.default_service_cidrs(),
        term_sig.clone(),
    ));

    // The cluster DNS add-on, created when absent by exactly one voter (the
    // Lease holder) and repaired by whichever voter takes over (F-104).
    if let Some(lb) = &args.coredns_loopback {
        let client =
            lb.with_lease_fence(term.clone(), LEASE_NAMESPACE, CONTROLLER_MANAGER_LEASE_NAME);
        let cfg = args.config.clone();
        let sig = term_sig.clone();
        term_tasks.spawn(async move {
            let _done = Box::pin(crate::coredns::reconcile_for_term(client, cfg, sig)).await;
        });
    }

    let fenced_runtime = NodeClient::Loopback(fenced.clone());

    // Default ServiceAccount controller.
    term_tasks.spawn(run_default_sa_controller(
        fenced_runtime.clone(),
        args.config.automount_default_sa_token,
        term_sig.clone(),
    ));

    // DRA ResourceClaim + device taint eviction controllers on one shared informer factory.
    term_tasks.spawn(run_dra_controllers(
        fenced_runtime.clone(),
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
            fenced_runtime.clone(),
            local_name,
            crate::node_ipam::SharedIpam::for_config(&args.config),
            args.config.agent_join.as_ref().map(|j| j.node_lease_grace),
            health,
            None,
            term_sig.clone(),
        ));
    }

    if let (Some(ca), Some(csr_cfg)) = (args.csr_ca.clone(), args.config.csr_controller_config()) {
        term_tasks.spawn(run_csr_controller(
            fenced_runtime.clone(),
            ca,
            csr_cfg,
            None,
            term_sig.clone(),
        ));
    }

    // F-113: the term's core manager then runs no EndpointSlice controller.
    if runs_standalone_endpointslice(&args.config) {
        term_tasks.spawn(run_endpointslice_controller(
            fenced_runtime.clone(),
            RequestContext::new(endpointslice_controller_identity())
                .with_user_agent(USER_AGENT_KUBE_CONTROLLER_MANAGER),
            ENDPOINTSLICE_WORKERS,
            None,
            term_sig.clone(),
        ));
    }

    let controllers = TermControllers::start(&args, &fenced_runtime, &term).await;

    // Wait until this Lease term is revoked, expires, or server shutdown fires.
    term.wait_until_lost().await;
    term_ctl.shutdown();
    controllers.shutdown().await;
    while term_tasks.join_next().await.is_some() {}
}

type HaFencedClient = NodeClient;

#[derive(Default)]
struct TermControllers {
    core_mgr: Option<rk_controller_manager::ManagerHandle>,
    storage_protection: Option<StorageProtectionHandle<HaFencedClient>>,
    volume_controllers: Option<VolumeControllersHandle<HaFencedClient>>,
    storage_snapshot: StorageSnapshotSlot,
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
        args.storage_snapshot.set(vc.metric_source());
        Self {
            core_mgr: Some(mgr),
            storage_protection: Some(sp),
            volume_controllers: Some(vc),
            storage_snapshot: args.storage_snapshot.clone(),
        }
    }

    async fn shutdown(self) {
        self.storage_snapshot.clear();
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

/// Upper bound of one follower RBAC freshness barrier ([`RbacFreshness`]); past it the
/// write answers a retryable `503`.
const RBAC_FRESH_TIMEOUT: Duration = Duration::from_secs(2);

/// The RBAC object prefixes the authorizer snapshot is compiled from.
const RBAC_PREFIXES: [&[u8]; 4] = [
    PREFIX_CLUSTERROLES,
    PREFIX_CLUSTERROLEBINDINGS,
    PREFIX_ROLES,
    PREFIX_ROLEBINDINGS,
];

/// Linearizable RBAC freshness barrier (plus the initial admission configuration
/// gate) for the requests an HA voter authorizes only against current policy:
/// mutations and connect / upgrade subresources (Astra R1/R2 of `three-node-ha`),
/// and — barrier only, [`Self::ensure_rbac_fresh`] — every RBAC-authorized read,
/// new watch and impersonated request (F-042).
///
/// A follower's RBAC snapshot follows its own (possibly lagging) apply stream, and a
/// write it forwards is staged by the leader without re-authorization: authorizing it
/// (or the impersonation it carries) against that snapshot could let a grant already
/// revoked on the leader still act. Before authentication-time impersonation and
/// authorization, the voter therefore takes a ReadIndex `need` (linearizable: every
/// write acknowledged before this request is applied locally once it returns) and
/// requires the published RBAC snapshot to reflect at least `need`:
///
/// * published at `>= need`: fresh;
/// * else (single-flight) the RBAC objects live at a revision `>= need` are compared with those of
///   the published revision `p` — none modified after `p` and the same count means the
///   identical set (a key alive there with `mod_rev <= p` is unchanged since `p`) —
///   and the publisher's revision advances to that revision atomically with its stale-check
///   ([`RbacSnapshotPublisher::certify_current`]), so the RBAC syncer can never
///   install an older snapshot afterwards;
/// * else the snapshot is reloaded at a ReadIndex `>= need` and published.
///
/// The Raft leader runs the same quorum-backed barrier as a follower (no shortcut on
/// a local leadership hint: a partitioned ex-leader must never admit stale policy
/// after a failover). Every request is refused until this voter installed its
/// persisted admission configuration. An authenticated, non-impersonating
/// `system:masters` caller (authorized without RBAC) skips the freshness barrier, and
/// waits for the admission configuration only — except its explicit break-glass
/// `DELETE` of a named RBAC object whose stored entry fails to decode (the corrupt-RBAC
/// repair path, see `https::break_glass_repair_body`). Anything else (no quorum,
/// timeout, storage error) fails closed: `503` + `Retry-After`.
pub(crate) struct RbacFreshness {
    ha: Arc<HaRaftStore>,
    publisher: Arc<RbacSnapshotPublisher>,
    /// Set once this voter installed its initial persisted admission configuration.
    admission_installed: Arc<AtomicBool>,
    /// Single-flight slot: `(revision, RBAC object count at it)` of the last published
    /// revision counted.
    counted: tokio::sync::Mutex<Option<(Revision, u64)>>,
}

impl std::fmt::Debug for RbacFreshness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RbacFreshness")
            .field("admission_installed", &self.admission_installed)
            .finish_non_exhaustive()
    }
}

impl RbacFreshness {
    pub(crate) fn new(
        ha: Arc<HaRaftStore>,
        publisher: Arc<RbacSnapshotPublisher>,
        admission_installed: Arc<AtomicBool>,
    ) -> Self {
        Self {
            ha,
            publisher,
            admission_installed,
            counted: tokio::sync::Mutex::new(None),
        }
    }

    fn fresh_for(&self, need: Revision) -> bool {
        self.publisher
            .published_revision()
            .is_some_and(|p| p >= need)
    }

    /// `Ok` once this voter installed its initial persisted admission configuration
    /// (until then every gated request answers `503`).
    pub(crate) fn admission_ready(&self) -> Result<(), &'static str> {
        if self.admission_installed.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err("initial admission configuration not installed yet")
        }
    }

    /// `Ok` once this voter installed its admission configuration and the RBAC
    /// snapshot it authorizes with is at least as new as a linearizable read issued
    /// now (leader or follower); `Err` (a reason, answer `503`) when that cannot be
    /// established in time.
    pub(crate) async fn ensure_fresh(&self) -> Result<(), &'static str> {
        self.admission_ready()?;
        self.ensure_rbac_fresh().await
    }

    /// Underlying HA Raft store that backs this freshness barrier.
    #[must_use]
    pub(crate) fn ha(&self) -> &Arc<HaRaftStore> {
        &self.ha
    }

    /// The RBAC half of [`Self::ensure_fresh`] (no admission gate): the barrier every
    /// RBAC-authorized read, new watch and impersonated read passes (F-042). `Ok`
    /// when the published snapshot already covers the read index (the fast path:
    /// one ReadIndex, no store scan); else it is certified or reloaded here, never
    /// waiting for the (possibly lagging) RBAC syncer; `Err` (answer `503`) when
    /// that cannot be established in [`RBAC_FRESH_TIMEOUT`].
    pub(crate) async fn ensure_rbac_fresh(&self) -> Result<(), &'static str> {
        self.ensure_rbac_fresh_rev().await.map(|_| ())
    }

    /// Like [`Self::ensure_rbac_fresh`], returning the linearizable [`Revision`]
    /// already confirmed by quorum and applied locally so a read-only request
    /// can serve its MVCC read/list/watch at that barrier without issuing a
    /// second sequential Raft `ReadIndex` round trip.
    pub(crate) async fn ensure_rbac_fresh_rev(&self) -> Result<Revision, &'static str> {
        // Leader and follower alike: a quorum-backed ReadIndex, never an unverified
        // local leadership hint (a partitioned ex-leader must not admit stale policy).
        tokio::time::timeout(RBAC_FRESH_TIMEOUT, self.barrier())
            .await
            .unwrap_or(Err("RBAC freshness barrier timed out"))
    }

    async fn barrier(&self) -> Result<Revision, &'static str> {
        let need = self
            .ha
            .read_index()
            .await
            .map_err(|_err| "RBAC freshness barrier: no linearizable read (raft quorum)")?;
        if self.fresh_for(need) {
            return Ok(need);
        }
        self.refresh(need).await?;
        Ok(need)
    }

    /// Makes the published snapshot current through `need` (applied locally):
    /// single-flight digest proof + atomic certification, else a full reload.
    async fn refresh(&self, need: Revision) -> Result<(), &'static str> {
        let mut counted = self.counted.lock().await;
        if self.fresh_for(need) {
            return Ok(());
        }
        if let Some(p) = self.publisher.published_revision() {
            let base = match *counted {
                Some((r, n)) if r == p => Some(n),
                _ => rbac_digest(&*self.ha, p).await.ok().map(|(n, _)| n),
            };
            if let Some(base) = base {
                *counted = Some((p, base));
                // The request's quorum ReadIndex already ran. One immutable
                // applied snapshot can cover this caller and others queued
                // behind it, without a new Raft round trip for every prefix.
                let unchanged = unchanged_rbac_through(&self.ha.mvcc().snapshot(), p, need, base);
                if let Some(through) = unchanged {
                    if !self.ha.is_closed() && self.publisher.certify_current(p, through) {
                        *counted = Some((through, base));
                        return Ok(());
                    }
                }
                if let Ok((n, newest)) = rbac_digest(&*self.ha, need).await {
                    if n == base && newest <= p && self.publisher.certify_current(p, need) {
                        *counted = Some((need, base));
                        return Ok(());
                    }
                }
            }
        }
        let (cache, rev) = load_rbac_snapshot_from_store(&*self.ha)
            .await
            .map_err(|_err| "RBAC freshness barrier: snapshot reload failed")?;
        self.publisher.publish(&cache, rev);
        if self.fresh_for(need) {
            Ok(())
        } else {
            Err("RBAC freshness barrier: reload behind the read index")
        }
    }
}

/// Prove equality to the published policy at `basis` on one pinned view.
/// Bound synchronous work on the request worker. Larger policies, lag and
/// changes take the existing paginated path. A deletion changes the count,
/// and any replacement (even with the same count) has a newer mod revision.
fn unchanged_rbac_through(
    snapshot: &rk_mvcc_cacher::Snapshot,
    basis: Revision,
    need: Revision,
    count: u64,
) -> Option<Revision> {
    const MAX_INLINE_OBJECTS: u64 = 1024;
    let through = snapshot.revision();
    if through < need || through < basis || count > MAX_INLINE_OBJECTS {
        return None;
    }
    let mut remaining = count;
    for prefix in RBAC_PREFIXES {
        for entry in snapshot.iter_prefix(prefix) {
            if entry.mod_rev > basis {
                return None;
            }
            remaining = remaining.checked_sub(1)?;
        }
    }
    (remaining == 0).then_some(through)
}

/// `(live RBAC objects, newest mod revision among them)` at `at`.
async fn rbac_digest<S: rk_store_api::KvStore>(
    store: &S,
    at: Revision,
) -> Result<(u64, Revision), rk_store_api::StoreError> {
    let mut count = 0u64;
    let mut newest = Revision(0);
    for prefix in RBAC_PREFIXES {
        let mut start_after: Option<bytes::Bytes> = None;
        loop {
            let page = store
                .list_page(prefix, start_after.as_deref(), 256, Some(at))
                .await?;
            for e in &page.entries {
                count += 1;
                newest = newest.max(e.mod_rev);
            }
            match page.continue_after {
                Some(next) => start_after = Some(next),
                None => break,
            }
        }
    }
    Ok((count, newest))
}

async fn drain_join_set(tasks: &mut JoinSet<()>) {
    while tasks.join_next().await.is_some() {}
}

#[cfg(test)]
mod freshness_tests {
    use super::*;
    use rk_store_api::{KvStore, TxnRequest};

    #[tokio::test]
    async fn one_refresh_covers_queued_read_indices_and_retains_the_proven_count() {
        let store = crate::store::tests::mem_ha();
        let policy = RbacObjectCache::new();
        let publisher = Arc::new(RbacSnapshotPublisher::new(Arc::new(
            rk_authz::SnapshotStore::new(policy.compile()),
        )));
        let fresh = RbacFreshness::new(
            Arc::clone(store.inner()),
            Arc::clone(&publisher),
            Arc::new(AtomicBool::new(true)),
        );
        let churn = || store.txn(TxnRequest::put("/registry/pods/ns/a", "v"));
        churn().await.unwrap();
        assert!(publisher.publish(&policy, store.read_index().await.unwrap()));
        churn().await.unwrap();
        let need = store.read_index().await.unwrap();
        // More writes completed while this request waited for the refresh lock.
        churn().await.unwrap();
        let later = store.read_index().await.unwrap();
        assert!(later > need);
        fresh.refresh(need).await.unwrap();
        assert_eq!(publisher.published_revision(), Some(later));
        assert_eq!(*fresh.counted.lock().await, Some((later, 0)));

        // An undecodable new grant cannot be certified by a cached count.
        store
            .txn(TxnRequest::put("/registry/roles/ns/bad", "bad"))
            .await
            .unwrap();
        assert!(fresh.ensure_fresh().await.is_err());
        assert_eq!(publisher.published_revision(), Some(later));
        store.inner().shutdown();
        assert!(fresh.ensure_fresh().await.is_err());
    }

    #[tokio::test]
    async fn snapshot_proof_rejects_lag_deletion_and_equal_count_replacement() {
        let store = rk_mvcc_cacher::MvccCacher::new();
        for prefix in RBAC_PREFIXES {
            let key = [prefix, b"example"].concat();
            store
                .txn(TxnRequest::put(key.clone(), "first"))
                .await
                .unwrap();
            let basis = store.current_revision();
            store
                .txn(TxnRequest::put("/registry/pods/ns/p", "churn"))
                .await
                .unwrap();
            let need = store.current_revision();
            let pinned = store.snapshot();
            assert_eq!(unchanged_rbac_through(&pinned, basis, need, 1), Some(need));
            assert_eq!(unchanged_rbac_through(&pinned, basis, need, 0), None);
            store
                .txn(TxnRequest::put(key.clone(), "replacement"))
                .await
                .unwrap();
            let next = store.current_revision();
            assert_eq!(unchanged_rbac_through(&pinned, basis, next, 1), None);
            assert_eq!(
                unchanged_rbac_through(&store.snapshot(), basis, next, 1),
                None
            );
            store.txn(TxnRequest::delete(key, None)).await.unwrap();
            assert_eq!(
                unchanged_rbac_through(&store.snapshot(), next, next, 1),
                None
            );
        }
    }

    #[test]
    fn startup_status_and_wait_log_throttle_and_reasons() {
        let status = StartupStatus::new();
        assert_eq!(status.get(), None);
        status.set("waiting for leader (node 2)");
        assert_eq!(status.get().as_deref(), Some("waiting for leader (node 2)"));
        status.set("waiting for leader (node 2)");
        assert_eq!(status.get().as_deref(), Some("waiting for leader (node 2)"));
        status.clear();
        assert_eq!(status.get(), None);

        let pending = PendingRbacMigrations::Pending(vec![
            "v19-validatingadmissionpolicy-status-controller",
            "v20-resourcequota-controller",
        ]);
        assert_eq!(
            format_pending_migrations_reason(1, 2, &pending),
            "waiting for leader (node 2) to apply pending RBAC migrations: v19-validatingadmissionpolicy-status-controller, v20-resourcequota-controller"
        );
        assert_eq!(
            format_pending_migrations_reason(2, 2, &pending),
            "applying pending RBAC migrations as Raft leader (node 2): v19-validatingadmissionpolicy-status-controller, v20-resourcequota-controller"
        );
        assert_eq!(
            format_pending_migrations_reason(1, 0, &pending),
            "waiting for Raft leader election to apply pending RBAC migrations: v19-validatingadmissionpolicy-status-controller, v20-resourcequota-controller"
        );
        assert_eq!(
            format_pending_migrations_reason(1, 2, &PendingRbacMigrations::ReadError),
            "waiting for leader (node 2) to reconcile RBAC migration marker (store read failed)"
        );
        assert_eq!(
            format_retired_node_reason(1, 2, 1),
            "waiting for leader (node 2) to strip 1 retired system:node subject(s) from ClusterRoleBinding/system:node"
        );
        assert_eq!(
            format_retired_node_reason(2, 2, 2),
            "stripping 2 retired system:node subject(s) from ClusterRoleBinding/system:node as Raft leader (node 2)"
        );

        let mut throttle = WaitLogThrottle::new(Duration::from_secs(30));
        let t0 = tokio::time::Instant::now();
        assert!(!throttle.had_wait());
        assert!(throttle.should_log("wait-a", t0));
        assert!(throttle.had_wait());
        assert!(!throttle.should_log("wait-a", t0 + Duration::from_secs(10)));
        assert!(throttle.should_log("wait-a", t0 + Duration::from_secs(30)));
        assert!(throttle.should_log("wait-b", t0 + Duration::from_secs(31)));
    }

    #[tokio::test]
    async fn ha_leaders_shutdown_coordinates_release_before_step_down() {
        // 1. Follower (`wait_for_release = false`): cancels immediately without waiting.
        let (handle, tracker) = HaLeadersShutdown::new();
        tracker.started.store(true, Ordering::Release);
        tokio::time::timeout(Duration::from_millis(200), handle.shutdown_and_wait(false))
            .await
            .expect("follower shutdown must not block on elector completion");
        assert!(tracker.signal.is_triggered());

        // 2. Leader before Phase 3 (`started = false`): cancels immediately without waiting.
        let (handle, tracker) = HaLeadersShutdown::new();
        tokio::time::timeout(Duration::from_millis(200), handle.shutdown_and_wait(true))
            .await
            .expect("pre-phase-3 leader shutdown must not block");
        assert!(tracker.signal.is_triggered());

        // 3. Active leader: waits until both elector guards finish releasing, then returns.
        let (handle, tracker) = HaLeadersShutdown::new();
        tracker.started.store(true, Ordering::Release);
        let sig = tracker.signal;
        let g1 = ElectorDoneGuard(tracker.done.clone());
        let g2 = ElectorDoneGuard(tracker.done);
        let released = Arc::new(AtomicBool::new(false));
        let released_bg = Arc::clone(&released);
        let worker = tokio::spawn(async move {
            let mut sig = sig;
            sig.cancelled().await;
            drop(g1);
            tokio::task::yield_now().await;
            released_bg.store(true, Ordering::Release);
            drop(g2);
        });
        tokio::time::timeout(Duration::from_secs(1), handle.shutdown_and_wait(true))
            .await
            .expect("leader shutdown must wake once both electors finish");
        assert!(
            released.load(Ordering::Acquire),
            "shutdown_and_wait must not return until both electors complete"
        );
        worker.await.unwrap();

        // 4. Dropping the handle (e.g. startup failure) cancels the electors.
        let (handle, tracker) = HaLeadersShutdown::new();
        assert!(!tracker.signal.is_triggered());
        drop(handle);
        assert!(tracker.signal.is_triggered());
    }
}
