//! [`Kubelet`]: wires node registration, the Lease heartbeat, periodic /
//! on-transition node status, the `spec.nodeName=<node>` pod informer, the
//! UID-keyed pod workers, runtime lifecycle events (event-driven PLEG),
//! probe results and restart adoption together.
//!
//! The kubelet only talks to the API through [`rk_client_api::RkClient`], so
//! the same code serves K3s (`Remote`) and RustKube (`Loopback`).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_client_api::{
    GetOptions, Identity, NamespaceScope, RequestContext, RkClient, USER_AGENT_KUBELET,
};
use rk_informer::{InformerConfig, InformerEvent, SharedIndexInformer, ShutdownController};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::api::{PodObj, full_name};
use crate::config::{KubeletConfig, defaults};
use crate::context::{Deps, KubeletEnv, PodRegistry, PodUpdate, Shared, WorkerStage};
use crate::error::{Error, ErrorKind, Result, err};
use crate::events::{EventRecorder, EventTarget, EventType, reason};
use crate::lease::LeaseController;
use crate::lifecycle::Backoff;
use crate::node::{NodeHealth, NodeStatusOutcome, NodeStatusReporter, register_node};
use crate::pod_worker::{
    cleanup_orphan, list_pod_log_dirs, run_worker, teardown_pod_offline, teardown_pod_runtime,
};
use crate::probes::{ProbeEvent, ProbeManager};
use crate::runtime::{PodNetwork, PodRuntime, RuntimeEvent, RuntimeEventKind};
use crate::status::StatusManager;
use crate::volumes::VolumeManager;

/// Probe-result queue depth.
const PROBE_QUEUE: usize = 1024;

/// Bound on a runtime reachability check (`list_sandboxes`) during the
/// shutdown teardown: a WEDGED runtime (alive, but its listener stalled /
/// never answering) is treated as unreachable past it, so the teardown
/// promptly continues OFFLINE and the caller can go on to stop (and, if
/// needed, `SIGKILL`) the runtime.
pub const SHUTDOWN_RUNTIME_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Upper bound on the node `Shutdown` / `Draining` event write of
/// [`Kubelet::graceful_shutdown`] / [`Kubelet::drain`] (the API may already
/// be unreachable).
const SHUTDOWN_EVENT_TIMEOUT: Duration = Duration::from_secs(2);

/// Upper bound on one inline drain-cordon write ([`Kubelet::drain`] /
/// [`Kubelet::rejoin`]); a pending cordon is retried by the node-status loop.
pub const CORDON_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// `list_sandboxes`, bounded by [`SHUTDOWN_RUNTIME_PROBE_TIMEOUT`] (a timeout
/// is an error, i.e. "runtime unreachable").
async fn list_sandboxes_bounded<R: PodRuntime>(rt: &R) -> Result<Vec<crate::runtime::SandboxInfo>> {
    tokio::time::timeout(SHUTDOWN_RUNTIME_PROBE_TIMEOUT, rt.list_sandboxes())
        .await
        .unwrap_or_else(|_| {
            Err(err(
                ErrorKind::Runtime,
                format!(
                    "runtime did not answer list_sandboxes within {}ms (wedged)",
                    SHUTDOWN_RUNTIME_PROBE_TIMEOUT.as_millis()
                ),
            ))
        })
}

/// Counters exposed for tests / metrics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KubeletStats {
    /// Lease renewals that succeeded.
    pub lease_renewals: u64,
    /// Lease renewal failures.
    pub lease_failures: u64,
    /// Node status writes.
    pub node_status_updates: u64,
    /// Orphaned runtime pods cleaned up at startup.
    pub orphans_cleaned: u64,
    /// Node re-registrations after the Node object disappeared.
    pub node_reregistrations: u64,
    /// API-less teardowns where CNI `DEL` was skipped because the sandbox
    /// network mode was [`crate::runtime::SandboxNetworkMode::Unknown`].
    pub unknown_network_mode_skips: u64,
}

/// The kubelet.
pub struct Kubelet<E: KubeletEnv> {
    shared: Arc<Shared<E>>,
    shutdown_tx: watch::Sender<bool>,
    health: Arc<NodeHealth>,
    lease: Arc<LeaseController>,
    informer: SharedIndexInformer<PodObj>,
    informer_stop: ShutdownController,
    probe_rx: Mutex<Option<mpsc::Receiver<ProbeEvent>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    stats: Arc<Mutex<KubeletStats>>,
    /// An orphan teardown (or the orphan inventory itself) failed: the
    /// background sweep keeps retrying with back-off until it is clean.
    orphans_pending: Arc<AtomicBool>,
    /// `true` once this kubelet process has successfully published a `nodes/status`
    /// update with `Ready=True` ([`crate::node::HealthSnapshot::ready`]).
    published_ready: Arc<AtomicBool>,
    /// Orphan UIDs whose teardown succeeded but whose allocation / user-ID
    /// range release failed to persist and must be retried by the next sweep.
    pending_releases: Arc<Mutex<HashSet<String>>>,
}

impl<E: KubeletEnv> core::fmt::Debug for Kubelet<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Kubelet")
            .field("node", &self.shared.config.node_name)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Routes one informer event to the pod worker owning its UID.
fn dispatch<E: KubeletEnv>(sh: &Arc<Shared<E>>, ev: &InformerEvent<PodObj>) {
    match ev {
        InformerEvent::Added(p) | InformerEvent::Resync(p) => upsert(sh, p, false),
        InformerEvent::Modified { old, new } => {
            if old.metadata.uid != new.metadata.uid {
                // Delete + recreate collapsed into one event (relist): the
                // old UID is gone, the new UID is a brand-new pod.
                upsert(sh, old, true);
            }
            upsert(sh, new, false);
        }
        InformerEvent::Deleted(p) => upsert(sh, p, true),
    }
}

/// Upstream `ActivePodsFunc`: admitted pods that have not terminated, paired
/// with the trusted [`PodSource`] assigned at ingestion.
fn active_pods<E: KubeletEnv>(sh: &Shared<E>) -> Vec<crate::eviction::SourcedPod<Arc<PodObj>>> {
    lock(&sh.senders)
        .iter()
        .filter(|(uid, _)| sh.registry.stage(uid) == Some(WorkerStage::Syncing))
        .map(|(_, tx)| {
            let u = tx.borrow();
            crate::eviction::SourcedPod {
                pod: Arc::clone(&u.pod),
                source: u.source,
            }
        })
        .filter(|p| !crate::status::is_terminal_phase(&p.pod.status.phase))
        .collect()
}

/// Collects image references / IDs used by active pods so node-level image GC
/// never removes an image still needed by a running or starting pod.
fn active_image_refs<E: KubeletEnv>(
    sh: &Shared<E>,
    active: &[crate::eviction::SourcedPod<Arc<PodObj>>],
) -> HashSet<String> {
    let mut in_use = HashSet::new();
    let collect_pod = |p: &rk_api_core::core_v1::Pod, set: &mut HashSet<String>| {
        for c in p
            .spec
            .containers
            .iter()
            .flatten()
            .chain(&p.spec.init_containers)
        {
            if !c.image.is_empty() {
                set.insert(c.image.clone());
            }
        }
        for ec in &p.spec.ephemeral_containers {
            if !ec.ephemeral_container_common.image.is_empty() {
                set.insert(ec.ephemeral_container_common.image.clone());
            }
        }
        // KEP-4639: an `image` volume's layers are the lower layers of a
        // live read-only overlay — never reclaimed under it.
        for v in &p.spec.volumes {
            if let Some(iv) = v.volume_source.image.as_deref() {
                if !iv.reference.is_empty() {
                    set.insert(iv.reference.clone());
                }
            }
        }
        for st in p
            .status
            .container_statuses
            .iter()
            .chain(&p.status.init_container_statuses)
            .chain(&p.status.ephemeral_container_statuses)
        {
            if !st.image.is_empty() {
                set.insert(st.image.clone());
            }
            if !st.image_id.is_empty() {
                set.insert(st.image_id.clone());
            }
        }
    };
    for p in active {
        collect_pod(&p.pod.0, &mut in_use);
    }
    // Also protect pods currently starting or terminating (Gated / Terminating).
    for tx in lock(&sh.senders).values() {
        let pod = Arc::clone(&tx.borrow().pod);
        if !crate::status::is_terminal_phase(&pod.status.phase) {
            collect_pod(&pod.0, &mut in_use);
        }
    }
    in_use
}

/// Node-level reclamation before pod eviction (upstream
/// `reclaimNodeLevelResources` + `buildSignalToNodeReclaimFuncs`): removes
/// dead/exited containers not owned as the current attempt of a live pod, and
/// unused cached images. Returns `true` if any reclaimer ran.
async fn reclaim_node_disk<E: KubeletEnv>(
    sh: &Shared<E>,
    signal: crate::eviction::Signal,
    dedicated_image_fs: bool,
    active: &[crate::eviction::SourcedPod<Arc<PodObj>>],
) -> bool {
    use crate::eviction::Signal;
    use crate::runtime::{ContainerRunState, ImageService as _};

    let reclaim_containers_and_images = match signal {
        Signal::ImageFsAvailable | Signal::ImageFsInodesFree => true,
        Signal::NodeFsAvailable | Signal::NodeFsInodesFree => !dedicated_image_fs,
        Signal::MemoryAvailable | Signal::PidAvailable => false,
    };
    if !reclaim_containers_and_images {
        return false;
    }

    // 1. Reclaim dead/unused exited containers (upstream `DeleteAllUnusedContainers`).
    let live_uids: HashSet<String> = lock(&sh.senders).keys().cloned().collect();
    if let Ok(containers) = sh.deps.runtime.list_containers(None).await {
        // Keep the latest attempt per (pod_uid, container_name) for live pods
        // so status reporting keeps `lastState`; remove everything else exited.
        let mut newest: HashMap<(&str, &str), u32> = HashMap::new();
        for c in &containers {
            if live_uids.contains(&c.pod_uid) {
                let entry = newest
                    .entry((c.pod_uid.as_str(), c.name.as_str()))
                    .or_insert(c.attempt);
                if c.attempt > *entry {
                    *entry = c.attempt;
                }
            }
        }
        for c in &containers {
            if c.state != ContainerRunState::Exited {
                continue;
            }
            let keep = live_uids.contains(&c.pod_uid)
                && newest.get(&(c.pod_uid.as_str(), c.name.as_str())) == Some(&c.attempt);
            if !keep {
                let _rm = sh.deps.runtime.remove_container(&c.id).await.is_err();
            }
        }
    }

    // 2. Reclaim unused cached images (upstream `DeleteUnusedImages`).
    //    The persisted image-volume records (manifest reference, image ID
    //    and every lower-layer digest) are GC roots too: they survive a
    //    kubelet restart and the pod object's deletion until orphan teardown
    //    has detached the overlay. If they cannot be read, image GC is
    //    skipped (fail closed: never reclaim a layer under a live mount).
    //    Roots are collected and the sweep runs under the EXCLUSIVE image-GC
    //    gate, so no image volume is between its pull and its persisted
    //    record meanwhile (pod workers hold the gate shared across both).
    let _ran = gated_image_gc(
        &sh.image_gc_gate,
        async {
            let mut in_use = active_image_refs(sh, active);
            let vols = Arc::clone(&sh.deps.volumes);
            let roots = tokio::task::spawn_blocking(move || vols.image_volume_gc_roots()).await;
            let Ok(Ok(roots)) = roots else {
                return None;
            };
            in_use.extend(roots);
            Some(in_use)
        },
        |in_use| async move {
            let _gc = sh.deps.images.reclaim_unused(&in_use).await.is_err();
        },
    )
    .await;
    // 3. Reclaim runtime-side rootfs cache artifacts (ComposeFS EROFS images
    //    and blobs) no longer referenced by any live container.
    let _cfs_gc = sh.deps.runtime.reclaim_rootfs_cache().await.is_err();
    true
}

/// Image GC under the node-wide image-GC gate held EXCLUSIVELY: the roots
/// are collected (`collect`, `None`: skip GC — fail closed) and swept
/// (`sweep`) with no image-volume publication in flight, so no layer can be
/// pulled-but-not-yet-recorded between the root snapshot and the sweep.
/// Returns whether the sweep ran.
async fn gated_image_gc<C, S, F>(gate: &tokio::sync::RwLock<()>, collect: C, sweep: S) -> bool
where
    C: core::future::Future<Output = Option<HashSet<String>>>,
    S: FnOnce(HashSet<String>) -> F,
    F: core::future::Future<Output = ()>,
{
    let _exclusive = gate.write().await;
    let Some(roots) = collect.await else {
        return false;
    };
    sweep(roots).await;
    true
}

/// Node-pressure eviction housekeeping (upstream `eviction.Manager.Start`):
/// every monitoring interval evaluates thresholds over a fresh stats sample,
/// runs node-level reclamation (dead containers + unused images) and
/// re-samples before choosing a victim under disk pressure, and waits
/// (bounded by [`POD_CLEANUP_TIMEOUT`]) for the victim's cleanup to reach
/// [`WorkerStage::Terminated`] before sampling again.
async fn eviction_loop<E: KubeletEnv>(sh: Arc<Shared<E>>, health: Arc<NodeHealth>) {
    use crate::eviction::{POD_CLEANUP_TIMEOUT, Pressure};
    let mut shutdown = sh.shutdown.clone();
    let interval = sh.eviction.config().monitoring_interval;
    loop {
        tokio::select! {
            () = tokio::time::sleep(interval) => {}
            _ = shutdown.changed() => return,
        }
        if *shutdown.borrow() {
            return;
        }
        let Some(provider) = sh.eviction.provider() else {
            continue;
        };
        let active = active_pods(&sh);
        let sampled = active.clone();
        let prov = Arc::clone(&provider);
        let job = move || crate::eviction::sample(&*prov, &sampled);
        let Ok(Ok(mut summary)) = tokio::task::spawn_blocking(job).await else {
            continue;
        };
        let due = sh.eviction.evaluate(sh.deps.clock.now(), &summary);
        let conds = sh.eviction.conditions();
        health.set_memory_pressure(conds.contains(&Pressure::Memory));
        health.set_disk_pressure(conds.contains(&Pressure::Disk));
        health.set_pid_pressure(conds.contains(&Pressure::Pid));
        let Some(threshold) = due else {
            continue;
        };
        let node = &sh.config.node_name;
        let msg = format!("Attempting to reclaim {}", threshold.signal.resource());
        sh.recorder
            .record(
                &EventTarget::node(node, node),
                EventType::Warning,
                "EvictionThresholdMet",
                &msg,
            )
            .await;

        // Upstream `reclaimNodeLevelResources`: reclaim dead containers and
        // unused images, then re-sample before selecting any pod to evict.
        let dedicated = provider.dedicated_image_fs();
        if reclaim_node_disk(&sh, threshold.signal, dedicated, &active).await {
            let resampled = active.clone();
            let prov2 = Arc::clone(&provider);
            let job2 = move || crate::eviction::sample(&*prov2, &resampled);
            if let Ok(Ok(fresh)) = tokio::task::spawn_blocking(job2).await {
                if sh.eviction.thresholds_resolved_after_reclaim(&fresh) {
                    continue;
                }
                summary = fresh;
            }
        }

        let Some(req) = sh.eviction.select_victim(threshold, &summary, &active) else {
            continue;
        };
        if let Some(w) = sh.registry.waker(&req.uid) {
            w.notify_one();
        }
        // Upstream `waitForPodsCleanup`: wait until the victim's worker has
        // finished teardown (`Terminated` / removed) or the bounded timeout
        // elapses, never stopping early when the worker enters `Terminating`.
        tokio::select! {
            () = sh.registry.wait_cleaned_up(&req.uid) => {}
            () = tokio::time::sleep(POD_CLEANUP_TIMEOUT) => {}
            _ = shutdown.changed() => return,
        }
    }
}

fn upsert<E: KubeletEnv>(sh: &Arc<Shared<E>>, pod: &Arc<PodObj>, removed: bool) {
    let uid = pod.metadata.uid.clone();
    if uid.is_empty() {
        return;
    }
    let mut senders = lock(&sh.senders);
    if let Some(tx) = senders.get(&uid) {
        tx.send_modify(|u| {
            u.pod = Arc::clone(pod);
            u.removed |= removed;
            u.source = crate::eviction::PodSource::Api;
        });
        return;
    }
    if removed || *sh.shutdown.borrow() || lock(&sh.finished).contains(&uid) {
        return;
    }
    let (tx, rx) = watch::channel(PodUpdate {
        pod: Arc::clone(pod),
        removed: false,
        source: crate::eviction::PodSource::Api,
    });
    senders.insert(uid.clone(), tx);
    let wake = sh.registry.register(&uid, &full_name(&pod.metadata));
    let handle = tokio::spawn(run_worker(Arc::clone(sh), uid.clone(), rx, wake));
    // Registered before `senders` is released so `shutdown` (which flips the
    // flag, then drains `workers`) can never miss a just-spawned worker.
    lock(&sh.workers).insert(uid, handle);
    drop(senders);
}

impl<E: KubeletEnv> Kubelet<E> {
    /// Builds a kubelet (nothing runs until [`Self::start`]).
    ///
    /// # Errors
    /// Invalid node name / informer configuration, or an
    /// `allowed_unsafe_sysctls` entry that is not a valid, namespaced sysctl
    /// pattern (upstream refuses to start with one).
    pub fn new(deps: Deps<E>, config: KubeletConfig) -> Result<Self> {
        crate::sysctl::validate_allowed_unsafe(&config.allowed_unsafe_sysctls).map_err(|e| {
            err(
                ErrorKind::Invalid,
                format!("invalid allowedUnsafeSysctls: {e}"),
            )
        })?;
        let ctx = RequestContext::new(
            Identity::node(&config.node_name).map_err(|e| Error::api("node identity", e))?,
        )
        .with_user_agent(USER_AGENT_KUBELET);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (probe_tx, probe_rx) = mpsc::channel(PROBE_QUEUE);
        let mut icfg = InformerConfig::new()
            .with_field_selector(format!("spec.nodeName={}", config.node_name));
        icfg.request_context = ctx.clone();
        let informer = SharedIndexInformer::new(icfg)
            .map_err(|e| err(ErrorKind::Invalid, format!("pod informer: {e}")))?;
        let lease = Arc::new(LeaseController::new(
            config.node_name.clone(),
            config.node_lease_duration_seconds,
            Arc::clone(&deps.clock),
        ));
        let checkpoints = config
            .checkpoints
            .clone()
            .unwrap_or_else(|| Arc::new(crate::checkpoint::CheckpointDir::in_memory()));
        let shared = Arc::new(Shared {
            senders: Mutex::new(HashMap::new()),
            workers: Mutex::new(HashMap::new()),
            finished: Mutex::new(VecDeque::new()),
            recorder: EventRecorder::new(
                Arc::clone(&deps.client),
                ctx.clone(),
                &config.node_name,
                Arc::clone(&deps.clock),
            ),
            status: StatusManager::new(Arc::clone(&deps.client), ctx.clone()),
            probes: ProbeManager::new(probe_tx),
            backoff: Backoff::new(
                config.backoff_initial,
                config.backoff_max,
                config.backoff_reset,
            ),
            registry: PodRegistry::default(),
            alloc: crate::allocation::AllocationManager::new(
                &config.resources,
                Arc::clone(&checkpoints),
            )?,
            eviction: crate::eviction::EvictionManager::new(config.eviction.clone()),
            leave_mode: std::sync::atomic::AtomicU8::new(0),
            cordon: Mutex::new(None),
            cordon_lock: tokio::sync::Mutex::new(()),
            userns: crate::userns::UserNsManager::new(
                config.resources.pods,
                Arc::clone(&checkpoints),
            )?,
            shutdown: shutdown_rx,
            reaping: Mutex::new(HashSet::new()),
            reaped: tokio::sync::Notify::new(),
            volumes_changed: tokio::sync::Notify::new(),
            sweep_lock: tokio::sync::Mutex::new(()),
            image_gc_gate: tokio::sync::RwLock::new(()),
            eviction_ckpt: crate::eviction_checkpoint::EvictionCheckpoint::new(checkpoints)?,
            unknown_network_mode_skips: std::sync::atomic::AtomicU64::new(0),
            deps,
            config,
            ctx,
        });
        Ok(Self {
            shared,
            shutdown_tx,
            health: Arc::new(NodeHealth::default()),
            lease,
            informer,
            informer_stop: ShutdownController::new(),
            probe_rx: Mutex::new(Some(probe_rx)),
            tasks: Mutex::new(Vec::new()),
            stats: Arc::new(Mutex::new(KubeletStats::default())),
            orphans_pending: Arc::new(AtomicBool::new(false)),
            published_ready: Arc::new(AtomicBool::new(false)),
            pending_releases: Arc::new(Mutex::new(HashSet::new())),
        })
    }

    /// The node-pressure eviction manager (install a stats source with
    /// [`crate::eviction::EvictionManager::set_provider`] to activate it).
    #[must_use]
    pub fn eviction(&self) -> &crate::eviction::EvictionManager {
        &self.shared.eviction
    }

    /// The resource allocation manager (admission, in-place resize).
    #[must_use]
    pub fn allocation(&self) -> &crate::allocation::AllocationManager {
        &self.shared.alloc
    }

    /// The `hostUsers: false` ID range allocator.
    #[must_use]
    pub fn userns(&self) -> &crate::userns::UserNsManager {
        &self.shared.userns
    }

    /// Node health inputs (runtime / network readiness, pressure).
    #[must_use]
    pub fn health(&self) -> &Arc<NodeHealth> {
        &self.health
    }

    /// Lease controller.
    #[must_use]
    pub fn lease(&self) -> &Arc<LeaseController> {
        &self.lease
    }

    /// Worker registry (stages by pod UID).
    #[must_use]
    pub fn registry(&self) -> &PodRegistry {
        &self.shared.registry
    }

    /// Stage of a pod worker.
    #[must_use]
    pub fn stage(&self, pod_uid: &str) -> Option<WorkerStage> {
        self.shared.registry.stage(pod_uid)
    }

    /// `(sent, failed)` event counters.
    #[must_use]
    pub fn event_counters(&self) -> (u64, u64) {
        self.shared.recorder.counters()
    }

    /// Live pod-worker tasks (registered handles).
    #[must_use]
    pub fn worker_count(&self) -> usize {
        lock(&self.shared.workers).len()
    }

    /// Successful `pods/status` writes.
    #[must_use]
    pub fn status_writes(&self) -> u64 {
        self.shared.status.writes()
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> KubeletStats {
        let mut s = *lock(&self.stats);
        s.unknown_network_mode_skips = self
            .shared
            .unknown_network_mode_skips
            .load(Ordering::Relaxed);
        s
    }

    /// `true` when this kubelet instance's most recently committed `nodes/status`
    /// update reported both runtime and network ready.
    #[must_use]
    pub fn last_published_ready(&self) -> bool {
        self.published_ready.load(Ordering::Acquire)
    }

    /// `true` while orphaned pod state could not be fully released (a failed
    /// teardown, an unreadable inventory, an undecidable owner lookup) and
    /// the background orphan sweep is still retrying it.
    #[must_use]
    pub fn orphans_pending(&self) -> bool {
        self.orphans_pending.load(Ordering::Acquire)
    }

    /// Probe manager (results by container id).
    #[must_use]
    pub fn probes(&self) -> &ProbeManager {
        &self.shared.probes
    }

    /// Configuration.
    #[must_use]
    pub fn config(&self) -> &KubeletConfig {
        &self.shared.config
    }

    /// Read-only view of this kubelet's current Pods and cached `PodStatus`es
    /// (for kubelet container-log resolution).
    #[must_use]
    pub fn pod_lookup(&self) -> crate::status::KubeletPodLookup {
        crate::status::KubeletPodLookup::new(
            self.informer.lister(),
            self.shared.status.observed_cache(),
        )
    }

    fn spawn(&self, fut: impl core::future::Future<Output = ()> + Send + 'static) {
        lock(&self.tasks).push(tokio::spawn(fut));
    }

    /// Registers the node, immediately starts the independent Lease
    /// heartbeat, starts the pod informer, adopts running pods / removes
    /// orphans once the informer synced, and starts every loop.
    ///
    /// # Errors
    /// Node registration or informer sync failures (a failing Lease write
    /// never blocks startup: the heartbeat retries with back-off).
    pub async fn start(&self) -> Result<()> {
        let sh = &self.shared;
        let client = Arc::clone(&sh.deps.client);
        check_health(sh, &self.health).await;
        let node = register_node(
            &*client,
            &sh.ctx,
            &sh.config,
            self.health.snapshot(),
            sh.deps.clock.now(),
        )
        .await?;
        self.lease.set_node_uid(&node.metadata.uid);
        // Upstream `kubelet.go`: the node lease controller runs on its own
        // right after registration, independent of pod sync / orphan sweeps.
        self.spawn(lease_loop(
            Arc::clone(sh),
            Arc::clone(&self.lease),
            Arc::clone(&self.stats),
        ));
        let target = EventTarget::node(&sh.config.node_name, &node.metadata.uid);
        sh.recorder
            .record(
                &target,
                EventType::Normal,
                reason::STARTING,
                "Starting kubelet.",
            )
            .await;
        self.spawn(node_status_loop(
            Arc::clone(sh),
            Arc::clone(&self.health),
            Arc::clone(&self.lease),
            Arc::clone(&self.stats),
            Arc::clone(&self.published_ready),
        ));

        self.spawn(eviction_loop(Arc::clone(sh), Arc::clone(&self.health)));

        if let Some(events) = sh.deps.runtime.take_events() {
            self.spawn(runtime_pump(Arc::clone(sh), events));
        }
        if let Some(rx) = lock(&self.probe_rx).take() {
            self.spawn(probe_pump(Arc::clone(sh), rx));
        }
        self.start_informer();
        self.informer
            .wait_for_sync()
            .await
            .map_err(|e| err(ErrorKind::Api, format!("pod informer sync: {e}")))?;
        // A failed startup sweep (or a single failed orphan teardown) never
        // blocks startup and is never forgotten: it is marked pending and the
        // background sweep retries it with back-off until everything leaked
        // was released.
        let _swept = Box::pin(self.recover_existing_pods()).await.is_err();
        self.spawn(orphan_retry_loop(
            Arc::clone(sh),
            self.informer.clone(),
            Arc::clone(&self.stats),
            Arc::clone(&self.orphans_pending),
            Arc::clone(&self.pending_releases),
        ));
        Ok(())
    }

    fn start_informer(&self) {
        let sh = Arc::clone(&self.shared);
        let guard = self
            .informer
            .add_sync_handler(move |ev: &InformerEvent<PodObj>| dispatch(&sh, ev));
        let informer = self.informer.clone();
        let client = Arc::clone(&self.shared.deps.client);
        let signal = self.informer_stop.signal();
        self.spawn(async move {
            let _guard = guard;
            let _ended = informer.run(&*client, signal).await.is_err();
        });
    }

    /// Restart adoption: pods in the API are adopted by their workers
    /// (running containers keep running); runtime sandboxes, leaked runtime
    /// leftovers ([`crate::runtime::PodRuntime::list_leaked_pod_uids`]) and
    /// volume directories whose UID is no longer bound to this node are torn
    /// down.
    ///
    /// Race-free by construction:
    /// * it first waits for the pod informer's initial sync (calling it
    ///   earlier never reaps anything);
    /// * runtime and volume inventories are snapshotted **before** the set
    ///   of known pods is read;
    /// * immediately before each teardown the UID is re-checked against the
    ///   informer cache, the live worker registry and (when the runtime knows
    ///   the pod's name) a live API `GET`, and claimed under the worker lock
    ///   so a pod arriving meanwhile is never killed — its worker simply
    ///   waits for the claim to be released.
    ///
    /// Anything that could not be released — a failed teardown, an
    /// unreadable leftover / volume inventory (e.g. an unreadable rootfs
    /// owner marker), an owner lookup that failed — marks the sweep pending
    /// ([`Self::orphans_pending`]); the background sweep retries it. Returns
    /// the number of orphans released by this pass.
    ///
    /// # Errors
    /// Informer sync or sandbox listing failures (also marked pending).
    pub async fn recover_existing_pods(&self) -> Result<usize> {
        sweep_orphans(
            &self.shared,
            &self.informer,
            &self.stats,
            &self.orphans_pending,
            &self.pending_releases,
        )
        .await
    }

    /// Graceful node shutdown ("graceful leave", [`crate::node_shutdown`]):
    /// reports `Ready=False` ("node is shutting down") right away, rejects
    /// every new pod, then terminates the running pods through their workers
    /// — regular pods first (`periods.total - periods.critical`), critical
    /// pods last (`periods.critical`) — each reported `Failed` /
    /// `Terminated` with `DisruptionTarget`, so their controllers replace
    /// them elsewhere immediately.
    ///
    /// Bounded by `periods.total`: each group waits at most its period for
    /// its pods' cleanup. The kubelet keeps running (Lease, node status,
    /// status writes) — call [`Self::shutdown`] afterwards to stop it.
    /// Calling it again re-runs the kill pass over whatever is still active.
    pub async fn graceful_shutdown(
        &self,
        periods: crate::node_shutdown::ShutdownGracePeriods,
    ) -> crate::node_shutdown::NodeShutdownReport {
        Box::pin(self.leave(periods, crate::node_shutdown::LeaveMode::Shutdown)).await
    }

    /// Drain while staying connected ([`crate::node_shutdown`], "Drain"):
    /// the node cordons itself (`spec.unschedulable` +
    /// [`crate::node_shutdown::DRAINED_ANNOTATION`]; written inline for at
    /// most [`CORDON_WRITE_TIMEOUT`], then retried by the node-status loop),
    /// stays `Ready`, rejects new pods and terminates the running ones
    /// exactly like [`Self::graceful_shutdown`]. Undone by [`Self::rejoin`].
    /// During a shutdown it changes nothing but re-runs the kill pass.
    pub async fn drain(
        &self,
        periods: crate::node_shutdown::ShutdownGracePeriods,
    ) -> crate::node_shutdown::NodeShutdownReport {
        Box::pin(self.leave(periods, crate::node_shutdown::LeaveMode::Drain)).await
    }

    /// Ends a drain: admission reopens, kills queued but not yet taken by a
    /// worker are dropped, and the node's own drain cordon is lifted
    /// (inline for at most [`CORDON_WRITE_TIMEOUT`], then retried by the
    /// node-status loop; an operator's cordon is left alone). Also lifts a
    /// cordon left by a drain of an earlier kubelet process.
    ///
    /// # Errors
    /// The node is shutting down ([`Self::graceful_shutdown`]): there is no
    /// way back for this kubelet.
    pub async fn rejoin(&self) -> Result<crate::node_shutdown::RejoinReport> {
        use crate::node_shutdown::LeaveMode;
        let sh = &self.shared;
        let drain = LeaveMode::to_u8(Some(LeaveMode::Drain));
        let was_draining = match sh.leave_mode() {
            Some(LeaveMode::Shutdown) => {
                return Err(err(
                    ErrorKind::Invalid,
                    "the node is shutting down; it rejoins when its agent restarts",
                ));
            }
            Some(LeaveMode::Drain) => sh
                .leave_mode
                .compare_exchange(drain, 0, Ordering::AcqRel, Ordering::Acquire)
                .is_ok(),
            None => false,
        };
        let cancelled = sh.eviction.cancel_node_shutdown_requests();
        set_cordon_intent(sh, false);
        let cordon = bounded_cordon(sh).await;
        let node = &sh.config.node_name;
        let msg = "Node rejoined: admitting pods again";
        let target = EventTarget::node(node, node);
        let event = sh
            .recorder
            .record(&target, EventType::Normal, "Rejoined", msg);
        let _timed_out = tokio::time::timeout(SHUTDOWN_EVENT_TIMEOUT, Box::pin(event))
            .await
            .is_err();
        Ok(crate::node_shutdown::RejoinReport {
            was_draining,
            cancelled,
            cordon,
        })
    }

    /// The leave in effect ([`Self::graceful_shutdown`] / [`Self::drain`]).
    #[must_use]
    pub fn leave_mode(&self) -> Option<crate::node_shutdown::LeaveMode> {
        self.shared.leave_mode()
    }

    /// The drain / rejoin cordon: `(drained, state)` of the latest intent
    /// (`None`: this kubelet never drained or rejoined).
    #[must_use]
    pub fn cordon_state(&self) -> Option<(bool, crate::node_shutdown::CordonState)> {
        lock(&self.shared.cordon).map(|c| (c.drained, c.state))
    }

    async fn leave(
        &self,
        periods: crate::node_shutdown::ShutdownGracePeriods,
        mode: crate::node_shutdown::LeaveMode,
    ) -> crate::node_shutdown::NodeShutdownReport {
        use crate::node_shutdown::LeaveMode;
        let sh = &self.shared;
        // Admission first, so no pod can become active after the snapshot
        // below without being rejected. A shutdown overrides a drain; a
        // drain never downgrades a shutdown.
        match mode {
            LeaveMode::Shutdown => sh
                .leave_mode
                .store(LeaveMode::to_u8(Some(mode)), Ordering::Release),
            LeaveMode::Drain => {
                let _already_shutting_down = sh
                    .leave_mode
                    .compare_exchange(
                        0,
                        LeaveMode::to_u8(Some(mode)),
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err();
            }
        }
        let effective = sh.leave_mode().unwrap_or(mode);
        let mut report = crate::node_shutdown::NodeShutdownReport::default();
        let (reason, msg) = match effective {
            LeaveMode::Shutdown => {
                self.health.set_shutting_down(true);
                (
                    "Shutdown",
                    format!(
                        "Shutdown manager detected shutdown event, terminating pods within {:?}",
                        periods.total
                    ),
                )
            }
            LeaveMode::Drain => {
                set_cordon_intent(sh, true);
                report.cordon = Some(bounded_cordon(sh).await);
                (
                    "Draining",
                    format!(
                        "Node draining: cordoned, terminating pods within {:?}",
                        periods.total
                    ),
                )
            }
        };
        let node = &sh.config.node_name;
        // Best effort and bounded: a node leaving the network must not spend
        // its grace budget on an API write that can not succeed.
        let target = EventTarget::node(node, node);
        let event = sh.recorder.record(&target, EventType::Normal, reason, &msg);
        let _timed_out = tokio::time::timeout(SHUTDOWN_EVENT_TIMEOUT, Box::pin(event))
            .await
            .is_err();
        let mut requested: HashSet<String> = HashSet::new();
        for idx in 0..2 {
            // Re-read the active pods per group: a pod admitted just before
            // the flag was set reaches `Syncing` late and is caught by the
            // critical (last) pass instead of being missed.
            let active = active_pods(sh);
            let planned = crate::node_shutdown::plan_groups(
                active
                    .iter()
                    .map(|p| &p.pod.0)
                    .filter(|p| !requested.contains(&p.metadata.uid)),
                periods,
            );
            let [regular, critical] = planned;
            let group = if idx == 0 {
                regular
            } else {
                // Stragglers from the regular group go with the last pass.
                let mut g = critical;
                g.kills.extend(regular.kills);
                g
            };
            for kill in &group.kills {
                if sh
                    .eviction
                    .request_node_shutdown(&kill.uid, kill.grace, effective.pod_message())
                {
                    report.requested += 1;
                }
                requested.insert(kill.uid.clone());
                if let Some(w) = sh.registry.waker(&kill.uid) {
                    w.notify_one();
                }
            }
            let deadline = tokio::time::Instant::now() + group.period;
            for kill in &group.kills {
                let cleaned =
                    tokio::time::timeout_at(deadline, sh.registry.wait_cleaned_up(&kill.uid)).await;
                if cleaned.is_ok() {
                    report.terminated += 1;
                } else {
                    report.timed_out.push(kill.uid.clone());
                }
            }
        }
        report
    }

    /// Stops every loop and worker **without touching containers** (a
    /// restarted kubelet adopts them). Workers are joined *before* the probe
    /// workers are stopped, so an in-flight pod worker can never register a
    /// new probe after `stop_all`.
    ///
    /// The shutdown flag is set and the worker handles are drained while
    /// holding the worker-registration lock (`senders`, the lock `upsert`
    /// spawns under), so no worker can be spawned after the drain began.
    pub async fn shutdown(&self) {
        let workers: Vec<JoinHandle<()>> = {
            let senders = lock(&self.shared.senders);
            let _sent = self.shutdown_tx.send(true).is_err();
            let drained = lock(&self.shared.workers).drain().map(|(_, h)| h).collect();
            drop(senders);
            drained
        };
        self.informer_stop.shutdown();
        for h in workers {
            let _joined = h.await.is_err();
        }
        self.shared.probes.stop_all();
        let tasks: Vec<JoinHandle<()>> = lock(&self.tasks).drain(..).collect();
        for t in tasks {
            t.abort();
            let _joined = t.await.is_err();
        }
    }

    /// Node-owned-runtime shutdown: after [`Self::shutdown`] (every pod worker
    /// is joined, so nothing can recreate a sandbox), tears down **every**
    /// pod the runtime still holds — running containers stopped, CNI `DEL`,
    /// sandbox stopped and removed (netns unpinned, rootfs overlay unmounted,
    /// pod cgroup removed) — while the runtime and CNI plugins are still up.
    ///
    /// Pod objects are never touched (the API keeps them, so a restarted
    /// kubelet recreates their sandboxes) and volume directories stay in
    /// place for the restart to reuse — but every tmpfs-backed payload
    /// volume (Secret / ConfigMap / downwardAPI / projected
    /// `kube-api-access-*` token) is unmounted
    /// ([`VolumeManager::release_memory_volumes`]), so no token / Secret
    /// bytes outlive the process that owns the runtime; the restart
    /// re-projects them. A `Memory` `emptyDir` stays mounted with its
    /// contents (same pod UID: Kubernetes `emptyDir` lifetime), adopted by
    /// the restart and unmounted on pod deletion. Used when the kubelet's process also owns the
    /// runtime and is about to stop it: `kill`ing the runtime instead would
    /// bypass CNI `DEL` and leak veths, IPAM leases, netns pins and mounts.
    ///
    /// **Runtime unreachable** (e.g. its supervisor was killed with live
    /// pods and the runtime exited with it — or it is wedged and does not
    /// answer `list_sandboxes` within [`SHUTDOWN_RUNTIME_PROBE_TIMEOUT`]):
    /// the inventory never bails out.
    /// Every pod known from the kubelet's in-memory state (pod cache, pod
    /// workers) and the on-host inventory (leaked rootfs markers, pinned
    /// sandbox namespaces) is torn down OFFLINE instead
    /// (`teardown_pod_offline`): processes stopped through the pod cgroup,
    /// CNI `DEL` through the still-pinned netns, netns unpinned, overlays
    /// unmounted, pod cgroup removed. A pod whose online teardown fails
    /// because the runtime died mid-way is retried offline as well.
    ///
    /// Every pod is attempted; returns how many were torn down.
    ///
    /// # Errors
    /// Called before [`Self::shutdown`], an inventory could not be taken,
    /// rootfs leftovers with unreadable owner markers remain, or any
    /// teardown failed (the first error, after trying all of them).
    pub async fn teardown_all_pods_for_shutdown(&self) -> Result<usize> {
        if !*self.shutdown_tx.borrow() {
            return Err(err(
                ErrorKind::Invalid,
                "teardown_all_pods_for_shutdown requires a stopped kubelet (call shutdown first)",
            ));
        }
        let sh = &self.shared;
        let _serial = sh.sweep_lock.lock().await;
        let rt = &sh.deps.runtime;
        let mut first_err: Option<Error> = None;
        let mut uids: BTreeSet<String> = BTreeSet::new();
        let mut offline = match list_sandboxes_bounded(rt.as_ref()).await {
            Ok(list) => {
                uids.extend(list.into_iter().map(|s| s.pod_uid));
                false
            }
            Err(_) => true,
        };
        match rt.list_leaked_pod_uids().await {
            Ok(inv) => {
                uids.extend(inv.pod_uids);
                if inv.unreadable_markers > 0 {
                    first_err = Some(unreadable_markers_err(inv.unreadable_markers));
                }
            }
            Err(e) => first_err = Some(e),
        }
        if offline {
            self.extend_offline_inventory(&mut uids, &mut first_err)
                .await;
        }
        let started_offline = offline;
        // Detach every host-visible bind-mount staging on disk across all
        // backends BEFORE stopping any sandbox — independently of runtime
        // reachability or pod inventories — so a recursive `hostPath: /`
        // staging (including an orphan or late-discovered pod) cannot keep
        // another pod's sandbox nsfs mountpoints pinned (`EBUSY` on
        // `stop_sandbox`). Kept separate from `uids` / `done`.
        if let Err(e) = rt.unstage_all_staging_mounts().await {
            first_err.get_or_insert(e);
        }
        let mut done = 0usize;
        for uid in &uids {
            match self.teardown_one_for_shutdown(uid, &mut offline).await {
                Ok(()) => done += 1,
                Err(e) => {
                    first_err.get_or_insert(e);
                }
            }
        }
        if offline && !started_offline {
            // The runtime died mid-teardown: also release the pods only the
            // offline inventory knows.
            let mut late = BTreeSet::new();
            self.extend_offline_inventory(&mut late, &mut first_err)
                .await;
            for uid in late.difference(&uids) {
                match self.teardown_one_for_shutdown(uid, &mut offline).await {
                    Ok(()) => done += 1,
                    Err(e) => {
                        first_err.get_or_insert(e);
                    }
                }
            }
        }
        // Rule 6: no tmpfs-backed payload mount (Secret / ConfigMap /
        // downwardAPI / projected `kube-api-access-*` token) outlives the
        // process that owns the runtime; the restart re-projects them. Rule 3:
        // a `Memory` emptyDir keeps its mount and contents (the pod UID lives
        // on; the restart adopts it) — only pod deletion unmounts it.
        if let Err(e) = self.release_memory_volumes_for_shutdown().await {
            first_err.get_or_insert(e);
        }
        // Nothing may be reported clean while owner-unknown rootfs remain.
        if first_err.is_none() {
            first_err = self.leftover_rootfs_error().await;
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(done),
        }
    }

    /// Releases ([`VolumeManager::release_memory_volumes`]) the tmpfs-backed
    /// payload volumes of every pod that still owns a volume directory. Every pod is
    /// attempted; returns how many mounts were released, or the first error.
    /// Each pod's trusted `medium: Memory` `emptyDir` names come from the
    /// kubelet's own pod cache ([`Self::trusted_memory_empty_dirs`]); a pod
    /// it does not know gets none (unmarked mounts are then released).
    async fn release_memory_volumes_for_shutdown(&self) -> Result<usize> {
        let vols = Arc::clone(&self.shared.deps.volumes);
        let trusted = self.trusted_memory_empty_dirs();
        tokio::task::spawn_blocking(move || {
            let mut released = 0usize;
            let mut first: Option<Error> = None;
            let unknown = BTreeSet::new();
            for uid in vols.list_pods()? {
                let names = trusted.get(&uid).unwrap_or(&unknown);
                match vols.release_memory_volumes(&uid, names) {
                    Ok(n) => released = released.saturating_add(n),
                    Err(e) => {
                        first.get_or_insert(e);
                    }
                }
            }
            first.map_or(Ok(released), Err)
        })
        .await
        .map_err(|e| err(ErrorKind::Volume, e.to_string()))?
    }

    /// `medium: Memory` `emptyDir` names per pod UID from the TRUSTED API
    /// pod specs the kubelet holds (the pod informer cache and its workers'
    /// latest objects) — never from anything a workload can write. Lets the
    /// shutdown release keep a memory `emptyDir` mounted by a kubelet that
    /// predates the kind markers (see
    /// [`crate::volumes::memory_empty_dir_names`]).
    fn trusted_memory_empty_dirs(&self) -> BTreeMap<String, BTreeSet<String>> {
        let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for pod in self.informer.lister().list_all() {
            if !pod.metadata.uid.is_empty() {
                out.entry(pod.metadata.uid.clone())
                    .or_default()
                    .extend(crate::volumes::memory_empty_dir_names(&pod.spec));
            }
        }
        let senders = lock(&self.shared.senders);
        for (uid, tx) in &*senders {
            let names = crate::volumes::memory_empty_dir_names(&tx.borrow().pod.spec);
            out.entry(uid.clone()).or_default().extend(names);
        }
        drop(senders);
        out
    }

    /// Claims `uid` and tears its runtime state down — offline when the
    /// runtime is (or turns out to be, mid-way) unreachable, which then
    /// flips `offline` for the remaining pods.
    async fn teardown_one_for_shutdown(&self, uid: &str, offline: &mut bool) -> Result<()> {
        let sh = &self.shared;
        if !lock(&sh.reaping).insert(uid.to_owned()) {
            return Err(err(
                ErrorKind::Runtime,
                format!("pod {uid} is already being torn down"),
            ));
        }
        let claim = Arc::new(ReapClaimGuard {
            sh: Arc::clone(sh),
            uid: uid.to_owned(),
        });
        if *offline {
            return teardown_pod_offline(sh, uid, claim).await;
        }
        let res = teardown_pod_runtime(sh, uid, Arc::clone(&claim)).await;
        if res.is_err()
            && list_sandboxes_bounded(sh.deps.runtime.as_ref())
                .await
                .is_err()
        {
            // The runtime died mid-teardown: finish this pod (and every
            // remaining one) offline.
            *offline = true;
            return teardown_pod_offline(sh, uid, claim).await;
        }
        res
    }

    /// `Some` while container rootfs leftovers remain after a shutdown
    /// teardown (unreadable owner markers included).
    async fn leftover_rootfs_error(&self) -> Option<Error> {
        match self.shared.deps.runtime.list_leaked_pod_uids().await {
            Ok(inv) if inv.unreadable_markers > 0 => {
                Some(unreadable_markers_err(inv.unreadable_markers))
            }
            Ok(inv) if !inv.pod_uids.is_empty() => Some(err(
                ErrorKind::Runtime,
                format!(
                    "rootfs of pods {:?} still present after teardown",
                    inv.pod_uids
                ),
            )),
            Ok(_) => None,
            Err(e) => Some(e),
        }
    }

    /// Adds every pod UID known WITHOUT the runtime: the pod cache, the pod
    /// workers' registry and the runtime's offline (on-host) inventory.
    async fn extend_offline_inventory(
        &self,
        uids: &mut BTreeSet<String>,
        first_err: &mut Option<Error>,
    ) {
        let sh = &self.shared;
        uids.extend(
            self.informer
                .lister()
                .list_all()
                .iter()
                .map(|p| p.metadata.uid.clone())
                .filter(|u| !u.is_empty()),
        );
        uids.extend(lock(&sh.senders).keys().cloned());
        uids.extend(sh.registry.stages().into_keys());
        match sh.deps.runtime.list_offline_pod_uids().await {
            Ok(v) => uids.extend(v),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
        match sh.deps.runtime.list_leaked_pod_uids().await {
            Ok(inv) => uids.extend(inv.pod_uids),
            Err(e) => {
                first_err.get_or_insert(e);
            }
        }
    }
}

fn unreadable_markers_err(n: usize) -> Error {
    err(
        ErrorKind::Runtime,
        format!("{n} container rootfs leftover(s) with an unreadable owner marker remain"),
    )
}

/// Outcome of the final re-check of one orphan candidate.
enum Claim<E: KubeletEnv> {
    /// Claimed for teardown; the claim is released when the LAST clone of
    /// the guard drops (the sweep's, and every one moved into a blocking
    /// destructive job: runtime stop / removal, CNI `DEL`, volumes).
    Claimed(Arc<ReapClaimGuard<E>>),
    /// Owned by a live pod / worker: never touched.
    Skip,
    /// Already claimed by another teardown: never touched here, and the
    /// sweep stays pending (its outcome is not this pass's to report).
    Busy,
    /// Ownership could not be decided (API error): never killed on doubt,
    /// but re-checked by the next sweep.
    Doubt,
}

/// RAII claim of one orphan UID in [`Shared::reaping`], shared via `Arc`.
///
/// `Drop` (of the last clone) **always** removes the UID and wakes every
/// waiter ([`Shared::reaped`]) — after a finished `cleanup_orphan`, and
/// equally when the sweep future is cancelled / dropped mid-await — so a
/// UID is never stranded in `reaping` (which would block every later sweep
/// and any pod worker for that UID forever).
///
/// `cleanup_orphan` hands a clone to EVERY destructive step (container
/// stops, CNI `DEL`, sandbox stop / removal, volume teardown) as a
/// [`crate::runtime::TeardownHold`], which blocking implementations move
/// into their `spawn_blocking` job: dropping the sweep future while any of
/// those jobs is queued or running keeps the UID claimed until the job
/// actually finished, so a newly admitted pod worker for the UID can never
/// create a sandbox, attachment or volumes that the abandoned teardown then
/// destroys.
struct ReapClaimGuard<E: KubeletEnv> {
    sh: Arc<Shared<E>>,
    uid: String,
}

impl<E: KubeletEnv> Drop for ReapClaimGuard<E> {
    fn drop(&mut self) {
        lock(&self.sh.reaping).remove(&self.uid);
        self.sh.reaped.notify_waiters();
    }
}

/// Arms the orphan retry unless the sweep ran to completion: a sweep
/// cancelled mid-pass never leaves `pending` cleared by an earlier pass.
struct SweepPending<'a> {
    pending: &'a AtomicBool,
    finished: bool,
}

impl Drop for SweepPending<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.pending.store(true, Ordering::Release);
        }
    }
}

/// One orphan sweep (see [`Kubelet::recover_existing_pods`]). Sets
/// `pending` iff something could not be released (or decided).
///
/// Sweeps are strictly sequential ([`Shared::sweep_lock`], held for the
/// whole pass): each pass re-inventories and re-tries every candidate, so
/// its verdict is authoritative. Overlapping passes could otherwise skip a
/// UID claimed by a sibling, and then overwrite the `pending = true` that
/// sibling set when that UID's teardown failed. A UID still claimed by
/// someone else (never expected while serialised) is left `pending` too.
async fn collect_orphan_inventory<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
) -> Result<(BTreeMap<String, Option<(String, String)>>, bool)> {
    let mut inventory_incomplete = false;
    let sandboxes = sh.deps.runtime.list_sandboxes().await?;
    let mut candidates: BTreeMap<String, Option<(String, String)>> = sandboxes
        .into_iter()
        .map(|s| (s.pod_uid, Some((s.namespace, s.name))))
        .collect();
    // Runtime leftovers without a sandbox record (a leaked overlay rootfs
    // whose `pod-uid` marker outlived the sandbox and the volumes). An
    // unreadable inventory is surfaced as pending (retried), never treated
    // as "nothing leaked".
    // An unreadable marker never hides the readable orphans: they are all
    // released by this pass while the sweep stays pending for the rest.
    match sh.deps.runtime.list_leaked_pod_uids().await {
        Ok(inv) => {
            if inv.unreadable_markers > 0 {
                inventory_incomplete = true;
            }
            for uid in inv.pod_uids {
                candidates.entry(uid).or_insert(None);
            }
        }
        Err(_) => inventory_incomplete = true,
    }
    let vols = Arc::clone(&sh.deps.volumes);
    let vol_pods = tokio::task::spawn_blocking(move || vols.list_pods())
        .await
        .map_err(|e| err(ErrorKind::Volume, e.to_string()))
        .and_then(|r| r);
    match vol_pods {
        Ok(uids) => {
            for uid in uids {
                candidates.entry(uid).or_insert(None);
            }
        }
        Err(_) => inventory_incomplete = true,
    }
    if add_log_dir_candidates(sh, &mut candidates).await.is_err() {
        inventory_incomplete = true;
    }
    Ok((candidates, inventory_incomplete))
}

/// Queues every checkpointed UID (user-ID range, allocation, or pending
/// release) that neither the API cache nor the node inventory knows as a
/// checkpoint-only orphan candidate. Only called after a complete inventory.
fn queue_checkpoint_only<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    known: &HashSet<String>,
    pending_releases: &Mutex<HashSet<String>>,
    candidates: &mut BTreeMap<String, Option<(String, String)>>,
) -> HashSet<String> {
    let mut checkpoint_only: HashSet<String> = HashSet::new();
    let mut stale_ckpts: Vec<String> = sh.userns.uids();
    stale_ckpts.extend(sh.alloc.uids());
    stale_ckpts.extend(lock(pending_releases).iter().cloned());
    for uid in stale_ckpts {
        if !known.contains(&uid) && !candidates.contains_key(&uid) {
            checkpoint_only.insert(uid.clone());
            candidates.insert(uid, None);
        }
    }
    checkpoint_only
}

async fn sweep_orphans<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    informer: &SharedIndexInformer<PodObj>,
    stats: &Mutex<KubeletStats>,
    pending: &AtomicBool,
    pending_releases: &Mutex<HashSet<String>>,
) -> Result<usize> {
    let _serial = sh.sweep_lock.lock().await;
    let mut armed = SweepPending {
        pending,
        finished: false,
    };
    informer
        .wait_for_sync()
        .await
        .map_err(|e| err(ErrorKind::Api, format!("pod informer sync: {e}")))?;
    // 1. Inventories first.
    let (mut candidates, inventory_incomplete) = match collect_orphan_inventory(sh).await {
        Ok(v) => v,
        Err(e) => {
            pending.store(true, Ordering::Release);
            return Err(e);
        }
    };
    // 2. Then what the API (cache) knows.
    let known: HashSet<String> = informer
        .lister()
        .list_all()
        .iter()
        .map(|p| p.metadata.uid.clone())
        .collect();
    candidates.retain(|u, _| !known.contains(u));
    // Never bulk-prune `userns` or `alloc` against a stale worker snapshot,
    // and never release checkpointed user-ID ranges while volume or rootfs
    // inventory is incomplete. Only when the full node inventory succeeded,
    // queue individual checkpoint-only UIDs for per-UID reap claim +
    // confirmed teardown + release below.
    let checkpoint_only: HashSet<String> = if inventory_incomplete {
        HashSet::new()
    } else {
        queue_checkpoint_only(sh, &known, pending_releases, &mut candidates)
    };
    let mut incomplete = inventory_incomplete;
    let mut cleaned = 0usize;
    let mut released_any = false;
    for (uid, named) in &candidates {
        let claim = match claim_orphan(sh, informer, uid, named.as_ref()).await {
            Claim::Claimed(guard) => guard,
            Claim::Skip => continue,
            Claim::Busy | Claim::Doubt => {
                incomplete = true;
                continue;
            }
        };
        let res = cleanup_orphan(sh, uid, Arc::clone(&claim)).await;
        if res.is_ok() {
            if inventory_incomplete {
                // Volume or rootfs inventory was incomplete: the readable
                // leftovers for `uid` were torn down, but NEVER release
                // user-ID ranges or allocations until a complete inventory
                // confirms no hidden leftovers remain for this pod.
                if sh.userns.get(uid).is_some() || sh.alloc.allocated(uid).is_some() {
                    lock(pending_releases).insert(uid.clone());
                }
                drop(claim);
                released_any = true;
                if !checkpoint_only.contains(uid) {
                    cleaned += 1;
                }
                incomplete = true;
            } else if !orphan_teardown_confirmed(sh, uid).await {
                // The runtime reported a clean teardown, but a complete
                // post-cleanup inventory (taken while the reap claim still
                // protects the range) does not positively confirm it: e.g. a
                // rootfs owner marker readable during the inventory became
                // unreadable during teardown, so the rootfs may have
                // survived unattributed. NEVER release the user-ID range or
                // allocation then — another pod could receive a range whose
                // files still exist on disk. Keep the release pending.
                if sh.userns.get(uid).is_some() || sh.alloc.allocated(uid).is_some() {
                    lock(pending_releases).insert(uid.clone());
                }
                drop(claim);
                released_any = true;
                if !checkpoint_only.contains(uid) {
                    cleaned += 1;
                }
                incomplete = true;
            } else {
                // Confirmed teardown with a complete post-cleanup inventory:
                // release the orphan's allocation and user-ID range WHILE
                // still holding the reap claim, so no concurrent worker can
                // race the release.
                let alloc_ok = sh.alloc.remove_pod(uid).is_ok();
                let userns_ok = sh.userns.release(uid).is_ok();
                let ev_ok = sh.eviction_ckpt.release(uid).is_ok();
                drop(claim);
                released_any = true;
                if alloc_ok && userns_ok && ev_ok {
                    lock(pending_releases).remove(uid);
                    if !checkpoint_only.contains(uid) {
                        cleaned += 1;
                    }
                } else {
                    lock(pending_releases).insert(uid.clone());
                    incomplete = true;
                }
            }
        } else {
            drop(claim);
            released_any = true;
            incomplete = true;
        }
    }
    // A rootfs owner marker may have become unreadable between the
    // inventory and the cleanup: `remove_sandbox` then finds no rootfs for
    // the orphan (owner unknown) and succeeds, although the rootfs leaked —
    // and the marker may be readable again by now. Re-check the inventory
    // before clearing `pending`: any unreadable marker, OR any surviving
    // readable leaked UID that no desired / live pod owns, keeps the sweep
    // pending.
    if !incomplete && released_any {
        match sh.deps.runtime.list_leaked_pod_uids().await {
            Ok(inv) if inv.unreadable_markers == 0 => {
                if surviving_orphan(sh, informer, &inv.pod_uids) {
                    incomplete = true;
                }
            }
            _ => incomplete = true,
        }
    }
    lock(stats).orphans_cleaned += u64::try_from(cleaned).unwrap_or(u64::MAX);
    armed.finished = true;
    pending.store(incomplete, Ordering::Release);
    Ok(cleaned)
}

/// Adds every validated pod log directory `<log_root>/<ns>_<name>_<uid>`
/// ([`list_pod_log_dirs`]) to the orphan `candidates`: a pod whose runtime
/// records and volumes are already gone but whose log removal failed has
/// its logs as its only remaining state. Candidates are **named**, so the
/// claim re-checks the live API object by namespace/name in addition to the
/// pod cache and live workers ([`claim_orphan`]): an active pod's log
/// directory is never touched.
///
/// # Errors
/// Unreadable log root: the caller keeps the sweep pending.
async fn add_log_dir_candidates<E: KubeletEnv>(
    sh: &Shared<E>,
    candidates: &mut BTreeMap<String, Option<(String, String)>>,
) -> Result<()> {
    let log_root = sh.config.log_root.clone();
    let dirs = tokio::task::spawn_blocking(move || list_pod_log_dirs(&log_root))
        .await
        .map_err(|e| err(ErrorKind::Volume, e.to_string()))??;
    for (ns, name, uid) in dirs {
        let named = candidates.entry(uid).or_insert(None);
        if named.is_none() {
            *named = Some((ns, name));
        }
    }
    Ok(())
}

/// Post-cleanup inventory for one orphan, taken WHILE its reap claim is
/// still held: `true` only when a **complete** node inventory positively
/// shows no remaining reference to `uid` — no runtime sandbox record, no
/// leaked rootfs owned by it, **zero** unreadable rootfs owner markers (an
/// unknown owner may be this pod), and no pod volume directory. Any listing
/// error is "not confirmed" (fail closed).
async fn orphan_teardown_confirmed<E: KubeletEnv>(sh: &Arc<Shared<E>>, uid: &str) -> bool {
    match sh.deps.runtime.list_sandboxes().await {
        Ok(list) if !list.iter().any(|s| s.pod_uid == uid) => {}
        _ => return false,
    }
    match sh.deps.runtime.list_leaked_pod_uids().await {
        Ok(inv) if inv.unreadable_markers == 0 && !inv.pod_uids.iter().any(|u| u == uid) => {}
        _ => return false,
    }
    let vols = Arc::clone(&sh.deps.volumes);
    let vol_pods = tokio::task::spawn_blocking(move || vols.list_pods()).await;
    matches!(vol_pods, Ok(Ok(uids)) if !uids.iter().any(|u| u == uid))
}

/// `true` when `leaked` holds a UID that neither the pod cache (desired
/// pods) nor a pod worker (live pods) owns: an orphan survived the sweep.
fn surviving_orphan<E: KubeletEnv>(
    sh: &Shared<E>,
    informer: &SharedIndexInformer<PodObj>,
    leaked: &[String],
) -> bool {
    if leaked.is_empty() {
        return false;
    }
    let known: HashSet<String> = informer
        .lister()
        .list_all()
        .iter()
        .map(|p| p.metadata.uid.clone())
        .collect();
    let senders = lock(&sh.senders);
    leaked
        .iter()
        .any(|u| !known.contains(u) && !senders.contains_key(u))
}

/// Final re-check of an orphan candidate; on success the UID is marked as
/// being reaped (atomically with respect to worker creation).
async fn claim_orphan<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    informer: &SharedIndexInformer<PodObj>,
    uid: &str,
    named: Option<&(String, String)>,
) -> Claim<E> {
    if let Some((ns, name)) = named.filter(|(_, n)| !n.is_empty()) {
        let live = sh
            .deps
            .client
            .get_typed::<PodObj>(
                &sh.ctx,
                NamespaceScope::namespaced(ns.as_str()),
                name,
                &GetOptions::default(),
            )
            .await;
        match live {
            Ok(p) if p.metadata.uid == uid => return Claim::Skip,
            Ok(_) => {}
            Err(e) if e.is_not_found() => {}
            // Unknown: never kill on doubt (retried by the next sweep).
            Err(_) => return Claim::Doubt,
        }
    }
    let in_cache = informer
        .lister()
        .list_all()
        .iter()
        .any(|p| p.metadata.uid == uid);
    let senders = lock(&sh.senders);
    if in_cache || senders.contains_key(uid) {
        return Claim::Skip;
    }
    // Exclusive: a concurrent sweep that already claimed this UID owns its
    // teardown; a second claimant must skip it (and must never release the
    // claim while the first teardown is still running).
    let claimed = lock(&sh.reaping).insert(uid.to_owned());
    drop(senders);
    if claimed {
        Claim::Claimed(Arc::new(ReapClaimGuard {
            sh: Arc::clone(sh),
            uid: uid.to_owned(),
        }))
    } else {
        Claim::Busy
    }
}

/// Retries a pending orphan sweep with back-off
/// ([`defaults::CLEANUP_RETRY_INITIAL`] → [`defaults::CLEANUP_RETRY_MAX`])
/// until every leaked pod was released; idle (one cheap flag check per
/// [`defaults::CLEANUP_RETRY_MAX`]) otherwise.
async fn orphan_retry_loop<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    informer: SharedIndexInformer<PodObj>,
    stats: Arc<Mutex<KubeletStats>>,
    pending: Arc<AtomicBool>,
    pending_releases: Arc<Mutex<HashSet<String>>>,
) {
    let mut stop = sh.shutdown.clone();
    let mut delay = defaults::CLEANUP_RETRY_INITIAL;
    loop {
        let wait = if pending.load(Ordering::Acquire) {
            delay
        } else {
            defaults::CLEANUP_RETRY_MAX
        };
        tokio::select! {
            () = tokio::time::sleep(wait) => {}
            _ = stop.changed() => return,
        }
        if !pending.load(Ordering::Acquire) {
            delay = defaults::CLEANUP_RETRY_INITIAL;
            continue;
        }
        let swept = Box::pin(sweep_orphans(
            &sh,
            &informer,
            &stats,
            &pending,
            &pending_releases,
        ))
        .await;
        if swept.is_ok() && !pending.load(Ordering::Acquire) {
            delay = defaults::CLEANUP_RETRY_INITIAL;
        } else {
            delay = (delay * 2).min(defaults::CLEANUP_RETRY_MAX);
        }
    }
}

async fn runtime_pump<E: KubeletEnv>(sh: Arc<Shared<E>>, mut rx: mpsc::Receiver<RuntimeEvent>) {
    let mut stop = sh.shutdown.clone();
    loop {
        let ev = tokio::select! {
            ev = rx.recv() => ev,
            _ = stop.changed() => return,
        };
        let Some(ev) = ev else { return };
        if ev.kind == RuntimeEventKind::ResyncAll {
            sh.registry.wake_all();
        } else if let Some(w) = sh.registry.waker(&ev.pod_uid) {
            w.notify_one();
        }
    }
}

async fn probe_pump<E: KubeletEnv>(sh: Arc<Shared<E>>, mut rx: mpsc::Receiver<ProbeEvent>) {
    let mut stop = sh.shutdown.clone();
    loop {
        let ev = tokio::select! {
            ev = rx.recv() => ev,
            _ = stop.changed() => return,
        };
        let Some(ev) = ev else { return };
        if !ev.message.is_empty() {
            let pod = lock(&sh.senders)
                .get(&ev.pod_uid)
                .map(|tx| Arc::clone(&tx.borrow().pod));
            if let Some(pod) = pod {
                let init = pod
                    .spec
                    .init_containers
                    .iter()
                    .any(|c| c.name == ev.container_name);
                let fp = if init {
                    format!("spec.initContainers{{{}}}", ev.container_name)
                } else {
                    format!("spec.containers{{{}}}", ev.container_name)
                };
                let target = EventTarget::pod(&pod, fp);
                sh.recorder
                    .record(&target, EventType::Warning, reason::UNHEALTHY, &ev.message)
                    .await;
            }
        }
        if ev.transition {
            if let Some(w) = sh.registry.waker(&ev.pod_uid) {
                w.notify_one();
            }
        }
    }
}

/// Node Lease heartbeat: renews immediately, then every
/// `lease_renew_interval`; failures retry with exponential back-off
/// (200 ms → 7 s, upstream `nodelease` controller) instead of waiting a
/// full interval.
async fn lease_loop<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    lease: Arc<LeaseController>,
    stats: Arc<Mutex<KubeletStats>>,
) {
    let mut stop = sh.shutdown.clone();
    let initial_retry = Duration::from_millis(200);
    let mut retry = initial_retry;
    let mut delay = Duration::ZERO;
    loop {
        tokio::select! {
            () = tokio::time::sleep(delay) => {}
            _ = stop.changed() => return,
        }
        let ok = lease.renew(&*sh.deps.client, &sh.ctx).await.is_ok();
        let mut s = lock(&stats);
        if ok {
            s.lease_renewals += 1;
            delay = sh.config.lease_renew_interval;
            retry = initial_retry;
        } else {
            s.lease_failures += 1;
            delay = retry;
            retry = (retry * 2).min(defaults::LEASE_RETRY_MAX);
        }
    }
}

/// Verified health inputs: the node's runtime answers
/// ([`crate::runtime::PodRuntime::runtime_ready`], by default `ListSandboxes`;
/// an optional `RuntimeClass` backend being down never fails it), the pod
/// network reports a configured default network.
/// Records a new drain-cordon intent (pending until written).
fn set_cordon_intent<E: KubeletEnv>(sh: &Shared<E>, drained: bool) {
    let mut c = lock(&sh.cordon);
    let generation = c.map_or(0, |c| c.generation.wrapping_add(1));
    *c = Some(crate::context::CordonIntent {
        generation,
        drained,
        state: crate::node_shutdown::CordonState::Pending,
    });
}

/// Writes the pending drain-cordon intent (if any) once; `None` when there
/// is no intent. Serialised by `cordon_lock`, and the intent is re-read
/// under it, so the last intent is the one that ends up on the Node.
async fn reconcile_cordon<E: KubeletEnv>(
    sh: &Shared<E>,
) -> Option<crate::node_shutdown::CordonState> {
    use crate::node_shutdown::{CordonChange, CordonState};
    let _serial = sh.cordon_lock.lock().await;
    let intent = (*lock(&sh.cordon))?;
    if intent.state != CordonState::Pending {
        return Some(intent.state);
    }
    let written = crate::node::write_cordon(
        &*sh.deps.client,
        &sh.ctx,
        &sh.config.node_name,
        intent.drained,
    )
    .await;
    let state = match written {
        Ok(CordonChange::Changed | CordonChange::Unchanged) => CordonState::Done,
        Ok(CordonChange::Foreign) => CordonState::Foreign,
        Err(_) => CordonState::Pending,
    };
    if let Some(cur) = lock(&sh.cordon).as_mut() {
        if cur.generation == intent.generation {
            cur.state = state;
        }
    }
    Some(state)
}

/// [`reconcile_cordon`] bounded by [`CORDON_WRITE_TIMEOUT`] (`Pending` on
/// timeout: the node-status loop retries).
async fn bounded_cordon<E: KubeletEnv>(sh: &Shared<E>) -> crate::node_shutdown::CordonState {
    tokio::time::timeout(CORDON_WRITE_TIMEOUT, reconcile_cordon(sh))
        .await
        .ok()
        .flatten()
        .unwrap_or_default()
}

async fn check_health<E: KubeletEnv>(sh: &Shared<E>, health: &NodeHealth) {
    let runtime_ok = sh.deps.runtime.runtime_ready().await;
    health.set_runtime_ready(runtime_ok);
    let network_ok = sh.deps.network.ready().await;
    health.set_network_ready(network_ok);
}

async fn node_status_loop<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    health: Arc<NodeHealth>,
    lease: Arc<LeaseController>,
    stats: Arc<Mutex<KubeletStats>>,
    published_ready: Arc<AtomicBool>,
) {
    let mut stop = sh.shutdown.clone();
    let mut reporter = NodeStatusReporter::default();
    loop {
        check_health(&sh, &health).await;
        // A drain / rejoin cordon that could not be written yet (offline,
        // or right after resume before the network is back).
        let _cordon = bounded_cordon(&sh).await;
        let snap = health.snapshot();
        let in_use = sh.deps.volumes.volumes_in_use();
        let out = reporter
            .sync_with_volumes(
                &*sh.deps.client,
                &sh.ctx,
                &sh.config,
                snap,
                sh.deps.clock.now(),
                &in_use,
            )
            .await;
        match out {
            Ok(NodeStatusOutcome::Updated) => {
                lock(&stats).node_status_updates += 1;
                published_ready.store(snap.ready(), Ordering::Release);
            }
            Err(e) if e.is_not_found() => {
                // The Node object was deleted under us: register again.
                if let Ok(node) = register_node(
                    &*sh.deps.client,
                    &sh.ctx,
                    &sh.config,
                    health.snapshot(),
                    sh.deps.clock.now(),
                )
                .await
                {
                    lease.set_node_uid(&node.metadata.uid);
                    reporter = NodeStatusReporter::default();
                    lock(&stats).node_reregistrations += 1;
                    continue;
                }
            }
            Ok(NodeStatusOutcome::Skipped) | Err(_) => {}
        }
        tokio::select! {
            () = tokio::time::sleep(sh.config.node_status_update_frequency) => {}
            () = health.changed() => {}
            () = sh.volumes_changed.notified() => {}
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use super::gated_image_gc;

    /// Regression (image-GC root snapshot vs. image-volume publication):
    /// while a pod worker holds the gate shared — its image volume pulled,
    /// the ownership record (GC root) not persisted yet — image GC neither
    /// snapshots its roots nor sweeps; once the record is persisted and the
    /// gate released, the snapshot includes it. A failed root collection
    /// never sweeps (fail closed).
    #[tokio::test]
    async fn image_gc_waits_for_in_flight_image_volume_publication() {
        let root = format!("sha256:{}", "a".repeat(64));
        let gate = tokio::sync::RwLock::new(());
        let records = Mutex::new(Vec::<String>::new());
        let swept: Mutex<Option<HashSet<String>>> = Mutex::new(None);
        let publication = gate.read().await;
        let gc = gated_image_gc(
            &gate,
            async { Some(records.lock().expect("records").iter().cloned().collect()) },
            |roots| {
                *swept.lock().expect("swept") = Some(roots);
                async {}
            },
        );
        let publish = async {
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert!(
                swept.lock().expect("swept").is_none(),
                "image GC ran during an image-volume publication"
            );
            records.lock().expect("records").push(root.clone());
            drop(publication);
        };
        let ((), ran) = tokio::join!(publish, gc);
        assert!(ran);
        let roots = swept.lock().expect("swept").clone().expect("swept once");
        assert!(roots.contains(&root), "{roots:?}");

        let sweep_ran = AtomicBool::new(false);
        let skipped = gated_image_gc(&gate, async { None }, |_| {
            sweep_ran.store(true, Ordering::SeqCst);
            async {}
        })
        .await;
        assert!(!skipped && !sweep_ran.load(Ordering::SeqCst));
    }
}
