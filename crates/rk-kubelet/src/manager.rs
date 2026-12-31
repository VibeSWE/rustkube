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
    ClientWatchEvent, GetOptions, Identity, NamespaceScope, RequestContext, RkClient,
    USER_AGENT_KUBELET, WatchOptions, WatchStream,
};
use rk_informer::{InformerConfig, InformerEvent, SharedIndexInformer, ShutdownController};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

use crate::api::{NodeObj, PodObj, ServiceObj, full_name};
use crate::config::{KubeletConfig, defaults};
use crate::context::{
    Deps, KubeletEnv, PodRegistry, PodUpdate, RuntimeClassCache, Shared, WorkerStage,
};
use crate::error::{Error, ErrorKind, Result, err};
use crate::events::{EventRecorder, EventTarget, EventType, reason};
use crate::lease::LeaseController;
use crate::lifecycle::Backoff;
use crate::node::{NodeHealth, NodeStatusOutcome, NodeStatusReporter, register_node};
use crate::pod_worker::{
    cleanup_orphan, list_pod_log_dirs, run_worker, teardown_pod_offline, teardown_pod_runtime,
};
use crate::probes::{ProbeEvent, ProbeKind, ProbeManager};
use crate::runtime::{PodNetwork, PodRuntime, RuntimeEvent, RuntimeEventKind};
use crate::status::StatusManager;
use crate::volumes::{VolumeManager, VolumeSourceCache};

/// Probe-result queue depth.
const PROBE_QUEUE: usize = 1024;

/// Bound on a runtime reachability check (`list_sandboxes`) during the
/// shutdown teardown: a WEDGED runtime (alive, but its listener stalled /
/// never answering) is treated as unreachable past it, so the teardown
/// promptly continues OFFLINE and the caller can go on to stop (and, if
/// needed, `SIGKILL`) the runtime.
pub const SHUTDOWN_RUNTIME_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Bounded grace window [`Kubelet::shutdown`] gives in-flight pod workers to
/// exit cooperatively after `shutdown_tx` and [`VolumeManager::shutdown`] are
/// signalled before aborting any worker still wedged on an uninterruptible RPC.
pub const SHUTDOWN_WORKER_GRACE: Duration = Duration::from_secs(5);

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
    /// update with `runtime_ready && network_ready`.
    published_ready: Arc<AtomicBool>,
    /// Orphan UIDs whose teardown succeeded but whose allocation / user-ID
    /// range release failed to persist and must be retried by the next sweep.
    pending_releases: Arc<Mutex<HashSet<String>>>,
    /// `true` when an externally managed `v1/Service` informer was installed
    /// via [`Self::with_service_informer`] / [`Self::set_service_informer`], so
    /// [`Self::start`] does not spawn a duplicate internal Service informer.
    external_service_informer: AtomicBool,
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

/// Routes one informer event to the pod worker owning its UID (or, for a
/// managed mirror pod, to the static pod controller — never spawning a
/// duplicate `PodSource::Api` runtime worker).
fn dispatch<E: KubeletEnv>(sh: &Arc<Shared<E>>, ev: &InformerEvent<PodObj>) {
    let handle_one = |p: &Arc<PodObj>, removed: bool| {
        // Synthetic control-plane metrics pods (`kube-controller-manager-*` /
        // `kube-scheduler-*`) exist only for discovery/port-forward/log probes:
        // never spawn a pod worker (runtime, eviction or volumes) for them.
        if crate::mirror_pod::is_synthetic_control_plane_pod(&p.0) {
            return;
        }
        if sh.mirrors.is_managed_mirror_pod(
            &p.0,
            sh.config.static_pod_path.is_some(),
            &sh.config.node_name,
        ) {
            if let Some(tx) = lock(&sh.mirror_events).as_ref() {
                let mev = if removed {
                    crate::static_pods::MirrorInformerEvent::Deleted(Arc::clone(p))
                } else {
                    crate::static_pods::MirrorInformerEvent::Upsert(Arc::clone(p))
                };
                let _sent = tx.try_send(mev).is_ok();
            }
            return;
        }
        upsert(sh, p, removed);
    };
    match ev {
        InformerEvent::Added(p) | InformerEvent::Resync(p) => handle_one(p, false),
        InformerEvent::Modified { old, new } => {
            if old.metadata.uid != new.metadata.uid {
                // Delete + recreate collapsed into one event (relist): the
                // old UID is gone, the new UID is a brand-new pod.
                handle_one(old, true);
            }
            handle_one(new, false);
        }
        InformerEvent::Deleted(p) => handle_one(p, true),
    }
}

/// Upstream `ActivePodsFunc`: admitted pods that have not terminated, paired
/// with the trusted [`PodSource`] assigned at ingestion.
pub(crate) fn active_pods<E: KubeletEnv>(
    sh: &Shared<E>,
) -> Vec<crate::eviction::SourcedPod<Arc<PodObj>>> {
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

/// The pods a graceful node shutdown terminates (upstream nodeshutdown
/// `getPods` = `GetActivePods` / `filterOutInactivePods`): every worker that
/// has not terminated, including pods still gated behind a same-name
/// predecessor and pods whose termination is already in flight (the
/// shutdown caps their grace); a terminal-phase pod only while it is still
/// terminating.
pub(crate) fn shutdown_pods<E: KubeletEnv>(sh: &Shared<E>) -> Vec<Arc<PodObj>> {
    lock(&sh.senders)
        .iter()
        .filter_map(|(uid, tx)| {
            let stage = sh.registry.stage(uid)?;
            let pod = Arc::clone(&tx.borrow().pod);
            let terminal = crate::status::is_terminal_phase(&pod.status.phase);
            match stage {
                WorkerStage::Terminating => Some(pod),
                WorkerStage::Gated | WorkerStage::Syncing if !terminal => Some(pod),
                WorkerStage::Gated
                | WorkerStage::Syncing
                | WorkerStage::Stopped
                | WorkerStage::Retained
                | WorkerStage::Terminated => None,
            }
        })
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

/// Slow safety net for deferred in-place resizes: resource release, shrink
/// acceptance and termination already trigger an immediate retry.
async fn pending_resize_retry_loop<E: KubeletEnv>(sh: Arc<Shared<E>>) {
    let mut stop = sh.shutdown.clone();
    loop {
        tokio::select! {
            () = tokio::time::sleep(crate::allocation_retry::PENDING_RESIZE_RETRY_INTERVAL) => {}
            () = sh.resize_retry_notify.notified() => {}
            _ = stop.changed() => return,
        }
        if *stop.borrow() {
            return;
        }
        let _ = sh.blocking(|sh| sh.alloc.retry_pending_resizes()).await;
    }
}

/// Node-pressure eviction housekeeping (upstream `eviction.Manager.Start`):
/// every monitoring interval evaluates thresholds over a fresh stats sample,
/// runs node-level reclamation (dead containers + unused images) and
/// re-samples before choosing a victim under disk pressure, and waits
/// (bounded by [`POD_CLEANUP_TIMEOUT`]) for the victim's resources to be reclaimed
/// before sampling again.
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
        let job = move || {
            let mut summary = prov.summary()?;
            crate::eviction::populate_pod_usage(&*prov, &mut summary, &sampled);
            Ok::<_, crate::error::Error>(summary)
        };
        let Ok(Ok(mut summary)) = tokio::task::spawn_blocking(job).await else {
            continue;
        };
        let due = sh.eviction.evaluate(sh.deps.clock.now(), &summary);
        let conds = sh.eviction.conditions();
        health.set_memory_pressure(conds.contains(&Pressure::Memory));
        health.set_disk_pressure(conds.contains(&Pressure::Disk));
        health.set_pid_pressure(conds.contains(&Pressure::Pid));
        // Upstream `synchronize`: local ephemeral-storage limit violations
        // evict immediately (before node-pressure threshold eviction).
        if let Some(req) = sh.eviction.select_local_storage_victim(&summary, &active) {
            if let Some(w) = sh.registry.waker(&req.uid) {
                w.notify_one();
            }
            tokio::select! {
                () = sh.registry.wait_resources_reclaimed(&req.uid) => {}
                () = tokio::time::sleep(POD_CLEANUP_TIMEOUT) => {}
                _ = shutdown.changed() => return,
            }
            continue;
        }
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
        // unused images, then re-sample node stats before choosing any pod to
        // evict. Per-pod disk/cgroup usage is only sampled if reclamation did
        // not already clear the pressure.
        let dedicated = provider.dedicated_image_fs();
        if reclaim_node_disk(&sh, threshold.signal, dedicated, &active).await {
            let prov2 = Arc::clone(&provider);
            let job2 = move || prov2.summary();
            if let Ok(Ok(fresh)) = tokio::task::spawn_blocking(job2).await {
                if sh.eviction.thresholds_resolved_after_reclaim(&fresh) {
                    continue;
                }
                summary = fresh;
            }
        }

        let sampled = active.clone();
        let prov3 = Arc::clone(&provider);
        let Ok(summary) = tokio::task::spawn_blocking(move || {
            crate::eviction::populate_pod_usage(&*prov3, &mut summary, &sampled);
            summary
        })
        .await
        else {
            continue;
        };

        let Some(req) = sh.eviction.select_victim(threshold, &summary, &active) else {
            continue;
        };
        if let Some(w) = sh.registry.waker(&req.uid) {
            w.notify_one();
        }
        // Upstream `waitForPodsCleanup`: wait until the victim's worker has
        // released its resources (logs may be retained) or the bounded timeout
        // elapses, never stopping early when the worker enters `Terminating`.
        tokio::select! {
            () = sh.registry.wait_resources_reclaimed(&req.uid) => {}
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
    let terminating = removed
        || pod.metadata.deletion_timestamp.is_some()
        || crate::status::is_terminal_phase(&pod.status.phase);
    if terminating {
        let _ = sh.alloc.cancel_pending_resize(&uid);
        if sh.alloc.pending_resize_count() > 0 {
            sh.resize_retry_notify.notify_one();
        }
    }
    if !removed {
        // F-330 r4 (R3-1, R3-4): every API observation is checked against
        // the local status (drift, an authoritative terminal phase), even
        // while the pod's worker is busy.
        sh.status.observe_api(pod);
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
            .with_field_selector(format!("spec.nodeName={}", config.node_name))
            .with_strip_managed_fields(true);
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
        let health = Arc::new(NodeHealth::default());
        let alloc =
            crate::allocation::AllocationManager::new(&config.resources, Arc::clone(&checkpoints))?;
        // The pods admitted before a restart: the suspects if the device
        // checkpoint is unreadable.
        let device_switch = config
            .device_plugins
            .as_ref()
            .map(|h| Arc::new(crate::devices::PluginSwitch::new(Arc::clone(&h.0))));
        let devices = device_switch.as_ref().map(|s| {
            let plugins: Arc<dyn crate::devices::DevicePlugins> = s.clone();
            crate::devices::DeviceManager::new(plugins, Arc::clone(&checkpoints), alloc.uids())
        });
        let former_devices = if devices.is_none() {
            crate::devices::DeviceManager::former_node_resources(&checkpoints)
        } else {
            Vec::new()
        };
        let mirrors = Arc::new(crate::mirror_pod::MirrorUidMap::new());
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
            status: StatusManager::new(Arc::clone(&deps.client), ctx.clone())
                .with_lister(informer.lister())
                .with_clock(Arc::clone(&deps.clock))
                .with_mirrors(Arc::clone(&mirrors)),
            probes: ProbeManager::new(probe_tx),
            backoff: Backoff::new(
                config.backoff_initial,
                config.backoff_max,
                config.backoff_reset,
            ),
            registry: PodRegistry::default(),
            alloc,
            devices,
            dra: crate::dra::DraManager::from_config(&config, &checkpoints),
            device_switch,
            former_devices,
            eviction: crate::eviction::EvictionManager::new(config.eviction.clone()),
            userns: crate::userns::UserNsManager::with_range(
                crate::userns::IdRange::from_host(config.resources.pods)?,
                Arc::clone(&checkpoints),
            )?,
            shutdown: shutdown_rx.clone(),
            reaping: Mutex::new(HashSet::new()),
            reaped: tokio::sync::Notify::new(),
            volumes_changed: tokio::sync::Notify::new(),
            resize_retry_notify: tokio::sync::Notify::new(),
            disk_backed_checkpoints: checkpoints.is_disk_backed(),
            sweep_lock: tokio::sync::Mutex::new(()),
            image_gc_gate: tokio::sync::RwLock::new(()),
            apparmor_host: config
                .apparmor_enabled
                .unwrap_or_else(crate::apparmor::host_enabled),
            node_shutdown: crate::node_shutdown::ShutdownGate::default(),
            drain_cordon: crate::node_drain::CordonSlot::default(),
            prior_ckpt: crate::prior_checkpoint::PriorCheckpoint::new(Arc::clone(&checkpoints)),
            eviction_ckpt: crate::eviction_checkpoint::EvictionCheckpoint::new(checkpoints)?,
            unknown_network_mode_skips: std::sync::atomic::AtomicU64::new(0),
            volume_cache: VolumeSourceCache::with_ttl(config.volume_refresh_interval)
                .with_shutdown(shutdown_rx.clone()),
            service_informer: Mutex::new(None),
            runtime_class_cache: RuntimeClassCache::new(shutdown_rx),
            pleg_active: AtomicBool::new(false),
            mirrors,
            volume_metrics: Arc::new(crate::volume_metrics::VolumeMetricsState::new()),
            mirror_events: Mutex::new(None),
            deps,
            health: Arc::clone(&health),
            config,
            ctx,
        });
        crate::pod_worker::install_resize_callbacks(&shared);
        Ok(Self {
            shared,
            shutdown_tx,
            health,
            lease,
            informer,
            informer_stop: ShutdownController::new(),
            probe_rx: Mutex::new(Some(probe_rx)),
            tasks: Mutex::new(Vec::new()),
            stats: Arc::new(Mutex::new(KubeletStats::default())),
            orphans_pending: Arc::new(AtomicBool::new(false)),
            published_ready: Arc::new(AtomicBool::new(false)),
            pending_releases: Arc::new(Mutex::new(HashSet::new())),
            external_service_informer: AtomicBool::new(false),
        })
    }

    /// Attaches an externally managed `v1/Service` informer (for example,
    /// shared with `rustkube-server-single` or kube-proxy) so container
    /// `service_env()` reads from the shared cache without running a second
    /// Service watch. Call before [`Self::start`].
    #[must_use]
    pub fn with_service_informer(self, informer: SharedIndexInformer<ServiceObj>) -> Self {
        self.set_service_informer(informer);
        self
    }

    /// Installs an externally managed `v1/Service` informer on an existing
    /// kubelet instance. Call before [`Self::start`] to prevent starting an
    /// internal Service informer.
    pub fn set_service_informer(&self, informer: SharedIndexInformer<ServiceObj>) {
        *lock(&self.shared.service_informer) = Some(informer);
        self.external_service_informer
            .store(true, Ordering::Release);
    }

    /// Returns the active `v1/Service` informer (external or kubelet-owned),
    /// if configured.
    #[must_use]
    pub fn service_informer(&self) -> Option<SharedIndexInformer<ServiceObj>> {
        self.shared.service_informer()
    }

    /// The shared state the workers use (unit tests).
    #[cfg(test)]
    pub(crate) fn shared(&self) -> &Arc<Shared<E>> {
        &self.shared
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

    /// Drains the node while it stays connected ([`crate::node_drain`]):
    /// self-cordon, admission closed, pods terminated over `budget`'s
    /// priority groups; the node stays `Ready`. Undone by [`Self::rejoin`].
    ///
    /// # Errors
    ///
    /// `budget` is off or invalid, or a host shutdown is in progress.
    pub async fn drain(
        &self,
        budget: &crate::node_shutdown::NodeShutdownConfig,
    ) -> Result<crate::node_drain::DrainReport> {
        budget
            .validate()
            .map_err(|e| err(ErrorKind::Invalid, format!("drain budget: {e}")))?;
        let groups = budget.groups();
        if groups.is_empty() {
            return Err(err(ErrorKind::Invalid, "drain budget: no grace period"));
        }
        crate::node_drain::drain(&self.shared, &groups).await
    }

    /// Ends a drain ([`crate::node_drain`]): admission reopens and the
    /// node's own cordon is lifted (also one left by an earlier process).
    ///
    /// # Errors
    ///
    /// A host shutdown is in progress.
    pub async fn rejoin(&self) -> Result<crate::node_drain::RejoinReport> {
        crate::node_drain::rejoin(&self.shared).await
    }

    /// The leave in effect (a drain or a host shutdown).
    #[must_use]
    pub fn leave_mode(&self) -> Option<crate::node_shutdown::LeaveMode> {
        self.shared.node_shutdown.mode()
    }

    /// The drain / rejoin cordon: `(drained, state)` of the latest intent
    /// (`None`: this kubelet never drained or rejoined).
    #[must_use]
    pub fn cordon_state(&self) -> Option<(bool, crate::node_drain::CordonState)> {
        self.shared.drain_cordon.state()
    }

    /// Arms graceful node shutdown ([`crate::node_shutdown`]) over `source`
    /// when [`KubeletConfig::node_shutdown`] enables it (`None` otherwise).
    /// Call after [`Self::start`]; the manager task stops with
    /// [`Self::shutdown`]. With `release_after_drain == false` the inhibitor
    /// lock outlives the drain: the embedder releases it
    /// ([`crate::node_shutdown::NodeShutdownHandle::lock`]) once it has
    /// stopped everything else the host must not kill (or exits).
    pub fn start_node_shutdown(
        &self,
        source: Box<dyn crate::node_shutdown::ShutdownSource>,
        release_after_drain: bool,
    ) -> Option<crate::node_shutdown::NodeShutdownHandle> {
        let groups = self.shared.config.node_shutdown.groups();
        if groups.is_empty() {
            return None;
        }
        let lock = crate::node_shutdown::InhibitLock::default();
        let (phase, handle) = crate::node_shutdown::channel(&lock);
        let manager = crate::node_shutdown::Manager {
            sh: Arc::clone(&self.shared),
            health: Arc::clone(&self.health),
            source,
            lock,
            phase,
            groups,
            release_after_drain,
            asleep: None,
        };
        self.spawn(Box::pin(manager.run()));
        Some(handle)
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

    /// Waits until all events currently buffered in the async [`EventRecorder`]
    /// have been written to the API server.
    pub async fn flush_events(&self) {
        self.shared.recorder.flush().await;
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
        .with_mirrors(Arc::clone(&self.shared.mirrors))
        .with_volume_metrics(Arc::clone(&self.shared.volume_metrics))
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
        if sh.devices.is_some() {
            let node_for_devices = node.clone();
            sh.blocking(move |sh| {
                if let Some(dm) = &sh.devices {
                    dm.adopt_node_resources(&node_for_devices);
                }
            })
            .await;
        }
        self.lease.set_node_uid(&node.metadata.uid);
        sh.mirrors.set_node_uid(&node.metadata.uid);
        // Upstream `kubelet.go`: the node lease controller runs on its own
        // right after registration, independent of pod sync / orphan sweeps.
        self.spawn(lease_loop(
            Arc::clone(sh),
            Arc::clone(&self.lease),
            Arc::clone(&self.stats),
        ));
        let target = EventTarget::node(&sh.config.node_name, &node.metadata.uid);
        sh.recorder.start();
        sh.recorder
            .record(
                &target,
                EventType::Normal,
                reason::STARTING,
                "Starting kubelet.",
            )
            .await;
        let node_deleted = Arc::new(AtomicBool::new(false));
        let node_deleted_notify = Arc::new(tokio::sync::Notify::new());
        let device_resource_names = Arc::new(Mutex::new(Vec::<String>::new()));
        self.spawn(node_watch_loop(
            Arc::clone(sh),
            node.metadata.resource_version.clone(),
            Arc::clone(&node_deleted),
            Arc::clone(&node_deleted_notify),
            Arc::clone(&device_resource_names),
        ));
        self.spawn(node_status_loop(
            Arc::clone(sh),
            node.metadata.uid.clone(),
            Arc::clone(&self.health),
            Arc::clone(&self.lease),
            Arc::clone(&self.stats),
            Arc::clone(&self.published_ready),
            node_deleted,
            node_deleted_notify,
            device_resource_names,
        ));

        self.spawn(eviction_loop(Arc::clone(sh), Arc::clone(&self.health)));
        self.spawn(pending_resize_retry_loop(Arc::clone(sh)));

        if let Some(events) = sh.deps.runtime.take_events() {
            sh.pleg_active.store(true, Ordering::Release);
            self.spawn(runtime_pump(Arc::clone(sh), events));
        }
        if let Some(rx) = lock(&self.probe_rx).take() {
            self.spawn(probe_pump(Arc::clone(sh), rx));
        }
        self.start_service_informer();
        // F-330 r3: start the status publisher before any pod worker can exist.
        let publisher = Arc::clone(sh);
        self.spawn(async move { publisher.status.run_publisher().await });
        crate::pod_resources_api::spawn_node_daemons(sh, &mut lock(&self.tasks));
        let static_mirror_rx = sh.config.static_pod_path.as_ref().map(|_| {
            let (tx, rx) = mpsc::channel(256);
            *lock(&sh.mirror_events) = Some(tx);
            rx
        });
        self.start_informer();
        self.informer
            .wait_for_sync()
            .await
            .map_err(|e| err(ErrorKind::Api, format!("pod informer sync: {e}")))?;
        if let (Some(path), Some(rx)) = (sh.config.static_pod_path.clone(), static_mirror_rx) {
            let (tx, ready) = tokio::sync::oneshot::channel();
            self.spawn(crate::static_pods::run_controller(
                Arc::clone(sh),
                path,
                self.informer.lister(),
                rx,
                tx,
            ));
            let _ready = ready.await;
        }
        if !complete_history_recovery(sh, &self.informer).await {
            self.orphans_pending.store(true, Ordering::Release);
        }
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

    fn start_service_informer(&self) {
        if self.external_service_informer.load(Ordering::Acquire)
            || self.shared.service_informer().is_some()
        {
            return;
        }
        let Some(svc_informer) = crate::api::new_service_informer(self.shared.ctx.clone()) else {
            return;
        };
        *lock(&self.shared.service_informer) = Some(svc_informer.clone());
        let client = Arc::clone(&self.shared.deps.client);
        let signal = self.informer_stop.signal();
        self.spawn(async move {
            let _ended = svc_informer.run(&*client, signal).await.is_err();
        });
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

    /// Stops every loop and worker **without touching containers** (a
    /// restarted kubelet adopts them). Workers are joined (bounded by
    /// [`SHUTDOWN_WORKER_GRACE`], then cleanly aborted if wedged on an
    /// uninterruptible RPC) *before* the probe workers are stopped, so an
    /// in-flight pod worker can never register a new probe after `stop_all`.
    ///
    /// The shutdown flag is set and the worker handles are drained while
    /// holding the worker-registration lock (`senders`, the lock `upsert`
    /// spawns under), so no worker can be spawned after the drain began.
    /// [`VolumeManager::shutdown`] is signalled immediately afterwards so any
    /// worker waiting inside a CSI mount / unmount / expansion unblocks
    /// promptly instead of waiting for the CSI operation timeout.
    pub async fn shutdown(&self) {
        let workers: Vec<JoinHandle<()>> = {
            let senders = lock(&self.shared.senders);
            let _sent = self.shutdown_tx.send(true).is_err();
            let drained = lock(&self.shared.workers).drain().map(|(_, h)| h).collect();
            drop(senders);
            drained
        };
        self.informer_stop.shutdown();
        self.shared.deps.volumes.shutdown();
        let deadline = tokio::time::Instant::now() + SHUTDOWN_WORKER_GRACE;
        for mut h in workers {
            if h.is_finished() {
                let _joined = h.await.is_err();
                continue;
            }
            if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
                h.abort();
                let _joined = h.await.is_err();
            }
        }
        self.shared.probes.stop_all();
        self.shared.volume_cache.shutdown();
        self.shared.runtime_class_cache.shutdown();
        let tasks: Vec<JoinHandle<()>> = lock(&self.tasks).drain(..).collect();
        for t in tasks {
            t.abort();
            let _joined = t.await.is_err();
        }
        self.shared.recorder.shutdown().await;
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
    stale_ckpts.extend(sh.device_checkpoint_uids());
    stale_ckpts.extend(sh.prior_ckpt.uids());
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
    // 2. Then what the API (cache) knows, plus active static pod UIDs.
    let mut known: HashSet<String> = informer
        .lister()
        .list_all()
        .iter()
        .map(|p| p.metadata.uid.clone())
        .collect();
    known.extend(sh.mirrors.static_uids());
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
                // Free devices before ending this orphan's admission deferral.
                let uid_owned = uid.clone();
                let (alloc_ok, userns_ok, ev_ok, prior_ok) = sh
                    .blocking(move |sh| {
                        let alloc_ok = sh.release_devices(&uid_owned)
                            && sh.alloc.remove_pod(&uid_owned).is_ok();
                        let userns_ok = sh.userns.release(&uid_owned).is_ok();
                        let ev_ok = sh.eviction_ckpt.release(&uid_owned).is_ok();
                        let prior_ok = sh.prior_ckpt.release(&uid_owned).is_ok();
                        (alloc_ok, userns_ok, ev_ok, prior_ok)
                    })
                    .await;
                drop(claim);
                released_any = true;
                if alloc_ok && userns_ok && ev_ok && prior_ok {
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
    let log_layout = sh.config.log_layout();
    let dirs = tokio::task::spawn_blocking(move || -> Result<Vec<(String, String, String)>> {
        let mut out = list_pod_log_dirs(&log_root)?;
        if let Some(layout) = &log_layout {
            out.extend(crate::log_layout::list_container_log_symlink_pods(layout)?);
        }
        Ok(out)
    })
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
        .any(|u| !known.contains(u) && !senders.contains_key(u) && !sh.mirrors.is_static_uid(u))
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
    if in_cache || senders.contains_key(uid) || sh.mirrors.is_static_uid(uid) {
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
/// F-340: once the pod informer synced, recovery from a damaged container
/// history file ([`crate::prior_checkpoint`]) records every pod bound to the
/// node now as uncertain; until then no history is written (so no container
/// starts and no stale sandbox is torn down). `false` while it still fails.
async fn complete_history_recovery<E: KubeletEnv>(
    sh: &Arc<Shared<E>>,
    informer: &SharedIndexInformer<PodObj>,
) -> bool {
    if !sh.prior_ckpt.blocked() {
        return true;
    }
    let bound: Vec<String> = informer
        .lister()
        .list_all()
        .iter()
        .map(|p| p.metadata.uid.clone())
        .collect();
    sh.blocking(move |sh| sh.prior_ckpt.complete_recovery(bound).is_ok())
        .await
}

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
        if !complete_history_recovery(&sh, &informer).await {
            pending.store(true, Ordering::Release);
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
            _ = stop.changed() => break,
        };
        let Some(ev) = ev else { break };
        if ev.kind == RuntimeEventKind::ResyncAll {
            sh.registry.wake_all();
        } else if let Some(w) = sh.registry.waker(&ev.pod_uid) {
            w.notify_one();
        }
    }
    // Clear `pleg_active` on stream exit and wake workers so healthy pods fall
    // back to the shorter `POD_RESYNC` interval immediately.
    sh.pleg_active.store(false, Ordering::Release);
    sh.registry.wake_all();
}

async fn probe_pump<E: KubeletEnv>(sh: Arc<Shared<E>>, mut rx: mpsc::Receiver<ProbeEvent>) {
    let mut stop = sh.shutdown.clone();
    loop {
        let ev = tokio::select! {
            ev = rx.recv() => ev,
            _ = stop.changed() => return,
        };
        let Some(ev) = ev else { return };
        if ev.transition && ev.kind == ProbeKind::Readiness {
            // Upstream `syncLoopIteration`: readiness updates go straight to
            // `statusManager.SetContainerReadiness` (`kubelet.go:2813-2815`),
            // a local, non-blocking update the status publisher delivers —
            // also while the pod worker is busy (a terminating pod's kill).
            // The stored result is applied, never the event's, so an update
            // queued before the container's probes stopped is dropped.
            sh.probes.apply_readiness(&ev.container_id, |ready| {
                let _changed =
                    sh.status
                        .set_container_readiness(&ev.pod_uid, &ev.container_id, ready);
            });
        }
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
                let why = if ev.warning {
                    reason::PROBE_WARNING
                } else {
                    reason::UNHEALTHY
                };
                sh.recorder
                    .record(&target, EventType::Warning, why, &ev.message)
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
            delay = lease.renew_interval(sh.config.lease_renew_interval);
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
async fn check_health<E: KubeletEnv>(sh: &Shared<E>, health: &NodeHealth) {
    let runtime_ok = sh.deps.runtime.runtime_ready().await;
    health.set_runtime_ready(runtime_ok);
    let network_ok = sh.deps.network.ready().await;
    health.set_network_ready(network_ok);
    let rt = &sh.deps.runtime;
    if sh.apparmor_host && runtime_ok {
        use crate::runtime::LocalhostAppArmorSupport as S;
        // F-303: only a definitive answer moves the condition.
        health.set_localhost_apparmor(match rt.localhost_apparmor_support().await {
            S::Applies => Some(true),
            S::Missing => Some(false),
            S::Unknown(_) => None,
        });
    }
    if runtime_ok {
        health.set_device_cgroup(rt.device_cgroup_support().await);
        health.set_supplemental_groups_policy(rt.supplemental_groups_policy_support().await);
        follow_device_support(sh).await;
    }
}

/// F-300: the device-plugin service runs while the runtime can create
/// device nodes; re-asked on every health check, so a runtime restarted
/// onto newer bytes starts it and a rollback stops it. The names served so
/// far are checkpointed first, so a pod requesting one is refused while
/// the service is stopped, even across a restart.
async fn follow_device_support<E: KubeletEnv>(sh: &Shared<E>) {
    use crate::devices::SwitchChange as C;
    let (Some(switch), Some(dm)) = (&sh.device_switch, &sh.devices) else {
        return;
    };
    // A failed write keeps the names in memory and is retried next time.
    let _retried_later = dm.sync_registered().is_err();
    let capable = sh.deps.runtime.device_mappings_support().await;
    let (ty, msg) = match switch.follow(capable) {
        C::None => return,
        C::Started => (
            EventType::Normal,
            "device plugin service started: the container runtime creates device nodes".to_owned(),
        ),
        C::Stopped => (
            EventType::Warning,
            "device plugin service stopped: the container runtime cannot create device nodes; \
             pods requesting plugin devices are refused until it can"
                .to_owned(),
        ),
        C::Failed(e) => {
            // The initial health check precedes Node registration, so the
            // warning Event alone may not reach the operator.
            use std::io::Write as _;
            let _ignored = writeln!(std::io::stderr().lock(), "error: kubelet: {e}");
            (EventType::Warning, e)
        }
    };
    let node = EventTarget::node(&sh.config.node_name, &sh.config.node_name);
    sh.recorder
        .record(
            &node,
            ty,
            crate::devices::REASON_DEVICE_PLUGIN_SERVICE,
            &msg,
        )
        .await;
}

/// Most pods a [`reason::NETWORK_POLICY_NOT_ENFORCED`] node event names.
const UNFILTERED_PODS_NAMED: usize = 20;

/// How often the same "volume state not synced" hint is repeated on the
/// Node while it persists (a new hint is recorded at once).
const VOLUMES_UNSYNCED_WARN_EVERY: Duration = Duration::from_secs(300);

/// A Node Warning event while the volume state has not synced (rc17 audit2
/// r10 (A)): `volumesInUse` keeps every volume reported before, so a scan
/// error that never clears pins them; the event carries the hint naming
/// the failed path, once per [`VOLUMES_UNSYNCED_WARN_EVERY`] window.
async fn warn_volumes_unsynced<E: KubeletEnv>(
    sh: &Shared<E>,
    node_uid: &str,
    hint: &str,
    last: &mut Option<(tokio::time::Instant, String)>,
) {
    let now = tokio::time::Instant::now();
    let due = last.as_ref().is_none_or(|(at, prev)| {
        prev != hint || now.duration_since(*at) >= VOLUMES_UNSYNCED_WARN_EVERY
    });
    if !due {
        return;
    }
    *last = Some((now, hint.to_owned()));
    sh.recorder
        .record(
            &EventTarget::node(&sh.config.node_name, node_uid),
            EventType::Warning,
            "VolumesInUseKept",
            hint,
        )
        .await;
}

/// F-208: a [`crate::node::PodNetworkHold::BridgeFilter`] hold stops new pod
/// networks, but a pod whose network was attached before it (adopted after
/// a restart, or running when the bridge filter was lost) keeps unfiltered
/// bridged traffic, and a pod tolerating `not-ready` is never evicted. Each
/// such pod gets a [`reason::NETWORK_POLICY_NOT_ENFORCED`] warning, and the
/// node one naming them, so the operator can fix the host and recreate
/// them. (Enforcing in the nft `bridge` family instead is a larger change.)
async fn report_unfiltered_pods<E: KubeletEnv>(sh: &Shared<E>, node_uid: &str) {
    let pods: Vec<Arc<crate::api::PodObj>> = lock(&sh.senders)
        .values()
        .map(|tx| Arc::clone(&tx.borrow().pod))
        .collect();
    let mut named = Vec::new();
    for pod in pods {
        if pod.spec.host_network
            || !matches!(sh.deps.network.attached(&pod.metadata.uid).await, Ok(true))
        {
            continue;
        }
        sh.recorder
            .record(
                &EventTarget::pod(&pod, ""),
                EventType::Warning,
                reason::NETWORK_POLICY_NOT_ENFORCED,
                "NetworkPolicy is not enforced on this pod's bridged traffic: its network was \
                 attached before enforcement was lost on this node; recreate the pod after the \
                 node is Ready again",
            )
            .await;
        named.push(format!("{}/{}", pod.metadata.namespace, pod.metadata.name));
    }
    if named.is_empty() {
        return;
    }
    named.sort();
    let more = named.len().saturating_sub(UNFILTERED_PODS_NAMED);
    named.truncate(UNFILTERED_PODS_NAMED);
    let mut msg = format!(
        "NetworkPolicy is not enforced on the bridged traffic of pods attached before \
         enforcement was lost (recreate them once the node is Ready): {}",
        named.join(", ")
    );
    if more > 0 {
        msg = format!("{msg} (+{more} more)");
    }
    sh.recorder
        .record(
            &EventTarget::node(&sh.config.node_name, node_uid),
            EventType::Warning,
            reason::NETWORK_POLICY_NOT_ENFORCED,
            &msg,
        )
        .await;
}

/// Watches this node's `v1/Node` (`fieldSelector=metadata.name=<node>`) so deletions
/// or external changes to readiness or extended resources wake `node_status_loop`.
async fn node_watch_loop<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    initial_rv: String,
    node_deleted: Arc<AtomicBool>,
    node_deleted_notify: Arc<tokio::sync::Notify>,
    device_resource_names: Arc<Mutex<Vec<String>>>,
) {
    let mut stop = sh.shutdown.clone();
    let mut rv = initial_rv;
    let selector = format!("metadata.name={}", sh.config.node_name);
    loop {
        if *stop.borrow() {
            return;
        }
        let opts = WatchOptions {
            field_selector: selector.clone(),
            resource_version: rv.clone(),
            allow_watch_bookmarks: true,
            ..WatchOptions::default()
        };
        let Ok(mut stream) = sh
            .deps
            .client
            .watch_typed::<NodeObj>(&sh.ctx, NamespaceScope::Cluster, &opts)
            .await
        else {
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(1)) => continue,
                _ = stop.changed() => return,
            }
        };
        loop {
            let ev = tokio::select! {
                ev = std::future::poll_fn(|cx| core::pin::Pin::new(&mut stream).poll_next_event(cx)) => ev,
                _ = stop.changed() => return,
            };
            match ev {
                Some(Ok(ClientWatchEvent::Added(n) | ClientWatchEvent::Modified(n))) => {
                    if !n.0.metadata.resource_version.is_empty() {
                        rv = n.0.metadata.resource_version;
                    }
                    let needs_sync = {
                        let devs = lock(&device_resource_names);
                        crate::node::has_unsynced_extended_resources(&n.0.status, &devs)
                    };
                    // A renewed lease does not clear the controller's Unknown
                    // condition. Recheck local health instead of waiting for
                    // the periodic report when our cached inputs are unchanged.
                    if needs_sync
                        || n.0.status.conditions.iter().any(|condition| {
                            condition.type_ == "Ready" && condition.status == "Unknown"
                        })
                    {
                        node_deleted.store(true, Ordering::Release);
                        node_deleted_notify.notify_one();
                    }
                }
                Some(Ok(ClientWatchEvent::Deleted(n))) => {
                    if !n.0.metadata.resource_version.is_empty() {
                        rv = n.0.metadata.resource_version;
                    }
                    node_deleted.store(true, Ordering::Release);
                    node_deleted_notify.notify_one();
                }
                Some(Ok(ClientWatchEvent::Bookmark {
                    resource_version, ..
                })) => {
                    if !resource_version.is_empty() {
                        rv = resource_version;
                    }
                }
                _ => {
                    rv.clear();
                    break;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn node_status_loop<E: KubeletEnv>(
    sh: Arc<Shared<E>>,
    mut node_uid: String,
    health: Arc<NodeHealth>,
    lease: Arc<LeaseController>,
    stats: Arc<Mutex<KubeletStats>>,
    published_ready: Arc<AtomicBool>,
    node_deleted: Arc<AtomicBool>,
    node_deleted_notify: Arc<tokio::sync::Notify>,
    device_resource_names: Arc<Mutex<Vec<String>>>,
) {
    let mut stop = sh.shutdown.clone();
    let mut reporter = NodeStatusReporter::default();
    let mut holds = crate::node::PodNetworkHolds::default();
    let mut unsynced_warned: Option<(tokio::time::Instant, String)> = None;
    loop {
        if node_deleted.swap(false, Ordering::AcqRel) {
            reporter.invalidate();
        }
        // Snapshot network readiness epoch before `check_health` to catch concurrent gate flips.
        let net_ready_epoch = sh.deps.network.ready_epoch();
        // A drain / rejoin cordon that could not be written yet (offline,
        // or right after a resume before the network is back).
        let _cordon = crate::node_drain::bounded_cordon(&sh).await;
        check_health(&sh, &health).await;
        let snap = health.snapshot();
        if snap
            .pod_network_holds
            .added_since(holds)
            .contains(crate::node::PodNetworkHold::BridgeFilter)
        {
            report_unfiltered_pods(&sh, &node_uid).await;
        }
        holds = snap.pod_network_holds;
        reporter.set_runtime_handlers(crate::node::runtime_handlers(&*sh.deps.runtime));
        reporter.set_declared_features(crate::node::declared::features(&*sh.deps.runtime));
        let device_resources = if sh.devices.is_some() {
            sh.blocking(|sh| {
                sh.devices.as_ref().map_or_else(
                    || sh.former_devices.clone(),
                    crate::devices::DeviceManager::node_resources,
                )
            })
            .await
        } else {
            sh.former_devices.clone()
        };
        {
            let mut devs = lock(&device_resource_names);
            devs.clear();
            devs.extend(device_resources.iter().map(|(n, _, _)| n.clone()));
        }
        reporter.set_device_resources(device_resources);
        // rc17 audit2 r10 (A), RC16FC-05-R9-01/-02: the stored
        // `volumesInUse` is kept until the volume state synced, and what the
        // stored Node then reports in use releases waiting stages.
        let (out, unsynced) = crate::node::sync_node_status_volumes(
            &mut reporter,
            &*sh.deps.volumes,
            &*sh.deps.client,
            &sh.ctx,
            &sh.config,
            snap,
            sh.deps.clock.now(),
        )
        .await;
        if let Some(hint) = &unsynced {
            warn_volumes_unsynced(&sh, &node_uid, hint, &mut unsynced_warned).await;
        }
        match out {
            Ok(NodeStatusOutcome::Updated) => {
                lock(&stats).node_status_updates += 1;
                published_ready.store(snap.runtime_ready && snap.network_ready, Ordering::Release);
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
                    sh.mirrors.set_node_uid(&node.metadata.uid);
                    node_uid.clone_from(&node.metadata.uid);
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
            () = sh.deps.network.wait_ready_changed(net_ready_epoch) => {}
            () = sh.volumes_changed.notified() => {}
            () = node_deleted_notify.notified() => {}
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
