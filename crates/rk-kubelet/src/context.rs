//! Static wiring: [`KubeletEnv`] (one associated type per boundary, zero
//! `dyn` on the pod path), [`Deps`], the shared per-kubelet state, and the
//! [`PodRegistry`] that tracks every worker **by pod UID** and gates a new UID
//! behind a still-terminating predecessor with the same `namespace/name`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rk_client_api::{
    ClientWatchEvent, GetOptions, NamespaceScope, RequestContext, RkClient, WatchOptions,
    WatchStream,
};
use rk_informer::SharedIndexInformer;
use tokio::sync::{Notify, watch};

use crate::api::{RuntimeClassObj, ServiceObj};
use crate::clock::SharedClock;
use crate::config::KubeletConfig;
use crate::error::{Error, ErrorKind, Result, err};
use crate::events::EventRecorder;
use crate::lifecycle::Backoff;
use crate::probes::ProbeManager;
use crate::runtime::{ImageService, PodNetwork, PodRuntime};
use crate::status::StatusManager;
use crate::volumes::{VolumeManager, VolumeSourceCache};

/// Compile-time selection of every kubelet boundary.
pub trait KubeletEnv: Send + Sync + 'static {
    /// API client (`TransportClient<Loopback, Remote>` in production).
    type Client: RkClient + 'static;
    /// Container runtime.
    type Runtime: PodRuntime;
    /// Image service.
    type Images: ImageService;
    /// Volume manager.
    type Volumes: VolumeManager;
    /// Pod network.
    type Network: PodNetwork;
}

/// Concrete boundary instances.
pub struct Deps<E: KubeletEnv> {
    /// API client.
    pub client: Arc<E::Client>,
    /// Runtime.
    pub runtime: Arc<E::Runtime>,
    /// Images.
    pub images: Arc<E::Images>,
    /// Volumes.
    pub volumes: Arc<E::Volumes>,
    /// Network.
    pub network: Arc<E::Network>,
    /// Wall clock.
    pub clock: SharedClock,
}

impl<E: KubeletEnv> Clone for Deps<E> {
    fn clone(&self) -> Self {
        Self {
            client: Arc::clone(&self.client),
            runtime: Arc::clone(&self.runtime),
            images: Arc::clone(&self.images),
            volumes: Arc::clone(&self.volumes),
            network: Arc::clone(&self.network),
            clock: Arc::clone(&self.clock),
        }
    }
}

impl<E: KubeletEnv> core::fmt::Debug for Deps<E> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Deps")
    }
}

/// Lifecycle stage of one pod worker.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum WorkerStage {
    /// Waiting for a same-name predecessor to finish terminating.
    Gated,
    /// Converging containers towards the spec.
    Syncing,
    /// Running `preStop` hooks / stopping containers.
    Terminating,
    /// F-330 r4 (R3-3): containers stopped and network released, but the
    /// sandbox, log and volume removal is deferred until the pod's final
    /// outcome is durable: a same-name successor stays gated and
    /// [`PodRegistry::wait_cleaned_up`] keeps waiting.
    Stopped,
    /// Volumes, network, writable filesystems and allocations released.
    /// A completed pod still retains its stopped sandbox and logs until
    /// deletion. It continues to own its name until removal succeeds.
    Retained,
    /// Containers stopped, sandbox / logs / volumes / network cleaned up.
    Terminated,
}

#[derive(Debug)]
struct Entry {
    full_name: String,
    stage: WorkerStage,
    wake: Arc<Notify>,
    seq: u64,
}

/// Every pod worker, keyed by pod UID.
#[derive(Debug, Default)]
pub struct PodRegistry {
    inner: Mutex<RegistryInner>,
    changed: Notify,
}

#[derive(Debug, Default)]
struct RegistryInner {
    by_uid: HashMap<String, Entry>,
    seq: u64,
}

impl PodRegistry {
    /// Registers a worker (idempotent); returns its wake handle.
    pub fn register(&self, uid: &str, full_name: &str) -> Arc<Notify> {
        let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        g.seq += 1;
        let seq = g.seq;
        let e = g.by_uid.entry(uid.to_owned()).or_insert_with(|| Entry {
            full_name: full_name.to_owned(),
            stage: WorkerStage::Gated,
            wake: Arc::new(Notify::new()),
            seq,
        });
        Arc::clone(&e.wake)
    }

    /// Updates a worker's stage and wakes gate waiters.
    pub fn set_stage(&self, uid: &str, stage: WorkerStage) {
        {
            let mut g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(e) = g.by_uid.get_mut(uid) {
                e.stage = stage;
            }
        }
        self.changed.notify_waiters();
    }

    /// Reports a change the stages do not show (a worker's update was marked
    /// `removed`) to [`Self::read_then_wait_change`].
    pub(crate) fn touch(&self) {
        self.changed.notify_waiters();
    }

    /// Runs `read`, then waits for the first change after it started.
    pub(crate) async fn read_then_wait_change(&self, read: impl FnOnce()) {
        let notified = self.changed.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        read();
        notified.await;
    }

    /// Removes a worker.
    pub fn remove(&self, uid: &str) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_uid
            .remove(uid);
        self.changed.notify_waiters();
    }

    /// Stage of `uid`.
    #[must_use]
    pub fn stage(&self, uid: &str) -> Option<WorkerStage> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_uid
            .get(uid)
            .map(|e| e.stage)
    }

    /// All `(uid, stage)` pairs.
    #[must_use]
    pub fn stages(&self) -> BTreeMap<String, WorkerStage> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_uid
            .iter()
            .map(|(k, v)| (k.clone(), v.stage))
            .collect()
    }

    /// Wake handle of `uid`.
    #[must_use]
    pub fn waker(&self, uid: &str) -> Option<Arc<Notify>> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .by_uid
            .get(uid)
            .map(|e| Arc::clone(&e.wake))
    }

    /// Wakes every worker.
    pub fn wake_all(&self) {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        for e in g.by_uid.values() {
            e.wake.notify_one();
        }
    }

    /// `true` while an *older* worker with the same `namespace/name` has not
    /// finished terminating.
    #[must_use]
    pub fn is_gated(&self, uid: &str) -> bool {
        let g = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(me) = g.by_uid.get(uid) else {
            return false;
        };
        g.by_uid.iter().any(|(other, e)| {
            other != uid
                && e.full_name == me.full_name
                && e.seq < me.seq
                && e.stage != WorkerStage::Terminated
        })
    }

    /// Waits until [`Self::is_gated`] is false.
    pub async fn wait_ungated(&self, uid: &str) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.is_gated(uid) {
                return;
            }
            notified.await;
        }
    }

    /// `true` once `uid` has finished cleanup (`Terminated` or no longer registered).
    #[must_use]
    pub fn is_cleaned_up(&self, uid: &str) -> bool {
        matches!(self.stage(uid), None | Some(WorkerStage::Terminated))
    }

    /// Eviction and shutdown can finish reclaiming resources before a
    /// completed pod is deleted (pod_workers.go:704-725 distinguishes
    /// runtime teardown from removal of retained content).
    pub(crate) async fn wait_resources_reclaimed(&self, uid: &str) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if matches!(
                self.stage(uid),
                None | Some(WorkerStage::Retained | WorkerStage::Terminated)
            ) {
                return;
            }
            notified.await;
        }
    }

    /// Waits for full cleanup including retained sandbox records and logs.
    pub async fn wait_cleaned_up(&self, uid: &str) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cleaned_up(uid) {
                return;
            }
            notified.await;
        }
    }
}

/// Latest desired state delivered to a pod worker.
#[derive(Debug)]
pub(crate) struct PodUpdate {
    /// Latest pod object from the API.
    pub(crate) pod: Arc<crate::api::PodObj>,
    /// The object was deleted from the API (informer `Deleted`).
    pub(crate) removed: bool,
    /// Trusted ingestion source assigned by the kubelet's config channel.
    pub(crate) source: crate::eviction::PodSource,
}

#[cfg(test)]
thread_local! {
    /// Test-only probe: [`PodUpdate`] clones made on this thread.
    pub(crate) static POD_UPDATE_CLONES: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// Field-by-field clone (exactly what `#[derive(Clone)]` generated),
/// counted in test builds.
impl Clone for PodUpdate {
    fn clone(&self) -> Self {
        #[cfg(test)]
        POD_UPDATE_CLONES.with(|c| c.set(c.get().saturating_add(1)));
        Self {
            pod: Arc::clone(&self.pod),
            removed: self.removed,
            source: self.source,
        }
    }
}

/// Default TTL for positive `RuntimeClass` cache entries when the watch is not connected.
const RUNTIME_CLASS_TTL: Duration = Duration::from_secs(30);

#[derive(Debug, Default)]
struct RuntimeClassCacheState {
    entries: HashMap<String, (String, tokio::time::Instant)>,
    watched: bool,
    /// Monotonically incremented on every watch event or watch relist/reset so
    /// an in-flight `GET` never overwrites newer watch state.
    generation: u64,
    watch_task: Option<tokio::task::JoinHandle<()>>,
}

/// Watch-backed + short-TTL cache for cluster-scoped `node.k8s.io/v1`
/// `RuntimeClass` handler lookups. Positive non-empty handlers are cached and
/// kept current by a single lazy cluster watch; `NotFound`, empty-handler, and
/// transient API errors are never cached.
#[derive(Debug)]
pub(crate) struct RuntimeClassCache {
    inner: Arc<Mutex<RuntimeClassCacheState>>,
    ttl: Duration,
    shutdown: watch::Receiver<bool>,
}

impl RuntimeClassCache {
    pub(crate) fn new(shutdown: watch::Receiver<bool>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(RuntimeClassCacheState::default())),
            ttl: RUNTIME_CLASS_TTL,
            shutdown,
        }
    }

    pub(crate) fn shutdown(&self) {
        let handle = self
            .inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .watch_task
            .take();
        if let Some(h) = handle {
            h.abort();
        }
    }

    pub(crate) async fn lookup<C: RkClient + 'static>(
        &self,
        client: &Arc<C>,
        ctx: &RequestContext,
        name: &str,
    ) -> Result<String> {
        let gen_before = {
            let st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some((handler, fetched_at)) = st.entries.get(name) {
                if st.watched || fetched_at.elapsed() < self.ttl {
                    return Ok(handler.clone());
                }
            }
            st.generation
        };
        match client
            .get_typed::<RuntimeClassObj>(
                ctx,
                NamespaceScope::Cluster,
                name,
                &GetOptions::default(),
            )
            .await
        {
            Ok(rc) if !rc.0.handler.is_empty() => {
                let handler = rc.0.handler;
                let rv = rc.0.metadata.resource_version;
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if st.generation == gen_before {
                    st.entries.insert(
                        name.to_owned(),
                        (handler.clone(), tokio::time::Instant::now()),
                    );
                    st.generation = st.generation.wrapping_add(1);
                }
                if st.watch_task.is_none() && !*self.shutdown.borrow() {
                    st.generation = st.generation.wrapping_add(1);
                    let inner = Arc::clone(&self.inner);
                    let client = Arc::clone(client);
                    let ctx = ctx.clone();
                    let stop = self.shutdown.clone();
                    st.watch_task = Some(tokio::spawn(run_runtime_class_watch(
                        inner, client, ctx, rv, stop,
                    )));
                }
                Ok(handler)
            }
            Ok(_) => {
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if st.generation == gen_before {
                    st.entries.remove(name);
                    st.generation = st.generation.wrapping_add(1);
                }
                Err(err(
                    ErrorKind::Config,
                    format!("RuntimeClass {name:?} has empty handler"),
                ))
            }
            Err(e) if e.is_not_found() => {
                let mut st = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
                if st.generation == gen_before {
                    st.entries.remove(name);
                    st.generation = st.generation.wrapping_add(1);
                }
                Err(err(
                    ErrorKind::NotFound,
                    format!("runtimeClass {name:?} not found"),
                ))
            }
            Err(e) => Err(Error::api(&format!("get runtimeClass {name:?}"), e)),
        }
    }
}

#[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
async fn run_runtime_class_watch<C: RkClient + 'static>(
    inner: Arc<Mutex<RuntimeClassCacheState>>,
    client: Arc<C>,
    ctx: RequestContext,
    initial_rv: String,
    mut stop: watch::Receiver<bool>,
) {
    let mut rv = initial_rv;
    let mut needs_relist = rv.is_empty();
    loop {
        if *stop.borrow() {
            break;
        }
        if needs_relist {
            match client
                .list_typed::<RuntimeClassObj>(
                    &ctx,
                    NamespaceScope::Cluster,
                    &rk_client_api::ListOptions::default(),
                )
                .await
            {
                Ok(list) => {
                    let now = tokio::time::Instant::now();
                    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
                    st.entries.clear();
                    for rc in list.items {
                        if !rc.0.handler.is_empty() {
                            st.entries.insert(rc.0.metadata.name, (rc.0.handler, now));
                        }
                    }
                    st.generation = st.generation.wrapping_add(1);
                    rv = list.metadata.resource_version;
                    needs_relist = false;
                }
                Err(_) => {
                    {
                        let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
                        st.watched = false;
                        st.entries.clear();
                        st.generation = st.generation.wrapping_add(1);
                    }
                    tokio::select! {
                        () = tokio::time::sleep(Duration::from_secs(2)) => continue,
                        _ = stop.changed() => break,
                    }
                }
            }
        }
        let opts = WatchOptions {
            resource_version: rv.clone(),
            allow_watch_bookmarks: true,
            ..WatchOptions::default()
        };
        let Ok(mut stream) = client
            .watch_typed::<RuntimeClassObj>(&ctx, NamespaceScope::Cluster, &opts)
            .await
        else {
            {
                let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
                st.watched = false;
                st.entries.clear();
                st.generation = st.generation.wrapping_add(1);
            }
            needs_relist = true;
            tokio::select! {
                () = tokio::time::sleep(Duration::from_secs(2)) => continue,
                _ = stop.changed() => break,
            }
        };
        inner.lock().unwrap_or_else(PoisonError::into_inner).watched = true;
        loop {
            let ev = tokio::select! {
                ev = std::future::poll_fn(|cx| core::pin::Pin::new(&mut stream).poll_next_event(cx)) => ev,
                _ = stop.changed() => {
                    inner.lock().unwrap_or_else(PoisonError::into_inner).watched = false;
                    return;
                }
            };
            match ev {
                Some(Ok(ClientWatchEvent::Added(rc) | ClientWatchEvent::Modified(rc))) => {
                    if !rc.0.metadata.resource_version.is_empty() {
                        rv = rc.0.metadata.resource_version;
                    }
                    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
                    if rc.0.handler.is_empty() {
                        st.entries.remove(&rc.0.metadata.name);
                    } else {
                        st.entries.insert(
                            rc.0.metadata.name,
                            (rc.0.handler, tokio::time::Instant::now()),
                        );
                    }
                    st.generation = st.generation.wrapping_add(1);
                }
                Some(Ok(ClientWatchEvent::Deleted(rc))) => {
                    if !rc.0.metadata.resource_version.is_empty() {
                        rv = rc.0.metadata.resource_version;
                    }
                    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
                    st.entries.remove(&rc.0.metadata.name);
                    st.generation = st.generation.wrapping_add(1);
                }
                Some(Ok(ClientWatchEvent::Bookmark {
                    resource_version, ..
                })) => {
                    if !resource_version.is_empty() {
                        rv = resource_version;
                    }
                }
                None if !rv.is_empty() => {
                    // Clean EOF with a valid resume RV: mark not-watched while reconnecting
                    // and resume from `rv` without discarding current entries.
                    break;
                }
                _ => {
                    // Error / 410 Expired / empty RV: invalidate cached entries and relist
                    // before re-enabling `watched = true`.
                    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
                    st.watched = false;
                    st.entries.clear();
                    st.generation = st.generation.wrapping_add(1);
                    rv.clear();
                    needs_relist = true;
                    break;
                }
            }
        }
        inner.lock().unwrap_or_else(PoisonError::into_inner).watched = false;
    }
    let mut st = inner.lock().unwrap_or_else(PoisonError::into_inner);
    st.watched = false;
    st.watch_task = None;
}

/// State shared by every worker of one kubelet.
pub(crate) struct Shared<E: KubeletEnv> {
    pub(crate) senders: Mutex<HashMap<String, watch::Sender<PodUpdate>>>,
    pub(crate) workers: Mutex<HashMap<String, tokio::task::JoinHandle<()>>>,
    /// Recently finished UIDs (bounded): late informer events never respawn them.
    pub(crate) finished: Mutex<std::collections::VecDeque<String>>,
    pub(crate) deps: Deps<E>,
    /// The node's health inputs (shared with the status loop): workers read
    /// [`crate::node::HealthSnapshot::pod_network_holds`] before a CNI `ADD`.
    pub(crate) health: Arc<crate::node::NodeHealth>,
    pub(crate) config: KubeletConfig,
    pub(crate) ctx: RequestContext,
    pub(crate) recorder: EventRecorder<E::Client>,
    pub(crate) status: StatusManager<E::Client>,
    pub(crate) probes: ProbeManager,
    pub(crate) backoff: Backoff,
    pub(crate) registry: PodRegistry,
    /// Admission against node allocatable + in-place resize allocations.
    pub(crate) alloc: crate::allocation::AllocationManager,
    /// Device-plugin allocations (`None` without device plugins).
    pub(crate) devices: Option<crate::devices::DeviceManager>,
    /// Static CPU manager (`None` under the `none` policy).
    pub(crate) cpus: Option<crate::cpu_manager::CpuManager>,
    /// DRA kubelet claim manager (`None` without DRA plugins).
    pub(crate) dra: Option<crate::dra::DraManager>,
    /// The device-plugin service, run while the runtime can create device
    /// nodes (`None` without device plugins).
    pub(crate) device_switch: Option<std::sync::Arc<crate::devices::PluginSwitch>>,
    /// Without device plugins: the resources served before, reported 0/0
    /// ([`crate::devices::DeviceManager::former_node_resources`]).
    pub(crate) former_devices: Vec<(String, usize, usize)>,
    /// Node-pressure eviction.
    pub(crate) eviction: crate::eviction::EvictionManager,
    /// `hostUsers: false` ID ranges.
    pub(crate) userns: crate::userns::UserNsManager,
    pub(crate) shutdown: watch::Receiver<bool>,
    /// UIDs whose orphaned runtime / volume state is being torn down right
    /// now: a worker for such a UID waits until the reap finished.
    pub(crate) reaping: Mutex<HashSet<String>>,
    /// Signalled whenever [`Self::reaping`] shrinks.
    pub(crate) reaped: Notify,
    /// Signalled whenever active CSI volumes change (wakes `node_status_loop`
    /// so `Node.status.volumesInUse` is published promptly).
    pub(crate) volumes_changed: Notify,
    /// Signalled whenever a pod cancellation/termination may free capacity for
    /// deferred in-place resizes (wakes `pending_resize_retry_loop` without
    /// running blocking checkpoint `fsync` on the informer callback thread).
    pub(crate) resize_retry_notify: Notify,
    /// `true` when checkpoints are backed by an on-disk directory descriptor
    /// and therefore require `spawn_blocking` offloading off Tokio workers.
    pub(crate) disk_backed_checkpoints: bool,
    /// Held for the whole of every orphan sweep: sweeps never overlap, so a
    /// pass can never clear the `pending` flag a failed sibling just set.
    pub(crate) sweep_lock: tokio::sync::Mutex<()>,
    /// Image GC vs. `image`-volume publication: pod workers hold it SHARED
    /// from resolving (pulling) their image volumes until the volume setup
    /// has persisted the ownership records (the GC roots); image GC holds
    /// it EXCLUSIVELY across collecting its roots and sweeping the store.
    pub(crate) image_gc_gate: tokio::sync::RwLock<()>,
    /// The host runs `AppArmor` (F-286; detected once at kubelet start
    /// unless [`KubeletConfig::apparmor_enabled`] says).
    pub(crate) apparmor_host: bool,
    /// Graceful node shutdown: admission gate + pending terminations.
    pub(crate) node_shutdown: crate::node_shutdown::ShutdownGate,
    /// The drain / rejoin cordon this node wants ([`crate::node_drain`]).
    pub(crate) drain_cordon: crate::node_drain::CordonSlot,
    /// Persisted eviction decisions (survive kubelet restarts).
    pub(crate) eviction_ckpt: crate::eviction_checkpoint::EvictionCheckpoint,
    /// F-340: durable container history of re-created sandboxes, and the
    /// other per-pod record sections ([`crate::prior_checkpoint`]).
    pub(crate) prior_ckpt: crate::prior_checkpoint::PriorCheckpoint,
    /// Count of API-less teardowns where CNI `DEL` was skipped because neither
    /// the allocation checkpoint nor the runtime's on-host marker recorded a
    /// pod network ([`crate::runtime::SandboxNetworkMode::Unknown`]).
    pub(crate) unknown_network_mode_skips: AtomicU64,
    /// Node-scoped shared ConfigMap / Secret cache (deduplicates across pods
    /// and permanently caches `immutable == Some(true)` objects).
    pub(crate) volume_cache: VolumeSourceCache,
    /// Shared or kubelet-owned `v1/Service` informer backing `service_env()`.
    pub(crate) service_informer: Mutex<Option<SharedIndexInformer<ServiceObj>>>,
    /// Watch-backed + short-TTL cache for `node.k8s.io/v1` `RuntimeClass` lookups.
    pub(crate) runtime_class_cache: RuntimeClassCache,
    /// `true` once event-driven PLEG (`PodRuntime::take_events`) is active.
    pub(crate) pleg_active: AtomicBool,
    /// Trusted `static_uid <-> mirror_uid` registry shared across status
    /// projection, pod lookup, and the static pod controller.
    pub(crate) mirrors: Arc<crate::mirror_pod::MirrorUidMap>,
    /// Resolved per-pod volume metadata for kubelet volume metrics.
    pub(crate) volume_metrics: Arc<crate::volume_metrics::VolumeMetricsState>,
    /// Mirror pod API informer events channel (set when `--pod-manifest-path`
    /// is configured).
    pub(crate) mirror_events:
        Mutex<Option<tokio::sync::mpsc::Sender<crate::static_pods::MirrorInformerEvent>>>,
}

impl<E: KubeletEnv> Shared<E> {
    /// Runs a blocking checkpoint operation against `self` on Tokio's blocking
    /// thread pool whenever checkpoints are disk-backed so Tokio worker threads
    /// never stall under disk latency. In-memory test stores execute inline to
    /// preserve deterministic paused-time scheduling.
    pub(crate) async fn blocking<F, R>(self: &Arc<Self>, f: F) -> R
    where
        F: FnOnce(&Self) -> R + Send + 'static,
        R: Send + 'static,
    {
        if !self.disk_backed_checkpoints {
            return f(self);
        }
        let sh = Arc::clone(self);
        tokio::task::spawn_blocking(move || f(&sh))
            .await
            .unwrap_or_else(|e| std::panic::resume_unwind(e.into_panic()))
    }

    /// Forgets `uid`'s device and exclusive CPU allocations (`true` when
    /// there are none left to forget or the checkpoint writes succeeded).
    pub(crate) fn release_devices(&self, uid: &str) -> bool {
        self.release_cpus(uid)
            && self
                .devices
                .as_ref()
                .is_none_or(|d| d.remove_pod(uid).is_ok())
    }

    /// Gives back `uid`'s exclusive CPUs once its containers are gone.
    pub(crate) fn release_cpus(&self, uid: &str) -> bool {
        self.cpus.as_ref().is_none_or(|c| c.release(uid))
    }

    /// Pod UIDs holding checkpointed device-plugin allocations or DRA claim
    /// references (H3): orphan candidates once no API object owns them.
    pub(crate) fn device_checkpoint_uids(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .devices
            .iter()
            .flat_map(crate::devices::DeviceManager::uids)
            .collect();
        out.extend(self.dra.iter().flat_map(crate::dra::DraManager::pod_uids));
        out
    }

    /// Releases `uid`'s DRA claims (`NodeUnprepareResources` for claims no
    /// other pod uses). An error keeps the pod in cleanup for a retry (H2).
    pub(crate) async fn release_dra(&self, uid: &str) -> crate::error::Result<()> {
        match &self.dra {
            Some(dra) => dra.unprepare_pod(uid).await,
            None => Ok(()),
        }
    }
}

impl<E: KubeletEnv> Shared<E> {
    /// `true` while `uid` is being reaped as an orphan.
    pub(crate) fn is_reaping(&self, uid: &str) -> bool {
        self.reaping
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(uid)
    }

    /// Clones the attached `v1/Service` informer handle, if configured.
    pub(crate) fn service_informer(&self) -> Option<SharedIndexInformer<ServiceObj>> {
        self.service_informer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// `true` when event-driven PLEG is active on this kubelet.
    pub(crate) fn pleg_active(&self) -> bool {
        self.pleg_active.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{SharedClock, SystemClock};
    use crate::fake::{FakeApiServer, FakeVerb};
    use rk_client_api::Identity;

    #[tokio::test]
    async fn runtime_class_cache_caches_hits_and_invalidates_on_delete() {
        let clock: SharedClock = Arc::new(SystemClock);
        let server = FakeApiServer::new(clock);
        let api = Arc::new(server.clone());
        let ctx = RequestContext::new(Identity::node("n1").expect("id"));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let cache = RuntimeClassCache::new(stop_rx);

        // Missing RuntimeClass is never cached.
        assert!(cache.lookup(&api, &ctx, "gvisor").await.is_err());
        assert_eq!(server.count(FakeVerb::Get, "runtimeclasses"), 1);

        let mut rc = rk_api_node::RuntimeClass::default();
        rc.metadata.name = "gvisor".to_owned();
        rc.handler = "runsc".to_owned();
        server.create(&rc).expect("create rc");

        // First lookup fetches via API; subsequent lookups hit cache with 0 GETs.
        assert_eq!(
            cache.lookup(&api, &ctx, "gvisor").await.expect("hit 1"),
            "runsc"
        );
        let gets_after_first = server.count(FakeVerb::Get, "runtimeclasses");
        for _ in 0..5 {
            assert_eq!(
                cache.lookup(&api, &ctx, "gvisor").await.expect("cached"),
                "runsc"
            );
        }
        assert_eq!(
            server.count(FakeVerb::Get, "runtimeclasses"),
            gets_after_first,
            "cached RuntimeClass must not issue extra GETs"
        );

        // Deleting the RuntimeClass propagates through the watch and invalidates the cache.
        server
            .delete::<rk_api_node::RuntimeClass>("", "gvisor", None)
            .expect("delete rc");
        let mut invalidated = false;
        for _ in 0..32 {
            if cache.lookup(&api, &ctx, "gvisor").await.is_err() {
                invalidated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(invalidated, "deleted RuntimeClass must be invalidated");
        cache.shutdown();
    }
}
