//! Static wiring: [`KubeletEnv`] (one associated type per boundary, zero
//! `dyn` on the pod path), [`Deps`], the shared per-kubelet state, and the
//! [`PodRegistry`] that tracks every worker **by pod UID** and gates a new UID
//! behind a still-terminating predecessor with the same `namespace/name`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, Mutex, PoisonError};

use rk_client_api::{RequestContext, RkClient};
use tokio::sync::{Notify, watch};

use crate::clock::SharedClock;
use crate::config::KubeletConfig;
use crate::events::EventRecorder;
use crate::lifecycle::Backoff;
use crate::probes::ProbeManager;
use crate::runtime::{ImageService, PodNetwork, PodRuntime};
use crate::status::StatusManager;
use crate::volumes::VolumeManager;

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
}

impl<E: KubeletEnv> Shared<E> {
    /// Forgets `uid`'s device allocations (`true` when there are none left
    /// to forget or the checkpoint write succeeded).
    pub(crate) fn release_devices(&self, uid: &str) -> bool {
        self.devices
            .as_ref()
            .is_none_or(|d| d.remove_pod(uid).is_ok())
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
}
