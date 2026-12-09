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
    /// Containers stopped, sandbox / volumes / network cleaned up.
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

    /// Waits until [`Self::is_cleaned_up`] is `true` (upstream `waitForPodsCleanup`).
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
    pub(crate) config: KubeletConfig,
    pub(crate) ctx: RequestContext,
    pub(crate) recorder: EventRecorder<E::Client>,
    pub(crate) status: StatusManager<E::Client>,
    pub(crate) probes: ProbeManager,
    pub(crate) backoff: Backoff,
    pub(crate) registry: PodRegistry,
    /// Admission against node allocatable + in-place resize allocations.
    pub(crate) alloc: crate::allocation::AllocationManager,
    /// Node-pressure eviction (also carries graceful-node-shutdown kills).
    pub(crate) eviction: crate::eviction::EvictionManager,
    /// [`crate::node_shutdown::LeaveMode`] in effect (encoded, `0` = none):
    /// new pods are rejected at admission while set.
    pub(crate) leave_mode: std::sync::atomic::AtomicU8,
    /// The drain cordon this node wants on its Node object (`None`: no
    /// opinion), retried by the node-status loop while pending.
    pub(crate) cordon: Mutex<Option<CordonIntent>>,
    /// Serialises cordon writes (each re-reads [`Self::cordon`] under it).
    pub(crate) cordon_lock: tokio::sync::Mutex<()>,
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
    /// Persisted eviction decisions (survive kubelet restarts).
    pub(crate) eviction_ckpt: crate::eviction_checkpoint::EvictionCheckpoint,
    /// Count of API-less teardowns where CNI `DEL` was skipped because neither
    /// the allocation checkpoint nor the runtime's on-host marker recorded a
    /// pod network ([`crate::runtime::SandboxNetworkMode::Unknown`]).
    pub(crate) unknown_network_mode_skips: AtomicU64,
}

/// Desired drain cordon ([`crate::node_shutdown::apply_cordon`]).
#[derive(Clone, Copy, Debug)]
pub(crate) struct CordonIntent {
    /// Bumped on every new intent: a write finishing for an older one never
    /// overwrites the newer one's state.
    pub(crate) generation: u64,
    /// `true`: cordoned by the drain; `false`: lifted by the rejoin.
    pub(crate) drained: bool,
    /// Where the write stands.
    pub(crate) state: crate::node_shutdown::CordonState,
}

impl<E: KubeletEnv> Shared<E> {
    /// The leave mode in effect.
    pub(crate) fn leave_mode(&self) -> Option<crate::node_shutdown::LeaveMode> {
        crate::node_shutdown::LeaveMode::from_u8(
            self.leave_mode.load(std::sync::atomic::Ordering::Acquire),
        )
    }

    /// `true` while `uid` is being reaped as an orphan.
    pub(crate) fn is_reaping(&self, uid: &str) -> bool {
        self.reaping
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(uid)
    }
}
