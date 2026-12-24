//! Upstream `PriorityQueue` (`pkg/scheduler/backend/queue`): `activeQ`
//! (priority DESC, enqueue timestamp ASC), `backoffQ` (exponential
//! `1s..10s` per attempt, ordered by expiry) and `unschedulableQ`.
//!
//! Unschedulable pods are **never** resynced on a timer: they move back to
//! `activeQ` / `backoffQ` only when a [`ClusterEvent`] one of their failing
//! plugins registered interest in is observed (or on an explicit
//! [`SchedulingQueue::flush_unschedulable`]). The only timer the run loop
//! arms is [`SchedulingQueue::next_backoff_expiry`], which is `None` while
//! `backoffQ` is empty.

use std::cmp::{Ordering, Reverse};
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::time::Duration;

use rk_scheduler_core::{Plugin, PluginSet};

/// Monotonic time source injected into the queue (and the run loop).
pub trait Clock: Send + Sync + 'static {
    /// Elapsed monotonic time since an arbitrary fixed origin.
    fn now(&self) -> Duration;
}

impl<C: Clock + ?Sized> Clock for Arc<C> {
    fn now(&self) -> Duration {
        (**self).now()
    }
}

/// [`Clock`] over `tokio::time::Instant` (follows paused test time).
#[derive(Clone, Debug)]
pub struct TokioClock {
    origin: tokio::time::Instant,
}

impl TokioClock {
    /// Clock whose origin is "now".
    #[must_use]
    pub fn new() -> Self {
        Self {
            origin: tokio::time::Instant::now(),
        }
    }

    /// `tokio` instant corresponding to clock reading `at`.
    #[must_use]
    pub fn instant_at(&self, at: Duration) -> tokio::time::Instant {
        self.origin + at
    }

    /// Clock reading corresponding to the `tokio` instant `at` (inverse of
    /// [`Self::instant_at`]; instants before the origin map to zero).
    #[must_use]
    pub fn reading_at(&self, at: tokio::time::Instant) -> Duration {
        at.saturating_duration_since(self.origin)
    }
}

impl Default for TokioClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for TokioClock {
    fn now(&self) -> Duration {
        self.origin.elapsed()
    }
}

/// Manually advanced [`Clock`] for deterministic tests.
#[derive(Debug, Default)]
pub struct FakeClock {
    nanos: AtomicU64,
}

impl FakeClock {
    /// Shared clock at time zero.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Advances the clock by `d`.
    pub fn advance(&self, d: Duration) {
        let add = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.nanos.fetch_add(add, AtomicOrdering::SeqCst);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.nanos.load(AtomicOrdering::SeqCst))
    }
}

/// Bitset of cluster events (upstream `fwk.ClusterEvent` resource/action
/// pairs) that can make an unschedulable pod schedulable.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
pub struct ClusterEvent(u32);

impl ClusterEvent {
    /// No event.
    pub const NONE: Self = Self(0);
    /// `Node/Add`.
    pub const NODE_ADD: Self = Self(1);
    /// `Node/Delete`.
    pub const NODE_DELETE: Self = Self(1 << 1);
    /// `Node/UpdateNodeLabel`.
    pub const NODE_LABEL: Self = Self(1 << 2);
    /// `Node/UpdateNodeTaint` (including `spec.unschedulable`).
    pub const NODE_TAINT: Self = Self(1 << 3);
    /// `Node/UpdateNodeAllocatable`.
    pub const NODE_ALLOCATABLE: Self = Self(1 << 4);
    /// `AssignedPod/Add`.
    pub const POD_ADD: Self = Self(1 << 5);
    /// `AssignedPod/Update` (labels or resources).
    pub const POD_UPDATE: Self = Self(1 << 6);
    /// `AssignedPod/Delete`.
    pub const POD_DELETE: Self = Self(1 << 7);
    /// `Namespace/Add|Update`.
    pub const NAMESPACE: Self = Self(1 << 8);
    /// A pending pod's nomination (`status.nominatedNodeName`) was cleared,
    /// moved to another node, or the nominated pod was deleted / replaced:
    /// the capacity it reserved in the two-pass nominated Filter is free.
    pub const NOMINATED_POD_REMOVED: Self = Self(1 << 9);
    /// `PersistentVolumeClaim/Add|Update`.
    pub const PVC_CHANGE: Self = Self(1 << 10);
    /// `PersistentVolume/Add|Update|Delete`.
    pub const PV_CHANGE: Self = Self(1 << 11);
    /// `StorageClass/Add|Update`.
    pub const STORAGE_CLASS_CHANGE: Self = Self(1 << 12);
    /// `CSINode/Add|Update`.
    pub const CSI_NODE_CHANGE: Self = Self(1 << 13);
    /// `CSIDriver/Add|Update`.
    pub const CSI_DRIVER_CHANGE: Self = Self(1 << 14);
    /// `CSIStorageCapacity/Add|Update`.
    pub const CSI_CAPACITY_CHANGE: Self = Self(1 << 15);
    /// `VolumeAttachment/Delete`: a CSI attach slot on the node was freed.
    pub const VOLUME_ATTACHMENT_DELETE: Self = Self(1 << 16);
    /// `ResourceSlice/Add|Update|Delete`: DRA device pools changed.
    pub const RESOURCE_SLICE_CHANGE: Self = Self(1 << 17);
    /// `DeviceClass/Add|Update`: DRA device class selectors changed.
    pub const DEVICE_CLASS_CHANGE: Self = Self(1 << 18);
    /// `ResourceClaim/Add|Update|Delete`: DRA claim allocation or reservation changed.
    pub const RESOURCE_CLAIM_CHANGE: Self = Self(1 << 19);
    /// `ResourceClaimTemplate/Add|Update`: DRA claim template changed.
    pub const RESOURCE_CLAIM_TEMPLATE_CHANGE: Self = Self(1 << 20);
    /// `PodDisruptionBudget/Add|Update|Delete`: PDB disruption budget changed.
    pub const PDB_CHANGE: Self = Self(1 << 21);
    /// `Node/UpdateNodeDeclaredFeature` (`status.declaredFeatures`), or a
    /// changed `spec.podPreemptionPolicy`.
    pub const NODE_FEATURE: Self = Self(1 << 22);
    /// Every event (`UnschedulableTimeout` / explicit flush).
    pub const ALL: Self = Self((1 << 23) - 1);

    /// Union.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// `true` when the sets intersect.
    #[must_use]
    pub const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }

    /// `true` for the empty set.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Raw bits.
    #[must_use]
    pub const fn bits(self) -> u32 {
        self.0
    }
}

/// Events each Filter plugin registers in `EventsToRegister` (which events
/// can turn its rejection into acceptance).
#[must_use]
pub const fn plugin_interest(plugin: Plugin) -> ClusterEvent {
    let e = match plugin {
        Plugin::NodeName => ClusterEvent::NODE_ADD.0,
        Plugin::NodeUnschedulable | Plugin::TaintToleration => {
            ClusterEvent::NODE_ADD.0 | ClusterEvent::NODE_TAINT.0
        }
        Plugin::NodeAffinity => ClusterEvent::NODE_ADD.0 | ClusterEvent::NODE_LABEL.0,
        // Nominated pods take part in the two-pass Filter of every
        // pod-dependent plugin: a removed nomination can unblock them.
        Plugin::NodePorts => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::POD_DELETE.0
                | ClusterEvent::NOMINATED_POD_REMOVED.0
        }
        // `NODE_FEATURE`: a deferred resize may be allowed to preempt now.
        Plugin::NodeResourcesFit => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::NODE_ALLOCATABLE.0
                | ClusterEvent::NODE_FEATURE.0
                | ClusterEvent::POD_UPDATE.0
                | ClusterEvent::POD_DELETE.0
                | ClusterEvent::NOMINATED_POD_REMOVED.0
                | ClusterEvent::DEVICE_CLASS_CHANGE.0
        }
        Plugin::PodTopologySpread => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::NODE_DELETE.0
                | ClusterEvent::NODE_LABEL.0
                | ClusterEvent::NODE_TAINT.0
                | ClusterEvent::POD_ADD.0
                | ClusterEvent::POD_UPDATE.0
                | ClusterEvent::POD_DELETE.0
                | ClusterEvent::NOMINATED_POD_REMOVED.0
        }
        // Node deletion can drop the last pod an affinity term was blocked on
        // (or the node carrying an anti-affinity holder): upstream registers
        // `Node/Delete` for InterPodAffinity.
        Plugin::InterPodAffinity => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::NODE_DELETE.0
                | ClusterEvent::NODE_LABEL.0
                | ClusterEvent::POD_ADD.0
                | ClusterEvent::POD_UPDATE.0
                | ClusterEvent::POD_DELETE.0
                | ClusterEvent::NAMESPACE.0
                | ClusterEvent::NOMINATED_POD_REMOVED.0
        }
        // `volumebinding.EventsToRegister`.
        Plugin::VolumeBinding => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::NODE_LABEL.0
                | ClusterEvent::NODE_TAINT.0
                | ClusterEvent::PVC_CHANGE.0
                | ClusterEvent::PV_CHANGE.0
                | ClusterEvent::STORAGE_CLASS_CHANGE.0
                | ClusterEvent::CSI_NODE_CHANGE.0
                | ClusterEvent::CSI_DRIVER_CHANGE.0
                | ClusterEvent::CSI_CAPACITY_CHANGE.0
        }
        // `nodevolumelimits.CSILimits.EventsToRegister`.
        // (+ `VolumeAttachment/Delete`: attachments occupy slots too.)
        Plugin::NodeVolumeLimits => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::POD_DELETE.0
                | ClusterEvent::PVC_CHANGE.0
                | ClusterEvent::PV_CHANGE.0
                | ClusterEvent::CSI_NODE_CHANGE.0
                | ClusterEvent::VOLUME_ATTACHMENT_DELETE.0
        }
        // `dynamicresources.EventsToRegister`. Devices with
        // `nodeAllocatableResources` take part in the node's resource
        // accounting, so whatever frees node resources can help, too.
        Plugin::DynamicResources => {
            ClusterEvent::NODE_ADD.0
                | ClusterEvent::NODE_LABEL.0
                | ClusterEvent::NODE_ALLOCATABLE.0
                | ClusterEvent::NODE_FEATURE.0
                | ClusterEvent::POD_UPDATE.0
                | ClusterEvent::POD_DELETE.0
                | ClusterEvent::NOMINATED_POD_REMOVED.0
                | ClusterEvent::RESOURCE_SLICE_CHANGE.0
                | ClusterEvent::DEVICE_CLASS_CHANGE.0
                | ClusterEvent::RESOURCE_CLAIM_CHANGE.0
                | ClusterEvent::RESOURCE_CLAIM_TEMPLATE_CHANGE.0
        }
    };
    ClusterEvent(e)
}

/// Union of [`plugin_interest`] over `plugins`; [`ClusterEvent::ALL`] when
/// empty (no plugin to blame, e.g. no nodes: any event may help).
#[must_use]
pub fn interest_of(plugins: PluginSet) -> ClusterEvent {
    if plugins.is_empty() {
        return ClusterEvent::ALL;
    }
    plugins
        .iter()
        .fold(ClusterEvent::NONE, |acc, p| acc.union(plugin_interest(p)))
}

/// Where a pending pod currently lives.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum QueueLocation {
    /// `activeQ` (ready to pop).
    Active,
    /// `backoffQ` (waiting for its backoff to expire).
    Backoff,
    /// `unschedulableQ` (waiting for a matching cluster event).
    Unschedulable,
    /// Popped; a scheduling cycle is running.
    InFlight,
    /// Assumed on a node; the async bind is in flight.
    Binding,
}

/// Backoff configuration (`podInitialBackoffSeconds` / `podMaxBackoffSeconds`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BackoffPolicy {
    /// First retry delay (default 1s).
    pub initial: Duration,
    /// Cap (default 10s).
    pub max: Duration,
}

impl Default for BackoffPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(10),
        }
    }
}

impl BackoffPolicy {
    /// Upstream `calculateBackoffDuration`: `initial * 2^(attempts-1)`,
    /// capped at `max`.
    #[must_use]
    pub fn duration(&self, attempts: u32) -> Duration {
        let mut d = self.initial;
        for _ in 1..attempts {
            if d > self.max.saturating_sub(d) {
                return self.max;
            }
            d += d;
        }
        d.min(self.max)
    }
}

#[derive(Debug)]
struct QueuedPod {
    priority: i32,
    /// Initial queue entry, retained through backoff and subsequent attempts.
    first_queued: Duration,
    /// Last (re-)enqueue time, or attempt start while in flight / binding.
    timestamp: Duration,
    attempts: u32,
    location: QueueLocation,
    unschedulable_plugins: PluginSet,
    /// Scheduling cycle in which the pod was last popped.
    cycle: u64,
    /// Updated while in flight (retry promptly instead of parking).
    dirty: bool,
    /// Heap generation (lazy deletion of superseded heap entries).
    seq: u64,
}

#[derive(Debug, Eq, PartialEq)]
struct ActiveEntry {
    priority: i32,
    timestamp: Duration,
    seq: u64,
    key: Arc<str>,
}

impl Ord for ActiveEntry {
    fn cmp(&self, other: &Self) -> Ordering {
        self.priority
            .cmp(&other.priority)
            .then_with(|| other.timestamp.cmp(&self.timestamp))
            .then_with(|| other.seq.cmp(&self.seq))
    }
}

impl PartialOrd for ActiveEntry {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// A popped pod handed to a scheduling cycle.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PoppedPod {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// Attempts including this one.
    pub attempts: u32,
}

/// Queue statistics.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct QueueStats {
    /// Pods moved out of `unschedulableQ` by cluster events.
    pub moved_by_events: u64,
    /// Pods moved from `backoffQ` to `activeQ` after expiry.
    pub backoff_completed: u64,
}

/// Minimum heap length before sparse lazy-deleted entries are compacted.
const HEAP_COMPACT_MIN_LEN: usize = 256;
/// Compact a heap when `heap.len() > pods.len() * HEAP_COMPACT_RATIO`.
const HEAP_COMPACT_RATIO: usize = 4;
/// Empty collection capacity threshold above which buffers are shrunk.
const SHRINK_CAPACITY_THRESHOLD: usize = 256;
/// Retained capacity after shrinking an oversized drained buffer.
const SHRINK_TARGET_CAPACITY: usize = 64;

/// Upstream-semantics scheduling queue.
#[derive(Debug)]
pub struct SchedulingQueue<K: Clock> {
    clock: K,
    backoff: BackoffPolicy,
    pods: HashMap<Arc<str>, QueuedPod>,
    active: BinaryHeap<ActiveEntry>,
    backoff_heap: BinaryHeap<Reverse<(Duration, u64, Arc<str>)>>,
    unschedulable: HashSet<Arc<str>>,
    scheduling_cycle: u64,
    move_request_cycle: u64,
    seq: u64,
    stats: QueueStats,
}

impl<K: Clock> SchedulingQueue<K> {
    /// Empty queue.
    pub fn new(clock: K, backoff: BackoffPolicy) -> Self {
        Self {
            clock,
            backoff,
            pods: HashMap::new(),
            active: BinaryHeap::new(),
            backoff_heap: BinaryHeap::new(),
            unschedulable: HashSet::new(),
            scheduling_cycle: 0,
            move_request_cycle: 0,
            seq: 0,
            stats: QueueStats::default(),
        }
    }

    /// The injected clock.
    pub fn clock(&self) -> &K {
        &self.clock
    }

    /// Backoff policy.
    pub fn backoff_policy(&self) -> BackoffPolicy {
        self.backoff
    }

    /// Statistics.
    pub fn stats(&self) -> QueueStats {
        self.stats
    }

    /// Current location of `key`.
    pub fn location(&self, key: &str) -> Option<QueueLocation> {
        self.pods.get(key).map(|p| p.location)
    }

    /// Attempts made for `key`.
    pub fn attempts(&self, key: &str) -> Option<u32> {
        self.pods.get(key).map(|p| p.attempts)
    }

    /// Pods in `activeQ`.
    pub fn len_active(&self) -> usize {
        self.count(QueueLocation::Active)
    }

    /// Pods in `backoffQ`.
    pub fn len_backoff(&self) -> usize {
        self.count(QueueLocation::Backoff)
    }

    /// Pods in `unschedulableQ`.
    pub fn len_unschedulable(&self) -> usize {
        self.unschedulable.len()
    }

    /// All tracked pending pods (any location).
    pub fn len(&self) -> usize {
        self.pods.len()
    }

    /// `true` when no pending pods are tracked.
    pub fn is_empty(&self) -> bool {
        self.pods.is_empty()
    }

    fn count(&self, loc: QueueLocation) -> usize {
        self.pods.values().filter(|p| p.location == loc).count()
    }

    /// `true` when `activeQ` holds at least one live pod (prunes superseded
    /// heap entries; amortised `O(log n)`).
    pub fn has_active(&mut self) -> bool {
        while let Some(top) = self.active.peek() {
            let live = self
                .pods
                .get(&top.key)
                .is_some_and(|p| p.seq == top.seq && p.location == QueueLocation::Active);
            if live {
                return true;
            }
            self.active.pop();
        }
        self.maybe_shrink_empty();
        false
    }

    fn compact_active_if_sparse(&mut self) {
        if self.active.len() > HEAP_COMPACT_MIN_LEN
            && self.active.len() > self.pods.len().saturating_mul(HEAP_COMPACT_RATIO)
        {
            let pods = &self.pods;
            self.active.retain(|e| {
                pods.get(&e.key)
                    .is_some_and(|p| p.seq == e.seq && p.location == QueueLocation::Active)
            });
            if self.active.capacity() > SHRINK_CAPACITY_THRESHOLD
                && self.active.len() <= SHRINK_TARGET_CAPACITY
            {
                self.active.shrink_to(SHRINK_TARGET_CAPACITY);
            }
        }
    }

    fn compact_backoff_if_sparse(&mut self) {
        if self.backoff_heap.len() > HEAP_COMPACT_MIN_LEN
            && self.backoff_heap.len() > self.pods.len().saturating_mul(HEAP_COMPACT_RATIO)
        {
            let pods = &self.pods;
            self.backoff_heap.retain(|Reverse((_, seq, key))| {
                pods.get(key)
                    .is_some_and(|p| p.seq == *seq && p.location == QueueLocation::Backoff)
            });
            if self.backoff_heap.capacity() > SHRINK_CAPACITY_THRESHOLD
                && self.backoff_heap.len() <= SHRINK_TARGET_CAPACITY
            {
                self.backoff_heap.shrink_to(SHRINK_TARGET_CAPACITY);
            }
        }
    }

    fn maybe_shrink_empty(&mut self) {
        if self.pods.is_empty() {
            // Every remaining heap entry is stale once no pods are tracked.
            self.active.clear();
            self.backoff_heap.clear();
            self.unschedulable.clear();
            if self.pods.capacity() > SHRINK_CAPACITY_THRESHOLD {
                self.pods.shrink_to(SHRINK_TARGET_CAPACITY);
            }
        }
        if self.active.is_empty() && self.active.capacity() > SHRINK_CAPACITY_THRESHOLD {
            self.active.shrink_to(SHRINK_TARGET_CAPACITY);
        }
        if self.backoff_heap.is_empty() && self.backoff_heap.capacity() > SHRINK_CAPACITY_THRESHOLD
        {
            self.backoff_heap.shrink_to(SHRINK_TARGET_CAPACITY);
        }
        if self.unschedulable.is_empty()
            && self.unschedulable.capacity() > SHRINK_CAPACITY_THRESHOLD
        {
            self.unschedulable.shrink_to(SHRINK_TARGET_CAPACITY);
        }
    }

    fn next_seq(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }

    fn push_active(&mut self, key: &Arc<str>) {
        let seq = self.next_seq();
        let now = self.clock.now();
        if let Some(p) = self.pods.get_mut(key) {
            p.location = QueueLocation::Active;
            p.seq = seq;
            p.timestamp = now;
            self.unschedulable.remove(key);
            self.active.push(ActiveEntry {
                priority: p.priority,
                timestamp: now,
                seq,
                key: Arc::clone(key),
            });
            self.compact_active_if_sparse();
        }
    }

    fn push_backoff(&mut self, key: &Arc<str>) {
        let seq = self.next_seq();
        let now = self.clock.now();
        let policy = self.backoff;
        if let Some(p) = self.pods.get_mut(key) {
            p.location = QueueLocation::Backoff;
            p.seq = seq;
            p.timestamp = now;
            self.unschedulable.remove(key);
            let expiry = now + policy.duration(p.attempts.max(1));
            self.backoff_heap
                .push(Reverse((expiry, seq, Arc::clone(key))));
            self.compact_backoff_if_sparse();
        }
    }

    /// Backoff expiry of a pod last failed at `timestamp` (`getBackoffTime`).
    fn backoff_expiry(&self, p: &QueuedPod) -> Duration {
        p.timestamp + self.backoff.duration(p.attempts.max(1))
    }

    /// Moves `key` (out of `unschedulableQ`) to `backoffQ` while it is still
    /// backing off, otherwise to `activeQ`.
    fn requeue_after_event(&mut self, key: &Arc<str>) {
        let backing_off = self
            .pods
            .get(key)
            .is_some_and(|p| p.attempts > 0 && self.backoff_expiry(p) > self.clock.now());
        if backing_off {
            // Keep the original failure timestamp so the expiry is unchanged.
            let seq = self.next_seq();
            let policy = self.backoff;
            if let Some(p) = self.pods.get_mut(key) {
                p.location = QueueLocation::Backoff;
                p.seq = seq;
                self.unschedulable.remove(key);
                let expiry = p.timestamp + policy.duration(p.attempts.max(1));
                self.backoff_heap
                    .push(Reverse((expiry, seq, Arc::clone(key))));
                self.compact_backoff_if_sparse();
            }
        } else {
            self.push_active(key);
        }
    }

    /// Adds a new pending pod to `activeQ`, or applies an update to a known
    /// one (`Update`: a parked pod whose spec changed is retried).
    pub fn add_or_update(&mut self, key: &str, priority: i32) {
        let key: Arc<str> = match self.pods.get_key_value(key) {
            Some((k, _)) => Arc::clone(k),
            None => Arc::from(key),
        };
        self.upsert(key, priority);
    }

    /// [`Self::add_or_update`] with the caller's shared `key` (a new pod's
    /// entry reuses it instead of allocating its own copy).
    pub(crate) fn add_or_update_shared(&mut self, key: &Arc<str>, priority: i32) {
        self.upsert(Arc::clone(key), priority);
    }

    fn upsert(&mut self, key: Arc<str>, priority: i32) {
        match self.pods.entry(Arc::clone(&key)) {
            Entry::Vacant(v) => {
                v.insert(QueuedPod {
                    priority,
                    first_queued: self.clock.now(),
                    timestamp: Duration::ZERO,
                    attempts: 0,
                    location: QueueLocation::Active,
                    unschedulable_plugins: PluginSet::default(),
                    cycle: 0,
                    dirty: false,
                    seq: 0,
                });
                self.push_active(&key);
            }
            Entry::Occupied(mut o) => {
                let p = o.get_mut();
                let priority_changed = p.priority != priority;
                p.priority = priority;
                let location = p.location;
                if location == QueueLocation::InFlight {
                    p.dirty = true;
                }
                match location {
                    QueueLocation::Active if priority_changed => {
                        // Re-push with the new priority, keeping the timestamp.
                        let ts = p.timestamp;
                        let seq = self.next_seq();
                        if let Some(p) = self.pods.get_mut(&key) {
                            p.seq = seq;
                        }
                        self.active.push(ActiveEntry {
                            priority,
                            timestamp: ts,
                            seq,
                            key,
                        });
                        self.compact_active_if_sparse();
                    }
                    QueueLocation::Unschedulable => self.requeue_after_event(&key),
                    QueueLocation::Active
                    | QueueLocation::InFlight
                    | QueueLocation::Backoff
                    | QueueLocation::Binding => {}
                }
            }
        }
    }

    /// Forgets `key` entirely (deleted, bound, or no longer ours).
    pub fn delete(&mut self, key: &str) -> bool {
        self.unschedulable.remove(key);
        let removed = self.pods.remove(key).is_some();
        if removed {
            if self.pods.is_empty() {
                self.maybe_shrink_empty();
            } else {
                self.compact_active_if_sparse();
                self.compact_backoff_if_sparse();
                if self.unschedulable.is_empty()
                    && self.unschedulable.capacity() > SHRINK_CAPACITY_THRESHOLD
                {
                    self.unschedulable.shrink_to(SHRINK_TARGET_CAPACITY);
                }
            }
        }
        removed
    }

    /// Moves expired `backoffQ` pods to `activeQ`; returns how many moved.
    pub fn flush_backoff_completed(&mut self) -> usize {
        let now = self.clock.now();
        let mut moved = 0;
        while let Some(Reverse((expiry, seq, key))) = self.backoff_heap.peek() {
            if *expiry > now {
                break;
            }
            let (seq, key) = (*seq, Arc::clone(key));
            self.backoff_heap.pop();
            let live = self
                .pods
                .get(&key)
                .is_some_and(|p| p.seq == seq && p.location == QueueLocation::Backoff);
            if live {
                self.push_active(&key);
                moved += 1;
            }
        }
        if self.backoff_heap.is_empty() {
            self.maybe_shrink_empty();
        }
        self.stats.backoff_completed += moved as u64;
        moved
    }

    /// Earliest live `backoffQ` expiry (`None` when `backoffQ` is empty: no
    /// timer needs to be armed).
    pub fn next_backoff_expiry(&mut self) -> Option<Duration> {
        while let Some(Reverse((expiry, seq, key))) = self.backoff_heap.peek() {
            let live = self
                .pods
                .get(key)
                .is_some_and(|p| p.seq == *seq && p.location == QueueLocation::Backoff);
            if live {
                return Some(*expiry);
            }
            self.backoff_heap.pop();
        }
        self.maybe_shrink_empty();
        None
    }

    /// Pops the highest-priority (then oldest) `activeQ` pod and starts a
    /// scheduling cycle for it.
    pub fn pop(&mut self) -> Option<PoppedPod> {
        while let Some(entry) = self.active.pop() {
            let Some(p) = self.pods.get_mut(&entry.key) else {
                continue;
            };
            if p.seq != entry.seq || p.location != QueueLocation::Active {
                continue;
            }
            self.scheduling_cycle += 1;
            p.location = QueueLocation::InFlight;
            // Backoff / unschedulable paths set their own failure timestamp.
            p.timestamp = self.clock.now();
            p.attempts = p.attempts.saturating_add(1);
            p.cycle = self.scheduling_cycle;
            p.dirty = false;
            let attempts = p.attempts;
            if self.active.is_empty() {
                self.maybe_shrink_empty();
            }
            return Some(PoppedPod {
                key: entry.key,
                attempts,
            });
        }
        self.maybe_shrink_empty();
        None
    }

    /// The cycle for `key` found no feasible node: park it in
    /// `unschedulableQ` keyed by its failing plugins — unless a relevant
    /// event arrived while it was in flight (`moveRequestCycle`) or it was
    /// updated, in which case it goes straight to `backoffQ`.
    pub fn done_unschedulable(&mut self, key: &str, plugins: PluginSet) {
        let Some((k, p)) = self.pods.get_key_value(key) else {
            return;
        };
        let key = Arc::clone(k);
        let retry = p.dirty || self.move_request_cycle >= p.cycle;
        if retry {
            self.push_backoff(&key);
            return;
        }
        let now = self.clock.now();
        if let Some(p) = self.pods.get_mut(&key) {
            p.location = QueueLocation::Unschedulable;
            p.unschedulable_plugins = plugins;
            p.timestamp = now;
        }
        self.unschedulable.insert(key);
    }

    /// The cycle for `key` did not run: the pod waits for something that is
    /// not a scheduling failure (e.g. DRA start-up fencing). It is parked in
    /// `unschedulableQ` under `plugins` like [`Self::done_unschedulable`],
    /// but the attempt is not counted — the event that ends the wait
    /// re-activates it without a backoff penalty — and a relevant event
    /// that arrived while it was in flight puts it straight back into
    /// `activeQ`.
    pub fn done_waiting(&mut self, key: &str, plugins: PluginSet) {
        let Some((k, p)) = self.pods.get_key_value(key) else {
            return;
        };
        let key = Arc::clone(k);
        let retry = p.dirty || self.move_request_cycle >= p.cycle;
        let now = self.clock.now();
        if let Some(p) = self.pods.get_mut(&key) {
            p.attempts = p.attempts.saturating_sub(1);
            if !retry {
                p.location = QueueLocation::Unschedulable;
                p.unschedulable_plugins = plugins;
                p.timestamp = now;
            }
        }
        if retry {
            self.push_active(&key);
        } else {
            self.unschedulable.insert(key);
        }
    }

    /// The pod was assumed and its async bind started.
    pub fn binding(&mut self, key: &str) {
        if let Some(p) = self.pods.get_mut(key) {
            p.location = QueueLocation::Binding;
        }
    }

    /// Time from the first enqueue and from the most recent pop, sampled
    /// together just before a binding is committed or rolled back.
    pub(crate) fn binding_times(&self, key: &str) -> Option<(u32, Duration, Duration)> {
        let pod = self
            .pods
            .get(key)
            .filter(|p| p.location == QueueLocation::Binding)?;
        let now = self.clock.now();
        Some((
            pod.attempts,
            now.saturating_sub(pod.first_queued),
            now.saturating_sub(pod.timestamp),
        ))
    }

    /// Error or bind failure: retry with exponential backoff.
    pub fn requeue_backoff(&mut self, key: &str) -> bool {
        let Some((k, _)) = self.pods.get_key_value(key) else {
            return false;
        };
        let key = Arc::clone(k);
        self.push_backoff(&key);
        true
    }

    /// `MoveAllToActiveOrBackoffQueue(event)`: every unschedulable pod whose
    /// failing plugins registered interest in `event` is moved. Also bumps
    /// `moveRequestCycle` so in-flight pods that fail retry promptly.
    /// Returns the number of pods moved.
    pub fn on_event(&mut self, event: ClusterEvent) -> usize {
        if event.is_empty() {
            return 0;
        }
        self.move_request_cycle = self.scheduling_cycle;
        let matching: Vec<Arc<str>> = self
            .unschedulable
            .iter()
            .filter(|k| {
                self.pods
                    .get(*k)
                    .is_some_and(|p| interest_of(p.unschedulable_plugins).intersects(event))
            })
            .cloned()
            .collect();
        for key in &matching {
            self.requeue_after_event(key);
        }
        if self.unschedulable.is_empty() {
            self.maybe_shrink_empty();
        }
        self.stats.moved_by_events += matching.len() as u64;
        matching.len()
    }

    /// Upstream `Activate`: moves `key` from `unschedulableQ` / `backoffQ`
    /// straight to `activeQ` (e.g. a lower-priority pod whose nomination a
    /// preemption cleared). In-flight / binding / active pods are untouched
    /// (an in-flight pod is marked dirty so it retries promptly). Returns
    /// `true` when it moved.
    pub fn activate(&mut self, key: &str) -> bool {
        let Some((k, p)) = self.pods.get_key_value(key) else {
            return false;
        };
        let key = Arc::clone(k);
        match p.location {
            QueueLocation::Unschedulable | QueueLocation::Backoff => {
                self.push_active(&key);
                true
            }
            QueueLocation::InFlight => {
                if let Some(p) = self.pods.get_mut(&key) {
                    p.dirty = true;
                }
                false
            }
            QueueLocation::Active | QueueLocation::Binding => false,
        }
    }

    /// Explicit `flushUnschedulablePodsLeftover` equivalent: moves every
    /// unschedulable pod regardless of plugins.
    pub fn flush_unschedulable(&mut self) -> usize {
        self.on_event(ClusterEvent::ALL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_latency_counts_time_in_queue_and_backoff_once() {
        let clock = FakeClock::new();
        let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
        clock.advance(Duration::from_secs(7));
        q.add_or_update("pod", 0);
        clock.advance(Duration::from_secs(2));
        assert!(q.pop().is_some());
        q.binding("pod");
        clock.advance(Duration::from_millis(50));
        assert_eq!(
            q.binding_times("pod"),
            Some((1, Duration::from_millis(2050), Duration::from_millis(50)))
        );
        assert!(q.requeue_backoff("pod"));
        assert_eq!(q.binding_times("pod"), None);
        clock.advance(Duration::from_secs(1));
        assert_eq!(q.flush_backoff_completed(), 1);
        q.add_or_update("pod", 10);
        assert!(q.pop().is_some());
        q.binding("pod");
        clock.advance(Duration::from_millis(75));
        assert_eq!(
            q.binding_times("pod"),
            Some((2, Duration::from_millis(3125), Duration::from_millis(75)))
        );
        assert!(q.delete("pod"));
        q.add_or_update("pod", 0);
        assert!(q.pop().is_some());
        q.binding("pod");
        assert_eq!(
            q.binding_times("pod"),
            Some((1, Duration::ZERO, Duration::ZERO))
        );
    }

    #[test]
    fn sparse_active_and_backoff_heaps_compact_stale_entries() {
        let clock = FakeClock::new();
        let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
        q.add_or_update("ns/p1", 1);
        q.add_or_update("ns/p2", 2);

        // Repeatedly changing priority supersedes active heap entries.
        for i in 3..500 {
            q.add_or_update("ns/p1", i);
        }
        assert!(
            q.active.len() <= HEAP_COMPACT_MIN_LEN,
            "active heap should compact stale entries (len={})",
            q.active.len()
        );
        assert_eq!(q.pop().map(|p| p.key.to_string()), Some("ns/p1".to_owned()));
        assert_eq!(q.pop().map(|p| p.key.to_string()), Some("ns/p2".to_owned()));

        // Repeatedly pushing backoff entries supersedes backoff_heap entries.
        for _ in 0..500 {
            assert!(q.requeue_backoff("ns/p1"));
        }
        assert!(
            q.backoff_heap.len() <= HEAP_COMPACT_MIN_LEN,
            "backoff heap should compact stale entries (len={})",
            q.backoff_heap.len()
        );
        assert_eq!(q.len_backoff(), 1);
        clock.advance(Duration::from_secs(10));
        assert_eq!(q.flush_backoff_completed(), 1);
        assert_eq!(q.pop().map(|p| p.key.to_string()), Some("ns/p1".to_owned()));
    }

    #[test]
    fn empty_queue_shrinks_after_burst() {
        let clock = FakeClock::new();
        let mut q = SchedulingQueue::new(Arc::clone(&clock), BackoffPolicy::default());
        for i in 0..600 {
            q.add_or_update(&format!("ns/a-{i}"), i);
        }
        for _ in 0..300 {
            let popped = q.pop().expect("popped");
            q.done_unschedulable(&popped.key, PluginSet::default());
        }
        for _ in 0..300 {
            let popped = q.pop().expect("popped");
            q.requeue_backoff(&popped.key);
        }
        assert!(q.pods.capacity() > SHRINK_CAPACITY_THRESHOLD);
        assert!(q.unschedulable.capacity() > SHRINK_CAPACITY_THRESHOLD);
        assert!(q.backoff_heap.capacity() > SHRINK_CAPACITY_THRESHOLD);

        for i in 0..600 {
            assert!(q.delete(&format!("ns/a-{i}")));
        }
        assert!(q.is_empty());
        assert!(q.active.capacity() <= SHRINK_CAPACITY_THRESHOLD);
        assert!(q.backoff_heap.capacity() <= SHRINK_CAPACITY_THRESHOLD);
        assert!(q.unschedulable.capacity() <= SHRINK_CAPACITY_THRESHOLD);
        assert!(q.pods.capacity() <= SHRINK_CAPACITY_THRESHOLD);
    }
}
