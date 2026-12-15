//! Bounded event fan-out hub, backpressure policies, and zero-copy event types.
//!
//! Strictly uses bounded [`tokio::sync::mpsc::channel`] queues (never unbounded
//! channels) plus optional inline synchronous handlers (Track 06 §2.1) so slow
//! consumers cannot OOM or stall the shared reflector hub.

use core::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use tokio::sync::mpsc;
use tokio::sync::mpsc::error::{TryRecvError, TrySendError};

use crate::clock::ShutdownSignal;
use crate::error::InformerError;

/// Opaque identifier for a registered event handler or subscription.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct HandlerId(u64);

const _: () = assert!(core::mem::size_of::<HandlerId>() == 8);

impl HandlerId {
    /// Raw numeric identifier.
    #[inline]
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// Zero-copy event emitted by a [`crate::SharedIndexInformer`] to subscribers.
///
/// Every variant carries `Arc<T>` sharing the exact same allocation stored in
/// the cache (`Arc::ptr_eq` holds across [`crate::Lister`] and all handlers).
#[derive(Debug)]
pub enum InformerEvent<T> {
    /// Object was added to the cache (initial list, watch `ADDED`, or relist addition).
    Added(Arc<T>),
    /// Object was replaced in the cache (watch `MODIFIED` or relist RV change).
    Modified {
        /// Previous immutable snapshot.
        old: Arc<T>,
        /// New immutable snapshot.
        new: Arc<T>,
    },
    /// Object was removed from the cache (watch `DELETED` or relist disappearance).
    Deleted(Arc<T>),
    /// Periodic local cache resync (re-delivered from snapshot without API calls).
    Resync(Arc<T>),
}

const _: () = assert!(core::mem::size_of::<InformerEvent<()>>() <= 24);

impl<T> Clone for InformerEvent<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Added(obj) => Self::Added(Arc::clone(obj)),
            Self::Modified { old, new } => Self::Modified {
                old: Arc::clone(old),
                new: Arc::clone(new),
            },
            Self::Deleted(obj) => Self::Deleted(Arc::clone(obj)),
            Self::Resync(obj) => Self::Resync(Arc::clone(obj)),
        }
    }
}

impl<T> InformerEvent<T> {
    /// Primary object carried by this event (`new` for [`Self::Modified`]).
    #[inline]
    #[must_use]
    pub fn object(&self) -> &Arc<T> {
        match self {
            Self::Added(obj)
            | Self::Modified { new: obj, .. }
            | Self::Deleted(obj)
            | Self::Resync(obj) => obj,
        }
    }

    /// Previous object snapshot for [`Self::Modified`], or `None` for other variants.
    #[inline]
    #[must_use]
    pub fn old_object(&self) -> Option<&Arc<T>> {
        match self {
            Self::Modified { old, .. } => Some(old),
            Self::Added(_) | Self::Deleted(_) | Self::Resync(_) => None,
        }
    }

    /// `true` if this event is [`Self::Resync`].
    #[inline]
    #[must_use]
    pub const fn is_resync(&self) -> bool {
        matches!(self, Self::Resync(_))
    }
}

/// Backpressure policy applied when a subscriber's bounded queue is full.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash)]
#[repr(u8)]
pub enum OverflowPolicy {
    /// Drop the event for this lagging subscriber, increment its dropped counter,
    /// and set `needs_resync = true` so the shared reflector and other healthy
    /// subscribers never stall.
    #[default]
    DropAndFlagResync,
    /// Apply async backpressure by awaiting channel capacity (cancellable on
    /// informer shutdown). Useful when lossless delivery is required.
    Wait,
}

const _: () = assert!(core::mem::size_of::<OverflowPolicy>() == 1);

/// Maximum bounded queue capacity permitted for a single [`EventSubscription`].
///
/// Well below Tokio's internal `Semaphore::MAX_PERMITS` so invalidly large
/// capacities fail cleanly with [`InformerErrorKind::InvalidConfig`](crate::InformerErrorKind::InvalidConfig)
/// instead of panicking or exhausting memory.
pub const MAX_SUBSCRIPTION_CAPACITY: usize = 1 << 20;

/// Configuration for a bounded [`EventSubscription`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SubscriptionConfig {
    /// Bounded queue capacity (`>= 1`).
    pub capacity: usize,
    /// Behavior when the bounded queue is full.
    pub overflow_policy: OverflowPolicy,
    /// When `true`, immediately seeds current cached objects as `Added(Arc<T>)`
    /// upon subscription (best-effort `try_send`; flags `needs_resync` if the
    /// snapshot exceeds `capacity`).
    pub seed_initial_snapshot: bool,
}

const _: () = assert!(core::mem::size_of::<SubscriptionConfig>() <= 16);

impl Default for SubscriptionConfig {
    fn default() -> Self {
        Self {
            capacity: 1024,
            overflow_policy: OverflowPolicy::DropAndFlagResync,
            seed_initial_snapshot: false,
        }
    }
}

impl SubscriptionConfig {
    /// Creates a subscription configuration with bounded `capacity`.
    #[must_use]
    pub const fn new(capacity: usize) -> Self {
        Self {
            capacity,
            overflow_policy: OverflowPolicy::DropAndFlagResync,
            seed_initial_snapshot: false,
        }
    }

    /// Sets the [`OverflowPolicy`].
    #[must_use]
    pub const fn with_overflow_policy(mut self, policy: OverflowPolicy) -> Self {
        self.overflow_policy = policy;
        self
    }

    /// Enables or disables seeding existing snapshot items as `Added` on subscribe.
    #[must_use]
    pub const fn with_initial_snapshot(mut self, seed: bool) -> Self {
        self.seed_initial_snapshot = seed;
        self
    }

    /// Validates configuration invariants (`1 <= capacity <= MAX_SUBSCRIPTION_CAPACITY`).
    pub fn validate(&self) -> Result<(), InformerError> {
        if self.capacity == 0 {
            return Err(InformerError::invalid_config(
                "subscription channel capacity must be >= 1",
            ));
        }
        if self.capacity > MAX_SUBSCRIPTION_CAPACITY {
            return Err(InformerError::invalid_config(format!(
                "subscription channel capacity {} exceeds maximum {MAX_SUBSCRIPTION_CAPACITY}",
                self.capacity
            )));
        }
        Ok(())
    }
}

/// Shared lag/backpressure counters visible to both reflector and subscriber.
#[derive(Debug, Default)]
pub(crate) struct SubscriberLag {
    dropped: AtomicU64,
    needs_resync: AtomicBool,
}

impl SubscriberLag {
    #[inline]
    pub(crate) fn record_drop(&self) {
        self.record_drops(1);
    }

    #[inline]
    pub(crate) fn record_drops(&self, count: u64) {
        if count > 0 {
            self.dropped.fetch_add(count, Ordering::Relaxed);
            self.needs_resync.store(true, Ordering::Release);
        }
    }

    #[inline]
    pub(crate) fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    #[inline]
    pub(crate) fn needs_resync(&self) -> bool {
        self.needs_resync.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn clear_resync(&self) -> bool {
        self.needs_resync.swap(false, Ordering::AcqRel)
    }
}

struct ChannelEntry<T> {
    id: HandlerId,
    tx: mpsc::Sender<InformerEvent<T>>,
    policy: OverflowPolicy,
    lag: Arc<SubscriberLag>,
}

impl<T> Clone for ChannelEntry<T> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            tx: self.tx.clone(),
            policy: self.policy,
            lag: Arc::clone(&self.lag),
        }
    }
}

type SyncCallback<T> = Arc<dyn Fn(&InformerEvent<T>) + Send + Sync>;

struct SyncEntry<T> {
    id: HandlerId,
    cb: SyncCallback<T>,
}

struct HubInner<T> {
    next_id: u64,
    channels: Vec<ChannelEntry<T>>,
    sync_handlers: Vec<SyncEntry<T>>,
    cached_targets: Arc<DispatchTargets<T>>,
}

impl<T> HubInner<T> {
    fn new(empty: &Arc<DispatchTargets<T>>) -> Self {
        Self {
            next_id: 1,
            channels: Vec::new(),
            sync_handlers: Vec::new(),
            cached_targets: Arc::clone(empty),
        }
    }

    /// Rebuilds the cached immutable dispatch target snapshot and returns the
    /// previous snapshot so callers can drop it outside `hub.inner`.
    fn rebuild_targets(&mut self, empty: &Arc<DispatchTargets<T>>) -> Arc<DispatchTargets<T>> {
        let next = if self.sync_handlers.is_empty() && self.channels.is_empty() {
            Arc::clone(empty)
        } else {
            Arc::new(DispatchTargets {
                sync_cbs: self
                    .sync_handlers
                    .iter()
                    .map(|e| Arc::clone(&e.cb))
                    .collect(),
                channels: self.channels.clone(),
            })
        };
        core::mem::replace(&mut self.cached_targets, next)
    }
}

/// Point-in-time snapshot of subscribers captured atomically with a cache
/// mutation so dispatch runs outside all locks without missing or duplicating
/// events for concurrent seeded subscribers.
pub(crate) struct DispatchTargets<T> {
    sync_cbs: Vec<SyncCallback<T>>,
    channels: Vec<ChannelEntry<T>>,
}

impl<T> DispatchTargets<T> {
    #[inline]
    pub(crate) fn empty() -> Self {
        Self {
            sync_cbs: Vec::new(),
            channels: Vec::new(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        self.sync_cbs.is_empty() && self.channels.is_empty()
    }
}

/// Pre-allocated bounded channel pair + lag state validated outside locks.
pub(crate) struct PreparedChannel<T> {
    pub(crate) tx: mpsc::Sender<InformerEvent<T>>,
    pub(crate) rx: mpsc::Receiver<InformerEvent<T>>,
    pub(crate) lag: Arc<SubscriberLag>,
}

/// Internal fan-out hub shared between reflector writer and subscribers.
pub(crate) struct EventHub<T> {
    inner: Mutex<HubInner<T>>,
    empty_targets: Arc<DispatchTargets<T>>,
}

impl<T> Default for EventHub<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> EventHub<T> {
    pub(crate) fn new() -> Self {
        let empty_targets = Arc::new(DispatchTargets::empty());
        Self {
            inner: Mutex::new(HubInner::new(&empty_targets)),
            empty_targets,
        }
    }

    #[inline]
    pub(crate) fn empty_targets(&self) -> Arc<DispatchTargets<T>> {
        Arc::clone(&self.empty_targets)
    }

    /// Validates `config` and allocates channel + lag state outside any hub or
    /// store locks.
    pub(crate) fn prepare_channel(
        config: SubscriptionConfig,
    ) -> Result<PreparedChannel<T>, InformerError> {
        config.validate()?;
        let (tx, rx) = mpsc::channel(config.capacity);
        let lag = Arc::new(SubscriberLag::default());
        Ok(PreparedChannel { tx, rx, lag })
    }

    /// Registers an already-prepared (and optionally seeded) channel into the
    /// hub. Callers that require atomic snapshot-and-subscribe ordering call
    /// this while holding the store's writer mutex (lock order: `store.writer`
    /// -> `hub.inner`).
    pub(crate) fn register_prepared(
        self: &Arc<Self>,
        policy: OverflowPolicy,
        prepared: PreparedChannel<T>,
    ) -> EventSubscription<T> {
        let PreparedChannel { tx, rx, lag } = prepared;
        let (id, prev_targets) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let id = HandlerId(guard.next_id);
            guard.next_id = guard.next_id.saturating_add(1);
            guard.channels.push(ChannelEntry {
                id,
                tx,
                policy,
                lag: Arc::clone(&lag),
            });
            let prev = guard.rebuild_targets(&self.empty_targets);
            (id, prev)
        };
        drop(prev_targets);

        EventSubscription {
            id,
            rx,
            lag,
            hub: Arc::downgrade(self),
        }
    }

    pub(crate) fn subscribe_unseeded(
        self: &Arc<Self>,
        config: SubscriptionConfig,
    ) -> Result<EventSubscription<T>, InformerError> {
        let prepared = Self::prepare_channel(config)?;
        Ok(self.register_prepared(config.overflow_policy, prepared))
    }

    pub(crate) fn add_sync_handler(
        self: &Arc<Self>,
        callback: SyncCallback<T>,
    ) -> SyncHandlerGuard<T> {
        let (id, prev_targets) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let id = HandlerId(guard.next_id);
            guard.next_id = guard.next_id.saturating_add(1);
            guard.sync_handlers.push(SyncEntry { id, cb: callback });
            let prev = guard.rebuild_targets(&self.empty_targets);
            (id, prev)
        };
        drop(prev_targets);
        SyncHandlerGuard {
            id,
            hub: Arc::downgrade(self),
        }
    }

    pub(crate) fn remove_channel(&self, id: HandlerId) {
        let (removed, prev_targets) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let removed = guard
                .channels
                .iter()
                .position(|entry| entry.id == id)
                .map(|idx| guard.channels.remove(idx));
            let prev = removed
                .as_ref()
                .map(|_| guard.rebuild_targets(&self.empty_targets));
            (removed, prev)
        };
        // Drop outside mutex so any destructor re-entering the hub cannot deadlock.
        drop(prev_targets);
        drop(removed);
    }

    pub(crate) fn remove_sync_handler(&self, id: HandlerId) {
        let (removed, prev_targets) = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let removed = guard
                .sync_handlers
                .iter()
                .position(|entry| entry.id == id)
                .map(|idx| guard.sync_handlers.remove(idx));
            let prev = removed
                .as_ref()
                .map(|_| guard.rebuild_targets(&self.empty_targets));
            (removed, prev)
        };
        // Drop callback closure outside mutex so a destructor dropping another
        // SyncHandlerGuard or EventSubscription can never self-deadlock.
        drop(prev_targets);
        drop(removed);
    }

    pub(crate) fn subscriber_count(&self) -> usize {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.channels.len() + guard.sync_handlers.len()
    }

    /// Captures the current set of inline callbacks and bounded channel
    /// subscribers under `hub.inner` as a single `Arc::clone` with zero
    /// heap allocations.
    pub(crate) fn snapshot_targets(&self) -> Arc<DispatchTargets<T>> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        Arc::clone(&guard.cached_targets)
    }

    /// Fast-path synchronous delivery of one committed event: executes all
    /// inline sync callbacks and non-blocking `try_send`s with zero async
    /// boxing. Returns `Some(PendingSingleDispatch)` only when an
    /// [`OverflowPolicy::Wait`] channel is currently full so the caller can
    /// await backpressure without losing cancellation or unwind safety.
    ///
    /// Preserves the biased shutdown precedence of [`deliver_to_channel`]:
    /// if `shutdown` is already triggered (for example, by an inline sync
    /// callback), any subsequent [`OverflowPolicy::Wait`] channel is cancelled
    /// instead of delivered and all surviving undelivered channels are marked
    /// `needs_resync`.
    pub(crate) fn try_dispatch_to(
        self: &Arc<Self>,
        targets: Arc<DispatchTargets<T>>,
        event: InformerEvent<T>,
        shutdown: &ShutdownSignal,
    ) -> Option<PendingSingleDispatch<T>> {
        if targets.is_empty() {
            return None;
        }
        let mut pending = PendingDeliveryGuard::new(targets, 1);
        for cb in &pending.targets.sync_cbs {
            cb(&event);
        }

        let mut event = Some(event);
        let channel_count = pending.targets.channels.len();
        for ch_idx in 0..channel_count {
            pending.channel_idx = ch_idx;
            let Some(ch) = pending.targets.channels.get(ch_idx) else {
                break;
            };
            let ch_id = ch.id;
            if ch.policy == OverflowPolicy::Wait && shutdown.is_triggered() {
                if !pending.closed_ids.is_empty() {
                    self.prune_closed_channels(&pending.closed_ids);
                }
                // Drop `pending` incomplete so this channel and all remaining
                // channels record the missed committed event.
                return None;
            }
            let next = if ch_idx.saturating_add(1) == channel_count {
                event.take()
            } else {
                event.clone()
            };
            let Some(next) = next else {
                break;
            };
            match ch.tx.try_send(next) {
                Ok(()) => {
                    pending.channel_idx = ch_idx.saturating_add(1);
                }
                Err(TrySendError::Closed(_)) => {
                    pending.closed_ids.push(ch_id);
                    pending.channel_idx = ch_idx.saturating_add(1);
                }
                Err(TrySendError::Full(returned)) => match ch.policy {
                    OverflowPolicy::DropAndFlagResync => {
                        ch.lag.record_drop();
                        pending.channel_idx = ch_idx.saturating_add(1);
                    }
                    OverflowPolicy::Wait => {
                        return Some(PendingSingleDispatch {
                            hub: Arc::clone(self),
                            pending,
                            blocked_event: Some(returned),
                            remaining_event: event,
                        });
                    }
                },
            }
        }

        pending.event_idx = 1;
        let closed_ids = pending.finish();
        if !closed_ids.is_empty() {
            self.prune_closed_channels(&closed_ids);
        }
        None
    }

    /// Dispatches a batch of events in order to pre-captured `targets` without
    /// holding any lock during user callbacks or `.await`.
    ///
    /// Cancellation-safe: if this future is aborted/dropped or interrupted by
    /// `shutdown` mid-batch, every surviving open subscriber is flagged with
    /// `needs_resync = true` and the exact count of committed events it missed.
    pub(crate) async fn dispatch_batch_to(
        &self,
        targets: Arc<DispatchTargets<T>>,
        events: Vec<InformerEvent<T>>,
        shutdown: &mut ShutdownSignal,
    ) {
        if events.is_empty() || targets.is_empty() {
            return;
        }

        let total_events = events.len();
        let mut pending = PendingDeliveryGuard::new(targets, total_events);
        let channel_count = pending.targets.channels.len();

        for (ev_idx, event) in events.into_iter().enumerate() {
            pending.event_idx = ev_idx;
            pending.channel_idx = 0;
            if shutdown.is_triggered() {
                if !pending.closed_ids.is_empty() {
                    self.prune_closed_channels(&pending.closed_ids);
                }
                return;
            }
            for cb in &pending.targets.sync_cbs {
                cb(&event);
            }
            // The final open channel consumes the event by move instead of
            // cloning it; a relist/resync batch is delivered once per event.
            let mut event = Some(event);
            for ch_idx in 0..channel_count {
                pending.channel_idx = ch_idx;
                let Some(ch) = pending.targets.channels.get(ch_idx) else {
                    break;
                };
                let ch_id = ch.id;
                if pending.closed_ids.contains(&ch_id) {
                    pending.channel_idx = ch_idx.saturating_add(1);
                    continue;
                }
                let next = if ch_idx.saturating_add(1) == channel_count {
                    event.take()
                } else {
                    event.clone()
                };
                let Some(next) = next else {
                    break;
                };
                match deliver_to_channel(ch, next, shutdown).await {
                    DeliveryOutcome::Delivered => {
                        pending.channel_idx = ch_idx.saturating_add(1);
                    }
                    DeliveryOutcome::Closed => {
                        pending.closed_ids.push(ch_id);
                        pending.channel_idx = ch_idx.saturating_add(1);
                    }
                    DeliveryOutcome::ShutdownCancelled => {
                        if !pending.closed_ids.is_empty() {
                            self.prune_closed_channels(&pending.closed_ids);
                        }
                        return;
                    }
                }
            }
        }

        pending.event_idx = total_events;
        let closed_ids = pending.finish();
        if !closed_ids.is_empty() {
            self.prune_closed_channels(&closed_ids);
        }
    }

    fn prune_closed_channels(&self, closed_ids: &[HandlerId]) {
        let mut removed = Vec::new();
        let prev_targets = {
            let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
            let mut idx = 0;
            while idx < guard.channels.len() {
                let is_closed = guard
                    .channels
                    .get(idx)
                    .is_some_and(|e| closed_ids.contains(&e.id));
                if is_closed {
                    removed.push(guard.channels.remove(idx));
                } else {
                    idx += 1;
                }
            }
            if removed.is_empty() {
                None
            } else {
                Some(guard.rebuild_targets(&self.empty_targets))
            }
        };
        drop(prev_targets);
        drop(removed);
    }
}

/// Deferred backpressure state returned by [`EventHub::try_dispatch_to`] when
/// an [`OverflowPolicy::Wait`] channel is full.
pub(crate) struct PendingSingleDispatch<T> {
    hub: Arc<EventHub<T>>,
    pending: PendingDeliveryGuard<T>,
    blocked_event: Option<InformerEvent<T>>,
    remaining_event: Option<InformerEvent<T>>,
}

impl<T> PendingSingleDispatch<T> {
    pub(crate) async fn finish(mut self, shutdown: &mut ShutdownSignal) {
        let start = self.pending.channel_idx;
        let total = self.pending.targets.channels.len();
        for ch_idx in start..total {
            self.pending.channel_idx = ch_idx;
            let Some(ch) = self.pending.targets.channels.get(ch_idx) else {
                break;
            };
            let ch_id = ch.id;
            let next = if ch_idx == start {
                self.blocked_event.take()
            } else if ch_idx.saturating_add(1) == total {
                self.remaining_event.take()
            } else {
                self.remaining_event.clone()
            };
            let Some(next) = next else {
                break;
            };
            match deliver_to_channel(ch, next, shutdown).await {
                DeliveryOutcome::Delivered => {
                    self.pending.channel_idx = ch_idx.saturating_add(1);
                }
                DeliveryOutcome::Closed => {
                    self.pending.closed_ids.push(ch_id);
                    self.pending.channel_idx = ch_idx.saturating_add(1);
                }
                DeliveryOutcome::ShutdownCancelled => {
                    if !self.pending.closed_ids.is_empty() {
                        self.hub.prune_closed_channels(&self.pending.closed_ids);
                    }
                    return;
                }
            }
        }
        self.pending.event_idx = 1;
        let closed_ids = self.pending.finish();
        if !closed_ids.is_empty() {
            self.hub.prune_closed_channels(&closed_ids);
        }
    }
}

/// RAII cancellation-safety guard tracking undelivered channel targets for
/// already-committed store events.
///
/// If dropped before [`Self::finish`] (due to task abort, future drop, or
/// shutdown cancellation mid-delivery), every surviving open channel target
/// that missed one or more committed events has its drop count incremented and
/// `needs_resync` set to `true`.
struct PendingDeliveryGuard<T> {
    targets: Arc<DispatchTargets<T>>,
    closed_ids: Vec<HandlerId>,
    total_events: usize,
    event_idx: usize,
    channel_idx: usize,
    completed: bool,
}

impl<T> PendingDeliveryGuard<T> {
    fn new(targets: Arc<DispatchTargets<T>>, total_events: usize) -> Self {
        Self {
            targets,
            closed_ids: Vec::new(),
            total_events,
            event_idx: 0,
            channel_idx: 0,
            completed: false,
        }
    }

    fn finish(mut self) -> Vec<HandlerId> {
        self.completed = true;
        core::mem::take(&mut self.closed_ids)
    }
}

impl<T> Drop for PendingDeliveryGuard<T> {
    fn drop(&mut self) {
        if self.completed || self.event_idx >= self.total_events {
            return;
        }
        let remaining_after_current = self
            .total_events
            .saturating_sub(self.event_idx.saturating_add(1));
        for (idx, ch) in self.targets.channels.iter().enumerate() {
            if self.closed_ids.contains(&ch.id) || ch.tx.is_closed() {
                continue;
            }
            let missed = if idx >= self.channel_idx {
                remaining_after_current.saturating_add(1)
            } else {
                remaining_after_current
            };
            if missed > 0 {
                ch.lag
                    .record_drops(u64::try_from(missed).unwrap_or(u64::MAX));
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum DeliveryOutcome {
    Delivered,
    Closed,
    ShutdownCancelled,
}

/// Delivers `event` to one bounded channel entry.
async fn deliver_to_channel<T>(
    ch: &ChannelEntry<T>,
    event: InformerEvent<T>,
    shutdown: &mut ShutdownSignal,
) -> DeliveryOutcome {
    match ch.policy {
        OverflowPolicy::DropAndFlagResync => match ch.tx.try_send(event) {
            Ok(()) => DeliveryOutcome::Delivered,
            Err(TrySendError::Full(_)) => {
                ch.lag.record_drop();
                DeliveryOutcome::Delivered
            }
            Err(TrySendError::Closed(_)) => DeliveryOutcome::Closed,
        },
        OverflowPolicy::Wait => {
            tokio::select! {
                biased;
                () = shutdown.cancelled() => DeliveryOutcome::ShutdownCancelled,
                res = ch.tx.send(event) => {
                    if res.is_ok() {
                        DeliveryOutcome::Delivered
                    } else {
                        DeliveryOutcome::Closed
                    }
                }
            }
        }
    }
}

/// Bounded receiver handle returned by [`crate::SharedIndexInformer::add_event_handler`]
/// and [`crate::SharedIndexInformer::subscribe`].
///
/// Automatically unregisters from the informer hub when dropped.
pub struct EventSubscription<T> {
    id: HandlerId,
    rx: mpsc::Receiver<InformerEvent<T>>,
    lag: Arc<SubscriberLag>,
    hub: Weak<EventHub<T>>,
}

impl<T> fmt::Debug for EventSubscription<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventSubscription")
            .field("id", &self.id)
            .field("dropped_events", &self.dropped_events())
            .field("needs_resync", &self.needs_resync())
            .finish_non_exhaustive()
    }
}

impl<T> EventSubscription<T> {
    /// Unique handler identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> HandlerId {
        self.id
    }

    /// Awaits the next [`InformerEvent`], returning `None` if closed.
    pub async fn recv(&mut self) -> Option<InformerEvent<T>> {
        self.rx.recv().await
    }

    /// Non-blocking receive from the bounded queue.
    pub fn try_recv(&mut self) -> Result<InformerEvent<T>, TryRecvError> {
        self.rx.try_recv()
    }

    /// Total events dropped due to bounded-queue overflow under
    /// [`OverflowPolicy::DropAndFlagResync`] or cancelled/aborted delivery under
    /// [`OverflowPolicy::Wait`].
    #[inline]
    #[must_use]
    pub fn dropped_events(&self) -> u64 {
        self.lag.dropped()
    }

    /// `true` if one or more events were dropped since the last
    /// [`Self::clear_resync_flag`], signalling the consumer to reconcile from
    /// [`crate::Lister`].
    #[inline]
    #[must_use]
    pub fn needs_resync(&self) -> bool {
        self.lag.needs_resync()
    }

    /// Clears the `needs_resync` flag and returns its previous value.
    #[inline]
    pub fn clear_resync_flag(&self) -> bool {
        self.lag.clear_resync()
    }

    /// Explicitly unsubscribes and drops this subscription handle.
    pub fn unsubscribe(self) {
        drop(self);
    }
}

impl<T> Drop for EventSubscription<T> {
    fn drop(&mut self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.remove_channel(self.id);
        }
    }
}

/// RAII guard for an inline synchronous event handler registered via
/// [`crate::SharedIndexInformer::add_sync_handler`].
///
/// Unregisters automatically on drop.
pub struct SyncHandlerGuard<T> {
    id: HandlerId,
    hub: Weak<EventHub<T>>,
}

impl<T> fmt::Debug for SyncHandlerGuard<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SyncHandlerGuard")
            .field("id", &self.id)
            .finish()
    }
}

impl<T> SyncHandlerGuard<T> {
    /// Unique handler identifier.
    #[inline]
    #[must_use]
    pub const fn id(&self) -> HandlerId {
        self.id
    }

    /// Explicitly unregisters this handler.
    pub fn unregister(self) {
        drop(self);
    }
}

impl<T> Drop for SyncHandlerGuard<T> {
    fn drop(&mut self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.remove_sync_handler(self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::{EventHub, SubscriptionConfig};

    #[test]
    fn snapshot_targets_reuses_cached_arc_until_membership_changes() {
        let hub = Arc::new(EventHub::<u32>::new());
        let empty1 = hub.snapshot_targets();
        let empty2 = hub.snapshot_targets();
        assert!(empty1.is_empty());
        assert!(Arc::ptr_eq(&empty1, &empty2));

        let sub = hub
            .subscribe_unseeded(SubscriptionConfig::new(4))
            .expect("subscribe");
        let with_sub1 = hub.snapshot_targets();
        let with_sub2 = hub.snapshot_targets();
        assert!(!with_sub1.is_empty());
        assert!(!Arc::ptr_eq(&empty1, &with_sub1));
        assert!(Arc::ptr_eq(&with_sub1, &with_sub2));

        let guard = hub.add_sync_handler(Arc::new(|_| {}));
        let with_both1 = hub.snapshot_targets();
        let with_both2 = hub.snapshot_targets();
        assert!(!Arc::ptr_eq(&with_sub1, &with_both1));
        assert!(Arc::ptr_eq(&with_both1, &with_both2));

        drop(guard);
        let after_sync_drop = hub.snapshot_targets();
        assert!(!Arc::ptr_eq(&with_both1, &after_sync_drop));
        assert!(!after_sync_drop.is_empty());

        drop(sub);
        let after_all_drop = hub.snapshot_targets();
        assert!(after_all_drop.is_empty());
        assert!(Arc::ptr_eq(&empty1, &after_all_drop));
    }
}
