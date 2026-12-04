//! Shuffle-sharded Fair Queuing for Server Requests (FQSR), seat lending and
//! borrowing with owner-first reclamation, lock-free uncontended fast paths,
//! and cancellation-safe RAII [`Permit`] / [`SeatGuard`] accounting.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::classifier::{CompiledLimitResponse, CompiledPriorityLevel, CompiledPriorityLevelKind};
use crate::error::{ApfError, RejectReason};
use crate::metrics::ApfMetrics;
use crate::request::{Classification, WorkEstimate};
use crate::shuffle::Dealer;

/// Default maximum non-mutating requests in flight (upstream `kube-apiserver`).
pub const DEFAULT_MAX_REQUESTS_INFLIGHT: u32 = 400;
/// Default maximum mutating requests in flight (upstream `kube-apiserver`).
pub const DEFAULT_MAX_MUTATING_REQUESTS_INFLIGHT: u32 = 200;
/// Default maximum time a request may wait in an APF queue before `429`.
pub const DEFAULT_REQUEST_WAIT_LIMIT: Duration = Duration::from_secs(15);
/// Default `Retry-After` header value in seconds on `429` rejections.
pub const DEFAULT_RETRY_AFTER_SECS: u32 = 1;

/// Configuration for [`crate::ApfController`].
#[derive(Clone, Debug)]
pub struct ApfConfig {
    /// Server non-mutating concurrency budget (`--max-requests-inflight`).
    pub max_requests_inflight: u32,
    /// Server mutating concurrency budget (`--max-mutating-requests-inflight`).
    pub max_mutating_requests_inflight: u32,
    /// Maximum duration a queued request will wait before timing out with `429`.
    pub request_wait_limit: Duration,
    /// Default `Retry-After` seconds reported in `429` responses.
    pub default_retry_after_secs: u32,
    /// Optional `rk-metrics` API server registry for `apiserver_flowcontrol_rejected_requests_total`.
    pub apiserver_metrics: Option<Arc<rk_metrics::ApiserverMetrics>>,
}

impl Default for ApfConfig {
    fn default() -> Self {
        Self {
            max_requests_inflight: DEFAULT_MAX_REQUESTS_INFLIGHT,
            max_mutating_requests_inflight: DEFAULT_MAX_MUTATING_REQUESTS_INFLIGHT,
            request_wait_limit: DEFAULT_REQUEST_WAIT_LIMIT,
            default_retry_after_secs: DEFAULT_RETRY_AFTER_SECS,
            apiserver_metrics: None,
        }
    }
}

impl ApfConfig {
    /// Total concurrency limit (`max_requests_inflight + max_mutating_requests_inflight`,
    /// clamped to `>= 1`).
    #[inline]
    #[must_use]
    pub const fn total_concurrency_limit(&self) -> u32 {
        let sum = self
            .max_requests_inflight
            .saturating_add(self.max_mutating_requests_inflight);
        if sum == 0 { 1 } else { sum }
    }
}

/// Point-in-time concurrency and queue statistics for one priority level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PriorityLevelStats {
    /// Priority level name.
    pub name: String,
    /// `true` for `Exempt` priority levels.
    pub is_exempt: bool,
    /// Nominal concurrency limit (seats).
    pub nominal_cl: u32,
    /// Minimum protected concurrency limit (`nominal_cl - max_lendable`).
    pub min_cl: u32,
    /// Maximum concurrency limit including borrowing (`nominal_cl + max_borrowable`).
    pub max_cl: u32,
    /// Currently occupied concurrency seats (or in-flight count for exempt levels).
    pub seats_in_use: u32,
    /// Currently borrowed seats (`seats_in_use.saturating_sub(nominal_cl)`).
    pub borrowed_seats: u32,
    /// Currently queued requests waiting for seats in this level.
    pub queued_requests: u32,
}

/// Packs `(queued: u32, seats_in_use: u32)` into a single `u64` for lock-free
/// fast-path CAS acquisition and release.
#[inline]
const fn pack_state(queued: u32, in_use: u32) -> u64 {
    ((queued as u64) << 32) | (in_use as u64)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn unpack_state(packed: u64) -> (u32, u32) {
    ((packed >> 32) as u32, packed as u32)
}

#[derive(Debug)]
struct LevelAtomics {
    name: Arc<str>,
    is_exempt: bool,
    nominal_cl: u32,
    min_cl: u32,
    max_cl: u32,
    max_lendable: u32,
    max_borrowable: u32,
    /// For limited levels: `pack_state(queued, seats_in_use)`.
    /// For exempt levels: lower 32 bits = in-flight exempt requests.
    packed_state: AtomicU64,
}

impl LevelAtomics {
    #[inline]
    fn seats_in_use(&self) -> u32 {
        unpack_state(self.packed_state.load(Ordering::Acquire)).1
    }

    #[inline]
    fn queued(&self) -> u32 {
        unpack_state(self.packed_state.load(Ordering::Acquire)).0
    }

    #[inline]
    fn max_single_request_seats(&self) -> u32 {
        self.max_cl.max(self.nominal_cl)
    }
}

/// Zero-allocation RAII token transferred across `oneshot` channels on dispatch.
///
/// If dropped before conversion into a [`Permit`] (for example when the waiting
/// task is cancelled concurrently with dispatch), it automatically releases its
/// seats back to `pool`.
#[derive(Debug)]
struct SeatToken {
    pool: Arc<QueueSetPool>,
    level_idx: usize,
    seats: u32,
}

impl SeatToken {
    fn into_permit(mut self, classification: Classification) -> Permit {
        let seats = core::mem::replace(&mut self.seats, 0);
        Permit {
            pool: Arc::clone(&self.pool),
            level_idx: self.level_idx,
            classification,
            seats_held: AtomicU32::new(seats),
            is_exempt: false,
        }
    }
}

impl Drop for SeatToken {
    fn drop(&mut self) {
        if self.seats > 0 {
            let seats = core::mem::replace(&mut self.seats, 0);
            self.pool.release_seats(self.level_idx, seats, false);
        }
    }
}

#[derive(Debug)]
struct QueuedEntry {
    id: u64,
    seats: u32,
    work_units: f64,
    enqueued_at: Instant,
    tx: oneshot::Sender<SeatToken>,
}

#[derive(Debug, Default)]
struct VirtualQueue {
    entries: VecDeque<QueuedEntry>,
    virtual_start: f64,
    queued_work: f64,
}

#[derive(Debug)]
enum LevelQueueMode {
    Exempt,
    Reject,
    Queue {
        dealer: Dealer,
        queue_length_limit: usize,
        queues: Vec<VirtualQueue>,
        virtual_time: f64,
        last_update: Instant,
        robin_index: usize,
    },
}

#[derive(Debug)]
struct LevelQueueState {
    mode: LevelQueueMode,
    waiting_seats: u32,
}

impl LevelQueueState {
    fn advance_virtual_time(&mut self, now: Instant, seats_in_use: u32, nominal_cl: u32) {
        if let LevelQueueMode::Queue {
            queues,
            virtual_time,
            last_update,
            ..
        } = &mut self.mode
        {
            let dt = now.saturating_duration_since(*last_update).as_secs_f64();
            *last_update = now;
            if dt <= 0.0 {
                return;
            }
            let non_empty = queues.iter().filter(|q| !q.entries.is_empty()).count();
            if non_empty == 0 && seats_in_use == 0 {
                return;
            }
            let active = u32::try_from(non_empty)
                .unwrap_or(u32::MAX)
                .max(seats_in_use)
                .max(1);
            let rate = f64::from(nominal_cl.max(1)) / f64::from(active);
            *virtual_time += dt * rate;
        }
    }
}

#[derive(Debug)]
struct PoolState {
    levels: Vec<LevelQueueState>,
    next_entry_id: u64,
    borrow_robin: usize,
}

/// Coordinates all priority levels (exempt fast path + limited FQSR + seat
/// borrowing/reclamation) for a single compiled APF snapshot.
#[derive(Debug)]
pub(crate) struct QueueSetPool {
    levels: Vec<LevelAtomics>,
    total_nominal: u32,
    total_waiting: AtomicU32,
    state: Mutex<PoolState>,
    metrics: Arc<ApfMetrics>,
    request_wait_limit: Duration,
    default_retry_after_secs: u32,
}

impl QueueSetPool {
    pub(crate) fn new(
        compiled_levels: &[CompiledPriorityLevel],
        config: &ApfConfig,
        metrics: Arc<ApfMetrics>,
    ) -> Arc<Self> {
        let nominal_limits =
            compute_nominal_limits(compiled_levels, config.total_concurrency_limit());
        let total_nominal: u32 = nominal_limits
            .iter()
            .copied()
            .fold(0u32, u32::saturating_add);
        let now = Instant::now();

        let mut atomics = Vec::with_capacity(compiled_levels.len());
        let mut queue_states = Vec::with_capacity(compiled_levels.len());

        for (pl, &nominal_cl) in compiled_levels.iter().zip(&nominal_limits) {
            let (lvl_atomics, lvl_state) = build_level_runtime(pl, nominal_cl, total_nominal, now);
            atomics.push(lvl_atomics);
            queue_states.push(lvl_state);
        }

        Arc::new(Self {
            levels: atomics,
            total_nominal,
            total_waiting: AtomicU32::new(0),
            state: Mutex::new(PoolState {
                levels: queue_states,
                next_entry_id: 1,
                borrow_robin: 0,
            }),
            metrics,
            request_wait_limit: config.request_wait_limit,
            default_retry_after_secs: config.default_retry_after_secs.max(1),
        })
    }

    pub(crate) fn level_stats(&self, name: &str) -> Option<PriorityLevelStats> {
        let level = self.levels.iter().find(|l| l.name.as_ref() == name)?;
        let (queued, in_use) = unpack_state(level.packed_state.load(Ordering::Acquire));
        Some(PriorityLevelStats {
            name: level.name.to_string(),
            is_exempt: level.is_exempt,
            nominal_cl: level.nominal_cl,
            min_cl: level.min_cl,
            max_cl: level.max_cl,
            seats_in_use: in_use,
            borrowed_seats: if level.is_exempt {
                0
            } else {
                in_use.saturating_sub(level.nominal_cl)
            },
            queued_requests: if level.is_exempt { 0 } else { queued },
        })
    }

    /// Acquires a [`Permit`] for a classified request, using the lock-free fast
    /// path when uncontended and shuffle-sharded FQSR + borrowing when contended.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        classification: Classification,
        work: WorkEstimate,
    ) -> Result<Permit, ApfError> {
        let level_idx = classification.priority_level_index;
        let Some(level) = self.levels.get(level_idx) else {
            return Err(self.reject_error(
                RejectReason::ConcurrencyLimit,
                classification,
                "priority level index out of bounds",
            ));
        };

        // Exempt fast path: zero locks, zero queuing, atomic inflight accounting.
        if level.is_exempt {
            level.packed_state.fetch_add(1, Ordering::AcqRel);
            self.metrics.record_exempt_enter();
            return Ok(Permit {
                pool: Arc::clone(self),
                level_idx,
                classification,
                seats_held: AtomicU32::new(1),
                is_exempt: true,
            });
        }

        let max_single = level.max_single_request_seats();
        if max_single == 0 {
            return Err(self.reject_error(
                RejectReason::ConcurrencyLimit,
                classification,
                "priority level has zero concurrency limit",
            ));
        }

        let seats = work.max_seats().min(max_single);

        // Lock-free uncontended fast path within protected `0..=min_cl`.
        if self.try_fast_acquire(level, seats) {
            self.metrics.record_limited_dispatch(seats, 0);
            return Ok(Permit {
                pool: Arc::clone(self),
                level_idx,
                classification,
                seats_held: AtomicU32::new(seats),
                is_exempt: false,
            });
        }

        // Contended or borrowing path: attempt immediate acquisition or enqueue.
        let work_units = compute_work_units(seats, work);
        let (tx, rx) = oneshot::channel();
        let enqueued_at = Instant::now();

        match self.try_acquire_or_enqueue(
            level_idx,
            classification.flow_hash,
            seats,
            work_units,
            enqueued_at,
            tx,
        ) {
            EnqueueOutcome::Immediate(token) => Ok(token.into_permit(classification)),
            EnqueueOutcome::Rejected(reason, detail) => {
                Err(self.reject_error(reason, classification, detail))
            }
            EnqueueOutcome::Queued {
                entry_id,
                queue_idx,
            } => {
                let ticket = QueueTicket {
                    pool: Arc::clone(self),
                    level_idx,
                    queue_idx,
                    entry_id,
                    enqueued_at,
                    active: true,
                };
                self.await_queued_permit(ticket, rx, classification).await
            }
        }
    }

    async fn await_queued_permit(
        &self,
        mut ticket: QueueTicket,
        rx: oneshot::Receiver<SeatToken>,
        classification: Classification,
    ) -> Result<Permit, ApfError> {
        let wait_limit = self.request_wait_limit;
        match tokio::time::timeout(wait_limit, rx).await {
            Ok(Ok(token)) => {
                ticket.disarm();
                self.metrics.record_dequeue(ticket.enqueued_at.elapsed());
                Ok(token.into_permit(classification))
            }
            Ok(Err(_closed)) => {
                ticket.disarm();
                self.metrics.record_dequeue(ticket.enqueued_at.elapsed());
                Err(self.reject_error(
                    RejectReason::Closed,
                    classification,
                    "queue closed while awaiting concurrency seat",
                ))
            }
            Err(_elapsed) => {
                drop(ticket);
                Err(self.reject_error(
                    RejectReason::Timeout,
                    classification,
                    "request exceeded APF queue wait limit",
                ))
            }
        }
    }

    fn try_fast_acquire(&self, level: &LevelAtomics, seats: u32) -> bool {
        let mut cur = level.packed_state.load(Ordering::Acquire);
        loop {
            let (queued, in_use) = unpack_state(cur);
            if queued != 0 {
                return false;
            }
            let Some(next_in_use) = in_use.checked_add(seats) else {
                return false;
            };
            if next_in_use > level.min_cl {
                return false;
            }
            let next = pack_state(0, next_in_use);
            match level.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(observed) => cur = observed,
            }
        }
    }

    fn try_acquire_or_enqueue(
        self: &Arc<Self>,
        level_idx: usize,
        flow_hash: u64,
        seats: u32,
        work_units: f64,
        enqueued_at: Instant,
        tx: oneshot::Sender<SeatToken>,
    ) -> EnqueueOutcome {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        let Some(level) = self.levels.get(level_idx) else {
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level missing",
            );
        };

        if level.queued() == 0 {
            if let Some(borrowed_delta) = self.try_claim_seats_locked(&guard, level_idx, seats) {
                drop(guard);
                self.metrics.record_limited_dispatch(seats, borrowed_delta);
                return EnqueueOutcome::Immediate(SeatToken {
                    pool: Arc::clone(self),
                    level_idx,
                    seats,
                });
            }
        }

        let is_reject = matches!(
            guard.levels.get(level_idx).map(|l| &l.mode),
            Some(LevelQueueMode::Reject | LevelQueueMode::Exempt) | None
        );
        if is_reject {
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level concurrency limit reached (limitResponse=Reject)",
            );
        }

        // Publish `queued >= 1` BEFORE re-checking seats (SeqCst total order
        // prevents any lost wakeup with concurrent lock-free fast releases).
        level.packed_state.fetch_add(1u64 << 32, Ordering::SeqCst);
        self.total_waiting.fetch_add(1, Ordering::SeqCst);

        if level.queued() == 1 {
            if let Some(borrowed_delta) = self.try_claim_seats_locked(&guard, level_idx, seats) {
                level.packed_state.fetch_sub(1u64 << 32, Ordering::SeqCst);
                self.total_waiting.fetch_sub(1, Ordering::SeqCst);
                drop(guard);
                self.metrics.record_limited_dispatch(seats, borrowed_delta);
                return EnqueueOutcome::Immediate(SeatToken {
                    pool: Arc::clone(self),
                    level_idx,
                    seats,
                });
            }
        }

        self.enqueue_locked(
            &mut guard,
            level_idx,
            flow_hash,
            seats,
            work_units,
            enqueued_at,
            tx,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_locked(
        &self,
        guard: &mut PoolState,
        level_idx: usize,
        flow_hash: u64,
        seats: u32,
        work_units: f64,
        enqueued_at: Instant,
        tx: oneshot::Sender<SeatToken>,
    ) -> EnqueueOutcome {
        let Some(level_atomics) = self.levels.get(level_idx) else {
            self.total_waiting.fetch_sub(1, Ordering::SeqCst);
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level missing",
            );
        };
        let seats_in_use = level_atomics.seats_in_use();
        let nominal_cl = level_atomics.nominal_cl;

        let entry_id = guard.next_entry_id;
        guard.next_entry_id = guard.next_entry_id.wrapping_add(1);

        let Some(level_state) = guard.levels.get_mut(level_idx) else {
            level_atomics
                .packed_state
                .fetch_sub(1u64 << 32, Ordering::SeqCst);
            self.total_waiting.fetch_sub(1, Ordering::SeqCst);
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level queue missing",
            );
        };

        level_state.advance_virtual_time(enqueued_at, seats_in_use, nominal_cl);

        let chosen = match &mut level_state.mode {
            LevelQueueMode::Queue {
                dealer,
                queue_length_limit,
                queues,
                virtual_time,
                ..
            } => {
                let hand = dealer.deal(flow_hash);
                let best = select_best_queue(
                    queues,
                    hand.as_slice(),
                    *queue_length_limit,
                    *virtual_time,
                    work_units,
                );
                if let Some(q_idx) = best {
                    if let Some(vq) = queues.get_mut(q_idx) {
                        if vq.entries.is_empty() && vq.virtual_start < *virtual_time {
                            vq.virtual_start = *virtual_time;
                        }
                        vq.queued_work += work_units;
                        vq.entries.push_back(QueuedEntry {
                            id: entry_id,
                            seats,
                            work_units,
                            enqueued_at,
                            tx,
                        });
                    }
                }
                best
            }
            LevelQueueMode::Reject | LevelQueueMode::Exempt => None,
        };

        if let Some(queue_idx) = chosen {
            level_state.waiting_seats = level_state.waiting_seats.saturating_add(seats);
            self.metrics.record_enqueue();
            EnqueueOutcome::Queued {
                entry_id,
                queue_idx,
            }
        } else {
            level_atomics
                .packed_state
                .fetch_sub(1u64 << 32, Ordering::SeqCst);
            self.total_waiting.fetch_sub(1, Ordering::SeqCst);
            EnqueueOutcome::Rejected(
                RejectReason::QueueFull,
                "all shuffle-sharded queues in flow hand reached queueLengthLimit",
            )
        }
    }

    fn try_claim_seats_locked(
        &self,
        pool_state: &PoolState,
        level_idx: usize,
        seats: u32,
    ) -> Option<u32> {
        let level = self.levels.get(level_idx)?;
        if level.is_exempt {
            return None;
        }
        let in_use = level.seats_in_use();
        let next_in_use = in_use.checked_add(seats)?;
        if next_in_use > level.max_cl {
            return None;
        }

        let mut total_actual = 0u32;
        let mut total_lendable = 0u32;
        let mut total_borrowed = 0u32;

        for (idx, (atomics, qstate)) in self.levels.iter().zip(&pool_state.levels).enumerate() {
            if atomics.is_exempt {
                continue;
            }
            let u = atomics.seats_in_use();
            total_actual = total_actual.saturating_add(u);
            total_borrowed = total_borrowed.saturating_add(u.saturating_sub(atomics.nominal_cl));

            let demand = if idx == level_idx {
                u
            } else {
                u.saturating_add(qstate.waiting_seats)
            };
            let surplus = atomics.nominal_cl.saturating_sub(demand);
            let lendable_now = surplus.min(atomics.max_lendable);
            total_lendable = total_lendable.saturating_add(lendable_now);
        }

        if total_actual.saturating_add(seats) > self.total_nominal {
            return None;
        }

        let old_borrowed = in_use.saturating_sub(level.nominal_cl);
        let new_borrowed = next_in_use.saturating_sub(level.nominal_cl);
        let need_borrow = new_borrowed.saturating_sub(old_borrowed);

        if need_borrow > 0 {
            if new_borrowed > level.max_borrowable {
                return None;
            }
            let self_surplus = level.nominal_cl.saturating_sub(in_use);
            let self_lendable = self_surplus.min(level.max_lendable);
            let other_lendable = total_lendable.saturating_sub(self_lendable);
            let free_borrowable = other_lendable.saturating_sub(total_borrowed);
            if need_borrow > free_borrowable {
                return None;
            }
        }

        let prev = level
            .packed_state
            .fetch_add(u64::from(seats), Ordering::SeqCst);
        let (_, prev_in_use) = unpack_state(prev);
        let actual_old_borrowed = prev_in_use.saturating_sub(level.nominal_cl);
        let actual_new_borrowed = prev_in_use
            .saturating_add(seats)
            .saturating_sub(level.nominal_cl);
        Some(actual_new_borrowed.saturating_sub(actual_old_borrowed))
    }

    /// Releases `seats` from `level_idx` and wakes waiting owners (first) and
    /// borrowers (second) without re-entering the lock on delivery failure.
    pub(crate) fn release_seats(self: &Arc<Self>, level_idx: usize, seats: u32, is_exempt: bool) {
        if seats == 0 {
            return;
        }
        let Some(level) = self.levels.get(level_idx) else {
            return;
        };

        if is_exempt {
            level.packed_state.fetch_sub(1, Ordering::AcqRel);
            self.metrics.record_exempt_exit();
            return;
        }

        let prev = level
            .packed_state
            .fetch_sub(u64::from(seats), Ordering::SeqCst);
        let (prev_queued, prev_in_use) = unpack_state(prev);
        let new_in_use = prev_in_use.saturating_sub(seats);
        let old_borrowed = prev_in_use.saturating_sub(level.nominal_cl);
        let new_borrowed = new_in_use.saturating_sub(level.nominal_cl);
        let released_borrowed = old_borrowed.saturating_sub(new_borrowed);

        self.metrics.record_seats_released(seats, released_borrowed);

        if prev_queued == 0
            && prev_in_use <= level.min_cl
            && self.total_waiting.load(Ordering::SeqCst) == 0
        {
            return;
        }

        self.dispatch_waiters();
    }

    fn cancel_queued_entry(&self, level_idx: usize, queue_idx: usize, entry_id: u64) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let removed = remove_entry_by_id(&mut guard, level_idx, queue_idx, entry_id);

        if removed {
            if let Some(level) = self.levels.get(level_idx) {
                level.packed_state.fetch_sub(1u64 << 32, Ordering::SeqCst);
            }
            self.total_waiting.fetch_sub(1, Ordering::SeqCst);
        }
        removed
    }

    fn dispatch_waiters(self: &Arc<Self>) {
        const BATCH_CAP: usize = 16;

        loop {
            let mut batch: [Option<(oneshot::Sender<SeatToken>, SeatToken)>; BATCH_CAP] =
                core::array::from_fn(|_| None);
            let now = Instant::now();

            let batch_len = {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                self.fill_dispatch_batch(&mut guard, &mut batch, now)
            };

            if batch_len == 0 {
                return;
            }

            for item in batch.iter_mut().take(batch_len) {
                if let Some((tx, token)) = item.take() {
                    if let Err(returned_token) = tx.send(token) {
                        drop(returned_token);
                    }
                }
            }

            if batch_len < BATCH_CAP {
                return;
            }
        }
    }

    fn fill_dispatch_batch<const N: usize>(
        self: &Arc<Self>,
        guard: &mut PoolState,
        batch: &mut [Option<(oneshot::Sender<SeatToken>, SeatToken)>; N],
        now: Instant,
    ) -> usize {
        let num_levels = self.levels.len();
        if num_levels == 0 {
            return 0;
        }
        let mut batch_len = 0usize;

        // Pass 1: reclaiming owners (`seats_in_use < nominal_cl`) first.
        let mut progress = true;
        while progress && batch_len < N {
            progress = false;
            for idx in 0..num_levels {
                if batch_len >= N {
                    break;
                }
                let Some(level) = self.levels.get(idx) else {
                    continue;
                };
                if level.is_exempt
                    || level.queued() == 0
                    || level.seats_in_use() >= level.nominal_cl
                {
                    continue;
                }
                if let Some(dispatched) = self.try_dispatch_one_from_level(guard, idx, now, true) {
                    if let Some(slot) = batch.get_mut(batch_len) {
                        *slot = Some(dispatched);
                        batch_len += 1;
                        progress = true;
                    }
                }
            }
        }

        // Pass 2: all waiting levels (including borrowing), round-robin.
        let mut progress = true;
        while progress && batch_len < N {
            progress = false;
            let start = guard.borrow_robin % num_levels;
            for offset in 0..num_levels {
                if batch_len >= N {
                    break;
                }
                let idx = (start + offset) % num_levels;
                let Some(level) = self.levels.get(idx) else {
                    continue;
                };
                if level.is_exempt || level.queued() == 0 {
                    continue;
                }
                if let Some(dispatched) = self.try_dispatch_one_from_level(guard, idx, now, false) {
                    if let Some(slot) = batch.get_mut(batch_len) {
                        *slot = Some(dispatched);
                        batch_len += 1;
                        guard.borrow_robin = (idx + 1) % num_levels;
                        progress = true;
                    }
                }
            }
        }

        batch_len
    }

    fn try_dispatch_one_from_level(
        self: &Arc<Self>,
        pool_state: &mut PoolState,
        level_idx: usize,
        now: Instant,
        own_nominal_only: bool,
    ) -> Option<(oneshot::Sender<SeatToken>, SeatToken)> {
        let level = self.levels.get(level_idx)?;
        let nominal_cl = level.nominal_cl;
        let in_use = level.seats_in_use();

        {
            let qstate = pool_state.levels.get_mut(level_idx)?;
            qstate.advance_virtual_time(now, in_use, nominal_cl);
            let closed_removed = prune_closed_heads(qstate, &self.metrics);
            if closed_removed > 0 {
                level
                    .packed_state
                    .fetch_sub(u64::from(closed_removed) << 32, Ordering::SeqCst);
                self.total_waiting
                    .fetch_sub(closed_removed, Ordering::SeqCst);
            }
        }

        let best_q = {
            let qstate = pool_state.levels.get(level_idx)?;
            select_dispatch_queue(qstate)
        }?;

        let head_seats = {
            let qstate = pool_state.levels.get(level_idx)?;
            match &qstate.mode {
                LevelQueueMode::Queue { queues, .. } => queues
                    .get(best_q)
                    .and_then(|q| q.entries.front())
                    .map(|e| e.seats),
                _ => None,
            }
        }?;

        if own_nominal_only && in_use.saturating_add(head_seats) > nominal_cl {
            return None;
        }

        let borrowed_delta = self.try_claim_seats_locked(pool_state, level_idx, head_seats)?;

        let popped = pop_selected_head(pool_state, level_idx, best_q)?;

        level.packed_state.fetch_sub(1u64 << 32, Ordering::SeqCst);
        self.total_waiting.fetch_sub(1, Ordering::SeqCst);
        self.metrics
            .record_limited_dispatch(popped.seats, borrowed_delta);

        let token = SeatToken {
            pool: Arc::clone(self),
            level_idx,
            seats: popped.seats,
        };
        Some((popped.tx, token))
    }

    #[cold]
    #[inline(never)]
    fn reject_error(
        &self,
        reason: RejectReason,
        classification: Classification,
        detail: &'static str,
    ) -> ApfError {
        self.metrics.record_rejected(reason);
        ApfError::rejected(
            reason,
            self.default_retry_after_secs,
            classification,
            detail,
        )
    }
}

enum EnqueueOutcome {
    Immediate(SeatToken),
    Queued { entry_id: u64, queue_idx: usize },
    Rejected(RejectReason, &'static str),
}

struct QueueTicket {
    pool: Arc<QueueSetPool>,
    level_idx: usize,
    queue_idx: usize,
    entry_id: u64,
    enqueued_at: Instant,
    active: bool,
}

impl QueueTicket {
    #[inline]
    fn disarm(&mut self) {
        self.active = false;
    }
}

impl Drop for QueueTicket {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if self
            .pool
            .cancel_queued_entry(self.level_idx, self.queue_idx, self.entry_id)
        {
            self.pool.metrics.record_dequeue(self.enqueued_at.elapsed());
            self.pool.dispatch_waiters();
        }
    }
}

/// RAII concurrency seat permit returned by [`crate::ApfController::acquire`].
///
/// Alias: [`SeatGuard`].
///
/// Dropping a `Permit` automatically releases any remaining concurrency seats
/// back to its priority level and wakes queued requests (owners first).
/// For long-lived streaming watches with **watch-init seats**, call
/// [`Permit::finish_watch_init`] once the initial snapshot has been sent to
/// immediately drop seat occupancy to `0` while retaining the [`Classification`]
/// and HTTP response headers.
#[derive(Debug)]
pub struct Permit {
    pool: Arc<QueueSetPool>,
    level_idx: usize,
    classification: Classification,
    seats_held: AtomicU32,
    is_exempt: bool,
}

/// Alias for [`Permit`] emphasizing RAII seat release semantics.
pub type SeatGuard = Permit;

impl Permit {
    /// Matched `FlowSchema` and `PriorityLevelConfiguration` classification.
    #[inline]
    #[must_use]
    pub fn classification(&self) -> &Classification {
        &self.classification
    }

    /// Returns the two canonical Kubernetes APF response header `(name, value)` pairs.
    #[inline]
    #[must_use]
    pub fn header_pairs(&self) -> [(&'static str, &str); 2] {
        self.classification.header_pairs()
    }

    /// Writes `X-Kubernetes-PF-FlowSchema-UID` and `X-Kubernetes-PF-PriorityLevel-UID`
    /// onto `headers`.
    #[inline]
    pub fn write_http_headers(&self, headers: &mut http::HeaderMap) {
        self.classification.write_http_headers(headers);
    }

    /// Number of concurrency seats currently held by this permit (`0` after
    /// [`Permit::finish_watch_init`]).
    #[inline]
    #[must_use]
    pub fn seats_held(&self) -> u32 {
        self.seats_held.load(Ordering::Acquire)
    }

    /// Immediately releases all **watch-init seats** (`seats_held -> 0`) once a
    /// watch transitions from its initial snapshot/LIST phase into streaming.
    ///
    /// Safe to call multiple times (subsequent calls are no-ops).
    pub fn finish_watch_init(&self) {
        let prev = self.seats_held.swap(0, Ordering::AcqRel);
        if prev > 0 {
            self.pool
                .release_seats(self.level_idx, prev, self.is_exempt);
        }
    }

    /// Reduces held seats down to `final_seats`, immediately releasing any excess
    /// (`seats_held - final_seats`) back to the priority level.
    ///
    /// Used when transitioning a request from primary execution (`initial_seats`)
    /// into its post-execution tail phase (`final_seats` for `additional_latency`).
    pub fn transition_to_final_seats(&self, final_seats: u32) {
        if self.is_exempt {
            return;
        }
        let mut cur = self.seats_held.load(Ordering::Acquire);
        loop {
            if final_seats >= cur {
                return;
            }
            match self.seats_held.compare_exchange_weak(
                cur,
                final_seats,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let delta = cur - final_seats;
                    self.pool.release_seats(self.level_idx, delta, false);
                    return;
                }
                Err(observed) => cur = observed,
            }
        }
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        let remaining = *self.seats_held.get_mut();
        if remaining > 0 {
            *self.seats_held.get_mut() = 0;
            self.pool
                .release_seats(self.level_idx, remaining, self.is_exempt);
        }
    }
}

fn build_level_runtime(
    pl: &CompiledPriorityLevel,
    nominal_cl: u32,
    total_nominal: u32,
    now: Instant,
) -> (LevelAtomics, LevelQueueState) {
    match pl.kind {
        CompiledPriorityLevelKind::Exempt { .. } => (
            LevelAtomics {
                name: Arc::clone(&pl.name),
                is_exempt: true,
                nominal_cl: 0,
                min_cl: 0,
                max_cl: 0,
                max_lendable: 0,
                max_borrowable: 0,
                packed_state: AtomicU64::new(0),
            },
            LevelQueueState {
                mode: LevelQueueMode::Exempt,
                waiting_seats: 0,
            },
        ),
        CompiledPriorityLevelKind::Limited {
            lendable_percent,
            borrowing_limit_percent,
            limit_response,
            ..
        } => {
            let max_lendable = mul_percent_floor(nominal_cl, lendable_percent);
            let min_cl = nominal_cl.saturating_sub(max_lendable);
            let max_borrow_cap = total_nominal.saturating_sub(nominal_cl);
            let max_borrowable = match borrowing_limit_percent {
                None => max_borrow_cap,
                Some(pct) => mul_percent_ceil(nominal_cl, pct).min(max_borrow_cap),
            };
            let max_cl = nominal_cl.saturating_add(max_borrowable).min(total_nominal);

            let mode = match limit_response {
                CompiledLimitResponse::Reject => LevelQueueMode::Reject,
                CompiledLimitResponse::Queue {
                    queues,
                    hand_size,
                    queue_length_limit,
                } => {
                    let dealer = Dealer::new_clamped(queues, hand_size);
                    let mut vqs = Vec::with_capacity(dealer.deck_size());
                    for _ in 0..dealer.deck_size() {
                        vqs.push(VirtualQueue::default());
                    }
                    LevelQueueMode::Queue {
                        dealer,
                        queue_length_limit: queue_length_limit.max(1),
                        queues: vqs,
                        virtual_time: 0.0,
                        last_update: now,
                        robin_index: 0,
                    }
                }
            };

            (
                LevelAtomics {
                    name: Arc::clone(&pl.name),
                    is_exempt: false,
                    nominal_cl,
                    min_cl,
                    max_cl,
                    max_lendable,
                    max_borrowable,
                    packed_state: AtomicU64::new(0),
                },
                LevelQueueState {
                    mode,
                    waiting_seats: 0,
                },
            )
        }
    }
}

/// Computes proportional nominal concurrency limits across all `Limited`
/// priority levels using exact integer largest-remainder allocation.
pub(crate) fn compute_nominal_limits(
    levels: &[CompiledPriorityLevel],
    server_total_limit: u32,
) -> Vec<u32> {
    let mut result = vec![0u32; levels.len()];
    let mut shares: Vec<(usize, u32)> = Vec::new();
    let mut total_shares: u64 = 0;

    for (idx, pl) in levels.iter().enumerate() {
        if let CompiledPriorityLevelKind::Limited { nominal_shares, .. } = pl.kind {
            if nominal_shares > 0 {
                shares.push((idx, nominal_shares));
                total_shares = total_shares.saturating_add(u64::from(nominal_shares));
            }
        }
    }

    if shares.is_empty() || total_shares == 0 {
        return result;
    }

    let total_cl = u64::from(server_total_limit.max(1));
    let mut assigned_sum: u64 = 0;
    let mut remainders: Vec<(u64, u32, usize)> = Vec::with_capacity(shares.len());

    for &(idx, s) in &shares {
        let numerator = total_cl.saturating_mul(u64::from(s));
        let floor = numerator / total_shares;
        let rem = numerator % total_shares;
        let floor_u32 = u32::try_from(floor).unwrap_or(u32::MAX);
        if let Some(slot) = result.get_mut(idx) {
            *slot = floor_u32;
        }
        assigned_sum = assigned_sum.saturating_add(u64::from(floor_u32));
        remainders.push((rem, s, idx));
    }

    remainders.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    let mut leftover = total_cl.saturating_sub(assigned_sum);
    for &(_, _, idx) in &remainders {
        if leftover == 0 {
            break;
        }
        if let Some(slot) = result.get_mut(idx) {
            *slot = slot.saturating_add(1);
            leftover -= 1;
        }
    }

    for &(idx, _) in &shares {
        if result.get(idx).copied().unwrap_or(0) == 0 {
            let donor = result
                .iter()
                .enumerate()
                .filter(|&(_, &v)| v > 1)
                .max_by_key(|&(i, &v)| (v, core::cmp::Reverse(i)))
                .map(|(i, _)| i);
            if let Some(donor_idx) = donor {
                if let Some(d) = result.get_mut(donor_idx) {
                    *d -= 1;
                }
            }
            if let Some(slot) = result.get_mut(idx) {
                *slot = 1;
            }
        }
    }

    result
}

fn remove_entry_by_id(
    guard: &mut PoolState,
    level_idx: usize,
    queue_idx: usize,
    entry_id: u64,
) -> bool {
    let Some(level_state) = guard.levels.get_mut(level_idx) else {
        return false;
    };
    let LevelQueueMode::Queue { queues, .. } = &mut level_state.mode else {
        return false;
    };
    let Some(vq) = queues.get_mut(queue_idx) else {
        return false;
    };
    let Some(pos) = vq.entries.iter().position(|e| e.id == entry_id) else {
        return false;
    };
    let Some(entry) = vq.entries.remove(pos) else {
        return false;
    };
    vq.queued_work = (vq.queued_work - entry.work_units).max(0.0);
    level_state.waiting_seats = level_state.waiting_seats.saturating_sub(entry.seats);
    true
}

fn pop_selected_head(
    pool_state: &mut PoolState,
    level_idx: usize,
    best_q: usize,
) -> Option<QueuedEntry> {
    let qstate = pool_state.levels.get_mut(level_idx)?;
    let entry = match &mut qstate.mode {
        LevelQueueMode::Queue {
            queues,
            virtual_time,
            robin_index,
            ..
        } => {
            let q_len = queues.len();
            let vq = queues.get_mut(best_q)?;
            let entry = vq.entries.pop_front()?;
            vq.queued_work = (vq.queued_work - entry.work_units).max(0.0);
            let start = vq.virtual_start.max(*virtual_time);
            vq.virtual_start = start + entry.work_units;
            if q_len > 0 {
                *robin_index = (best_q + 1) % q_len;
            }
            entry
        }
        _ => return None,
    };
    qstate.waiting_seats = qstate.waiting_seats.saturating_sub(entry.seats);
    Some(entry)
}

fn select_best_queue(
    queues: &[VirtualQueue],
    hand: &[usize],
    queue_length_limit: usize,
    virtual_time: f64,
    req_work: f64,
) -> Option<usize> {
    let mut best: Option<(usize, f64, usize)> = None;
    for &q_idx in hand {
        let Some(vq) = queues.get(q_idx) else {
            continue;
        };
        let q_len = vq.entries.len();
        if q_len >= queue_length_limit {
            continue;
        }
        let projected_vft = vq.virtual_start.max(virtual_time) + vq.queued_work + req_work;
        let is_better = match best {
            None => true,
            Some((best_idx, best_vft, best_len)) => match projected_vft.total_cmp(&best_vft) {
                core::cmp::Ordering::Less => true,
                core::cmp::Ordering::Greater => false,
                core::cmp::Ordering::Equal => {
                    q_len < best_len || (q_len == best_len && q_idx < best_idx)
                }
            },
        };
        if is_better {
            best = Some((q_idx, projected_vft, q_len));
        }
    }
    best.map(|(idx, _, _)| idx)
}

fn select_dispatch_queue(qstate: &LevelQueueState) -> Option<usize> {
    let LevelQueueMode::Queue {
        queues,
        virtual_time,
        robin_index,
        ..
    } = &qstate.mode
    else {
        return None;
    };

    let n = queues.len();
    if n == 0 {
        return None;
    }

    let start = *robin_index % n;
    let mut best: Option<(usize, f64)> = None;

    for offset in 0..n {
        let idx = (start + offset) % n;
        let Some(vq) = queues.get(idx) else {
            continue;
        };
        let Some(head) = vq.entries.front() else {
            continue;
        };
        let head_vft = vq.virtual_start.max(*virtual_time) + head.work_units;
        let is_better = match best {
            None => true,
            Some((_, best_vft)) => head_vft.total_cmp(&best_vft) == core::cmp::Ordering::Less,
        };
        if is_better {
            best = Some((idx, head_vft));
        }
    }

    best.map(|(idx, _)| idx)
}

fn prune_closed_heads(qstate: &mut LevelQueueState, metrics: &ApfMetrics) -> u32 {
    let LevelQueueMode::Queue { queues, .. } = &mut qstate.mode else {
        return 0;
    };
    let mut removed = 0u32;
    for vq in queues.iter_mut() {
        while vq.entries.front().is_some_and(|e| e.tx.is_closed()) {
            if let Some(entry) = vq.entries.pop_front() {
                vq.queued_work = (vq.queued_work - entry.work_units).max(0.0);
                qstate.waiting_seats = qstate.waiting_seats.saturating_sub(entry.seats);
                metrics.record_dequeue(entry.enqueued_at.elapsed());
                removed = removed.saturating_add(1);
            }
        }
    }
    removed
}

#[inline]
fn compute_work_units(seats: u32, work: WorkEstimate) -> f64 {
    let tail = if work.has_tail_phase() {
        f64::from(work.final_seats) * work.additional_latency.as_secs_f64()
    } else {
        0.0
    };
    f64::from(seats) + tail
}

#[inline]
fn mul_percent_floor(val: u32, pct: u32) -> u32 {
    let prod = u64::from(val).saturating_mul(u64::from(pct.min(100)));
    u32::try_from(prod / 100).unwrap_or(val)
}

#[inline]
fn mul_percent_ceil(val: u32, pct: u32) -> u32 {
    if pct == 0 || val == 0 {
        return 0;
    }
    let prod = u64::from(val).saturating_mul(u64::from(pct));
    u32::try_from(prod.saturating_add(99) / 100).unwrap_or(u32::MAX)
}
