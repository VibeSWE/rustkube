//! Shuffle-sharded Fair Queuing for Server Requests (FQSR), dynamic `currentCL`
//! seat lending/borrowing with owner-first reclamation, lock-free CAS fast
//! paths, virtual-time actual service duration charging, persistent live
//! reconfiguration, and cancellation-safe RAII [`Permit`] / [`SeatGuard`].

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::oneshot;

use crate::classifier::{CompiledLimitResponse, CompiledPriorityLevel, CompiledPriorityLevelKind};
use crate::error::{ApfError, RejectReason};
use crate::metrics::ApfMetrics;
use crate::request::{Classification, WorkEstimate};
use crate::shuffle::Dealer;

tokio::task_local! {
    static QUEUE_WAIT: std::cell::Cell<Duration>;
}

/// Return the time this request spent waiting in APF queues. Immediate
/// admissions, classification and time spent holding a seat contribute zero.
/// The requesting task records dispatch time even when another task grants
/// its seat and the receiver is polled later.
pub async fn scope_queue_wait<F: Future>(fut: F) -> (F::Output, Duration) {
    QUEUE_WAIT
        .scope(std::cell::Cell::default(), async move {
            let result = fut.await;
            (result, QUEUE_WAIT.with(std::cell::Cell::get))
        })
        .await
}

#[inline(never)]
fn finish_queued(
    enqueued_at: Instant,
    result: Result<Permit, ApfError>,
) -> Result<Permit, ApfError> {
    let _absent = QUEUE_WAIT.try_with(|total| {
        let wait = result
            .as_ref()
            .ok()
            .and_then(|p| p.queue_charge)
            .map_or_else(
                || enqueued_at.elapsed(),
                |q| q.dispatched_at.saturating_duration_since(enqueued_at),
            );
        total.set(total.get().saturating_add(wait));
    });
    result
}

/// Default maximum non-mutating requests in flight (upstream `kube-apiserver`).
pub const DEFAULT_MAX_REQUESTS_INFLIGHT: u32 = 400;
/// Default maximum mutating requests in flight (upstream `kube-apiserver`).
pub const DEFAULT_MAX_MUTATING_REQUESTS_INFLIGHT: u32 = 200;
/// Default maximum time a request may wait in an APF queue before `429`.
pub const DEFAULT_REQUEST_WAIT_LIMIT: Duration = Duration::from_secs(15);
/// Default `Retry-After` header value in seconds on `429` rejections.
pub const DEFAULT_RETRY_AFTER_SECS: u32 = 1;

/// Initial optimistic per-seat service duration (`G = 60ms`, matching upstream
/// `k8s.io/apiserver/pkg/util/flowcontrol/fairqueuing/queueset`).
const ESTIMATED_SERVICE_DURATION_SECS: f64 = 0.060;

/// Virtual-clock epoch threshold (`1e9` seat-seconds) triggering lossless epoch
/// shift so `f64` mantissa precision never degrades over multi-year uptimes.
const VIRTUAL_CLOCK_HIGH_R: f64 = 1.0e9;
const VIRTUAL_CLOCK_DECREMENT: f64 = 5.0e8;

/// Packed 64-bit per-level concurrency state:
/// * bits `44..64` (20 bits): `queued` waiting requests
/// * bits `22..44` (22 bits): `current_cl` dynamic concurrency limit for this level
/// * bits `0..22`  (22 bits): `in_use` currently occupied seats (`<= current_cl`)
const QUEUED_SHIFT: u32 = 44;
const CL_SHIFT: u32 = 22;
const FIELD_22_MASK: u64 = (1u64 << 22) - 1;
const FIELD_20_MASK: u64 = (1u64 << 20) - 1;
/// Maximum representable concurrency seats in the 22-bit packed atomic field (`4_194_303`).
pub const MAX_PACKED_SEATS: u32 = (1u32 << 22) - 1;
const MAX_SEATS_FIELD: u32 = MAX_PACKED_SEATS;
const MAX_QUEUED_FIELD: u32 = (1u32 << 20) - 1;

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
    /// clamped to `1..=MAX_PACKED_SEATS` so packed atomic seat accounting never truncates).
    #[inline]
    #[must_use]
    pub const fn total_concurrency_limit(&self) -> u32 {
        let sum = self
            .max_requests_inflight
            .saturating_add(self.max_mutating_requests_inflight);
        if sum == 0 {
            1
        } else if sum > MAX_PACKED_SEATS {
            MAX_PACKED_SEATS
        } else {
            sum
        }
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
    /// Current dynamic concurrency limit allocated to this level.
    pub current_cl: u32,
    /// Currently occupied concurrency seats (or in-flight count for exempt levels).
    pub seats_in_use: u32,
    /// Currently borrowed seats (`seats_in_use.saturating_sub(nominal_cl)`).
    pub borrowed_seats: u32,
    /// Currently queued requests waiting for seats in this level.
    pub queued_requests: u32,
}

#[inline]
const fn pack_state(queued: u32, current_cl: u32, in_use: u32) -> u64 {
    let q = if queued > MAX_QUEUED_FIELD {
        MAX_QUEUED_FIELD
    } else {
        queued
    };
    let cl = if current_cl > MAX_SEATS_FIELD {
        MAX_SEATS_FIELD
    } else {
        current_cl
    };
    let u = if in_use > MAX_SEATS_FIELD {
        MAX_SEATS_FIELD
    } else {
        in_use
    };
    ((q as u64) << QUEUED_SHIFT) | ((cl as u64) << CL_SHIFT) | (u as u64)
}

#[inline]
#[allow(clippy::cast_possible_truncation)]
const fn unpack_state(packed: u64) -> (u32, u32, u32) {
    let queued = ((packed >> QUEUED_SHIFT) & FIELD_20_MASK) as u32;
    let current_cl = ((packed >> CL_SHIFT) & FIELD_22_MASK) as u32;
    let in_use = (packed & FIELD_22_MASK) as u32;
    (queued, current_cl, in_use)
}

/// Persistent per-priority-level atomic handle shared across snapshots,
/// active [`Permit`]s, in-flight [`SeatToken`]s, and [`QueueTicket`]s.
#[derive(Debug)]
pub(crate) struct LevelAtomics {
    id: u64,
    name: Arc<str>,
    is_exempt: bool,
    nominal_cl: AtomicU32,
    min_cl: AtomicU32,
    max_cl: AtomicU32,
    max_lendable: AtomicU32,
    max_borrowable: AtomicU32,
    max_achievable_cl: AtomicU32,
    quiescing: AtomicBool,
    /// For limited levels: `pack_state(queued, current_cl, in_use)`.
    /// For exempt levels: raw in-flight exempt request count.
    packed_state: AtomicU64,
}

impl LevelAtomics {
    #[inline]
    fn seats_in_use(&self) -> u32 {
        if self.is_exempt {
            u32::try_from(self.packed_state.load(Ordering::Acquire)).unwrap_or(u32::MAX)
        } else {
            unpack_state(self.packed_state.load(Ordering::Acquire)).2
        }
    }

    #[inline]
    fn current_cl(&self) -> u32 {
        if self.is_exempt {
            self.nominal_cl.load(Ordering::Acquire)
        } else {
            unpack_state(self.packed_state.load(Ordering::Acquire)).1
        }
    }

    #[inline]
    fn queued(&self) -> u32 {
        if self.is_exempt {
            0
        } else {
            unpack_state(self.packed_state.load(Ordering::Acquire)).0
        }
    }

    fn stats(&self) -> PriorityLevelStats {
        let nominal_cl = self.nominal_cl.load(Ordering::Acquire);
        let min_cl = self.min_cl.load(Ordering::Acquire);
        let max_cl = self.max_cl.load(Ordering::Acquire);
        if self.is_exempt {
            let in_use =
                u32::try_from(self.packed_state.load(Ordering::Acquire)).unwrap_or(u32::MAX);
            PriorityLevelStats {
                name: self.name.to_string(),
                is_exempt: true,
                nominal_cl,
                min_cl,
                max_cl,
                current_cl: nominal_cl,
                seats_in_use: in_use,
                borrowed_seats: 0,
                queued_requests: 0,
            }
        } else {
            let (queued, current_cl, in_use) =
                unpack_state(self.packed_state.load(Ordering::Acquire));
            PriorityLevelStats {
                name: self.name.to_string(),
                is_exempt: false,
                nominal_cl,
                min_cl,
                max_cl,
                current_cl,
                seats_in_use: in_use,
                borrowed_seats: in_use.saturating_sub(nominal_cl),
                queued_requests: queued,
            }
        }
    }

    /// Atomically increments `queued` by 1.
    fn inc_queued(&self) {
        let mut cur = self.packed_state.load(Ordering::Acquire);
        loop {
            let (q, cl, in_use) = unpack_state(cur);
            let next = pack_state(q.saturating_add(1), cl, in_use);
            match self.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Atomically decrements `queued` by `delta`.
    fn dec_queued(&self, delta: u32) {
        if delta == 0 {
            return;
        }
        let mut cur = self.packed_state.load(Ordering::Acquire);
        loop {
            let (q, cl, in_use) = unpack_state(cur);
            let next = pack_state(q.saturating_sub(delta), cl, in_use);
            match self.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Atomically shrinks `current_cl` by up to `max_take` seats without ever
    /// going below `floor.max(in_use)`. Returns the exact number of seats taken.
    fn try_shrink_cl(&self, max_take: u32, floor: u32) -> u32 {
        if max_take == 0 {
            return 0;
        }
        let mut cur = self.packed_state.load(Ordering::Acquire);
        loop {
            let (q, cl, in_use) = unpack_state(cur);
            let hard_floor = floor.max(in_use);
            let avail = cl.saturating_sub(hard_floor);
            let take = avail.min(max_take);
            if take == 0 {
                return 0;
            }
            let next = pack_state(q, cl - take, in_use);
            match self.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Atomically adds `delta` seats back to `current_cl` (used on rollback or
    /// initial/reconfigure allocation).
    fn add_cl(&self, delta: u32) {
        if delta == 0 {
            return;
        }
        let mut cur = self.packed_state.load(Ordering::Acquire);
        loop {
            let (q, cl, in_use) = unpack_state(cur);
            let next = pack_state(q, cl.saturating_add(delta), in_use);
            match self.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return,
                Err(obs) => cur = obs,
            }
        }
    }
}

/// Queue accounting metadata carried by a queued [`SeatToken`] / [`Permit`] so
/// actual service duration is charged back to the originating virtual queue on
/// completion (upstream `queueset.go:932-940`).
#[derive(Clone, Copy, Debug)]
struct QueueCharge {
    queue_idx: usize,
    dispatched_at: Instant,
    initial_seats: u32,
    total_seats: u32,
}

/// Zero-allocation RAII token transferred across `oneshot` channels on dispatch.
///
/// If dropped before conversion into a [`Permit`] (for example when the waiting
/// task is cancelled concurrently with dispatch or never polls the receiver),
/// it automatically releases its seats and settles queue accounting.
#[derive(Debug)]
struct SeatToken {
    pool: Arc<QueueSetPool>,
    level: Arc<LevelAtomics>,
    seats: u32,
    borrowed_seats: u32,
    queue_charge: Option<QueueCharge>,
}

impl SeatToken {
    fn into_permit(mut self, classification: Classification) -> Permit {
        let seats = core::mem::replace(&mut self.seats, 0);
        let borrowed = core::mem::replace(&mut self.borrowed_seats, 0);
        let queue_charge = self.queue_charge.take();
        Permit {
            pool: Arc::clone(&self.pool),
            level: Arc::clone(&self.level),
            classification,
            seats_held: AtomicU32::new(seats),
            borrowed_held: AtomicU32::new(borrowed),
            is_exempt: false,
            queue_charge,
            service_charged: AtomicBool::new(false),
        }
    }
}

impl Drop for SeatToken {
    fn drop(&mut self) {
        if self.seats > 0 {
            let seats = core::mem::replace(&mut self.seats, 0);
            let borrowed = core::mem::replace(&mut self.borrowed_seats, 0);
            let charge = self.queue_charge.take();
            self.pool
                .release_seats(&self.level, seats, borrowed, false, charge);
        }
    }
}

#[derive(Debug)]
struct QueuedEntry {
    id: u64,
    seats: u32,
    initial_seats: u32,
    raw_final_seats: u32,
    work_units: f64,
    arrival_r: f64,
    enqueued_at: Instant,
    tx: oneshot::Sender<SeatToken>,
}

/// Maximum idle `VecDeque` capacity retained on a [`VirtualQueue`] after a
/// burst drains; larger post-burst buffers are reset to `VecDeque::new()`.
const VIRTUAL_QUEUE_MAX_IDLE_CAP: usize = 32;

#[derive(Debug, Default)]
struct VirtualQueue {
    entries: VecDeque<QueuedEntry>,
    virtual_start: f64,
    queued_work: f64,
    waiting_seats: u32,
    executing_count: u32,
    seats_in_use: u32,
}

impl VirtualQueue {
    #[inline]
    fn is_idle(&self) -> bool {
        self.entries.is_empty() && self.executing_count == 0
    }

    #[inline]
    fn bound_next_dispatch(&mut self) {
        if let Some(head) = self.entries.front() {
            if self.virtual_start < head.arrival_r {
                self.virtual_start = head.arrival_r;
            }
        }
    }

    #[inline]
    fn reclaim_if_empty(&mut self) {
        if self.entries.is_empty() && self.entries.capacity() > VIRTUAL_QUEUE_MAX_IDLE_CAP {
            self.entries = VecDeque::new();
        }
    }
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
        enqueues: usize,
    },
}

#[derive(Debug)]
struct LevelQueueState {
    mode: LevelQueueMode,
    waiting_seats: u32,
}

impl LevelQueueState {
    fn advance_virtual_time(&mut self, now: Instant, effective_cl: u32) {
        if let LevelQueueMode::Queue {
            queues,
            virtual_time,
            last_update,
            ..
        } = &mut self.mode
        {
            let dt = now.saturating_duration_since(*last_update).as_secs_f64();
            if now > *last_update {
                *last_update = now;
            }

            let mut active_queues = 0u32;
            let mut seats_requested = 0u32;
            for q in queues.iter() {
                seats_requested = seats_requested
                    .saturating_add(q.seats_in_use)
                    .saturating_add(q.waiting_seats);
                if !q.is_idle() {
                    active_queues = active_queues.saturating_add(1);
                }
            }

            if active_queues == 0 {
                // All queues idle: losslessly normalize clock to zero to keep
                // `f64` mantissa precision crisp forever.
                if *virtual_time != 0.0 {
                    *virtual_time = 0.0;
                    for q in queues.iter_mut() {
                        q.virtual_start = 0.0;
                    }
                }
                return;
            }

            if dt > 0.0 {
                let effective_rate_seats = seats_requested.min(effective_cl.max(1));
                let rate = f64::from(effective_rate_seats) / f64::from(active_queues);
                *virtual_time += dt * rate;
            }

            if *virtual_time >= VIRTUAL_CLOCK_HIGH_R {
                *virtual_time = (*virtual_time - VIRTUAL_CLOCK_DECREMENT).max(0.0);
                for q in queues.iter_mut() {
                    if q.is_idle() {
                        q.virtual_start = 0.0;
                    } else {
                        q.virtual_start = (q.virtual_start - VIRTUAL_CLOCK_DECREMENT).max(0.0);
                        for entry in &mut q.entries {
                            entry.arrival_r = (entry.arrival_r - VIRTUAL_CLOCK_DECREMENT).max(0.0);
                        }
                    }
                }
            }
        }
    }

    fn min_head_waiting_seats(&self, seat_cap: u32) -> Option<u32> {
        let LevelQueueMode::Queue { queues, .. } = &self.mode else {
            return None;
        };
        let mut min_seats: Option<u32> = None;
        for q in queues {
            if let Some(head) = q.entries.front() {
                let s = effective_dispatch_seats(head, seat_cap);
                min_seats = Some(min_seats.map_or(s, |cur| cur.min(s)));
            }
        }
        min_seats
    }

    fn max_queued_entry_seats(&self) -> u32 {
        let LevelQueueMode::Queue { queues, .. } = &self.mode else {
            return 0;
        };
        let mut max_seats = 0u32;
        for q in queues {
            for e in &q.entries {
                if e.seats > max_seats {
                    max_seats = e.seats;
                }
            }
        }
        max_seats
    }
}

#[derive(Debug)]
struct LevelEntry {
    atomics: Arc<LevelAtomics>,
    qstate: LevelQueueState,
}

#[derive(Debug)]
struct PoolState {
    levels: Vec<LevelEntry>,
    next_level_id: u64,
    next_entry_id: u64,
    borrow_robin: usize,
}

impl PoolState {
    fn find_by_id(&self, id: u64) -> Option<usize> {
        self.levels.iter().position(|e| e.atomics.id == id)
    }

    fn find_active_by_name(&self, name: &str) -> Option<usize> {
        self.levels.iter().position(|e| {
            !e.atomics.quiescing.load(Ordering::Acquire) && e.atomics.name.as_ref() == name
        })
    }
}

/// Persistent coordinator for all priority levels (exempt fast path + limited
/// shuffle-sharded FQSR + dynamic `currentCL` seat borrowing/reclamation) that
/// survives across [`crate::ApfController::reload`] calls without losing active
/// seat accounting or queued waiters.
#[derive(Debug)]
pub(crate) struct QueueSetPool {
    server_total_limit: u32,
    total_pool: AtomicU32,
    unassigned_cl: AtomicU32,
    overdraft_cl: AtomicU32,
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
    ) -> (Arc<Self>, Vec<Arc<LevelAtomics>>) {
        let pool = Arc::new(Self {
            server_total_limit: config.total_concurrency_limit(),
            total_pool: AtomicU32::new(0),
            unassigned_cl: AtomicU32::new(0),
            overdraft_cl: AtomicU32::new(0),
            total_waiting: AtomicU32::new(0),
            state: Mutex::new(PoolState {
                levels: Vec::with_capacity(compiled_levels.len()),
                next_level_id: 1,
                next_entry_id: 1,
                borrow_robin: 0,
            }),
            metrics,
            request_wait_limit: config.request_wait_limit,
            default_retry_after_secs: config.default_retry_after_secs.max(1),
        });
        let handles = pool.reconfigure(compiled_levels);
        (pool, handles)
    }

    /// Reconfigures the persistent pool in place for a new compiled priority
    /// level set, preserving live seat occupancy and queued waiters on every
    /// retained priority level and keeping in-flight permits of removed levels
    /// accounted against the shared global pool until released.
    pub(crate) fn reconfigure(
        self: &Arc<Self>,
        compiled_levels: &[CompiledPriorityLevel],
    ) -> Vec<Arc<LevelAtomics>> {
        let plan = build_reconfigure_plan(compiled_levels, self.server_total_limit);
        let now = Instant::now();
        let handles = {
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let handles = reconfigure_levels_locked(&mut guard, compiled_levels, &plan, now);
            self.reconcile_pool_budget_locked(&mut guard, plan.new_total_pool);
            handles
        };

        if self.total_waiting.load(Ordering::SeqCst) > 0 {
            self.dispatch_waiters();
        }

        handles
    }

    fn reconcile_pool_budget_locked(&self, guard: &mut PoolState, new_total_pool: u32) {
        let old_total_pool = self.total_pool.swap(new_total_pool, Ordering::SeqCst);
        if new_total_pool > old_total_pool {
            self.return_cl_to_pool(new_total_pool - old_total_pool);
        } else if old_total_pool > new_total_pool {
            let mut shrink = old_total_pool - new_total_pool;
            shrink -= self.take_unassigned_cl(shrink);
            for quiescing_only in [true, false] {
                for entry in &guard.levels {
                    if shrink == 0 || entry.atomics.is_exempt {
                        continue;
                    }
                    let is_quiescing = entry.atomics.quiescing.load(Ordering::Acquire);
                    if quiescing_only && !is_quiescing {
                        continue;
                    }
                    // Preserve at least 1 draining seat for a quiescing level that
                    // still has already-queued waiters so it can drain cleanly.
                    let floor = if is_quiescing && entry.atomics.queued() > 0 {
                        1
                    } else {
                        0
                    };
                    shrink -= entry.atomics.try_shrink_cl(shrink, floor);
                }
            }
            if shrink > 0 {
                self.overdraft_cl.fetch_add(shrink, Ordering::SeqCst);
            }
        }

        for entry in &guard.levels {
            if entry.atomics.is_exempt {
                continue;
            }
            let floor = if entry.atomics.quiescing.load(Ordering::Acquire) {
                if entry.atomics.queued() > 0 {
                    entry.atomics.max_cl.load(Ordering::Acquire)
                } else {
                    0
                }
            } else {
                entry.atomics.nominal_cl.load(Ordering::Acquire)
            };
            let cur_cl = entry.atomics.current_cl();
            if cur_cl > floor {
                let taken = entry.atomics.try_shrink_cl(cur_cl - floor, floor);
                if taken > 0 {
                    self.return_cl_to_pool(taken);
                }
            }
        }

        // Clean up already-drained quiescing levels first so their seats enter
        // `unassigned_cl` before restoring active levels.
        self.cleanup_drained_quiescing_locked(guard);

        // P1-1: Restore every active level's protected minimum (`min_cl`) BEFORE
        // topping up lendable nominal seats.
        self.restore_unmet_minimums_locked(guard, None);

        // R6 P1-4: the nominal top-up honors the SAME retiring-waiter guard as
        // `restore_unmet_minimums_locked`. A reload landing between the stages
        // of a staged release (`2 -> 1 tail -> 0`) must not hand the freed seat
        // to an idle replacement level (even when the reload reapplies the same
        // configuration), or a queued wide retiring waiter is stranded. Once
        // every retiring waiter has drained, dispatch restores the minimums.
        if quiescing_waiters_pending(guard) {
            return;
        }
        for entry in &guard.levels {
            if entry.atomics.is_exempt || entry.atomics.quiescing.load(Ordering::Acquire) {
                continue;
            }
            let nominal = entry.atomics.nominal_cl.load(Ordering::Acquire);
            let cur_cl = entry.atomics.current_cl();
            if cur_cl < nominal {
                let give = self.take_unassigned_cl(nominal - cur_cl);
                if give > 0 {
                    entry.atomics.add_cl(give);
                }
            }
        }
    }

    fn cleanup_drained_quiescing_locked(&self, guard: &mut PoolState) {
        guard.levels.retain(|entry| {
            if !entry.atomics.quiescing.load(Ordering::Acquire) {
                return true;
            }
            if entry.atomics.is_exempt {
                return entry.atomics.seats_in_use() > 0;
            }
            let (q, cl, in_use) = unpack_state(entry.atomics.packed_state.load(Ordering::Acquire));
            if q == 0 && in_use == 0 {
                if cl > 0 {
                    let taken = entry.atomics.try_shrink_cl(cl, 0);
                    if taken > 0 {
                        self.return_cl_to_pool(taken);
                    }
                }
                return false;
            }
            true
        });
    }

    /// Distributes `unassigned_cl` to any active (non-quiescing, non-exempt)
    /// level whose `current_cl < min_cl`, restoring protected minimums before
    /// any borrower can claim unassigned seats.
    ///
    /// R5 P1-4: while any quiescing (retiring) level still has already-queued
    /// waiters, freed seats stay in `unassigned_cl` instead of being locked
    /// into an idle replacement level's protected minimum. Seats released in
    /// stages (e.g. a wide waiter shrinking `2 -> 1 tail -> 0`) can then
    /// accumulate up to a draining wide waiter's width. An active level with
    /// real demand still claims its own unmet minimum on demand (Pass A of
    /// [`Self::gather_cl_locked`]), and once every quiescing waiter has been
    /// dispatched (or timed out) the full minimums are restored here.
    fn restore_unmet_minimums_locked(&self, pool_state: &PoolState, skip_idx: Option<usize>) {
        if self.unassigned_cl.load(Ordering::Acquire) == 0 || quiescing_waiters_pending(pool_state)
        {
            return;
        }
        for (idx, entry) in pool_state.levels.iter().enumerate() {
            if skip_idx == Some(idx)
                || entry.atomics.is_exempt
                || entry.atomics.quiescing.load(Ordering::Acquire)
            {
                continue;
            }
            let min_cl = entry.atomics.min_cl.load(Ordering::Acquire);
            let cur_cl = entry.atomics.current_cl();
            if cur_cl < min_cl {
                let give = self.take_unassigned_cl(min_cl - cur_cl);
                if give > 0 {
                    entry.atomics.add_cl(give);
                }
                if self.unassigned_cl.load(Ordering::Acquire) == 0 {
                    break;
                }
            }
        }
    }

    pub(crate) fn level_stats(&self, name: &str) -> Option<PriorityLevelStats> {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let idx = guard.find_active_by_name(name)?;
        guard.levels.get(idx).map(|e| e.atomics.stats())
    }

    pub(crate) fn quiescing_level_count(&self) -> usize {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .levels
            .iter()
            .filter(|e| e.atomics.quiescing.load(Ordering::Acquire))
            .count()
    }

    /// Acquires a [`Permit`] for a classified request, using the lock-free CAS
    /// fast path when uncontended and shuffle-sharded FQSR + borrowing when
    /// contended.
    pub(crate) async fn acquire(
        self: &Arc<Self>,
        level: Arc<LevelAtomics>,
        classification: Classification,
        work: WorkEstimate,
    ) -> Result<Permit, ApfError> {
        // Exempt fast path: zero locks, zero queuing, atomic inflight accounting.
        if level.is_exempt {
            level.packed_state.fetch_add(1, Ordering::AcqRel);
            self.metrics.record_exempt_enter();
            return Ok(Permit {
                pool: Arc::clone(self),
                level,
                classification,
                seats_held: AtomicU32::new(1),
                borrowed_held: AtomicU32::new(0),
                is_exempt: true,
                queue_charge: None,
                service_charged: AtomicBool::new(false),
            });
        }

        let max_achievable = level.max_achievable_cl.load(Ordering::Acquire);
        if max_achievable == 0 {
            return Err(self.reject_error(
                RejectReason::ConcurrencyLimit,
                classification,
                "priority level has zero achievable concurrency limit",
            ));
        }

        let initial_seats = work.effective_initial_seats();
        // P1-3: immediately reject requests wider than `max_achievable_cl`
        // rather than queueing until wait timeout.
        if initial_seats > max_achievable {
            return Err(self.reject_error(
                RejectReason::ConcurrencyLimit,
                classification,
                "request seat width exceeds priority level maximum achievable concurrency",
            ));
        }

        // P2-4: cap tail seats to `max_achievable` (tail latency is extended
        // proportionally by `WorkEstimate::capped_tail` in `finalize_permit`).
        let raw_final_seats = if work.has_tail_phase() {
            work.final_seats
        } else {
            0
        };
        let (effective_final, effective_latency) = work.capped_tail(max_achievable);
        let seats = initial_seats.max(effective_final);

        // Lock-free uncontended CAS fast path within this level's `current_cl`.
        if let Some(borrowed_delta) = self.try_fast_acquire(&level, seats) {
            self.metrics.record_limited_dispatch(seats, borrowed_delta);
            return Ok(Permit {
                pool: Arc::clone(self),
                level,
                classification,
                seats_held: AtomicU32::new(seats),
                borrowed_held: AtomicU32::new(borrowed_delta),
                is_exempt: false,
                queue_charge: None,
                service_charged: AtomicBool::new(false),
            });
        }

        // Contended or borrowing path: attempt immediate atomic acquisition or enqueue.
        // The dispatch `oneshot` is only allocated once a queue slot is
        // actually taken (inside `enqueue_locked`), never for immediate
        // grants or rejections.
        let work_units = compute_work_units(initial_seats, effective_final, effective_latency);
        let enqueued_at = Instant::now();

        match self.try_acquire_or_enqueue(
            &level,
            classification.flow_hash,
            seats,
            initial_seats,
            raw_final_seats,
            work_units,
            enqueued_at,
        ) {
            EnqueueOutcome::Immediate(token) => Ok(token.into_permit(classification)),
            EnqueueOutcome::Rejected(reason, detail) => {
                Err(self.reject_error(reason, classification, detail))
            }
            EnqueueOutcome::Queued {
                entry_id,
                queue_idx,
                rx,
            } => {
                let ticket = QueueTicket {
                    pool: Arc::clone(self),
                    level,
                    queue_idx,
                    entry_id,
                    enqueued_at,
                    active: true,
                };
                Box::pin(self.await_queued_permit(ticket, rx, classification)).await
            }
        }
    }

    async fn await_queued_permit(
        &self,
        mut ticket: QueueTicket,
        mut rx: oneshot::Receiver<SeatToken>,
        classification: Classification,
    ) -> Result<Permit, ApfError> {
        if let Ok(token) = rx.try_recv() {
            ticket.disarm();
            return finish_queued(ticket.enqueued_at, Ok(token.into_permit(classification)));
        }
        let wait_limit = self.request_wait_limit;
        match tokio::time::timeout(wait_limit, rx).await {
            Ok(Ok(token)) => {
                // `metrics.record_dequeue` was already called atomically on
                // dispatch pop (P2-5), so dropping an unpolled receiver never
                // inflates `current_queued`.
                ticket.disarm();
                finish_queued(ticket.enqueued_at, Ok(token.into_permit(classification)))
            }
            Ok(Err(_closed)) => {
                ticket.disarm();
                finish_queued(
                    ticket.enqueued_at,
                    Err(self.reject_error(
                        RejectReason::Closed,
                        classification,
                        "queue closed while awaiting concurrency seat",
                    )),
                )
            }
            Err(_elapsed) => {
                let enqueued_at = ticket.enqueued_at;
                drop(ticket);
                finish_queued(
                    enqueued_at,
                    Err(self.reject_error(
                        RejectReason::Timeout,
                        classification,
                        "request exceeded APF queue wait limit",
                    )),
                )
            }
        }
    }

    /// Lock-free CAS fast path: only acquires when `queued == 0`, not quiescing,
    /// and `in_use + seats <= current_cl`. Since `sum(current_cl) <= total_pool`
    /// and `current_cl <= max_cl`, this can NEVER violate either per-level or
    /// global concurrency bounds.
    fn try_fast_acquire(&self, level: &LevelAtomics, seats: u32) -> Option<u32> {
        if level.quiescing.load(Ordering::Acquire) {
            return None;
        }
        let mut cur = level.packed_state.load(Ordering::Acquire);
        loop {
            let (queued, current_cl, in_use) = unpack_state(cur);
            if queued != 0 {
                return None;
            }
            let next_in_use = in_use.checked_add(seats)?;
            if next_in_use > current_cl {
                return None;
            }
            let next = pack_state(0, current_cl, next_in_use);
            match level.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let nominal = level.nominal_cl.load(Ordering::Acquire);
                    let old_borrowed = in_use.saturating_sub(nominal);
                    let new_borrowed = next_in_use.saturating_sub(nominal);
                    return Some(new_borrowed.saturating_sub(old_borrowed));
                }
                Err(observed) => cur = observed,
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn try_acquire_or_enqueue(
        self: &Arc<Self>,
        level: &Arc<LevelAtomics>,
        flow_hash: u64,
        seats: u32,
        initial_seats: u32,
        raw_final_seats: u32,
        work_units: f64,
        enqueued_at: Instant,
    ) -> EnqueueOutcome {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);

        if level.quiescing.load(Ordering::Acquire) {
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level is quiescing",
            );
        }

        let Some(level_idx) = guard.find_by_id(level.id) else {
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level missing",
            );
        };

        if level.queued() == 0 {
            if let Some(borrowed_delta) =
                self.try_claim_seats_locked(&guard, level_idx, seats, false, false)
            {
                drop(guard);
                self.metrics.record_limited_dispatch(seats, borrowed_delta);
                return EnqueueOutcome::Immediate(SeatToken {
                    pool: Arc::clone(self),
                    level: Arc::clone(level),
                    seats,
                    borrowed_seats: borrowed_delta,
                    queue_charge: None,
                });
            }
        }

        let is_reject = matches!(
            guard.levels.get(level_idx).map(|l| &l.qstate.mode),
            Some(LevelQueueMode::Reject | LevelQueueMode::Exempt) | None
        );
        if is_reject {
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level concurrency limit reached (limitResponse=Reject)",
            );
        }

        // Publish `queued >= 1` and `total_waiting >= 1` in SeqCst order BEFORE
        // re-checking seats (Dekker barrier preventing lost wakeup with
        // concurrent lock-free fast releases).
        level.inc_queued();
        self.total_waiting.fetch_add(1, Ordering::SeqCst);

        if level.queued() == 1 {
            if let Some(borrowed_delta) =
                self.try_claim_seats_locked(&guard, level_idx, seats, true, false)
            {
                self.total_waiting.fetch_sub(1, Ordering::SeqCst);
                drop(guard);
                self.metrics.record_limited_dispatch(seats, borrowed_delta);
                return EnqueueOutcome::Immediate(SeatToken {
                    pool: Arc::clone(self),
                    level: Arc::clone(level),
                    seats,
                    borrowed_seats: borrowed_delta,
                    queue_charge: None,
                });
            }
        }

        let outcome = self.enqueue_locked(
            &mut guard,
            level_idx,
            flow_hash,
            seats,
            initial_seats,
            raw_final_seats,
            work_units,
            enqueued_at,
        );

        // P1-3: after inserting a new entry into its shard queue, immediately
        // attempt dispatch on this level so a newly eligible head that fits
        // idle seats (e.g. a 1-seat arrival in another shard behind a blocked
        // 2-seat head) dispatches right away without waiting for a release.
        if matches!(outcome, EnqueueOutcome::Queued { .. }) {
            const ENQUEUE_DISPATCH_CAP: usize = 8;
            let mut batch: [Option<(oneshot::Sender<SeatToken>, SeatToken)>; ENQUEUE_DISPATCH_CAP] =
                core::array::from_fn(|_| None);
            let mut batch_len = 0usize;
            while batch_len < ENQUEUE_DISPATCH_CAP {
                let Some(dispatched) =
                    self.try_dispatch_one_from_level(&mut guard, level_idx, enqueued_at, false)
                else {
                    break;
                };
                if let Some(slot) = batch.get_mut(batch_len) {
                    *slot = Some(dispatched);
                    batch_len += 1;
                }
            }
            drop(guard);
            for item in batch.iter_mut().take(batch_len) {
                if let Some((dispatched_tx, token)) = item.take() {
                    if let Err(returned_token) = dispatched_tx.send(token) {
                        drop(returned_token);
                    }
                }
            }
            if batch_len == ENQUEUE_DISPATCH_CAP {
                self.dispatch_waiters();
            }
        }

        outcome
    }

    #[allow(clippy::too_many_arguments)]
    fn enqueue_locked(
        &self,
        guard: &mut PoolState,
        level_idx: usize,
        flow_hash: u64,
        seats: u32,
        initial_seats: u32,
        raw_final_seats: u32,
        work_units: f64,
        enqueued_at: Instant,
    ) -> EnqueueOutcome {
        let entry_id = guard.next_entry_id;
        guard.next_entry_id = guard.next_entry_id.wrapping_add(1);

        let Some(entry) = guard.levels.get_mut(level_idx) else {
            self.total_waiting.fetch_sub(1, Ordering::SeqCst);
            return EnqueueOutcome::Rejected(
                RejectReason::ConcurrencyLimit,
                "priority level queue missing",
            );
        };

        let effective_cl = entry.atomics.current_cl().max(1);
        entry.qstate.advance_virtual_time(enqueued_at, effective_cl);

        let chosen = match &mut entry.qstate.mode {
            LevelQueueMode::Queue {
                dealer,
                queue_length_limit,
                queues,
                virtual_time,
                enqueues,
                ..
            } => {
                let hand = dealer.deal(flow_hash);
                let offset = if hand.is_empty() {
                    0
                } else {
                    *enqueues % hand.len()
                };
                *enqueues = enqueues.wrapping_add(1);
                let best = select_best_queue(
                    queues,
                    hand.as_slice(),
                    offset,
                    *queue_length_limit,
                    *virtual_time,
                    work_units,
                );
                best.map(|q_idx| {
                    // Allocated only now that a queue slot is taken.
                    let (tx, rx) = oneshot::channel();
                    if let Some(vq) = queues.get_mut(q_idx) {
                        if vq.is_idle() {
                            vq.virtual_start = *virtual_time;
                        }
                        vq.queued_work += work_units;
                        vq.waiting_seats = vq.waiting_seats.saturating_add(seats);
                        vq.entries.push_back(QueuedEntry {
                            id: entry_id,
                            seats,
                            initial_seats,
                            raw_final_seats,
                            work_units,
                            arrival_r: *virtual_time,
                            enqueued_at,
                            tx,
                        });
                        vq.bound_next_dispatch();
                    }
                    (q_idx, rx)
                })
            }
            LevelQueueMode::Reject | LevelQueueMode::Exempt => None,
        };

        if let Some((queue_idx, rx)) = chosen {
            entry.qstate.waiting_seats = entry.qstate.waiting_seats.saturating_add(seats);
            self.metrics.record_enqueue();
            EnqueueOutcome::Queued {
                entry_id,
                queue_idx,
                rx,
            }
        } else {
            entry.atomics.dec_queued(1);
            self.total_waiting.fetch_sub(1, Ordering::SeqCst);
            EnqueueOutcome::Rejected(
                RejectReason::QueueFull,
                "all shuffle-sharded queues in flow hand reached queueLengthLimit",
            )
        }
    }

    /// Single-authority atomic CAS seat acquisition for slow-path arrivals and
    /// queue dispatch.
    ///
    /// Preserves the global invariant `sum(current_cl) + unassigned_cl == total_pool + overdraft_cl`
    /// and per-level `in_use <= current_cl <= max_cl` at EVERY instruction:
    /// * Never commits via unconditional `fetch_add`; always validates and
    ///   commits on the exact packed atomic word via `compare_exchange_weak`.
    /// * Any seats needed above `current_cl` are FIRST atomically deducted from
    ///   `unassigned_cl` or idle donor levels' `current_cl` (never below donor's
    ///   `min_cl.max(donor.in_use)`), and rolled back on failure or race.
    fn try_claim_seats_locked(
        &self,
        pool_state: &PoolState,
        level_idx: usize,
        seats: u32,
        for_dispatch: bool,
        own_nominal_only: bool,
    ) -> Option<u32> {
        let target = pool_state.levels.get(level_idx)?;
        let level = &target.atomics;
        if level.is_exempt {
            return None;
        }
        // P1-1: distribute any unassigned seats to active levels with unmet
        // protected minimums (`current_cl < min_cl`) before an active level
        // claims seats. Quiescing levels draining already-queued waiters may
        // claim freed draining capacity ahead of restoring idle active minimums.
        if !level.quiescing.load(Ordering::Acquire) {
            self.restore_unmet_minimums_locked(pool_state, None);
        }

        let nominal_cl = level.nominal_cl.load(Ordering::Acquire);
        let min_cl = level.min_cl.load(Ordering::Acquire);
        let max_cl = level.max_cl.load(Ordering::Acquire);

        loop {
            let cur = level.packed_state.load(Ordering::Acquire);
            let (queued, current_cl, in_use) = unpack_state(cur);

            if for_dispatch {
                if queued == 0 {
                    return None;
                }
            } else if queued != 0 {
                return None;
            }

            let next_in_use = in_use.checked_add(seats)?;
            if own_nominal_only && next_in_use > nominal_cl {
                return None;
            }
            if next_in_use > max_cl {
                return None;
            }

            let next_queued = if for_dispatch { queued - 1 } else { queued };
            let deficit = next_in_use.saturating_sub(current_cl);

            if deficit == 0 {
                let next = pack_state(next_queued, current_cl, next_in_use);
                match level.packed_state.compare_exchange_weak(
                    cur,
                    next,
                    Ordering::SeqCst,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        let old_borrowed = in_use.saturating_sub(nominal_cl);
                        let new_borrowed = next_in_use.saturating_sub(nominal_cl);
                        return Some(new_borrowed.saturating_sub(old_borrowed));
                    }
                    Err(_) => continue,
                }
            }

            // Need `deficit` additional `current_cl` seats from unassigned pool or donors.
            let is_wide_or_borrow = next_in_use > nominal_cl;
            let own_min_deficit = min_cl.saturating_sub(current_cl).min(deficit);
            let gathered = self.gather_cl_locked(
                pool_state,
                level_idx,
                deficit,
                own_min_deficit,
                is_wide_or_borrow,
                !own_nominal_only,
            );
            if gathered.total < deficit {
                self.rollback_gathered(pool_state, &gathered);
                return None;
            }

            let next_cl = current_cl.saturating_add(deficit);
            let next = pack_state(next_queued, next_cl, next_in_use);
            match level.packed_state.compare_exchange(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let old_borrowed = in_use.saturating_sub(nominal_cl);
                    let new_borrowed = next_in_use.saturating_sub(nominal_cl);
                    return Some(new_borrowed.saturating_sub(old_borrowed));
                }
                Err(_) => {
                    // Concurrent fast-path acquire/release changed `packed_state`:
                    // roll back gathered seats and re-evaluate cleanly.
                    self.rollback_gathered(pool_state, &gathered);
                }
            }
        }
    }

    fn gather_cl_locked(
        &self,
        pool_state: &PoolState,
        target_idx: usize,
        deficit: u32,
        own_min_deficit: u32,
        allow_deadlock_break: bool,
        allow_borrowing_from_nominal: bool,
    ) -> GatheredSeats {
        let mut gathered = GatheredSeats::default();
        let mut need = deficit;

        let target_is_quiescing = pool_state
            .levels
            .get(target_idx)
            .is_some_and(|e| e.atomics.quiescing.load(Ordering::Acquire));

        // P1-1: restore any other active level's unmet protected minimums from
        // `unassigned_cl` first, and reserve `sum_other_unmet_min_cl` so an
        // active borrower can NEVER claim seats owed to another level's `min_cl`.
        // Quiescing levels draining already-queued waiters may claim unassigned
        // capacity freed during drain ahead of restoring idle active minimums.
        let mut sum_other_unmet_min_cl = 0u32;
        if !target_is_quiescing {
            self.restore_unmet_minimums_locked(pool_state, Some(target_idx));
            for (idx, entry) in pool_state.levels.iter().enumerate() {
                if idx == target_idx
                    || entry.atomics.is_exempt
                    || entry.atomics.quiescing.load(Ordering::Acquire)
                {
                    continue;
                }
                let min_cl = entry.atomics.min_cl.load(Ordering::Acquire);
                let cur_cl = entry.atomics.current_cl();
                sum_other_unmet_min_cl =
                    sum_other_unmet_min_cl.saturating_add(min_cl.saturating_sub(cur_cl));
            }
        }

        // Pass A: unassigned pool capacity first (honoring other levels' unmet `min_cl`).
        let mut from_unassigned = 0u32;
        if own_min_deficit > 0 {
            let take = self.take_unassigned_cl(own_min_deficit.min(need));
            from_unassigned = from_unassigned.saturating_add(take);
            need -= take;
        }
        if need > 0 {
            let take = self.take_unassigned_cl_leaving(need, sum_other_unmet_min_cl);
            from_unassigned = from_unassigned.saturating_add(take);
            need -= take;
        }
        if from_unassigned > 0 {
            gathered.from_unassigned = from_unassigned;
            gathered.total = gathered.total.saturating_add(from_unassigned);
        }
        if need == 0 {
            return gathered;
        }

        // Pass B: reclaim idle borrowed seats (`current_cl > nominal_cl`) from other levels.
        for (idx, entry) in pool_state.levels.iter().enumerate() {
            if need == 0 {
                break;
            }
            if idx == target_idx || entry.atomics.is_exempt {
                continue;
            }
            let floor = if entry.atomics.quiescing.load(Ordering::Acquire) {
                if entry.atomics.queued() > 0 {
                    // Preserve draining capacity for already-queued waiters on a quiescing level.
                    continue;
                }
                0
            } else {
                entry.atomics.nominal_cl.load(Ordering::Acquire)
            };
            let taken = entry.atomics.try_shrink_cl(need, floor);
            if taken > 0 {
                gathered.record_donor(idx, taken);
                need -= taken;
            }
        }
        if need == 0 || !allow_borrowing_from_nominal {
            return gathered;
        }

        // Pass C: borrow idle lendable seats from donors whose own demand is satisfied.
        for (idx, entry) in pool_state.levels.iter().enumerate() {
            if need == 0 {
                break;
            }
            if idx == target_idx
                || entry.atomics.is_exempt
                || entry.atomics.quiescing.load(Ordering::Acquire)
            {
                continue;
            }
            let nominal = entry.atomics.nominal_cl.load(Ordering::Acquire);
            let min_cl = entry.atomics.min_cl.load(Ordering::Acquire);
            let (_, _, donor_in_use) =
                unpack_state(entry.atomics.packed_state.load(Ordering::Acquire));
            // Respect donor's own non-wide demand (up to `nominal_cl`).
            let demand_floor = donor_in_use
                .saturating_add(entry.qstate.waiting_seats)
                .min(nominal);
            let floor = min_cl.max(demand_floor);
            let taken = entry.atomics.try_shrink_cl(need, floor);
            if taken > 0 {
                gathered.record_donor(idx, taken);
                need -= taken;
            }
        }
        if need == 0 || !allow_deadlock_break {
            return gathered;
        }

        Self::gather_pass_d_deadlock_break_locked(pool_state, target_idx, &mut need, &mut gathered);

        gathered
    }

    /// Pass D (P1-3 / R4 P1-4 wide-request deadlock breaker): if lendable or
    /// quiescing levels hold queued wide requests while idle seats sit unused,
    /// allow borrowing a donor's idle seats (still strictly honoring an active
    /// donor's `min_cl` and `in_use`, or `in_use == 0` for a quiescing donor)
    /// when that donor cannot currently dispatch any shard head on its own
    /// seats.
    fn gather_pass_d_deadlock_break_locked(
        pool_state: &PoolState,
        target_idx: usize,
        need: &mut u32,
        gathered: &mut GatheredSeats,
    ) {
        let num_levels = pool_state.levels.len();
        for offset in 1..num_levels {
            if *need == 0 {
                break;
            }
            let idx = (target_idx + offset) % num_levels;
            let Some(entry) = pool_state.levels.get(idx) else {
                continue;
            };
            if entry.atomics.is_exempt {
                continue;
            }
            let is_quiescing = entry.atomics.quiescing.load(Ordering::Acquire);
            let nominal = entry.atomics.nominal_cl.load(Ordering::Acquire);
            let min_cl = entry.atomics.min_cl.load(Ordering::Acquire);
            let (_, donor_cl, donor_in_use) =
                unpack_state(entry.atomics.packed_state.load(Ordering::Acquire));

            let floor = if is_quiescing {
                if donor_in_use != 0 || donor_cl == 0 {
                    continue;
                }
                let donor_seat_cap = entry.atomics.max_cl.load(Ordering::Acquire);
                let donor_blocked = entry
                    .qstate
                    .min_head_waiting_seats(donor_seat_cap)
                    .is_none_or(|min_h| min_h > donor_cl);
                if !donor_blocked {
                    continue;
                }
                0
            } else {
                let donor_seat_cap = entry
                    .atomics
                    .max_achievable_cl
                    .load(Ordering::Acquire)
                    .min(entry.atomics.max_cl.load(Ordering::Acquire));
                let donor_head_blocked = entry
                    .qstate
                    .min_head_waiting_seats(donor_seat_cap)
                    .is_some_and(|min_h| {
                        min_h > nominal && donor_in_use.saturating_add(min_h) > donor_cl
                    });
                if !donor_head_blocked {
                    continue;
                }
                min_cl
            };

            let taken = entry.atomics.try_shrink_cl(*need, floor);
            if taken > 0 {
                gathered.record_donor(idx, taken);
                *need -= taken;
            }
        }
    }

    fn rollback_gathered(&self, pool_state: &PoolState, gathered: &GatheredSeats) {
        if gathered.from_unassigned > 0 {
            self.return_cl_to_pool(gathered.from_unassigned);
        }
        for (idx, amount) in gathered.donors.iter() {
            if let Some(entry) = pool_state.levels.get(idx) {
                entry.atomics.add_cl(amount);
            } else {
                self.return_cl_to_pool(amount);
            }
        }
    }

    fn take_unassigned_cl(&self, max_need: u32) -> u32 {
        self.take_unassigned_cl_leaving(max_need, 0)
    }

    fn take_unassigned_cl_leaving(&self, max_need: u32, reserve: u32) -> u32 {
        if max_need == 0 {
            return 0;
        }
        let mut cur = self.unassigned_cl.load(Ordering::Acquire);
        loop {
            let avail = cur.saturating_sub(reserve);
            let take = avail.min(max_need);
            if take == 0 {
                return 0;
            }
            match self.unassigned_cl.compare_exchange_weak(
                cur,
                cur - take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(obs) => cur = obs,
            }
        }
    }

    fn return_cl_to_pool(&self, mut amount: u32) {
        while amount > 0 {
            let od = self.overdraft_cl.load(Ordering::Acquire);
            if od == 0 {
                self.unassigned_cl.fetch_add(amount, Ordering::AcqRel);
                return;
            }
            let pay = amount.min(od);
            if self
                .overdraft_cl
                .compare_exchange_weak(od, od - pay, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                amount -= pay;
            }
        }
    }

    /// Charges actual main-phase service duration back to the originating
    /// virtual queue (P2-3, matching upstream `queueset.go:932-940`).
    fn settle_queue_service_locked(
        pool_state: &mut PoolState,
        level_id: u64,
        charge: QueueCharge,
        release_queue_seats: bool,
        now: Instant,
    ) {
        let Some(level_idx) = pool_state.find_by_id(level_id) else {
            return;
        };
        let Some(entry) = pool_state.levels.get_mut(level_idx) else {
            return;
        };
        let effective_cl = entry.atomics.current_cl().max(1);
        entry.qstate.advance_virtual_time(now, effective_cl);

        if let LevelQueueMode::Queue { queues, .. } = &mut entry.qstate.mode {
            if let Some(vq) = queues.get_mut(charge.queue_idx) {
                let actual_secs = now
                    .saturating_duration_since(charge.dispatched_at)
                    .as_secs_f64();
                let adjustment = f64::from(charge.initial_seats)
                    * (ESTIMATED_SERVICE_DURATION_SECS - actual_secs);
                vq.virtual_start = (vq.virtual_start - adjustment).max(0.0);
                if release_queue_seats {
                    vq.executing_count = vq.executing_count.saturating_sub(1);
                    vq.seats_in_use = vq.seats_in_use.saturating_sub(charge.total_seats);
                }
                vq.bound_next_dispatch();
            }
        }
    }

    fn settle_queue_seats_only_locked(
        pool_state: &mut PoolState,
        level_id: u64,
        charge: QueueCharge,
    ) {
        let Some(level_idx) = pool_state.find_by_id(level_id) else {
            return;
        };
        let Some(entry) = pool_state.levels.get_mut(level_idx) else {
            return;
        };
        if let LevelQueueMode::Queue { queues, .. } = &mut entry.qstate.mode {
            if let Some(vq) = queues.get_mut(charge.queue_idx) {
                vq.executing_count = vq.executing_count.saturating_sub(1);
                vq.seats_in_use = vq.seats_in_use.saturating_sub(charge.total_seats);
            }
        }
    }

    /// Charges main-phase service duration early (when transitioning into a
    /// tail phase) without yet releasing the queue's seat tracking.
    fn charge_main_phase(&self, level: &LevelAtomics, charge: QueueCharge) {
        let now = Instant::now();
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        Self::settle_queue_service_locked(&mut guard, level.id, charge, false, now);
    }

    /// Releases `seats` from `level` and wakes waiting owners (first) and
    /// borrowers (second) without re-entering the lock on delivery failure.
    fn release_seats(
        self: &Arc<Self>,
        level: &Arc<LevelAtomics>,
        seats: u32,
        borrowed_seats: u32,
        is_exempt: bool,
        queue_charge: Option<QueueCharge>,
    ) {
        self.release_seats_inner(level, seats, borrowed_seats, is_exempt, queue_charge, true);
    }

    fn release_seats_inner(
        self: &Arc<Self>,
        level: &Arc<LevelAtomics>,
        seats: u32,
        borrowed_seats: u32,
        is_exempt: bool,
        queue_charge: Option<QueueCharge>,
        charge_service_duration: bool,
    ) {
        if seats == 0 {
            return;
        }

        if is_exempt {
            let prev = level.packed_state.fetch_sub(1, Ordering::AcqRel);
            self.metrics.record_exempt_exit();
            if prev <= 1 && level.quiescing.load(Ordering::Acquire) {
                let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                self.cleanup_drained_quiescing_locked(&mut guard);
            }
            return;
        }

        let nominal = level.nominal_cl.load(Ordering::Acquire);
        let max_cl = level.max_cl.load(Ordering::Acquire);
        let mut cur = level.packed_state.load(Ordering::Acquire);
        let (prev_queued, freed_cl) = loop {
            let (q, cl, in_use) = unpack_state(cur);
            let new_in_use = in_use.saturating_sub(seats);
            let is_quiescing = level.quiescing.load(Ordering::Acquire);
            let new_cl = if is_quiescing {
                if q > 0 {
                    // P1-2: preserve draining capacity while already-queued
                    // waiters remain on a quiescing level.
                    cl.min(max_cl).max(new_in_use)
                } else {
                    new_in_use
                }
            } else if cl > nominal {
                // Immediately release idle borrowed `current_cl` back to pool so
                // reclaiming owners win without fast-path stealing.
                nominal.max(new_in_use)
            } else {
                cl
            };
            let freed = cl.saturating_sub(new_cl);
            let next = pack_state(q, new_cl, new_in_use);
            match level.packed_state.compare_exchange_weak(
                cur,
                next,
                Ordering::SeqCst,
                Ordering::Acquire,
            ) {
                Ok(_) => break (q, freed),
                Err(obs) => cur = obs,
            }
        };

        if freed_cl > 0 {
            self.return_cl_to_pool(freed_cl);
        }

        self.metrics.record_seats_released(seats, borrowed_seats);

        if let Some(charge) = queue_charge {
            let now = Instant::now();
            let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if charge_service_duration {
                Self::settle_queue_service_locked(&mut guard, level.id, charge, true, now);
            } else {
                Self::settle_queue_seats_only_locked(&mut guard, level.id, charge);
            }
            drop(guard);
            if prev_queued != 0 || freed_cl > 0 || self.total_waiting.load(Ordering::SeqCst) > 0 {
                self.dispatch_waiters();
            }
            return;
        }

        if prev_queued == 0 && freed_cl == 0 && self.total_waiting.load(Ordering::SeqCst) == 0 {
            return;
        }

        self.dispatch_waiters();
    }

    fn cancel_queued_entry(
        &self,
        level: &Arc<LevelAtomics>,
        queue_idx: usize,
        entry_id: u64,
    ) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(level_idx) = guard.find_by_id(level.id) else {
            return false;
        };
        let removed = remove_entry_by_id(&mut guard, level_idx, queue_idx, entry_id);

        if removed {
            level.dec_queued(1);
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
        self.cleanup_drained_quiescing_locked(guard);

        let num_levels = guard.levels.len();
        if num_levels == 0 {
            return 0;
        }
        let mut batch_len = 0usize;

        // Pass 0 (R4 P1-4): drain already-queued waiters on quiescing levels in
        // round-robin order BEFORE restoring idle active minimums from freed
        // draining capacity, so two retiring levels with wide waiters both drain
        // cleanly even when replacement levels are non-lendable.
        self.dispatch_round_robin_locked(guard, batch, &mut batch_len, now, true);

        self.restore_unmet_minimums_locked(guard, None);

        // Pass 1: reclaiming owners (`seats_in_use < nominal_cl`) first.
        let mut progress = true;
        while progress && batch_len < N {
            progress = false;
            for idx in 0..num_levels {
                if batch_len >= N {
                    break;
                }
                let skip = match guard.levels.get(idx) {
                    Some(entry) => {
                        let a = &entry.atomics;
                        a.is_exempt
                            || a.queued() == 0
                            || a.seats_in_use() >= a.nominal_cl.load(Ordering::Acquire)
                    }
                    None => true,
                };
                if skip {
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

        // Pass 2: all waiting levels (including borrowing & wide deadlock breaker), round-robin.
        self.dispatch_round_robin_locked(guard, batch, &mut batch_len, now, false);

        self.cleanup_drained_quiescing_locked(guard);
        self.restore_unmet_minimums_locked(guard, None);

        batch_len
    }

    fn dispatch_round_robin_locked<const N: usize>(
        self: &Arc<Self>,
        guard: &mut PoolState,
        batch: &mut [Option<(oneshot::Sender<SeatToken>, SeatToken)>; N],
        batch_len: &mut usize,
        now: Instant,
        quiescing_only: bool,
    ) {
        let num_levels = guard.levels.len();
        if num_levels == 0 {
            return;
        }
        let mut progress = true;
        while progress && *batch_len < N {
            progress = false;
            let start = guard.borrow_robin % num_levels;
            for offset in 0..num_levels {
                if *batch_len >= N {
                    break;
                }
                let idx = (start + offset) % num_levels;
                let skip = match guard.levels.get(idx) {
                    Some(entry) => {
                        entry.atomics.is_exempt
                            || entry.atomics.queued() == 0
                            || (quiescing_only && !entry.atomics.quiescing.load(Ordering::Acquire))
                    }
                    None => true,
                };
                if skip {
                    continue;
                }
                if let Some(dispatched) = self.try_dispatch_one_from_level(guard, idx, now, false) {
                    if let Some(slot) = batch.get_mut(*batch_len) {
                        *slot = Some(dispatched);
                        *batch_len += 1;
                        guard.borrow_robin = (idx + 1) % num_levels;
                        progress = true;
                    }
                }
            }
        }
    }

    fn try_dispatch_one_from_level(
        self: &Arc<Self>,
        pool_state: &mut PoolState,
        level_idx: usize,
        now: Instant,
        own_nominal_only: bool,
    ) -> Option<(oneshot::Sender<SeatToken>, SeatToken)> {
        let level_arc = Arc::clone(&pool_state.levels.get(level_idx)?.atomics);
        let effective_cl = level_arc.current_cl().max(1);

        {
            let entry = pool_state.levels.get_mut(level_idx)?;
            entry.qstate.advance_virtual_time(now, effective_cl);
            let closed_removed = prune_closed_heads(&mut entry.qstate, &self.metrics);
            if closed_removed > 0 {
                level_arc.dec_queued(closed_removed);
                self.total_waiting
                    .fetch_sub(closed_removed, Ordering::SeqCst);
            }
        }

        // Re-evaluate tail seat cap against current level limits at dispatch time
        // so live reloads shrinking concurrency don't strand queued mutating requests.
        let seat_cap = if level_arc.quiescing.load(Ordering::Acquire) {
            level_arc.max_cl.load(Ordering::Acquire)
        } else {
            level_arc
                .max_achievable_cl
                .load(Ordering::Acquire)
                .min(level_arc.max_cl.load(Ordering::Acquire))
        };

        // R4 P1-5: always attempt the overall lowest-VFT head first (borrowing if
        // needed). If it still cannot fit after gathering seats, fall back to the
        // lowest-VFT shard head with strictly smaller width so an idle seat never
        // goes unused while a narrower eligible request is queued.
        let mut max_seats: Option<u32> = None;
        let (best_q, dispatch_seats, borrowed_delta) = loop {
            let (cand_q, cand_seats) = {
                let entry = pool_state.levels.get(level_idx)?;
                select_dispatch_queue(&entry.qstate, seat_cap, max_seats)
            }?;

            if let Some(borrowed_delta) = self.try_claim_seats_locked(
                pool_state,
                level_idx,
                cand_seats,
                true,
                own_nominal_only,
            ) {
                break (cand_q, cand_seats, borrowed_delta);
            }

            if own_nominal_only || cand_seats <= 1 {
                return None;
            }
            // R5 P1-5: a narrower head may bypass this (lower-VFT) head only
            // when the head could not run even if this level's own executing
            // requests all finished. A head blocked ONLY by this level's own
            // `in_use` keeps its seats: freed seats accumulate up to its width
            // (upstream `queueset.go` `canAccommodateSeatsLocked`), so
            // staggered narrow completions can never starve it.
            if self.head_waits_for_own_seats_locked(pool_state, level_idx, cand_seats) {
                return None;
            }
            max_seats = Some(cand_seats - 1);
        };

        let popped = pop_selected_head(pool_state, level_idx, best_q, dispatch_seats)?;

        self.total_waiting.fetch_sub(1, Ordering::SeqCst);
        // P2-5: decrement `current_queued` atomically when popped from queue.
        self.metrics
            .record_dequeue(now.saturating_duration_since(popped.enqueued_at));
        self.metrics
            .record_limited_dispatch(dispatch_seats, borrowed_delta);

        let token = SeatToken {
            pool: Arc::clone(self),
            level: level_arc,
            seats: dispatch_seats,
            borrowed_seats: borrowed_delta,
            queue_charge: Some(QueueCharge {
                queue_idx: best_q,
                dispatched_at: now,
                initial_seats: popped.initial_seats,
                total_seats: dispatch_seats,
            }),
        };
        Some((popped.tx, token))
    }

    /// Whether a queued head of width `needed` that failed to claim seats is
    /// blocked only by this level's own executing requests: it would fit in
    /// `current_cl` plus the seats gatherable right now (dry run, rolled back)
    /// once `in_use` drained to zero. Such a feasible head must not be bypassed
    /// by narrower heads; a head that cannot fit even with this level idle
    /// (infeasible-when-idle) never blocks narrower shards. Requires
    /// `in_use > 0`, so a blocked head always makes progress once the level's
    /// own executing requests finish.
    fn head_waits_for_own_seats_locked(
        &self,
        pool_state: &PoolState,
        level_idx: usize,
        needed: u32,
    ) -> bool {
        let Some(entry) = pool_state.levels.get(level_idx) else {
            return false;
        };
        let level = &entry.atomics;
        let (_, current_cl, in_use) = unpack_state(level.packed_state.load(Ordering::Acquire));
        if in_use == 0 || needed > level.max_cl.load(Ordering::Acquire) {
            return false;
        }
        let extra = needed.saturating_sub(current_cl);
        if extra == 0 {
            return true;
        }
        let nominal_cl = level.nominal_cl.load(Ordering::Acquire);
        let own_min_deficit = level
            .min_cl
            .load(Ordering::Acquire)
            .saturating_sub(current_cl)
            .min(extra);
        let gathered = self.gather_cl_locked(
            pool_state,
            level_idx,
            extra,
            own_min_deficit,
            needed > nominal_cl,
            true,
        );
        let feasible = gathered.total >= extra;
        self.rollback_gathered(pool_state, &gathered);
        feasible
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

#[derive(Default)]
struct GatheredSeats {
    from_unassigned: u32,
    donors: DonorList,
    total: u32,
}

impl GatheredSeats {
    fn record_donor(&mut self, idx: usize, amount: u32) {
        self.donors.record(idx, amount);
        self.total = self.total.saturating_add(amount);
    }
}

/// Donor levels held inline before spilling to the heap (the bootstrap
/// configuration has 8 priority levels).
const INLINE_DONORS: usize = 8;

/// Insertion-ordered `(level index, seats)` donor list for [`GatheredSeats`].
///
/// The first [`INLINE_DONORS`] distinct donors live inline, so seat gathering
/// and feasibility probes (`head_waits_for_own_seats_locked`) allocate nothing
/// on the pool lock; further donors spill into a `Vec`.
#[derive(Default)]
struct DonorList {
    inline: [(usize, u32); INLINE_DONORS],
    len: usize,
    spill: Vec<(usize, u32)>,
}

impl DonorList {
    /// Adds `amount` to donor `idx`, appending it if not yet recorded.
    fn record(&mut self, idx: usize, amount: u32) {
        let len = self.len;
        if let Some((_, prev)) = self
            .inline
            .iter_mut()
            .take(len)
            .chain(self.spill.iter_mut())
            .find(|(i, _)| *i == idx)
        {
            *prev = prev.saturating_add(amount);
        } else if let Some(slot) = self.inline.get_mut(len) {
            *slot = (idx, amount);
            self.len = len + 1;
        } else {
            self.spill.push((idx, amount));
        }
    }

    /// Recorded donors in insertion order.
    fn iter(&self) -> impl Iterator<Item = (usize, u32)> + '_ {
        self.inline
            .iter()
            .take(self.len)
            .chain(self.spill.iter())
            .copied()
    }
}

enum EnqueueOutcome {
    Immediate(SeatToken),
    Queued {
        entry_id: u64,
        queue_idx: usize,
        rx: oneshot::Receiver<SeatToken>,
    },
    Rejected(RejectReason, &'static str),
}

struct QueueTicket {
    pool: Arc<QueueSetPool>,
    level: Arc<LevelAtomics>,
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
            .cancel_queued_entry(&self.level, self.queue_idx, self.entry_id)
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
/// back to its priority level, charges actual service duration back to its
/// virtual queue (if queued), and wakes waiting requests (owners first).
/// For long-lived streaming watches with **watch-init seats**, call
/// [`Permit::finish_watch_init`] once the initial snapshot has been sent to
/// immediately drop seat occupancy to `0` while retaining the [`Classification`]
/// and HTTP response headers.
#[derive(Debug)]
pub struct Permit {
    pool: Arc<QueueSetPool>,
    level: Arc<LevelAtomics>,
    classification: Classification,
    seats_held: AtomicU32,
    borrowed_held: AtomicU32,
    is_exempt: bool,
    queue_charge: Option<QueueCharge>,
    service_charged: AtomicBool,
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

    fn take_borrowed(&self, max_take: u32) -> u32 {
        if max_take == 0 {
            return 0;
        }
        let mut cur = self.borrowed_held.load(Ordering::Acquire);
        loop {
            let take = cur.min(max_take);
            if take == 0 {
                return 0;
            }
            match self.borrowed_held.compare_exchange_weak(
                cur,
                cur - take,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return take,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Immediately releases all **watch-init seats** (`seats_held -> 0`) once a
    /// watch transitions from its initial snapshot/LIST phase into streaming.
    ///
    /// Safe to call multiple times (subsequent calls are no-ops).
    pub fn finish_watch_init(&self) {
        let prev = self.seats_held.swap(0, Ordering::AcqRel);
        if prev > 0 {
            let prev_borrowed = self.borrowed_held.swap(0, Ordering::AcqRel);
            let should_charge = !self.service_charged.swap(true, Ordering::AcqRel);
            self.pool.release_seats_inner(
                &self.level,
                prev,
                prev_borrowed,
                self.is_exempt,
                self.queue_charge,
                should_charge,
            );
        }
    }

    /// Records completion of the primary handler phase for virtual-time
    /// accounting (used before entering an `additional_latency` tail phase).
    pub(crate) fn mark_main_phase_finished(&self) {
        if let Some(charge) = self.queue_charge {
            if !self.service_charged.swap(true, Ordering::AcqRel) {
                self.pool.charge_main_phase(&self.level, charge);
            }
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
                    let released_borrowed = if final_seats == 0 {
                        self.borrowed_held.swap(0, Ordering::AcqRel)
                    } else {
                        self.take_borrowed(delta)
                    };
                    // Do not release queue executing_count yet if `final_seats > 0`;
                    // the final `Drop` will settle queue seat tracking.
                    let charge = if final_seats == 0 {
                        self.queue_charge
                    } else {
                        None
                    };
                    let should_charge =
                        final_seats == 0 && !self.service_charged.swap(true, Ordering::AcqRel);
                    self.pool.release_seats_inner(
                        &self.level,
                        delta,
                        released_borrowed,
                        false,
                        charge,
                        should_charge,
                    );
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
            let remaining_borrowed = *self.borrowed_held.get_mut();
            *self.borrowed_held.get_mut() = 0;
            let should_charge = !self.service_charged.swap(true, Ordering::AcqRel);
            self.pool.release_seats_inner(
                &self.level,
                remaining,
                remaining_borrowed,
                self.is_exempt,
                self.queue_charge,
                should_charge,
            );
        }
    }
}

struct ReconfigurePlan {
    nominal_limits: Vec<u32>,
    lendables: Vec<u32>,
    borrowables: Vec<u32>,
    total_lendable_all: u32,
    new_total_pool: u32,
}

impl ReconfigurePlan {
    fn level_params(&self, idx: usize) -> (u32, u32, u32, u32) {
        let nominal_cl = self.nominal_limits.get(idx).copied().unwrap_or(0);
        let max_lendable = self.lendables.get(idx).copied().unwrap_or(0);
        let max_borrowable = self.borrowables.get(idx).copied().unwrap_or(0);
        let other_lendable = self.total_lendable_all.saturating_sub(max_lendable);
        let max_achievable = nominal_cl
            .saturating_add(max_borrowable.min(other_lendable))
            .min(self.new_total_pool)
            .min(MAX_PACKED_SEATS);
        (nominal_cl, max_lendable, max_borrowable, max_achievable)
    }
}

fn build_reconfigure_plan(
    compiled_levels: &[CompiledPriorityLevel],
    server_total_limit: u32,
) -> ReconfigurePlan {
    let nominal_limits = compute_nominal_limits(compiled_levels, server_total_limit);

    let mut lendables = vec![0u32; compiled_levels.len()];
    let mut borrowables = vec![0u32; compiled_levels.len()];
    let mut total_lendable_all = 0u32;
    let mut new_total_pool = 0u32;

    // Include both limited nominal seats and exempt lendable seats in the
    // shared pool and `total_lendable_all`.
    for (idx, (pl, &nominal_cl)) in compiled_levels.iter().zip(&nominal_limits).enumerate() {
        match pl.kind {
            CompiledPriorityLevelKind::Exempt {
                lendable_percent, ..
            } => {
                let max_lendable = mul_percent_round(nominal_cl, lendable_percent).min(nominal_cl);
                if let Some(slot) = lendables.get_mut(idx) {
                    *slot = max_lendable;
                }
                total_lendable_all = total_lendable_all.saturating_add(max_lendable);
                new_total_pool = new_total_pool.saturating_add(max_lendable);
            }
            CompiledPriorityLevelKind::Limited {
                lendable_percent, ..
            } => {
                let max_lendable = mul_percent_round(nominal_cl, lendable_percent).min(nominal_cl);
                if let Some(slot) = lendables.get_mut(idx) {
                    *slot = max_lendable;
                }
                total_lendable_all = total_lendable_all.saturating_add(max_lendable);
                new_total_pool = new_total_pool.saturating_add(nominal_cl);
            }
        }
    }

    for (idx, (pl, &nominal_cl)) in compiled_levels.iter().zip(&nominal_limits).enumerate() {
        if let CompiledPriorityLevelKind::Limited {
            borrowing_limit_percent,
            ..
        } = pl.kind
        {
            let max_borrow_cap = new_total_pool.saturating_sub(nominal_cl);
            let max_borrowable = match borrowing_limit_percent {
                None => max_borrow_cap,
                Some(pct) => mul_percent_round(nominal_cl, pct).min(max_borrow_cap),
            };
            if let Some(slot) = borrowables.get_mut(idx) {
                *slot = max_borrowable;
            }
        }
    }

    ReconfigurePlan {
        nominal_limits,
        lendables,
        borrowables,
        total_lendable_all,
        new_total_pool,
    }
}

fn reconfigure_levels_locked(
    guard: &mut PoolState,
    compiled_levels: &[CompiledPriorityLevel],
    plan: &ReconfigurePlan,
    now: Instant,
) -> Vec<Arc<LevelAtomics>> {
    let desired_names: BTreeMap<&str, usize> = compiled_levels
        .iter()
        .enumerate()
        .map(|(i, pl)| (pl.name.as_ref(), i))
        .collect();
    let mut handles: Vec<Option<Arc<LevelAtomics>>> = vec![None; compiled_levels.len()];

    for entry in &mut guard.levels {
        let Some(&new_idx) = desired_names.get(entry.atomics.name.as_ref()) else {
            mark_quiescing(entry);
            continue;
        };
        let Some(pl) = compiled_levels.get(new_idx) else {
            mark_quiescing(entry);
            continue;
        };
        if entry.atomics.is_exempt != pl.is_exempt()
            || handles.get(new_idx).is_some_and(Option::is_some)
        {
            mark_quiescing(entry);
            continue;
        }

        let (nominal_cl, max_lendable, max_borrowable, max_achievable) = plan.level_params(new_idx);
        entry.atomics.quiescing.store(false, Ordering::Release);
        update_level_limits(
            &entry.atomics,
            pl,
            nominal_cl,
            max_lendable,
            max_borrowable,
            max_achievable,
            plan.new_total_pool,
        );
        reconfigure_queue_mode(&mut entry.qstate, pl, now);
        if let Some(slot) = handles.get_mut(new_idx) {
            *slot = Some(Arc::clone(&entry.atomics));
        }
    }

    for (idx, pl) in compiled_levels.iter().enumerate() {
        if handles.get(idx).is_some_and(Option::is_some) {
            continue;
        }
        let (nominal_cl, max_lendable, max_borrowable, max_achievable) = plan.level_params(idx);
        let id = guard.next_level_id;
        guard.next_level_id = guard.next_level_id.wrapping_add(1);

        let (atomics, qstate) = build_level_runtime(
            id,
            pl,
            nominal_cl,
            max_lendable,
            max_borrowable,
            max_achievable,
            plan.new_total_pool,
            now,
        );
        let arc = Arc::new(atomics);
        guard.levels.push(LevelEntry {
            atomics: Arc::clone(&arc),
            qstate,
        });
        if let Some(slot) = handles.get_mut(idx) {
            *slot = Some(arc);
        }
    }

    handles.into_iter().flatten().collect()
}

fn mark_quiescing(entry: &mut LevelEntry) {
    if entry.atomics.quiescing.swap(true, Ordering::AcqRel) {
        return;
    }
    let prev_nominal = entry.atomics.nominal_cl.load(Ordering::Acquire);
    let prev_max = entry.atomics.max_cl.load(Ordering::Acquire);
    // P1-2: preserve dispatch capacity (`>= 1` / previous nominal up to draining
    // completion) so already-queued waiters drain cleanly while `quiescing = true`
    // and `max_achievable_cl = 0` close the level to all new arrivals.
    let drain_cl = if entry.atomics.is_exempt {
        0
    } else {
        let max_queued = entry.qstate.max_queued_entry_seats();
        prev_nominal
            .max(max_queued)
            .max(1)
            .min(prev_max.max(prev_nominal).max(1))
            .min(MAX_PACKED_SEATS)
    };
    entry.atomics.nominal_cl.store(0, Ordering::Release);
    entry.atomics.min_cl.store(0, Ordering::Release);
    entry.atomics.max_cl.store(drain_cl, Ordering::Release);
    entry.atomics.max_lendable.store(0, Ordering::Release);
    entry.atomics.max_borrowable.store(0, Ordering::Release);
    entry.atomics.max_achievable_cl.store(0, Ordering::Release);
}

#[allow(clippy::too_many_arguments)]
fn update_level_limits(
    atomics: &LevelAtomics,
    pl: &CompiledPriorityLevel,
    nominal_cl: u32,
    max_lendable: u32,
    max_borrowable: u32,
    max_achievable: u32,
    total_pool: u32,
) {
    match pl.kind {
        CompiledPriorityLevelKind::Exempt {
            lendable_percent, ..
        } => {
            let lendable = mul_percent_round(nominal_cl, lendable_percent).min(nominal_cl);
            let min_cl = nominal_cl.saturating_sub(lendable);
            atomics.nominal_cl.store(nominal_cl, Ordering::Release);
            atomics.min_cl.store(min_cl, Ordering::Release);
            atomics.max_cl.store(nominal_cl, Ordering::Release);
            atomics.max_lendable.store(lendable, Ordering::Release);
            atomics.max_borrowable.store(0, Ordering::Release);
            atomics.max_achievable_cl.store(0, Ordering::Release);
        }
        CompiledPriorityLevelKind::Limited { .. } => {
            let min_cl = nominal_cl.saturating_sub(max_lendable);
            let max_cl = nominal_cl
                .saturating_add(max_borrowable)
                .min(total_pool)
                .min(MAX_PACKED_SEATS);
            atomics.nominal_cl.store(nominal_cl, Ordering::Release);
            atomics.min_cl.store(min_cl, Ordering::Release);
            atomics.max_cl.store(max_cl, Ordering::Release);
            atomics.max_lendable.store(max_lendable, Ordering::Release);
            atomics
                .max_borrowable
                .store(max_borrowable, Ordering::Release);
            atomics
                .max_achievable_cl
                .store(max_achievable.min(MAX_PACKED_SEATS), Ordering::Release);
        }
    }
}

fn reconfigure_queue_mode(qstate: &mut LevelQueueState, pl: &CompiledPriorityLevel, now: Instant) {
    match pl.kind {
        CompiledPriorityLevelKind::Exempt { .. } => {
            qstate.mode = LevelQueueMode::Exempt;
        }
        CompiledPriorityLevelKind::Limited { limit_response, .. } => match limit_response {
            CompiledLimitResponse::Reject => {
                // Keep existing queued entries if any are still draining? Only switch to
                // Reject when no queued entries remain; otherwise set queue_length_limit=0
                // so no new arrivals queue while existing ones drain.
                match &mut qstate.mode {
                    LevelQueueMode::Queue {
                        queue_length_limit,
                        queues,
                        ..
                    } if queues.iter().any(|q| !q.entries.is_empty()) => {
                        *queue_length_limit = 0;
                    }
                    _ => {
                        qstate.mode = LevelQueueMode::Reject;
                    }
                }
            }
            CompiledLimitResponse::Queue {
                queues: desired_queues,
                hand_size,
                queue_length_limit,
            } => {
                let new_dealer = Dealer::new_clamped(desired_queues, hand_size);
                let new_limit = queue_length_limit.max(1);
                match &mut qstate.mode {
                    LevelQueueMode::Queue {
                        dealer,
                        queue_length_limit: q_limit,
                        queues,
                        ..
                    } => {
                        *dealer = new_dealer;
                        *q_limit = new_limit;
                        if queues.len() < new_dealer.deck_size() {
                            queues.resize_with(new_dealer.deck_size(), VirtualQueue::default);
                        } else {
                            // Drop only trailing empty/idle queues (upstream `removeQueueIfEmptyLocked`).
                            while queues.len() > new_dealer.deck_size()
                                && queues.last().is_some_and(VirtualQueue::is_idle)
                            {
                                queues.pop();
                            }
                        }
                    }
                    LevelQueueMode::Reject | LevelQueueMode::Exempt => {
                        let mut vqs = Vec::with_capacity(new_dealer.deck_size());
                        for _ in 0..new_dealer.deck_size() {
                            vqs.push(VirtualQueue::default());
                        }
                        qstate.mode = LevelQueueMode::Queue {
                            dealer: new_dealer,
                            queue_length_limit: new_limit,
                            queues: vqs,
                            virtual_time: 0.0,
                            last_update: now,
                            robin_index: 0,
                            enqueues: 0,
                        };
                    }
                }
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn build_level_runtime(
    id: u64,
    pl: &CompiledPriorityLevel,
    nominal_cl: u32,
    max_lendable: u32,
    max_borrowable: u32,
    max_achievable: u32,
    total_pool: u32,
    now: Instant,
) -> (LevelAtomics, LevelQueueState) {
    match pl.kind {
        CompiledPriorityLevelKind::Exempt {
            lendable_percent, ..
        } => {
            let lendable = mul_percent_round(nominal_cl, lendable_percent).min(nominal_cl);
            let min_cl = nominal_cl.saturating_sub(lendable);
            (
                LevelAtomics {
                    id,
                    name: Arc::clone(&pl.name),
                    is_exempt: true,
                    nominal_cl: AtomicU32::new(nominal_cl),
                    min_cl: AtomicU32::new(min_cl),
                    max_cl: AtomicU32::new(nominal_cl),
                    max_lendable: AtomicU32::new(lendable),
                    max_borrowable: AtomicU32::new(0),
                    max_achievable_cl: AtomicU32::new(0),
                    quiescing: AtomicBool::new(false),
                    packed_state: AtomicU64::new(0),
                },
                LevelQueueState {
                    mode: LevelQueueMode::Exempt,
                    waiting_seats: 0,
                },
            )
        }
        CompiledPriorityLevelKind::Limited { limit_response, .. } => {
            let min_cl = nominal_cl.saturating_sub(max_lendable);
            let max_cl = nominal_cl
                .saturating_add(max_borrowable)
                .min(total_pool)
                .min(MAX_PACKED_SEATS);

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
                        enqueues: 0,
                    }
                }
            };

            (
                LevelAtomics {
                    id,
                    name: Arc::clone(&pl.name),
                    is_exempt: false,
                    nominal_cl: AtomicU32::new(nominal_cl),
                    min_cl: AtomicU32::new(min_cl),
                    max_cl: AtomicU32::new(max_cl),
                    max_lendable: AtomicU32::new(max_lendable),
                    max_borrowable: AtomicU32::new(max_borrowable),
                    max_achievable_cl: AtomicU32::new(max_achievable),
                    quiescing: AtomicBool::new(false),
                    packed_state: AtomicU64::new(pack_state(0, 0, 0)),
                },
                LevelQueueState {
                    mode,
                    waiting_seats: 0,
                },
            )
        }
    }
}

/// Computes proportional nominal concurrency limits across ALL compiled
/// priority levels (including `Exempt` shares) using upstream Kubernetes
/// ceiling allocation (`apf_controller.go:857-863`).
pub(crate) fn compute_nominal_limits(
    levels: &[CompiledPriorityLevel],
    server_total_limit: u32,
) -> Vec<u32> {
    let mut result = vec![0u32; levels.len()];
    let mut total_shares: u64 = 0;

    for pl in levels {
        let s = match pl.kind {
            CompiledPriorityLevelKind::Exempt { nominal_shares, .. }
            | CompiledPriorityLevelKind::Limited { nominal_shares, .. } => nominal_shares,
        };
        total_shares = total_shares.saturating_add(u64::from(s));
    }

    if total_shares == 0 {
        return result;
    }

    let total_cl = u64::from(server_total_limit.clamp(1, MAX_PACKED_SEATS));
    for (idx, pl) in levels.iter().enumerate() {
        let s = match pl.kind {
            CompiledPriorityLevelKind::Exempt { nominal_shares, .. }
            | CompiledPriorityLevelKind::Limited { nominal_shares, .. } => nominal_shares,
        };
        if s == 0 {
            continue;
        }
        let num = total_cl.saturating_mul(u64::from(s));
        let ceil = num.div_ceil(total_shares);
        if let Some(slot) = result.get_mut(idx) {
            *slot = u32::try_from(ceil)
                .unwrap_or(MAX_PACKED_SEATS)
                .min(MAX_PACKED_SEATS);
        }
    }

    result
}

/// Whether any quiescing (retiring) limited level still has already-queued
/// waiters to drain.
fn quiescing_waiters_pending(pool_state: &PoolState) -> bool {
    pool_state.levels.iter().any(|e| {
        !e.atomics.is_exempt
            && e.atomics.quiescing.load(Ordering::Acquire)
            && e.atomics.queued() > 0
    })
}

fn remove_entry_by_id(
    guard: &mut PoolState,
    level_idx: usize,
    queue_idx: usize,
    entry_id: u64,
) -> bool {
    let Some(level_entry) = guard.levels.get_mut(level_idx) else {
        return false;
    };
    let LevelQueueMode::Queue { queues, .. } = &mut level_entry.qstate.mode else {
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
    vq.waiting_seats = vq.waiting_seats.saturating_sub(entry.seats);
    vq.bound_next_dispatch();
    vq.reclaim_if_empty();
    level_entry.qstate.waiting_seats = level_entry.qstate.waiting_seats.saturating_sub(entry.seats);
    true
}

fn pop_selected_head(
    pool_state: &mut PoolState,
    level_idx: usize,
    best_q: usize,
    dispatch_seats: u32,
) -> Option<QueuedEntry> {
    let level_entry = pool_state.levels.get_mut(level_idx)?;
    let entry = match &mut level_entry.qstate.mode {
        LevelQueueMode::Queue {
            queues,
            robin_index,
            ..
        } => {
            let q_len = queues.len();
            let vq = queues.get_mut(best_q)?;
            let entry = vq.entries.pop_front()?;
            vq.queued_work = (vq.queued_work - entry.work_units).max(0.0);
            vq.waiting_seats = vq.waiting_seats.saturating_sub(entry.seats);
            // Upstream `queueset.go:741`: advance queue's `nextDispatchR` by
            // optimistic total work without discarding accumulated priority.
            vq.virtual_start += entry.work_units;
            vq.executing_count = vq.executing_count.saturating_add(1);
            vq.seats_in_use = vq.seats_in_use.saturating_add(dispatch_seats);
            vq.bound_next_dispatch();
            vq.reclaim_if_empty();
            if q_len > 0 {
                *robin_index = (best_q + 1) % q_len;
            }
            entry
        }
        _ => return None,
    };
    level_entry.qstate.waiting_seats = level_entry.qstate.waiting_seats.saturating_sub(entry.seats);
    Some(entry)
}

fn select_best_queue(
    queues: &[VirtualQueue],
    hand: &[usize],
    offset: usize,
    queue_length_limit: usize,
    virtual_time: f64,
    req_work: f64,
) -> Option<usize> {
    let hand_len = hand.len();
    if hand_len == 0 || queue_length_limit == 0 {
        return None;
    }
    let mut best: Option<(usize, f64, usize)> = None;
    for step in 0..hand_len {
        let Some(&q_idx) = hand.get((offset + step) % hand_len) else {
            continue;
        };
        let Some(vq) = queues.get(q_idx) else {
            continue;
        };
        let q_len = vq.entries.len();
        if q_len >= queue_length_limit {
            continue;
        }
        let start = if vq.is_idle() {
            virtual_time
        } else {
            vq.virtual_start
        };
        let projected_vft = start + vq.queued_work + req_work;
        let is_better = match best {
            None => true,
            Some((_, best_vft, best_len)) => match projected_vft.total_cmp(&best_vft) {
                core::cmp::Ordering::Less => true,
                core::cmp::Ordering::Greater => false,
                core::cmp::Ordering::Equal => q_len < best_len,
            },
        };
        if is_better {
            best = Some((q_idx, projected_vft, q_len));
        }
    }
    best.map(|(idx, _, _)| idx)
}

/// Effective seat width of a queued entry after re-capping any mutating tail
/// phase against `seat_cap`.
#[inline]
fn effective_dispatch_seats(entry: &QueuedEntry, seat_cap: u32) -> u32 {
    if entry.raw_final_seats > 0 && seat_cap > 0 {
        entry.initial_seats.max(entry.raw_final_seats.min(seat_cap))
    } else {
        entry.seats
    }
}

/// Selects the non-empty queue with minimal virtual finish time
/// (`vq.virtual_start + head.work_units`, matching upstream `queueset.go:795`
/// without clamping `virtual_start` up to `virtual_time`), optionally capped to
/// heads whose effective seat width is `<= max_seats`.
fn select_dispatch_queue(
    qstate: &LevelQueueState,
    seat_cap: u32,
    max_seats: Option<u32>,
) -> Option<(usize, u32)> {
    let LevelQueueMode::Queue {
        queues,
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
    let mut best: Option<(usize, u32, f64)> = None;

    for offset in 0..n {
        let idx = (start + offset) % n;
        let Some(vq) = queues.get(idx) else {
            continue;
        };
        let Some(head) = vq.entries.front() else {
            continue;
        };
        let head_seats = effective_dispatch_seats(head, seat_cap);
        if max_seats.is_some_and(|cap| head_seats > cap) {
            continue;
        }
        let head_vft = vq.virtual_start + head.work_units;
        let is_better = match best {
            None => true,
            Some((_, _, best_vft)) => head_vft.total_cmp(&best_vft) == core::cmp::Ordering::Less,
        };
        if is_better {
            best = Some((idx, head_seats, head_vft));
        }
    }

    best.map(|(idx, seats, _)| (idx, seats))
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
                vq.waiting_seats = vq.waiting_seats.saturating_sub(entry.seats);
                vq.bound_next_dispatch();
                qstate.waiting_seats = qstate.waiting_seats.saturating_sub(entry.seats);
                metrics.record_dequeue(entry.enqueued_at.elapsed());
                removed = removed.saturating_add(1);
            }
        }
        vq.reclaim_if_empty();
    }
    removed
}

/// Computes optimistic seat-seconds work `G * initial_seats + final_seats * additional_latency`.
#[inline]
fn compute_work_units(initial_seats: u32, final_seats: u32, additional_latency: Duration) -> f64 {
    let initial = f64::from(initial_seats.max(1)) * ESTIMATED_SERVICE_DURATION_SECS;
    let tail = if final_seats > 0 && !additional_latency.is_zero() {
        f64::from(final_seats) * additional_latency.as_secs_f64()
    } else {
        0.0
    };
    initial + tail
}

/// Rounds `val * pct / 100` to the nearest integer (half away from zero,
/// matching Go `math.Round` in `apf_controller.go:866, 869`).
#[inline]
fn mul_percent_round(val: u32, pct: u32) -> u32 {
    if val == 0 || pct == 0 {
        return 0;
    }
    let prod = u64::from(val).saturating_mul(u64::from(pct));
    u32::try_from(prod.saturating_add(50) / 100).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_entry(id: u64) -> QueuedEntry {
        let (tx, _rx) = oneshot::channel();
        QueuedEntry {
            id,
            seats: 1,
            initial_seats: 1,
            raw_final_seats: 0,
            work_units: 0.06,
            arrival_r: 0.0,
            enqueued_at: Instant::now(),
            tx,
        }
    }

    #[test]
    fn virtual_queue_reclaims_post_burst_capacity_when_empty() {
        let mut vq = VirtualQueue::default();
        for i in 0..64 {
            vq.entries.push_back(dummy_entry(i));
        }
        assert!(vq.entries.capacity() > VIRTUAL_QUEUE_MAX_IDLE_CAP);

        // Non-empty queue retains its buffer.
        let _ = vq.entries.pop_front();
        vq.reclaim_if_empty();
        assert!(vq.entries.capacity() > VIRTUAL_QUEUE_MAX_IDLE_CAP);

        // Draining completely resets capacity back to 0.
        while vq.entries.pop_front().is_some() {}
        vq.reclaim_if_empty();
        assert_eq!(vq.entries.capacity(), 0);

        // Modest burst (<= 32 capacity) is retained for reuse.
        for i in 0..8 {
            vq.entries.push_back(dummy_entry(i));
        }
        let small_cap = vq.entries.capacity();
        assert!(small_cap > 0 && small_cap <= VIRTUAL_QUEUE_MAX_IDLE_CAP);
        while vq.entries.pop_front().is_some() {}
        vq.reclaim_if_empty();
        assert_eq!(vq.entries.capacity(), small_cap);
    }

    #[test]
    fn advance_virtual_time_never_moves_last_update_backwards() {
        let t0 = Instant::now();
        let t1 = t0 + std::time::Duration::from_secs(2);
        let t2 = t0 + std::time::Duration::from_secs(3);
        let q = VirtualQueue {
            executing_count: 1,
            seats_in_use: 1,
            ..Default::default()
        };
        let mut state = LevelQueueState {
            mode: LevelQueueMode::Queue {
                dealer: crate::shuffle::Dealer::new_clamped(1, 1),
                queue_length_limit: 4,
                queues: vec![q],
                virtual_time: 0.0,
                last_update: t0,
                enqueues: 0,
                robin_index: 0,
            },
            waiting_seats: 0,
        };
        state.advance_virtual_time(t1, 1);
        // Out-of-order older timestamp must NOT roll `last_update` back to `t0`.
        state.advance_virtual_time(t0, 1);
        state.advance_virtual_time(t2, 1);
        let LevelQueueMode::Queue {
            virtual_time,
            last_update,
            ..
        } = &state.mode
        else {
            panic!("expected Queue mode");
        };
        assert_eq!(*last_update, t2);
        // Total elapsed time charged must be 3.0s (t0->t1 = 2s, t1->t2 = 1s), not 5.0s.
        assert!(
            (*virtual_time - 3.0).abs() < 1e-6,
            "virtual_time={virtual_time}"
        );
    }
}
