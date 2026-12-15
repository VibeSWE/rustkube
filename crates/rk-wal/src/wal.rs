//! [`Wal`]: thread-safe, timer-free adaptive group commit over a [`WalEngine`].
//!
//! **Batching rule (zero sleeps, zero timers):** an appender enqueues its record(s) under the
//! state lock and receives its index immediately. If no durable write is in flight it becomes
//! the *leader*: it takes the whole queue, releases the state lock, commits it through the
//! engine (one or more bounded frames), publishes the new durable index and wakes everyone.
//! Records arriving while that write is in flight accumulate and are taken — all at once — by
//! the next leader. The batch window is therefore exactly the in-flight durable write: a sparse
//! writer pays one sync with no added delay, and under a burst the batch grows with disk
//! latency (self-clocking; the spike measured `W/2` records per batch with `W` closed-loop
//! writers).
//!
//! **Errors:**
//! * Oversized records are refused before an index is assigned (non-sticky).
//! * A commit error that left the engine **unpoisoned** wrote nothing (the
//!   [`WalEngine::commit`] contract): the leader's batch and everything queued behind it are
//!   rejected with that kind (normally [`WalErrorKind::RingFull`], non-sticky) and their indexes
//!   are released for reuse. Until every rejected appender has observed its rejection, new
//!   appends get `RingFull`, so a released index can never be acknowledged to two callers.
//! * A poisoning failure ([`WalErrorKind::Io`] / [`WalErrorKind::PartialWrite`], sticky):
//!   appenders not yet durable get that kind (their records may or may not be durable), later
//!   appends get [`WalErrorKind::Poisoned`]; reopen to recover. A leader that **unwinds** out of
//!   the engine (a panic in dev / test) is treated the same way by a drop guard: `in_flight` is
//!   cleared, the writer is marked failed and every waiter is woken (no deadlock).
//!
//! **Scratch retention:** the two batch buffers and the engine's aligned frame buffer keep
//! their capacity across rounds; they are shrunk back to [`SCRATCH_KEEP`] only after
//! [`SCRATCH_IDLE_ROUNDS`] consecutive drained rounds without a large (`> SCRATCH_KEEP -
//! BLOCK` bytes) batch, or on an explicit [`Wal::release_scratch`]. A periodic sparse large
//! write therefore reuses its buffers (zero steady-state allocations, `tests/alloc.rs`) at the
//! cost of holding at most one maximal frame (1 MiB) plus two batches while such writes keep
//! recurring.
//!
//! Lock order: `engine` → `state` (the leader never holds `state` while locking `engine`).

use core::ops::ControlFlow;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use crate::engine::{EngineOptions, EngineStats, ReplayStats, WalEngine};
use crate::error::{Result, WalError, WalErrorKind, err};
use crate::frame::{BLOCK, BatchBuf, RecordRef, SCRATCH_KEEP, WalRecordKind};
use crate::io::BlockStore;
use crate::recovery::RecoveryReport;

/// Group-commit counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CommitStats {
    /// Leader rounds that committed a batch.
    pub batches: u64,
    /// Records committed.
    pub records: u64,
    /// Largest batch (records).
    pub max_batch: u32,
    /// Leader rounds refused with `RingFull`.
    pub ring_full: u64,
}

/// Consecutive drained, small-batch leader rounds after which [`Wal`] shrinks its scratch
/// buffers (module docs, scratch retention).
pub const SCRATCH_IDLE_ROUNDS: u32 = 64;

const _: () = assert!(core::mem::size_of::<CommitStats>() <= 32);
const _: () = assert!(core::mem::size_of::<State>() <= 192);
const _: () = assert!(core::mem::size_of::<Wal<crate::io::MemStore>>() <= 1024);

#[derive(Debug)]
struct State {
    pending: BatchBuf,
    spare: BatchBuf,
    /// Appenders whose records sit in `pending`.
    pending_waiters: u64,
    next_index: u64,
    durable_index: u64,
    in_flight: bool,
    failed: Option<WalErrorKind>,
    reject_gen: u64,
    reject_above: u64,
    reject_outstanding: u64,
    reject_kind: WalErrorKind,
    idle_rounds: u32,
    stats: CommitStats,
}

/// A group-committing WAL. `Sync` when `S: Send`: share by reference or `Arc`.
#[derive(Debug)]
pub struct Wal<S: BlockStore> {
    state: Mutex<State>,
    cv: Condvar,
    engine: Mutex<WalEngine<S>>,
    max_record: u64,
    report: RecoveryReport,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<S: BlockStore> Wal<S> {
    /// Recovers and opens the WAL over `store` (see [`WalEngine::open`]).
    pub fn open(store: S, opts: EngineOptions) -> Result<Self> {
        Ok(Self::from_engine(WalEngine::open(store, opts)?))
    }

    /// [`Self::open`], then streams every recovered record with index `>= from` to `f` (the
    /// WAL keeps no copy: callers such as `rk-raft-store-single` rebuild MVCC state in a single
    /// pass without holding the ring twice in RAM).
    pub fn open_with_replay(
        store: S,
        opts: EngineOptions,
        from: u64,
        f: impl FnMut(RecordRef<'_>) -> ControlFlow<()>,
    ) -> Result<(Self, ReplayStats)> {
        let mut engine = WalEngine::open(store, opts)?;
        let stats = engine.replay(from, u64::MAX, f)?;
        Ok((Self::from_engine(engine), stats))
    }

    /// Wraps an opened engine.
    #[must_use]
    pub fn from_engine(engine: WalEngine<S>) -> Self {
        let next = engine.next_index();
        let state = State {
            pending: BatchBuf::new(),
            spare: BatchBuf::new(),
            pending_waiters: 0,
            next_index: next,
            durable_index: engine.durable_index(),
            in_flight: false,
            failed: None,
            reject_gen: 0,
            reject_above: 0,
            reject_outstanding: 0,
            reject_kind: WalErrorKind::RingFull,
            idle_rounds: 0,
            stats: CommitStats::default(),
        };
        Self {
            state: Mutex::new(state),
            cv: Condvar::new(),
            max_record: engine.max_record_len(),
            report: *engine.recovery(),
            engine: Mutex::new(engine),
        }
    }

    /// Appends one record and blocks until it is durable. Returns its index.
    pub fn append(&self, kind: WalRecordKind, data: &[u8]) -> Result<u64> {
        self.check_len(data)?;
        let mut st = lock(&self.state);
        let (gen_id, idx) = Self::admit(&st, 1)?;
        if !st.pending.push(kind, data) {
            return Err(err(
                WalErrorKind::RecordTooLarge,
                "record over the length field",
            ));
        }
        st.next_index = idx.saturating_add(1);
        st.pending_waiters = st.pending_waiters.saturating_add(1);
        self.wait_durable(st, gen_id, idx)
    }

    /// Appends `records` as consecutive indexes (one waiter, one leader batch) and blocks until
    /// all are durable. Returns `(first, last)` index.
    ///
    /// **Not crash-atomic.** The records always travel together, but the engine splits a batch
    /// at record boundaries into frames of at most `min(1 MiB, segment_len - 4 KiB)` and starts
    /// a new segment whenever a frame does not fit, and every frame is durable on its own. So:
    /// * `Ok` — every record is durable;
    /// * `RingFull` / `RecordTooLarge` / `InvalidConfig` — nothing was written, no index stays
    ///   consumed;
    /// * `Io` / `PartialWrite`, or a power cut mid-call — recovery yields some **prefix** of the
    ///   records (possibly none, possibly all; never a gap, never a later record without every
    ///   earlier one). Callers needing all-or-nothing must make the last record a commit marker
    ///   and ignore an unterminated group on replay.
    pub fn append_many(&self, records: &[(WalRecordKind, &[u8])]) -> Result<(u64, u64)> {
        let n = u32::try_from(records.len())
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| {
                err(
                    WalErrorKind::InvalidConfig,
                    "append_many needs 1..=u32::MAX records",
                )
            })?;
        for (_, data) in records {
            self.check_len(data)?;
        }
        let mut st = lock(&self.state);
        let (gen_id, last) = Self::admit(&st, n)?;
        let mark = st.pending.mark();
        for &(kind, data) in records {
            if !st.pending.push(kind, data) {
                // Roll back the records already queued: they own no index and no waiter.
                st.pending.truncate(mark);
                return Err(err(
                    WalErrorKind::RecordTooLarge,
                    "record over the length field (nothing queued)",
                ));
            }
        }
        let first = st.next_index;
        st.next_index = last.saturating_add(1);
        st.pending_waiters = st.pending_waiters.saturating_add(1);
        let last = self.wait_durable(st, gen_id, last)?;
        Ok((first, last))
    }

    fn check_len(&self, data: &[u8]) -> Result<()> {
        if data.len() as u64 > self.max_record {
            return Err(err(
                WalErrorKind::RecordTooLarge,
                "record exceeds max_single_record_len (no index consumed)",
            ));
        }
        Ok(())
    }

    /// Admission under the state lock: returns `(reject generation, last index)`.
    fn admit(st: &State, n: u32) -> Result<(u64, u64)> {
        if let Some(kind) = st.failed {
            return Err(err(
                if kind.is_sticky() {
                    WalErrorKind::Poisoned
                } else {
                    kind
                },
                "WAL writer failed earlier; reopen to recover",
            ));
        }
        if st.reject_outstanding > 0 {
            return Err(err(
                WalErrorKind::RingFull,
                "ring full (rejection in progress)",
            ));
        }
        if st.pending.records().checked_add(n).is_none() {
            return Err(err(
                WalErrorKind::IndexExhausted,
                "commit queue record count exhausted",
            ));
        }
        let last = st
            .next_index
            .checked_add(u64::from(n) - 1)
            .filter(|l| l.checked_add(1).is_some())
            .ok_or_else(|| err(WalErrorKind::IndexExhausted, "record index exhausted"))?;
        Ok((st.reject_gen, last))
    }

    fn wait_durable<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
        gen_id: u64,
        last: u64,
    ) -> Result<u64> {
        loop {
            if let Some(res) = Self::check_waiter(&mut st, gen_id, last) {
                return res;
            }
            if st.in_flight {
                st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            match self.lead(st, gen_id, last) {
                ControlFlow::Break(res) => return res,
                ControlFlow::Continue(next) => st = next,
            }
        }
    }

    fn check_waiter(st: &mut State, gen_id: u64, last: u64) -> Option<Result<u64>> {
        if st.reject_gen != gen_id {
            return Some(Self::observe_rejection(st, last));
        }
        if st.durable_index >= last {
            return Some(Ok(last));
        }
        if let Some(kind) = st.failed {
            return Some(Err(err(
                kind,
                "WAL write failed; the record may or may not be durable",
            )));
        }
        None
    }

    /// The single exit of a waiter whose generation saw a rejection.
    ///
    /// [`Self::reject_all`] counts exactly the waiters whose records were rejected — the failed
    /// batch's and the queued ones, all with `last > reject_above` because the failed commit
    /// wrote nothing — and `admit` refuses new appends until that count drains, so no later
    /// rejection can happen (and `reject_above` cannot move) while one of them is still
    /// asleep. Hence `last > reject_above` identifies a counted waiter precisely, and every
    /// counted waiter decrements `reject_outstanding` exactly once on its way out (the count can
    /// never stay `> 0` and wedge `admit`). A waiter with `last <= reject_above` was not counted:
    /// its records were durable before the rejection.
    fn observe_rejection(st: &mut State, last: u64) -> Result<u64> {
        if last <= st.reject_above {
            return Ok(last);
        }
        debug_assert!(st.reject_outstanding > 0, "rejected waiter was not counted");
        st.reject_outstanding = st.reject_outstanding.saturating_sub(1);
        Err(rejected(st.reject_kind))
    }

    /// Leader path: take the queue, commit it with the state lock released, publish, wake all.
    ///
    /// Evaluates the leader's own completion while already holding `state` so the common case
    /// (the leader's own record was in this batch) returns without a redundant relock.
    fn lead<'a>(
        &'a self,
        mut st: MutexGuard<'a, State>,
        gen_id: u64,
        last: u64,
    ) -> ControlFlow<Result<u64>, MutexGuard<'a, State>> {
        st.in_flight = true;
        let spare = core::mem::take(&mut st.spare);
        let mut batch = core::mem::replace(&mut st.pending, spare);
        let waiters = core::mem::take(&mut st.pending_waiters);
        drop(st);
        let mut unwind = LeadGuard {
            state: &self.state,
            cv: &self.cv,
            armed: true,
        };
        let mut eng = lock(&self.engine);
        let res = eng.commit_or_full(&batch);
        let durable = eng.durable_index();
        let poisoned = eng.is_poisoned();
        let records = batch.records();
        let big = batch.as_bytes().len() > SCRATCH_KEEP - BLOCK;
        batch.clear();
        let mut st = lock(&self.state);
        unwind.armed = false;
        st.in_flight = false;
        st.durable_index = durable;
        match res {
            Ok(None) => Self::reject_all(&mut st, waiters, WalErrorKind::RingFull),
            Ok(Some(_)) => {
                st.stats.batches = st.stats.batches.saturating_add(1);
                st.stats.records = st.stats.records.saturating_add(u64::from(records));
                st.stats.max_batch = st.stats.max_batch.max(records);
            }
            // Poisoned (or a sticky kind): some of the batch may be on media; never release.
            Err(e) if poisoned || e.kind().is_sticky() => st.failed = Some(sticky_kind(&e)),
            // Unpoisoned: the engine wrote nothing, so the indexes may be released.
            Err(e) => Self::reject_all(&mut st, waiters, e.kind()),
        }
        st.spare = batch;
        let release = Self::scratch_round(&mut st, big);
        let done = Self::check_waiter(&mut st, gen_id, last);
        drop(st);
        // Wake with the state lock released: woken waiters do not queue behind this leader.
        self.cv.notify_all();
        if release {
            eng.release_scratch();
        }
        drop(eng);
        match done {
            Some(outcome) => ControlFlow::Break(outcome),
            None => ControlFlow::Continue(lock(&self.state)),
        }
    }

    /// Scratch-retention hysteresis (module docs). Returns `true` when the engine's frame
    /// buffer should be released too.
    fn scratch_round(st: &mut State, big: bool) -> bool {
        if big {
            st.idle_rounds = 0;
            return false;
        }
        if !st.pending.is_empty() {
            return false;
        }
        st.idle_rounds = st.idle_rounds.saturating_add(1);
        if st.idle_rounds < SCRATCH_IDLE_ROUNDS {
            return false;
        }
        st.idle_rounds = 0;
        st.pending.shrink_idle();
        st.spare.shrink_idle();
        true
    }

    /// Releases every grown scratch buffer now (template 4, explicit). Blocks while a leader
    /// is writing.
    pub fn release_scratch(&self) {
        let mut eng = lock(&self.engine);
        let mut st = lock(&self.state);
        st.idle_rounds = 0;
        st.pending.shrink_idle();
        st.spare.shrink_idle();
        drop(st);
        eng.release_scratch();
    }

    /// Rejects the failed batch (nothing written) and everything queued; releases their
    /// indexes. Waiters observe it through [`Self::observe_rejection`].
    fn reject_all(st: &mut State, batch_waiters: u64, kind: WalErrorKind) {
        st.reject_gen = st.reject_gen.wrapping_add(1);
        st.reject_kind = kind;
        st.reject_above = st.durable_index;
        st.reject_outstanding = st
            .reject_outstanding
            .saturating_add(batch_waiters)
            .saturating_add(st.pending_waiters);
        st.pending_waiters = 0;
        st.pending.clear();
        st.next_index = st.durable_index.saturating_add(1);
        if kind == WalErrorKind::RingFull {
            st.stats.ring_full = st.stats.ring_full.saturating_add(1);
        }
    }

    /// Raises the compaction floor (see [`WalEngine::advance_compacted_index`]). Blocks while a
    /// leader is writing.
    pub fn advance_compacted_index(&self, index: u64) -> Result<()> {
        lock(&self.engine).advance_compacted_index(index)
    }

    /// Streams records `from ..= to` (see [`WalEngine::replay`]). Blocks commits meanwhile.
    pub fn replay(
        &self,
        from: u64,
        to: u64,
        f: impl FnMut(RecordRef<'_>) -> ControlFlow<()>,
    ) -> Result<ReplayStats> {
        lock(&self.engine).replay(from, to, f)
    }

    /// Highest durable index.
    #[must_use]
    pub fn durable_index(&self) -> u64 {
        lock(&self.state).durable_index
    }

    /// Oldest retained record index.
    #[must_use]
    pub fn first_index(&self) -> u64 {
        lock(&self.engine).first_index()
    }

    /// Largest record payload accepted.
    #[must_use]
    pub fn max_record_len(&self) -> u64 {
        self.max_record
    }

    /// What recovery found at open.
    #[must_use]
    pub fn recovery(&self) -> &RecoveryReport {
        &self.report
    }

    /// Group-commit counters.
    #[must_use]
    pub fn stats(&self) -> CommitStats {
        lock(&self.state).stats
    }

    /// Engine counters.
    #[must_use]
    pub fn engine_stats(&self) -> EngineStats {
        lock(&self.engine).stats()
    }

    /// Runs `f` with the engine locked, **read-only** (inspection / tests): every mutation goes
    /// through the group-commit queue or the dedicated methods, so the engine's indexes can
    /// never move independently of the queue's.
    pub fn with_engine<R>(&self, f: impl FnOnce(&WalEngine<S>) -> R) -> R {
        f(&lock(&self.engine))
    }

    /// Consumes the WAL, returning the engine.
    #[must_use]
    pub fn into_engine(self) -> WalEngine<S> {
        self.engine
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Clears `in_flight` when the leader unwinds out of the engine (see the module docs): marks
/// the writer failed and wakes every waiter, so none sleeps forever.
struct LeadGuard<'a> {
    state: &'a Mutex<State>,
    cv: &'a Condvar,
    armed: bool,
}

impl Drop for LeadGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            let mut st = lock(self.state);
            st.in_flight = false;
            st.failed = Some(WalErrorKind::Poisoned);
            drop(st);
            self.cv.notify_all();
        }
    }
}

#[cold]
#[inline(never)]
fn rejected(kind: WalErrorKind) -> WalError {
    if kind == WalErrorKind::RingFull {
        err(
            kind,
            "ring full: next segment holds records above compacted_index",
        )
    } else {
        err(kind, "batch rejected before any write; indexes released")
    }
}

#[cold]
#[inline(never)]
fn sticky_kind(e: &WalError) -> WalErrorKind {
    if e.kind().is_sticky() {
        e.kind()
    } else {
        WalErrorKind::Io
    }
}
