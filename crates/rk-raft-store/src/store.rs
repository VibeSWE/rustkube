//! [`RaftStore`]: the threaded, runtime-agnostic [`KvStore`] front-end.
//!
//! ```text
//!   async callers ──try_push──▶ bounded CmdQueue ──▶ writer thread (owns RaftCore)
//!   (WriteFuture)              (Mutex + Condvar;      drain ≤ max_batch cmds → stage →
//!        ▲                      out-of-band stop      early replies → ONE rk-wal write →
//!        │                      flag + done slot)     apply → reply; pin snapshot ──┐
//!        └──────────── OneShot (Mutex + Waker) ◀───────────────────────────────────┤
//!   reads / watches: straight from rk-mvcc-cacher (no hop),                         ▼
//!   fenced once the writer stops / is poisoned      checkpoint thread: serialize + publish
//!                                                   + prune ──done slot──▶ writer raises floor
//! ```
//!
//! * **Never blocks an executor:** every disk operation (WAL group commit, checkpoint
//!   serialization and `fsync`s) runs on the two dedicated OS threads (explicit
//!   `stack_size`). `txn` / `batch_txn` / `compact` only `try_push` into the bounded queue
//!   (full → retryable `503`) and await a [`OneShot`]; reads complete on first poll.
//! * **Adaptive group commit, zero timers:** whatever queued up while the previous WAL
//!   write was in flight is drained (at most [`RaftConfig::max_batch`] commands of any
//!   kind) into the next one.
//! * **Zero-stall checkpoints:** the writer only pins an `Arc` snapshot; the checkpoint
//!   thread does the rest. Only `RingFull` backpressure checkpoints inline, through the
//!   same ordered publication gate ([`crate::CheckpointJob::run`]).
//! * **Shutdown never blocks on the queue:** a stop request is an out-of-band flag plus a
//!   condvar notification, so dropping the last handle — even from a waker the writer
//!   itself is invoking while the queue is full — can never deadlock. No user waker is
//!   woken or dropped while a store lock is held, and no thread ever joins itself.
//! * **Fail closed:** once the writer stopped (or a WAL failure poisoned it), reads,
//!   `read_index` and new watches fail with a retryable `503` and every open watch cursor
//!   is woken with the same error instead of serving a frozen state or hanging forever.
//!   On poisoning — and on a writer unwind (e.g. a panicking WAL device) — the fence is
//!   raised and every watch closed **before** any waiter of the failed round is
//!   answered, so a caller woken by its `504` already sees `503`.
//! * **Exclusive until fully stopped:** the writer joins the checkpoint thread before
//!   it drops [`RaftCore`] (and with it `rk-wal`'s exclusive `flock`), so no reopener can
//!   take the lock while an old checkpoint job may still write or rename its `.tmp`.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use std::collections::{BTreeMap, VecDeque};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{JoinHandle, ThreadId};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_mvcc_cacher::{LabelSelector, MvccCacher, MvccWatch, Selected, Snapshot};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvStore, ListPage, ListPageOpts, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wal::{BlockStore, LinuxDirectStore, LinuxStoreConfig};

use crate::checkpoint::{CheckpointStore, DirCheckpointOptions, DirCheckpointStore};
use crate::error::{ErrorKind, Result, err, wal_err};
use crate::ha::{MonotonicClock, RaftClock};
use crate::raft::{
    CheckpointJob, CheckpointRun, OpenReport, Proposal, ProposalOutcome, ProposalResult,
    RaftConfig, RaftCore, RaftOpenOptions, ReadOnlyMvcc, Slot,
};

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

const SHUT_DOWN: StoreError = StoreError::Transient("store is shut down");
const FENCED: StoreError = StoreError::Transient("store is shut down or poisoned; reopen");
/// F-155: how long dropping the last [`RaftStore`] handle without [`RaftStore::shutdown`]
/// waits for this store's writer to exit (and so release the WAL `flock`). Bounded so a
/// `Drop` never blocks forever; on expiry the writer keeps the lock until it exits, as
/// before (a later opener is refused with `Locked`, never let in early).
const DROP_EXIT_WAIT: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------- one-shot

#[derive(Debug)]
struct ShotState<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

/// Single-value rendezvous usable from both async (`poll`) and blocking (`wait`) code.
/// Wakers are woken and dropped only after the state lock is released.
#[derive(Debug)]
pub(crate) struct OneShot<T> {
    state: Mutex<ShotState<T>>,
    cv: Condvar,
}

impl<T> OneShot<T> {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(OneShot {
            state: Mutex::new(ShotState {
                value: None,
                waker: None,
            }),
            cv: Condvar::new(),
        })
    }

    pub(crate) fn set(&self, v: T) {
        let mut st = lock(&self.state);
        st.value = Some(v);
        let waker = st.waker.take();
        drop(st);
        self.cv.notify_all();
        if let Some(w) = waker {
            w.wake();
        }
    }

    pub(crate) fn poll(&self, cx: &mut Context<'_>) -> Poll<T> {
        let mut st = lock(&self.state);
        if let Some(v) = st.value.take() {
            return Poll::Ready(v);
        }
        let replaced = match &st.waker {
            Some(w) if w.will_wake(cx.waker()) => None,
            _ => st.waker.replace(cx.waker().clone()),
        };
        drop(st);
        // Dropping a waker may run arbitrary code (e.g. drop the last store handle).
        drop(replaced);
        Poll::Pending
    }

    pub(crate) fn wait(&self) -> T {
        let mut st = lock(&self.state);
        loop {
            if let Some(v) = st.value.take() {
                return v;
            }
            st = self.cv.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
    }
}

/// Sending half: always answers, with `fallback` if dropped unanswered (writer unwind).
struct Reply<T> {
    shot: Option<Arc<OneShot<T>>>,
    fallback: fn() -> T,
}

impl<T> Reply<T> {
    fn send(mut self, v: T) {
        if let Some(s) = self.shot.take() {
            s.set(v);
        }
    }

    fn disarm(mut self) {
        self.shot = None;
    }
}

impl<T> Drop for Reply<T> {
    fn drop(&mut self) {
        if let Some(s) = self.shot.take() {
            s.set((self.fallback)());
        }
    }
}

fn uncertain() -> ProposalOutcome {
    Err(StoreError::UncertainWrite)
}

fn ckpt_lost() -> core::result::Result<u64, StoreError> {
    Err(StoreError::Transient("checkpoint abandoned"))
}

/// Point-in-time consistent capture of applied state, replicated compaction
/// floor, and live TTL leases (taken atomically on the writer thread).
#[derive(Clone, Debug)]
pub struct StoreCapture {
    /// Applied MVCC snapshot.
    pub snapshot: Arc<Snapshot>,
    /// Replicated compaction floor at the exact applied revision of `snapshot`.
    pub compacted_rev: Revision,
    /// Active `key -> ttl_secs` map at that exact state (`None` when empty).
    pub ttls: Option<Arc<BTreeMap<Bytes, u32>>>,
}

fn capture_lost() -> core::result::Result<StoreCapture, StoreError> {
    Err(StoreError::Transient("snapshot capture abandoned"))
}

// ---------------------------------------------------------------------- futures

#[derive(Debug)]
enum WriteState<T> {
    Waiting {
        shot: Arc<OneShot<ProposalOutcome>>,
        map: fn(ProposalResult) -> Option<T>,
    },
    Ready(Option<core::result::Result<T, StoreError>>),
}

/// Future of a write ([`KvStore::txn`], [`KvStore::batch_txn`], [`KvStore::compact`]):
/// a plain state machine (no box, no runtime), `<= 512 B` (const-asserted).
#[derive(Debug)]
pub struct WriteFuture<T> {
    state: WriteState<T>,
}

impl<T: Unpin> Future for WriteFuture<T> {
    type Output = core::result::Result<T, StoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &mut self.get_mut().state {
            WriteState::Ready(v) => Poll::Ready(v.take().unwrap_or(Err(StoreError::Transient(
                "write future polled after completion",
            )))),
            WriteState::Waiting { shot, map } => match shot.poll(cx) {
                Poll::Ready(Ok(r)) => Poll::Ready(map(r).ok_or(StoreError::UncertainWrite)),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

/// Future of [`RaftStore::checkpoint`]: resolves to the durable checkpoint's index.
#[derive(Debug)]
pub struct CheckpointFuture {
    shot: CkptShot<Arc<OneShot<core::result::Result<u64, StoreError>>>>,
}

/// Either a pending rendezvous or an immediate refusal.
#[derive(Debug)]
enum CkptShot<T> {
    Waiting(T),
    Refused(&'static str),
}

impl Future for CheckpointFuture {
    type Output = core::result::Result<u64, StoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match &self.shot {
            CkptShot::Waiting(s) => s.poll(cx),
            CkptShot::Refused(why) => Poll::Ready(Err(StoreError::Transient(why))),
        }
    }
}

const _: () = assert!(core::mem::size_of::<WriteFuture<TxnOutcome>>() <= 512);
const _: () = assert!(core::mem::size_of::<WriteFuture<BatchTxnResponse>>() <= 512);
const _: () = assert!(core::mem::size_of::<WriteFuture<Revision>>() <= 512);
const _: () = assert!(core::mem::size_of::<CheckpointFuture>() <= 512);
const _: () = assert!(
    core::mem::size_of::<core::future::Ready<core::result::Result<ListPage, StoreError>>>() <= 512
);
const _: () = assert!(core::mem::size_of::<RaftStoreStats>() <= 64);

fn as_txn(r: ProposalResult) -> Option<TxnOutcome> {
    match r {
        ProposalResult::Txn(o) => Some(o),
        _ => None,
    }
}

fn as_batch(r: ProposalResult) -> Option<BatchTxnResponse> {
    match r {
        ProposalResult::Batch(o) => Some(o),
        _ => None,
    }
}

// Same fn-pointer signature as `as_txn` / `as_batch` (`WriteState::Waiting::map`).
#[allow(clippy::needless_pass_by_value)]
fn as_compact(r: ProposalResult) -> Option<Revision> {
    match r {
        ProposalResult::Compact(o) => Some(o),
        _ => None,
    }
}

// ---------------------------------------------------------------------- queue

enum Cmd {
    Write(Proposal, Reply<ProposalOutcome>),
    Checkpoint(Reply<core::result::Result<u64, StoreError>>),
    Capture(Reply<core::result::Result<StoreCapture, StoreError>>),
}

impl Cmd {
    /// A command that was never enqueued: its caller answers itself, so silence the
    /// drop-fallback of the embedded reply.
    fn disarm(self) {
        match self {
            Cmd::Write(_, r) => r.disarm(),
            Cmd::Checkpoint(r) => r.disarm(),
            Cmd::Capture(r) => r.disarm(),
        }
    }

    /// Answers a command the writer will never process.
    fn reject(self, e: StoreError) {
        match self {
            Cmd::Write(_, r) => r.send(Err(e)),
            Cmd::Checkpoint(r) => r.send(Err(e)),
            Cmd::Capture(r) => r.send(Err(e)),
        }
    }
}

impl core::fmt::Debug for Cmd {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Cmd::Write(..) => "Write",
            Cmd::Checkpoint(_) => "Checkpoint",
            Cmd::Capture(_) => "Capture",
        })
    }
}

#[derive(Debug, Default)]
struct QueueState {
    /// User commands (bounded by `capacity`).
    cmds: VecDeque<Cmd>,
    /// Checkpoint results (out of band; at most one job is ever in flight).
    done: VecDeque<Result<CheckpointRun>>,
    /// Out-of-band wakeup for TTL expiry checks (e.g. injected test clock advance).
    ttl_nudge: bool,
    /// Stop requested: refuse new commands, drain, exit.
    stop: bool,
    /// The writer exited: nothing will ever be processed again.
    closed: bool,
}

/// Bounded MPSC command queue with an out-of-band stop flag and checkpoint-done slot.
///
/// Its mutex is never held while user code runs: commands (whose replies wake user
/// tasks when dropped or answered) are only moved in and out under it.
#[derive(Debug)]
struct CmdQueue {
    state: Mutex<QueueState>,
    /// Writer: commands, a checkpoint result or a stop request arrived.
    ready: Condvar,
    /// Blocking producers: space freed, or the queue stopped.
    space: Condvar,
    /// `shutdown()` callers: the writer exited.
    exited: Condvar,
    capacity: usize,
    /// Reads / watches fail closed once set (writer stopped or poisoned).
    fenced: AtomicBool,
}

enum Refused {
    Full,
    Closed,
}

impl CmdQueue {
    fn new(capacity: usize) -> Self {
        CmdQueue {
            state: Mutex::new(QueueState::default()),
            ready: Condvar::new(),
            space: Condvar::new(),
            exited: Condvar::new(),
            capacity,
            fenced: AtomicBool::new(false),
        }
    }

    /// Enqueues `cmd`; on refusal the command is disarmed (outside the lock) and the
    /// caller answers its own future.
    fn try_push(&self, cmd: Cmd) -> core::result::Result<(), Refused> {
        let mut st = lock(&self.state);
        let why = if st.stop || st.closed {
            Refused::Closed
        } else if st.cmds.len() >= self.capacity {
            Refused::Full
        } else {
            st.cmds.push_back(cmd);
            drop(st);
            self.ready.notify_one();
            return Ok(());
        };
        drop(st);
        cmd.disarm();
        Err(why)
    }

    /// Waits for space (never call on the writer thread). `false` (command disarmed)
    /// once the store stopped.
    fn push_blocking(&self, cmd: Cmd) -> bool {
        let mut st = lock(&self.state);
        loop {
            if st.stop || st.closed {
                drop(st);
                cmd.disarm();
                return false;
            }
            if st.cmds.len() < self.capacity {
                st.cmds.push_back(cmd);
                drop(st);
                self.ready.notify_one();
                return true;
            }
            st = self.space.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Out-of-band checkpoint result: never blocks on capacity.
    fn push_done(&self, res: Result<CheckpointRun>) {
        let mut st = lock(&self.state);
        if st.closed {
            return;
        }
        st.done.push_back(res);
        drop(st);
        self.ready.notify_one();
    }

    /// Out-of-band wakeup for TTL expiry checks.
    fn nudge_ttl(&self) {
        let mut st = lock(&self.state);
        if st.closed {
            return;
        }
        st.ttl_nudge = true;
        drop(st);
        self.ready.notify_one();
    }

    /// Out-of-band stop request: a flag + notification, never a queue slot.
    fn request_stop(&self) {
        lock(&self.state).stop = true;
        self.ready.notify_all();
        self.space.notify_all();
    }

    /// Writer: blocks until there is work (or `timeout` elapses, when `Some`);
    /// moves at most `max` commands into `cmds` and every checkpoint result into
    /// `done`. Returns `true` when the writer must exit after processing them
    /// (stop requested and nothing left queued).
    fn pop_round_timeout(
        &self,
        max: usize,
        timeout: Option<Duration>,
        cmds: &mut Vec<Cmd>,
        done: &mut Vec<Result<CheckpointRun>>,
    ) -> bool {
        let mut st = lock(&self.state);
        let deadline = timeout.and_then(|d| {
            if d.is_zero() {
                None
            } else {
                Instant::now().checked_add(d)
            }
        });
        let immediate = timeout.is_some_and(|d| d.is_zero());
        while !immediate && st.cmds.is_empty() && st.done.is_empty() && !st.stop && !st.ttl_nudge {
            match deadline {
                None => {
                    st = self.ready.wait(st).unwrap_or_else(PoisonError::into_inner);
                }
                Some(until) => {
                    let Some(left) = until.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    let (next, res) = self
                        .ready
                        .wait_timeout(st, left)
                        .unwrap_or_else(PoisonError::into_inner);
                    st = next;
                    if res.timed_out() {
                        break;
                    }
                }
            }
        }
        st.ttl_nudge = false;
        done.extend(st.done.drain(..));
        let n = st.cmds.len().min(max);
        cmds.extend(st.cmds.drain(..n));
        let exit = st.stop && st.cmds.is_empty();
        drop(st);
        if n > 0 {
            self.space.notify_all();
        }
        exit
    }

    /// Writer exit: marks the queue closed and hands back every unprocessed command
    /// (the caller answers them outside the lock).
    fn close(&self) -> VecDeque<Cmd> {
        let mut st = lock(&self.state);
        st.stop = true;
        st.closed = true;
        st.done.clear();
        let rest = core::mem::take(&mut st.cmds);
        drop(st);
        self.fenced.store(true, Ordering::Release);
        self.space.notify_all();
        self.exited.notify_all();
        rest
    }

    fn wait_closed(&self) {
        let mut st = lock(&self.state);
        while !st.closed {
            st = self.exited.wait(st).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// [`Self::wait_closed`] for at most `limit`: `true` once the writer exited (the
    /// checkpoint thread joined, the WAL lock released), `false` on expiry.
    fn wait_closed_for(&self, limit: Duration) -> bool {
        let deadline = Instant::now().checked_add(limit);
        let mut st = lock(&self.state);
        while !st.closed {
            let Some(left) = deadline.and_then(|d| d.checked_duration_since(Instant::now())) else {
                return false;
            };
            if left.is_zero() {
                return false;
            }
            st = self
                .exited
                .wait_timeout(st, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        true
    }
}

// ---------------------------------------------------------------------- store

struct CkptWork {
    job: CheckpointJob,
    waiters: Vec<Reply<core::result::Result<u64, StoreError>>>,
}

/// Writer-side counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RaftStoreStats {
    /// Group-commit rounds that reached the WAL.
    pub wal_rounds: u64,
    /// Proposals answered.
    pub proposals: u64,
    /// Largest number of proposals in one round.
    pub max_round: u64,
    /// Checkpoints made durable (background and inline).
    pub checkpoints: u64,
    /// `RingFull` reliefs (inline checkpoints under backpressure).
    pub ring_full_stalls: u64,
}

#[derive(Debug, Default)]
struct Stats {
    wal_rounds: AtomicU64,
    proposals: AtomicU64,
    max_round: AtomicU64,
    checkpoints: AtomicU64,
    ring_full_stalls: AtomicU64,
}

#[derive(Debug)]
struct Shared {
    mvcc: MvccCacher,
    queue: Arc<CmdQueue>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// Store threads (never joined, nor waited for, from themselves).
    writer_id: ThreadId,
    ckpt_id: ThreadId,
    stats: Arc<Stats>,
    /// Mirror of the writer's replicated compaction floor ([`RaftCore::compacted_rev`]).
    compacted: Arc<AtomicU64>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        // Last handle gone (possibly on the writer thread itself, inside a waker it is
        // invoking): signal out of band — never a queue slot, never a join.
        self.queue.request_stop();
        // F-155: off the store threads, wait (bounded) for the writer to exit so the WAL
        // `flock` is free once the last handle is gone and an in-process reopen of the
        // same directory is not refused with `Locked`. Never on a store thread (the
        // writer, or the checkpoint thread it joins, would wait on itself); never a join;
        // the lock itself is untouched: it is released only by the exiting writer.
        let me = std::thread::current().id();
        if me != self.writer_id && me != self.ckpt_id {
            let _exited = self.queue.wait_closed_for(DROP_EXIT_WAIT);
        }
    }
}

/// The durable single-voter store. Cheap to clone; all clones share one writer.
///
/// Dropping the last handle only *requests* the stop and never blocks (it may run on
/// the writer thread itself, inside a waker): the writer exits, and releases the WAL's
/// exclusive `flock`, asynchronously. Call [`Self::shutdown`] before reopening the same
/// directory; a reopen right after a bare drop can fail with `Locked`.
#[derive(Clone, Debug)]
pub struct RaftStore {
    shared: Arc<Shared>,
}

impl RaftStore {
    /// Recovers ([`RaftCore::open`]) and starts the writer + checkpoint threads.
    pub fn open<S, C>(wal_store: S, ckpts: C, cfg: RaftConfig) -> Result<(Self, OpenReport)>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
    {
        Self::open_with_options(wal_store, ckpts, RaftOpenOptions::from(cfg))
    }

    /// [`Self::open`] with explicit [`RaftOpenOptions`] (e.g. a secondary label index).
    pub fn open_with_options<S, C>(
        wal_store: S,
        ckpts: C,
        opts: RaftOpenOptions,
    ) -> Result<(Self, OpenReport)>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
    {
        Self::open_with_clock_and_options(wal_store, ckpts, opts, MonotonicClock::default())
    }

    /// [`Self::open`] with an injectable monotonic clock for TTL expiry (tests / DST).
    pub fn open_with_clock<S, C, K>(
        wal_store: S,
        ckpts: C,
        cfg: RaftConfig,
        clock: K,
    ) -> Result<(Self, OpenReport)>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
        K: RaftClock + 'static,
    {
        Self::open_with_clock_and_options(wal_store, ckpts, RaftOpenOptions::from(cfg), clock)
    }

    /// [`Self::open_with_options`] with an injectable monotonic clock.
    pub fn open_with_clock_and_options<S, C, K>(
        wal_store: S,
        mut ckpts: C,
        opts: RaftOpenOptions,
        clock: K,
    ) -> Result<(Self, OpenReport)>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
        K: RaftClock + 'static,
    {
        let (mut core, report) = RaftCore::open_with_options(wal_store, &mut ckpts, opts)?;
        core.set_now_ms(clock.now_ms());
        Ok((Self::start_with_clock(core, ckpts, clock)?, report))
    }

    /// Production layout: `rk-wal` in `wal.dir`, checkpoints in `checkpoint_dir`.
    ///
    /// Both are created as **leaf** directories only (like `rk-wal`): the immediate
    /// parent of `wal.dir` and of `checkpoint_dir` must already exist, and it is
    /// re-`fsync`ed on every open whether the leaf was just created or already existed.
    ///
    /// Order matters: the WAL store opens first and takes `rk-wal`'s exclusive `flock`
    /// (a second opener is refused before touching anything), the checkpoint directory is
    /// opened read-only, and stale `.tmp` files are swept only after compatibility
    /// validation succeeds under that lock. Both directories get the same
    /// volatile-filesystem policy ([`LinuxStoreConfig::allow_volatile`]).
    pub fn open_linux(
        wal: LinuxStoreConfig,
        checkpoint_dir: impl Into<PathBuf>,
        cfg: RaftConfig,
    ) -> Result<(Self, OpenReport)> {
        Self::open_linux_with_options(wal, checkpoint_dir, RaftOpenOptions::from(cfg))
    }

    /// [`Self::open_linux`] with explicit [`RaftOpenOptions`] (e.g. a secondary label index).
    pub fn open_linux_with_options(
        wal: LinuxStoreConfig,
        checkpoint_dir: impl Into<PathBuf>,
        open_opts: RaftOpenOptions,
    ) -> Result<(Self, OpenReport)> {
        let opts = DirCheckpointOptions {
            allow_volatile: wal.allow_volatile,
        };
        let store = LinuxDirectStore::open(wal).map_err(|e| wal_err("open WAL store", e))?;
        let ckpts = DirCheckpointStore::open_with(checkpoint_dir, opts)?;
        Self::open_linux_store(store, ckpts, open_opts)
    }

    /// [`Self::open_linux`] on **already opened, descriptor-pinned** directories:
    /// `wal_dir` (taken over by [`LinuxDirectStore::open_pinned`], which takes its
    /// exclusive `flock`) and `checkpoint_dir` ([`DirCheckpointStore::open_pinned`]).
    /// `wal.dir` and `checkpoint_display` only name them in diagnostics — no path is
    /// resolved, so a caller that pinned both relative to a locked, identity-checked data
    /// dir fd can never be redirected (and its checkpoint thread never publish elsewhere)
    /// by an ancestor symlink re-pointed during or after the open (Astra 6.2 R4 P1-2).
    /// The caller owns both leaves' durable creation (their parent `fsync`).
    pub fn open_linux_pinned(
        wal: LinuxStoreConfig,
        wal_dir: OwnedFd,
        checkpoint_dir: OwnedFd,
        checkpoint_display: impl Into<PathBuf>,
        cfg: RaftConfig,
    ) -> Result<(Self, OpenReport)> {
        Self::open_linux_pinned_with_options(
            wal,
            wal_dir,
            checkpoint_dir,
            checkpoint_display,
            RaftOpenOptions::from(cfg),
        )
    }

    /// [`Self::open_linux_pinned`] with explicit [`RaftOpenOptions`] (e.g. a secondary label
    /// index).
    pub fn open_linux_pinned_with_options(
        wal: LinuxStoreConfig,
        wal_dir: OwnedFd,
        checkpoint_dir: OwnedFd,
        checkpoint_display: impl Into<PathBuf>,
        open_opts: RaftOpenOptions,
    ) -> Result<(Self, OpenReport)> {
        let opts = DirCheckpointOptions {
            allow_volatile: wal.allow_volatile,
        };
        let store = LinuxDirectStore::open_pinned(wal_dir, wal)
            .map_err(|e| wal_err("open WAL store", e))?;
        let ckpts = DirCheckpointStore::open_pinned(checkpoint_dir, checkpoint_display, opts)?;
        Self::open_linux_store(store, ckpts, open_opts)
    }

    /// [`Self::open`] for the production block store, additionally recording its
    /// [`rk_wal::StoreReport`] in [`OpenReport::wal_store`]. The sync mode (and the
    /// start-up probe behind it) is chosen while the WAL engine opens, so the report is
    /// read only after [`RaftCore::open`] returns.
    fn open_linux_store(
        store: LinuxDirectStore,
        mut ckpts: DirCheckpointStore,
        open_opts: RaftOpenOptions,
    ) -> Result<(Self, OpenReport)> {
        let (mut core, mut report) = RaftCore::open_with_options(store, &mut ckpts, open_opts)?;
        report.wal_store = Some(core.wal().store().report().clone());
        let clock = MonotonicClock::default();
        core.set_now_ms(clock.now_ms());
        Ok((Self::start_with_clock(core, ckpts, clock)?, report))
    }

    /// Starts the writer and checkpoint threads around an opened core. `ckpts` must be
    /// the handle `core` was opened with ([`ErrorKind::ForeignCheckpoint`] otherwise).
    pub fn start<S, C>(core: RaftCore<S>, ckpts: C) -> Result<Self>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
    {
        Self::start_with_clock(core, ckpts, MonotonicClock::default())
    }

    /// [`Self::start`] with an injectable monotonic clock for TTL expiry.
    pub fn start_with_clock<S, C, K>(core: RaftCore<S>, ckpts: C, clock: K) -> Result<Self>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
        K: RaftClock + 'static,
    {
        if ckpts.bound_owner() != core.instance_id() {
            return Err(err(
                ErrorKind::ForeignCheckpoint,
                "checkpoint store is not the one the core was opened with",
            ));
        }
        let cfg = *core.config();
        let mvcc = core.mvcc_handle().clone();
        let compacted = core.compacted_rev_handle();
        let queue = Arc::new(CmdQueue::new(cfg.queue_capacity));
        let (job_tx, job_rx) = sync_channel::<CkptWork>(1);
        let ckpts = Arc::new(Mutex::new(ckpts));
        let stats = Arc::new(Stats::default());
        let ckpt_thread = Checkpointer {
            ckpts: Arc::clone(&ckpts),
            jobs: job_rx,
            done: Arc::clone(&queue),
            stats: Arc::clone(&stats),
        };
        let h1 = spawn("rk-raft-ckpt", cfg.thread_stack_bytes, move || {
            ckpt_thread.run();
        })?;
        let ckpt_id = h1.thread().id();
        // The writer owns the checkpointer's handle and joins it before dropping the
        // core (and the WAL lock). On a failed spawn the dropped closure does the same.
        let writer = Writer::new(
            core,
            Arc::clone(&queue),
            job_tx,
            h1,
            ckpts,
            Arc::clone(&stats),
            clock,
        );
        let h2 = spawn("rk-raft-writer", cfg.thread_stack_bytes, move || {
            writer.run();
        })?;
        Ok(RaftStore {
            shared: Arc::new(Shared {
                mvcc,
                queue,
                writer_id: h2.thread().id(),
                ckpt_id,
                threads: Mutex::new(vec![h2]),
                stats,
                compacted,
            }),
        })
    }

    /// Wakes the writer thread to re-evaluate TTL expiry deadlines immediately
    /// (useful after advancing an injected clock in tests).
    pub fn wake_ttl_sweep(&self) {
        self.shared.queue.nudge_ttl();
    }

    /// Read-only view of the applied state machine (direct reads, watches, stats). It
    /// has no mutating method: every write goes through the WAL. Unlike the
    /// [`KvStore`] reads it is not fenced after shutdown (diagnostics).
    #[must_use]
    pub fn mvcc(&self) -> ReadOnlyMvcc<'_> {
        ReadOnlyMvcc::new(&self.shared.mvcc)
    }

    /// `true` once the writer stopped or a WAL failure poisoned it: reads, `read_index`
    /// and watches fail with a retryable `503` (reopen the store).
    #[must_use]
    pub fn is_fenced(&self) -> bool {
        self.shared.queue.fenced.load(Ordering::Acquire)
    }

    fn fence(&self) -> core::result::Result<(), StoreError> {
        if self.is_fenced() {
            Err(FENCED)
        } else {
            Ok(())
        }
    }

    /// Explicit, replicated compaction floor: the highest `Compact` entry ever committed
    /// (recovered from checkpoint meta + WAL replay), or [`crate::NEVER_COMPACTED`] when
    /// none was. Unlike [`KvStore::compacted_revision`] (the live floor, which starts at
    /// [`rk_store_api::INITIAL_REVISION`] and also covers a checkpoint's implicit restore
    /// floor) it tells an acknowledged `compact(INITIAL_REVISION)` apart from no
    /// compaction at all, across restarts.
    #[must_use]
    pub fn compacted_rev(&self) -> Revision {
        Revision(self.shared.compacted.load(Ordering::Acquire))
    }

    /// Writer counters.
    #[must_use]
    pub fn stats(&self) -> RaftStoreStats {
        let s = &self.shared.stats;
        RaftStoreStats {
            wal_rounds: s.wal_rounds.load(Ordering::Relaxed),
            proposals: s.proposals.load(Ordering::Relaxed),
            max_round: s.max_round.load(Ordering::Relaxed),
            checkpoints: s.checkpoints.load(Ordering::Relaxed),
            ring_full_stalls: s.ring_full_stalls.load(Ordering::Relaxed),
        }
    }

    fn submit<T>(&self, p: Proposal, map: fn(ProposalResult) -> Option<T>) -> WriteFuture<T> {
        let shot = OneShot::new();
        let reply = Reply {
            shot: Some(Arc::clone(&shot)),
            fallback: uncertain,
        };
        let why = match self.shared.queue.try_push(Cmd::Write(p, reply)) {
            Ok(()) => {
                return WriteFuture {
                    state: WriteState::Waiting { shot, map },
                };
            }
            Err(Refused::Full) => "write queue full",
            Err(Refused::Closed) => "store is shut down",
        };
        WriteFuture {
            state: WriteState::Ready(Some(Err(StoreError::Transient(why)))),
        }
    }

    fn submit_blocking(&self, p: Proposal) -> ProposalOutcome {
        let shot = OneShot::new();
        let reply = Reply {
            shot: Some(Arc::clone(&shot)),
            fallback: uncertain,
        };
        if !self.shared.queue.push_blocking(Cmd::Write(p, reply)) {
            return Err(SHUT_DOWN);
        }
        shot.wait()
    }

    /// Blocking [`KvStore::txn`] for synchronous callers (never call from an executor).
    pub fn txn_blocking(&self, req: TxnRequest) -> core::result::Result<TxnOutcome, StoreError> {
        let r = self.submit_blocking(Proposal::Txn(req))?;
        as_txn(r).ok_or(StoreError::UncertainWrite)
    }

    /// Blocking [`KvStore::batch_txn`].
    pub fn batch_txn_blocking(
        &self,
        req: BatchTxnRequest,
    ) -> core::result::Result<BatchTxnResponse, StoreError> {
        // Compare-only results are already re-inserted by the writer
        // (`raft::align_check_results`).
        let r = self.submit_blocking(Proposal::Batch(req))?;
        as_batch(r).ok_or(StoreError::UncertainWrite)
    }

    /// Blocking [`KvStore::compact`].
    pub fn compact_blocking(&self, rev: Revision) -> core::result::Result<Revision, StoreError> {
        let r = self.submit_blocking(Proposal::Compact(rev))?;
        as_compact(r).ok_or(StoreError::UncertainWrite)
    }

    /// Captures a point-in-time consistent `(snapshot, compacted_rev, ttls)` on
    /// the writer thread without pausing writes.
    pub fn capture_blocking(&self) -> core::result::Result<StoreCapture, StoreError> {
        let shot = OneShot::new();
        let reply = Reply {
            shot: Some(Arc::clone(&shot)),
            fallback: capture_lost,
        };
        if !self.shared.queue.push_blocking(Cmd::Capture(reply)) {
            return Err(SHUT_DOWN);
        }
        shot.wait()
    }

    /// Requests a checkpoint of the state applied by now; resolves once it is durable
    /// (or a newer checkpoint covering it is). Refused with `503` when the queue is full,
    /// the store is shut down, or [`RaftConfig::max_checkpoint_waiters`] are pending.
    pub fn checkpoint(&self) -> CheckpointFuture {
        let shot = OneShot::new();
        let reply = Reply {
            shot: Some(Arc::clone(&shot)),
            fallback: ckpt_lost,
        };
        match self.shared.queue.try_push(Cmd::Checkpoint(reply)) {
            Ok(()) => CheckpointFuture {
                shot: CkptShot::Waiting(shot),
            },
            Err(why) => CheckpointFuture {
                shot: CkptShot::Refused(match why {
                    Refused::Full => "write queue full",
                    Refused::Closed => "store is shut down",
                }),
            },
        }
    }

    /// Evaluates a label selector over the configured `rk-meta-soa` secondary index for
    /// `resource_prefix`, optionally restricted to `namespace`. Returns `Ok(None)` when
    /// no secondary index covers `resource_prefix`; fails closed (`503`) once fenced.
    pub fn select(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> core::result::Result<Option<Selected>, StoreError> {
        self.fence()?;
        Ok(self.shared.mvcc.select(resource_prefix, namespace, sel))
    }

    /// Flushes queued writes, stops both threads and joins them (blocking: call from a
    /// synchronous context). Later writes fail with `503`; reads and watches are fenced.
    /// Once it returns, the checkpoint thread has exited and the WAL lock is released.
    ///
    /// Safe from any thread: called on the writer thread (e.g. from a waker it invokes)
    /// it only requests the stop and returns; it never joins the calling thread.
    pub fn shutdown(&self) {
        let queue = &self.shared.queue;
        queue.request_stop();
        let me = std::thread::current().id();
        if me == self.shared.writer_id || me == self.shared.ckpt_id {
            // On a store thread (inside a waker it invokes): waiting for the writer to
            // exit, or joining, would wait on ourselves.
            return;
        }
        queue.wait_closed();
        let handles = core::mem::take(&mut *lock(&self.shared.threads));
        for h in handles {
            if h.thread().id() != me {
                drop(h.join());
            }
        }
    }
}

impl KvStore for RaftStore {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        self.shared.mvcc.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.shared.mvcc.watch_notified_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.shared.mvcc.compacted_revision()
    }

    /// The replicated floor ([`Self::compacted_rev`]): what any recovery path
    /// (newest checkpoint, or an older one + WAL replay) reproduces.
    fn durable_compacted_revision(&self) -> Revision {
        self.compacted_rev()
    }

    /// Single voter + apply-before-ack: the applied head already covers every
    /// acknowledged write. Fails closed (`503`) once the writer stopped or is poisoned.
    fn read_index(
        &self,
    ) -> impl Future<Output = core::result::Result<Revision, StoreError>> + Send {
        core::future::ready(self.fence().map(|()| self.shared.mvcc.current_revision()))
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<
        Output = core::result::Result<(Option<rk_store_api::KvEntry>, Revision), StoreError>,
    > + Send {
        core::future::ready(
            self.fence()
                .and_then(|()| self.shared.mvcc.get_sync(key, at)),
        )
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = core::result::Result<ListPage, StoreError>> + Send {
        core::future::ready(self.fence().and_then(|()| {
            self.shared
                .mvcc
                .list_page_counted(prefix, start_after, limit, at)
                .map(|c| c.page)
        }))
    }

    fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> impl Future<Output = core::result::Result<ListPage, StoreError>> + Send {
        core::future::ready(self.fence().and_then(|()| {
            self.shared
                .mvcc
                .list_page_counted_opts(prefix, opts)
                .map(|c| c.page)
        }))
    }

    fn txn(
        &self,
        req: TxnRequest,
    ) -> impl Future<Output = core::result::Result<TxnOutcome, StoreError>> + Send {
        self.submit(Proposal::Txn(req), as_txn)
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = core::result::Result<BatchTxnResponse, StoreError>> + Send {
        // Compare-only ops are planned away (never in the durable entry);
        // the writer re-inserts their results in input order
        // (`raft::align_check_results`).
        self.submit(Proposal::Batch(req), as_batch)
    }

    fn compact(
        &self,
        rev: Revision,
    ) -> impl Future<Output = core::result::Result<Revision, StoreError>> + Send {
        self.submit(Proposal::Compact(rev), as_compact)
    }

    fn subscribe(
        &self,
        prefix: &[u8],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.fence()?;
        self.shared.mvcc.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> core::result::Result<MvccWatch, StoreError> {
        self.fence()?;
        self.shared.mvcc.watch_list(prefix)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.fence()?;
        self.shared.mvcc.subscribe_prefixes(prefixes, from_rev)
    }

    fn watch_list_prefixes(
        &self,
        prefixes: &[&[u8]],
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.fence()?;
        self.shared.mvcc.watch_list_prefixes(prefixes)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.fence()?;
        self.shared
            .mvcc
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

fn spawn(name: &str, stack: usize, f: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(stack)
        .spawn(f)
        .map_err(|_spawn| err(ErrorKind::InvalidConfig, "spawn store thread"))
}

// ---------------------------------------------------------------------- threads

struct Checkpointer<C> {
    ckpts: Arc<Mutex<C>>,
    jobs: Receiver<CkptWork>,
    done: Arc<CmdQueue>,
    stats: Arc<Stats>,
}

impl<C: CheckpointStore> Checkpointer<C> {
    fn run(self) {
        while let Ok(work) = self.jobs.recv() {
            let res = {
                let mut g = lock(&self.ckpts);
                work.job.run(&mut *g)
            };
            if matches!(res, Ok(CheckpointRun::Published(_))) {
                self.stats.checkpoints.fetch_add(1, Ordering::Relaxed);
            }
            let answer = match &res {
                Ok(CheckpointRun::Published(d)) => Ok(d.index()),
                // A newer durable checkpoint already covers this request.
                Ok(CheckpointRun::Superseded(newer)) => Ok(*newer),
                Err(e) => Err(e.to_store_error()),
            };
            // Out of band, never blocking: the writer may be gone already.
            self.done.push_done(res);
            for w in work.waiters {
                w.send(answer.clone());
            }
        }
    }
}

/// Raises the read / watch fence and closes every watch (idempotent). Called by the
/// writer **before** any waiter of a poisoned round is answered, and from
/// `Writer::drop` before its pending replies drop (unwind).
fn fence_poisoned(queue: &CmdQueue, mvcc: &MvccCacher) {
    if !queue.fenced.swap(true, Ordering::AcqRel) {
        mvcc.close_watches();
    }
}

/// Fences the store and answers everything left when the writer exits — also on unwind.
/// Declared before (so dropped after) the [`Writer`], whose own drop joins the
/// checkpoint thread and releases the WAL: `shutdown()` returns only after both.
struct ExitGuard {
    queue: Arc<CmdQueue>,
    mvcc: MvccCacher,
}

impl Drop for ExitGuard {
    fn drop(&mut self) {
        // Fence and close watches *before* announcing the exit, so `shutdown()` returns
        // only once both took effect.
        self.queue.fenced.store(true, Ordering::Release);
        self.mvcc.close_watches();
        let rest = self.queue.close();
        for cmd in rest {
            cmd.reject(SHUT_DOWN);
        }
    }
}

/// The writer thread's state. Its `Drop` raises the read / watch fence (closing every
/// watch), then stops and joins the checkpoint thread, all **before** any field — the
/// pending replies, then `core` and with it the WAL's exclusive lock — is dropped.
struct Writer<S: BlockStore, C, K> {
    jobs: Option<SyncSender<CkptWork>>,
    ckpt_thread: Option<JoinHandle<()>>,
    core: RaftCore<S>,
    mvcc: MvccCacher,
    queue: Arc<CmdQueue>,
    ckpts: Arc<Mutex<C>>,
    clock: K,
    expiry_backoff_until_ms: u64,
    in_flight: bool,
    ckpt_waiters: Vec<Reply<core::result::Result<u64, StoreError>>>,
    capture_waiters: Vec<Reply<core::result::Result<StoreCapture, StoreError>>>,
    cmds: Vec<Cmd>,
    done: Vec<Result<CheckpointRun>>,
    slots: Vec<Slot>,
    replies: Vec<Option<Reply<ProposalOutcome>>>,
    stats: Arc<Stats>,
}

impl<S: BlockStore, C: CheckpointStore, K: RaftClock> Writer<S, C, K> {
    fn new(
        core: RaftCore<S>,
        queue: Arc<CmdQueue>,
        jobs: SyncSender<CkptWork>,
        ckpt_thread: JoinHandle<()>,
        ckpts: Arc<Mutex<C>>,
        stats: Arc<Stats>,
        clock: K,
    ) -> Self {
        let max = core.config().max_batch;
        Writer {
            mvcc: core.mvcc_handle().clone(),
            core,
            queue,
            jobs: Some(jobs),
            ckpt_thread: Some(ckpt_thread),
            ckpts,
            clock,
            expiry_backoff_until_ms: 0,
            in_flight: false,
            ckpt_waiters: Vec::new(),
            capture_waiters: Vec::new(),
            cmds: Vec::with_capacity(max),
            done: Vec::new(),
            slots: Vec::with_capacity(max + 1),
            replies: Vec::with_capacity(max + 1),
            stats,
        }
    }

    fn run(self) {
        let _guard = ExitGuard {
            queue: Arc::clone(&self.queue),
            mvcc: self.mvcc.clone(),
        };
        // A local declared after the guard: dropped (checkpointer joined, WAL released)
        // before the guard announces the exit — also on unwind.
        let mut this = self;
        this.run_loop();
        this.stop();
    }

    fn run_loop(&mut self) {
        let max = self.core.config().max_batch;
        loop {
            // Idle WAL slot preparation: poll instead of waiting, one bounded step per idle
            // round, so a write never queues behind more than one clearing write.
            let prepare = self.core.wal_needs_prepare();
            let timeout = if prepare {
                Some(Duration::ZERO)
            } else {
                self.core.next_ttl_deadline_ms().map(|deadline| {
                    let target = deadline.max(self.expiry_backoff_until_ms);
                    Duration::from_millis(target.saturating_sub(self.clock.now_ms()))
                })
            };
            let exit = self
                .queue
                .pop_round_timeout(max, timeout, &mut self.cmds, &mut self.done);
            let mut done = core::mem::take(&mut self.done);
            for res in &done {
                self.on_checkpoint_done(res);
            }
            done.clear();
            self.done = done;
            let now_ms = self.clock.now_ms();
            self.core.set_now_ms(now_ms);
            let expiry_slot = if !exit && now_ms >= self.expiry_backoff_until_ms {
                self.core.build_expiry_proposal(now_ms).map(|expiry| {
                    let idx = self.slots.len();
                    self.slots.push(Slot::new(expiry));
                    self.replies.push(None);
                    idx
                })
            } else {
                None
            };
            let idle = self.cmds.is_empty() && expiry_slot.is_none();
            let mut cmds = core::mem::take(&mut self.cmds);
            for cmd in cmds.drain(..) {
                self.absorb(cmd);
            }
            self.cmds = cmds;
            self.round(expiry_slot);
            if prepare && idle && !exit {
                self.core.prepare_wal_step();
            }
            self.flush_captures();
            self.maybe_checkpoint();
            if exit {
                // Clean stop: finish the next slot's preparation (zeros into a slot with no
                // live data; at most one segment) so the next open finds it ready and the
                // files a clean stop leaves do not depend on how many idle rounds ran.
                while self.core.prepare_wal_step() {}
                break;
            }
        }
    }

    fn on_checkpoint_done(&mut self, res: &Result<CheckpointRun>) {
        self.in_flight = false;
        if let Ok(CheckpointRun::Published(done)) = res {
            // A refused floor only delays recycling; the checkpoint is durable.
            drop(self.core.finish_checkpoint(*done));
        }
    }

    /// Takes one command.
    fn absorb(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Write(p, reply) => {
                self.slots.push(Slot::new(p));
                self.replies.push(Some(reply));
            }
            Cmd::Checkpoint(reply) => {
                if self.ckpt_waiters.len() >= self.core.config().max_checkpoint_waiters {
                    reply.send(Err(StoreError::Transient(
                        "too many pending checkpoint requests",
                    )));
                } else {
                    self.ckpt_waiters.push(reply);
                }
            }
            Cmd::Capture(reply) => {
                self.capture_waiters.push(reply);
            }
        }
    }

    fn flush_captures(&mut self) {
        if self.capture_waiters.is_empty() {
            return;
        }
        if self.core.is_poisoned() {
            for r in self.capture_waiters.drain(..) {
                r.send(Err(StoreError::Transient("store is poisoned")));
            }
            return;
        }
        let cap = StoreCapture {
            snapshot: self.mvcc.snapshot(),
            compacted_rev: self.core.compacted_rev(),
            ttls: self.core.snapshot_ttls(),
        };
        for r in self.capture_waiters.drain(..) {
            r.send(Ok(cap.clone()));
        }
    }

    fn round(&mut self, expiry_slot: Option<usize>) {
        if self.slots.is_empty() {
            return;
        }
        let n = u64::try_from(self.slots.len()).unwrap_or(u64::MAX);
        let Writer {
            core,
            ckpts,
            stats,
            slots,
            replies,
            queue,
            mvcc,
            ..
        } = self;
        core.drive(
            slots,
            &mut |core: &mut RaftCore<S>, retain: usize| {
                stats.ring_full_stalls.fetch_add(1, Ordering::Relaxed);
                let mut g = lock(ckpts);
                let ok = core.checkpoint_sync_retaining(&mut *g, retain).is_ok();
                drop(g);
                if ok {
                    stats.checkpoints.fetch_add(1, Ordering::Relaxed);
                }
                ok
            },
            // Releases outcomes that read only durable state before the WAL write.
            &mut |offset: usize, window: &[Slot], poisoned: bool| {
                if poisoned {
                    fence_poisoned(queue, mvcc);
                }
                let tail = replies.get_mut(offset..).unwrap_or_default();
                for (slot, reply) in window.iter().zip(tail.iter_mut()) {
                    if slot.early {
                        if let (Some(o), Some(r)) = (&slot.outcome, reply.take()) {
                            r.send(o.clone());
                        }
                    }
                }
            },
        );
        self.stats.wal_rounds.fetch_add(1, Ordering::Relaxed);
        self.stats.proposals.fetch_add(n, Ordering::Relaxed);
        self.stats.max_round.fetch_max(n, Ordering::Relaxed);
        if let Some(idx) = expiry_slot {
            let failed = self
                .slots
                .get(idx)
                .is_some_and(|s| matches!(s.outcome, Some(Err(_)) | None));
            self.expiry_backoff_until_ms = if failed {
                self.clock.now_ms().saturating_add(100)
            } else {
                0
            };
        }
        if self.core.is_poisoned() {
            // Fail closed *before* answering: readers and watchers must not keep
            // consuming a state the WAL can no longer extend, and a caller woken by its
            // `504` must already see the `503` fence (reopen to resolve the round).
            fence_poisoned(&self.queue, &self.mvcc);
        }
        // Answer in order, taking ONE reply at a time: every unsent reply stays in
        // `self.replies`. If a caller's `wake()` panics, the rest drop only with the
        // `Writer` — after `Writer::drop` raised the read fence and closed every watch —
        // so a caller woken by that fallback `504` already sees `503` (never a `Drain`
        // dropping them mid-unwind, before the fence).
        for (slot, reply) in self.slots.iter_mut().zip(self.replies.iter_mut()) {
            if let Some(r) = reply.take() {
                r.send(
                    slot.outcome
                        .take()
                        .unwrap_or(Err(StoreError::Transient("WAL ring full"))),
                );
            }
        }
        self.slots.clear();
        self.replies.clear();
    }

    fn maybe_checkpoint(&mut self) {
        if self.in_flight || (!self.core.checkpoint_due() && self.ckpt_waiters.is_empty()) {
            return;
        }
        let Some(jobs) = &self.jobs else { return };
        let work = CkptWork {
            job: self.core.begin_checkpoint(),
            waiters: core::mem::take(&mut self.ckpt_waiters),
        };
        match jobs.try_send(work) {
            Ok(()) => self.in_flight = true,
            Err(TrySendError::Full(w) | TrySendError::Disconnected(w)) => {
                for r in w.waiters {
                    r.send(Err(StoreError::Transient("checkpoint thread unavailable")));
                }
            }
        }
    }

    fn stop(mut self) {
        for r in self.ckpt_waiters.drain(..) {
            r.send(Err(SHUT_DOWN));
        }
        for r in self.capture_waiters.drain(..) {
            r.send(Err(SHUT_DOWN));
        }
        // `Drop` joins the checkpointer, then the core (WAL lock) goes; `ExitGuard`
        // then closes + fences the queue, rejects stragglers, closes watches.
    }
}

impl<S: BlockStore, C, K> Drop for Writer<S, C, K> {
    fn drop(&mut self) {
        // Fail closed **first**: `Drop::drop` runs before any field is dropped, and the
        // fields hold every still-pending reply (`replies`, `cmds`, `ckpt_waiters`), each
        // answering `504` / `503` from its own `Drop`. On an unwind out of the WAL (e.g.
        // a panicking device in `commit`) a waiter woken by that `504` must already see
        // `read_index` fenced (`503`) and every watch closed — exactly like the poisoned
        // path in `round`. Idempotent; on a clean stop `ExitGuard` would do the same.
        fence_poisoned(&self.queue, &self.mvcc);
        // The checkpointer exits after its current job once its sender is gone. Join it
        // while `core` still holds the WAL's exclusive lock, so no reopener can sweep or
        // race an in-flight `.tmp`. It never waits on the writer, and the writer is never
        // dropped on the checkpoint thread (guarded anyway: never join ourselves).
        self.jobs = None;
        if let Some(h) = self.ckpt_thread.take() {
            if h.thread().id() != std::thread::current().id() {
                drop(h.join());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;
    use std::thread::Thread;

    use rk_store_api::WatchCursor;
    use rk_wal::{Geometry, MemStore};

    use super::*;
    use crate::checkpoint::MemCheckpointStore;

    fn mem_store(cfg: RaftConfig) -> RaftStore {
        let wal = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        RaftStore::open(wal, MemCheckpointStore::default(), cfg)
            .unwrap()
            .0
    }

    fn ready<F: Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        match f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Ready(v) => v,
            Poll::Pending => panic!("must be ready on first poll"),
        }
    }

    struct Unpark(Thread);

    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }

    fn block<F: Future>(f: F) -> F::Output {
        let mut f = core::pin::pin!(f);
        let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
        let mut cx = Context::from_waker(&waker);
        loop {
            if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
                return v;
            }
            std::thread::park();
        }
    }

    #[derive(Default)]
    struct Count(AtomicUsize);

    impl Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn put_cmd(key: &str) -> (Cmd, WriteFuture<TxnOutcome>) {
        let shot = OneShot::new();
        let reply = Reply {
            shot: Some(Arc::clone(&shot)),
            fallback: uncertain,
        };
        let cmd = Cmd::Write(Proposal::Txn(TxnRequest::put(key.to_owned(), "v")), reply);
        let fut = WriteFuture {
            state: WriteState::Waiting { shot, map: as_txn },
        };
        (cmd, fut)
    }

    /// Deterministically parks a hooked write on `waker` with the queue holding
    /// `capacity + 1` commands, while the writer is blocked on the queue lock; `then`
    /// runs before the lock is released. Returns the hooked future.
    fn park_hooked(
        queue: &CmdQueue,
        waker: &Waker,
        then: impl FnOnce(),
    ) -> (WriteFuture<TxnOutcome>, Vec<WriteFuture<TxnOutcome>>) {
        let mut st = lock(&queue.state);
        let (cmd, mut hooked) = put_cmd("/hook");
        st.cmds.push_back(cmd);
        let mut rest = Vec::new();
        for i in 0..queue.capacity {
            let (cmd, fut) = put_cmd(&format!("/fill/{i}"));
            st.cmds.push_back(cmd);
            rest.push(fut);
        }
        assert!(
            Pin::new(&mut hooked)
                .poll(&mut Context::from_waker(waker))
                .is_pending()
        );
        then();
        drop(st);
        queue.ready.notify_all();
        (hooked, rest)
    }

    #[test]
    fn compacted_rev_mirrors_the_replicated_floor() {
        let store = mem_store(RaftConfig::default());
        assert_eq!(store.compacted_rev(), crate::NEVER_COMPACTED);
        store.txn_blocking(TxnRequest::put("/a", "1")).unwrap();
        let initial = Revision(rk_store_api::INITIAL_REVISION);
        assert_eq!(store.compact_blocking(initial).unwrap(), initial);
        // The live floor did not move, the replicated one did.
        assert_eq!(KvStore::compacted_revision(&store), initial);
        assert_eq!(store.compacted_rev(), initial);
        let head = store.current_revision();
        store.compact_blocking(head).unwrap();
        assert_eq!(store.compacted_rev(), head);
        store.shutdown();
    }

    #[test]
    fn reads_and_watches_fail_closed_after_shutdown() {
        let store = mem_store(RaftConfig::default());
        store.txn_blocking(TxnRequest::put("/a", "1")).unwrap();
        let mut watch = store.subscribe(b"/", store.current_revision()).unwrap();
        let count = Arc::new(Count::default());
        let waker = Waker::from(Arc::clone(&count));
        let mut cx = Context::from_waker(&waker);
        assert!(watch.poll_event(&mut cx).is_pending());
        assert!(ready(store.read_index()).is_ok());
        assert!(!store.is_fenced());

        store.shutdown();
        assert!(store.is_fenced());
        assert!(count.0.load(Ordering::SeqCst) >= 1, "parked watch woken");
        assert!(matches!(
            watch.poll_event(&mut cx),
            Poll::Ready(Err(StoreError::Transient(_)))
        ));
        assert!(matches!(
            ready(store.read_index()),
            Err(StoreError::Transient(_))
        ));
        assert!(matches!(
            ready(store.get(b"/a", None)),
            Err(StoreError::Transient(_))
        ));
        assert!(matches!(
            ready(store.list_page(b"/", None, 10, None)),
            Err(StoreError::Transient(_))
        ));
        assert!(matches!(
            store.subscribe(b"/", store.current_revision()),
            Err(StoreError::Transient(_))
        ));
        assert!(matches!(
            store.watch_list(b"/"),
            Err(StoreError::Transient(_))
        ));
        assert!(matches!(
            ready(store.checkpoint()),
            Err(StoreError::Transient(_))
        ));
        assert!(matches!(
            store.txn_blocking(TxnRequest::put("/a", "2")),
            Err(StoreError::Transient(_))
        ));
        // Idempotent, also from a second handle.
        store.clone().shutdown();
    }

    /// Drops the last store handle from inside `wake()`, i.e. on the writer thread.
    struct DropOnWake {
        store: Mutex<Option<RaftStore>>,
        woke_on: Mutex<Option<ThreadId>>,
    }

    impl Wake for DropOnWake {
        fn wake(self: Arc<Self>) {
            *lock(&self.woke_on) = Some(std::thread::current().id());
            let store = lock(&self.store).take();
            // Last handle: `Shared::drop` must not block on the (full) queue.
            drop(store);
        }
    }

    #[test]
    fn last_handle_dropped_from_writer_waker_with_full_queue_never_deadlocks() {
        let cfg = RaftConfig {
            queue_capacity: 2,
            max_batch: 1,
            ..RaftConfig::default()
        };
        let store = mem_store(cfg);
        let queue = Arc::clone(&store.shared.queue);
        let writer_id = store.shared.writer_id;
        let hook = Arc::new(DropOnWake {
            store: Mutex::new(None),
            woke_on: Mutex::new(None),
        });
        let waker = Waker::from(Arc::clone(&hook));
        // Our only handle moves into the hook while the writer is blocked: the writer's
        // reply to the hooked write runs `wake()` and drops the last handle on the
        // writer thread with the bounded queue still full behind it.
        let (mut hooked, rest) = park_hooked(&queue, &waker, || {
            *lock(&hook.store) = Some(store);
        });
        queue.wait_closed();
        assert_eq!(*lock(&hook.woke_on), Some(writer_id), "woken by the writer");
        assert!(
            lock(&hook.store).is_none(),
            "the hook dropped the last handle"
        );
        assert!(matches!(
            Pin::new(&mut hooked).poll(&mut Context::from_waker(&waker)),
            Poll::Ready(Ok(TxnOutcome::Committed { .. }))
        ));
        // Queued commands are flushed (or answered), never left hanging.
        for f in rest {
            assert!(matches!(
                block(f),
                Ok(TxnOutcome::Committed { .. }) | Err(StoreError::Transient(_))
            ));
        }
    }

    #[test]
    fn shutdown_from_writer_waker_does_not_join_itself() {
        struct ShutdownOnWake(Mutex<Option<RaftStore>>, AtomicUsize);
        impl Wake for ShutdownOnWake {
            fn wake(self: Arc<Self>) {
                if let Some(s) = lock(&self.0).as_ref() {
                    s.shutdown();
                    self.1.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        let store = mem_store(RaftConfig::default());
        let hook = Arc::new(ShutdownOnWake(
            Mutex::new(Some(store.clone())),
            AtomicUsize::new(0),
        ));
        let waker = Waker::from(Arc::clone(&hook));
        let queue = Arc::clone(&store.shared.queue);
        let (hooked, rest) = park_hooked(&queue, &waker, || {});
        // Returns once the writer exited: the in-waker shutdown did not deadlock.
        queue.wait_closed();
        assert_eq!(hook.1.load(Ordering::SeqCst), 1);
        assert!(block(hooked).is_ok());
        drop(rest);
        store.shutdown();
        assert!(store.is_fenced());
        drop(lock(&hook.0).take());
    }

    #[test]
    fn checkpoint_waiters_are_bounded() {
        let cfg = RaftConfig {
            max_checkpoint_waiters: 1,
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let store = mem_store(cfg);
        let futs: Vec<_> = (0..64).map(|_| store.checkpoint()).collect();
        let (mut ok, mut refused) = (0, 0);
        for f in futs {
            match block(f) {
                Ok(_) => ok += 1,
                Err(StoreError::Transient(_)) => refused += 1,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert!(ok >= 1, "at least one checkpoint completes");
        assert!(refused >= 1, "excess waiters are refused, not queued");
        assert_eq!(ok + refused, 64);
        store.shutdown();
    }

    #[test]
    fn oversized_round_commits_in_fitting_prefixes() {
        // 3 x 16 KiB ring; 64 proposals of ~1.5 KiB never fit one WAL write.
        let wal = MemStore::new(Geometry {
            segment_len: 16 * 1024,
            slots: 3,
        })
        .unwrap();
        let cfg = RaftConfig {
            max_batch: 64,
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (store, _) = RaftStore::open(wal, MemCheckpointStore::default(), cfg).unwrap();
        let base = store.current_revision().get();
        // Inject all 64 while the writer is blocked on the queue lock: ONE drained round.
        let futs: Vec<_> = {
            let mut st = lock(&store.shared.queue.state);
            (0..64u32)
                .map(|i| {
                    let shot = OneShot::new();
                    let reply = Reply {
                        shot: Some(Arc::clone(&shot)),
                        fallback: uncertain,
                    };
                    let req = TxnRequest::put(format!("/big/{i}"), vec![b'x'; 1500]);
                    st.cmds.push_back(Cmd::Write(Proposal::Txn(req), reply));
                    WriteFuture {
                        state: WriteState::Waiting { shot, map: as_txn },
                    }
                })
                .collect()
        };
        store.shared.queue.ready.notify_all();
        let mut revs: Vec<u64> = futs
            .into_iter()
            .map(|f| match block(f) {
                Ok(TxnOutcome::Committed { rev, .. }) => rev.get(),
                other => panic!("{other:?}"),
            })
            .collect();
        revs.sort_unstable();
        assert_eq!(revs, (base + 1..=base + 64).collect::<Vec<_>>());
        let stats = store.stats();
        assert!(stats.ring_full_stalls > 0, "{stats:?}");
        assert_eq!(stats.max_round, 64, "one oversized round, split internally");
        store.shutdown();
    }

    /// `MemStore` whose durable writes fail with `EIO` once armed (thread-safe).
    struct FlakyWal {
        inner: MemStore,
        fail: Arc<AtomicBool>,
    }

    impl BlockStore for FlakyWal {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            if self.fail.load(Ordering::SeqCst) {
                return Err(rk_wal::error::err(rk_wal::WalErrorKind::Io, "injected EIO"));
            }
            self.inner.write_durable(slot, offset, data)
        }
    }

    /// Records, *inside* `wake()` (on the writer thread, right as the `504` lands),
    /// what a caller would see from `read_index` / `subscribe`.
    struct ProbeOnWake {
        store: Mutex<Option<RaftStore>>,
        seen: Mutex<Option<(bool, bool)>>,
    }

    impl Wake for ProbeOnWake {
        fn wake(self: Arc<Self>) {
            let probe = lock(&self.store).as_ref().map(|s| {
                (
                    matches!(ready(s.read_index()), Err(StoreError::Transient(_))),
                    matches!(
                        s.subscribe(b"/", s.current_revision()),
                        Err(StoreError::Transient(_))
                    ),
                )
            });
            *lock(&self.seen) = probe;
        }
    }

    #[test]
    fn uncertain_write_waiter_already_sees_the_read_fence() {
        let fail = Arc::new(AtomicBool::new(false));
        let wal = FlakyWal {
            inner: MemStore::new(Geometry {
                segment_len: 64 * 1024,
                slots: 4,
            })
            .unwrap(),
            fail: Arc::clone(&fail),
        };
        let (store, _) =
            RaftStore::open(wal, MemCheckpointStore::default(), RaftConfig::default()).unwrap();
        store.txn_blocking(TxnRequest::put("/p/0", "0")).unwrap();
        let mut watch = store.subscribe(b"/", store.current_revision()).unwrap();
        let probe = Arc::new(ProbeOnWake {
            store: Mutex::new(Some(store.clone())),
            seen: Mutex::new(None),
        });
        let waker = Waker::from(Arc::clone(&probe));
        fail.store(true, Ordering::SeqCst);
        let mut fut = {
            // Park the write on the probe waker before the writer can take it.
            let mut st = lock(&store.shared.queue.state);
            let (cmd, mut fut) = put_cmd("/p/1");
            st.cmds.push_back(cmd);
            assert!(
                Pin::new(&mut fut)
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(st);
            store.shared.queue.ready.notify_all();
            fut
        };
        // The writer answers `504` and exits on the stop request; the probe ran in
        // between, inside the very wake-up that delivered the `504`.
        store.shutdown();
        assert!(matches!(
            Pin::new(&mut fut).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(StoreError::UncertainWrite))
        ));
        assert_eq!(
            *lock(&probe.seen),
            Some((true, true)),
            "woken by 504 => read_index and subscribe already fenced (503)"
        );
        // Existing watch cursors were closed before the reply, too.
        assert!(matches!(
            watch.poll_event(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(StoreError::Transient(_)))
        ));
        drop(lock(&probe.store).take());
    }

    /// `MemStore` whose durable writes **panic** once armed (an unwind out of
    /// `WalEngine::commit` on the writer thread, in an unwind-enabled build).
    struct PanicWal {
        inner: MemStore,
        armed: Arc<AtomicBool>,
    }

    impl BlockStore for PanicWal {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            if self.armed.load(Ordering::SeqCst) {
                panic!("injected WAL device panic during commit");
            }
            self.inner.write_durable(slot, offset, data)
        }
    }

    /// [`ProbeOnWake`] that also polls an already-open watch cursor inside `wake()`:
    /// `(read_index fenced, subscribe fenced, open watch closed)`.
    struct WatchProbeOnWake {
        store: Mutex<Option<RaftStore>>,
        watch: Mutex<Option<MvccWatch>>,
        seen: Mutex<Option<(bool, bool, bool)>>,
    }

    impl Wake for WatchProbeOnWake {
        fn wake(self: Arc<Self>) {
            let closed = lock(&self.watch).as_mut().is_some_and(|w| {
                matches!(
                    w.poll_event(&mut Context::from_waker(Waker::noop())),
                    Poll::Ready(Err(StoreError::Transient(_)))
                )
            });
            let probe = lock(&self.store).as_ref().map(|s| {
                (
                    matches!(ready(s.read_index()), Err(StoreError::Transient(_))),
                    matches!(
                        s.subscribe(b"/", s.current_revision()),
                        Err(StoreError::Transient(_))
                    ),
                    closed,
                )
            });
            *lock(&self.seen) = probe;
        }
    }

    #[test]
    fn writer_unwind_fences_reads_and_closes_watches_before_replies_drop() {
        let armed = Arc::new(AtomicBool::new(false));
        let wal = PanicWal {
            inner: MemStore::new(Geometry {
                segment_len: 64 * 1024,
                slots: 4,
            })
            .unwrap(),
            armed: Arc::clone(&armed),
        };
        let (store, _) =
            RaftStore::open(wal, MemCheckpointStore::default(), RaftConfig::default()).unwrap();
        store.txn_blocking(TxnRequest::put("/u/0", "0")).unwrap();
        let mut watch = store.subscribe(b"/", store.current_revision()).unwrap();
        assert!(
            watch
                .poll_event(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let probe = Arc::new(WatchProbeOnWake {
            store: Mutex::new(Some(store.clone())),
            watch: Mutex::new(Some(watch)),
            seen: Mutex::new(None),
        });
        let waker = Waker::from(Arc::clone(&probe));
        armed.store(true, Ordering::SeqCst);
        let mut fut = {
            // Park the write on the probe waker before the writer can take it.
            let mut st = lock(&store.shared.queue.state);
            let (cmd, mut fut) = put_cmd("/u/1");
            st.cmds.push_back(cmd);
            assert!(
                Pin::new(&mut fut)
                    .poll(&mut Context::from_waker(&waker))
                    .is_pending()
            );
            drop(st);
            store.shared.queue.ready.notify_all();
            fut
        };
        // The writer thread panics inside the WAL commit and unwinds: `Writer` drops
        // (its pending reply answers `504` from `Drop`) before `ExitGuard` runs. The
        // probe ran inside the very wake-up that delivered that `504`.
        store.shutdown();
        assert!(matches!(
            Pin::new(&mut fut).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(StoreError::UncertainWrite))
        ));
        assert_eq!(
            *lock(&probe.seen),
            Some((true, true, true)),
            "woken by an unwind 504 => read_index / subscribe fenced (503) and the open \
             watch already closed"
        );
        assert!(store.is_fenced());
        drop(lock(&probe.watch).take());
        drop(lock(&probe.store).take());
    }

    /// Panics inside `wake()` (a misbehaving caller's executor), on the writer thread.
    struct PanicOnWake;

    impl Wake for PanicOnWake {
        fn wake(self: Arc<Self>) {
            panic!("injected panic in a caller's waker");
        }
    }

    #[test]
    fn panicking_waker_leaves_later_replies_to_drop_after_the_fence() {
        let store = mem_store(RaftConfig::default());
        store.txn_blocking(TxnRequest::put("/k/0", "0")).unwrap();
        let mut watch = store.subscribe(b"/", store.current_revision()).unwrap();
        assert!(
            watch
                .poll_event(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        let probe = Arc::new(WatchProbeOnWake {
            store: Mutex::new(Some(store.clone())),
            watch: Mutex::new(Some(watch)),
            seen: Mutex::new(None),
        });
        let probe_waker = Waker::from(Arc::clone(&probe));
        let panic_waker = Waker::from(Arc::new(PanicOnWake));
        let (mut first, mut second) = {
            // Both writes land in ONE round: the first reply's waker panics.
            let mut st = lock(&store.shared.queue.state);
            let (cmd1, mut first) = put_cmd("/k/1");
            let (cmd2, mut second) = put_cmd("/k/2");
            st.cmds.push_back(cmd1);
            st.cmds.push_back(cmd2);
            assert!(
                Pin::new(&mut first)
                    .poll(&mut Context::from_waker(&panic_waker))
                    .is_pending()
            );
            assert!(
                Pin::new(&mut second)
                    .poll(&mut Context::from_waker(&probe_waker))
                    .is_pending()
            );
            drop(st);
            store.shared.queue.ready.notify_all();
            (first, second)
        };
        // The writer unwinds out of the first `wake()`; the second reply is still held
        // by the `Writer` and answers its `504` only after `Writer::drop` fenced.
        store.shutdown();
        assert!(matches!(
            Pin::new(&mut first).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(TxnOutcome::Committed { .. }))
        ));
        assert!(matches!(
            Pin::new(&mut second).poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(StoreError::UncertainWrite))
        ));
        assert_eq!(
            *lock(&probe.seen),
            Some((true, true, true)),
            "woken by the fallback 504 => read_index / subscribe fenced (503) and the \
             open watch already closed"
        );
        assert!(store.is_fenced());
        drop(lock(&probe.watch).take());
        drop(lock(&probe.store).take());
    }

    /// Checkpoint store whose first `publish` blocks until released.
    struct GatedCkpts {
        inner: MemCheckpointStore,
        entered: Option<std::sync::mpsc::SyncSender<()>>,
        release: Option<Receiver<()>>,
        published: Arc<AtomicBool>,
    }

    impl CheckpointStore for GatedCkpts {
        fn bind(&mut self, owner: u64) {
            self.inner.bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            self.inner.bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            self.inner.list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            self.inner.read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            if let (Some(tx), Some(rx)) = (self.entered.take(), self.release.take()) {
                tx.send(()).unwrap();
                rx.recv().unwrap();
            }
            self.inner.publish(index, bytes)?;
            self.published.store(true, Ordering::SeqCst);
            Ok(())
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            self.inner.remove(index)
        }
    }

    /// WAL store reporting, when dropped (= the WAL lock released), whether the
    /// in-flight checkpoint had already finished.
    struct DropProbeWal {
        inner: MemStore,
        published: Arc<AtomicBool>,
        dropped: SyncSender<bool>,
    }

    impl BlockStore for DropProbeWal {
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            self.inner.read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            self.inner.write_durable(slot, offset, data)
        }
    }

    impl Drop for DropProbeWal {
        fn drop(&mut self) {
            self.dropped
                .try_send(self.published.load(Ordering::SeqCst))
                .unwrap_or_default();
        }
    }

    #[test]
    fn wal_is_released_only_after_the_checkpoint_thread_exited() {
        let published = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = sync_channel(1);
        let (release_tx, release_rx) = sync_channel(1);
        let (dropped_tx, dropped_rx) = sync_channel(1);
        let wal = DropProbeWal {
            inner: MemStore::new(Geometry {
                segment_len: 64 * 1024,
                slots: 4,
            })
            .unwrap(),
            published: Arc::clone(&published),
            dropped: dropped_tx,
        };
        let ckpts = GatedCkpts {
            inner: MemCheckpointStore::default(),
            entered: Some(entered_tx),
            release: Some(release_rx),
            published: Arc::clone(&published),
        };
        let cfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (store, _) = RaftStore::open(wal, ckpts, cfg).unwrap();
        store.txn_blocking(TxnRequest::put("/w/a", "1")).unwrap();
        let ckpt = store.checkpoint();
        entered_rx.recv().unwrap();
        // The checkpoint job is mid-publish. Shut down concurrently: the writer must
        // keep the WAL (its exclusive lock) until the checkpoint thread is gone.
        let stopper = {
            let s = store.clone();
            std::thread::spawn(move || s.shutdown())
        };
        assert_eq!(
            dropped_rx.recv_timeout(std::time::Duration::from_millis(300)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "WAL released while a checkpoint job was still publishing"
        );
        release_tx.send(()).unwrap();
        stopper.join().unwrap();
        assert!(dropped_rx.recv().unwrap(), "checkpoint finished first");
        assert!(block(ckpt).is_ok());
    }

    /// F-155: dropping the last handle (no `shutdown()`) returns only once the writer
    /// exited and the WAL (its exclusive lock) is gone, so an in-process reopen of the
    /// same directory right after the drop is never refused with `Locked`.
    #[test]
    fn dropping_the_last_handle_waits_for_the_wal_release() {
        let (dropped_tx, dropped_rx) = sync_channel(1);
        let wal = DropProbeWal {
            inner: MemStore::new(Geometry {
                segment_len: 64 * 1024,
                slots: 4,
            })
            .unwrap(),
            published: Arc::new(AtomicBool::new(false)),
            dropped: dropped_tx,
        };
        let (store, _) =
            RaftStore::open(wal, MemCheckpointStore::default(), RaftConfig::default()).unwrap();
        let queue = Arc::clone(&store.shared.queue);
        store.txn_blocking(TxnRequest::put("/d/a", "1")).unwrap();
        drop(store);
        assert!(
            lock(&queue.state).closed,
            "the writer exited before `drop` returned"
        );
        assert!(
            dropped_rx.try_recv().is_ok(),
            "the WAL was released before `drop` returned"
        );
    }

    /// F-155: the wait in `Drop` is bounded and never releases the WAL early: with the
    /// writer held up behind a checkpoint that is still publishing, `drop` gives up after
    /// [`DROP_EXIT_WAIT`] and the WAL stays with the writer until the checkpoint finished.
    #[test]
    fn dropping_the_last_handle_is_bounded_and_never_releases_the_wal_early() {
        let published = Arc::new(AtomicBool::new(false));
        let (entered_tx, entered_rx) = sync_channel(1);
        let (release_tx, release_rx) = sync_channel(1);
        let (dropped_tx, dropped_rx) = sync_channel(1);
        let wal = DropProbeWal {
            inner: MemStore::new(Geometry {
                segment_len: 64 * 1024,
                slots: 4,
            })
            .unwrap(),
            published: Arc::clone(&published),
            dropped: dropped_tx,
        };
        let ckpts = GatedCkpts {
            inner: MemCheckpointStore::default(),
            entered: Some(entered_tx),
            release: Some(release_rx),
            published: Arc::clone(&published),
        };
        let cfg = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        };
        let (store, _) = RaftStore::open(wal, ckpts, cfg).unwrap();
        store.txn_blocking(TxnRequest::put("/w/a", "1")).unwrap();
        let ckpt = store.checkpoint();
        entered_rx.recv().unwrap();
        let queue = Arc::clone(&store.shared.queue);
        let started = Instant::now();
        drop(store);
        assert!(
            started.elapsed() >= DROP_EXIT_WAIT,
            "{:?}",
            started.elapsed()
        );
        assert!(!lock(&queue.state).closed, "the writer is still waiting");
        assert_eq!(
            dropped_rx.try_recv(),
            Err(std::sync::mpsc::TryRecvError::Empty),
            "WAL released while a checkpoint job was still publishing"
        );
        release_tx.send(()).unwrap();
        queue.wait_closed();
        assert!(dropped_rx.recv().unwrap(), "checkpoint finished first");
        assert!(block(ckpt).is_ok());
    }

    #[test]
    fn batch_txn_check_ops_fence_without_writing_and_survive_replay() {
        use rk_store_api::{BatchOp, CHECK_IN_TXN, ExpectRev, WriteOp};
        let store = mem_store(RaftConfig::default());
        let fence = match store.txn_blocking(TxnRequest::put("/c/crd", "v")).unwrap() {
            TxnOutcome::Committed { rev, .. } => rev,
            o => panic!("unexpected {o:?}"),
        };
        let head = store.current_revision();
        let e = store
            .batch_txn_blocking(BatchTxnRequest::new(vec![
                BatchOp::check("/c/crd", ExpectRev::Exact(Revision(fence.get() + 1))),
                BatchOp::put("/c/o", "x").with_expect(ExpectRev::Absent),
            ]))
            .unwrap_err();
        assert_eq!(
            e,
            StoreError::Conflict {
                current: Some(fence)
            }
        );
        assert_eq!(store.current_revision(), head);
        // Async and blocking paths both answer one result per input op.
        let ok = block(store.batch_txn(BatchTxnRequest::new(vec![
            BatchOp::check("/c/crd", ExpectRev::Exact(fence)),
            BatchOp::put("/c/o", "x").with_expect(ExpectRev::Absent),
            BatchOp::delete("/c/none"),
        ])))
        .unwrap();
        assert!(ok.mutated);
        let m: Vec<bool> = ok.results.iter().map(|r| r.mutated).collect();
        assert_eq!(m, [false, true, false]);
        let crd = block(store.get(b"/c/crd", None)).unwrap().0.unwrap();
        assert_eq!(crd.mod_rev, fence);
        let only = store
            .batch_txn_blocking(BatchTxnRequest::new(vec![BatchOp::check(
                "/c/crd",
                ExpectRev::Exact(fence),
            )]))
            .unwrap();
        assert!(!only.mutated);
        assert_eq!(only.results.len(), 1);
        let mut t = TxnRequest::put("/c/crd", "v");
        t.op = WriteOp::Check;
        assert_eq!(
            store.txn_blocking(t),
            Err(StoreError::Transient(CHECK_IN_TXN))
        );
    }

    #[test]
    fn batch_txn_per_op_expect_is_all_or_nothing() {
        use rk_store_api::{BatchOp, ExpectRev};
        let store = mem_store(RaftConfig::default());
        let r1 = match store.txn_blocking(TxnRequest::put("/b/1", "v")).unwrap() {
            TxnOutcome::Committed { rev, .. } => rev,
            o => panic!("unexpected {o:?}"),
        };
        let head = store.current_revision();
        // Op 1 would succeed; op 2's `Absent` fails on the live `/b/1`.
        let e = store
            .batch_txn_blocking(BatchTxnRequest::new(vec![
                BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
                BatchOp::put("/b/1", "y").with_expect(ExpectRev::Absent),
            ]))
            .unwrap_err();
        assert_eq!(e, StoreError::Conflict { current: Some(r1) });
        // Stale `Exact` on a delete also aborts the batch.
        let e = store
            .batch_txn_blocking(BatchTxnRequest::new(vec![
                BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
                BatchOp::delete("/b/1").with_expect(ExpectRev::Exact(Revision(r1.get() + 7))),
            ]))
            .unwrap_err();
        assert_eq!(e, StoreError::Conflict { current: Some(r1) });
        // `Exact` on an absent key fails even for an otherwise no-op delete batch.
        let e = store
            .batch_txn_blocking(BatchTxnRequest::new(vec![
                BatchOp::delete("/b/none").with_expect(ExpectRev::Exact(r1)),
            ]))
            .unwrap_err();
        assert_eq!(e, StoreError::Conflict { current: None });
        assert_eq!(store.current_revision(), head, "no revision advanced");
        assert!(block(store.get(b"/b/2", None)).unwrap().0.is_none());
        // All preconditions hold: commits atomically at one revision.
        let ok = store
            .batch_txn_blocking(BatchTxnRequest::new(vec![
                BatchOp::put("/b/2", "x").with_expect(ExpectRev::Absent),
                BatchOp::delete("/b/1").with_expect(ExpectRev::Exact(r1)),
            ]))
            .unwrap();
        assert!(ok.mutated);
        assert_eq!(ok.rev.get(), head.get() + 1);
        assert!(block(store.get(b"/b/1", None)).unwrap().0.is_none());
        assert!(block(store.get(b"/b/2", None)).unwrap().0.is_some());
        store.shutdown();
    }

    #[test]
    fn start_refuses_a_checkpoint_store_the_core_was_not_opened_with() {
        let wal = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let mut ck = MemCheckpointStore::default();
        let (core, _) = RaftCore::open(wal, &mut ck, RaftConfig::default()).unwrap();
        let e = RaftStore::start(core, MemCheckpointStore::default()).unwrap_err();
        assert_eq!(e.kind(), ErrorKind::ForeignCheckpoint);
    }

    #[derive(Clone, Default)]
    struct SharedMemCkpt(Arc<Mutex<MemCheckpointStore>>);

    impl CheckpointStore for SharedMemCkpt {
        fn bind(&mut self, owner: u64) {
            lock(&self.0).bind(owner);
        }
        fn bound_owner(&self) -> u64 {
            lock(&self.0).bound_owner()
        }
        fn list(&mut self) -> std::io::Result<Vec<u64>> {
            lock(&self.0).list()
        }
        fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
            lock(&self.0).read(index, max_len)
        }
        fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
            lock(&self.0).publish(index, bytes)
        }
        fn remove(&mut self, index: u64) -> std::io::Result<()> {
            lock(&self.0).remove(index)
        }
    }

    #[test]
    fn single_node_ttl_key_expires_from_store_and_checkpoint() {
        use bytes::Bytes;
        use rk_store_api::{ExpectRev, TxnReturnFlags, WriteOp};

        let wal = MemStore::new(Geometry {
            segment_len: 64 * 1024,
            slots: 4,
        })
        .unwrap();
        let ck = SharedMemCkpt::default();
        let (store, _) = RaftStore::open(wal, ck.clone(), RaftConfig::default()).unwrap();

        let ev_key = Bytes::from_static(b"/registry/events/default/ev-ttl-repro");
        let cm_key = Bytes::from_static(b"/registry/configmaps/default/cm-keep");

        store
            .txn_blocking(TxnRequest {
                key: ev_key.clone(),
                expect: ExpectRev::Absent,
                op: WriteOp::Put {
                    value: Bytes::from_static(b"event-payload"),
                    ttl_secs: Some(1),
                    rv_offset: None,
                },
                return_flags: TxnReturnFlags::default(),
            })
            .unwrap();
        store
            .txn_blocking(TxnRequest::put(cm_key.clone(), b"cm-payload".as_slice()))
            .unwrap();

        assert!(block(store.get(&ev_key, None)).unwrap().0.is_some());
        assert!(block(store.get(&cm_key, None)).unwrap().0.is_some());

        std::thread::sleep(std::time::Duration::from_millis(1400));

        let (got_ev, _) = block(store.get(&ev_key, None)).unwrap();
        let listed_ev = block(store.list_page(b"/registry/events/", None, 100, None)).unwrap();
        let ckpt_idx = block(store.checkpoint()).unwrap();
        let raw = {
            let mut g = lock(&ck.0);
            g.read(ckpt_idx, u64::MAX).unwrap()
        };
        let decoded = crate::checkpoint::decode_checkpoint(&raw).unwrap();
        let ckpt_has_ev = decoded.entries.iter().any(|e| e.key == ev_key);
        let ckpt_has_cm = decoded.entries.iter().any(|e| e.key == cm_key);

        store.shutdown();

        assert!(
            got_ev.is_none(),
            "expired event must be gone from GET, still found: {got_ev:?}"
        );
        assert!(
            listed_ev.entries.is_empty(),
            "expired event must be gone from LIST, still found {} entries",
            listed_ev.entries.len()
        );
        assert!(
            !ckpt_has_ev,
            "expired event must be gone from persisted checkpoint entry table (entries={})",
            decoded.entries.len()
        );
        assert!(ckpt_has_cm, "non-TTL key must remain in checkpoint");
    }

    #[derive(Clone, Default)]
    struct AtomicClock(Arc<AtomicU64>);

    impl AtomicClock {
        fn advance_ms(&self, delta: u64) {
            self.0.fetch_add(delta, Ordering::SeqCst);
        }
    }

    impl RaftClock for AtomicClock {
        fn now_ms(&self) -> u64 {
            self.0.load(Ordering::SeqCst)
        }
    }

    #[derive(Clone)]
    struct SharedWal(Arc<Mutex<MemStore>>);

    impl BlockStore for SharedWal {
        fn geometry(&self) -> Geometry {
            lock(&self.0).geometry()
        }
        fn read_at(&mut self, slot: u32, offset: u64, buf: &mut [u8]) -> rk_wal::Result<()> {
            lock(&self.0).read_at(slot, offset, buf)
        }
        fn write_durable(&mut self, slot: u32, offset: u64, data: &[u8]) -> rk_wal::Result<()> {
            lock(&self.0).write_durable(slot, offset, data)
        }
    }

    #[test]
    fn single_node_injected_clock_bounded_ttl_sweep_and_checkpoint_restart() {
        use bytes::Bytes;
        use rk_store_api::{ExpectRev, TxnReturnFlags, WriteOp};

        let wal = SharedWal(Arc::new(Mutex::new(
            MemStore::new(Geometry {
                segment_len: 256 * 1024,
                slots: 4,
            })
            .unwrap(),
        )));
        let ck = SharedMemCkpt::default();
        let clock1 = AtomicClock::default();
        let (store, _) =
            RaftStore::open_with_clock(wal.clone(), ck.clone(), RaftConfig::default(), clock1)
                .unwrap();

        // Write 150 TTL keys (> MAX_TTL_EXPIRE_BATCH = 64) plus 1 non-TTL key.
        for i in 0..150u32 {
            store
                .txn_blocking(TxnRequest {
                    key: Bytes::from(format!("/registry/events/default/ev-{i:04}")),
                    expect: ExpectRev::Absent,
                    op: WriteOp::Put {
                        value: Bytes::from_static(b"ev"),
                        ttl_secs: Some(3600),
                        rv_offset: None,
                    },
                    return_flags: TxnReturnFlags::default(),
                })
                .unwrap();
        }
        let keep_key = Bytes::from_static(b"/registry/configmaps/default/keep");
        store
            .txn_blocking(TxnRequest::put(keep_key.clone(), b"stay".as_slice()))
            .unwrap();

        // Persist a checkpoint BEFORE expiry and restart the store to verify
        // TTL metadata survives checkpoint + reopen.
        let pre_ckpt = block(store.checkpoint()).unwrap();
        let pre_raw = {
            let mut g = lock(&ck.0);
            g.read(pre_ckpt, u64::MAX).unwrap()
        };
        let pre_decoded = crate::checkpoint::decode_checkpoint(&pre_raw).unwrap();
        assert_eq!(pre_decoded.ttls().len(), 150);
        store.shutdown();

        let clock2 = AtomicClock::default();
        let (store, _) =
            RaftStore::open_with_clock(wal, ck.clone(), RaftConfig::default(), clock2.clone())
                .unwrap();

        let rounds_before = store.stats().wal_rounds;
        // Advance injected clock past the 3600s TTL without sleeping.
        clock2.advance_ms(3_601_000);
        store.wake_ttl_sweep();

        let deadline = Instant::now() + Duration::from_secs(5);
        while !block(store.list_page(b"/registry/events/", None, 10, None))
            .unwrap()
            .entries
            .is_empty()
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }

        let listed = block(store.list_page(b"/registry/events/", None, 10, None)).unwrap();
        assert!(
            listed.entries.is_empty(),
            "all 150 events must expire after clock advance, {} left",
            listed.entries.len()
        );
        // 150 keys with MAX_TTL_EXPIRE_BATCH = 64 must take at least 3 bounded rounds.
        let rounds_after = store.stats().wal_rounds;
        assert!(
            rounds_after - rounds_before >= 3,
            "expected >= 3 bounded sweep rounds for 150 keys, got {}",
            rounds_after - rounds_before
        );

        let post_ckpt = block(store.checkpoint()).unwrap();
        let post_raw = {
            let mut g = lock(&ck.0);
            g.read(post_ckpt, u64::MAX).unwrap()
        };
        let post_decoded = crate::checkpoint::decode_checkpoint(&post_raw).unwrap();
        assert_eq!(post_decoded.entries.len(), 1);
        assert_eq!(post_decoded.entries[0].key, keep_key);
        assert!(post_decoded.ttls().is_empty());

        store.shutdown();
    }

    #[test]
    fn pre_existing_lease_less_events_stay_after_reopen_without_ttl_table() {
        use bytes::Bytes;

        let wal = SharedWal(Arc::new(Mutex::new(
            MemStore::new(Geometry {
                segment_len: 256 * 1024,
                slots: 4,
            })
            .unwrap(),
        )));
        let ck = SharedMemCkpt::default();

        let ev_core = Bytes::from_static(b"/registry/events/default/legacy-core");
        let ev_alias = Bytes::from_static(b"/registry/events.k8s.io/events/default/legacy-v1");
        let cm_keep = Bytes::from_static(b"/registry/configmaps/default/keep");

        // 1. Pre-upgrade store writes Events with ttl_secs=None and checkpoints
        //    with flags == 0 (no CHECKPOINT_FLAG_TTLS).
        {
            let (store, _) = RaftStore::open_with_clock(
                wal.clone(),
                ck.clone(),
                RaftConfig::default(),
                AtomicClock::default(),
            )
            .unwrap();
            store
                .txn_blocking(TxnRequest::put(ev_core.clone(), b"e1".as_slice()))
                .unwrap();
            store
                .txn_blocking(TxnRequest::put(ev_alias.clone(), b"e2".as_slice()))
                .unwrap();
            store
                .txn_blocking(TxnRequest::put(cm_keep.clone(), b"cm".as_slice()))
                .unwrap();
            let ckpt_idx = block(store.checkpoint()).unwrap();
            let raw = lock(&ck.0).read(ckpt_idx, u64::MAX).unwrap();
            assert_eq!(u16::from_le_bytes([raw[4], raw[5]]), 2);
            assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), 0);
            let decoded = crate::checkpoint::decode_checkpoint(&raw).unwrap();
            assert!(!decoded.has_ttl_table());
            assert!(decoded.ttls().is_empty());
            store.shutdown();
        }

        // 2. Reopen: pre-existing lease-less Events are NEVER retroactively
        //    leased or swept; checkpoint continues to have flags == 0.
        {
            let clock = AtomicClock::default();
            clock.advance_ms(50_000);
            let (store, _) =
                RaftStore::open_with_clock(wal, ck.clone(), RaftConfig::default(), clock.clone())
                    .unwrap();
            clock.advance_ms(4_000_000);
            store.wake_ttl_sweep();
            std::thread::sleep(Duration::from_millis(50));
            assert!(block(store.get(&ev_core, None)).unwrap().0.is_some());
            assert!(block(store.get(&ev_alias, None)).unwrap().0.is_some());
            assert!(block(store.get(&cm_keep, None)).unwrap().0.is_some());

            let ckpt_idx = block(store.checkpoint()).unwrap();
            let raw = lock(&ck.0).read(ckpt_idx, u64::MAX).unwrap();
            assert_eq!(u16::from_le_bytes([raw[6], raw[7]]), 0);
            let decoded = crate::checkpoint::decode_checkpoint(&raw).unwrap();
            assert!(!decoded.has_ttl_table());
            assert_eq!(decoded.entries.len(), 3);
            store.shutdown();
        }
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn lease_less_event_survives_checkpoint_and_wal_reopen_while_leased_event_expires() {
        use bytes::Bytes;
        use rk_store_api::{ExpectRev, TxnReturnFlags, WriteOp};

        let ev_zero = Bytes::from_static(b"/registry/events/default/zero-ttl-ev");
        let ev_leased = Bytes::from_static(b"/registry/events/default/leased-2s-ev");

        // Sub-case A: checkpointed recovery.
        {
            let wal = SharedWal(Arc::new(Mutex::new(
                MemStore::new(Geometry {
                    segment_len: 256 * 1024,
                    slots: 4,
                })
                .unwrap(),
            )));
            let ck = SharedMemCkpt::default();
            {
                let (store, _) = RaftStore::open_with_clock(
                    wal.clone(),
                    ck.clone(),
                    RaftConfig::default(),
                    AtomicClock::default(),
                )
                .unwrap();
                store
                    .txn_blocking(TxnRequest::put(ev_zero.clone(), b"zero".as_slice()))
                    .unwrap();
                store
                    .txn_blocking(TxnRequest {
                        key: ev_leased.clone(),
                        expect: ExpectRev::Absent,
                        op: WriteOp::Put {
                            value: Bytes::from_static(b"leased"),
                            ttl_secs: Some(2),
                            rv_offset: None,
                        },
                        return_flags: TxnReturnFlags::default(),
                    })
                    .unwrap();
                let ckpt_idx = block(store.checkpoint()).unwrap();
                let raw = lock(&ck.0).read(ckpt_idx, u64::MAX).unwrap();
                assert_eq!(
                    u16::from_le_bytes([raw[6], raw[7]]),
                    crate::CHECKPOINT_FLAG_TTLS
                );
                store.shutdown();
            }

            let clock = AtomicClock::default();
            let (store, _) =
                RaftStore::open_with_clock(wal, ck, RaftConfig::default(), clock.clone()).unwrap();
            clock.advance_ms(4_000);
            store.wake_ttl_sweep();
            let deadline = Instant::now() + Duration::from_secs(5);
            while block(store.get(&ev_leased, None)).unwrap().0.is_some()
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(
                block(store.get(&ev_leased, None)).unwrap().0.is_none(),
                "leased 2s event must expire after checkpoint reopen"
            );
            assert!(
                block(store.get(&ev_zero, None)).unwrap().0.is_some(),
                "lease-less zero-TTL event must survive checkpoint reopen"
            );
            store.shutdown();
        }

        // Sub-case B: WAL-only recovery (no checkpoint at all).
        {
            let wal = SharedWal(Arc::new(Mutex::new(
                MemStore::new(Geometry {
                    segment_len: 256 * 1024,
                    slots: 4,
                })
                .unwrap(),
            )));
            let ck = SharedMemCkpt::default();
            {
                let (store, _) = RaftStore::open_with_clock(
                    wal.clone(),
                    ck.clone(),
                    RaftConfig {
                        checkpoint_every_entries: 0,
                        ..RaftConfig::default()
                    },
                    AtomicClock::default(),
                )
                .unwrap();
                store
                    .txn_blocking(TxnRequest::put(ev_zero.clone(), b"zero".as_slice()))
                    .unwrap();
                store
                    .txn_blocking(TxnRequest {
                        key: ev_leased.clone(),
                        expect: ExpectRev::Absent,
                        op: WriteOp::Put {
                            value: Bytes::from_static(b"leased"),
                            ttl_secs: Some(2),
                            rv_offset: None,
                        },
                        return_flags: TxnReturnFlags::default(),
                    })
                    .unwrap();
                store.shutdown();
            }
            assert!(
                lock(&ck.0).list().unwrap().is_empty(),
                "WAL-only: no checkpoints"
            );

            let clock = AtomicClock::default();
            let (store, _) = RaftStore::open_with_clock(
                wal,
                ck,
                RaftConfig {
                    checkpoint_every_entries: 0,
                    ..RaftConfig::default()
                },
                clock.clone(),
            )
            .unwrap();
            clock.advance_ms(4_000);
            store.wake_ttl_sweep();
            let deadline = Instant::now() + Duration::from_secs(5);
            while block(store.get(&ev_leased, None)).unwrap().0.is_some()
                && Instant::now() < deadline
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            assert!(
                block(store.get(&ev_leased, None)).unwrap().0.is_none(),
                "WAL-only leased 2s event must expire"
            );
            assert!(
                block(store.get(&ev_zero, None)).unwrap().0.is_some(),
                "WAL-only lease-less zero-TTL event must survive reopen"
            );
            store.shutdown();
        }
    }

    #[test]
    fn secondary_index_survives_writes_and_checkpoint_reopen() {
        struct SimpleExtractor;
        impl rk_mvcc_cacher::LabelExtractor for SimpleExtractor {
            fn extract(&self, value: &[u8], out: &mut Vec<(String, String)>) {
                if let Ok(s) = core::str::from_utf8(value) {
                    for pair in s.split(',') {
                        if let Some((k, v)) = pair.split_once('=') {
                            out.push((k.to_owned(), v.to_owned()));
                        }
                    }
                }
            }
        }

        let idx_cfg = crate::SecondaryIndexConfig::new(
            vec![crate::IndexSpec::namespaced("/registry/pods/")],
            SimpleExtractor,
        );
        let opts = RaftConfig {
            checkpoint_every_entries: 0,
            ..RaftConfig::default()
        }
        .with_secondary_index(idx_cfg);

        let wal = SharedWal(Arc::new(Mutex::new(
            MemStore::new(Geometry {
                segment_len: 128 << 10,
                slots: 4,
            })
            .unwrap(),
        )));
        let ck = SharedMemCkpt::default();
        let sel = crate::LabelSelector::parse("app=web").unwrap();

        {
            let (store, _) =
                RaftStore::open_with_options(wal.clone(), ck.clone(), opts.clone()).unwrap();
            store
                .txn_blocking(TxnRequest::put(
                    Bytes::from_static(b"/registry/pods/default/p1"),
                    b"app=web".as_slice(),
                ))
                .unwrap();
            store
                .txn_blocking(TxnRequest::put(
                    Bytes::from_static(b"/registry/pods/default/p2"),
                    b"app=db".as_slice(),
                ))
                .unwrap();
            let hit = store
                .select(b"/registry/pods/", Some("default"), &sel)
                .unwrap()
                .expect("indexed");
            assert_eq!(hit.entries.len(), 1);
            assert_eq!(hit.entries[0].key.as_ref(), b"/registry/pods/default/p1");
            block(store.checkpoint()).unwrap();
            store.shutdown();
        }

        // Reopen from checkpoint and confirm secondary index was restored.
        let (store, _) = RaftStore::open_with_options(wal, ck, opts).unwrap();
        let hit = store
            .select(b"/registry/pods/", Some("default"), &sel)
            .unwrap()
            .expect("indexed after reopen");
        assert_eq!(hit.entries.len(), 1);
        assert_eq!(hit.entries[0].key.as_ref(), b"/registry/pods/default/p1");
        store.shutdown();
    }
}
