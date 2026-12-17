//! [`HaRaftStore`]: one HA replica on OS threads, exposing [`KvStore`] plus the
//! membership / leadership admin API.
//!
//! ```text
//!  KvStore / admin ──▶ ┌─ channel (bounded by `queue_capacity`) ─┐
//!  transport inbound ─▶│                                          │
//!  WAL / snapshot done▶└──────────▶ rk-raft-ha-loop: HaDriver ────┘──▶ transport (peers)
//!                                     │ PersistJob / floor     │ SnapshotTask
//!                          rk-raft-ha-wal (rk-wal fsync)   rk-raft-ha-snap (zstd, publish)
//! ```
//!
//! The leader's own WAL write runs on `rk-raft-ha-wal` while its `Append`s are already
//! on the wire (parallel leader write). Every request is answered exactly once — on
//! shutdown or a fatal error, pending writes answer `504 UncertainWrite` and everything
//! else a retryable `503`.

use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll};
use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use rk_mvcc_cacher::{LabelSelector, MvccCacher, MvccWatch, Selected};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListBound, ListPage, ListPageOpts,
    Revision, StoreError, TxnOutcome, TxnRequest,
};
use rk_wal::BlockStore;

use crate::checkpoint::{CheckpointStager, CheckpointStore, MarkSlotWriter};
use crate::error::{ErrorKind, Result, err};
use crate::ha::conf::{ConfChange, Membership, NodeId};
use crate::ha::driver::{HaDriver, MonotonicClock, RaftTransport};
use crate::ha::msg::Message;
use crate::ha::node::{PersistJob, Role};
use crate::ha::observe::{
    FOREIGN_PEER_REPORT_MS, ForeignMismatch, READ_FAILURE_REPORT_MS, RaftObservation, RaftObserver,
    SLOW_PERSIST_MS, TransitionLog, millis,
};
use crate::ha::persist::{PersistDone, PersistFailure, WalWriter, superseded_jobs};
use crate::ha::replica::{
    HaConfig, MvccSlot, Replica, ReplicaStats, ReqId, Request, Response, SnapshotInstallResult,
    SnapshotInstallTask, SnapshotLoadResult, SnapshotLoadTask,
};
use crate::ha::snapshot::{RunOutcome, SnapshotRun, SnapshotTask};
use crate::ha::tls::Inbound;
use crate::store::OneShot;
use crate::{Proposal, ProposalResult};

const SHUT_DOWN: StoreError = StoreError::Transient("raft replica is shut down");
const BUSY: StoreError = StoreError::Transient("raft replica queue full");
/// [`WalCmd`]s (one per poll with WAL work) queued for the writer thread (the loop
/// blocks beyond it: backpressure from a slow disk).
const WAL_QUEUE: usize = 4096;
/// While the ring is full the writer retries (and re-reports `RingFull`) at least this
/// often, even when no floor update arrives.
const RING_FULL_RETRY: Duration = Duration::from_millis(20);

fn lock<T: ?Sized>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Read consistency of [`HaRaftStore`] reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ReadConsistency {
    /// ReadIndex: the read reflects every write acknowledged (by any replica) before it
    /// started. Costs one heartbeat round (batched across concurrent reads).
    #[default]
    Linearizable,
    /// The local applied state (may lag the leader; never shows uncommitted data).
    Serializable,
}

/// [`HaStoreConfig::on_poison`]: told once why a stopped replica stopped.
pub type PoisonHook = Option<fn(&str)>;

/// Store configuration.
#[derive(Clone, Debug)]
pub struct HaStoreConfig {
    /// The replica.
    pub ha: HaConfig,
    /// Raft tick period.
    pub tick: Duration,
    /// Consistency of the [`KvStore`] reads.
    pub read_consistency: ReadConsistency,
    /// Client requests + inbound messages queued before `503` / drop.
    pub queue_capacity: usize,
    /// Stack size of the store's threads.
    pub thread_stack_bytes: usize,
    /// Receives every election / leader change, failed read barrier, slow WAL batch and
    /// event-loop stall ([`crate::ha::observe`]); `None`: nothing is reported.
    pub observer: Option<RaftObserver>,
    /// Called once, on the event-loop thread, with [`Replica::poison_reason`] when the
    /// replica stops after a fatal error, so a stop is never silent (the server logs it).
    pub on_poison: PoisonHook,
}

impl HaStoreConfig {
    /// Defaults around `ha` (100 ms ticks: 1 s election timeout, 200 ms heartbeats).
    #[must_use]
    pub fn new(ha: HaConfig) -> Self {
        HaStoreConfig {
            ha,
            tick: Duration::from_millis(100),
            read_consistency: ReadConsistency::Linearizable,
            queue_capacity: 65_536,
            thread_stack_bytes: 1 << 20,
            observer: None,
            on_poison: None,
        }
    }
}

/// A point-in-time view of the replica.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HaStatus {
    /// This replica.
    pub id: NodeId,
    /// Role.
    pub role: Role,
    /// Current term.
    pub term: u64,
    /// Known leader (`0`: none).
    pub leader: NodeId,
    /// Commit index.
    pub commit: u64,
    /// Applied index.
    pub applied: u64,
    /// Membership in effect.
    pub membership: Membership,
    /// Stopped after a fatal error.
    pub poisoned: bool,
    /// Why it stopped (`None` while it runs).
    pub poison_reason: Option<String>,
    /// Configured members that have not advertised WAL v3 support: log entries over
    /// [`crate::ha::replica::LEGACY_WAL_ENTRY_BYTES`] are refused while non-empty (F-022).
    pub wal_v3_missing: Vec<NodeId>,
    /// Counters.
    pub stats: ReplicaStats,
}

/// Atomic point-in-time capture of an HA replica's applied state and Raft provenance,
/// taken within one event-loop turn so `capture.snapshot`, `compacted_rev`, `ttls`,
/// `applied_index`, `term`, and `membership` all refer to the exact same applied state.
#[derive(Clone, Debug)]
pub struct HaCapture {
    /// Applied MVCC snapshot, replicated compaction floor, and active TTL table.
    pub capture: crate::StoreCapture,
    /// Cluster ID configured on the replica.
    pub cluster_id: u64,
    /// Cluster lineage ID (`0` only before an established lineage).
    pub lineage_id: u64,
    /// Producing replica's node ID.
    pub node_id: NodeId,
    /// Raft term of `applied_index` (`0` when `applied_index == 0`).
    pub term: u64,
    /// Last Raft log index applied to `capture.snapshot`.
    pub applied_index: u64,
    /// Membership in effect at `applied_index`.
    pub membership: Membership,
    /// `true` when a linearizable `ReadIndex` barrier completed before this capture.
    pub linearizable: bool,
}

type Shot = Arc<OneShot<Response>>;

enum Cmd {
    Submit(Request, Shot),
    Msg(Message),
    Persisted(core::result::Result<PersistDone, PersistFailure>),
    SnapDone(Result<SnapshotRun>),
    SnapLoaded(SnapshotLoadResult),
    SnapInstalled(SnapshotInstallResult),
    Status(Arc<OneShot<Option<HaStatus>>>),
    Capture(Arc<OneShot<Option<core::result::Result<HaCapture, StoreError>>>>),
    Snapshot,
    SetPeer(NodeId, Option<SocketAddr>),
}

/// Off-loop snapshot wire-loading and follower-install work run on `rk-raft-ha-snap-io`.
enum SnapIoCmd {
    Load(SnapshotLoadTask),
    Install(Box<SnapshotInstallTask>),
}

/// Bounded dynamic command queue for the HA event loop (starts empty instead of
/// pre-allocating 69K slots / ~11 MiB fixed RSS, enforces `capacity` backpressure on
/// external offers, never rejects internal WAL/snapshot completions, and shrinks when
/// idle).
struct CmdQueue {
    state: Mutex<QueueState>,
    cv: Condvar,
    capacity: usize,
}

struct QueueState {
    items: VecDeque<(Cmd, bool)>,
    external_len: usize,
    shutdown: bool,
    loop_exited: bool,
}

enum RecvOutcome {
    Cmd(Cmd),
    Timeout,
    Shutdown,
}

impl CmdQueue {
    fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(QueueState {
                items: VecDeque::new(),
                external_len: 0,
                shutdown: false,
                loop_exited: false,
            }),
            cv: Condvar::new(),
            capacity: capacity.max(1),
        })
    }

    fn maybe_shrink(items: &mut VecDeque<(Cmd, bool)>) {
        let cap = items.capacity();
        let len = items.len();
        if cap > 256 && cap > len.saturating_mul(4) {
            items.shrink_to(len.saturating_mul(2).max(64));
        }
    }

    /// External (client / inbound) traffic: bounded by `self.capacity`.
    fn offer(&self, cmd: Cmd) -> bool {
        let mut st = lock(&self.state);
        if st.shutdown || st.loop_exited || st.external_len >= self.capacity {
            return false;
        }
        st.items.push_back((cmd, true));
        st.external_len += 1;
        drop(st);
        self.cv.notify_one();
        true
    }

    /// Internal completions (WAL / snapshot threads): never rejected by client
    /// backpressure; returns `false` only once the event loop has exited.
    fn push_internal(&self, cmd: Cmd) -> bool {
        let mut st = lock(&self.state);
        if st.loop_exited {
            return false;
        }
        st.items.push_back((cmd, false));
        drop(st);
        self.cv.notify_one();
        true
    }

    /// Out-of-band shutdown signal: never blocks on a full queue.
    fn request_shutdown(&self) {
        let mut st = lock(&self.state);
        st.shutdown = true;
        drop(st);
        self.cv.notify_all();
    }

    /// Waits up to `wait` for one command or shutdown.
    fn recv_timeout(&self, wait: Duration) -> RecvOutcome {
        let deadline = Instant::now() + wait;
        let mut st = lock(&self.state);
        loop {
            if st.shutdown {
                return RecvOutcome::Shutdown;
            }
            if let Some((cmd, is_ext)) = st.items.pop_front() {
                if is_ext {
                    st.external_len = st.external_len.saturating_sub(1);
                }
                Self::maybe_shrink(&mut st.items);
                return RecvOutcome::Cmd(cmd);
            }
            let now = Instant::now();
            if now >= deadline {
                return RecvOutcome::Timeout;
            }
            let rem = deadline.saturating_duration_since(now);
            let (guard, timeout) = self
                .cv
                .wait_timeout(st, rem)
                .unwrap_or_else(PoisonError::into_inner);
            st = guard;
            if timeout.timed_out() && st.items.is_empty() && !st.shutdown {
                return RecvOutcome::Timeout;
            }
        }
    }

    /// Drains up to `max` queued commands in one lock acquisition (returns `true` if
    /// shutdown was requested).
    fn drain_burst(&self, dst: &mut Vec<Cmd>, max: usize) -> bool {
        let mut st = lock(&self.state);
        if st.shutdown {
            return true;
        }
        let take = st.items.len().min(max);
        for _ in 0..take {
            if let Some((cmd, is_ext)) = st.items.pop_front() {
                if is_ext {
                    st.external_len = st.external_len.saturating_sub(1);
                }
                dst.push(cmd);
            }
        }
        Self::maybe_shrink(&mut st.items);
        false
    }

    /// Stops accepting external traffic and drains queued external commands, keeping
    /// internal completions queued for the graceful-shutdown commit-hint flush.
    fn drain_external(&self) -> VecDeque<Cmd> {
        let mut st = lock(&self.state);
        st.shutdown = true;
        st.external_len = 0;
        let mut drained = VecDeque::new();
        let items = core::mem::take(&mut st.items);
        for (cmd, is_ext) in items {
            if is_ext {
                drained.push_back(cmd);
            } else {
                st.items.push_back((cmd, false));
            }
        }
        drained
    }

    /// Waits up to `wait` for an internal completion (`Duration::ZERO` polls once).
    fn recv_internal_timeout(&self, wait: Duration) -> Option<Cmd> {
        let deadline = Instant::now() + wait;
        let mut st = lock(&self.state);
        loop {
            if let Some(pos) = st.items.iter().position(|(_, is_ext)| !is_ext) {
                let cmd = st.items.remove(pos).map(|(cmd, _)| cmd)?;
                Self::maybe_shrink(&mut st.items);
                return Some(cmd);
            }
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return None;
            }
            st = self
                .cv
                .wait_timeout(st, rem)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Marks the event loop exited and returns every remaining queued command so pending
    /// callers still receive `SHUT_DOWN`.
    fn close_and_drain(&self) -> VecDeque<Cmd> {
        let mut st = lock(&self.state);
        st.shutdown = true;
        st.loop_exited = true;
        st.external_len = 0;
        let mut drained = VecDeque::with_capacity(st.items.len());
        while let Some((cmd, _)) = st.items.pop_front() {
            drained.push_back(cmd);
        }
        st.items = VecDeque::new();
        drained
    }
}

/// Everything one [`HaDriver::poll`] hands the WAL writer, as **one** command: the
/// floor update and the jobs cut in the same `advance` (e.g. a snapshot's reset marker)
/// reach the writer together, so it can never spend ring space the floor just released
/// on superseded pre-reset jobs before it sees the marker that voids them (the marker
/// would then hit `RingFull` with nothing left to snapshot: a permanent wedge).
#[derive(Debug, Default)]
struct WalCmd {
    /// Let the writer recycle records up to this index (applied first).
    floor: Option<u64>,
    /// Jobs, in order.
    jobs: Vec<PersistJob>,
}

struct Shared {
    queue: Arc<CmdQueue>,
    closed: AtomicBool,
    poisoned: AtomicBool,
    /// [`Replica::poison_reason`], published once the replica stopped.
    poison_reason: Mutex<Option<String>>,
    on_poison: PoisonHook,
    slot: MvccSlot,
    leader: AtomicU64,
    term: AtomicU64,
    commit: AtomicU64,
    applied: AtomicU64,
    compacted_rev: AtomicU64,
    read_consistency: ReadConsistency,
}

impl Shared {
    /// Client / inbound traffic: bounded.
    fn offer(&self, cmd: Cmd) -> bool {
        if self.closed.load(Ordering::Acquire) {
            return false;
        }
        self.queue.offer(cmd)
    }

    fn fence(&self) -> core::result::Result<(), StoreError> {
        if self.closed.load(Ordering::Acquire) || self.poisoned.load(Ordering::Acquire) {
            Err(SHUT_DOWN)
        } else {
            Ok(())
        }
    }

    fn mvcc(&self) -> MvccCacher {
        self.slot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn request(&self, req: Request) -> Option<Shot> {
        let shot = OneShot::new();
        self.offer(Cmd::Submit(req, Arc::clone(&shot)))
            .then_some(shot)
    }
}

// ---------------------------------------------------------------------- futures

/// Future of a request answered by the event loop: a plain state machine over a
/// one-shot rendezvous (no box, no runtime), `<= 512 B` (const-asserted).
#[derive(Debug)]
pub struct HaFuture<T> {
    shot: Option<Shot>,
    map: fn(Response) -> core::result::Result<T, StoreError>,
    refused: Option<StoreError>,
}

impl<T> HaFuture<T> {
    fn new(
        shot: core::result::Result<Shot, StoreError>,
        map: fn(Response) -> core::result::Result<T, StoreError>,
    ) -> Self {
        match shot {
            Ok(s) => HaFuture {
                shot: Some(s),
                map,
                refused: None,
            },
            Err(e) => HaFuture {
                shot: None,
                map,
                refused: Some(e),
            },
        }
    }
}

impl<T> Future for HaFuture<T> {
    type Output = core::result::Result<T, StoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        match &this.shot {
            Some(s) => match s.poll(cx) {
                Poll::Ready(r) => {
                    this.shot = None;
                    Poll::Ready((this.map)(r))
                }
                Poll::Pending => Poll::Pending,
            },
            None => Poll::Ready(Err(this.refused.take().unwrap_or(SHUT_DOWN))),
        }
    }
}

/// Owned arguments of a deferred read.
#[derive(Debug)]
struct ReadArgs {
    key: Bytes,
    start_after: Option<Bytes>,
    limit: usize,
    at: Option<Revision>,
    inclusive: bool,
    require_lease: bool,
}

/// Future of a [`ReadConsistency::Linearizable`] read: waits for the ReadIndex barrier,
/// then reads the applied state machine. `<= 512 B` (const-asserted).
#[derive(Debug)]
pub struct HaReadFuture<T> {
    barrier: Option<Shot>,
    slot: Option<MvccSlot>,
    args: Option<ReadArgs>,
    run: fn(&MvccCacher, &ReadArgs) -> core::result::Result<T, StoreError>,
    ready: Option<core::result::Result<T, StoreError>>,
}

impl<T> HaReadFuture<T> {
    fn ready_now(
        res: core::result::Result<T, StoreError>,
        run: fn(&MvccCacher, &ReadArgs) -> core::result::Result<T, StoreError>,
    ) -> Self {
        Self {
            barrier: None,
            slot: None,
            args: None,
            run,
            ready: Some(res),
        }
    }
}

impl<T: Unpin> Future for HaReadFuture<T> {
    type Output = core::result::Result<T, StoreError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if let Some(v) = this.ready.take() {
            return Poll::Ready(v);
        }
        let Some(shot) = &this.barrier else {
            return Poll::Ready(Err(StoreError::Transient(
                "read future polled after completion",
            )));
        };
        match shot.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(r) => {
                this.barrier = None;
                Poll::Ready(match r {
                    Response::Read(Ok(_)) => {
                        let Some((slot, args)) = this.slot.as_ref().zip(this.args.as_ref()) else {
                            return Poll::Ready(Err(StoreError::Transient(
                                "read future missing state",
                            )));
                        };
                        let m = slot.read().unwrap_or_else(PoisonError::into_inner).clone();
                        (this.run)(&m, args)
                    }
                    Response::Read(Err(e)) => Err(e),
                    _ => Err(StoreError::Transient("unexpected read response")),
                })
            }
        }
    }
}

type GetOut = (Option<KvEntry>, Revision);

const _: () = assert!(core::mem::size_of::<HaFuture<TxnOutcome>>() <= 512);
const _: () = assert!(core::mem::size_of::<HaFuture<BatchTxnResponse>>() <= 512);
const _: () = assert!(core::mem::size_of::<HaFuture<Membership>>() <= 512);
const _: () = assert!(core::mem::size_of::<HaReadFuture<GetOut>>() <= 512);
const _: () = assert!(core::mem::size_of::<HaReadFuture<ListPage>>() <= 512);

fn run_get(m: &MvccCacher, a: &ReadArgs) -> core::result::Result<GetOut, StoreError> {
    m.get_sync(&a.key, a.at)
}

fn run_list(m: &MvccCacher, a: &ReadArgs) -> core::result::Result<ListPage, StoreError> {
    let bound = match a.start_after.as_deref() {
        None => ListBound::Prefix,
        Some(s) if a.inclusive => ListBound::From(s),
        Some(s) => ListBound::After(s),
    };
    m.list_page_counted_opts(
        &a.key,
        ListPageOpts {
            bound,
            limit: a.limit,
            at: a.at,
            require_lease: a.require_lease,
        },
    )
    .map(|c| c.page)
}

#[allow(clippy::needless_pass_by_value)]
fn map_read(r: Response) -> core::result::Result<Revision, StoreError> {
    match r {
        Response::Read(v) => v,
        _ => Err(StoreError::Transient("unexpected response")),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn map_conf(r: Response) -> core::result::Result<Membership, StoreError> {
    match r {
        Response::Conf(v) => v,
        _ => Err(StoreError::Transient("unexpected response")),
    }
}

#[allow(clippy::needless_pass_by_value)]
fn map_transfer(r: Response) -> core::result::Result<NodeId, StoreError> {
    match r {
        Response::Transfer(v) => v,
        _ => Err(StoreError::Transient("unexpected response")),
    }
}

fn map_txn(r: Response) -> core::result::Result<TxnOutcome, StoreError> {
    match r {
        Response::Proposal(Ok(ProposalResult::Txn(o))) => Ok(o),
        Response::Proposal(Err(e)) => Err(e),
        _ => Err(StoreError::UncertainWrite),
    }
}

fn map_batch(r: Response) -> core::result::Result<BatchTxnResponse, StoreError> {
    match r {
        Response::Proposal(Ok(ProposalResult::Batch(o))) => Ok(o),
        Response::Proposal(Err(e)) => Err(e),
        _ => Err(StoreError::UncertainWrite),
    }
}

fn map_compact(r: Response) -> core::result::Result<Revision, StoreError> {
    match r {
        Response::Proposal(Ok(ProposalResult::Compact(o))) => Ok(o),
        Response::Proposal(Err(e)) => Err(e),
        _ => Err(StoreError::UncertainWrite),
    }
}

// ---------------------------------------------------------------------- store

/// One HA replica (see the module docs). Dropping it shuts it down.
pub struct HaRaftStore {
    shared: Arc<Shared>,
    id: NodeId,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl core::fmt::Debug for HaRaftStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HaRaftStore")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

fn spawn(name: &str, stack: usize, f: impl FnOnce() + Send + 'static) -> Result<JoinHandle<()>> {
    std::thread::Builder::new()
        .name(name.to_owned())
        .stack_size(stack)
        .spawn(f)
        .map_err(|_io| err(ErrorKind::Closed, "spawn raft thread"))
}

/// The WAL, snapshot-encode and snapshot-I/O threads of one store.
struct IoThreads {
    wal_tx: SyncSender<WalCmd>,
    snap_tx: SyncSender<SnapshotTask>,
    snap_io_tx: SyncSender<SnapIoCmd>,
    handles: Vec<JoinHandle<()>>,
}

/// Starts the `rk-raft-ha-wal` (WAL jobs + hard-state sidecar), `rk-raft-ha-snap`
/// (encode + publish), and `rk-raft-ha-snap-io` (wire load + follower install) threads.
fn start_io_threads<S, C>(
    writer: WalWriter<S>,
    ckpts: &Arc<Mutex<C>>,
    marks: Option<Arc<dyn MarkSlotWriter>>,
    stager: Option<Arc<dyn CheckpointStager>>,
    done: &Arc<CmdQueue>,
    (stack, watch): (usize, Option<WalWatch>),
) -> Result<IoThreads>
where
    S: BlockStore + Send + 'static,
    C: CheckpointStore + Send + 'static,
{
    let (wal_tx, wal_rx) = sync_channel::<WalCmd>(WAL_QUEUE);
    let (wal_done, wal_ckpts) = (Arc::clone(done), Arc::clone(ckpts));
    let wal = spawn("rk-raft-ha-wal", stack, move || {
        wal_loop(
            writer,
            &wal_rx,
            &wal_ckpts,
            marks.as_deref(),
            &wal_done,
            watch.as_ref(),
        );
    })?;
    let (snap_tx, snap_rx) = sync_channel::<SnapshotTask>(2);
    let (snap_done, snap_ckpts) = (Arc::clone(done), Arc::clone(ckpts));
    let snap_stager = stager.clone();
    let snap = spawn("rk-raft-ha-snap", stack, move || {
        snap_loop(&snap_rx, &snap_ckpts, snap_stager.as_deref(), &snap_done);
    })?;
    let (snap_io_tx, snap_io_rx) = sync_channel::<SnapIoCmd>(8);
    let (io_done, io_ckpts) = (Arc::clone(done), Arc::clone(ckpts));
    let snap_io = spawn("rk-raft-ha-snap-io", stack, move || {
        snap_io_loop(&snap_io_rx, &io_ckpts, stager.as_deref(), &io_done);
    })?;
    Ok(IoThreads {
        wal_tx,
        snap_tx,
        snap_io_tx,
        handles: vec![wal, snap, snap_io],
    })
}

fn tick_ms(tick: Duration) -> u64 {
    u64::try_from(tick.as_millis()).unwrap_or(u64::MAX)
}

impl HaRaftStore {
    /// Recovers the replica ([`Replica::open`]), builds the transport with the inbound
    /// callback (`transport(inbound)`), and starts the event loop (joined first on
    /// shutdown), WAL and snapshot threads.
    pub fn open<S, C, T, F>(
        cfg: HaStoreConfig,
        wal_store: S,
        mut ckpts: C,
        transport: F,
    ) -> Result<Self>
    where
        S: BlockStore + Send + 'static,
        C: CheckpointStore + Send + 'static,
        T: RaftTransport + 'static,
        F: FnOnce(Inbound) -> Result<T>,
    {
        let (id, stack) = (cfg.ha.node.id, cfg.thread_stack_bytes);
        let (mut replica, writer) = Replica::open(cfg.ha, wal_store, &mut ckpts)?;
        replica.set_async_snapshot_io(true);
        let reads = (cfg.queue_capacity, cfg.read_consistency, cfg.on_poison);
        let (shared, inbound) = Self::channels(reads, &replica);
        let transport = transport(inbound)?;
        let marks = ckpts.mark_writer();
        let stager = ckpts.stager();
        let ckpts = Arc::new(Mutex::new(ckpts));
        let watch = cfg.observer.clone().map(|observer| WalWatch {
            observer,
            node_id: id,
        });
        let io = start_io_threads(writer, &ckpts, marks, stager, &shared.queue, (stack, watch))?;
        let clock = MonotonicClock::default();
        let driver = HaDriver::new(replica, transport, clock, tick_ms(cfg.tick));
        let watch = LoopWatch::new(cfg.observer, tick_ms(cfg.tick));
        let ev = EventLoop {
            driver,
            queue: Arc::clone(&shared.queue),
            shared: Arc::clone(&shared),
            ckpts,
            wal_tx: io.wal_tx,
            snap_tx: io.snap_tx,
            snap_io_tx: io.snap_io_tx,
            pending: BTreeMap::new(),
            next_id: 0,
            watch,
        };
        let mut threads = vec![spawn("rk-raft-ha-loop", stack, move || ev.run())?];
        threads.extend(io.handles);
        Ok(HaRaftStore {
            shared,
            id,
            threads: Mutex::new(threads),
        })
    }

    /// Non-generic half of [`Self::open`]: the loop queue, the shared state and the
    /// transport's inbound callback.
    fn channels(
        (queue_capacity, read_consistency, on_poison): (usize, ReadConsistency, PoisonHook),
        replica: &Replica,
    ) -> (Arc<Shared>, Inbound) {
        let queue = CmdQueue::new(queue_capacity);
        let shared = Arc::new(Shared {
            queue,
            closed: AtomicBool::new(false),
            poisoned: AtomicBool::new(false),
            poison_reason: Mutex::new(None),
            on_poison,
            slot: replica.mvcc_slot(),
            leader: AtomicU64::new(replica.node().leader()),
            term: AtomicU64::new(replica.node().term()),
            commit: AtomicU64::new(replica.node().commit()),
            applied: AtomicU64::new(replica.applied()),
            compacted_rev: AtomicU64::new(replica.compacted_rev().get()),
            read_consistency,
        });
        let inbound_shared = Arc::clone(&shared);
        let inbound: Inbound = Arc::new(move |m: Message| {
            // Raft tolerates loss: a full queue drops the message.
            let _dropped = inbound_shared.offer(Cmd::Msg(m));
        });
        (shared, inbound)
    }

    /// This replica's ID.
    #[must_use]
    pub fn id(&self) -> NodeId {
        self.id
    }

    /// Last known leader (`0`: none).
    #[must_use]
    pub fn leader_hint(&self) -> NodeId {
        self.shared.leader.load(Ordering::Acquire)
    }

    /// Last observed Raft term.
    #[must_use]
    pub fn term_hint(&self) -> u64 {
        self.shared.term.load(Ordering::Acquire)
    }

    /// Last observed Raft commit index.
    #[must_use]
    pub fn commit_hint(&self) -> u64 {
        self.shared.commit.load(Ordering::Acquire)
    }

    /// Last observed Raft applied index.
    #[must_use]
    pub fn applied_hint(&self) -> u64 {
        self.shared.applied.load(Ordering::Acquire)
    }

    /// A coherent `(commit, applied)` sample with `applied <= commit`.
    ///
    /// The event loop publishes `commit` before `applied` (both `Release`); loading
    /// `applied` first (`Acquire`) makes the later `commit` load observe at least the
    /// commit index published alongside it, and the replica never applies past its
    /// commit index. The final clamp keeps the invariant even across a snapshot
    /// install that resets both.
    #[must_use]
    pub fn raft_indices(&self) -> (u64, u64) {
        let applied = self.shared.applied.load(Ordering::Acquire);
        let commit = self.shared.commit.load(Ordering::Acquire);
        (commit.max(applied), applied)
    }

    /// Replicated compaction floor (`Revision(0)` / [`crate::NEVER_COMPACTED`] until a
    /// replicated `Compact` entry has been applied).
    #[must_use]
    pub fn compacted_rev(&self) -> Revision {
        Revision(self.shared.compacted_rev.load(Ordering::Acquire))
    }

    /// `true` once shut down or poisoned.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.shared.fence().is_err()
    }

    /// Why the replica stopped after a fatal error (`None` while it runs or after a
    /// plain shutdown), e.g. a WAL write it could not persist.
    #[must_use]
    pub fn poison_reason(&self) -> Option<String> {
        if !self.shared.poisoned.load(Ordering::Acquire) {
            return None;
        }
        lock(&self.shared.poison_reason).clone()
    }

    /// The replica's local applied MVCC cache (serializable point-in-time view).
    #[must_use]
    pub fn mvcc(&self) -> MvccCacher {
        self.shared.mvcc()
    }

    /// Queries a configured secondary label index against the local applied state
    /// (serializable consistency). Returns `Ok(None)` when no index covers
    /// `resource_prefix` or `sel`.
    pub fn select_serializable(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> core::result::Result<Option<Selected>, StoreError> {
        self.shared.fence()?;
        Ok(self.shared.mvcc().select(resource_prefix, namespace, sel))
    }

    /// Queries a configured secondary label index with an explicit consistency.
    /// Returns `Ok(None)` when no index covers `resource_prefix` or `sel`.
    pub async fn select_with(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
        c: ReadConsistency,
    ) -> core::result::Result<Option<Selected>, StoreError> {
        self.shared.fence()?;
        if c == ReadConsistency::Linearizable {
            let _ = self.read_barrier().await?;
        }
        Ok(self.shared.mvcc().select(resource_prefix, namespace, sel))
    }

    /// Queries a configured secondary label index using the store's configured
    /// [`HaStoreConfig::read_consistency`].
    pub async fn select(
        &self,
        resource_prefix: &[u8],
        namespace: Option<&str>,
        sel: &LabelSelector,
    ) -> core::result::Result<Option<Selected>, StoreError> {
        self.select_with(
            resource_prefix,
            namespace,
            sel,
            self.shared.read_consistency,
        )
        .await
    }

    /// A consistent view of the replica (blocks for one event-loop turn).
    pub fn status(&self) -> core::result::Result<HaStatus, StoreError> {
        let shot = OneShot::new();
        if !self.shared.offer(Cmd::Status(Arc::clone(&shot))) {
            return Err(SHUT_DOWN);
        }
        shot.wait().ok_or(SHUT_DOWN)
    }

    fn submit<T>(
        &self,
        req: Request,
        map: fn(Response) -> core::result::Result<T, StoreError>,
    ) -> HaFuture<T> {
        let shot = self
            .shared
            .fence()
            .and_then(|()| self.shared.request(req).ok_or(BUSY));
        HaFuture::new(shot, map)
    }

    /// Adds a non-voting learner (it catches up from the log or a snapshot).
    pub fn add_learner(&self, id: NodeId) -> HaFuture<Membership> {
        self.conf(ConfChange::AddLearner(id), false)
    }

    /// Promotes a caught-up learner to voter.
    pub fn promote_to_voter(&self, id: NodeId) -> HaFuture<Membership> {
        self.conf(ConfChange::PromoteLearner(id), false)
    }

    /// Removes a member. Removing a voter when the remaining voters would not keep a
    /// healthy quorum is refused unless `force`.
    pub fn remove_member(&self, id: NodeId, force: bool) -> HaFuture<Membership> {
        self.conf(ConfChange::RemoveMember(id), force)
    }

    fn conf(&self, change: ConfChange, force: bool) -> HaFuture<Membership> {
        self.submit(Request::Conf { change, force }, map_conf)
    }

    /// Hands leadership to a caught-up voter; resolves to the new leader.
    pub fn transfer_leadership(&self, to: NodeId) -> HaFuture<NodeId> {
        self.submit(Request::Transfer(to), map_transfer)
    }

    /// Graceful stop of the leader: hands leadership to the reachable voter with the
    /// highest match index ([`crate::ha::node::RaftNode::best_transfer_target`]) and
    /// resolves to the new leader once it took over. Proposals pause for the (bounded)
    /// duration of the transfer; with [`crate::ha::HaConfig::forward_writes`] the
    /// writes queued meanwhile follow the new leader instead of failing. Fails with a
    /// retryable [`StoreError::Transient`] on a non-leader, without a reachable voter,
    /// or when the target did not take over in time (the transfer is then abandoned and
    /// this replica keeps leading).
    pub fn step_down(&self) -> HaFuture<NodeId> {
        self.submit(
            Request::Transfer(crate::ha::replica::TRANSFER_TO_BEST),
            map_transfer,
        )
    }

    /// Linearizable read barrier (independent of [`HaStoreConfig::read_consistency`]).
    pub fn read_barrier(&self) -> HaFuture<Revision> {
        self.submit(Request::Read, map_read)
    }

    /// Atomically captures the replica's applied state, compaction floor, active TTLs,
    /// and Raft provenance (`term`, `applied_index`, `membership`, `cluster_id`) without
    /// writing to disk or touching `CheckpointStore`.
    ///
    /// With [`ReadConsistency::Linearizable`], first completes a `ReadIndex` barrier
    /// (forwarded to the leader when called on a follower) so every write acknowledged
    /// before this call started is included. With [`ReadConsistency::Serializable`],
    /// captures the local applied state directly (useful for emergency rescue when quorum
    /// is lost).
    pub async fn capture_with(
        &self,
        consistency: ReadConsistency,
    ) -> core::result::Result<HaCapture, StoreError> {
        self.shared.fence()?;
        let barrier_rev = match consistency {
            ReadConsistency::Linearizable => Some(self.read_barrier().await?),
            ReadConsistency::Serializable => None,
        };
        self.shared.fence()?;
        let shot = OneShot::new();
        if !self.shared.offer(Cmd::Capture(Arc::clone(&shot))) {
            return Err(if self.is_closed() { SHUT_DOWN } else { BUSY });
        }
        let mut cap = core::future::poll_fn(|cx| shot.poll(cx))
            .await
            .ok_or(SHUT_DOWN)??;
        if let Some(min_rev) = barrier_rev {
            if cap.capture.snapshot.revision() < min_rev {
                return Err(StoreError::Transient(
                    "captured snapshot revision fell behind read barrier",
                ));
            }
            cap.linearizable = true;
        }
        Ok(cap)
    }

    /// Configured default [`ReadConsistency`] for [`KvStore`] reads on this handle.
    #[must_use]
    pub fn read_consistency(&self) -> ReadConsistency {
        self.shared.read_consistency
    }

    /// Checks whether this replica is still open and unpoisoned (the same fence
    /// enforced before every [`KvStore`] operation).
    ///
    /// # Errors
    /// [`StoreError::Transient`] once the replica is closed or poisoned.
    pub fn check_fence(&self) -> core::result::Result<(), StoreError> {
        self.shared.fence()
    }

    /// Registers (or re-addresses) peer `id` in the transport — e.g. a learner about to
    /// be added. An address change drops the old connection immediately.
    pub fn set_peer_addr(
        &self,
        id: NodeId,
        addr: SocketAddr,
    ) -> core::result::Result<(), StoreError> {
        self.peer_cmd(id, Some(addr))
    }

    /// Stops sending to peer `id` (e.g. after removing it).
    pub fn remove_peer_addr(&self, id: NodeId) -> core::result::Result<(), StoreError> {
        self.peer_cmd(id, None)
    }

    fn peer_cmd(
        &self,
        id: NodeId,
        addr: Option<SocketAddr>,
    ) -> core::result::Result<(), StoreError> {
        self.shared.fence()?;
        if self.shared.offer(Cmd::SetPeer(id, addr)) {
            Ok(())
        } else {
            Err(BUSY)
        }
    }

    /// Asks for a snapshot (and the log / WAL compaction it enables).
    pub fn request_snapshot(&self) -> core::result::Result<(), StoreError> {
        self.shared.fence()?;
        if self.shared.offer(Cmd::Snapshot) {
            Ok(())
        } else {
            Err(BUSY)
        }
    }

    fn read_linearizable<T>(
        &self,
        args: ReadArgs,
        run: fn(&MvccCacher, &ReadArgs) -> core::result::Result<T, StoreError>,
    ) -> HaReadFuture<T> {
        let Some(shot) = self.shared.request(Request::Read) else {
            return HaReadFuture::ready_now(Err(BUSY), run);
        };
        HaReadFuture {
            barrier: Some(shot),
            slot: Some(Arc::clone(&self.shared.slot)),
            args: Some(args),
            run,
            ready: None,
        }
    }

    /// Point read with an explicit consistency.
    pub fn get_with(
        &self,
        key: &[u8],
        at: Option<Revision>,
        c: ReadConsistency,
    ) -> HaReadFuture<GetOut> {
        if let Err(e) = self.shared.fence() {
            return HaReadFuture::ready_now(Err(e), run_get);
        }
        if c == ReadConsistency::Serializable {
            return HaReadFuture::ready_now(self.shared.mvcc().get_sync(key, at), run_get);
        }
        let args = ReadArgs {
            key: Bytes::copy_from_slice(key),
            start_after: None,
            limit: 0,
            at,
            inclusive: false,
            require_lease: false,
        };
        self.read_linearizable(args, run_get)
    }

    /// Range read with an explicit consistency.
    pub fn list_page_with(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
        c: ReadConsistency,
    ) -> HaReadFuture<ListPage> {
        if let Err(e) = self.shared.fence() {
            return HaReadFuture::ready_now(Err(e), run_list);
        }
        let require_lease = start_after.is_some() && at.is_some();
        if c == ReadConsistency::Serializable {
            let bound = match start_after {
                None => ListBound::Prefix,
                Some(s) => ListBound::After(s),
            };
            let res = self
                .shared
                .mvcc()
                .list_page_counted_opts(
                    prefix,
                    ListPageOpts {
                        bound,
                        limit,
                        at,
                        require_lease,
                    },
                )
                .map(|p| p.page);
            return HaReadFuture::ready_now(res, run_list);
        }
        let args = ReadArgs {
            key: Bytes::copy_from_slice(prefix),
            start_after: start_after.map(Bytes::copy_from_slice),
            limit,
            at,
            inclusive: false,
            require_lease,
        };
        self.read_linearizable(args, run_list)
    }

    /// Range read with explicit cursor bound, lease control, and consistency.
    pub fn list_page_opts_with(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
        c: ReadConsistency,
    ) -> HaReadFuture<ListPage> {
        if let Err(e) = self.shared.fence() {
            return HaReadFuture::ready_now(Err(e), run_list);
        }
        if c == ReadConsistency::Serializable {
            let res = self
                .shared
                .mvcc()
                .list_page_counted_opts(prefix, opts)
                .map(|p| p.page);
            return HaReadFuture::ready_now(res, run_list);
        }
        let (start_after, inclusive) = match opts.bound {
            ListBound::Prefix => (None, false),
            ListBound::From(s) => (Some(Bytes::copy_from_slice(s)), true),
            ListBound::After(s) => (Some(Bytes::copy_from_slice(s)), false),
        };
        let args = ReadArgs {
            key: Bytes::copy_from_slice(prefix),
            start_after,
            limit: opts.limit,
            at: opts.at,
            inclusive,
            require_lease: opts.require_lease,
        };
        self.read_linearizable(args, run_list)
    }

    /// Stops every thread (pending requests are answered) and joins them. Idempotent.
    pub fn shutdown(&self) {
        if !self.shared.closed.swap(true, Ordering::AcqRel) {
            self.shared.queue.request_shutdown();
        }
        let handles = core::mem::take(&mut *lock(&self.threads));
        let me = std::thread::current().id();
        for h in handles {
            if h.thread().id() != me {
                drop(h.join());
            }
        }
    }
}

impl Drop for HaRaftStore {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl KvStore for HaRaftStore {
    type Watch = MvccWatch;

    fn current_revision(&self) -> Revision {
        KvStore::current_revision(&self.shared.mvcc())
    }

    fn watch_progress_revision(&self) -> Revision {
        self.shared.mvcc().watch_notified_revision()
    }

    fn compacted_revision(&self) -> Revision {
        KvStore::compacted_revision(&self.shared.mvcc())
    }

    /// The replicated floor ([`Self::compacted_rev`]) applied on this replica.
    fn durable_compacted_revision(&self) -> Revision {
        self.compacted_rev()
    }

    fn read_index(
        &self,
    ) -> impl Future<Output = core::result::Result<Revision, StoreError>> + Send {
        self.read_barrier()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = core::result::Result<GetOut, StoreError>> + Send {
        self.get_with(key, at, self.shared.read_consistency)
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = core::result::Result<ListPage, StoreError>> + Send {
        self.list_page_with(prefix, start_after, limit, at, self.shared.read_consistency)
    }

    fn list_page_opts(
        &self,
        prefix: &[u8],
        opts: ListPageOpts<'_>,
    ) -> impl Future<Output = core::result::Result<ListPage, StoreError>> + Send {
        self.list_page_opts_with(prefix, opts, self.shared.read_consistency)
    }

    fn txn(
        &self,
        req: TxnRequest,
    ) -> impl Future<Output = core::result::Result<TxnOutcome, StoreError>> + Send {
        self.submit(Request::Propose(Proposal::Txn(req)), map_txn)
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = core::result::Result<BatchTxnResponse, StoreError>> + Send {
        // Compare-only ops are planned away (never in the durable entry);
        // the replica re-inserts their results in input order
        // (`Replica::apply_committed`).
        self.submit(Request::Propose(Proposal::Batch(req)), map_batch)
    }

    fn compact(
        &self,
        rev: Revision,
    ) -> impl Future<Output = core::result::Result<Revision, StoreError>> + Send {
        self.submit(Request::Propose(Proposal::Compact(rev)), map_compact)
    }

    fn subscribe(
        &self,
        prefix: &[u8],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.shared.fence()?;
        KvStore::subscribe(&self.shared.mvcc(), prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> core::result::Result<MvccWatch, StoreError> {
        self.shared.fence()?;
        KvStore::watch_list(&self.shared.mvcc(), prefix)
    }

    fn subscribe_prefixes(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.shared.fence()?;
        KvStore::subscribe_prefixes(&self.shared.mvcc(), prefixes, from_rev)
    }

    fn watch_list_prefixes(
        &self,
        prefixes: &[&[u8]],
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.shared.fence()?;
        KvStore::watch_list_prefixes(&self.shared.mvcc(), prefixes)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> core::result::Result<MvccWatch, StoreError> {
        self.shared.fence()?;
        KvStore::subscribe_prefixes_from_or_future(&self.shared.mvcc(), prefixes, from_rev)
    }
}

// ---------------------------------------------------------------------- threads

struct EventLoop<T: RaftTransport, C> {
    driver: HaDriver<T, MonotonicClock>,
    queue: Arc<CmdQueue>,
    shared: Arc<Shared>,
    ckpts: Arc<Mutex<C>>,
    wal_tx: SyncSender<WalCmd>,
    snap_tx: SyncSender<SnapshotTask>,
    snap_io_tx: SyncSender<SnapIoCmd>,
    pending: BTreeMap<ReqId, (Shot, bool)>,
    next_id: ReqId,
    watch: LoopWatch,
}

/// The event loop's cold-path observability state ([`crate::ha::observe`]).
struct LoopWatch {
    observer: Option<RaftObserver>,
    tick_ms: u64,
    /// A poll gap at least this long is an [`RaftObservation::LoopStall`].
    stall_ms: u64,
    /// Start of the previous poll (`None` before the first, or without an observer).
    last_poll: Option<Instant>,
    /// [`Replica::read_barriers_failed`] already reported.
    reads_failed_seen: u64,
    last_read_report: Option<Instant>,
    /// [`crate::ha::node::NodeStats::foreign_lineage`] already reported.
    foreign_seen: u64,
    last_foreign_report: Option<Instant>,
}

impl LoopWatch {
    fn new(observer: Option<RaftObserver>, tick_ms: u64) -> Self {
        LoopWatch {
            observer,
            tick_ms,
            stall_ms: tick_ms.saturating_mul(5).max(500),
            last_poll: None,
            reads_failed_seen: 0,
            last_read_report: None,
            foreign_seen: 0,
            last_foreign_report: None,
        }
    }

    /// Before a poll: reports a stall since the previous one; returns the poll's start.
    fn poll_started(&mut self, r: &Replica) -> Option<Instant> {
        let obs = self.observer.as_ref()?;
        let now = Instant::now();
        if let Some(prev) = self.last_poll.replace(now) {
            let gap_ms = millis(now.saturating_duration_since(prev));
            if gap_ms >= self.stall_ms {
                let n = r.node();
                obs.emit(&RaftObservation::LoopStall {
                    node_id: n.id(),
                    gap_ms,
                    term: n.term(),
                    role: n.role(),
                    leader: n.leader(),
                });
            }
        }
        Some(now)
    }

    /// After a poll: reports the recorded transitions and (rate-limited) failed read
    /// barriers. Transitions are drained even without an observer.
    fn poll_done(&mut self, r: &mut Replica, started: Option<Instant>) {
        let tick_ms = self.tick_ms;
        while let Some(transition) = r.pop_transition() {
            if let Some(obs) = &self.observer {
                obs.emit(&RaftObservation::Transition(TransitionLog {
                    transition,
                    tick_ms,
                }));
            }
        }
        let (Some(obs), Some(now)) = (&self.observer, started) else {
            return;
        };
        let stats = r.node().stats();
        let due = self
            .last_foreign_report
            .is_none_or(|at| millis(now.saturating_duration_since(at)) >= FOREIGN_PEER_REPORT_MS);
        if stats.foreign_lineage > self.foreign_seen && due {
            let (from, theirs) = stats.last_foreign_lineage;
            obs.emit(&RaftObservation::ForeignPeer {
                node_id: r.node().id(),
                from,
                mismatch: ForeignMismatch::Lineage,
                ours: r.node().lineage_id(),
                theirs,
                count: stats.foreign_lineage - self.foreign_seen,
            });
            self.foreign_seen = stats.foreign_lineage;
            self.last_foreign_report = Some(now);
        }
        let failed = r.read_barriers_failed();
        if failed <= self.reads_failed_seen {
            return;
        }
        let due = match self.last_read_report {
            Some(at) => millis(now.saturating_duration_since(at)) >= READ_FAILURE_REPORT_MS,
            None => true,
        };
        if due {
            let n = r.node();
            obs.emit(&RaftObservation::ReadsFailed {
                node_id: n.id(),
                count: failed - self.reads_failed_seen,
                term: n.term(),
                role: n.role(),
                leader: n.leader(),
            });
            self.reads_failed_seen = failed;
            self.last_read_report = Some(now);
        }
    }
}

/// The WAL writer's slow-batch reporting ([`RaftObservation::SlowPersist`]).
struct WalWatch {
    observer: RaftObserver,
    node_id: NodeId,
}

impl<T: RaftTransport, C: CheckpointStore> EventLoop<T, C> {
    fn run(mut self) {
        let mut stop = false;
        let mut burst = Vec::new();
        while !stop {
            let wait = Duration::from_millis(self.driver.until_next_tick_ms().max(1));
            match self.queue.recv_timeout(wait) {
                RecvOutcome::Cmd(cmd) => self.handle(cmd),
                RecvOutcome::Timeout => {}
                RecvOutcome::Shutdown => stop = true,
            }
            if !stop {
                // Drain a bounded burst in one lock acquisition before advancing once.
                burst.clear();
                stop = self.queue.drain_burst(&mut burst, 1024);
                for cmd in burst.drain(..) {
                    self.handle(cmd);
                }
                if burst.capacity() > 256 {
                    burst.shrink_to(64);
                }
            }
            self.poll();
        }
        self.shared.closed.store(true, Ordering::Release);
        for (_, (shot, write)) in core::mem::take(&mut self.pending) {
            shot.set(if write {
                Response::Proposal(Err(StoreError::UncertainWrite))
            } else {
                Response::Read(Err(SHUT_DOWN))
            });
        }
        // Refuse new external traffic and answer what is already queued; internal
        // completions stay queued for the commit-hint flush below.
        for cmd in self.queue.drain_external() {
            Self::answer_shutdown_cmd(cmd);
        }
        self.flush_commit_hint();
        // Any commands queued in the meantime (or internal leftovers) still get answered.
        for cmd in self.queue.close_and_drain() {
            Self::answer_shutdown_cmd(cmd);
        }
        self.driver.replica().mvcc_internal().close_watches();
    }

    fn answer_shutdown_cmd(cmd: Cmd) {
        match cmd {
            Cmd::Submit(req, shot) => shot.set(match req {
                Request::Propose(_) => Response::Proposal(Err(SHUT_DOWN)),
                _ => Response::Read(Err(SHUT_DOWN)),
            }),
            Cmd::Status(s) => s.set(None),
            Cmd::Capture(s) => s.set(None),
            _ => {}
        }
    }

    /// Flushes the final `HardState::commit` hint durably before exiting, freeing a full
    /// WAL ring with a snapshot/floor release as needed (bounded so broken checkpoints
    /// never hang shutdown).
    fn flush_commit_hint(&mut self) {
        while let Some(cmd) = self.queue.recv_internal_timeout(Duration::ZERO) {
            match cmd {
                Cmd::Persisted(r) => self.driver.on_persisted(r),
                Cmd::SnapDone(r) => self.driver.on_snapshot_done(r),
                Cmd::SnapLoaded(r) => self.driver.on_snapshot_loaded(r),
                Cmd::SnapInstalled(r) => self.driver.on_snapshot_installed(r),
                _ => {}
            }
        }
        let Some(job) = self.driver.replica_mut().flush_commit_hint() else {
            self.publish_shared_state();
            return;
        };
        let mut target_seq = job.seq;
        let floor = self.driver.replica_mut().take_wal_floor();
        if self
            .wal_tx
            .send(WalCmd {
                floor,
                jobs: vec![job],
            })
            .is_err()
        {
            self.publish_shared_state();
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let Some(cmd) = self.queue.recv_internal_timeout(Duration::from_millis(50)) else {
                if Instant::now() >= deadline {
                    break;
                }
                continue;
            };
            match cmd {
                Cmd::Persisted(Ok(done)) => {
                    let seq = done.seq;
                    self.driver.on_persisted(Ok(done));
                    if seq >= target_seq {
                        break;
                    }
                }
                Cmd::Persisted(Err(PersistFailure::Fatal(e))) => {
                    self.driver.on_persisted(Err(PersistFailure::Fatal(e)));
                    break;
                }
                Cmd::Persisted(Err(PersistFailure::RingFull)) => {
                    self.driver.on_persisted(Err(PersistFailure::RingFull));
                    if !self.shutdown_ring_step(&mut target_seq) {
                        break;
                    }
                }
                Cmd::SnapDone(res) => {
                    let failed = res.is_err();
                    self.driver.on_snapshot_done(res);
                    if (failed && self.driver.replica().is_ring_full())
                        || self.driver.replica().is_poisoned()
                        || !self.forward_shutdown_floor_or_ring_step(&mut target_seq)
                    {
                        break;
                    }
                }
                Cmd::SnapInstalled(res) => {
                    self.driver.on_snapshot_installed(res);
                    if self.driver.replica().is_poisoned()
                        || !self.forward_shutdown_floor_or_ring_step(&mut target_seq)
                    {
                        break;
                    }
                }
                Cmd::SnapLoaded(res) => self.driver.on_snapshot_loaded(res),
                _ => {}
            }
        }
        self.publish_shared_state();
    }

    fn shutdown_ring_step(&mut self, target_seq: &mut u64) -> bool {
        let (floor, jobs, snapshot, in_progress) = {
            let mut ck = LazyCkpts::new(&self.ckpts);
            self.driver.replica_mut().shutdown_ring_step(&mut ck)
        };
        if let Some(last) = jobs.last() {
            *target_seq = (*target_seq).max(last.seq);
        }
        let progress = floor.is_some() || !jobs.is_empty() || snapshot.is_some() || in_progress;
        if (floor.is_some() || !jobs.is_empty())
            && self.wal_tx.send(WalCmd { floor, jobs }).is_err()
        {
            return false;
        }
        if let Some(task) = snapshot {
            if self.snap_tx.send(task).is_err() {
                return false;
            }
        }
        progress && !self.driver.replica().is_poisoned()
    }

    fn forward_shutdown_floor_or_ring_step(&mut self, target_seq: &mut u64) -> bool {
        if let Some(floor) = self.driver.replica_mut().take_wal_floor() {
            let cmd = WalCmd {
                floor: Some(floor),
                jobs: Vec::new(),
            };
            return self.wal_tx.send(cmd).is_ok();
        }
        !self.driver.replica().is_ring_full() || self.shutdown_ring_step(target_seq)
    }

    /// A write queued for forwarding whose client went away (its future dropped: this
    /// loop holds the only reference to its one-shot) is dropped before it is
    /// dispatched, releasing its forwarding budget. Runs right before every
    /// [`HaDriver::poll`]: a write re-queued during an advance (re-routed after a
    /// refusal, or a deposed leader's own) stays parked until the next one, so it is
    /// checked here before any dispatch. A write in flight is never cancelled (the
    /// leader may commit it).
    fn cancel_abandoned_forwards(&mut self) {
        let pending = &self.pending;
        let abandoned: Vec<ReqId> = self
            .driver
            .replica()
            .queued_forwards()
            .filter(|id| {
                pending
                    .get(id)
                    .is_some_and(|(shot, _)| Arc::strong_count(shot) == 1)
            })
            .collect();
        for id in abandoned {
            self.driver.replica_mut().cancel_queued_forward(id);
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Submit(req, shot) => {
                self.next_id += 1;
                let write = matches!(req, Request::Propose(_));
                self.pending.insert(self.next_id, (shot, write));
                self.driver.submit(self.next_id, req);
            }
            Cmd::Msg(m) => self.driver.on_message(m),
            Cmd::Status(s) => s.set(Some(self.status())),
            Cmd::Capture(s) => s.set(Some(self.driver.replica().capture_applied())),
            Cmd::Snapshot => self.driver.replica_mut().request_snapshot(),
            Cmd::SetPeer(id, addr) => match addr {
                Some(a) => self.driver.transport().set_peer(id, a),
                None => self.driver.transport().remove_peer(id),
            },
            Cmd::Persisted(r) => self.driver.on_persisted(r),
            Cmd::SnapDone(r) => self.driver.on_snapshot_done(r),
            Cmd::SnapLoaded(r) => self.driver.on_snapshot_loaded(r),
            Cmd::SnapInstalled(r) => self.driver.on_snapshot_installed(r),
        }
    }

    fn status(&self) -> HaStatus {
        let r = self.driver.replica();
        let n = r.node();
        HaStatus {
            id: n.id(),
            role: n.role(),
            term: n.term(),
            leader: n.leader(),
            commit: n.commit(),
            applied: r.applied(),
            membership: n.membership().clone(),
            poisoned: r.is_poisoned(),
            poison_reason: r.poison_reason().map(str::to_owned),
            wal_v3_missing: r.wal_v3_missing().to_vec(),
            stats: r.stats(),
        }
    }

    fn poll(&mut self) {
        let started = self.watch.poll_started(self.driver.replica());
        self.cancel_abandoned_forwards();
        let out = {
            let mut ck = LazyCkpts::new(&self.ckpts);
            self.driver.poll(&mut ck)
        };
        self.watch.poll_done(self.driver.replica_mut(), started);
        let ready = out.ready;
        // One atomic command: the floor (it only ever covers completed jobs, and a full
        // ring must free space before the next job — e.g. a snapshot's reset marker —
        // needs it) together with the jobs, so the writer drops the jobs a reset marker
        // supersedes before it writes anything into the space the floor released.
        if ready.wal_floor.is_some() || !ready.persist.is_empty() {
            drop(self.wal_tx.send(WalCmd {
                floor: ready.wal_floor,
                jobs: ready.persist,
            }));
        }
        if let Some(task) = ready.snapshot {
            drop(self.snap_tx.send(task));
        }
        if let Some(load) = ready.snap_load {
            drop(self.snap_io_tx.send(SnapIoCmd::Load(load)));
        }
        if let Some(install) = ready.snap_install {
            drop(self.snap_io_tx.send(SnapIoCmd::Install(Box::new(install))));
        }
        for (id, resp) in ready.responses {
            if let Some((shot, _)) = self.pending.remove(&id) {
                shot.set(resp);
            }
        }
        self.publish_shared_state();
    }

    fn publish_shared_state(&mut self) {
        let r = self.driver.replica();
        self.shared
            .leader
            .store(r.node().leader(), Ordering::Release);
        self.shared.term.store(r.node().term(), Ordering::Release);
        self.shared
            .commit
            .store(r.node().commit(), Ordering::Release);
        self.shared.applied.store(r.applied(), Ordering::Release);
        self.shared
            .compacted_rev
            .store(r.compacted_rev().get(), Ordering::Release);
        if r.is_poisoned() && !self.shared.poisoned.load(Ordering::Acquire) {
            let why = r.poison_reason().unwrap_or("stopped after a fatal error");
            if let Some(hook) = self.shared.on_poison {
                hook(why);
            }
            *lock(&self.shared.poison_reason) = Some(why.to_owned());
            self.shared.poisoned.store(true, Ordering::Release);
        }
    }
}

/// The event loop's view of the shared checkpoint store: the lock is taken on the first
/// [`CheckpointStore`] call and held until this is dropped at the end of the poll.
///
/// Only three rare snapshot paths of [`Replica::advance`] touch the store (installing a
/// leader's snapshot, the full-ring floor refresh and the fenced reset snapshot); every
/// other poll (ticks, heartbeats, `Append`s and their responses, votes, proposals,
/// ReadIndex, commit, apply, persist completions) never calls it, so it never waits for
/// the lock the WAL thread holds across a slow hard-state sidecar `fsync`. A stalled
/// sidecar would otherwise freeze the loop — no heartbeats, a lost leader. Once taken,
/// the lock is held for the rest of the poll, so a snapshot path's publish / list /
/// prune sequence stays as atomic as it always was.
struct LazyCkpts<'a, C> {
    store: &'a Mutex<C>,
    guard: Option<MutexGuard<'a, C>>,
}

impl<'a, C> LazyCkpts<'a, C> {
    fn new(store: &'a Mutex<C>) -> Self {
        LazyCkpts { store, guard: None }
    }

    fn locked(&mut self) -> &mut C {
        let store = self.store;
        self.guard.get_or_insert_with(|| lock(store))
    }
}

impl<C: CheckpointStore> CheckpointStore for LazyCkpts<'_, C> {
    fn bind(&mut self, owner: u64) {
        self.locked().bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        match &self.guard {
            Some(g) => g.bound_owner(),
            None => lock(self.store).bound_owner(),
        }
    }
    fn list(&mut self) -> std::io::Result<Vec<u64>> {
        self.locked().list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> std::io::Result<Vec<u8>> {
        self.locked().read(index, max_len)
    }
    fn open_read(&mut self, index: u64, max_len: u64) -> io::Result<(Box<dyn io::Read>, u64)> {
        self.locked().open_read(index, max_len)
    }
    fn read_prefix(&mut self, index: u64, len: usize) -> std::io::Result<Option<Vec<u8>>> {
        self.locked().read_prefix(index, len)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> std::io::Result<()> {
        self.locked().publish(index, bytes)
    }
    fn publish_stream(
        &mut self,
        index: u64,
        write_fn: &mut dyn FnMut(&mut dyn io::Write) -> io::Result<u64>,
    ) -> io::Result<u64> {
        self.locked().publish_stream(index, write_fn)
    }
    fn remove(&mut self, index: u64) -> std::io::Result<()> {
        self.locked().remove(index)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        self.locked().sync()
    }
    fn sweep_tmp(&mut self) -> std::io::Result<()> {
        self.locked().sweep_tmp()
    }
    // The mark-slot methods forward too: the trait defaults would silently report "no
    // mark slots" for a store that has them (only the WAL thread calls them today).
    fn supports_mark_slots(&self) -> bool {
        match &self.guard {
            Some(g) => g.supports_mark_slots(),
            None => lock(self.store).supports_mark_slots(),
        }
    }
    fn read_mark_slots(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        self.locked().read_mark_slots()
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> std::io::Result<()> {
        self.locked().write_mark_slot(slot, bytes)
    }
}

/// View of `ckpts` for `rk-raft-ha-wal`: routes mark-slot writes straight to the
/// decoupled [`MarkSlotWriter`] without ever locking `ckpts`, taking `ckpts` only for
/// rare sidecar publishes (term/vote change or one-time `"HL"` → `"HK"` upgrade).
struct SplitCkpts<'a, C> {
    ckpts: &'a Mutex<C>,
    marks: Option<&'a dyn MarkSlotWriter>,
}

impl<'a, C> SplitCkpts<'a, C> {
    fn new(ckpts: &'a Mutex<C>, marks: Option<&'a dyn MarkSlotWriter>) -> Self {
        Self { ckpts, marks }
    }
}

impl<C: CheckpointStore> CheckpointStore for SplitCkpts<'_, C> {
    fn bind(&mut self, owner: u64) {
        lock(self.ckpts).bind(owner);
    }
    fn bound_owner(&self) -> u64 {
        lock(self.ckpts).bound_owner()
    }
    fn list(&mut self) -> io::Result<Vec<u64>> {
        lock(self.ckpts).list()
    }
    fn read(&mut self, index: u64, max_len: u64) -> io::Result<Vec<u8>> {
        lock(self.ckpts).read(index, max_len)
    }
    fn publish(&mut self, index: u64, bytes: &[u8]) -> io::Result<()> {
        lock(self.ckpts).publish(index, bytes)
    }
    fn remove(&mut self, index: u64) -> io::Result<()> {
        lock(self.ckpts).remove(index)
    }
    fn supports_mark_slots(&self) -> bool {
        self.marks.is_some() || lock(self.ckpts).supports_mark_slots()
    }
    fn read_mark_slots(&mut self) -> io::Result<Option<Vec<u8>>> {
        lock(self.ckpts).read_mark_slots()
    }
    fn write_mark_slot(&mut self, slot: u8, bytes: &[u8]) -> io::Result<()> {
        match self.marks {
            Some(m) => m.write_mark_slot(slot, bytes),
            None => lock(self.ckpts).write_mark_slot(slot, bytes),
        }
    }
}

/// Cap on coalesced entry payload bytes in a single [`WalWriter::write_batch`] commit.
const MAX_COALESCE_BYTES: usize = 512 * 1024;

/// Why [`drain_jobs`] stopped writing.
enum Blocked {
    /// The queue is empty.
    Idle,
    /// The ring is full: retry after a floor update or [`RING_FULL_RETRY`].
    RingFull,
    /// A fatal failure was reported (or the event loop is gone): stop the thread.
    Stop,
}

/// Writes queued jobs in order (dropping the ones a queued reset marker supersedes,
/// [`superseded_jobs`]), coalescing consecutive compatible jobs (same `(term, vote,
/// lineage_id)`, no `reset`) into a single [`WalWriter::write_batch`] durable write,
/// publishes the watermark of everything written once (via the decoupled mark-slot
/// writer when available, never contending with snapshot publishing), then reports the
/// batch. A `RingFull` is reported on **every** attempt that hits it — never suppressed
/// while blocked — so each floor update or retry tick lets the replica release more
/// (e.g. drop the older retained snapshot) or take the snapshot that frees the ring.
fn drain_jobs<S: BlockStore, C: CheckpointStore>(
    w: &mut WalWriter<S>,
    queue: &mut std::collections::VecDeque<PersistJob>,
    ckpts: &Mutex<C>,
    marks: Option<&dyn MarkSlotWriter>,
    done: &CmdQueue,
) -> Blocked {
    let mut written = Vec::new();
    let mut group: Vec<PersistJob> = Vec::new();
    let mut outcome = Blocked::Idle;
    // A queued snapshot reset marker supersedes every job ahead of it: never write them
    // (a blocked one would otherwise sit ahead of the marker on a full ring forever).
    let superseded = superseded_jobs(queue.iter());
    queue.drain(..superseded);
    while let Some(first) = queue.front() {
        if w.needs_hard_state(first) {
            let mut split = SplitCkpts::new(ckpts, marks);
            if let Err(fatal) = w.persist_hard_state(first, &mut split) {
                let _ = done.push_internal(Cmd::Persisted(Err(fatal)));
                return Blocked::Stop;
            }
        }
        // Coalesce consecutive compatible jobs into a single WAL commit.
        group.clear();
        let Some(first) = queue.pop_front() else {
            break;
        };
        let hs0 = first.hard_state;
        let first_has_records = !first.entries.is_empty() || first.reset.is_some();
        let mut bytes: usize = first.entries.iter().map(|e| e.raw.len()).sum();
        group.push(first);
        // Never coalesce hard-state-only (0-entry, non-reset) jobs into a multi-job
        // batch: an empty non-final job contributes 0 WAL records, so its reported
        // `wal_last` would otherwise alias the next job's first entry LSN and could
        // advance the WAL floor past an uncovered entry.
        if first_has_records {
            while let Some(next) = queue.front() {
                if next.reset.is_some()
                    || next.entries.is_empty()
                    || next.hard_state.term != hs0.term
                    || next.hard_state.vote != hs0.vote
                    || next.hard_state.lineage_id != hs0.lineage_id
                {
                    break;
                }
                let next_bytes: usize = next.entries.iter().map(|e| e.raw.len()).sum();
                if bytes.saturating_add(next_bytes) > MAX_COALESCE_BYTES {
                    break;
                }
                bytes = bytes.saturating_add(next_bytes);
                if let Some(j) = queue.pop_front() {
                    group.push(j);
                }
            }
        }
        match w.write_batch(&group) {
            Ok(dones) => {
                written.extend(dones);
            }
            Err(PersistFailure::RingFull) if group.len() > 1 => {
                // Coalesced batch exceeded free ring space (nothing was written): put
                // trailing jobs back and retry just the head job before reporting RingFull.
                let mut iter = group.drain(..);
                let Some(head) = iter.next() else {
                    break;
                };
                // Push remaining jobs back to the front in their original order.
                for j in iter.rev() {
                    queue.push_front(j);
                }
                match w.write(&head) {
                    Ok(d) => written.push(d),
                    Err(PersistFailure::RingFull) => {
                        queue.push_front(head);
                        outcome = Blocked::RingFull;
                        break;
                    }
                    Err(fatal) => {
                        let _ = done.push_internal(Cmd::Persisted(Err(fatal)));
                        return Blocked::Stop;
                    }
                }
            }
            Err(PersistFailure::RingFull) => {
                for j in group.drain(..).rev() {
                    queue.push_front(j);
                }
                outcome = Blocked::RingFull;
                break;
            }
            Err(fatal) => {
                let _ = done.push_internal(Cmd::Persisted(Err(fatal)));
                return Blocked::Stop;
            }
        }
    }
    if !written.is_empty() {
        let supports_marks = marks.is_some() || lock(ckpts).supports_mark_slots();
        if w.needs_watermark_sync(supports_marks) {
            let mut split = SplitCkpts::new(ckpts, marks);
            if let Err(fatal) = w.sync_watermark(&mut split) {
                let _ = done.push_internal(Cmd::Persisted(Err(fatal)));
                return Blocked::Stop;
            }
        }
        for d in written {
            if !done.push_internal(Cmd::Persisted(Ok(d))) {
                return Blocked::Stop;
            }
        }
    }
    if matches!(outcome, Blocked::RingFull)
        && !done.push_internal(Cmd::Persisted(Err(PersistFailure::RingFull)))
    {
        return Blocked::Stop;
    }
    outcome
}

/// Takes one [`WalCmd`] as a single step: the floor advance, the new jobs, and — when
/// they carry a reset marker — dropping every queued job the marker supersedes
/// ([`superseded_jobs`]), all before anything is written. Nothing can be written between
/// the floor release and the marker, so the released space always goes to the marker.
fn take_cmd<S: BlockStore>(
    w: &mut WalWriter<S>,
    queue: &mut std::collections::VecDeque<PersistJob>,
    cmd: WalCmd,
) -> Result<()> {
    if let Some(f) = cmd.floor {
        w.advance_floor(f)?;
    }
    queue.extend(cmd.jobs);
    let superseded = superseded_jobs(queue.iter());
    queue.drain(..superseded);
    Ok(())
}

fn wal_loop<S: BlockStore, C: CheckpointStore>(
    mut w: WalWriter<S>,
    rx: &Receiver<WalCmd>,
    ckpts: &Mutex<C>,
    marks: Option<&dyn MarkSlotWriter>,
    done: &CmdQueue,
    watch: Option<&WalWatch>,
) {
    let mut queue: std::collections::VecDeque<PersistJob> = std::collections::VecDeque::new();
    let mut blocked = false;
    loop {
        let cmd = if blocked {
            match rx.recv_timeout(RING_FULL_RETRY) {
                Ok(c) => Some(c),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => return,
            }
        } else if queue.is_empty() && w.needs_prepare() {
            // Idle: clear the next WAL slot ahead of its activation, one bounded step at a
            // time, checking for work between steps.
            match rx.try_recv() {
                Ok(c) => Some(c),
                Err(TryRecvError::Empty) => {
                    if let Err(e) = w.prepare_step() {
                        let _ = done.push_internal(Cmd::Persisted(Err(PersistFailure::Fatal(e))));
                        return;
                    }
                    continue;
                }
                Err(TryRecvError::Disconnected) => return,
            }
        } else {
            match rx.recv() {
                Ok(c) => Some(c),
                Err(_) => return,
            }
        };
        if let Some(c) = cmd {
            if let Err(e) = take_cmd(&mut w, &mut queue, c) {
                let _ = done.push_internal(Cmd::Persisted(Err(PersistFailure::Fatal(e))));
                return;
            }
        }
        // Take everything already queued (in arrival order) before writing, so one batch
        // shares one watermark publish.
        while let Ok(c) = rx.try_recv() {
            if let Err(e) = take_cmd(&mut w, &mut queue, c) {
                let _ = done.push_internal(Cmd::Persisted(Err(PersistFailure::Fatal(e))));
                return;
            }
        }
        // Cold unless observed: one clock read and a hard-state check per batch.
        let timing = if watch.is_some() && !queue.is_empty() {
            let hard_state = queue.iter().any(|j| w.needs_hard_state(j));
            Some((Instant::now(), queue.len(), hard_state))
        } else {
            None
        };
        let outcome = drain_jobs(&mut w, &mut queue, ckpts, marks, done);
        if let (Some(wt), Some((started, jobs, hard_state))) = (watch, timing) {
            let fsync_ms = millis(started.elapsed());
            if fsync_ms >= SLOW_PERSIST_MS {
                wt.observer.emit(&RaftObservation::SlowPersist {
                    node_id: wt.node_id,
                    fsync_ms,
                    jobs,
                    hard_state,
                });
            }
        }
        match outcome {
            Blocked::Idle => blocked = false,
            Blocked::RingFull => blocked = true,
            Blocked::Stop => return,
        }
    }
}

fn snap_loop<C: CheckpointStore>(
    rx: &Receiver<SnapshotTask>,
    ckpts: &Mutex<C>,
    stager: Option<&dyn CheckpointStager>,
    done: &CmdQueue,
) {
    while let Ok(task) = rx.recv() {
        // Encode + compress, `.tmp` write, and `sync_all()` all run completely outside
        // `ckpts`'s mutex; only the fast atomic rename + `sync_dir` + prune locks it.
        let r = task.build().and_then(|b| {
            b.map_or(Ok(SnapshotRun(RunOutcome::Superseded)), |b| {
                b.publish_unlocked(ckpts, stager)
            })
        });
        if !done.push_internal(Cmd::SnapDone(r)) {
            return;
        }
    }
}

fn snap_io_loop<C: CheckpointStore>(
    rx: &Receiver<SnapIoCmd>,
    ckpts: &Mutex<C>,
    stager: Option<&dyn CheckpointStager>,
    done: &CmdQueue,
) {
    while let Ok(cmd) = rx.recv() {
        let pushed = match cmd {
            SnapIoCmd::Load(task) => done.push_internal(Cmd::SnapLoaded(task.run(ckpts))),
            SnapIoCmd::Install(task) => {
                done.push_internal(Cmd::SnapInstalled(task.run(ckpts, stager)))
            }
        };
        if !pushed {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    //! The WAL writer thread against a full ring of superseded old-suffix jobs.
    #![allow(clippy::unwrap_used, clippy::panic, clippy::cast_possible_truncation)]

    use std::collections::VecDeque;
    use std::time::Instant;

    use rk_wal::{ChainBreakPolicy, Geometry, MemStore};

    use super::*;
    use crate::checkpoint::MemCheckpointStore;
    use crate::codec::{EntryKind, PutEntry};
    use crate::ha::log::HaEntry;
    use crate::ha::node::{HardState, LogMark};
    use crate::ha::persist::ReplayBase;

    /// An ~8 KiB `Put` at `index` (term `term`).
    fn big(term: u64, index: u64) -> HaEntry {
        HaEntry::store(
            term,
            index,
            EntryKind::Put(PutEntry {
                key: Bytes::from(format!("/k/{index:08}")),
                value: Bytes::from(vec![b'a' + (index % 26) as u8; 8 << 10]),
                create_rev: Revision(index + 1),
                mod_rev: Revision(index + 1),
                version: 1,
                lease_ttl_secs: None,
            }),
        )
        .unwrap()
    }

    fn job(seq: u64, reset: Option<(u64, u64)>, entries: Vec<HaEntry>, term: u64) -> PersistJob {
        PersistJob {
            seq,
            reset,
            entries,
            hard_state: HardState {
                term,
                vote: 2,
                commit: 0,
                lineage_id: 0,
            },
            watermark: LogMark::default(),
        }
    }

    /// A 240 KiB ring filled with term-1 jobs (two 8 KiB entries each) until one hits
    /// `RingFull`. Returns the writer, its sidecar store, the last durable index, the
    /// first job that did not fit and the next free job sequence.
    fn full_ring() -> (WalWriter<MemStore>, MemCheckpointStore, u64, u64) {
        let mem = MemStore::new(Geometry {
            segment_len: 64 << 10,
            slots: 4,
        })
        .unwrap();
        let mut ck = MemCheckpointStore::default();
        let (mut w, _) =
            WalWriter::open(mem, 0, ChainBreakPolicy::Refuse, ReplayBase::default()).unwrap();
        let mut seq = 0;
        let mut last = 0;
        loop {
            seq += 1;
            let j = job(seq, None, vec![big(1, last + 1), big(1, last + 2)], 1);
            match w.persist(&j, &mut ck) {
                Ok(_) => last += 2,
                Err(PersistFailure::RingFull) => return (w, ck, last, seq),
                Err(PersistFailure::Fatal(e)) => panic!("{e}"),
            }
            assert!(seq < 64, "ring never filled");
        }
    }

    /// More than a ring's worth of queued old-suffix jobs, starting at `seq`.
    fn old_suffix(seq: u64, from: u64) -> Vec<PersistJob> {
        (0..20u64)
            .map(|k| {
                let i = from + 1 + 2 * k;
                job(seq + k, None, vec![big(1, i), big(1, i + 1)], 1)
            })
            .collect()
    }

    /// Why the floor and the reset marker must arrive together: delivered as two
    /// commands, the writer spends the released ring on the queued old-suffix jobs and
    /// the marker then hits `RingFull` (nothing is left for a snapshot to release).
    #[test]
    fn split_floor_and_reset_marker_would_wedge_the_ring() {
        let (mut w, ck, last, seq) = full_ring();
        let floor = w.wal().durable_index();
        let ck = Mutex::new(ck);
        let done = CmdQueue::new(1024);
        let mut queue = VecDeque::new();
        take_cmd(
            &mut w,
            &mut queue,
            WalCmd {
                floor: None,
                jobs: old_suffix(seq, last),
            },
        )
        .unwrap();
        assert!(matches!(
            drain_jobs(&mut w, &mut queue, &ck, None, &done),
            Blocked::RingFull
        ));
        // Floor alone, then a drain (the writer woke up between the two sends) ...
        take_cmd(
            &mut w,
            &mut queue,
            WalCmd {
                floor: Some(floor),
                jobs: Vec::new(),
            },
        )
        .unwrap();
        assert!(matches!(
            drain_jobs(&mut w, &mut queue, &ck, None, &done),
            Blocked::RingFull
        ));
        // ... and the marker finds the ring full again, behind superseded jobs.
        let marker = job(seq + 20, Some((last, 2)), vec![big(2, last + 1)], 2);
        take_cmd(
            &mut w,
            &mut queue,
            WalCmd {
                floor: None,
                jobs: vec![marker],
            },
        )
        .unwrap();
        assert!(matches!(
            drain_jobs(&mut w, &mut queue, &ck, None, &done),
            Blocked::RingFull
        ));
    }

    /// The production writer thread runs continuously (blocked on `RingFull`, retrying
    /// every [`RING_FULL_RETRY`]) with a ring's worth of old-suffix jobs queued; the
    /// committed overwrite's floor + reset marker arrive as one [`WalCmd`]: the marker
    /// (and the replacement behind it) commits, no superseded job is ever written, and
    /// the writer stays healthy.
    #[test]
    fn reset_marker_with_its_floor_commits_past_a_queue_of_old_suffix_jobs() {
        let (w, ck, last, seq) = full_ring();
        let floor = w.wal().durable_index();
        let ckpts = Arc::new(Mutex::new(ck));
        let (tx, rx) = sync_channel::<WalCmd>(WAL_QUEUE);
        let done = CmdQueue::new(4096);
        let thread = {
            let ckpts = Arc::clone(&ckpts);
            let done_tx = Arc::clone(&done);
            std::thread::spawn(move || wal_loop(w, &rx, &ckpts, None, &done_tx, None))
        };
        let old = old_suffix(seq, last);
        let old_seqs: Vec<u64> = old.iter().map(|j| j.seq).collect();
        tx.send(WalCmd {
            floor: None,
            jobs: old,
        })
        .unwrap();
        // Blocked and retrying continuously.
        let mut full = 0;
        while full < 3 {
            match done.recv_timeout(Duration::from_secs(5)) {
                RecvOutcome::Cmd(Cmd::Persisted(Err(PersistFailure::RingFull))) => full += 1,
                RecvOutcome::Cmd(Cmd::Persisted(Ok(d))) => panic!("job {} fit a full ring", d.seq),
                _ => panic!("unexpected writer report"),
            }
        }

        let marker_seq = seq + 20;
        tx.send(WalCmd {
            floor: Some(floor),
            jobs: vec![job(
                marker_seq,
                Some((last, 2)),
                vec![big(2, last + 1), big(2, last + 2)],
                2,
            )],
        })
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match done.recv_timeout(left) {
                RecvOutcome::Cmd(Cmd::Persisted(Ok(d))) => {
                    assert!(
                        !old_seqs.contains(&d.seq),
                        "superseded old-suffix job {} written",
                        d.seq
                    );
                    if d.seq == marker_seq {
                        assert_eq!(d.last, Some((last + 2, 2)));
                        break;
                    }
                }
                // Reports of attempts made before the command arrived.
                RecvOutcome::Cmd(Cmd::Persisted(Err(PersistFailure::RingFull))) => {}
                _ => panic!("unexpected writer report"),
            }
        }

        // Healthy afterwards: the next job of the new history lands at once.
        tx.send(WalCmd {
            floor: None,
            jobs: vec![job(marker_seq + 1, None, vec![big(2, last + 3)], 2)],
        })
        .unwrap();
        match done.recv_timeout(Duration::from_secs(5)) {
            RecvOutcome::Cmd(Cmd::Persisted(Ok(d))) => assert_eq!(d.seq, marker_seq + 1),
            RecvOutcome::Cmd(Cmd::Persisted(Err(PersistFailure::RingFull))) => {
                panic!("RingFull after the reset marker")
            }
            _ => panic!("unexpected writer report"),
        }
        drop(tx);
        thread.join().unwrap();
    }

    #[test]
    fn cmd_queue_starts_small_enforces_capacity_and_shrinks_when_idle() {
        let q = CmdQueue::new(512);
        assert_eq!(lock(&q.state).items.capacity(), 0);
        for _ in 0..512 {
            assert!(q.offer(Cmd::Snapshot));
        }
        assert!(!q.offer(Cmd::Snapshot), "capacity backpressure");
        // Internal completions bypass client backpressure.
        assert!(q.push_internal(Cmd::Persisted(Err(PersistFailure::RingFull))));
        assert!(lock(&q.state).items.capacity() >= 512);
        let mut burst = Vec::new();
        assert!(!q.drain_burst(&mut burst, 1024));
        assert_eq!(burst.len(), 513);
        assert!(
            lock(&q.state).items.capacity() <= 256,
            "idle queue capacity shrunk"
        );
    }

    #[test]
    fn drain_jobs_coalesces_compatible_jobs_into_single_wal_commit() {
        let mem = MemStore::new(Geometry {
            segment_len: 128 << 10,
            slots: 4,
        })
        .unwrap();
        let ck = Mutex::new(MemCheckpointStore::default());
        let (mut w, _) =
            WalWriter::open(mem, 0, ChainBreakPolicy::Refuse, ReplayBase::default()).unwrap();
        let done = CmdQueue::new(64);
        let mut queue = VecDeque::new();
        // Three consecutive compatible jobs (same term, vote, lineage, no reset).
        queue.push_back(job(1, None, vec![big(1, 1)], 1));
        queue.push_back(job(2, None, vec![big(1, 2)], 1));
        queue.push_back(job(3, None, vec![big(1, 3)], 1));
        // Followed by a higher-term job that must NOT coalesce with term 1.
        queue.push_back(job(4, None, vec![big(2, 4)], 2));

        let commits_before = w.wal().stats().batches;
        assert!(matches!(
            drain_jobs(&mut w, &mut queue, &ck, None, &done),
            Blocked::Idle
        ));
        let commits_after = w.wal().stats().batches;
        // 3 term-1 jobs coalesced into 1 WAL commit + 1 term-2 job = 2 commits (not 4).
        assert_eq!(commits_after - commits_before, 2);

        let mut seqs = Vec::new();
        while let RecvOutcome::Cmd(Cmd::Persisted(Ok(d))) =
            done.recv_timeout(Duration::from_millis(10))
        {
            seqs.push((d.seq, d.last));
        }
        assert_eq!(
            seqs,
            vec![
                (1, Some((1, 1))),
                (2, Some((2, 1))),
                (3, Some((3, 1))),
                (4, Some((4, 2))),
            ]
        );
    }
}
