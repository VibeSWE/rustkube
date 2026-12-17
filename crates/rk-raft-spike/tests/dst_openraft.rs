//! Deterministic single-threaded `rk-dst` simulation hook verification for `openraft` (`0.9.26`).
//!
//! Proves concretely how `openraft 0.9.26`'s [`openraft::AsyncRuntime`] trait hooks into
//! `rk-dst`'s [`SimClock`], [`DstRng`], [`SimNetwork`], and [`SimWalDevice`] WITHOUT any
//! wall-clock `tokio::time::sleep`, `std::time::Instant`, or OS worker threads.
//!
//! Also empirically surfaces the architectural ergonomics gap vs `raft-rs`:
//! - `openraft::Instant::now()` and `AsyncRuntime::{spawn, sleep, thread_rng}` are static
//!   associated functions (no runtime handle), requiring ambient `thread_local!` state.
//! - `openraft 0.9.26` still spawns multiple background async tasks (`RaftCore`, `Tick`,
//!   per-peer `ReplicationCore`, state-machine worker) and relies on `tokio::sync` channels.

#![cfg(feature = "openraft-engine")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::let_underscore_must_use,
    clippy::map_err_ignore,
    clippy::cast_possible_truncation
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io::{self, Cursor};
use std::ops::{Add, AddAssign, RangeBounds, Sub, SubAssign};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use openraft::async_runtime::AsyncOneshotSendExt;
use openraft::error::{
    InstallSnapshotError, NetworkError, RPCError, RaftError, RemoteError, Unreachable,
};
use openraft::network::{RPCOption, RaftNetwork, RaftNetworkFactory};
use openraft::raft::{
    AppendEntriesRequest, AppendEntriesResponse, InstallSnapshotRequest, InstallSnapshotResponse,
    VoteRequest, VoteResponse,
};
use openraft::storage::{LogFlushed, LogState, RaftLogStorage, RaftStateMachine};
use openraft::{
    AsyncRuntime, BasicNode, Config, Entry, EntryPayload, Instant as OpenRaftInstant, LogId,
    OptionalSend, Raft, RaftLogReader, RaftSnapshotBuilder, Snapshot, SnapshotMeta, StorageError,
    StorageIOError, StoredMembership, Vote,
};
use rk_dst::{
    DstRng, Fault, FaultPlan, SimClock, SimNetwork, SimWalDevice, Sweep, Trace, WalConfig,
    dst_always, dst_sometimes,
};
use rk_store_api::Clock;
use serde::{Deserialize, Serialize};

type NodeId = u64;
const NODE_IDS: [u64; 3] = [1, 2, 3];

// ============================================================================
// Deterministic single-threaded `openraft::AsyncRuntime` backed by `rk-dst`
// ============================================================================

struct DstRtState {
    clock: SimClock,
    rng: DstRng,
    tasks: Vec<Pin<Box<dyn Future<Output = ()> + Send + 'static>>>,
}

thread_local! {
    static DST_RT: RefCell<Option<DstRtState>> = const { RefCell::new(None) };
}

struct RtGuard;

impl RtGuard {
    fn install(clock: SimClock, rng: DstRng) -> Self {
        DST_RT.with(|cell| {
            *cell.borrow_mut() = Some(DstRtState {
                clock,
                rng,
                tasks: Vec::new(),
            });
        });
        Self
    }
}

impl Drop for RtGuard {
    fn drop(&mut self) {
        DST_RT.with(|cell| {
            *cell.borrow_mut() = None;
        });
    }
}

fn current_sim_ns() -> u64 {
    DST_RT.with(|cell| {
        cell.borrow()
            .as_ref()
            .map_or(0, |rt| rt.clock.now_monotonic_ns())
    })
}

fn poll_rt_tasks(rounds: usize) {
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    for _ in 0..rounds {
        let mut batch = DST_RT.with(|cell| {
            cell.borrow_mut()
                .as_mut()
                .map_or_else(Vec::new, |rt| std::mem::take(&mut rt.tasks))
        });
        if batch.is_empty() {
            break;
        }
        let mut still_pending = Vec::with_capacity(batch.len());
        for mut fut in batch.drain(..) {
            if matches!(fut.as_mut().poll(&mut cx), Poll::Pending) {
                still_pending.push(fut);
            }
        }
        DST_RT.with(|cell| {
            if let Some(rt) = cell.borrow_mut().as_mut() {
                still_pending.append(&mut rt.tasks);
                rt.tasks = still_pending;
            }
        });
    }
}

fn noop_waker() -> Waker {
    Waker::noop().clone()
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct DstInstant(u64);

impl Add<Duration> for DstInstant {
    type Output = Self;
    fn add(self, rhs: Duration) -> Self {
        let add_ns = u64::try_from(rhs.as_nanos()).unwrap_or(u64::MAX);
        Self(self.0.saturating_add(add_ns))
    }
}

impl AddAssign<Duration> for DstInstant {
    fn add_assign(&mut self, rhs: Duration) {
        *self = *self + rhs;
    }
}

impl Sub<Duration> for DstInstant {
    type Output = Self;
    fn sub(self, rhs: Duration) -> Self {
        let sub_ns = u64::try_from(rhs.as_nanos()).unwrap_or(u64::MAX);
        Self(self.0.saturating_sub(sub_ns))
    }
}

impl SubAssign<Duration> for DstInstant {
    fn sub_assign(&mut self, rhs: Duration) {
        *self = *self - rhs;
    }
}

impl Sub<Self> for DstInstant {
    type Output = Duration;
    fn sub(self, rhs: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(rhs.0))
    }
}

impl OpenRaftInstant for DstInstant {
    fn now() -> Self {
        Self(current_sim_ns())
    }
}

#[derive(Debug)]
pub struct DstSleep {
    deadline_ns: u64,
}

impl Future for DstSleep {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if current_sim_ns() >= self.deadline_ns {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[derive(Debug)]
pub struct DstTimeoutError;

impl fmt::Display for DstTimeoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dst timeout elapsed")
    }
}

pub struct DstTimeout<T> {
    deadline_ns: u64,
    fut: Pin<Box<T>>,
}

impl<R, T: Future<Output = R> + Send> Future for DstTimeout<T> {
    type Output = Result<R, DstTimeoutError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        if let Poll::Ready(val) = self.fut.as_mut().poll(cx) {
            return Poll::Ready(Ok(val));
        }
        if current_sim_ns() >= self.deadline_ns {
            Poll::Ready(Err(DstTimeoutError))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Debug)]
pub struct DstJoinError;

impl fmt::Display for DstJoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dst task cancelled")
    }
}

struct ChannelSlot<T> {
    value: Option<T>,
    closed: bool,
}

pub struct DstOneshotSender<T> {
    slot: Arc<Mutex<ChannelSlot<T>>>,
}

impl<T> fmt::Debug for DstOneshotSender<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DstOneshotSender")
    }
}

impl<T> Drop for DstOneshotSender<T> {
    fn drop(&mut self) {
        let mut g = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.closed = true;
    }
}

impl<T: Send> AsyncOneshotSendExt<T> for DstOneshotSender<T> {
    fn send(self, t: T) -> Result<(), T> {
        let mut g = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.value = Some(t);
        g.closed = true;
        Ok(())
    }
}

#[derive(Debug)]
pub struct DstRecvError;

impl fmt::Display for DstRecvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("dst oneshot sender dropped")
    }
}

impl std::error::Error for DstRecvError {}

pub struct DstOneshotReceiver<T> {
    slot: Arc<Mutex<ChannelSlot<T>>>,
}

impl<T: Send> Future for DstOneshotReceiver<T> {
    type Output = Result<T, DstRecvError>;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut g = self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(v) = g.value.take() {
            Poll::Ready(Ok(v))
        } else if g.closed {
            Poll::Ready(Err(DstRecvError))
        } else {
            Poll::Pending
        }
    }
}

pub struct DstJoinHandle<T> {
    rx: DstOneshotReceiver<T>,
}

impl<T: Send + 'static> Future for DstJoinHandle<T> {
    type Output = Result<T, DstJoinError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.rx).poll(cx) {
            Poll::Ready(Ok(v)) => Poll::Ready(Ok(v)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(DstJoinError)),
            Poll::Pending => Poll::Pending,
        }
    }
}

pub struct DstThreadRng;

impl rand::RngCore for DstThreadRng {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        DST_RT.with(|cell| {
            cell.borrow_mut()
                .as_mut()
                .expect("DstThreadRng::next_u64 called without installed DST_RT")
                .rng
                .gen_u64()
        })
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        for chunk in dest.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            let n = chunk.len();
            chunk.copy_from_slice(&v[..n]);
        }
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct DstAsyncRuntime;

impl AsyncRuntime for DstAsyncRuntime {
    type JoinError = DstJoinError;
    type JoinHandle<T: OptionalSend + 'static> = DstJoinHandle<T>;
    type Sleep = DstSleep;
    type Instant = DstInstant;
    type TimeoutError = DstTimeoutError;
    type Timeout<R, T: Future<Output = R> + OptionalSend> = DstTimeout<T>;
    type ThreadLocalRng = DstThreadRng;
    type OneshotSender<T: OptionalSend> = DstOneshotSender<T>;
    type OneshotReceiverError = DstRecvError;
    type OneshotReceiver<T: OptionalSend> = DstOneshotReceiver<T>;

    fn spawn<T>(future: T) -> Self::JoinHandle<T::Output>
    where
        T: Future + OptionalSend + 'static,
        T::Output: OptionalSend + 'static,
    {
        let (tx, rx) = Self::oneshot::<T::Output>();
        let wrapped = Box::pin(async move {
            let out = future.await;
            let _ = tx.send(out);
        });
        DST_RT.with(|cell| {
            if let Some(rt) = cell.borrow_mut().as_mut() {
                rt.tasks.push(wrapped);
            }
        });
        DstJoinHandle { rx }
    }

    fn sleep(duration: Duration) -> Self::Sleep {
        Self::sleep_until(DstInstant::now() + duration)
    }

    fn sleep_until(deadline: Self::Instant) -> Self::Sleep {
        DstSleep {
            deadline_ns: deadline.0,
        }
    }

    fn timeout<R, F: Future<Output = R> + OptionalSend>(
        duration: Duration,
        future: F,
    ) -> Self::Timeout<R, F> {
        Self::timeout_at(DstInstant::now() + duration, future)
    }

    fn timeout_at<R, F: Future<Output = R> + OptionalSend>(
        deadline: Self::Instant,
        future: F,
    ) -> Self::Timeout<R, F> {
        DstTimeout {
            deadline_ns: deadline.0,
            fut: Box::pin(future),
        }
    }

    fn is_panic(_join_error: &Self::JoinError) -> bool {
        false
    }

    fn thread_rng() -> Self::ThreadLocalRng {
        DstThreadRng
    }

    fn oneshot<T>() -> (Self::OneshotSender<T>, Self::OneshotReceiver<T>)
    where
        T: OptionalSend,
    {
        let slot = Arc::new(Mutex::new(ChannelSlot {
            value: None,
            closed: false,
        }));
        (
            DstOneshotSender {
                slot: Arc::clone(&slot),
            },
            DstOneshotReceiver { slot },
        )
    }
}

// ============================================================================
// `openraft` types, SimWalDevice log store, and SimNetwork RPC router
// ============================================================================

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SimCmd {
    pub key: String,
    pub val: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct SimResp {
    pub index: u64,
}

openraft::declare_raft_types!(
    pub DstOpenRaftConfig:
        D = SimCmd,
        R = SimResp,
        NodeId = NodeId,
        Node = BasicNode,
        Entry = Entry<DstOpenRaftConfig>,
        SnapshotData = Cursor<Vec<u8>>,
        AsyncRuntime = DstAsyncRuntime,
);

type DstRaft = Raft<DstOpenRaftConfig>;

#[derive(Serialize, Deserialize)]
enum SimWalRec {
    Vote(Vote<NodeId>),
    Entry(Entry<DstOpenRaftConfig>),
    Truncate(u64),
}

struct SimLogInner {
    vote: Option<Vote<NodeId>>,
    committed: Option<LogId<NodeId>>,
    last_purged: Option<LogId<NodeId>>,
    log: BTreeMap<u64, Entry<DstOpenRaftConfig>>,
    wal: SimWalDevice,
    stall_ms: u64,
}

#[derive(Clone)]
struct SimLogStore {
    inner: Arc<Mutex<SimLogInner>>,
    /// Abrupt-crash kill switch: once set, in-flight storage tasks from the dead incarnation
    /// immediately fail without mutating or fsyncing the WAL.
    killed: Arc<AtomicBool>,
}

impl SimLogStore {
    fn new(wal: SimWalDevice, killed: Arc<AtomicBool>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(SimLogInner {
                vote: None,
                committed: None,
                last_purged: None,
                log: BTreeMap::new(),
                wal,
                stall_ms: 0,
            })),
            killed,
        }
    }

    fn set_stall_ms(&self, ms: u64) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .stall_ms = ms;
    }

    /// Simulates a true abrupt power-cut crash WITHOUT graceful `Raft::shutdown()`:
    /// freezes the dead incarnation's kill switch, crashes `SimWalDevice` (dropping volatile tail),
    /// and recovers durable state into a fresh `SimLogStore` incarnation.
    fn abrupt_crash_and_recover(&self, new_killed: Arc<AtomicBool>) -> (Self, usize) {
        self.killed.store(true, Ordering::Release);
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _ = g.wal.crash();
        let mut vote = None;
        let mut log = BTreeMap::new();
        let mut recovered = 0_usize;
        let _ = g.wal.recover_streaming(|_seq, frame| {
            if let Ok(rec) = serde_json::from_slice::<SimWalRec>(frame) {
                match rec {
                    SimWalRec::Vote(v) => vote = Some(v),
                    SimWalRec::Entry(e) => {
                        log.insert(e.log_id.index, e);
                        recovered += 1;
                    }
                    SimWalRec::Truncate(idx) => {
                        let keys: Vec<u64> = log.range(idx..).map(|(&k, _)| k).collect();
                        for k in keys {
                            log.remove(&k);
                        }
                    }
                }
            }
        });
        let wal = g.wal.clone();
        drop(g);
        let store = Self {
            inner: Arc::new(Mutex::new(SimLogInner {
                vote,
                committed: None,
                last_purged: None,
                log,
                wal,
                stall_ms: 0,
            })),
            killed: new_killed,
        };
        (store, recovered)
    }
}

impl RaftLogReader<DstOpenRaftConfig> for SimLogStore {
    async fn try_get_log_entries<RB: RangeBounds<u64> + Clone + fmt::Debug + OptionalSend>(
        &mut self,
        range: RB,
    ) -> Result<Vec<Entry<DstOpenRaftConfig>>, StorageError<NodeId>> {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok(g.log.range(range).map(|(_, e)| e.clone()).collect())
    }
}

impl RaftLogStorage<DstOpenRaftConfig> for SimLogStore {
    type LogReader = Self;

    async fn get_log_state(&mut self) -> Result<LogState<DstOpenRaftConfig>, StorageError<NodeId>> {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let last = g
            .log
            .iter()
            .next_back()
            .map(|(_, e)| e.log_id)
            .or(g.last_purged);
        Ok(LogState {
            last_purged_log_id: g.last_purged,
            last_log_id: last,
        })
    }

    async fn get_log_reader(&mut self) -> Self::LogReader {
        self.clone()
    }

    async fn save_vote(&mut self, vote: &Vote<NodeId>) -> Result<(), StorageError<NodeId>> {
        if self.killed.load(Ordering::Acquire) {
            return Err(StorageIOError::write_vote(&io::Error::other("node crashed")).into());
        }
        let delay_ms = {
            let mut g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let bytes = serde_json::to_vec(&SimWalRec::Vote(*vote))
                .map_err(|e| StorageIOError::write_vote(&io::Error::other(e.to_string())))?;
            let _ = g.wal.append(&bytes);
            let _ = rk_dst::block_on(g.wal.fdatasync());
            g.vote = Some(*vote);
            1 + g.stall_ms
        };
        DstAsyncRuntime::sleep(Duration::from_millis(delay_ms)).await;
        if self.killed.load(Ordering::Acquire) {
            return Err(StorageIOError::write_vote(&io::Error::other("node crashed")).into());
        }
        Ok(())
    }

    async fn read_vote(&mut self) -> Result<Option<Vote<NodeId>>, StorageError<NodeId>> {
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .vote)
    }

    async fn save_committed(
        &mut self,
        committed: Option<LogId<NodeId>>,
    ) -> Result<(), StorageError<NodeId>> {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .committed = committed;
        Ok(())
    }

    async fn read_committed(&mut self) -> Result<Option<LogId<NodeId>>, StorageError<NodeId>> {
        Ok(self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .committed)
    }

    async fn append<I>(
        &mut self,
        entries: I,
        callback: LogFlushed<DstOpenRaftConfig>,
    ) -> Result<(), StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<DstOpenRaftConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        if self.killed.load(Ordering::Acquire) {
            return Err(StorageIOError::write_logs(&io::Error::other("node crashed")).into());
        }
        let batch: Vec<Entry<DstOpenRaftConfig>> = entries.into_iter().collect();
        let (wal, delay_ms) = {
            let g = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for entry in &batch {
                let bytes = serde_json::to_vec(&SimWalRec::Entry(entry.clone()))
                    .map_err(|e| StorageIOError::write_logs(&io::Error::other(e.to_string())))?;
                let _ = g.wal.append(&bytes);
            }
            (g.wal.clone(), 1 + g.stall_ms)
        };

        let inner = Arc::clone(&self.inner);
        let killed = Arc::clone(&self.killed);
        DstAsyncRuntime::spawn(async move {
            DstAsyncRuntime::sleep(Duration::from_millis(delay_ms)).await;
            if killed.load(Ordering::Acquire) {
                callback.log_io_completed(Err(io::Error::other("node crashed before fdatasync")));
                return;
            }
            let _ = rk_dst::block_on(wal.fdatasync());
            {
                let mut g = inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for entry in batch {
                    g.log.insert(entry.log_id.index, entry);
                }
            }
            callback.log_io_completed(Ok(()));
        });
        Ok(())
    }

    async fn truncate(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        if self.killed.load(Ordering::Acquire) {
            return Err(StorageIOError::write_logs(&io::Error::other("node crashed")).into());
        }
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bytes = serde_json::to_vec(&SimWalRec::Truncate(log_id.index))
            .map_err(|e| StorageIOError::write_logs(&io::Error::other(e.to_string())))?;
        let _ = g.wal.append(&bytes);
        let _ = rk_dst::block_on(g.wal.fdatasync());
        let keys: Vec<u64> = g.log.range(log_id.index..).map(|(&k, _)| k).collect();
        for k in keys {
            g.log.remove(&k);
        }
        Ok(())
    }

    async fn purge(&mut self, log_id: LogId<NodeId>) -> Result<(), StorageError<NodeId>> {
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.last_purged = Some(log_id);
        let keys: Vec<u64> = g.log.range(..=log_id.index).map(|(&k, _)| k).collect();
        for k in keys {
            g.log.remove(&k);
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
struct SimSm {
    inner: Arc<Mutex<SimSmInner>>,
}

type AppliedLog = BTreeMap<u64, (String, String)>;

#[derive(Default)]
struct SimSmInner {
    last_applied: Option<LogId<NodeId>>,
    last_membership: StoredMembership<NodeId, BasicNode>,
    kv: BTreeMap<String, String>,
    /// Index-keyed history of applied KV writes for prefix-agreement invariants.
    applied_log: AppliedLog,
}

impl RaftSnapshotBuilder<DstOpenRaftConfig> for SimSm {
    async fn build_snapshot(
        &mut self,
    ) -> Result<Snapshot<DstOpenRaftConfig>, StorageError<NodeId>> {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let meta = SnapshotMeta {
            last_log_id: g.last_applied,
            last_membership: g.last_membership.clone(),
            snapshot_id: "sim-snap".to_owned(),
        };
        Ok(Snapshot {
            meta,
            snapshot: Box::new(Cursor::new(Vec::new())),
        })
    }
}

impl RaftStateMachine<DstOpenRaftConfig> for SimSm {
    type SnapshotBuilder = Self;

    async fn applied_state(
        &mut self,
    ) -> Result<(Option<LogId<NodeId>>, StoredMembership<NodeId, BasicNode>), StorageError<NodeId>>
    {
        let g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Ok((g.last_applied, g.last_membership.clone()))
    }

    async fn apply<I>(&mut self, entries: I) -> Result<Vec<SimResp>, StorageError<NodeId>>
    where
        I: IntoIterator<Item = Entry<DstOpenRaftConfig>> + OptionalSend,
        I::IntoIter: OptionalSend,
    {
        let batch: Vec<Entry<DstOpenRaftConfig>> = entries.into_iter().collect();
        let mut out = Vec::with_capacity(batch.len());
        let mut g = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for e in batch {
            g.last_applied = Some(e.log_id);
            match e.payload {
                EntryPayload::Blank => {}
                EntryPayload::Normal(cmd) => {
                    g.applied_log
                        .insert(e.log_id.index, (cmd.key.clone(), cmd.val.clone()));
                    g.kv.insert(cmd.key, cmd.val);
                }
                EntryPayload::Membership(m) => {
                    g.last_membership = StoredMembership::new(Some(e.log_id), m);
                }
            }
            out.push(SimResp {
                index: e.log_id.index,
            });
        }
        Ok(out)
    }

    async fn get_snapshot_builder(&mut self) -> Self::SnapshotBuilder {
        self.clone()
    }

    async fn begin_receiving_snapshot(
        &mut self,
    ) -> Result<Box<Cursor<Vec<u8>>>, StorageError<NodeId>> {
        Ok(Box::new(Cursor::new(Vec::new())))
    }

    async fn install_snapshot(
        &mut self,
        _meta: &SnapshotMeta<NodeId, BasicNode>,
        _snapshot: Box<Cursor<Vec<u8>>>,
    ) -> Result<(), StorageError<NodeId>> {
        Ok(())
    }

    async fn get_current_snapshot(
        &mut self,
    ) -> Result<Option<Snapshot<DstOpenRaftConfig>>, StorageError<NodeId>> {
        Ok(None)
    }
}

#[derive(Debug)]
enum SimNetPacket {
    AppendReq {
        req_id: u64,
        rpc: AppendEntriesRequest<DstOpenRaftConfig>,
    },
    AppendResp {
        req_id: u64,
        resp: Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>,
    },
    VoteReq {
        req_id: u64,
        rpc: VoteRequest<NodeId>,
    },
    VoteResp {
        req_id: u64,
        resp: Result<VoteResponse<NodeId>, RaftError<NodeId>>,
    },
}

type AppendWaiter = DstOneshotSender<Result<AppendEntriesResponse<NodeId>, RaftError<NodeId>>>;
type VoteWaiter = DstOneshotSender<Result<VoteResponse<NodeId>, RaftError<NodeId>>>;

struct RouterInner {
    next_req_id: u64,
    nodes: BTreeMap<NodeId, (DstRaft, Arc<AtomicBool>)>,
    append_waiters: BTreeMap<u64, AppendWaiter>,
    vote_waiters: BTreeMap<u64, VoteWaiter>,
}

#[derive(Clone)]
struct SimRpcRouter {
    net: SimNetwork<SimNetPacket>,
    inner: Arc<Mutex<RouterInner>>,
}

impl SimRpcRouter {
    fn new(net: SimNetwork<SimNetPacket>) -> Self {
        Self {
            net,
            inner: Arc::new(Mutex::new(RouterInner {
                next_req_id: 1,
                nodes: BTreeMap::new(),
                append_waiters: BTreeMap::new(),
                vote_waiters: BTreeMap::new(),
            })),
        }
    }

    fn register(&self, id: NodeId, raft: DstRaft, killed: Arc<AtomicBool>) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .nodes
            .insert(id, (raft, killed));
    }

    fn unregister(&self, id: NodeId) {
        self.inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .nodes
            .remove(&id);
    }

    fn dispatch_delivered(&self) {
        for &id in &NODE_IDS {
            let mut inbox = VecDeque::new();
            while let Some(pkt) = self.net.recv((id - 1) as usize) {
                inbox.push_back(pkt);
            }
            for (from_idx, pkt) in inbox {
                let from_id = (from_idx + 1) as NodeId;
                match pkt {
                    SimNetPacket::AppendReq { req_id, rpc } => {
                        let entry = self
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .nodes
                            .get(&id)
                            .cloned();
                        let net = self.net.clone();
                        if let Some((node, killed)) = entry {
                            if !killed.load(Ordering::Acquire) {
                                DstAsyncRuntime::spawn(async move {
                                    let resp = node.append_entries(rpc).await;
                                    if !killed.load(Ordering::Acquire) {
                                        net.send(
                                            (id - 1) as usize,
                                            (from_id - 1) as usize,
                                            SimNetPacket::AppendResp { req_id, resp },
                                        );
                                    }
                                });
                            }
                        }
                    }
                    SimNetPacket::AppendResp { req_id, resp } => {
                        let tx = self
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .append_waiters
                            .remove(&req_id);
                        if let Some(tx) = tx {
                            let _ = tx.send(resp);
                        }
                    }
                    SimNetPacket::VoteReq { req_id, rpc } => {
                        let entry = self
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .nodes
                            .get(&id)
                            .cloned();
                        let net = self.net.clone();
                        if let Some((node, killed)) = entry {
                            if !killed.load(Ordering::Acquire) {
                                DstAsyncRuntime::spawn(async move {
                                    let resp = node.vote(rpc).await;
                                    if !killed.load(Ordering::Acquire) {
                                        net.send(
                                            (id - 1) as usize,
                                            (from_id - 1) as usize,
                                            SimNetPacket::VoteResp { req_id, resp },
                                        );
                                    }
                                });
                            }
                        }
                    }
                    SimNetPacket::VoteResp { req_id, resp } => {
                        let tx = self
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .vote_waiters
                            .remove(&req_id);
                        if let Some(tx) = tx {
                            let _ = tx.send(resp);
                        }
                    }
                }
            }
        }
    }
}

#[derive(Clone)]
struct SimNetFactory {
    from: NodeId,
    router: SimRpcRouter,
    killed: Arc<AtomicBool>,
}

struct SimNetConn {
    from: NodeId,
    to: NodeId,
    router: SimRpcRouter,
    killed: Arc<AtomicBool>,
}

impl RaftNetworkFactory<DstOpenRaftConfig> for SimNetFactory {
    type Network = SimNetConn;

    async fn new_client(&mut self, target: NodeId, _node: &BasicNode) -> Self::Network {
        SimNetConn {
            from: self.from,
            to: target,
            router: self.router.clone(),
            killed: Arc::clone(&self.killed),
        }
    }
}

impl RaftNetwork<DstOpenRaftConfig> for SimNetConn {
    fn backoff(&self) -> openraft::network::Backoff {
        openraft::network::Backoff::new(std::iter::repeat(Duration::from_millis(20)))
    }

    async fn append_entries(
        &mut self,
        rpc: AppendEntriesRequest<DstOpenRaftConfig>,
        option: RPCOption,
    ) -> Result<AppendEntriesResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        if self.killed.load(Ordering::Acquire) {
            return Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                "sender node crashed",
            ))));
        }
        let (tx, rx) = DstAsyncRuntime::oneshot();
        let req_id = {
            let mut g = self
                .router
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = g.next_req_id;
            g.next_req_id += 1;
            g.append_waiters.insert(id, tx);
            id
        };
        self.router.net.send(
            (self.from - 1) as usize,
            (self.to - 1) as usize,
            SimNetPacket::AppendReq { req_id, rpc },
        );
        match DstAsyncRuntime::timeout(option.hard_ttl(), rx).await {
            Ok(Ok(Ok(resp))) => Ok(resp),
            Ok(Ok(Err(err))) => Err(RPCError::RemoteError(RemoteError::new(self.to, err))),
            Ok(Err(_)) | Err(_) => {
                self.router
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .append_waiters
                    .remove(&req_id);
                Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                    "sim append timeout",
                ))))
            }
        }
    }

    async fn install_snapshot(
        &mut self,
        _rpc: InstallSnapshotRequest<DstOpenRaftConfig>,
        _option: RPCOption,
    ) -> Result<
        InstallSnapshotResponse<NodeId>,
        RPCError<NodeId, BasicNode, RaftError<NodeId, InstallSnapshotError>>,
    > {
        Err(RPCError::Network(NetworkError::new(&io::Error::other(
            "snapshot not triggered in spike dst",
        ))))
    }

    async fn vote(
        &mut self,
        rpc: VoteRequest<NodeId>,
        option: RPCOption,
    ) -> Result<VoteResponse<NodeId>, RPCError<NodeId, BasicNode, RaftError<NodeId>>> {
        if self.killed.load(Ordering::Acquire) {
            return Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                "sender node crashed",
            ))));
        }
        let (tx, rx) = DstAsyncRuntime::oneshot();
        let req_id = {
            let mut g = self
                .router
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let id = g.next_req_id;
            g.next_req_id += 1;
            g.vote_waiters.insert(id, tx);
            id
        };
        self.router.net.send(
            (self.from - 1) as usize,
            (self.to - 1) as usize,
            SimNetPacket::VoteReq { req_id, rpc },
        );
        match DstAsyncRuntime::timeout(option.hard_ttl(), rx).await {
            Ok(Ok(Ok(resp))) => Ok(resp),
            Ok(Ok(Err(err))) => Err(RPCError::RemoteError(RemoteError::new(self.to, err))),
            Ok(Err(_)) | Err(_) => {
                self.router
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .vote_waiters
                    .remove(&req_id);
                Err(RPCError::Unreachable(Unreachable::new(&io::Error::other(
                    "sim vote timeout",
                ))))
            }
        }
    }
}

/// Persistent safety monitor checked on every simulation millisecond.
#[derive(Default)]
struct OpenRaftInvariantTracker {
    /// Persistent across the entire simulation (NEVER cleared): at most one leader per term.
    leaders_by_term: BTreeMap<u64, NodeId>,
    /// Last recorded applied index per node (for transcript recording).
    last_seen_applied: BTreeMap<NodeId, u64>,
    /// Deterministic event transcript `(sim_ns, tag, node_id, term, index)`.
    transcript: Vec<(u64, &'static str, NodeId, u64, u64)>,
}

impl OpenRaftInvariantTracker {
    fn check(
        &mut self,
        sim_ns: u64,
        rafts: &BTreeMap<NodeId, DstRaft>,
        sms: &BTreeMap<NodeId, SimSm>,
    ) {
        // 1. Persistent Election Safety: at most one leader per term across the entire run.
        for (&id, r) in rafts {
            let m = r.metrics().borrow().clone();
            if m.current_leader == Some(id) && m.current_term > 0 {
                if let Some(&prev) = self.leaders_by_term.get(&m.current_term) {
                    dst_always!(
                        prev == id,
                        "openraft single leader per term (persistent)",
                        "two leaders in term {}: {prev} and {id}",
                        m.current_term
                    );
                } else {
                    self.leaders_by_term.insert(m.current_term, id);
                    self.transcript.push((
                        sim_ns,
                        "elect",
                        id,
                        m.current_term,
                        m.last_applied.map_or(0, |l| l.index),
                    ));
                }
            }
        }

        // 2. Record apply progress & check state-machine agreement across all live nodes.
        let mut snapshots: Vec<(NodeId, AppliedLog)> = Vec::with_capacity(sms.len());
        for (&id, sm) in sms {
            let g = sm
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let applied_idx = g.last_applied.map_or(0, |l| l.index);
            let prev_idx = self.last_seen_applied.get(&id).copied().unwrap_or(0);
            if applied_idx > prev_idx {
                let term = rafts
                    .get(&id)
                    .map_or(0, |r| r.metrics().borrow().current_term);
                self.last_seen_applied.insert(id, applied_idx);
                self.transcript
                    .push((sim_ns, "apply", id, term, applied_idx));
            }
            snapshots.push((id, g.applied_log.clone()));
        }

        for i in 0..snapshots.len() {
            for j in (i + 1)..snapshots.len() {
                let (id_a, log_a) = &snapshots[i];
                let (id_b, log_b) = &snapshots[j];
                for (&idx, entry_a) in log_a {
                    if let Some(entry_b) = log_b.get(&idx) {
                        dst_always!(
                            entry_a == entry_b,
                            "openraft state machine agreement across live nodes",
                            "divergence at idx={idx} between nodes {id_a} and {id_b}"
                        );
                    }
                }
            }
        }
    }

    fn transcript_hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |h: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h ^= u64::from(b);
                *h = h.wrapping_mul(0x0000_0100_0000_01b3);
            }
        };
        for &(ns, tag, node_id, term, idx) in &self.transcript {
            mix(&mut h, &ns.to_le_bytes());
            mix(&mut h, tag.as_bytes());
            mix(&mut h, &[0xff]);
            mix(&mut h, &node_id.to_le_bytes());
            mix(&mut h, &term.to_le_bytes());
            mix(&mut h, &idx.to_le_bytes());
        }
        h
    }
}

fn step_openraft_sim(
    clock: &SimClock,
    router: &SimRpcRouter,
    rafts: &BTreeMap<NodeId, DstRaft>,
    sms: &BTreeMap<NodeId, SimSm>,
    invariants: &mut OpenRaftInvariantTracker,
    ms: u64,
) {
    for _ in 0..ms {
        clock.advance_ticks(1); // 1 tick == 1 ms (`TICK_NS == 1_000_000`)
        router.net.tick();
        router.dispatch_delivered();
        poll_rt_tasks(4);
        invariants.check(clock.now_monotonic_ns(), rafts, sms);
    }
}

fn drive_future_under_sim<T: Send + 'static>(
    fut: impl Future<Output = T> + Send + 'static,
    clock: &SimClock,
    router: &SimRpcRouter,
    rafts: &BTreeMap<NodeId, DstRaft>,
    sms: &BTreeMap<NodeId, SimSm>,
    invariants: &mut OpenRaftInvariantTracker,
    max_ms: u64,
) -> Option<T> {
    let handle = DstAsyncRuntime::spawn(fut);
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    let mut pinned = Box::pin(handle);
    for _ in 0..max_ms {
        step_openraft_sim(clock, router, rafts, sms, invariants, 1);
        if let Poll::Ready(Ok(val)) = pinned.as_mut().poll(&mut cx) {
            return Some(val);
        }
    }
    None
}

fn build_openraft_cfg() -> Arc<Config> {
    Arc::new(
        Config {
            cluster_name: "dst-openraft".to_owned(),
            heartbeat_interval: 20,
            election_timeout_min: 80,
            election_timeout_max: 140,
            ..Config::default()
        }
        .validate()
        .expect("valid openraft dst config"),
    )
}

#[test]
#[should_panic(expected = "DstThreadRng::next_u64 called without installed DST_RT")]
fn dst_thread_rng_panics_when_runtime_uninstalled() {
    use rand::RngCore;
    let mut rng = DstThreadRng;
    let _ = rng.next_u64();
}

#[test]
#[allow(clippy::too_many_lines)]
fn dst_openraft_deterministic_clock_partition_stall_and_crash_recovery() {
    Sweep::new("dst_openraft_deterministic_clock_partition_stall_and_crash_recovery")
        .expect_sometimes(&[
            "openraft elected leader purely under SimClock",
            "openraft committed during 200ms follower disk stall",
            "openraft elected new leader after isolating old leader",
            "openraft recovered crashed node from SimWalDevice and converged",
        ])
        .run(|ctx| {
            let clock = SimClock::new(0, 1_700_000_000_000_000_000);
            let _guard = RtGuard::install(clock.clone(), ctx.fork_rng(1));
            let net_faults = FaultPlan::none().rate(Fault::PacketDrop, 1, 50);
            let net = SimNetwork::new(3, 1, 3, ctx.fork_rng(2), ctx.trace.clone(), net_faults);
            let router = SimRpcRouter::new(net);
            let mut invariants = OpenRaftInvariantTracker::default();

            let mut rafts = BTreeMap::new();
            let mut logs = BTreeMap::new();
            let mut sms = BTreeMap::new();
            let mut members = BTreeMap::new();

            for &id in &NODE_IDS {
                let killed = Arc::new(AtomicBool::new(false));
                let wal = SimWalDevice::new(
                    WalConfig {
                        segment_size: 256 * 1024,
                        ..WalConfig::default()
                    },
                    ctx.fork_rng(10 + id),
                    ctx.trace.clone(),
                    FaultPlan::none(),
                );
                let log_store = SimLogStore::new(wal, Arc::clone(&killed));
                let sm = SimSm::default();
                let nf = SimNetFactory {
                    from: id,
                    router: router.clone(),
                    killed: Arc::clone(&killed),
                };
                let cfg = build_openraft_cfg();
                let ls_clone = log_store.clone();
                let sm_clone = sm.clone();
                let raft = drive_future_under_sim(
                    async move { Raft::new(id, cfg, nf, ls_clone, sm_clone).await },
                    &clock,
                    &router,
                    &rafts,
                    &sms,
                    &mut invariants,
                    50,
                )
                .ok_or_else(|| format!("openraft Raft::new({id}) timed out"))?
                .map_err(|e| format!("Raft::new({id}): {e}"))?;

                router.register(id, raft.clone(), killed);
                members.insert(
                    id,
                    BasicNode {
                        addr: format!("sim-{id}"),
                    },
                );
                rafts.insert(id, raft);
                logs.insert(id, log_store);
                sms.insert(id, sm);
            }

            let n1 = rafts.get(&1).unwrap().clone();
            let init_res = drive_future_under_sim(
                async move { n1.initialize(members).await },
                &clock,
                &router,
                &rafts,
                &sms,
                &mut invariants,
                200,
            )
            .ok_or_else(|| "openraft initialize timed out".to_owned())?;
            init_res.map_err(|e| format!("openraft initialize: {e}"))?;

            // 1. Elect initial leader purely via SimClock ticks (ZERO wall-clock sleep).
            let mut leader = None;
            for _ in 0..400 {
                step_openraft_sim(&clock, &router, &rafts, &sms, &mut invariants, 1);
                for (&id, r) in &rafts {
                    let m = r.metrics().borrow().clone();
                    if m.current_leader == Some(id) {
                        leader = Some((id, m.current_term));
                        break;
                    }
                }
                if leader.is_some() {
                    break;
                }
            }
            dst_sometimes!(
                leader.is_some() && !invariants.leaders_by_term.is_empty(),
                "openraft elected leader purely under SimClock"
            );
            let (leader_id, term1) = leader
                .ok_or_else(|| "openraft failed to elect leader under SimClock".to_owned())?;

            // 2. Inject a 200 ms simulated WAL stall on a follower and verify quorum commits fast.
            let stalled_id = NODE_IDS.into_iter().find(|&id| id != leader_id).unwrap();
            logs.get(&stalled_id).unwrap().set_stall_ms(200);
            let t0 = clock.now_monotonic_ns();
            let leader_raft = rafts.get(&leader_id).unwrap().clone();
            let write_res = drive_future_under_sim(
                async move {
                    leader_raft
                        .client_write(SimCmd {
                            key: "k-stall".to_owned(),
                            val: "v-stall".to_owned(),
                        })
                        .await
                },
                &clock,
                &router,
                &rafts,
                &sms,
                &mut invariants,
                400,
            )
            .ok_or_else(|| "openraft write timed out during follower stall".to_owned())?;
            write_res.map_err(|e| format!("openraft write during stall: {e}"))?;
            let stall_elapsed_ms = (clock.now_monotonic_ns() - t0) / 1_000_000;
            dst_always!(
                stall_elapsed_ms < 100,
                "openraft quorum commits without waiting for 200ms stalled follower",
                "took {stall_elapsed_ms} ms"
            );
            dst_sometimes!(
                stall_elapsed_ms < 100,
                "openraft committed during 200ms follower disk stall"
            );

            // Heal follower disk stall and wait just until follower catches up (max 400 ms).
            logs.get(&stalled_id).unwrap().set_stall_ms(0);
            for _ in 0..400 {
                step_openraft_sim(&clock, &router, &rafts, &sms, &mut invariants, 1);
                let caught_up = sms
                    .get(&stalled_id)
                    .unwrap()
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .kv
                    .contains_key("k-stall");
                if caught_up {
                    break;
                }
            }

            // 3. Isolate old leader -> majority elects new leader & commits.
            router.net.isolate((leader_id - 1) as usize);
            let mut new_leader = None;
            for _ in 0..500 {
                step_openraft_sim(&clock, &router, &rafts, &sms, &mut invariants, 1);
                for (&id, r) in &rafts {
                    if id == leader_id {
                        continue;
                    }
                    let m = r.metrics().borrow().clone();
                    if m.current_leader == Some(id) && m.current_term > term1 {
                        new_leader = Some(id);
                        break;
                    }
                }
                if new_leader.is_some() {
                    break;
                }
            }
            dst_sometimes!(
                new_leader.is_some(),
                "openraft elected new leader after isolating old leader"
            );
            let new_leader_id =
                new_leader.ok_or_else(|| "openraft failed failover after isolate".to_owned())?;

            let new_leader_raft = rafts.get(&new_leader_id).unwrap().clone();
            let write2 = drive_future_under_sim(
                async move {
                    new_leader_raft
                        .client_write(SimCmd {
                            key: "k-post".to_owned(),
                            val: "v-post".to_owned(),
                        })
                        .await
                },
                &clock,
                &router,
                &rafts,
                &sms,
                &mut invariants,
                800,
            )
            .ok_or_else(|| "openraft post-partition write timed out".to_owned())?;
            write2.map_err(|e| format!("openraft post-partition write: {e}"))?;

            // 4. Heal partition and perform a TRUE ABRUPT CRASH (NO `shutdown()` before crashing
            //    storage!), recover from SimWalDevice, restart, and verify convergence.
            router.net.heal_all();
            router.unregister(leader_id);
            rafts.remove(&leader_id);
            sms.remove(&leader_id);
            let new_killed = Arc::new(AtomicBool::new(false));
            let (recovered_log, recovered_count) = logs
                .get(&leader_id)
                .unwrap()
                .abrupt_crash_and_recover(Arc::clone(&new_killed));
            dst_always!(
                recovered_count > 0,
                "openraft SimWalDevice recovered persisted entries after abrupt crash"
            );
            let new_sm = SimSm::default();
            let nf = SimNetFactory {
                from: leader_id,
                router: router.clone(),
                killed: Arc::clone(&new_killed),
            };
            let cfg = build_openraft_cfg();
            let ls_c = recovered_log.clone();
            let sm_c = new_sm.clone();
            let restarted = drive_future_under_sim(
                async move { Raft::new(leader_id, cfg, nf, ls_c, sm_c).await },
                &clock,
                &router,
                &rafts,
                &sms,
                &mut invariants,
                50,
            )
            .ok_or_else(|| "openraft restart timed out".to_owned())?
            .map_err(|e| format!("openraft restart: {e}"))?;
            router.register(leader_id, restarted.clone(), new_killed);
            rafts.insert(leader_id, restarted);
            logs.insert(leader_id, recovered_log);
            sms.insert(leader_id, new_sm);

            for _ in 0..800 {
                step_openraft_sim(&clock, &router, &rafts, &sms, &mut invariants, 1);
                let all_done = sms.values().all(|sm| {
                    let g = sm
                        .inner
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    g.kv.get("k-stall").map(String::as_str) == Some("v-stall")
                        && g.kv.get("k-post").map(String::as_str) == Some("v-post")
                });
                if all_done {
                    break;
                }
            }

            let converged = sms.values().all(|sm| {
                let g = sm
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                g.kv.get("k-stall").map(String::as_str) == Some("v-stall")
                    && g.kv.get("k-post").map(String::as_str) == Some("v-post")
            });
            dst_always!(
                converged,
                "openraft all 3 nodes converge with zero lost acknowledged writes"
            );
            dst_sometimes!(
                converged,
                "openraft recovered crashed node from SimWalDevice and converged"
            );

            for r in rafts.values() {
                let r_c = r.clone();
                let _ = drive_future_under_sim(
                    async move { r_c.shutdown().await },
                    &clock,
                    &router,
                    &rafts,
                    &sms,
                    &mut invariants,
                    20,
                );
            }
            Ok(())
        });
}

#[test]
#[allow(clippy::too_many_lines)]
fn dst_openraft_seed_determinism_is_bit_for_bit_identical() {
    let run_once = |seed: u64| {
        let clock = SimClock::new(0, 1_700_000_000_000_000_000);
        let _guard = RtGuard::install(clock.clone(), DstRng::new(seed));
        let net = SimNetwork::new(
            3,
            1,
            3,
            DstRng::new(seed ^ 0x5555),
            Trace::new(),
            FaultPlan::none(),
        );
        let router = SimRpcRouter::new(net);
        let mut invariants = OpenRaftInvariantTracker::default();
        let mut rafts = BTreeMap::new();
        let mut sms = BTreeMap::new();
        let mut members = BTreeMap::new();
        for &id in &NODE_IDS {
            let killed = Arc::new(AtomicBool::new(false));
            let wal = SimWalDevice::new(
                WalConfig::default(),
                DstRng::new(seed ^ (id * 97)),
                Trace::new(),
                FaultPlan::none(),
            );
            let ls = SimLogStore::new(wal, Arc::clone(&killed));
            let sm = SimSm::default();
            let nf = SimNetFactory {
                from: id,
                router: router.clone(),
                killed: Arc::clone(&killed),
            };
            let cfg = build_openraft_cfg();
            let sm_c = sm.clone();
            let raft = drive_future_under_sim(
                async move { Raft::new(id, cfg, nf, ls, sm_c).await },
                &clock,
                &router,
                &rafts,
                &sms,
                &mut invariants,
                50,
            )
            .expect("Raft::new")
            .expect("Raft::new ok");
            router.register(id, raft.clone(), killed);
            members.insert(
                id,
                BasicNode {
                    addr: format!("sim-{id}"),
                },
            );
            rafts.insert(id, raft);
            sms.insert(id, sm);
        }
        let n1 = rafts.get(&1).unwrap().clone();
        drive_future_under_sim(
            async move { n1.initialize(members).await },
            &clock,
            &router,
            &rafts,
            &sms,
            &mut invariants,
            100,
        )
        .expect("init")
        .expect("init ok");

        let mut elected = None;
        for _ in 0..300 {
            step_openraft_sim(&clock, &router, &rafts, &sms, &mut invariants, 1);
            for (&id, r) in &rafts {
                let m = r.metrics().borrow().clone();
                if m.current_leader == Some(id) {
                    elected = Some((id, m.current_term, clock.now_monotonic_ns()));
                    break;
                }
            }
            if elected.is_some() {
                break;
            }
        }
        let (leader_id, term, elected_ns) = elected.expect("elected");
        let lr = rafts.get(&leader_id).unwrap().clone();
        let resp = drive_future_under_sim(
            async move {
                lr.client_write(SimCmd {
                    key: "det".to_owned(),
                    val: "ok".to_owned(),
                })
                .await
            },
            &clock,
            &router,
            &rafts,
            &sms,
            &mut invariants,
            100,
        )
        .expect("write")
        .expect("write ok");
        let commit_ns = clock.now_monotonic_ns();
        for r in rafts.values() {
            let rc = r.clone();
            let _ = drive_future_under_sim(
                async move { rc.shutdown().await },
                &clock,
                &router,
                &rafts,
                &sms,
                &mut invariants,
                20,
            );
        }
        let transcript_hash = invariants.transcript_hash();
        assert!(
            !invariants.transcript.is_empty(),
            "openraft transcript must record simulation events"
        );
        (
            leader_id,
            term,
            elected_ns,
            resp.data.index,
            commit_ns,
            transcript_hash,
            invariants.transcript,
        )
    };

    let first = run_once(77);
    let second = run_once(77);
    assert_eq!(
        first.5, second.5,
        "same seed must produce identical full event-transcript hash"
    );
    assert_eq!(first, second);
}
