//! Bidirectional streaming etcd v3 `Watch` implementation over any [`KvStore`].
//!
//! Supports multiple concurrent `watch_id`s per stream, `CreateRequest`,
//! `CancelRequest`, stream-wide `ProgressRequest` (`watch_id = -1`), `prev_kv`,
//! `NOPUT`/`NODELETE` filters, periodic `progress_notify`, future
//! `start_revision`, historical catch-up including `start_revision == compact_rev`,
//! bounded byte-budgeted outbound backpressure, and immediate half-open cleanup.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;
use prost::Message;
use rk_store_api::{KvStore, Revision, StoreError, WatchCursor, WatchEvent};

use crate::revision::{ETCD_INITIAL_REVISION, EtcdRevisions};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tonic::{Status, Streaming};

use crate::backend::{EtcdBackend, WatcherPin};
use crate::error;
use crate::proto::etcdserverpb::{
    WatchCreateRequest, WatchRequest, WatchResponse, watch_create_request::FilterType,
    watch_request::RequestUnion,
};
use crate::proto::mvccpb::{self, KeyValue, event::EventType};
use crate::range::KeyRange;

/// Bounded outbound message count per gRPC Watch stream.
const OUTBOUND_CHANNEL_CAPACITY: usize = 256;
/// Bounded outbound in-flight byte budget per gRPC Watch stream (16 MiB).
const MAX_STREAM_OUTBOUND_BYTES: usize = 16 * 1024 * 1024;
/// Soft cap on a single `WatchResponse` payload before flushing a chunk (2 MiB).
const MAX_WATCH_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum events pulled from `WatchCursor` per chunk.
const EVENT_BATCH_SIZE: usize = 64;
/// Maximum chunks drained per periodic progress tick before yielding back to `select!`.
const MAX_PERIODIC_FLUSH_CHUNKS: usize = 16;
/// Maximum concurrently active watchers on ONE gRPC Watch stream: each owns a store
/// cursor and a task, so an unbounded stream could pin unbounded memory. A create
/// beyond it is rejected (`created = true, canceled = true`).
pub const MAX_WATCHERS_PER_STREAM: usize = 10_000;
/// `cancel_reason` of a create rejected by [`MAX_WATCHERS_PER_STREAM`].
pub const MSG_TOO_MANY_WATCHERS: &str = "etcdserver: too many watchers on this stream";
/// Upper bound on delivering the `WithRequireLeader` "no leader" error to a client
/// whose response stream is backpressured: the stream ends regardless afterwards.
const NO_LEADER_SEND_DEADLINE: Duration = Duration::from_millis(500);
/// Upper bound on waiting, during a stream-wide `ProgressRequest`, for the store's
/// fan-out watermark ([`KvStore::watch_progress_revision`]) to reach a broadcast
/// target raised to an already-emitted revision. Past it the broadcast is withheld.
const FANOUT_WATERMARK_WAIT: Duration = Duration::from_secs(1);

type OutboundMsg = (Result<WatchResponse, Status>, OwnedSemaphorePermit);

/// Outbound [`Stream`] for `/etcdserverpb.Watch/Watch` that automatically
/// releases byte-budget permits as responses are yielded to gRPC transport.
#[derive(Debug)]
pub struct WatchResponseStream {
    rx: mpsc::Receiver<OutboundMsg>,
}

impl Stream for WatchResponseStream {
    type Item = Result<WatchResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some((item, _permit))) => Poll::Ready(Some(item)),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Phase 1 of a stream-wide `ProgressRequest`: flush to `barrier_rev`, report, pause.
struct ProgressBarrier {
    barrier_rev: u64,
    done_tx: oneshot::Sender<BarrierAck>,
}

/// A watcher's phase-1 reply. It stays paused (puts nothing on the stream) while the
/// handler holds `hold`.
struct BarrierAck {
    /// Delivered everything `<= barrier_rev` and starts at or below `barrier_rev + 1`
    /// (`false` for a watch resumed at `R + 1` on a member still below `R`, where any
    /// broadcast at `barrier_rev` would regress that substream's bookmark).
    synced: bool,
    /// Highest revision already put on the stream (events are read as soon as they
    /// are fanned out, so this may exceed `barrier_rev`).
    emitted: u64,
    hold: Option<oneshot::Sender<BarrierHold>>,
}

/// Phase 2: flush every event `<= target` (`target >=` every watcher's `emitted` and
/// `<=` the store's fan-out watermark, so each cursor already holds all of them) and
/// NOTHING above it (the first later event stays in the watcher's 1-slot `peeked`
/// buffer), report on `flushed_tx`, and stay paused until `release_rx` resolves, i.e.
/// until the single `watch_id = -1` broadcast at `target` is queued behind every
/// watcher's events: no event `> target` can ever precede the bookmark at `target`.
struct BarrierHold {
    target: u64,
    flushed_tx: oneshot::Sender<bool>,
    release_rx: oneshot::Receiver<()>,
}

struct ActiveWatcher {
    cancel_tx: Option<oneshot::Sender<()>>,
    progress_tx: mpsc::Sender<ProgressBarrier>,
    handle: JoinHandle<()>,
}

#[derive(Clone)]
struct OutboundSink {
    tx: mpsc::Sender<OutboundMsg>,
    budget: Arc<Semaphore>,
}

impl OutboundSink {
    fn new(tx: mpsc::Sender<OutboundMsg>) -> Self {
        Self {
            tx,
            budget: Arc::new(Semaphore::new(MAX_STREAM_OUTBOUND_BYTES)),
        }
    }

    async fn closed(&self) {
        self.tx.closed().await;
    }

    /// Send a `WatchResponse` respecting both channel capacity and the byte budget.
    /// Returns `false` if the client closed the response stream.
    async fn send(&self, resp: WatchResponse) -> bool {
        let charge = u32::try_from(resp.encoded_len().clamp(1, MAX_STREAM_OUTBOUND_BYTES))
            .unwrap_or(u32::MAX);
        let permit = tokio::select! {
            biased;
            _ = self.tx.closed() => return false,
            res = self.budget.clone().acquire_many_owned(charge) => match res {
                Ok(p) => p,
                Err(_) => return false,
            }
        };
        tokio::select! {
            biased;
            _ = self.tx.closed() => false,
            res = self.tx.send((Ok(resp), permit)) => res.is_ok(),
        }
    }

    /// Send a `WatchResponse`, returning `SendOutcome::Canceled` if `cancel_rx`
    /// fires while backpressured, or `SendOutcome::Closed` if the response stream
    /// dropped.
    async fn send_cancellable(
        &self,
        resp: WatchResponse,
        cancel_rx: &mut oneshot::Receiver<()>,
    ) -> SendOutcome {
        let charge = u32::try_from(resp.encoded_len().clamp(1, MAX_STREAM_OUTBOUND_BYTES))
            .unwrap_or(u32::MAX);
        let permit = tokio::select! {
            biased;
            _ = self.tx.closed() => return SendOutcome::Closed,
            _ = &mut *cancel_rx => return SendOutcome::Canceled,
            res = self.budget.clone().acquire_many_owned(charge) => match res {
                Ok(p) => p,
                Err(_) => return SendOutcome::Closed,
            }
        };
        tokio::select! {
            biased;
            _ = self.tx.closed() => SendOutcome::Closed,
            _ = &mut *cancel_rx => SendOutcome::Canceled,
            res = self.tx.send((Ok(resp), permit)) => {
                if res.is_ok() { SendOutcome::Sent } else { SendOutcome::Closed }
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum SendOutcome {
    Sent,
    Canceled,
    Closed,
}

/// Drive a single bidirectional `/etcdserverpb.Watch/Watch` stream.
pub fn spawn_watch_stream<S: KvStore>(
    backend: Arc<EtcdBackend<S>>,
    inbound: Streaming<WatchRequest>,
) -> WatchResponseStream {
    spawn_watch_stream_with_opts(backend, inbound, false)
}

/// Drive a single bidirectional `/etcdserverpb.Watch/Watch` stream with optional
/// `WithRequireLeader` enforcement (cancels the stream with `Unavailable` when
/// the HA replica loses leader visibility).
pub fn spawn_watch_stream_with_opts<S: KvStore>(
    backend: Arc<EtcdBackend<S>>,
    mut inbound: Streaming<WatchRequest>,
    require_leader: bool,
) -> WatchResponseStream {
    let (out_tx, out_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
    let err_tx = out_tx.clone();
    let sink = OutboundSink::new(out_tx);

    let shutdown = backend.shutdown_requested();
    tokio::spawn(async move {
        if require_leader && !backend.has_leader() {
            send_no_leader(&sink, &err_tx).await;
            return;
        }
        let mut watchers: BTreeMap<i64, ActiveWatcher> = BTreeMap::new();
        let mut next_auto_id: i64 = 0;
        // PERF-ALLOW(fast-polling-timer): leader-liveness check for WithRequireLeader watch streams
        let mut leader_check = tokio::time::interval(Duration::from_millis(100));
        leader_check.tick().await;
        let mut lost_leader = false;
        tokio::pin!(shutdown);

        loop {
            let next_req = tokio::select! {
                biased;
                _ = sink.closed() => break,
                // Server shutdown: end the response stream so the connection drains.
                () = &mut shutdown => break,
                _ = leader_check.tick(), if require_leader => {
                    if !backend.has_leader() {
                        lost_leader = true;
                        break;
                    }
                    continue;
                }
                msg = inbound.message() => match msg {
                    Ok(Some(req)) => req,
                    _ => break,
                }
            };

            let keep_going = match next_req.request_union {
                Some(RequestUnion::CreateRequest(creq)) => {
                    handle_create(&backend, &sink, &mut watchers, &mut next_auto_id, creq).await
                }
                Some(RequestUnion::CancelRequest(cancel)) => {
                    if let Some(mut active) = watchers.remove(&cancel.watch_id) {
                        if let Some(tx) = active.cancel_tx.take() {
                            // Watcher task may already have exited.
                            #[allow(clippy::let_underscore_must_use)]
                            let _ = tx.send(());
                        }
                        let mut handle = active.handle;
                        tokio::select! {
                            biased;
                            _ = sink.closed() => {
                                handle.abort();
                                // Cancelled task exits with JoinError::is_cancelled.
                                drop(handle.await);
                                false
                            }
                            _ = &mut handle => true,
                        }
                    } else {
                        true
                    }
                }
                Some(RequestUnion::ProgressRequest(_)) => {
                    // A backpressured client must never block `WithRequireLeader`
                    // cleanup (or shutdown) behind the progress barrier.
                    let progress = handle_stream_progress(&backend, &sink, &mut watchers);
                    tokio::pin!(progress);
                    loop {
                        tokio::select! {
                            biased;
                            () = &mut shutdown => break false,
                            _ = leader_check.tick(), if require_leader => {
                                if !backend.has_leader() {
                                    lost_leader = true;
                                    break false;
                                }
                            }
                            keep = &mut progress => break keep,
                        }
                    }
                }
                None => true,
            };
            if !keep_going {
                break;
            }
        }

        // Client disconnected, dropped the response half, or the server is shutting
        // down: abort and await all child watcher tasks promptly so zero
        // `KvStore::Watch` cursors leak (and every sender of the response stream drops).
        for (_, active) in watchers {
            active.handle.abort();
            // Aborted watcher task exits with JoinError::is_cancelled.
            drop(active.handle.await);
        }
        // `WithRequireLeader`: every watcher is already aborted (no further events);
        // the error is delivered without waiting on a backpressured client forever.
        if lost_leader {
            send_no_leader(&sink, &err_tx).await;
        }
    });

    WatchResponseStream { rx: out_rx }
}

/// Best-effort `Unavailable("etcdserver: no leader")` stream error, bounded by
/// [`NO_LEADER_SEND_DEADLINE`] (or the client closing the stream).
async fn send_no_leader(sink: &OutboundSink, err_tx: &mpsc::Sender<OutboundMsg>) {
    let deliver = async {
        let Ok(permit) = sink.budget.clone().acquire_owned().await else {
            return;
        };
        drop(
            err_tx
                .send((Err(Status::unavailable("etcdserver: no leader")), permit))
                .await,
        );
    };
    tokio::select! {
        biased;
        _ = sink.closed() => {}
        _ = tokio::time::timeout(NO_LEADER_SEND_DEADLINE, deliver) => {}
    }
}

/// Handle stream-wide `ProgressRequest`: flush all active watchers through a
/// read-barrier revision and emit ONE stream-wide response with `watch_id = -1`
/// (matching stock etcd v3.7.3).
async fn handle_stream_progress<S: KvStore>(
    backend: &Arc<EtcdBackend<S>>,
    sink: &OutboundSink,
    watchers: &mut BTreeMap<i64, ActiveWatcher>,
) -> bool {
    watchers.retain(|_, w| !w.handle.is_finished());

    let barrier_rev = backend.read_barrier_revision().await;
    let mut waiters = Vec::with_capacity(watchers.len());

    for active in watchers.values() {
        let (done_tx, done_rx) = oneshot::channel();
        let req = ProgressBarrier {
            barrier_rev,
            done_tx,
        };
        let sent = tokio::select! {
            biased;
            _ = sink.closed() => return false,
            res = active.progress_tx.send(req) => res.is_ok(),
        };
        if sent {
            waiters.push(done_rx);
        }
    }

    // Phase 1: every watcher flushed to `barrier_rev` and is paused.
    let mut all_synced = true;
    let mut target = barrier_rev;
    let mut holds = Vec::with_capacity(waiters.len());
    for done_rx in waiters {
        tokio::select! {
            biased;
            _ = sink.closed() => return false,
            ack = done_rx => if let Ok(ack) = ack {
                all_synced &= ack.synced;
                target = target.max(ack.emitted);
                holds.extend(ack.hold);
            },
        }
    }
    // Like etcd's `progressIfSync`, the broadcast is withheld while any watcher is not
    // synced (dropping `holds` resumes them).
    if !all_synced {
        return true;
    }

    // Phase 2: a watcher may already have sent revisions above `barrier_rev` (it
    // reads events as soon as they reach its cursor); all of them flush to the
    // highest such revision while staying paused, so the broadcast can neither
    // precede a substream's events nor regress below them. The store's fan-out of
    // that revision may still be in flight to OTHER cursors, so first wait until the
    // watermark covers it: only then does every matching cursor already hold it.
    if target > barrier_rev {
        match await_fanout_watermark(backend, sink, target).await {
            Watermark::Reached => {}
            // Withheld (dropping `holds` resumes the watchers).
            Watermark::TimedOut => return true,
            Watermark::Closed => return false,
        }
    }
    let mut flushed = Vec::with_capacity(holds.len());
    let mut releases = Vec::with_capacity(holds.len());
    for hold in holds {
        let (flushed_tx, flushed_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let cmd = BarrierHold {
            target,
            flushed_tx,
            release_rx,
        };
        if hold.send(cmd).is_ok() {
            flushed.push(flushed_rx);
            releases.push(release_tx);
        }
    }
    for flushed_rx in flushed {
        tokio::select! {
            biased;
            _ = sink.closed() => return false,
            ok = flushed_rx => all_synced &= ok.unwrap_or(true),
        }
    }
    if !all_synced {
        return true;
    }

    let sent = sink
        .send(WatchResponse {
            header: Some(backend.header(target)),
            watch_id: -1,
            created: false,
            canceled: false,
            compact_revision: 0,
            cancel_reason: String::new(),
            fragment: false,
            events: Vec::new(),
        })
        .await;
    drop(releases);
    sent
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Watermark {
    Reached,
    TimedOut,
    Closed,
}

/// Wait (bounded by [`FANOUT_WATERMARK_WAIT`]) until the store's watch fan-out
/// watermark reaches `target`, i.e. every registered cursor holds every event
/// `<= target`. A watcher only reports `emitted = target` after its own cursor
/// received `target`, so the wait covers just the instant the fan-out is in flight.
async fn await_fanout_watermark<S: KvStore>(
    backend: &Arc<EtcdBackend<S>>,
    sink: &OutboundSink,
    target: u64,
) -> Watermark {
    let reached = async {
        loop {
            if backend.read_barrier_revision().await >= target {
                return;
            }
            // PERF-ALLOW(fast-polling-timer): bounded (FANOUT_WATERMARK_WAIT) wait for an in-flight watch fan-out to publish its watermark
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::select! {
        biased;
        _ = sink.closed() => Watermark::Closed,
        res = tokio::time::timeout(FANOUT_WATERMARK_WAIT, reached) => {
            if res.is_ok() { Watermark::Reached } else { Watermark::TimedOut }
        }
    }
}

async fn send_create_rejected<S: KvStore>(
    backend: &EtcdBackend<S>,
    sink: &OutboundSink,
    reason: &str,
) -> bool {
    sink.send(WatchResponse {
        header: Some(backend.current_header()),
        watch_id: -1,
        created: true,
        canceled: true,
        compact_revision: 0,
        cancel_reason: reason.to_owned(),
        fragment: false,
        events: Vec::new(),
    })
    .await
}

fn plan_watch_subscription(
    start_revision: i64,
    head: u64,
    floor: u64,
) -> Result<(Revision, u64), u64> {
    // Matching stock etcd v3.7.3 (`watcher_group.go:255`), `start_revision == floor`
    // is ALLOWED and replays events committed AT `floor` (only `< floor` is compacted).
    // Negative `start_revision` is rejected upfront by `handle_create` with `ErrCompacted`
    // (matching `server/etcdserver/api/v3rpc/watch.go:270`), and guarded here too.
    if start_revision < 0 {
        return Err(floor);
    }
    if start_revision == 0 {
        return Ok((Revision(head), head.saturating_add(1)));
    }
    let sr = start_revision.cast_unsigned();
    if sr < floor {
        Err(floor)
    } else if sr <= ETCD_INITIAL_REVISION {
        // Nothing commits at or below the empty-store revision: replay everything.
        Ok((Revision(ETCD_INITIAL_REVISION), sr))
    } else if sr > head.saturating_add(1) {
        // Future watch: subscribe at `head` and suppress events `< sr`.
        Ok((Revision(head), sr))
    } else {
        Ok((Revision(sr.saturating_sub(1)), sr))
    }
}

/// Picks the new watcher's ID: the next free auto ID for `requested == 0`, else
/// `requested` unless it is taken. Refuses beyond [`MAX_WATCHERS_PER_STREAM`].
fn allocate_watch_id(
    watchers: &BTreeMap<i64, ActiveWatcher>,
    next_auto_id: &mut i64,
    requested: i64,
) -> Result<i64, &'static str> {
    if watchers.len() >= MAX_WATCHERS_PER_STREAM {
        return Err(MSG_TOO_MANY_WATCHERS);
    }
    if requested != 0 {
        if watchers.contains_key(&requested) {
            return Err(error::MSG_DUPLICATE_WATCH_ID);
        }
        return Ok(requested);
    }
    let mut id = *next_auto_id;
    while watchers.contains_key(&id) {
        id += 1;
    }
    *next_auto_id = id + 1;
    Ok(id)
}

async fn handle_create<S: KvStore>(
    backend: &Arc<EtcdBackend<S>>,
    sink: &OutboundSink,
    watchers: &mut BTreeMap<i64, ActiveWatcher>,
    next_auto_id: &mut i64,
    creq: WatchCreateRequest,
) -> bool {
    // Reap terminated watchers (compaction/overflow) before the duplicate-ID check.
    watchers.retain(|_, w| !w.handle.is_finished());

    // Stock etcd normalizes empty watch key to `b"\0"`.
    let norm_key: &[u8] = if creq.key.is_empty() {
        b"\0"
    } else {
        &creq.key
    };

    // Matching stock etcd (`server/etcdserver/api/v3rpc/watch.go:270`), negative
    // `start_revision` is rejected immediately as compacted (`watch_id = -1`,
    // `created = true`, `canceled = true`, `cancel_reason = ErrCompacted`).
    if creq.start_revision < 0 {
        return send_create_rejected(backend, sink, error::MSG_COMPACTED).await;
    }

    let range = match KeyRange::classify(norm_key, &creq.range_end) {
        Ok(KeyRange::Empty) => {
            return send_create_rejected(backend, sink, error::MSG_EMPTY_WATCHER_RANGE).await;
        }
        Ok(r) => r,
        Err(_) => {
            return send_create_rejected(backend, sink, error::MSG_EMPTY_KEY).await;
        }
    };

    let watch_id = match allocate_watch_id(watchers, next_auto_id, creq.watch_id) {
        Ok(id) => id,
        Err(reason) => return send_create_rejected(backend, sink, reason).await,
    };

    let head = backend.read_barrier_revision().await;
    let floor = backend.effective_compact_rev();
    let subscribe_plan = plan_watch_subscription(creq.start_revision, head, floor);

    // Real etcd ALWAYS emits `created: true` before any compaction cancellation
    // so `clientv3` registers the watch substream and delivers the error.
    let created_resp = WatchResponse {
        header: Some(backend.header(head)),
        watch_id,
        created: true,
        canceled: false,
        compact_revision: 0,
        cancel_reason: String::new(),
        fragment: false,
        events: Vec::new(),
    };
    if !sink.send(created_resp).await {
        return false;
    }

    let (from_rev, min_event_rev) = match subscribe_plan {
        Ok(plan) => plan,
        Err(compact_rev) => {
            return send_compacted(backend, sink, watch_id, compact_rev).await;
        }
    };

    // Register the active watcher pin BEFORE `store.subscribe` so a concurrent
    // `Compact` cannot prune lease metadata required by this watcher's events.
    let watcher_pin = backend.register_watcher_pin(from_rev.get());

    let cursor = match backend.store().subscribe(range.scan_prefix(), from_rev) {
        Ok(c) => c,
        Err(StoreError::Compacted { compacted, .. }) => {
            drop(watcher_pin);
            let replayable = if compacted.get() > ETCD_INITIAL_REVISION {
                compacted.get().saturating_add(1)
            } else {
                ETCD_INITIAL_REVISION
            };
            let report_rev = replayable.max(backend.effective_compact_rev());
            return send_compacted(backend, sink, watch_id, report_rev).await;
        }
        Err(err) => {
            drop(watcher_pin);
            reset_stream(sink, &err).await;
            return false;
        }
    };

    let (cancel_tx, cancel_rx) = oneshot::channel();
    let (progress_tx, progress_rx) = mpsc::channel(16);
    let lease_pin = WatcherLeasePin::new(Arc::clone(backend), watcher_pin);
    let handle = tokio::spawn(run_watcher(
        WatcherCtx {
            backend: Arc::clone(backend),
            sink: sink.clone(),
            watch_id,
            range,
            min_event_rev,
            prev_kv: creq.prev_kv,
            no_put: creq.filters.contains(&(FilterType::Noput as i32)),
            no_delete: creq.filters.contains(&(FilterType::Nodelete as i32)),
        },
        WatcherState {
            cursor,
            batch: Vec::with_capacity(EVENT_BATCH_SIZE),
            peeked: None,
            last_notified_rev: from_rev.get().min(head),
            lease_pin,
        },
        creq.progress_notify,
        backend.config().watch_progress_interval,
        progress_rx,
        cancel_rx,
    ));

    watchers.insert(
        watch_id,
        ActiveWatcher {
            cancel_tx: Some(cancel_tx),
            progress_tx,
            handle,
        },
    );
    true
}

struct WatcherLeasePin<S: KvStore> {
    pin: Option<WatcherPin>,
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> WatcherLeasePin<S> {
    fn new(backend: Arc<EtcdBackend<S>>, pin: WatcherPin) -> Self {
        Self {
            pin: Some(pin),
            backend,
        }
    }

    fn advance(&mut self, rev: u64) {
        if let Some(pin) = &mut self.pin {
            pin.advance(rev);
        }
    }
}

impl<S: KvStore> Drop for WatcherLeasePin<S> {
    fn drop(&mut self) {
        self.pin.take();
        self.backend.prune_lease_history();
    }
}

struct WatcherState<S: KvStore> {
    cursor: <EtcdRevisions<S> as KvStore>::Watch,
    batch: Vec<WatchEvent>,
    peeked: Option<WatchEvent>,
    last_notified_rev: u64,
    lease_pin: WatcherLeasePin<S>,
}

struct WatcherCtx<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
    sink: OutboundSink,
    watch_id: i64,
    range: KeyRange,
    min_event_rev: u64,
    prev_kv: bool,
    no_put: bool,
    no_delete: bool,
}

async fn next_cursor_event<C: WatchCursor>(
    cursor: &mut C,
    peeked: &mut Option<WatchEvent>,
) -> Result<WatchEvent, StoreError> {
    if let Some(ev) = peeked.take() {
        return Ok(ev);
    }
    cursor.next_event().await
}

/// Drain immediately ready events into `batch` without ever splitting a single
/// revision across batches. Once `batch.len() >= EVENT_BATCH_SIZE`, stops at the
/// first event of a NEW revision, stashing it in `peeked`; it also stops (stashing
/// it likewise) at the first event above `limit` (every event already in `batch`
/// must be `<= limit`), so a barrier flush never emits a revision past its barrier.
///
/// If the cursor errors (e.g. compaction / overflow) while accumulating events
/// for `last_rev`, any incomplete trailing events belonging to `last_rev` are
/// discarded so callers only ever emit previously *completed* revisions before
/// sending the watch cancellation.
fn drain_complete_revisions<C: WatchCursor>(
    cursor: &mut C,
    batch: &mut Vec<WatchEvent>,
    peeked: &mut Option<WatchEvent>,
    limit: u64,
) -> Option<StoreError> {
    let mut last_rev = batch.last()?.rev();
    loop {
        match cursor.try_next() {
            Ok(Some(ev)) => {
                let rev = ev.rev();
                if rev.get() > limit || (batch.len() >= EVENT_BATCH_SIZE && rev != last_rev) {
                    *peeked = Some(ev);
                    return None;
                }
                last_rev = rev;
                batch.push(ev);
            }
            Ok(None) => return None,
            Err(err) => {
                while batch.last().is_some_and(|e| e.rev() == last_rev) {
                    batch.pop();
                }
                return Some(err);
            }
        }
    }
}

/// Watcher side of a stream-wide `ProgressRequest` (see [`BarrierAck`] /
/// [`BarrierHold`]). Returns `false` when the watcher must exit.
async fn serve_progress_barrier<S: KvStore>(
    ctx: &WatcherCtx<S>,
    state: &mut WatcherState<S>,
    barrier: ProgressBarrier,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> bool {
    let first = flush_to_barrier(ctx, state, barrier.barrier_rev, None, cancel_rx).await;
    if first != FlushOutcome::CaughtUp {
        // A terminated watcher never holds the broadcast back.
        let gone = BarrierAck {
            synced: true,
            emitted: 0,
            hold: None,
        };
        #[allow(clippy::let_underscore_must_use)]
        let _ = barrier.done_tx.send(gone);
        if first == FlushOutcome::Canceled {
            emit_canceled(ctx).await;
        }
        return false;
    }
    let (hold_tx, hold_rx) = oneshot::channel();
    let ack = BarrierAck {
        synced: synced_at(ctx, barrier.barrier_rev),
        emitted: state.last_notified_rev,
        hold: Some(hold_tx),
    };
    if barrier.done_tx.send(ack).is_err() {
        return true;
    }
    // Paused: nothing goes on the stream until the handler decides.
    let hold = tokio::select! {
        biased;
        _ = ctx.sink.closed() => return false,
        hold = hold_rx => match hold {
            Ok(hold) => hold,
            // The broadcast was withheld: resume.
            Err(_) => return true,
        },
    };
    let second = flush_to_barrier(ctx, state, hold.target, None, cancel_rx).await;
    // Never acknowledge a broadcast at `target` below an already-emitted revision.
    #[allow(clippy::let_underscore_must_use)]
    let _ = hold.flushed_tx.send(
        second == FlushOutcome::CaughtUp
            && synced_at(ctx, hold.target)
            && state.last_notified_rev <= hold.target,
    );
    match second {
        FlushOutcome::CaughtUp => {}
        FlushOutcome::Canceled => {
            emit_canceled(ctx).await;
            return false;
        }
        FlushOutcome::Terminated | FlushOutcome::ChunkLimit => return false,
    }
    tokio::select! {
        biased;
        _ = ctx.sink.closed() => false,
        _ = hold.release_rx => true,
    }
}

/// Whether a progress notification at `barrier_rev` is truthful for this watcher:
/// it covers every revision before the watch's first deliverable one.
fn synced_at<S: KvStore>(ctx: &WatcherCtx<S>, barrier_rev: u64) -> bool {
    barrier_rev.saturating_add(1) >= ctx.min_event_rev
}

async fn emit_periodic_progress<S: KvStore>(
    ctx: &WatcherCtx<S>,
    state: &mut WatcherState<S>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> bool {
    // Sample barrier revision BEFORE draining so progress can NEVER
    // advance past an undelivered write!
    let barrier_rev = ctx.backend.read_barrier_revision().await;
    match flush_to_barrier(
        ctx,
        state,
        barrier_rev,
        Some(MAX_PERIODIC_FLUSH_CHUNKS),
        cancel_rx,
    )
    .await
    {
        FlushOutcome::CaughtUp if !synced_at(ctx, barrier_rev) => {
            // This member lags the watch's start revision (a client resumed at
            // `R + 1` here after a bookmark at `R` elsewhere): notifying `barrier_rev`
            // would regress the client's bookmark, so wait until it catches up.
            true
        }
        FlushOutcome::CaughtUp => {
            let rev = state.last_notified_rev.max(barrier_rev);
            state.last_notified_rev = rev;
            let resp = WatchResponse {
                header: Some(ctx.backend.header(rev)),
                watch_id: ctx.watch_id,
                created: false,
                canceled: false,
                compact_revision: 0,
                cancel_reason: String::new(),
                fragment: false,
                events: Vec::new(),
            };
            match ctx.sink.send_cancellable(resp, cancel_rx).await {
                SendOutcome::Sent => true,
                SendOutcome::Canceled => {
                    emit_canceled(ctx).await;
                    false
                }
                SendOutcome::Closed => false,
            }
        }
        FlushOutcome::ChunkLimit => {
            // Still catching up under heavy load; yield back to `select!`
            // without emitting a premature progress notification.
            true
        }
        FlushOutcome::Canceled => {
            emit_canceled(ctx).await;
            false
        }
        FlushOutcome::Terminated => false,
    }
}

async fn run_watcher<S: KvStore>(
    ctx: WatcherCtx<S>,
    mut state: WatcherState<S>,
    progress_notify: bool,
    progress_interval: Duration,
    mut progress_rx: mpsc::Receiver<ProgressBarrier>,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    // PERF-ALLOW(fast-polling-timer): lower-bound safety clamp on caller-configured watch progress interval (default 10s)
    let mut interval = tokio::time::interval(progress_interval.max(Duration::from_millis(50)));
    // Consume the immediate first tick so periodic progress fires after one full interval.
    interval.tick().await;

    loop {
        tokio::select! {
            biased;

            _ = ctx.sink.closed() => {
                return;
            }

            _ = &mut cancel_rx => {
                emit_canceled(&ctx).await;
                return;
            }

            Some(barrier) = progress_rx.recv() => {
                if !serve_progress_barrier(&ctx, &mut state, barrier, &mut cancel_rx).await {
                    return;
                }
            }

            ev_res = next_cursor_event(&mut state.cursor, &mut state.peeked) => {
                match ev_res {
                    Ok(ev) => {
                        state.batch.clear();
                        state.batch.push(ev);
                        let overflow_err = drain_complete_revisions(
                            &mut state.cursor,
                            &mut state.batch,
                            &mut state.peeked,
                            u64::MAX,
                        );
                        if !state.batch.is_empty() {
                            match emit_batch(
                                &ctx,
                                &state.batch,
                                &mut state.last_notified_rev,
                                &mut state.lease_pin,
                                &mut cancel_rx,
                            )
                            .await
                            {
                                SendOutcome::Sent => {
                                    if progress_notify {
                                        interval.reset();
                                    }
                                }
                                SendOutcome::Canceled => {
                                    emit_canceled(&ctx).await;
                                    return;
                                }
                                SendOutcome::Closed => return,
                            }
                        }
                        if let Some(err) = overflow_err {
                            emit_cursor_error(&ctx, err).await;
                            return;
                        }
                    }
                    Err(err) => {
                        emit_cursor_error(&ctx, err).await;
                        return;
                    }
                }
            }

            _ = interval.tick(), if progress_notify => {
                if !emit_periodic_progress(&ctx, &mut state, &mut cancel_rx).await {
                    return;
                }
            }
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum FlushOutcome {
    CaughtUp,
    ChunkLimit,
    Canceled,
    Terminated,
}

/// Emit every ready event `<= barrier_rev` and none above it: the first later event
/// is held in the watcher's 1-slot `peeked` buffer until the main loop resumes, so a
/// progress notification at `barrier_rev` can never follow an event `> barrier_rev`.
async fn flush_to_barrier<S: KvStore>(
    ctx: &WatcherCtx<S>,
    state: &mut WatcherState<S>,
    barrier_rev: u64,
    max_chunks: Option<usize>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> FlushOutcome {
    let mut chunks = 0usize;
    loop {
        // A cursor the store closed (an HA member replaced its state machine on a
        // snapshot install) never acknowledges a barrier: `barrier_rev` may have been
        // read from the replacement and cover writes this cursor never delivered. The
        // drain below would fail on its next poll anyway; this also covers a held
        // `peeked` event above the barrier, which acknowledges without polling.
        if state.cursor.is_closed() {
            emit_cursor_error(
                ctx,
                StoreError::Transient("watch closed: store state replaced"),
            )
            .await;
            return FlushOutcome::Terminated;
        }
        if state
            .peeked
            .as_ref()
            .is_some_and(|ev| ev.rev().get() > barrier_rev)
        {
            state.lease_pin.advance(barrier_rev);
            return FlushOutcome::CaughtUp;
        }
        if let Some(limit) = max_chunks {
            if chunks >= limit {
                return FlushOutcome::ChunkLimit;
            }
        }
        chunks += 1;

        let first = match state.peeked.take() {
            Some(ev) => ev,
            None => match state.cursor.try_next() {
                Ok(Some(ev)) => ev,
                Ok(None) => {
                    state.lease_pin.advance(barrier_rev);
                    return FlushOutcome::CaughtUp;
                }
                Err(err) => {
                    emit_cursor_error(ctx, err).await;
                    return FlushOutcome::Terminated;
                }
            },
        };

        if first.rev().get() > barrier_rev {
            state.peeked = Some(first);
            continue;
        }

        state.batch.clear();
        state.batch.push(first);
        let overflow_err = drain_complete_revisions(
            &mut state.cursor,
            &mut state.batch,
            &mut state.peeked,
            barrier_rev,
        );

        if !state.batch.is_empty() {
            match emit_batch(
                ctx,
                &state.batch,
                &mut state.last_notified_rev,
                &mut state.lease_pin,
                cancel_rx,
            )
            .await
            {
                SendOutcome::Sent => {}
                SendOutcome::Canceled => return FlushOutcome::Canceled,
                SendOutcome::Closed => return FlushOutcome::Terminated,
            }
        }

        if let Some(err) = overflow_err {
            emit_cursor_error(ctx, err).await;
            return FlushOutcome::Terminated;
        }
    }
}

fn convert_watch_event<S: KvStore>(
    ctx: &WatcherCtx<S>,
    ev: &WatchEvent,
    last_notified_rev: &mut u64,
) -> Option<mvccpb::Event> {
    if ev.rev().get() < ctx.min_event_rev {
        return None;
    }
    match ev {
        WatchEvent::Added { entry } => {
            if ctx.no_put || !ctx.range.matches(&entry.key) {
                return None;
            }
            Some(mvccpb::Event {
                r#type: EventType::Put as i32,
                kv: Some(ctx.backend.entry_to_kv(entry)),
                prev_kv: None,
            })
        }
        WatchEvent::Modified { entry, prev } => {
            if ctx.no_put || !ctx.range.matches(&entry.key) {
                return None;
            }
            Some(mvccpb::Event {
                r#type: EventType::Put as i32,
                kv: Some(ctx.backend.entry_to_kv(entry)),
                prev_kv: ctx.prev_kv.then(|| ctx.backend.entry_to_kv(prev)),
            })
        }
        WatchEvent::Deleted { prev, rev: del_rev } => {
            if ctx.no_delete || !ctx.range.matches(&prev.key) {
                return None;
            }
            Some(mvccpb::Event {
                r#type: EventType::Delete as i32,
                kv: Some(KeyValue {
                    key: prev.key.clone(),
                    create_revision: 0,
                    mod_revision: del_rev.get().cast_signed(),
                    version: 0,
                    value: bytes::Bytes::new(),
                    lease: 0,
                }),
                prev_kv: ctx.prev_kv.then(|| ctx.backend.entry_to_kv(prev)),
            })
        }
        WatchEvent::Bookmark { rev: bm_rev, .. } => {
            *last_notified_rev = (*last_notified_rev).max(bm_rev.get());
            None
        }
    }
}

/// Split an oversized single-revision event list into chunks that each fit
/// within `max_bytes` (taking at least one event per chunk).
fn split_single_revision_chunks(
    events: Vec<mvccpb::Event>,
    max_bytes: usize,
) -> Vec<Vec<mvccpb::Event>> {
    let mut chunks = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = 0usize;
    for ev in events {
        let ev_bytes = ev.encoded_len();
        if !current.is_empty() && current_bytes.saturating_add(ev_bytes) > max_bytes {
            chunks.push(std::mem::take(&mut current));
            current_bytes = 0;
        }
        current_bytes = current_bytes.saturating_add(ev_bytes);
        current.push(ev);
    }
    if !current.is_empty() {
        chunks.push(current);
    }
    chunks
}

async fn send_events_response<S: KvStore>(
    ctx: &WatcherCtx<S>,
    header_rev: u64,
    fragment: bool,
    events: Vec<mvccpb::Event>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> SendOutcome {
    let resp = WatchResponse {
        header: Some(ctx.backend.header(header_rev)),
        watch_id: ctx.watch_id,
        created: false,
        canceled: false,
        compact_revision: 0,
        cancel_reason: String::new(),
        fragment,
        events,
    };
    ctx.sink.send_cancellable(resp, cancel_rx).await
}

async fn emit_batch<S: KvStore>(
    ctx: &WatcherCtx<S>,
    batch: &[WatchEvent],
    last_notified_rev: &mut u64,
    lease_pin: &mut WatcherLeasePin<S>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> SendOutcome {
    emit_batch_with_limit(
        ctx,
        batch,
        last_notified_rev,
        lease_pin,
        MAX_WATCH_RESPONSE_BYTES,
        cancel_rx,
    )
    .await
}

async fn emit_batch_with_limit<S: KvStore>(
    ctx: &WatcherCtx<S>,
    batch: &[WatchEvent],
    last_notified_rev: &mut u64,
    lease_pin: &mut WatcherLeasePin<S>,
    max_response_bytes: usize,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> SendOutcome {
    let batch_max_rev = batch.iter().map(|e| e.rev().get()).max().unwrap_or(0);
    let mut out_events: Vec<mvccpb::Event> = Vec::with_capacity(batch.len());
    let mut out_bytes = 0usize;
    let mut out_max_rev = 0u64;
    // Reused across revision groups: the common case is one revision per group,
    // so a fresh `Vec` per group would allocate per event.
    let mut rev_events: Vec<mvccpb::Event> = Vec::new();

    let mut i = 0usize;
    while let Some(first) = batch.get(i) {
        let rev = first.rev().get();
        rev_events.clear();
        let mut rev_bytes = 0usize;
        while let Some(ev) = batch.get(i) {
            if ev.rev().get() != rev {
                break;
            }
            if let Some(proto_ev) = convert_watch_event(ctx, ev, last_notified_rev) {
                rev_bytes = rev_bytes.saturating_add(proto_ev.encoded_len());
                rev_events.push(proto_ev);
            }
            i += 1;
        }
        if rev_events.is_empty() {
            continue;
        }

        // Flush accumulated earlier revisions cleanly BEFORE adding `rev` if
        // combining them would exceed the frame byte limit (`fragment: false`
        // because the split is BETWEEN distinct revisions).
        if !out_events.is_empty() && out_bytes.saturating_add(rev_bytes) > max_response_bytes {
            let header_rev = out_max_rev.max(*last_notified_rev);
            *last_notified_rev = header_rev;
            let outcome = send_events_response(
                ctx,
                header_rev,
                false,
                std::mem::take(&mut out_events),
                cancel_rx,
            )
            .await;
            if outcome != SendOutcome::Sent {
                return outcome;
            }
            out_bytes = 0;
        }

        if rev_bytes <= max_response_bytes {
            out_events.append(&mut rev_events);
            out_bytes = out_bytes.saturating_add(rev_bytes);
            out_max_rev = out_max_rev.max(rev);
        } else {
            // Single revision alone exceeds `max_response_bytes`: emit non-final
            // chunks with `fragment: true` and the final chunk with `fragment: false`.
            let chunks =
                split_single_revision_chunks(std::mem::take(&mut rev_events), max_response_bytes);
            let total_chunks = chunks.len();
            let header_rev = rev.max(*last_notified_rev);
            for (idx, chunk) in chunks.into_iter().enumerate() {
                let is_final = idx + 1 == total_chunks;
                if is_final {
                    *last_notified_rev = header_rev;
                }
                let outcome =
                    send_events_response(ctx, header_rev, !is_final, chunk, cancel_rx).await;
                if outcome != SendOutcome::Sent {
                    return outcome;
                }
            }
        }
    }

    if !out_events.is_empty() {
        let header_rev = out_max_rev.max(*last_notified_rev);
        *last_notified_rev = header_rev;
        let outcome = send_events_response(ctx, header_rev, false, out_events, cancel_rx).await;
        if outcome != SendOutcome::Sent {
            return outcome;
        }
    }

    if batch_max_rev > 0 {
        lease_pin.advance(batch_max_rev);
    }
    SendOutcome::Sent
}

async fn emit_canceled<S: KvStore>(ctx: &WatcherCtx<S>) {
    let _ = ctx
        .sink
        .send(WatchResponse {
            header: Some(ctx.backend.current_header()),
            watch_id: ctx.watch_id,
            created: false,
            canceled: true,
            compact_revision: 0,
            cancel_reason: String::new(),
            fragment: false,
            events: Vec::new(),
        })
        .await;
}

async fn emit_cursor_error<S: KvStore>(ctx: &WatcherCtx<S>, err: StoreError) {
    match err {
        StoreError::Compacted { compacted, .. } => {
            let report = compacted.get().max(ctx.backend.effective_compact_rev());
            let _ = send_compacted(&ctx.backend, &ctx.sink, ctx.watch_id, report).await;
        }
        other => reset_stream(&ctx.sink, &other).await,
    }
}

/// Ends the whole gRPC Watch stream with `Unavailable` after a non-compaction store
/// failure (e.g. an HA member swapped its MVCC on a snapshot install and closed every
/// cursor). Stock etcd never cancels a single watch server-side except on compaction:
/// clientv3 reconnects and resumes every watch of the stream from its last delivered
/// revision. A per-watch `canceled` with `compact_revision = 0` is also unsafe for
/// clientv3: it closes that substream's channel but keeps the substream registered
/// until its goroutine exits, so a `watch_id = -1` progress broadcast arriving in that
/// window panics the client (`send on closed channel` in `broadcastResponse`).
async fn reset_stream(sink: &OutboundSink, err: &StoreError) {
    let status = Status::unavailable(format!("etcdserver: watch stream reset: {err}"));
    let permit = tokio::select! {
        biased;
        _ = sink.closed() => return,
        res = sink.budget.clone().acquire_owned() => match res {
            Ok(p) => p,
            Err(_) => return,
        }
    };
    tokio::select! {
        biased;
        _ = sink.closed() => {}
        res = sink.tx.send((Err(status), permit)) => drop(res),
    }
}

async fn send_compacted<S: KvStore>(
    backend: &EtcdBackend<S>,
    sink: &OutboundSink,
    watch_id: i64,
    compact_rev: u64,
) -> bool {
    sink.send(WatchResponse {
        header: Some(backend.current_header()),
        watch_id,
        created: false,
        canceled: true,
        compact_revision: compact_rev.cast_signed(),
        cancel_reason: error::MSG_COMPACTED.to_owned(),
        fragment: false,
        events: Vec::new(),
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::ShimConfig;
    use bytes::Bytes;
    use rk_mvcc_cacher::MvccCacher;
    use rk_store_api::KvEntry;

    fn make_added(key: &[u8], val_len: usize, rev: u64) -> WatchEvent {
        WatchEvent::Added {
            entry: KvEntry {
                key: Bytes::copy_from_slice(key),
                value: Bytes::from(vec![b'x'; val_len]),
                create_rev: Revision(rev),
                mod_rev: Revision(rev),
                version: 1,
            },
        }
    }

    #[tokio::test]
    async fn emit_batch_flushes_cleanly_between_revs_and_fragments_oversized_single_rev() {
        let store = Arc::new(MvccCacher::new());
        let backend = Arc::new(EtcdBackend::new(store, ShimConfig::default()));
        let (tx, mut rx) = mpsc::channel(16);
        let sink = OutboundSink::new(tx);
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink,
            watch_id: 1,
            range: KeyRange::All,
            min_event_rev: 1,
            prev_kv: false,
            no_put: false,
            no_delete: false,
        };
        let pin = backend.register_watcher_pin(1);
        let mut lease_pin = WatcherLeasePin::new(Arc::clone(&backend), pin);
        let (_cancel_tx, mut cancel_rx) = oneshot::channel();
        let mut last_rev = 1u64;

        // Two distinct revisions each ~70 bytes, with limit 100 bytes -> flushed between revisions with fragment=false.
        let batch_two_revs = vec![make_added(b"/a", 40, 2), make_added(b"/b", 40, 3)];
        let out = emit_batch_with_limit(
            &ctx,
            &batch_two_revs,
            &mut last_rev,
            &mut lease_pin,
            100,
            &mut cancel_rx,
        )
        .await;
        assert_eq!(out, SendOutcome::Sent);
        let r1 = rx.try_recv().unwrap().0.unwrap();
        let r2 = rx.try_recv().unwrap().0.unwrap();
        assert!(!r1.fragment && r1.events.len() == 1);
        assert!(!r2.fragment && r2.events.len() == 1);

        // Single revision with 3 events (~70 bytes each) under 100 byte limit -> fragment=true, true, false.
        let batch_one_rev = vec![
            make_added(b"/c1", 40, 4),
            make_added(b"/c2", 40, 4),
            make_added(b"/c3", 40, 4),
        ];
        let out = emit_batch_with_limit(
            &ctx,
            &batch_one_rev,
            &mut last_rev,
            &mut lease_pin,
            100,
            &mut cancel_rx,
        )
        .await;
        assert_eq!(out, SendOutcome::Sent);
        let f1 = rx.try_recv().unwrap().0.unwrap();
        let f2 = rx.try_recv().unwrap().0.unwrap();
        let f3 = rx.try_recv().unwrap().0.unwrap();
        assert!(f1.fragment && f1.events.len() == 1);
        assert!(f2.fragment && f2.events.len() == 1);
        assert!(!f3.fragment && f3.events.len() == 1);
    }

    #[tokio::test]
    async fn watcher_pin_preserves_leases_when_compacted_before_cursor_drains() {
        use crate::proto::etcdserverpb::{CompactionRequest, LeaseGrantRequest, PutRequest};

        let store = Arc::new(MvccCacher::new());
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        backend
            .lease_grant(LeaseGrantRequest { id: 77, ttl: 60 })
            .await
            .unwrap();

        // Register a live watcher pin + cursor BEFORE any writes and do NOT poll
        // the cursor until AFTER put(lease=77), update(lease=0), and Compact!
        let start_rev = backend.store().current_revision();
        let pin = backend.register_watcher_pin(start_rev.get());
        let mut cursor = backend.store().subscribe(b"/k", start_rev).unwrap();

        let r1 = backend
            .put(PutRequest {
                key: b"/k".to_vec(),
                value: b"v1".to_vec(),
                lease: 77,
                ..Default::default()
            })
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        let r2 = backend
            .put(PutRequest {
                key: b"/k".to_vec(),
                value: b"v2".to_vec(),
                lease: 0,
                ..Default::default()
            })
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        let r3 = backend
            .put(PutRequest {
                key: b"/other".to_vec(),
                value: b"z".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();

        // Compact to r3 BEFORE draining the watcher cursor!
        backend
            .compact(CompactionRequest {
                revision: r3.cast_signed(),
                physical: true,
            })
            .await
            .unwrap();

        // Now drain the cursor and emit via `emit_batch`: lease 77 MUST survive
        // on BOTH `kv.lease` of r1 AND `prev_kv.lease` of r2!
        let mut batch = Vec::new();
        while let Some(ev) = cursor.try_next().unwrap() {
            batch.push(ev);
        }
        assert_eq!(batch.len(), 2);

        let (tx, mut rx) = mpsc::channel(8);
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink: OutboundSink::new(tx),
            watch_id: 1,
            range: KeyRange::Single(b"/k".to_vec()),
            min_event_rev: r1,
            prev_kv: true,
            no_put: false,
            no_delete: false,
        };
        let mut lease_pin = WatcherLeasePin::new(Arc::clone(&backend), pin);
        let (_cancel_tx, mut cancel_rx) = oneshot::channel();
        let mut last_rev = start_rev.get();

        let out = emit_batch(&ctx, &batch, &mut last_rev, &mut lease_pin, &mut cancel_rx).await;
        assert_eq!(out, SendOutcome::Sent);

        let resp = rx.try_recv().unwrap().0.unwrap();
        assert_eq!(resp.events.len(), 2);
        assert_eq!(
            resp.events[0].kv.as_ref().unwrap().mod_revision,
            r1.cast_signed()
        );
        assert_eq!(resp.events[0].kv.as_ref().unwrap().lease, 77);
        assert_eq!(
            resp.events[1].kv.as_ref().unwrap().mod_revision,
            r2.cast_signed()
        );
        assert_eq!(resp.events[1].kv.as_ref().unwrap().lease, 0);
        assert_eq!(resp.events[1].prev_kv.as_ref().unwrap().lease, 77);

        // Once the watcher drops its pin, deferred lease-history pruning reclaims `/k`.
        drop(lease_pin);
        assert_eq!(backend.leases().history_key_count(), 0);
    }

    fn make_65_put_txn(prefix: &str) -> crate::proto::etcdserverpb::TxnRequest {
        use crate::proto::etcdserverpb::{
            PutRequest, RequestOp, TxnRequest, request_op::Request as OpReq,
        };
        TxnRequest {
            compare: Vec::new(),
            success: (0..65)
                .map(|i| RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: format!("{prefix}{i:02}").into_bytes(),
                        value: b"v".to_vec(),
                        ..Default::default()
                    })),
                })
                .collect(),
            failure: Vec::new(),
        }
    }

    fn make_overflow_txn(prefix: &str) -> crate::proto::etcdserverpb::TxnRequest {
        use crate::proto::etcdserverpb::{
            PutRequest, RequestOp, TxnRequest, request_op::Request as OpReq,
        };
        TxnRequest {
            compare: Vec::new(),
            success: (0..2)
                .map(|i| RequestOp {
                    request: Some(OpReq::RequestPut(PutRequest {
                        key: format!("{prefix}ov{i}").into_bytes(),
                        value: b"ov".to_vec(),
                        ..Default::default()
                    })),
                })
                .collect(),
            failure: Vec::new(),
        }
    }

    #[tokio::test]
    async fn overflow_mid_65_put_revision_run_watcher_emits_zero_partial_events() {
        use rk_mvcc_cacher::MvccConfig;

        let store = Arc::new(MvccCacher::with_config(MvccConfig {
            watch_queue_capacity: 65,
            ..MvccConfig::default()
        }));
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let start_rev = backend.store().current_revision();
        let pin = backend.register_watcher_pin(start_rev.get());
        let mut cursor = backend.store().subscribe(b"/p/", start_rev).unwrap();

        let txn_rev = backend
            .txn(make_65_put_txn("/p/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();

        // Consume the 1st event of the 65-put revision, leaving 64 queued.
        let first = cursor.try_next().unwrap().unwrap();
        assert_eq!(first.rev().get(), txn_rev);

        // Second writer commits 2 puts -> 64 + 2 > 65 -> overflows the watcher queue!
        let ov_rev = backend
            .txn(make_overflow_txn("/p/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();

        let (tx, mut rx) = mpsc::channel(16);
        let (_progress_tx, progress_rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink: OutboundSink::new(tx),
            watch_id: 1,
            range: KeyRange::Prefix(b"/p/".to_vec()),
            min_event_rev: txn_rev,
            prev_kv: false,
            no_put: false,
            no_delete: false,
        };
        let state = WatcherState {
            cursor,
            batch: Vec::with_capacity(EVENT_BATCH_SIZE),
            peeked: Some(first),
            last_notified_rev: start_rev.get(),
            lease_pin: WatcherLeasePin::new(Arc::clone(&backend), pin),
        };

        run_watcher(
            ctx,
            state,
            false,
            Duration::from_secs(60),
            progress_rx,
            cancel_rx,
        )
        .await;

        let mut items = Vec::new();
        while let Some((item, _permit)) = rx.recv().await {
            items.push(item);
        }
        assert_eq!(
            items.len(),
            1,
            "must emit ONLY stream reset, 0 partial events: {items:?}"
        );
        let status = items[0]
            .as_ref()
            .expect_err("slow-consumer overflow resets stream instead of false compaction");
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");
        let _ = ov_rev;
    }

    #[tokio::test]
    async fn overflow_mid_65_put_revision_flush_to_barrier_emits_zero_partial_events() {
        use rk_mvcc_cacher::MvccConfig;

        let store = Arc::new(MvccCacher::with_config(MvccConfig {
            watch_queue_capacity: 65,
            ..MvccConfig::default()
        }));
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let start_rev = backend.store().current_revision();
        let pin = backend.register_watcher_pin(start_rev.get());
        let mut cursor = backend.store().subscribe(b"/b/", start_rev).unwrap();

        let txn_rev = backend
            .txn(make_65_put_txn("/b/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        let first = cursor.try_next().unwrap().unwrap();
        assert_eq!(first.rev().get(), txn_rev);

        let ov_rev = backend
            .txn(make_overflow_txn("/b/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();

        let (tx, mut rx) = mpsc::channel(16);
        let (_cancel_tx, mut cancel_rx) = oneshot::channel();
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink: OutboundSink::new(tx),
            watch_id: 2,
            range: KeyRange::Prefix(b"/b/".to_vec()),
            min_event_rev: txn_rev,
            prev_kv: false,
            no_put: false,
            no_delete: false,
        };
        let mut state = WatcherState {
            cursor,
            batch: Vec::with_capacity(EVENT_BATCH_SIZE),
            peeked: Some(first),
            last_notified_rev: start_rev.get(),
            lease_pin: WatcherLeasePin::new(Arc::clone(&backend), pin),
        };

        let outcome = flush_to_barrier(&ctx, &mut state, ov_rev, None, &mut cancel_rx).await;
        assert_eq!(outcome, FlushOutcome::Terminated);
        drop(ctx);

        let mut items = Vec::new();
        while let Some((item, _permit)) = rx.recv().await {
            items.push(item);
        }
        assert_eq!(
            items.len(),
            1,
            "flush_to_barrier must emit ONLY stream reset, 0 partial events: {items:?}"
        );
        let status = items[0]
            .as_ref()
            .expect_err("slow-consumer overflow resets stream instead of false compaction");
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status}");
    }

    #[tokio::test]
    async fn overflow_after_completed_rev_keeps_completed_and_drops_interrupted() {
        use crate::proto::etcdserverpb::PutRequest;
        use rk_mvcc_cacher::MvccConfig;

        let store = Arc::new(MvccCacher::with_config(MvccConfig {
            watch_queue_capacity: 66,
            ..MvccConfig::default()
        }));
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let start_rev = backend.store().current_revision();
        let mut cursor = backend.store().subscribe(b"/m/", start_rev).unwrap();

        let r1 = backend
            .put(PutRequest {
                key: b"/m/done".to_vec(),
                value: b"ok".to_vec(),
                ..Default::default()
            })
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        let r2 = backend
            .txn(make_65_put_txn("/m/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();

        // Consume r1 and the 1st event of r2 (leaving 64 of 66 slots used), then
        // overflow with a 3-put write (64 + 3 > 66).
        let mut batch = vec![
            cursor.try_next().unwrap().unwrap(),
            cursor.try_next().unwrap().unwrap(),
        ];
        assert_eq!(batch[0].rev().get(), r1);
        assert_eq!(batch[1].rev().get(), r2);

        let _ov_rev = backend
            .txn(crate::proto::etcdserverpb::TxnRequest {
                compare: Vec::new(),
                success: (0..3)
                    .map(|i| crate::proto::etcdserverpb::RequestOp {
                        request: Some(crate::proto::etcdserverpb::request_op::Request::RequestPut(
                            PutRequest {
                                key: format!("/m/ov{i}").into_bytes(),
                                value: b"ov".to_vec(),
                                ..Default::default()
                            },
                        )),
                    })
                    .collect(),
                failure: Vec::new(),
            })
            .await
            .unwrap();
        let mut peeked = None;
        let err = drain_complete_revisions(&mut cursor, &mut batch, &mut peeked, u64::MAX);
        assert!(matches!(
            err,
            Some(StoreError::Transient(why)) if why == rk_store_api::WATCH_OVERFLOWED
        ));
        assert_eq!(batch.len(), 1, "completed rev r1 kept, partial r2 dropped");
        assert_eq!(batch[0].rev().get(), r1);
    }

    fn put_req(key: &str) -> crate::proto::etcdserverpb::PutRequest {
        crate::proto::etcdserverpb::PutRequest {
            key: key.as_bytes().to_vec(),
            value: b"v".to_vec(),
            ..Default::default()
        }
    }

    /// P1-1: a write at `R + 1` landing between phase 1 and phase 2 of a stream-wide
    /// `ProgressRequest` (barrier `R`) must stay buffered until the bookmark at `R`
    /// is on the stream: the client sees `event R`, `bookmark R`, then `event R + 1`.
    #[tokio::test]
    async fn barrier_flush_never_emits_event_above_target_before_bookmark() {
        let store = Arc::new(MvccCacher::new());
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let start_rev = backend.store().current_revision();
        let pin = backend.register_watcher_pin(start_rev.get());
        let cursor = backend.store().subscribe(b"/r/", start_rev).unwrap();
        let r = backend
            .put(put_req("/r/a"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();

        let (tx, mut rx) = mpsc::channel(16);
        let sink = OutboundSink::new(tx);
        let (progress_tx, progress_rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink: sink.clone(),
            watch_id: 7,
            range: KeyRange::Prefix(b"/r/".to_vec()),
            min_event_rev: start_rev.get() + 1,
            prev_kv: false,
            no_put: false,
            no_delete: false,
        };
        let state = WatcherState {
            cursor,
            batch: Vec::with_capacity(EVENT_BATCH_SIZE),
            peeked: None,
            last_notified_rev: start_rev.get(),
            lease_pin: WatcherLeasePin::new(Arc::clone(&backend), pin),
        };

        // Queue phase 1 BEFORE the watcher runs (the barrier arm wins `biased`).
        let (done_tx, done_rx) = oneshot::channel();
        progress_tx
            .send(ProgressBarrier {
                barrier_rev: r,
                done_tx,
            })
            .await
            .unwrap();
        let watcher = tokio::spawn(run_watcher(
            ctx,
            state,
            false,
            Duration::from_secs(60),
            progress_rx,
            cancel_rx,
        ));
        let ack = done_rx.await.unwrap();
        assert!(ack.synced);
        assert_eq!(ack.emitted, r);

        // The racing write `R + 1` lands between phase 1 and phase 2.
        let r1 = backend
            .put(put_req("/r/b"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        assert_eq!(r1, r + 1);

        let (flushed_tx, flushed_rx) = oneshot::channel();
        let (release_tx, release_rx) = oneshot::channel();
        assert!(
            ack.hold
                .unwrap()
                .send(BarrierHold {
                    target: r,
                    flushed_tx,
                    release_rx,
                })
                .is_ok()
        );
        assert!(flushed_rx.await.unwrap(), "flushed to R and still paused");
        // Handler: queue the broadcast at `R`, then release the watcher.
        assert!(
            sink.send(WatchResponse {
                header: Some(backend.header(r)),
                watch_id: -1,
                ..Default::default()
            })
            .await
        );
        drop(release_tx);

        let mut seen = Vec::new();
        while seen.len() < 3 {
            let resp = rx.recv().await.unwrap().0.unwrap();
            let rev = resp.header.as_ref().unwrap().revision.cast_unsigned();
            seen.push((resp.watch_id, rev, resp.events.len()));
        }
        assert_eq!(
            seen,
            vec![(7, r, 1), (-1, r, 0), (7, r1, 1)],
            "bookmark R must strictly precede event R + 1"
        );
        watcher.abort();
        drop(watcher.await);
    }

    /// Fan-out gate: cursors of `gated_prefix` see no event above `gate` (modelling a
    /// store fan-out still in flight to them), and the watermark trails the gate.
    struct GatedStore {
        inner: MvccCacher,
        gated_prefix: Vec<u8>,
        gate: Arc<Gate>,
    }

    struct Gate {
        rev: std::sync::atomic::AtomicU64,
        waker: std::sync::Mutex<Option<std::task::Waker>>,
    }

    impl Gate {
        fn set(&self, rev: u64) {
            self.rev.store(rev, std::sync::atomic::Ordering::SeqCst);
            if let Some(w) = self.waker.lock().unwrap().take() {
                w.wake();
            }
        }
    }

    struct GatedCursor {
        inner: <MvccCacher as KvStore>::Watch,
        gate: Option<Arc<Gate>>,
        held: Option<WatchEvent>,
    }

    impl WatchCursor for GatedCursor {
        fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
            let Some(gate) = &self.gate else {
                return self.inner.poll_event(cx);
            };
            if self.held.is_none() {
                match self.inner.poll_event(cx) {
                    Poll::Ready(Ok(ev)) => self.held = Some(ev),
                    other => return other,
                }
            }
            *gate.waker.lock().unwrap() = Some(cx.waker().clone());
            let open = gate.rev.load(std::sync::atomic::Ordering::SeqCst);
            if self.held.as_ref().is_some_and(|ev| ev.rev().get() <= open) {
                return Poll::Ready(Ok(self.held.take().unwrap()));
            }
            Poll::Pending
        }
    }

    impl KvStore for GatedStore {
        type Watch = GatedCursor;

        fn current_revision(&self) -> Revision {
            self.inner.current_revision()
        }
        fn watch_progress_revision(&self) -> Revision {
            let gate = self.gate.rev.load(std::sync::atomic::Ordering::SeqCst);
            Revision(self.inner.watch_progress_revision().get().min(gate))
        }
        fn compacted_revision(&self) -> Revision {
            self.inner.compacted_revision()
        }
        fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.read_index()
        }
        fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
            self.inner.get(key, at)
        }
        fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> impl Future<Output = Result<rk_store_api::ListPage, StoreError>> + Send {
            self.inner.list_page(prefix, start_after, limit, at)
        }
        fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> impl Future<Output = Result<rk_store_api::TxnOutcome, StoreError>> + Send {
            self.inner.txn(req)
        }
        fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> impl Future<Output = Result<rk_store_api::BatchTxnResponse, StoreError>> + Send
        {
            self.inner.batch_txn(req)
        }
        fn compact(
            &self,
            rev: Revision,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            self.inner.compact(rev)
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<GatedCursor, StoreError> {
            Ok(GatedCursor {
                inner: self.inner.subscribe(prefix, from_rev)?,
                gate: (prefix == self.gated_prefix.as_slice()).then(|| Arc::clone(&self.gate)),
                held: None,
            })
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<GatedCursor, StoreError> {
            Ok(GatedCursor {
                inner: self.inner.watch_list(prefix)?,
                gate: None,
                held: None,
            })
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<GatedCursor, StoreError> {
            Ok(GatedCursor {
                inner: self
                    .inner
                    .subscribe_prefixes_from_or_future(prefixes, from_rev)?,
                gate: (prefixes.contains(&self.gated_prefix.as_slice()))
                    .then(|| Arc::clone(&self.gate)),
                held: None,
            })
        }
    }

    /// P1-2: watcher 1 already emitted `R` while the store's fan-out of `R` to
    /// watcher 2 is still in flight. The broadcast target is raised to `R`, but the
    /// handler must wait for the fan-out watermark to cover `R` so watcher 2's event
    /// at `R` reaches the stream BEFORE the `watch_id = -1` bookmark at `R`.
    #[tokio::test]
    async fn raised_progress_target_waits_for_fanout_to_every_watcher() {
        let gate = Arc::new(Gate {
            rev: std::sync::atomic::AtomicU64::new(u64::MAX),
            waker: std::sync::Mutex::new(None),
        });
        let store = Arc::new(GatedStore {
            inner: MvccCacher::new(),
            gated_prefix: b"/g".to_vec(),
            gate: Arc::clone(&gate),
        });
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let (tx, mut rx) = mpsc::channel(64);
        let sink = OutboundSink::new(tx);
        let mut watchers = BTreeMap::new();
        let mut next_id = 0;
        for (id, key, end) in [(1, "/", "0"), (2, "/g", "/h")] {
            let creq = WatchCreateRequest {
                key: key.as_bytes().to_vec(),
                range_end: end.as_bytes().to_vec(),
                watch_id: id,
                ..Default::default()
            };
            assert!(handle_create(&backend, &sink, &mut watchers, &mut next_id, creq).await);
            assert!(rx.recv().await.unwrap().0.unwrap().created);
        }

        // Fan-out of the next revision reaches watcher 1 only.
        gate.set(store.inner.current_revision().get());
        let r = backend
            .put(put_req("/g/k"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        let first = rx.recv().await.unwrap().0.unwrap();
        assert_eq!((first.watch_id, first.events.len()), (1, 1));
        assert_eq!(backend.read_barrier_revision().await, r - 1);

        let mut seen = Vec::new();
        let progress = handle_stream_progress(&backend, &sink, &mut watchers);
        let controller = async {
            // PERF-ALLOW(fast-polling-timer): one-shot test delay while the fan-out gate is closed
            tokio::time::sleep(Duration::from_millis(100)).await;
            while let Ok((resp, _)) = rx.try_recv() {
                let resp = resp.unwrap();
                seen.push((resp.watch_id, resp.header.unwrap().revision.cast_unsigned()));
            }
            assert!(
                seen.is_empty(),
                "nothing (no bookmark at R) may precede watcher 2's event at R: {seen:?}"
            );
            gate.set(u64::MAX);
        };
        let (keep, ()) = tokio::join!(progress, controller);
        assert!(keep);
        while seen.len() < 2 {
            let resp = rx.recv().await.unwrap().0.unwrap();
            seen.push((resp.watch_id, resp.header.unwrap().revision.cast_unsigned()));
        }
        assert_eq!(seen, vec![(2, r), (-1, r)]);
        for (_, w) in watchers {
            w.handle.abort();
            drop(w.handle.await);
        }
    }

    /// A non-compaction cursor failure (the member closed every watch, e.g. on a
    /// snapshot install) ends the whole stream with `Unavailable` so clientv3 resumes;
    /// it never sends a per-watch `canceled` with `compact_revision = 0`.
    #[tokio::test]
    async fn closed_store_watch_resets_the_stream_instead_of_canceling_the_watch() {
        let store = Arc::new(MvccCacher::new());
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let start_rev = backend.store().current_revision();
        let pin = backend.register_watcher_pin(start_rev.get());
        let cursor = backend.store().subscribe(b"/c/", start_rev).unwrap();
        store.close_watches();

        let (tx, mut rx) = mpsc::channel(8);
        let (_progress_tx, progress_rx) = mpsc::channel(4);
        let (_cancel_tx, cancel_rx) = oneshot::channel();
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink: OutboundSink::new(tx),
            watch_id: 3,
            range: KeyRange::Prefix(b"/c/".to_vec()),
            min_event_rev: start_rev.get() + 1,
            prev_kv: false,
            no_put: false,
            no_delete: false,
        };
        let state = WatcherState {
            cursor,
            batch: Vec::new(),
            peeked: None,
            last_notified_rev: start_rev.get(),
            lease_pin: WatcherLeasePin::new(Arc::clone(&backend), pin),
        };
        run_watcher(
            ctx,
            state,
            false,
            Duration::from_secs(60),
            progress_rx,
            cancel_rx,
        )
        .await;
        let (item, _permit) = rx.recv().await.unwrap();
        let status = item.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        assert!(rx.recv().await.is_none(), "nothing after the stream reset");
    }

    /// An HA member's swappable state machine (`rk_raft_store::ha` reads it through a
    /// slot a snapshot install replaces): every call goes to whatever the slot holds.
    struct SwapStore(std::sync::RwLock<MvccCacher>);

    impl SwapStore {
        fn cur(&self) -> MvccCacher {
            self.0.read().unwrap().clone()
        }
        fn publish(&self, new: MvccCacher) {
            *self.0.write().unwrap() = new;
        }
    }

    impl KvStore for SwapStore {
        type Watch = <MvccCacher as KvStore>::Watch;

        fn current_revision(&self) -> Revision {
            self.cur().current_revision()
        }
        fn watch_progress_revision(&self) -> Revision {
            self.cur().watch_progress_revision()
        }
        fn compacted_revision(&self) -> Revision {
            self.cur().compacted_revision()
        }
        fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            let m = self.cur();
            async move { m.read_index().await }
        }
        fn get(
            &self,
            key: &[u8],
            at: Option<Revision>,
        ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
            let (m, key) = (self.cur(), key.to_vec());
            async move { m.get(&key, at).await }
        }
        fn list_page(
            &self,
            prefix: &[u8],
            start_after: Option<&[u8]>,
            limit: usize,
            at: Option<Revision>,
        ) -> impl Future<Output = Result<rk_store_api::ListPage, StoreError>> + Send {
            let (m, prefix, after) = (self.cur(), prefix.to_vec(), start_after.map(<[u8]>::to_vec));
            async move { m.list_page(&prefix, after.as_deref(), limit, at).await }
        }
        fn txn(
            &self,
            req: rk_store_api::TxnRequest,
        ) -> impl Future<Output = Result<rk_store_api::TxnOutcome, StoreError>> + Send {
            let m = self.cur();
            async move { m.txn(req).await }
        }
        fn batch_txn(
            &self,
            req: rk_store_api::BatchTxnRequest,
        ) -> impl Future<Output = Result<rk_store_api::BatchTxnResponse, StoreError>> + Send
        {
            let m = self.cur();
            async move { m.batch_txn(req).await }
        }
        fn compact(
            &self,
            rev: Revision,
        ) -> impl Future<Output = Result<Revision, StoreError>> + Send {
            let m = self.cur();
            async move { m.compact(rev).await }
        }
        fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
            self.cur().subscribe(prefix, from_rev)
        }
        fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
            self.cur().watch_list(prefix)
        }
        fn subscribe_prefixes_from_or_future(
            &self,
            prefixes: &[&[u8]],
            from_rev: Revision,
        ) -> Result<Self::Watch, StoreError> {
            self.cur()
                .subscribe_prefixes_from_or_future(prefixes, from_rev)
        }
    }

    /// A leader snapshot covering `n` writes under `/s/` this member never applied.
    fn snapshot_state(n: usize) -> MvccCacher {
        let new = MvccCacher::new();
        for i in 0..n {
            new.txn_sync(rk_store_api::TxnRequest::put(format!("/s/k{i}"), "v"))
                .unwrap();
        }
        new
    }

    /// What one Watch stream carries: `Ok((watch_id, header revision))` or the status
    /// code ending it.
    type Seen = Vec<Result<(i64, u64), tonic::Code>>;

    /// One old watcher (`/s/`, progress notify) of the member's current state machine,
    /// then a snapshot install interleaved with a stream-wide `ProgressRequest`:
    /// `close_first` is the replica's order (`Replica::publish_replacement`: close
    /// every old cursor, then publish); otherwise the replacement is published, the
    /// progress request is served, and only then are the old cursors closed (the R3
    /// window). Returns the old head, the snapshot revision `S` and the stream.
    async fn install_interleaved_with_progress(close_first: bool) -> (u64, u64, Seen) {
        let store = Arc::new(SwapStore(std::sync::RwLock::new(MvccCacher::new())));
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let old_head = backend
            .put(put_req("/s/a"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision
            .cast_unsigned();
        let (tx, mut rx) = mpsc::channel(64);
        let sink = OutboundSink::new(tx);
        let mut watchers = BTreeMap::new();
        let mut next_id = 0;
        let creq = WatchCreateRequest {
            key: b"/s/".to_vec(),
            range_end: b"/s0".to_vec(),
            watch_id: 1,
            progress_notify: true,
            ..Default::default()
        };
        assert!(handle_create(&backend, &sink, &mut watchers, &mut next_id, creq).await);
        assert!(rx.recv().await.unwrap().0.unwrap().created);

        let old = store.cur();
        let new = snapshot_state(5);
        if close_first {
            old.close_watches();
            store.publish(new);
        } else {
            store.publish(new);
        }
        let s = backend.read_barrier_revision().await;
        let _served: bool = handle_stream_progress(&backend, &sink, &mut watchers).await;
        if !close_first {
            old.close_watches();
        }

        drop(sink);
        for (_, w) in watchers {
            tokio::time::timeout(Duration::from_secs(10), w.handle)
                .await
                .expect("the old watcher never ended")
                .unwrap();
        }
        let mut seen = Vec::new();
        while let Some((item, _permit)) = rx.recv().await {
            seen.push(
                item.map(|r| (r.watch_id, r.header.unwrap().revision.cast_unsigned()))
                    .map_err(|st| st.code()),
            );
        }
        (old_head, s, seen)
    }

    /// Astra 6.2 R3 sign-off P1 (`test-etcd-robustness-k8s`): a progress request
    /// interleaved with a snapshot install never bookmarks the old watch stream at the
    /// snapshot revision `S`: with the old cursors closed before the replacement is
    /// published, the stream ends with `Unavailable` strictly before any bookmark
    /// (tonic ends the response stream at its first error, so the client resumes from
    /// its last delivered revision and re-reads every write `S` covers). The control
    /// run (publish, progress, then close: the window the fix removes) shows exactly
    /// the failure: a `watch_id = -1` bookmark at `S` first.
    #[tokio::test]
    async fn progress_during_snapshot_install_resets_old_watch_before_any_bookmark() {
        let (old_head, s, seen) = install_interleaved_with_progress(true).await;
        assert!(s > old_head, "S = {s} must cover writes past {old_head}");
        assert_eq!(
            seen.first(),
            Some(&Err(tonic::Code::Unavailable)),
            "the old watch stream must end with Unavailable before anything else: {seen:?}"
        );

        let (_, s, control) = install_interleaved_with_progress(false).await;
        assert_eq!(
            control.first(),
            Some(&Ok((-1, s))),
            "control: publishing before closing bookmarks the skipped writes: {control:?}"
        );
    }

    /// A barrier flush on a closed cursor never acknowledges `CaughtUp`, not even when
    /// the watcher already holds (in `peeked`) an event above the barrier and would
    /// otherwise answer without polling: the replacement state machine's revision (a
    /// periodic progress tick reads it) may trail that held event, and a bookmark there
    /// would claim history the closed cursor no longer speaks for.
    #[tokio::test]
    async fn periodic_progress_on_a_closed_cursor_with_a_held_event_resets_the_stream() {
        let store = Arc::new(SwapStore(std::sync::RwLock::new(MvccCacher::new())));
        let backend = Arc::new(EtcdBackend::new(Arc::clone(&store), ShimConfig::default()));
        let start_rev = backend.store().current_revision();
        let pin = backend.register_watcher_pin(start_rev.get());
        let mut cursor = backend.store().subscribe(b"/s/", start_rev).unwrap();
        for k in ["/s/a", "/s/b", "/s/c"] {
            backend.put(put_req(k)).await.unwrap();
        }
        let first = cursor.try_next().unwrap().unwrap();
        let second = cursor.try_next().unwrap().unwrap();
        let held = cursor.try_next().unwrap().unwrap();
        assert!(first.rev() < second.rev() && second.rev() < held.rev());

        // Snapshot install: close, then publish a replacement trailing the held event.
        let old = store.cur();
        old.close_watches();
        store.publish(snapshot_state(1));
        let barrier = backend.read_barrier_revision().await;
        assert!(barrier < held.rev().get(), "{barrier} vs {:?}", held.rev());

        let (tx, mut rx) = mpsc::channel(8);
        let (_cancel_tx, mut cancel_rx) = oneshot::channel();
        let ctx = WatcherCtx {
            backend: Arc::clone(&backend),
            sink: OutboundSink::new(tx),
            watch_id: 4,
            range: KeyRange::Prefix(b"/s/".to_vec()),
            min_event_rev: start_rev.get() + 1,
            prev_kv: false,
            no_put: false,
            no_delete: false,
        };
        let mut state = WatcherState {
            cursor,
            batch: Vec::new(),
            peeked: Some(held),
            last_notified_rev: second.rev().get(),
            lease_pin: WatcherLeasePin::new(Arc::clone(&backend), pin),
        };
        assert!(
            !emit_periodic_progress(&ctx, &mut state, &mut cancel_rx).await,
            "a closed watcher must exit"
        );
        drop(ctx);
        let (item, _permit) = rx.recv().await.unwrap();
        let status = item.unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        assert!(
            rx.recv().await.is_none(),
            "no bookmark after the stream reset"
        );
    }
}
