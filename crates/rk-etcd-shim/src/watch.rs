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

struct ProgressBarrier {
    barrier_rev: u64,
    done_tx: oneshot::Sender<()>,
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
        let charge = resp
            .encoded_len()
            .clamp(1, MAX_STREAM_OUTBOUND_BYTES)
            .min(u32::MAX as usize) as u32;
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
        let charge = resp
            .encoded_len()
            .clamp(1, MAX_STREAM_OUTBOUND_BYTES)
            .min(u32::MAX as usize) as u32;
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
    mut inbound: Streaming<WatchRequest>,
) -> WatchResponseStream {
    let (out_tx, out_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);
    let sink = OutboundSink::new(out_tx);

    let shutdown = backend.shutdown_requested();
    tokio::spawn(async move {
        let mut watchers: BTreeMap<i64, ActiveWatcher> = BTreeMap::new();
        let mut next_auto_id: i64 = 0;
        tokio::pin!(shutdown);

        loop {
            let next_req = tokio::select! {
                biased;
                _ = sink.closed() => break,
                // Server shutdown: end the response stream so the connection drains.
                () = &mut shutdown => break,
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
                    handle_stream_progress(&backend, &sink, &mut watchers).await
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
    });

    WatchResponseStream { rx: out_rx }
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

    for done_rx in waiters {
        tokio::select! {
            biased;
            _ = sink.closed() => return false,
            _ = done_rx => {}
        }
    }

    sink.send(WatchResponse {
        header: Some(backend.header(barrier_rev)),
        watch_id: -1,
        created: false,
        canceled: false,
        compact_revision: 0,
        cancel_reason: String::new(),
        fragment: false,
        events: Vec::new(),
    })
    .await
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
    if start_revision <= 0 {
        return Ok((Revision(head), head.saturating_add(1)));
    }
    let sr = start_revision as u64;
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

async fn handle_create<S: KvStore>(
    backend: &Arc<EtcdBackend<S>>,
    sink: &OutboundSink,
    watchers: &mut BTreeMap<i64, ActiveWatcher>,
    next_auto_id: &mut i64,
    creq: WatchCreateRequest,
) -> bool {
    // Reap any watchers that already terminated (e.g. compaction/overflow)
    // before checking for duplicate watch IDs.
    watchers.retain(|_, w| !w.handle.is_finished());

    // Stock etcd normalizes empty watch key to `b"\0"`.
    let norm_key: &[u8] = if creq.key.is_empty() {
        b"\0"
    } else {
        &creq.key
    };

    let range = match KeyRange::classify(norm_key, &creq.range_end) {
        Ok(KeyRange::Empty) => {
            return send_create_rejected(backend, sink, error::MSG_EMPTY_WATCHER_RANGE).await;
        }
        Ok(r) => r,
        Err(_) => {
            return send_create_rejected(backend, sink, error::MSG_EMPTY_KEY).await;
        }
    };

    let watch_id = if creq.watch_id == 0 {
        let mut id = *next_auto_id;
        while watchers.contains_key(&id) {
            id += 1;
        }
        *next_auto_id = id + 1;
        id
    } else {
        if watchers.contains_key(&creq.watch_id) {
            return send_create_rejected(backend, sink, error::MSG_DUPLICATE_WATCH_ID).await;
        }
        creq.watch_id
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
            return sink
                .send(WatchResponse {
                    header: Some(backend.current_header()),
                    watch_id,
                    created: false,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: err.to_string(),
                    fragment: false,
                    events: Vec::new(),
                })
                .await;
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
            last_notified_rev: head,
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
/// first event of a NEW revision, stashing it in `peeked`.
///
/// If the cursor errors (e.g. compaction / overflow) while accumulating events
/// for `last_rev`, any incomplete trailing events belonging to `last_rev` are
/// discarded so callers only ever emit previously *completed* revisions before
/// sending the watch cancellation.
fn drain_complete_revisions<C: WatchCursor>(
    cursor: &mut C,
    batch: &mut Vec<WatchEvent>,
    peeked: &mut Option<WatchEvent>,
) -> Option<StoreError> {
    let mut last_rev = batch.last()?.rev();
    loop {
        match cursor.try_next() {
            Ok(Some(ev)) => {
                let rev = ev.rev();
                if batch.len() >= EVENT_BATCH_SIZE && rev != last_rev {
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
                match flush_to_barrier(
                    &ctx,
                    &mut state,
                    barrier.barrier_rev,
                    None,
                    &mut cancel_rx,
                ).await {
                    FlushOutcome::CaughtUp => {
                        // Stream progress waiter may already have disconnected.
                        #[allow(clippy::let_underscore_must_use)]
                        let _ = barrier.done_tx.send(());
                    }
                    FlushOutcome::Canceled => {
                        #[allow(clippy::let_underscore_must_use)]
                        let _ = barrier.done_tx.send(());
                        emit_canceled(&ctx).await;
                        return;
                    }
                    FlushOutcome::Terminated | FlushOutcome::ChunkLimit => {
                        #[allow(clippy::let_underscore_must_use)]
                        let _ = barrier.done_tx.send(());
                        return;
                    }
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

async fn flush_to_barrier<S: KvStore>(
    ctx: &WatcherCtx<S>,
    state: &mut WatcherState<S>,
    barrier_rev: u64,
    max_chunks: Option<usize>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> FlushOutcome {
    let mut chunks = 0usize;
    loop {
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

        state.batch.clear();
        state.batch.push(first);
        let overflow_err =
            drain_complete_revisions(&mut state.cursor, &mut state.batch, &mut state.peeked);
        let past_barrier = state
            .batch
            .last()
            .is_some_and(|e| e.rev().get() > barrier_rev);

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
        if past_barrier {
            state.lease_pin.advance(barrier_rev);
            return FlushOutcome::CaughtUp;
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
                    key: prev.key.to_vec(),
                    create_revision: 0,
                    mod_revision: del_rev.get() as i64,
                    version: 0,
                    value: Vec::new(),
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
    let mut out_events: Vec<mvccpb::Event> = Vec::new();
    let mut out_bytes = 0usize;
    let mut out_max_rev = 0u64;

    let mut i = 0usize;
    while i < batch.len() {
        let rev = batch[i].rev().get();
        let mut rev_events = Vec::new();
        let mut rev_bytes = 0usize;
        while i < batch.len() && batch[i].rev().get() == rev {
            if let Some(proto_ev) = convert_watch_event(ctx, &batch[i], last_notified_rev) {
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
            out_events.extend(rev_events);
            out_bytes = out_bytes.saturating_add(rev_bytes);
            out_max_rev = out_max_rev.max(rev);
        } else {
            // Single revision alone exceeds `max_response_bytes`: emit non-final
            // chunks with `fragment: true` and the final chunk with `fragment: false`.
            let chunks = split_single_revision_chunks(rev_events, max_response_bytes);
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
        other => {
            let _ = ctx
                .sink
                .send(WatchResponse {
                    header: Some(ctx.backend.current_header()),
                    watch_id: ctx.watch_id,
                    created: false,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: other.to_string(),
                    fragment: false,
                    events: Vec::new(),
                })
                .await;
        }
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
        compact_revision: compact_rev as i64,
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
            .revision as u64;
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
            .revision as u64;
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
            .revision as u64;

        // Compact to r3 BEFORE draining the watcher cursor!
        backend
            .compact(CompactionRequest {
                revision: r3 as i64,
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
        assert_eq!(resp.events[0].kv.as_ref().unwrap().mod_revision, r1 as i64);
        assert_eq!(resp.events[0].kv.as_ref().unwrap().lease, 77);
        assert_eq!(resp.events[1].kv.as_ref().unwrap().mod_revision, r2 as i64);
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
            .revision as u64;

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
            .revision as u64;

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

        let mut responses = Vec::new();
        while let Some((item, _permit)) = rx.recv().await {
            responses.push(item.unwrap());
        }
        assert_eq!(
            responses.len(),
            1,
            "must emit ONLY cancellation, 0 partial events: {responses:?}"
        );
        assert!(responses[0].events.is_empty());
        assert!(responses[0].canceled);
        assert_eq!(responses[0].compact_revision, ov_rev as i64);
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
            .revision as u64;
        let first = cursor.try_next().unwrap().unwrap();
        assert_eq!(first.rev().get(), txn_rev);

        let ov_rev = backend
            .txn(make_overflow_txn("/b/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision as u64;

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

        let mut responses = Vec::new();
        while let Some((item, _permit)) = rx.recv().await {
            responses.push(item.unwrap());
        }
        assert_eq!(
            responses.len(),
            1,
            "flush_to_barrier must emit ONLY cancellation, 0 partial events: {responses:?}"
        );
        assert!(responses[0].events.is_empty());
        assert!(responses[0].canceled);
        assert_eq!(responses[0].compact_revision, ov_rev as i64);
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
            .revision as u64;
        let r2 = backend
            .txn(make_65_put_txn("/m/"))
            .await
            .unwrap()
            .header
            .unwrap()
            .revision as u64;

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
        let err = drain_complete_revisions(&mut cursor, &mut batch, &mut peeked);
        assert!(matches!(err, Some(StoreError::Compacted { .. })));
        assert_eq!(batch.len(), 1, "completed rev r1 kept, partial r2 dropped");
        assert_eq!(batch[0].rev().get(), r1);
    }
}
