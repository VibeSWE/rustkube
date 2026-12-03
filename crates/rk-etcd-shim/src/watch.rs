//! Bidirectional streaming etcd v3 `Watch` implementation over any [`KvStore`].
//!
//! Supports multiple concurrent `watch_id`s per stream, `CreateRequest`,
//! `CancelRequest`, stream-wide `ProgressRequest` (`watch_id = -1`), `prev_kv`,
//! `NOPUT`/`NODELETE` filters, periodic `progress_notify`, future
//! `start_revision`, historical catch-up including `start_revision == compact_rev`,
//! bounded byte-budgeted outbound backpressure, and immediate half-open cleanup.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use futures_core::Stream;
use prost::Message;
use rk_store_api::{INITIAL_REVISION, KvStore, Revision, StoreError, WatchCursor, WatchEvent};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tonic::{Status, Streaming};

use crate::backend::EtcdBackend;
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

    tokio::spawn(async move {
        let mut watchers: HashMap<i64, ActiveWatcher> = HashMap::new();
        let mut next_auto_id: i64 = 0;

        loop {
            let next_req = tokio::select! {
                biased;
                _ = sink.closed() => break,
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
                            let _ = tx.send(());
                        }
                        let mut handle = active.handle;
                        tokio::select! {
                            biased;
                            _ = sink.closed() => {
                                handle.abort();
                                let _ = handle.await;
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

        // Client disconnected or dropped the response half: abort and await all
        // child watcher tasks promptly so zero `KvStore::Watch` cursors leak.
        for (_, active) in watchers {
            active.handle.abort();
            let _ = active.handle.await;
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
    watchers: &mut HashMap<i64, ActiveWatcher>,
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

async fn handle_create<S: KvStore>(
    backend: &Arc<EtcdBackend<S>>,
    sink: &OutboundSink,
    watchers: &mut HashMap<i64, ActiveWatcher>,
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
            return sink
                .send(WatchResponse {
                    header: Some(backend.current_header()),
                    watch_id: -1,
                    created: true,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: error::MSG_EMPTY_WATCHER_RANGE.to_owned(),
                    fragment: false,
                    events: Vec::new(),
                })
                .await;
        }
        Ok(r) => r,
        Err(_) => {
            return sink
                .send(WatchResponse {
                    header: Some(backend.current_header()),
                    watch_id: -1,
                    created: true,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: error::MSG_EMPTY_KEY.to_owned(),
                    fragment: false,
                    events: Vec::new(),
                })
                .await;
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
            return sink
                .send(WatchResponse {
                    header: Some(backend.current_header()),
                    watch_id: -1,
                    created: true,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: error::MSG_DUPLICATE_WATCH_ID.to_owned(),
                    fragment: false,
                    events: Vec::new(),
                })
                .await;
        }
        creq.watch_id
    };

    let head = backend.read_barrier_revision().await;
    let floor = backend.effective_compact_rev();
    let explicit_compact = backend.explicit_compact_rev();

    // Determine inclusive `min_event_rev` (etcd `start_revision`) and exclusive
    // `from_rev` for `KvStore::subscribe` (which replays events `> from_rev`).
    //
    // Matching stock etcd v3.7.3 (`watcher_group.go:255`), `start_revision == floor`
    // is ALLOWED and replays events committed AT `floor` (only `< floor` is compacted).
    let subscribe_plan: Result<(Revision, u64), u64> = if creq.start_revision <= 0 {
        Ok((Revision(head), head.saturating_add(1)))
    } else {
        let sr = creq.start_revision as u64;
        if sr < floor {
            Err(floor)
        } else if sr == INITIAL_REVISION && explicit_compact == 0 {
            Ok((Revision(INITIAL_REVISION), INITIAL_REVISION))
        } else if sr > head.saturating_add(1) {
            // Future watch: subscribe at `head` and suppress events `< sr`.
            Ok((Revision(head), sr))
        } else {
            Ok((Revision(sr.saturating_sub(1)), sr))
        }
    };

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

    let cursor = match backend.store().subscribe(range.scan_prefix(), from_rev) {
        Ok(c) => c,
        Err(StoreError::Compacted { compacted, .. }) => {
            // If implicit ring compaction evicted `compacted`, the earliest
            // replayable event in `DeltaRing` is `compacted + 1`.
            let report_rev = if min_event_rev == compacted.get() {
                compacted.get().saturating_add(1)
            } else {
                compacted.get().max(floor)
            };
            return send_compacted(backend, sink, watch_id, report_rev).await;
        }
        Err(err) => {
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

    let no_put = creq.filters.contains(&(FilterType::Noput as i32));
    let no_delete = creq.filters.contains(&(FilterType::Nodelete as i32));
    let prev_kv = creq.prev_kv;
    let progress_notify = creq.progress_notify;
    let progress_interval = backend.config().watch_progress_interval;

    let (cancel_tx, cancel_rx) = oneshot::channel();
    let (progress_tx, progress_rx) = mpsc::channel(16);

    let handle = tokio::spawn(run_watcher(
        WatcherCtx {
            backend: Arc::clone(backend),
            sink: sink.clone(),
            watch_id,
            range,
            min_event_rev,
            prev_kv,
            no_put,
            no_delete,
        },
        cursor,
        head,
        progress_notify,
        progress_interval,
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

async fn run_watcher<S: KvStore>(
    ctx: WatcherCtx<S>,
    mut cursor: S::Watch,
    initial_rev: u64,
    progress_notify: bool,
    progress_interval: Duration,
    mut progress_rx: mpsc::Receiver<ProgressBarrier>,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    let mut last_notified_rev = initial_rev;
    let mut batch: Vec<WatchEvent> = Vec::with_capacity(EVENT_BATCH_SIZE);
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
                    &mut cursor,
                    &mut batch,
                    &mut last_notified_rev,
                    barrier.barrier_rev,
                    None,
                    &mut cancel_rx,
                ).await {
                    FlushOutcome::CaughtUp => {
                        let _ = barrier.done_tx.send(());
                    }
                    FlushOutcome::Canceled => {
                        let _ = barrier.done_tx.send(());
                        emit_canceled(&ctx).await;
                        return;
                    }
                    FlushOutcome::Terminated | FlushOutcome::ChunkLimit => {
                        let _ = barrier.done_tx.send(());
                        return;
                    }
                }
            }

            ev_res = cursor.next_event() => {
                match ev_res {
                    Ok(ev) => {
                        batch.clear();
                        batch.push(ev);
                        let mut overflow_err = None;
                        if let Err(err) = cursor.try_next_batch(&mut batch, EVENT_BATCH_SIZE - 1) {
                            overflow_err = Some(err);
                        }
                        match emit_batch(&ctx, &batch, &mut last_notified_rev, &mut cancel_rx).await {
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
                // Sample barrier revision BEFORE draining so progress can NEVER
                // advance past an undelivered write!
                let barrier_rev = ctx.backend.read_barrier_revision().await;
                match flush_to_barrier(
                    &ctx,
                    &mut cursor,
                    &mut batch,
                    &mut last_notified_rev,
                    barrier_rev,
                    Some(MAX_PERIODIC_FLUSH_CHUNKS),
                    &mut cancel_rx,
                ).await {
                    FlushOutcome::CaughtUp => {
                        let rev = last_notified_rev.max(barrier_rev);
                        last_notified_rev = rev;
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
                        match ctx.sink.send_cancellable(resp, &mut cancel_rx).await {
                            SendOutcome::Sent => {}
                            SendOutcome::Canceled => {
                                emit_canceled(&ctx).await;
                                return;
                            }
                            SendOutcome::Closed => return,
                        }
                    }
                    FlushOutcome::ChunkLimit => {
                        // Still catching up under heavy load; yield back to `select!`
                        // without emitting a premature progress notification.
                    }
                    FlushOutcome::Canceled => {
                        emit_canceled(&ctx).await;
                        return;
                    }
                    FlushOutcome::Terminated => return,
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
    cursor: &mut S::Watch,
    batch: &mut Vec<WatchEvent>,
    last_notified_rev: &mut u64,
    barrier_rev: u64,
    max_chunks: Option<usize>,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> FlushOutcome {
    let mut chunks = 0usize;
    loop {
        if let Some(limit) = max_chunks {
            if chunks >= limit {
                return FlushOutcome::ChunkLimit;
            }
        }
        chunks += 1;

        batch.clear();
        match cursor.try_next_batch(batch, EVENT_BATCH_SIZE) {
            Ok(0) => return FlushOutcome::CaughtUp,
            Ok(_) => {
                let past_barrier = batch.last().is_some_and(|e| e.rev().get() > barrier_rev);
                match emit_batch(ctx, batch, last_notified_rev, cancel_rx).await {
                    SendOutcome::Sent => {}
                    SendOutcome::Canceled => return FlushOutcome::Canceled,
                    SendOutcome::Closed => return FlushOutcome::Terminated,
                }
                if past_barrier {
                    return FlushOutcome::CaughtUp;
                }
            }
            Err(err) => {
                if !batch.is_empty() {
                    match emit_batch(ctx, batch, last_notified_rev, cancel_rx).await {
                        SendOutcome::Sent => {}
                        SendOutcome::Canceled => return FlushOutcome::Canceled,
                        SendOutcome::Closed => return FlushOutcome::Terminated,
                    }
                }
                emit_cursor_error(ctx, err).await;
                return FlushOutcome::Terminated;
            }
        }
    }
}

async fn emit_batch<S: KvStore>(
    ctx: &WatcherCtx<S>,
    batch: &[WatchEvent],
    last_notified_rev: &mut u64,
    cancel_rx: &mut oneshot::Receiver<()>,
) -> SendOutcome {
    let mut events = Vec::new();
    let mut chunk_bytes = 0usize;
    let mut max_rev = 0u64;

    for ev in batch {
        let rev = ev.rev().get();
        if rev < ctx.min_event_rev {
            continue;
        }
        let converted = match ev {
            WatchEvent::Added { entry } => {
                if ctx.no_put || !ctx.range.matches(&entry.key) {
                    continue;
                }
                Some(mvccpb::Event {
                    r#type: EventType::Put as i32,
                    kv: Some(ctx.backend.entry_to_kv(entry)),
                    prev_kv: None,
                })
            }
            WatchEvent::Modified { entry, prev } => {
                if ctx.no_put || !ctx.range.matches(&entry.key) {
                    continue;
                }
                Some(mvccpb::Event {
                    r#type: EventType::Put as i32,
                    kv: Some(ctx.backend.entry_to_kv(entry)),
                    prev_kv: ctx.prev_kv.then(|| ctx.backend.entry_to_kv(prev)),
                })
            }
            WatchEvent::Deleted { prev, rev: del_rev } => {
                if ctx.no_delete || !ctx.range.matches(&prev.key) {
                    continue;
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
        };

        if let Some(proto_ev) = converted {
            let ev_bytes = proto_ev.encoded_len();
            // Flush current chunk before exceeding `MAX_WATCH_RESPONSE_BYTES`
            // (never splitting an empty chunk).
            if !events.is_empty() && chunk_bytes.saturating_add(ev_bytes) > MAX_WATCH_RESPONSE_BYTES
            {
                let header_rev = max_rev.max(*last_notified_rev);
                *last_notified_rev = header_rev;
                let resp = WatchResponse {
                    header: Some(ctx.backend.header(header_rev)),
                    watch_id: ctx.watch_id,
                    created: false,
                    canceled: false,
                    compact_revision: 0,
                    cancel_reason: String::new(),
                    fragment: false,
                    events: std::mem::take(&mut events),
                };
                match ctx.sink.send_cancellable(resp, cancel_rx).await {
                    SendOutcome::Sent => {
                        chunk_bytes = 0;
                    }
                    other => return other,
                }
            }
            max_rev = max_rev.max(rev);
            chunk_bytes = chunk_bytes.saturating_add(ev_bytes);
            events.push(proto_ev);
        }
    }

    if events.is_empty() {
        return SendOutcome::Sent;
    }

    // Use `max_rev` (never sampling a newer store head ahead of queued events).
    let header_rev = max_rev.max(*last_notified_rev);
    *last_notified_rev = header_rev;

    let resp = WatchResponse {
        header: Some(ctx.backend.header(header_rev)),
        watch_id: ctx.watch_id,
        created: false,
        canceled: false,
        compact_revision: 0,
        cancel_reason: String::new(),
        fragment: false,
        events,
    };
    ctx.sink.send_cancellable(resp, cancel_rx).await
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
