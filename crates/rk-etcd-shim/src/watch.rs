//! Bidirectional streaming etcd v3 `Watch` implementation over any [`KvStore`].
//!
//! Supports multiple concurrent `watch_id`s per stream, `CreateRequest`,
//! `CancelRequest`, `ProgressRequest`, `prev_kv`, `NOPUT`/`NODELETE` filters,
//! `progress_notify`, future `start_revision`, historical catch-up, and
//! deterministic `compact_revision` cancellation on compaction or slow-consumer
//! overflow.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use rk_store_api::{INITIAL_REVISION, KvStore, Revision, StoreError, WatchCursor, WatchEvent};
use tokio::sync::{mpsc, oneshot};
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

/// Bounded outbound channel capacity per gRPC Watch stream.
const OUTBOUND_CHANNEL_CAPACITY: usize = 1024;
/// Maximum events coalesced into a single `WatchResponse` batch.
const EVENT_BATCH_SIZE: usize = 64;

struct ActiveWatcher {
    cancel_tx: Option<oneshot::Sender<()>>,
    progress_tx: mpsc::Sender<()>,
    handle: JoinHandle<()>,
}

/// Drive a single bidirectional `/etcdserverpb.Watch/Watch` stream.
pub fn spawn_watch_stream<S: KvStore>(
    backend: Arc<EtcdBackend<S>>,
    mut inbound: Streaming<WatchRequest>,
) -> mpsc::Receiver<Result<WatchResponse, Status>> {
    let (out_tx, out_rx) = mpsc::channel(OUTBOUND_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        let mut watchers: HashMap<i64, ActiveWatcher> = HashMap::new();
        let mut next_auto_id: i64 = 0;

        while let Ok(Some(req)) = inbound.message().await {
            match req.request_union {
                Some(RequestUnion::CreateRequest(creq)) => {
                    handle_create(&backend, &out_tx, &mut watchers, &mut next_auto_id, creq).await;
                }
                Some(RequestUnion::CancelRequest(cancel)) => {
                    if let Some(mut active) = watchers.remove(&cancel.watch_id) {
                        if let Some(tx) = active.cancel_tx.take() {
                            let _ = tx.send(());
                        }
                        let _ = active.handle.await;
                    }
                }
                Some(RequestUnion::ProgressRequest(_)) => {
                    // Prune finished watcher handles and trigger progress on active ones.
                    watchers.retain(|_, w| !w.handle.is_finished());
                    for active in watchers.values() {
                        let _ = active.progress_tx.try_send(());
                    }
                }
                None => {}
            }
        }

        // Client disconnected: stop all child watcher tasks promptly so no
        // `KvStore::Watch` cursors leak.
        for (_, active) in watchers {
            active.handle.abort();
        }
    });

    out_rx
}

async fn handle_create<S: KvStore>(
    backend: &Arc<EtcdBackend<S>>,
    out_tx: &mpsc::Sender<Result<WatchResponse, Status>>,
    watchers: &mut HashMap<i64, ActiveWatcher>,
    next_auto_id: &mut i64,
    creq: WatchCreateRequest,
) {
    // Reap any watchers that already terminated (e.g. compaction/overflow)
    // before checking for duplicate watch IDs.
    watchers.retain(|_, w| !w.handle.is_finished());

    let range = match KeyRange::classify(&creq.key, &creq.range_end) {
        Ok(r) => r,
        Err(_) => {
            let _ = out_tx
                .send(Ok(WatchResponse {
                    header: Some(backend.current_header()),
                    watch_id: -1,
                    created: true,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: error::MSG_EMPTY_KEY.to_owned(),
                    fragment: false,
                    events: Vec::new(),
                }))
                .await;
            return;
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
            let _ = out_tx
                .send(Ok(WatchResponse {
                    header: Some(backend.current_header()),
                    watch_id: -1,
                    created: true,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: error::MSG_DUPLICATE_WATCH_ID.to_owned(),
                    fragment: false,
                    events: Vec::new(),
                }))
                .await;
            return;
        }
        creq.watch_id
    };

    let head = backend.store().current_revision().get();
    let compacted = backend.store().compacted_revision().get();
    let explicit_compact = backend.explicit_compact_rev();

    // Determine inclusive `min_event_rev` (etcd `start_revision`) and exclusive
    // `from_rev` for `KvStore::subscribe` (which replays events `> from_rev`).
    let subscribe_plan: Result<(Revision, u64), u64> = if creq.start_revision <= 0 {
        Ok((Revision(head), head.saturating_add(1)))
    } else {
        let sr = creq.start_revision as u64;
        if sr < compacted {
            Err(compacted)
        } else if sr == compacted {
            // At genesis (`INITIAL_REVISION`) with no explicit compaction, no
            // write ever occurs at `INITIAL_REVISION`, so `from = INITIAL_REVISION`
            // delivers every event `>= INITIAL_REVISION`.
            if sr == INITIAL_REVISION && explicit_compact == 0 {
                Ok((Revision(INITIAL_REVISION), sr))
            } else {
                Err(compacted)
            }
        } else if sr > head.saturating_add(1) {
            // Future watch: subscribe at `head` and suppress events `< sr`.
            Ok((Revision(head), sr))
        } else {
            Ok((Revision(sr - 1), sr))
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
    if out_tx.send(Ok(created_resp)).await.is_err() {
        return;
    }

    let (from_rev, min_event_rev) = match subscribe_plan {
        Ok(plan) => plan,
        Err(compact_rev) => {
            let _ = send_compacted(backend, out_tx, watch_id, compact_rev).await;
            return;
        }
    };

    let cursor = if range == KeyRange::Empty {
        None
    } else {
        match backend.store().subscribe(range.scan_prefix(), from_rev) {
            Ok(c) => Some(c),
            Err(StoreError::Compacted { compacted, .. }) => {
                let _ = send_compacted(backend, out_tx, watch_id, compacted.get()).await;
                return;
            }
            Err(err) => {
                let _ = out_tx
                    .send(Ok(WatchResponse {
                        header: Some(backend.current_header()),
                        watch_id,
                        created: false,
                        canceled: true,
                        compact_revision: 0,
                        cancel_reason: err.to_string(),
                        fragment: false,
                        events: Vec::new(),
                    }))
                    .await;
                return;
            }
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
            out_tx: out_tx.clone(),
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
}

struct WatcherCtx<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
    out_tx: mpsc::Sender<Result<WatchResponse, Status>>,
    watch_id: i64,
    range: KeyRange,
    min_event_rev: u64,
    prev_kv: bool,
    no_put: bool,
    no_delete: bool,
}

async fn run_watcher<S: KvStore>(
    ctx: WatcherCtx<S>,
    mut cursor: Option<S::Watch>,
    initial_rev: u64,
    progress_notify: bool,
    progress_interval: Duration,
    mut progress_rx: mpsc::Receiver<()>,
    mut cancel_rx: oneshot::Receiver<()>,
) {
    let mut last_notified_rev = initial_rev;
    let mut batch: Vec<WatchEvent> = Vec::with_capacity(EVENT_BATCH_SIZE);
    let mut interval = tokio::time::interval(progress_interval.max(Duration::from_millis(50)));
    // First tick fires immediately; consume it so periodic progress fires after one full interval.
    interval.tick().await;

    loop {
        tokio::select! {
            biased;

            _ = &mut cancel_rx => {
                let _ = ctx.out_tx.send(Ok(WatchResponse {
                    header: Some(ctx.backend.current_header()),
                    watch_id: ctx.watch_id,
                    created: false,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: String::new(),
                    fragment: false,
                    events: Vec::new(),
                })).await;
                return;
            }

            ev_res = next_cursor_event(&mut cursor) => {
                match ev_res {
                    Ok(ev) => {
                        batch.clear();
                        batch.push(ev);
                        let mut overflow_err = None;
                        if let Some(cur) = cursor.as_mut() {
                            if let Err(err) = cur.try_next_batch(&mut batch, EVENT_BATCH_SIZE - 1) {
                                overflow_err = Some(err);
                            }
                        }
                        if !emit_batch(&ctx, &batch, &mut last_notified_rev).await {
                            return;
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

            Some(()) = progress_rx.recv() => {
                if !flush_ready_before_progress(&ctx, &mut cursor, &mut batch, &mut last_notified_rev).await {
                    return;
                }
                let rev = ctx.backend.store().current_revision().get();
                last_notified_rev = last_notified_rev.max(rev);
                if ctx.out_tx.send(Ok(WatchResponse {
                    header: Some(ctx.backend.header(rev)),
                    watch_id: ctx.watch_id,
                    created: false,
                    canceled: false,
                    compact_revision: 0,
                    cancel_reason: String::new(),
                    fragment: false,
                    events: Vec::new(),
                })).await.is_err() {
                    return;
                }
            }

            _ = interval.tick(), if progress_notify => {
                if !flush_ready_before_progress(&ctx, &mut cursor, &mut batch, &mut last_notified_rev).await {
                    return;
                }
                let rev = ctx.backend.store().current_revision().get();
                if rev > last_notified_rev {
                    last_notified_rev = rev;
                    if ctx.out_tx.send(Ok(WatchResponse {
                        header: Some(ctx.backend.header(rev)),
                        watch_id: ctx.watch_id,
                        created: false,
                        canceled: false,
                        compact_revision: 0,
                        cancel_reason: String::new(),
                        fragment: false,
                        events: Vec::new(),
                    })).await.is_err() {
                        return;
                    }
                }
            }
        }
    }
}

async fn next_cursor_event<W: WatchCursor>(
    cursor: &mut Option<W>,
) -> Result<WatchEvent, StoreError> {
    match cursor.as_mut() {
        Some(c) => c.next_event().await,
        None => std::future::pending().await,
    }
}

async fn flush_ready_before_progress<S: KvStore>(
    ctx: &WatcherCtx<S>,
    cursor: &mut Option<S::Watch>,
    batch: &mut Vec<WatchEvent>,
    last_notified_rev: &mut u64,
) -> bool {
    let Some(cur) = cursor.as_mut() else {
        return true;
    };
    loop {
        batch.clear();
        match cur.try_next_batch(batch, EVENT_BATCH_SIZE) {
            Ok(0) => return true,
            Ok(_) => {
                if !emit_batch(ctx, batch, last_notified_rev).await {
                    return false;
                }
            }
            Err(err) => {
                if !batch.is_empty() && !emit_batch(ctx, batch, last_notified_rev).await {
                    return false;
                }
                emit_cursor_error(ctx, err).await;
                return false;
            }
        }
    }
}

async fn emit_batch<S: KvStore>(
    ctx: &WatcherCtx<S>,
    batch: &[WatchEvent],
    last_notified_rev: &mut u64,
) -> bool {
    let mut events = Vec::new();
    let mut max_rev = 0u64;

    for ev in batch {
        let rev = ev.rev().get();
        if rev < ctx.min_event_rev {
            continue;
        }
        match ev {
            WatchEvent::Added { entry } => {
                if ctx.no_put || !ctx.range.matches(&entry.key) {
                    continue;
                }
                max_rev = max_rev.max(rev);
                events.push(mvccpb::Event {
                    r#type: EventType::Put as i32,
                    kv: Some(ctx.backend.entry_to_kv(entry)),
                    prev_kv: None,
                });
            }
            WatchEvent::Modified { entry, prev } => {
                if ctx.no_put || !ctx.range.matches(&entry.key) {
                    continue;
                }
                max_rev = max_rev.max(rev);
                events.push(mvccpb::Event {
                    r#type: EventType::Put as i32,
                    kv: Some(ctx.backend.entry_to_kv(entry)),
                    prev_kv: ctx.prev_kv.then(|| ctx.backend.entry_to_kv(prev)),
                });
            }
            WatchEvent::Deleted { prev, rev: del_rev } => {
                if ctx.no_delete || !ctx.range.matches(&prev.key) {
                    continue;
                }
                max_rev = max_rev.max(del_rev.get());
                events.push(mvccpb::Event {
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
                });
            }
            WatchEvent::Bookmark { rev: bm_rev, .. } => {
                *last_notified_rev = (*last_notified_rev).max(bm_rev.get());
            }
        }
    }

    if events.is_empty() {
        return true;
    }

    let header_rev = max_rev.max(ctx.backend.store().current_revision().get());
    *last_notified_rev = (*last_notified_rev).max(max_rev);

    ctx.out_tx
        .send(Ok(WatchResponse {
            header: Some(ctx.backend.header(header_rev)),
            watch_id: ctx.watch_id,
            created: false,
            canceled: false,
            compact_revision: 0,
            cancel_reason: String::new(),
            fragment: false,
            events,
        }))
        .await
        .is_ok()
}

async fn emit_cursor_error<S: KvStore>(ctx: &WatcherCtx<S>, err: StoreError) {
    match err {
        StoreError::Compacted { compacted, .. } => {
            let _ = send_compacted(&ctx.backend, &ctx.out_tx, ctx.watch_id, compacted.get()).await;
        }
        other => {
            let _ = ctx
                .out_tx
                .send(Ok(WatchResponse {
                    header: Some(ctx.backend.current_header()),
                    watch_id: ctx.watch_id,
                    created: false,
                    canceled: true,
                    compact_revision: 0,
                    cancel_reason: other.to_string(),
                    fragment: false,
                    events: Vec::new(),
                }))
                .await;
        }
    }
}

async fn send_compacted<S: KvStore>(
    backend: &EtcdBackend<S>,
    out_tx: &mpsc::Sender<Result<WatchResponse, Status>>,
    watch_id: i64,
    compact_rev: u64,
) -> bool {
    out_tx
        .send(Ok(WatchResponse {
            header: Some(backend.current_header()),
            watch_id,
            created: false,
            canceled: true,
            compact_revision: compact_rev as i64,
            cancel_reason: error::MSG_COMPACTED.to_owned(),
            fragment: false,
            events: Vec::new(),
        }))
        .await
        .is_ok()
}
