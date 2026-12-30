//! Type-erased built-in REST watch stream shared across all 64 built-in kinds.
//!
//! Collapses the 64 per-kind `ErasedWatch<K, W>` monomorphizations into one
//! `ErasedWatch<W>` parameterized solely by the store cursor `W`. On idle
//! `LoopbackWatch` progress ticks ([`RestWatch::progress_bookmark_meta_at`]),
//! returns a bodyless bookmark frame directly from [`WatchCore`] without
//! constructing or serializing a per-kind bookmark object.

use core::task::{Context, Poll};
use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;

use rk_api_meta::ListMeta;
use rk_store_api::{Revision, WatchCursor};
use rk_wire::{EventType, IncludeObject, ScratchBuf, TableOptions, Target, WireFormat};

use super::{
    RestWatch, SCRATCH, WatchOut, encode_event, error_out_in, frame_json_in_stage,
    frame_msg_in_stage, frame_proto_in_stage,
};
use crate::erased::{DynApiObj, ErasedObj, KindOps};
use crate::error::{ApiError, ApiResult};
use crate::pipeline::{Clock, rv_string};
use crate::watch::{ErasedWatchItem, INITIAL_EVENTS_END, PolledErasedWatch, WatchCore};
use crate::watch_cache::{
    CachedFrame, WatchCacheKey, WatchCacheSubject, WatchCacheTarget, WatchFrameCache, copy_short,
};

fn frame_erased_in_stage(
    event: EventType,
    obj: &dyn DynApiObj,
    format: WireFormat,
) -> ApiResult<CachedFrame> {
    let encode = |out: &mut Vec<u8>| -> ApiResult<()> {
        SCRATCH
            .with(|cell| {
                let mut fresh = ScratchBuf::new();
                let mut guard = cell.try_borrow_mut();
                let tmp = guard.as_deref_mut().unwrap_or(&mut fresh);
                let r = obj.encode_wire(format, false, out, tmp);
                tmp.reset();
                r
            })
            .map_err(|e| ApiError::wire(&e))
    };
    if format == WireFormat::Protobuf {
        frame_proto_in_stage(event, encode)
    } else {
        frame_json_in_stage(event, encode)
    }
}

fn frame_erased_partial_in_stage(
    event: EventType,
    obj: &dyn DynApiObj,
    meta_version: rk_wire::MetaVersion,
    format: WireFormat,
) -> ApiResult<CachedFrame> {
    if format == WireFormat::Protobuf {
        frame_proto_in_stage(event, |out| {
            obj.encode_partial_protobuf(meta_version, out)
                .map_err(|e| ApiError::wire(&e))
        })
    } else {
        frame_json_in_stage(event, |out| {
            obj.encode_partial_json(meta_version, out)
                .map_err(|e| ApiError::wire(&e))
        })
    }
}

fn bookmark_object_erased(ops: &KindOps, rev: Revision, initial_events_end: bool) -> ErasedObj {
    let mut b = (ops.default_obj)();
    b.stamp_type_meta();
    let m = b.meta_mut();
    m.resource_version = rv_string(rev);
    if initial_events_end {
        let mut a = BTreeMap::new();
        a.insert(INITIAL_EVENTS_END.to_owned(), "true".to_owned());
        m.annotations = Some(a);
    }
    b
}

/// Erases a built-in watch into encoded frames in the negotiated target
/// (object, `Table`, or `PartialObjectMetadata`), sharing one compiled state
/// machine across all 64 built-in kinds.
pub(super) struct ErasedWatch<W> {
    core: WatchCore<W>,
    ops: &'static KindOps,
    format: WireFormat,
    target: Target,
    table: TableOptions,
    clock: Arc<dyn Clock>,
    cache: Arc<WatchFrameCache>,
}

impl<W: WatchCursor> ErasedWatch<W> {
    pub(super) fn new(
        core: WatchCore<W>,
        ops: &'static KindOps,
        format: WireFormat,
        target: Target,
        table: TableOptions,
        clock: Arc<dyn Clock>,
        cache: Arc<WatchFrameCache>,
    ) -> Self {
        Self {
            core,
            ops,
            format,
            target,
            table,
            clock,
            cache,
        }
    }

    fn current_cache_target(
        &mut self,
        bookmark: bool,
        end: bool,
    ) -> (WatchCacheTarget, IncludeObject) {
        let now_unix = if self.target == Target::Table {
            let now = self.clock.now().unix_seconds();
            self.table.now_unix = now;
            now
        } else {
            0
        };
        let table_no_headers = self.table.no_headers;
        let table_include = if bookmark && end && self.table.include_object == IncludeObject::None {
            IncludeObject::Metadata
        } else {
            self.table.include_object
        };
        let cache_target = match self.target {
            Target::Object => WatchCacheTarget::Object,
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                WatchCacheTarget::Partial(self.table.meta_version)
            }
            Target::Table => WatchCacheTarget::Table {
                meta_version: self.table.meta_version,
                include_object: table_include,
                no_headers: table_no_headers,
                now_unix,
            },
        };
        (cache_target, table_include)
    }

    fn encode_obj(
        &mut self,
        event: EventType,
        o: &mut ErasedObj,
        bookmark: bool,
        end: bool,
        raw_meta: Option<crate::watch::RawWatchMeta>,
    ) -> WatchOut {
        let f = self.format;
        let (cache_target, table_include) = self.current_cache_target(bookmark, end);
        let raw_cache_key = (!bookmark && event != EventType::Error)
            .then_some(raw_meta)
            .flatten()
            .map(|rm| WatchCacheKey {
                subject: WatchCacheSubject::BuiltinRaw {
                    resource: self.ops.def.id,
                    key: rm.key,
                    entry_mod_rev: rm.entry_mod_rev,
                    event_rev: rm.event_rev,
                    service_ip_mode: rm.service_ip_mode,
                },
                event,
                format: f,
                target: cache_target,
            });
        let cache_key = if bookmark {
            o.meta()
                .resource_version
                .parse::<u64>()
                .ok()
                .map(|rev| WatchCacheKey {
                    subject: WatchCacheSubject::BuiltinBookmark {
                        resource: self.ops.def.id,
                        rev,
                        initial_events_end: end,
                    },
                    event,
                    format: f,
                    target: cache_target,
                })
        } else if event != EventType::Error {
            o.meta()
                .resource_version
                .parse::<u64>()
                .ok()
                .and_then(|mod_rev| {
                    let (uid, uid_len) = copy_short::<40>(&o.meta().uid)?;
                    Some(WatchCacheKey {
                        subject: WatchCacheSubject::Builtin {
                            resource: self.ops.def.id,
                            uid,
                            uid_len,
                            mod_rev,
                        },
                        event,
                        format: f,
                        target: cache_target,
                    })
                })
        } else {
            None
        };
        if let Some(ref key) = cache_key {
            if let Some(hit) = self.cache.get(key) {
                if let Some(rk) = raw_cache_key {
                    self.cache.insert(rk, hit.clone());
                }
                if self.target == Target::Table {
                    self.table.no_headers = true;
                }
                return hit.into_watch_out(
                    event,
                    core::mem::take(&mut o.meta_mut().resource_version),
                    end,
                );
            }
        }
        let frame = match self.target {
            Target::Object => frame_erased_in_stage(event, &**o, f),
            Target::Table => {
                let t = if bookmark {
                    let meta = ListMeta {
                        resource_version: o.meta().resource_version.clone(),
                        ..ListMeta::default()
                    };
                    let mut opts = self.table;
                    opts.include_object = table_include;
                    o.table_bookmark(&meta, &opts)
                } else {
                    o.table_one(&self.table)
                };
                let framed = match t {
                    Ok(t) => frame_msg_in_stage(event, &t, f),
                    Err(e) => return error_out_in(&ApiError::wire(&e), f),
                };
                self.table.no_headers = true;
                framed
            }
            Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                frame_erased_partial_in_stage(event, &**o, self.table.meta_version, f)
            }
        };
        match frame {
            Ok(framed) => {
                if let Some(rk) = raw_cache_key {
                    self.cache.insert(rk, framed.clone());
                } else if let Some(key) = cache_key {
                    self.cache.insert(key, framed.clone());
                }
                framed.into_watch_out(
                    event,
                    core::mem::take(&mut o.meta_mut().resource_version),
                    end,
                )
            }
            Err(e) => error_out_in(&e, f),
        }
    }

    fn encode_item(
        &mut self,
        item: ErasedWatchItem,
        raw_meta: Option<crate::watch::RawWatchMeta>,
    ) -> WatchOut {
        match item {
            ErasedWatchItem::Added(mut o) => {
                self.encode_obj(EventType::Added, &mut o, false, false, raw_meta)
            }
            ErasedWatchItem::Modified(mut o) => {
                self.encode_obj(EventType::Modified, &mut o, false, false, raw_meta)
            }
            ErasedWatchItem::Deleted(mut o) => {
                self.encode_obj(EventType::Deleted, &mut o, false, false, raw_meta)
            }
            ErasedWatchItem::Bookmark {
                rev,
                initial_events_end,
            } => {
                let mut b = bookmark_object_erased(self.ops, rev, initial_events_end);
                self.encode_obj(EventType::Bookmark, &mut b, true, initial_events_end, None)
            }
            ErasedWatchItem::Error(s) => {
                encode_event(EventType::Error, &*s, String::new(), false, self.format)
            }
        }
    }

    fn poll_inner_cached(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
        let target = self.target;
        let format = self.format;
        let table = self.table;
        let clock = &self.clock;
        let cache = &self.cache;
        let ops = self.ops;
        let mut table_hit = false;
        let polled = self.core.poll_erased_with_probe(cx, ops, |event, rm| {
            let now_unix = if target == Target::Table {
                clock.now().unix_seconds()
            } else {
                0
            };
            let cache_target = match target {
                Target::Object => WatchCacheTarget::Object,
                Target::PartialObjectMetadata | Target::PartialObjectMetadataList => {
                    WatchCacheTarget::Partial(table.meta_version)
                }
                Target::Table => WatchCacheTarget::Table {
                    meta_version: table.meta_version,
                    include_object: table.include_object,
                    no_headers: table.no_headers,
                    now_unix,
                },
            };
            let key = WatchCacheKey {
                subject: WatchCacheSubject::BuiltinRaw {
                    resource: ops.def.id,
                    key: rm.key.clone(),
                    entry_mod_rev: rm.entry_mod_rev,
                    event_rev: rm.event_rev,
                    service_ip_mode: rm.service_ip_mode,
                },
                event,
                format,
                target: cache_target,
            };
            let hit = cache.get(&key)?;
            if target == Target::Table {
                table_hit = true;
            }
            Some(hit.into_watch_out(event, rm.event_rev.to_string(), false))
        });
        if table_hit {
            self.table.no_headers = true;
        }
        match polled {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Ready(Some(PolledErasedWatch::Cached(out))) => Poll::Ready(Some(out)),
            Poll::Ready(Some(PolledErasedWatch::Item(item, raw_meta))) => {
                Poll::Ready(Some(self.encode_item(item, raw_meta)))
            }
        }
    }

    fn progress_bookmark_meta(&self) -> Option<WatchOut> {
        if !self.core.bookmarks_allowed() {
            return None;
        }
        Some(WatchOut {
            event: EventType::Bookmark,
            body: Bytes::new(),
            framed: Bytes::new(),
            resource_version: rv_string(self.core.last_revision()),
            initial_events_end: false,
        })
    }
}

impl<W: WatchCursor> RestWatch for ErasedWatch<W> {
    fn poll_out(&mut self, cx: &mut Context<'_>) -> Poll<Option<WatchOut>> {
        self.poll_inner_cached(cx)
    }

    fn progress_bookmark(&mut self) -> Option<WatchOut> {
        if !self.core.bookmarks_allowed() {
            return None;
        }
        let rev = self.core.last_revision();
        Some(self.encode_item(
            ErasedWatchItem::Bookmark {
                rev,
                initial_events_end: false,
            },
            None,
        ))
    }

    fn progress_bookmark_at(&mut self, progress: Revision) -> Option<WatchOut> {
        if !self.core.can_observe_progress() {
            return self.progress_bookmark();
        }
        let mut cx = Context::from_waker(core::task::Waker::noop());
        match self.poll_inner_cached(&mut cx) {
            Poll::Ready(Some(out)) => return Some(out),
            Poll::Ready(None) => return None,
            Poll::Pending => {}
        }
        self.core.observe_progress(progress);
        self.progress_bookmark()
    }

    fn progress_bookmark_meta_at(&mut self, progress: Revision) -> Option<WatchOut> {
        if !self.core.can_observe_progress() {
            return self.progress_bookmark_meta();
        }
        let mut cx = Context::from_waker(core::task::Waker::noop());
        match self.poll_inner_cached(&mut cx) {
            Poll::Ready(Some(out)) => return Some(out),
            Poll::Ready(None) => return None,
            Poll::Pending => {}
        }
        self.core.observe_progress(progress);
        self.progress_bookmark_meta()
    }

    fn initial_events_done(&self) -> bool {
        self.core.initial_events_done()
    }

    fn is_waiting_fresh(&self) -> bool {
        self.core.is_waiting_fresh()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use rk_api_core::ConfigMap;
    use rk_client_api::Identity;
    use rk_wire::Method;

    use crate::pipeline::{ApiPipeline, WriteOpts};
    use crate::rest::{RestReply, RestRequest};

    #[tokio::test]
    async fn progress_bookmark_meta_at_advances_rv_without_serializing_body_and_drains_queued_events()
     {
        let pipe = ApiPipeline::new(rk_mvcc_cacher::MvccCacher::new());
        let id = Identity::new("system:admin");
        let w = WriteOpts::new(&id, false);

        // Open a ConfigMap watch at current RV with bookmarks enabled.
        let reply = pipe
            .handle(&RestRequest {
                method: Method::Get,
                target: "/api/v1/namespaces/default/configmaps?watch=true&allowWatchBookmarks=true&resourceVersion=0",
                accept: "application/json",
                content_type: "",
                body: &[],
                identity: &id,
                user_agent: "test",
                raw_items: false,
                if_none_match: "",
                accept_encoding: "",
            })
            .await;
        let RestReply::Watch(mut watch) = reply else {
            panic!("expected watch reply");
        };

        // Drain initial snapshot (empty).
        let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
        assert!(watch.stream.poll_out(&mut cx).is_pending());

        // Write an unrelated Secret so store revision advances while ConfigMap watch stays idle.
        let mut sec = rk_api_core::Secret::default();
        sec.metadata.name = "other".to_owned();
        let created_sec = pipe.create("default", sec, &w).await.unwrap();
        let rev_secret = rk_store_api::Revision(
            created_sec
                .metadata
                .resource_version
                .parse::<u64>()
                .unwrap(),
        );

        // Bodyless metadata bookmark advances to rev_secret with empty body/framed bytes.
        let meta_bm = watch
            .stream
            .progress_bookmark_meta_at(rev_secret)
            .expect("bookmark");
        assert_eq!(meta_bm.event, rk_wire::EventType::Bookmark);
        assert_eq!(meta_bm.resource_version, rev_secret.get().to_string());
        assert!(!meta_bm.initial_events_end);
        assert!(meta_bm.body.is_empty());
        assert!(meta_bm.framed.is_empty());

        // Wire HTTP progress_bookmark_at still produces full serialized JSON body.
        let wire_bm = watch
            .stream
            .progress_bookmark_at(rev_secret)
            .expect("wire bookmark");
        assert_eq!(wire_bm.event, rk_wire::EventType::Bookmark);
        assert_eq!(wire_bm.resource_version, rev_secret.get().to_string());
        assert!(!wire_bm.body.is_empty());
        assert!(!wire_bm.framed.is_empty());

        // A queued ConfigMap event MUST be drained before any progress bookmark.
        let mut cm = ConfigMap::default();
        cm.metadata.name = "cm1".to_owned();
        let created_cm = pipe.create("default", cm, &w).await.unwrap();
        let rev_cm =
            rk_store_api::Revision(created_cm.metadata.resource_version.parse::<u64>().unwrap());
        let ev = watch
            .stream
            .progress_bookmark_meta_at(rev_cm)
            .expect("queued event");
        assert_eq!(ev.event, rk_wire::EventType::Added);
        assert_eq!(ev.resource_version, rev_cm.get().to_string());
        assert!(!ev.body.is_empty());
    }
}
