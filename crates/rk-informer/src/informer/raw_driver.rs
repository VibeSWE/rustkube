//! Non-generic raw watch driver shared across all typed informers.
//!
//! When an [`rk_client_api::RkClient`] reports [`RkClient::watch_typed_uses_raw`],
//! [`RawWatchDriver`] polls the raw [`WatchStream<Item = RawObject>`] directly
//! instead of monomorphizing `MappedWatchStream<S, T>` and `TypedWatchDriver<S, T>`
//! per resource type `T`. Idle polls, periodic progress bookmarks, stream
//! errors, and EOFs all execute one shared non-`T`-generic code path; `T::decode`
//! and typed cache updates run only on `Added`/`Modified`/`Deleted` object events.

use core::pin::Pin;
use core::task::{Context, Poll};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rk_client_api::{ClientError, ClientWatchEvent, RawObject, ResourceObject, WatchStream};

use super::{
    ErasedWatchDriver, InformerInner, InformerRuntime, LivePollOutcome, advance_rv_from_meta,
    is_valid_sync_rv,
};
use crate::clock::ShutdownSignal;
use crate::error::InformerError;
use crate::key::validate_meta_key;
use crate::store::{IndexerStoreCore, StagedSnapshot};

pub(super) trait RawEventApplier: Send + Sync {
    fn apply_watch_list_raw(
        &self,
        is_delete: bool,
        raw: RawObject,
        staged: &mut StagedSnapshot,
    ) -> Result<Option<String>, InformerError>;

    fn apply_live_raw(
        &self,
        is_delete: bool,
        raw: RawObject,
        rv: &mut String,
        shutdown: &ShutdownSignal,
    ) -> LivePollOutcome;
}

impl<T: ResourceObject> RawEventApplier for InformerInner<T> {
    fn apply_watch_list_raw(
        &self,
        is_delete: bool,
        raw: RawObject,
        staged: &mut StagedSnapshot,
    ) -> Result<Option<String>, InformerError> {
        let mut obj = T::decode(&raw.body).map_err(InformerError::from)?;
        if is_delete {
            match validate_meta_key(obj.metadata(), T::is_namespaced()) {
                Ok((ns, name)) => {
                    staged.remove(ns, name);
                    Ok(None)
                }
                Err(e) => Err(e),
            }
        } else {
            self.apply_ingest_transform(&mut obj);
            staged
                .upsert(obj, self.runtime.config.max_objects)
                .map(|()| None)
        }
    }

    fn apply_live_raw(
        &self,
        is_delete: bool,
        raw: RawObject,
        rv: &mut String,
        shutdown: &ShutdownSignal,
    ) -> LivePollOutcome {
        let mut obj = match T::decode(&raw.body) {
            Ok(obj) => obj,
            Err(err) => return LivePollOutcome::WatchError(err),
        };
        self.apply_ingest_transform(&mut obj);
        let arc = Arc::new(obj);
        if is_delete {
            match self
                .store
                .apply_delete_and_capture(Arc::clone(&arc), None, &self.hub)
            {
                Ok((maybe_out, targets)) => {
                    self.runtime
                        .stats
                        .events_processed
                        .fetch_add(1, Ordering::Relaxed);
                    advance_rv_from_meta(rv, arc.metadata().resource_version());
                    if let Some(event) = maybe_out {
                        match self.hub.try_dispatch_to(targets, event, shutdown) {
                            None => LivePollOutcome::Continue { progress: true },
                            Some(pending) => LivePollOutcome::Deferred(Box::new(pending)),
                        }
                    } else {
                        LivePollOutcome::Continue { progress: true }
                    }
                }
                Err(err) => LivePollOutcome::ApplyError(err),
            }
        } else {
            match self.store.apply_upsert_and_capture(&arc, None, &self.hub) {
                Ok((event, targets)) => {
                    self.runtime
                        .stats
                        .events_processed
                        .fetch_add(1, Ordering::Relaxed);
                    advance_rv_from_meta(rv, arc.metadata().resource_version());
                    match self.hub.try_dispatch_to(targets, event, shutdown) {
                        None => LivePollOutcome::Continue { progress: true },
                        Some(pending) => LivePollOutcome::Deferred(Box::new(pending)),
                    }
                }
                Err(err) => LivePollOutcome::ApplyError(err),
            }
        }
    }
}

pub(super) struct RawWatchDriver<'a, S> {
    stream: S,
    runtime: &'a InformerRuntime,
    store_core: &'a IndexerStoreCore,
    applier: &'a dyn RawEventApplier,
}

impl<'a, S> RawWatchDriver<'a, S> {
    #[inline]
    pub(super) fn new(
        stream: S,
        runtime: &'a InformerRuntime,
        store_core: &'a IndexerStoreCore,
        applier: &'a dyn RawEventApplier,
    ) -> Self {
        Self {
            stream,
            runtime,
            store_core,
            applier,
        }
    }
}

impl<S> ErasedWatchDriver for RawWatchDriver<'_, S>
where
    S: WatchStream<Item = RawObject> + Unpin,
{
    fn poll_watch_list(
        &mut self,
        cx: &mut Context<'_>,
        staged: &mut StagedSnapshot,
    ) -> Poll<Option<Result<Option<String>, InformerError>>> {
        let ev = match Pin::new(&mut self.stream).poll_next_event(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(InformerError::from(err)))),
            Poll::Ready(Some(Ok(ev))) => ev,
        };
        let res = match ev {
            ClientWatchEvent::Added(raw) | ClientWatchEvent::Modified(raw) => {
                self.applier.apply_watch_list_raw(false, raw, staged)
            }
            ClientWatchEvent::Deleted(raw) => self.applier.apply_watch_list_raw(true, raw, staged),
            ClientWatchEvent::Bookmark {
                resource_version,
                initial_events_end,
            } => {
                self.runtime
                    .stats
                    .bookmarks_received
                    .fetch_add(1, Ordering::Relaxed);
                if initial_events_end {
                    if !is_valid_sync_rv(&resource_version) {
                        Err(InformerError::watch_list_protocol(format!(
                            "watch-list initial-events-end bookmark returned invalid resourceVersion {resource_version:?}"
                        )))
                    } else {
                        Ok(Some(resource_version))
                    }
                } else {
                    Ok(None)
                }
            }
            ClientWatchEvent::Error(status) => {
                Err(InformerError::from(ClientError::from_status(*status)))
            }
        };
        Poll::Ready(Some(res))
    }

    fn poll_live(
        &mut self,
        cx: &mut Context<'_>,
        rv: &mut String,
        shutdown: &ShutdownSignal,
    ) -> Poll<Option<LivePollOutcome>> {
        let ev = match Pin::new(&mut self.stream).poll_next_event(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Ready(Some(Err(err))) => {
                return Poll::Ready(Some(LivePollOutcome::WatchError(err)));
            }
            Poll::Ready(Some(Ok(ev))) => ev,
        };
        let out = match ev {
            ClientWatchEvent::Added(raw) | ClientWatchEvent::Modified(raw) => {
                self.applier.apply_live_raw(false, raw, rv, shutdown)
            }
            ClientWatchEvent::Deleted(raw) => self.applier.apply_live_raw(true, raw, rv, shutdown),
            ClientWatchEvent::Bookmark {
                resource_version, ..
            } => {
                self.runtime
                    .stats
                    .bookmarks_received
                    .fetch_add(1, Ordering::Relaxed);
                if is_valid_sync_rv(&resource_version) {
                    advance_rv_from_meta(rv, &resource_version);
                    self.store_core.update_resource_version(&resource_version);
                    LivePollOutcome::Continue { progress: true }
                } else {
                    LivePollOutcome::Continue { progress: false }
                }
            }
            ClientWatchEvent::Error(status) => {
                LivePollOutcome::WatchError(ClientError::from_status(*status))
            }
        };
        Poll::Ready(Some(out))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::collections::VecDeque;

    use rk_api_meta::ObjectMeta;
    use rk_client_api::{ContentFormat, EncodedBody, GroupVersionKind, GroupVersionResource};

    use super::*;
    use crate::clock::ShutdownController;
    use crate::informer::{InformerConfig, SharedIndexInformer};

    #[derive(Clone, Debug, Default, PartialEq)]
    struct DummyObj {
        metadata: ObjectMeta,
    }

    impl ResourceObject for DummyObj {
        fn gvr() -> GroupVersionResource {
            GroupVersionResource::new("", "v1", "dummies")
        }

        fn gvk() -> GroupVersionKind {
            GroupVersionKind::new("", "v1", "Dummy")
        }

        fn is_namespaced() -> bool {
            true
        }

        fn metadata(&self) -> &ObjectMeta {
            &self.metadata
        }

        fn metadata_mut(&mut self) -> &mut ObjectMeta {
            &mut self.metadata
        }

        fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
            let text =
                core::str::from_utf8(&body.bytes).map_err(|e| ClientError::codec(e.to_string()))?;
            let (ns, rest) = text
                .split_once('/')
                .ok_or_else(|| ClientError::codec("bad dummy encoding"))?;
            let (name, rv) = rest
                .split_once('@')
                .ok_or_else(|| ClientError::codec("bad dummy rv"))?;
            let m = ObjectMeta {
                namespace: ns.to_owned(),
                name: name.to_owned(),
                resource_version: rv.to_owned(),
                ..ObjectMeta::default()
            };
            Ok(Self { metadata: m })
        }

        fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
            Ok(EncodedBody::new(
                format,
                format!(
                    "{}/{}@{}",
                    self.metadata.namespace, self.metadata.name, self.metadata.resource_version
                )
                .into_bytes(),
            ))
        }
    }

    struct VecRawStream(VecDeque<Result<ClientWatchEvent<RawObject>, ClientError>>);

    impl WatchStream for VecRawStream {
        type Item = RawObject;

        fn poll_next_event(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<ClientWatchEvent<RawObject>, ClientError>>> {
            match self.0.pop_front() {
                Some(item) => Poll::Ready(Some(item)),
                None => Poll::Pending,
            }
        }
    }

    #[test]
    fn raw_watch_list_keeps_initial_changes_private_until_the_end_bookmark() {
        use crate::store::StoreTypeOps;

        let inf = SharedIndexInformer::<DummyObj>::new(InformerConfig::new()).unwrap();
        let mut staged = StagedSnapshot::new(StoreTypeOps::for_type::<DummyObj>());
        let raw = |data: &[u8]| RawObject::new(ContentFormat::Json, data.to_vec());
        let stream = VecRawStream(VecDeque::from([
            Ok(ClientWatchEvent::Added(raw(b"default/a@1"))),
            Ok(ClientWatchEvent::Bookmark {
                resource_version: "2".to_owned(),
                initial_events_end: false,
            }),
            Ok(ClientWatchEvent::Added(raw(b"default/b@3"))),
            Ok(ClientWatchEvent::Modified(raw(b"default/b@4"))),
            Ok(ClientWatchEvent::Deleted(raw(b"default/a@5"))),
            Ok(ClientWatchEvent::Bookmark {
                resource_version: "6".to_owned(),
                initial_events_end: true,
            }),
            Ok(ClientWatchEvent::Modified(raw(b"default/b@7"))),
        ]));
        let mut driver = RawWatchDriver::new(
            stream,
            &inf.inner.runtime,
            inf.inner.store.core(),
            &*inf.inner,
        );
        let mut cx = Context::from_waker(core::task::Waker::noop());
        for _ in 0..5 {
            assert!(matches!(
                driver.poll_watch_list(&mut cx, &mut staged),
                Poll::Ready(Some(Ok(None)))
            ));
            assert!(inf.lister().snapshot().is_empty());
        }
        let Poll::Ready(Some(Ok(Some(mut rv)))) = driver.poll_watch_list(&mut cx, &mut staged)
        else {
            panic!("expected the initial-events-end bookmark");
        };
        assert_eq!(rv, "6");
        assert_eq!(inf.stats().bookmarks_received, 2);
        assert_eq!(inf.stats().events_processed, 0);
        assert!(inf.lister().snapshot().is_empty());
        let _ = inf
            .inner
            .store
            .replace_staged_and_capture(staged, &rv, &inf.inner.hub)
            .unwrap();
        let initial = inf.lister().snapshot();
        assert_eq!(initial.last_resource_version(), "6");
        assert_eq!(initial.len(), 1);
        assert_eq!(
            initial
                .get("default", "b")
                .unwrap()
                .metadata
                .resource_version,
            "4"
        );

        let stop = ShutdownController::new();
        assert!(matches!(
            driver.poll_live(&mut cx, &mut rv, &stop.signal()),
            Poll::Ready(Some(LivePollOutcome::Continue { progress: true }))
        ));
        assert_eq!(rv, "7");
        assert_eq!(inf.stats().events_processed, 1);
        let live = inf.lister().snapshot();
        assert_eq!(live.last_resource_version(), "7");
        assert_eq!(
            live.get("default", "b").unwrap().metadata.resource_version,
            "7"
        );
        assert_eq!(
            initial
                .get("default", "b")
                .unwrap()
                .metadata
                .resource_version,
            "4"
        );
    }

    #[test]
    fn raw_watch_list_rejects_invalid_end_bookmarks_without_publishing() {
        use crate::error::InformerErrorKind;
        use crate::store::StoreTypeOps;

        for invalid in ["", "0"] {
            let inf = SharedIndexInformer::<DummyObj>::new(InformerConfig::new()).unwrap();
            let mut staged = StagedSnapshot::new(StoreTypeOps::for_type::<DummyObj>());
            let stream = VecRawStream(VecDeque::from([
                Ok(ClientWatchEvent::Added(RawObject::new(
                    ContentFormat::Json,
                    b"default/a@1".to_vec(),
                ))),
                Ok(ClientWatchEvent::Bookmark {
                    resource_version: invalid.to_owned(),
                    initial_events_end: true,
                }),
            ]));
            let mut driver = RawWatchDriver::new(
                stream,
                &inf.inner.runtime,
                inf.inner.store.core(),
                &*inf.inner,
            );
            let mut cx = Context::from_waker(core::task::Waker::noop());
            assert!(matches!(
                driver.poll_watch_list(&mut cx, &mut staged),
                Poll::Ready(Some(Ok(None)))
            ));
            assert!(matches!(
                driver.poll_watch_list(&mut cx, &mut staged),
                Poll::Ready(Some(Err(err))) if err.kind() == InformerErrorKind::WatchListProtocol
            ));
            assert!(inf.lister().snapshot().is_empty());
            assert_eq!(inf.stats().bookmarks_received, 1);
        }
    }

    #[test]
    fn raw_watch_driver_handles_bookmarks_upserts_deletes_and_decode_errors() {
        let inf = SharedIndexInformer::<DummyObj>::new(InformerConfig::new()).unwrap();
        let stop = ShutdownController::new();
        let sig = stop.signal();

        let stream = VecRawStream(VecDeque::from([
            Ok(ClientWatchEvent::Bookmark {
                resource_version: "10".to_owned(),
                initial_events_end: false,
            }),
            Ok(ClientWatchEvent::Bookmark {
                resource_version: "0".to_owned(),
                initial_events_end: false,
            }),
            Ok(ClientWatchEvent::Added(RawObject::new(
                ContentFormat::Json,
                b"default/a@11".to_vec(),
            ))),
            Ok(ClientWatchEvent::Deleted(RawObject::new(
                ContentFormat::Json,
                b"default/a@12".to_vec(),
            ))),
            Ok(ClientWatchEvent::Modified(RawObject::new(
                ContentFormat::Json,
                b"corrupt-payload".to_vec(),
            ))),
        ]));

        let mut driver = RawWatchDriver::new(
            stream,
            &inf.inner.runtime,
            inf.inner.store.core(),
            &*inf.inner,
        );
        let mut rv = "5".to_owned();
        let mut cx = Context::from_waker(core::task::Waker::noop());

        // Valid bookmark advances rv, store rv, and bookmarks_received.
        assert!(matches!(
            driver.poll_live(&mut cx, &mut rv, &sig),
            Poll::Ready(Some(LivePollOutcome::Continue { progress: true }))
        ));
        assert_eq!(rv, "10");
        assert_eq!(inf.lister().snapshot().last_resource_version(), "10");

        // Invalid bookmark ("0") still counts bookmark, makes no progress.
        assert!(matches!(
            driver.poll_live(&mut cx, &mut rv, &sig),
            Poll::Ready(Some(LivePollOutcome::Continue { progress: false }))
        ));
        assert_eq!(rv, "10");
        assert_eq!(inf.stats().bookmarks_received, 2);

        // Added decodes and stores the object.
        assert!(matches!(
            driver.poll_live(&mut cx, &mut rv, &sig),
            Poll::Ready(Some(LivePollOutcome::Continue { progress: true }))
        ));
        assert_eq!(rv, "11");
        assert!(inf.lister().snapshot().get("default", "a").is_some());

        // Deleted removes the object and advances rv.
        assert!(matches!(
            driver.poll_live(&mut cx, &mut rv, &sig),
            Poll::Ready(Some(LivePollOutcome::Continue { progress: true }))
        ));
        assert_eq!(rv, "12");
        assert!(inf.lister().snapshot().get("default", "a").is_none());

        // Decode error surfaces as WatchError identically to MappedWatchStream.
        assert!(matches!(
            driver.poll_live(&mut cx, &mut rv, &sig),
            Poll::Ready(Some(LivePollOutcome::WatchError(_)))
        ));
        assert!(driver.poll_live(&mut cx, &mut rv, &sig).is_pending());
        assert_eq!(inf.stats().events_processed, 2);
    }
}
