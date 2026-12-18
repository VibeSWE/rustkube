use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::{AllocatableRefresh, Kube, watch_csi_drivers};
use rk_api_meta::{ListMeta, Status};
use rk_api_storage::CSIDriver;
use rk_client_api::mock::{MockClient, MockWatchHandle, MockWatchStream};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, ListOptions, ListResult, NamespaceScope, ObjectRef, PatchBody, PatchOptions,
    RawObject, RequestContext, ResourceObject, RkClient, Subresource, UpdateOptions, WatchOptions,
};

fn raw_driver(name: &str, rv: &str, period: Option<i64>) -> RawObject {
    let mut d = CSIDriver::default();
    d.metadata.name = name.to_owned();
    d.metadata.resource_version = rv.to_owned();
    d.spec.node_allocatable_update_period_seconds = period;
    RawObject::from_body(Kube::new(d).encode(ContentFormat::Json).unwrap())
        .with_resource_version(rv)
}

#[derive(Default)]
struct State {
    lists: VecDeque<Result<ListResult<RawObject>, ClientError>>,
    watches: VecDeque<Result<MockWatchStream, ClientError>>,
    list_calls: usize,
    watch_rvs: Vec<(bool, String)>,
}

#[derive(Clone, Default)]
struct FakeClient {
    inner: MockClient,
    state: Arc<Mutex<State>>,
}

impl RkClient for FakeClient {
    type Watch = MockWatchStream;
    type TypedWatch<T>
        = rk_client_api::MappedWatchStream<MockWatchStream, T>
    where
        T: ResourceObject;

    fn get(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &GetOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get(ctx, target, opts)
    }

    fn list(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        _opts: &ListOptions,
    ) -> impl core::future::Future<Output = Result<ListResult<RawObject>, ClientError>> + Send {
        let mut s = self.state.lock().unwrap();
        s.list_calls += 1;
        let res = s
            .lists
            .pop_front()
            .unwrap_or_else(|| Err(ClientError::stream_closed("no scripted list")));
        core::future::ready(res)
    }

    fn create(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.create(ctx, collection, body, opts)
    }

    fn update(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.update(ctx, target, body, opts)
    }

    fn patch(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.patch(ctx, target, patch, opts)
    }

    fn delete(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        opts: &DeleteOptions,
    ) -> impl core::future::Future<Output = Result<DeleteResult<RawObject>, ClientError>> + Send
    {
        self.inner.delete(ctx, target, opts)
    }

    fn delete_collection(
        &self,
        ctx: &RequestContext,
        collection: &CollectionRef,
        opts: &DeleteCollectionOptions,
    ) -> impl core::future::Future<Output = Result<DeleteCollectionResult, ClientError>> + Send
    {
        self.inner.delete_collection(ctx, collection, opts)
    }

    fn watch(
        &self,
        _ctx: &RequestContext,
        _collection: &CollectionRef,
        opts: &WatchOptions,
    ) -> impl core::future::Future<Output = Result<Self::Watch, ClientError>> + Send {
        let mut s = self.state.lock().unwrap();
        s.watch_rvs
            .push((opts.allow_watch_bookmarks, opts.resource_version.clone()));
        let res = s
            .watches
            .pop_front()
            .unwrap_or_else(|| Err(ClientError::stream_closed("no scripted watch")));
        core::future::ready(res)
    }

    fn watch_typed<T: ResourceObject>(
        &self,
        ctx: &RequestContext,
        namespace: NamespaceScope,
        opts: &WatchOptions,
    ) -> impl core::future::Future<Output = Result<Self::TypedWatch<T>, ClientError>> + Send {
        async move {
            let col = CollectionRef::new(T::gvr(), namespace);
            Ok(rk_client_api::MappedWatchStream::new(
                self.watch(ctx, &col, opts).await?,
            ))
        }
    }

    fn create_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &CreateOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .create_subresource(ctx, target, subresource, body, opts)
    }

    fn update_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        body: EncodedBody,
        opts: &UpdateOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .update_subresource(ctx, target, subresource, body, opts)
    }

    fn patch_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        patch: PatchBody,
        opts: &PatchOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner
            .patch_subresource(ctx, target, subresource, patch, opts)
    }

    fn get_subresource(
        &self,
        ctx: &RequestContext,
        target: &ObjectRef,
        subresource: &Subresource,
        opts: &GetOptions,
    ) -> impl core::future::Future<Output = Result<RawObject, ClientError>> + Send {
        self.inner.get_subresource(ctx, target, subresource, opts)
    }
}

fn list_of(rv: &str, items: Vec<RawObject>) -> ListResult<RawObject> {
    ListResult {
        metadata: ListMeta {
            resource_version: rv.to_owned(),
            ..ListMeta::default()
        },
        items,
    }
}

fn stream_with(events: Vec<ClientWatchEvent<RawObject>>) -> MockWatchStream {
    let (h, s): (MockWatchHandle, MockWatchStream) = MockWatchStream::pair();
    for ev in events {
        assert!(h.push_event(ev));
    }
    h.close();
    s
}

#[tokio::test]
async fn failed_list_blocks_watch_until_authoritative_list_succeeds() {
    let client = FakeClient::default();
    let (hold_h, hold_s) = MockWatchStream::pair();
    {
        let mut s = client.state.lock().unwrap();
        s.lists.push_back(Err(ClientError::from(Status::failure(
            503,
            "ServiceUnavailable",
            "unavailable",
        ))));
        // Empty RV is also treated as non-authoritative.
        s.lists.push_back(Ok(list_of("", vec![])));
        s.lists.push_back(Ok(list_of(
            "10",
            vec![raw_driver("d1.csi.example", "10", Some(15))],
        )));
        s.watches.push_back(Ok(hold_s));
    }
    let refresh = AllocatableRefresh::new();
    let task = tokio::spawn(watch_csi_drivers(
        client.clone(),
        RequestContext::default(),
        refresh.clone(),
        Duration::from_secs(1),
        Duration::from_millis(5),
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if !client.state.lock().unwrap().watch_rvs.is_empty() {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.abort();
    let _ = task.await;
    drop(hold_h);
    let s = client.state.lock().unwrap();
    assert_eq!(s.list_calls, 3, "must retry LIST until non-empty RV");
    assert_eq!(s.watch_rvs, vec![(true, "10".to_owned())]);
    assert_eq!(refresh.observed_period("d1.csi.example"), Some(15));
}

#[tokio::test]
async fn object_event_does_not_advance_confirmed_rv_but_bookmark_does_and_410_relists() {
    let client = FakeClient::default();
    let (hold_h, hold_s) = MockWatchStream::pair();
    {
        let mut s = client.state.lock().unwrap();
        // Initial authoritative LIST at RV 10 with driver `stale` and `keep`.
        s.lists.push_back(Ok(list_of(
            "10",
            vec![
                raw_driver("stale.csi.example", "10", Some(12)),
                raw_driver("keep.csi.example", "10", Some(20)),
            ],
        )));
        // Watch 1: object event at RV 15 (NO bookmark), then clean EOF.
        // Next watch MUST resume at RV 10 (not 15) to avoid skipping mid-batch siblings.
        s.watches
            .push_back(Ok(stream_with(vec![ClientWatchEvent::Modified(
                raw_driver("keep.csi.example", "15", Some(25)),
            )])));
        // Watch 2: bookmark at RV 20, then clean EOF.
        // Next watch MUST resume at RV 20.
        s.watches
            .push_back(Ok(stream_with(vec![ClientWatchEvent::bookmark("20")])));
        // Watch 3: 410 Gone error event -> must clear confirmed_rv and re-LIST.
        s.watches
            .push_back(Ok(stream_with(vec![ClientWatchEvent::Error(Box::new(
                Status::failure(410, "Expired", "too old"),
            ))])));
        // Authoritative re-LIST at RV 30 drops `stale.csi.example`.
        s.lists.push_back(Ok(list_of(
            "30",
            vec![raw_driver("keep.csi.example", "30", Some(25))],
        )));
        s.watches.push_back(Ok(hold_s));
    }
    let refresh = AllocatableRefresh::new();
    let task = tokio::spawn(watch_csi_drivers(
        client.clone(),
        RequestContext::default(),
        refresh.clone(),
        Duration::from_secs(1),
        Duration::from_millis(5),
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if client.state.lock().unwrap().watch_rvs.len() >= 4 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.abort();
    let _ = task.await;
    drop(hold_h);
    let s = client.state.lock().unwrap();
    assert_eq!(s.list_calls, 2, "must re-LIST only after 410");
    assert_eq!(
        s.watch_rvs,
        vec![
            (true, "10".to_owned()),
            (true, "10".to_owned()),
            (true, "20".to_owned()),
            (true, "30".to_owned()),
        ]
    );
    assert_eq!(refresh.observed_period("stale.csi.example"), None);
    assert_eq!(refresh.observed_period("keep.csi.example"), Some(25));
}
