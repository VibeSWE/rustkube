//! Zero-copy pointer-identity, layout size-guard, and future-size verification
//! (`#![forbid(unsafe_code)]`).

#![forbid(unsafe_code)]

use core::future::Future;
use core::mem::{size_of, size_of_val};
use core::pin::pin;
use core::task::{Context, Poll, Waker};

use rk_api_meta::{GroupResource, ObjectMeta, Status};
use rk_client_api::mock::{MockClient, MockWatchStream};
use rk_client_api::{
    Bytes, ClientError, ClientErrorKind, ClientWatchEvent, CollectionRef, ContentFormat,
    CreateOptions, DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult,
    DeletionPropagation, EncodedBody, GetOptions, GroupVersionKind, GroupVersionResource, Identity,
    ListOptions, NamespaceScope, ObjectRef, PatchBody, PatchOptions, PatchType, RawObject,
    RequestContext, ResourceObject, ResourceVersionMatch, RkClient, Subresource, TransportClient,
    UpdateOptions, WatchOptions, WatchStream,
};

#[allow(clippy::panic)]
fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let mut cx = Context::from_waker(Waker::noop());
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("mock future must resolve immediately"),
    }
}

#[test]
fn type_sizes_stay_within_cache_and_stack_budgets() {
    assert!(size_of::<ClientError>() <= 24);
    assert_eq!(size_of::<ClientErrorKind>(), 1);
    assert_eq!(size_of::<ContentFormat>(), 1);
    assert_eq!(size_of::<PatchType>(), 1);
    assert_eq!(size_of::<ResourceVersionMatch>(), 1);
    assert_eq!(size_of::<DeletionPropagation>(), 1);
    assert!(size_of::<Subresource>() <= 24);
    assert!(size_of::<NamespaceScope>() <= 24);
    assert!(size_of::<EncodedBody>() <= 40);
    assert!(size_of::<PatchBody>() <= 40);
    assert!(size_of::<RawObject>() <= 64);
    assert!(size_of::<ClientWatchEvent<()>>() <= 40);
    assert!(size_of::<ClientWatchEvent<RawObject>>() <= 72);
    assert!(size_of::<DeleteResult<RawObject>>() <= 72);
    assert!(size_of::<DeleteCollectionResult>() <= 128);
}

#[derive(Clone, Debug, Default)]
struct DummyPod(ObjectMeta);

impl ResourceObject for DummyPod {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("pods")
    }

    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Pod")
    }

    fn is_namespaced() -> bool {
        true
    }

    fn metadata(&self) -> &ObjectMeta {
        &self.0
    }

    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0
    }

    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        Ok(EncodedBody::new(format, Bytes::new()))
    }

    fn decode(_body: &EncodedBody) -> Result<Self, ClientError> {
        Ok(Self::default())
    }
}

#[test]
fn transport_client_futures_stay_compact() {
    let client: TransportClient<MockClient, MockClient> =
        TransportClient::Loopback(MockClient::new());
    let ctx = RequestContext::new(Identity::kube_scheduler());
    let gvr = GroupVersionResource::core_v1("pods");
    let col = CollectionRef::namespaced(gvr.clone(), "default");
    let obj = ObjectRef::namespaced(gvr, "default", "web-0");
    let get_opts = GetOptions::default();
    let list_opts = ListOptions::default();
    let create_opts = CreateOptions::default();
    let update_opts = UpdateOptions::default();
    let patch_opts = PatchOptions::default();
    let delete_opts = DeleteOptions::default();
    let del_col_opts = DeleteCollectionOptions::default();
    let watch_opts = WatchOptions::new();

    let f_get = client.get(&ctx, &obj, &get_opts);
    let f_list = client.list(&ctx, &col, &list_opts);
    let f_create = client.create(
        &ctx,
        &col,
        EncodedBody::protobuf(Bytes::new()),
        &create_opts,
    );
    let f_update = client.update(
        &ctx,
        &obj,
        EncodedBody::protobuf(Bytes::new()),
        &update_opts,
    );
    let f_patch = client.patch(
        &ctx,
        &obj,
        PatchBody::merge_patch(Bytes::new()),
        &patch_opts,
    );
    let f_delete = client.delete(&ctx, &obj, &delete_opts);
    let f_del_col = client.delete_collection(&ctx, &col, &del_col_opts);
    let f_watch = client.watch(&ctx, &col, &watch_opts);
    let f_sub_get = client.get_subresource(&ctx, &obj, &Subresource::Status, &get_opts);
    let f_sub_upd = client.update_subresource(
        &ctx,
        &obj,
        &Subresource::Status,
        EncodedBody::protobuf(Bytes::new()),
        &update_opts,
    );
    let f_sub_patch = client.patch_subresource(
        &ctx,
        &obj,
        &Subresource::Status,
        PatchBody::merge_patch(Bytes::new()),
        &patch_opts,
    );
    let f_sub_create = client.create_subresource(
        &ctx,
        &obj,
        &Subresource::Binding,
        EncodedBody::protobuf(Bytes::new()),
        &create_opts,
    );

    assert!(size_of_val(&f_get) <= 512);
    assert!(size_of_val(&f_list) <= 512);
    assert!(size_of_val(&f_create) <= 512);
    assert!(size_of_val(&f_update) <= 512);
    assert!(size_of_val(&f_patch) <= 512);
    assert!(size_of_val(&f_delete) <= 512);
    assert!(size_of_val(&f_del_col) <= 512);
    assert!(size_of_val(&f_watch) <= 512);
    assert!(size_of_val(&f_sub_get) <= 512);
    assert!(size_of_val(&f_sub_upd) <= 512);
    assert!(size_of_val(&f_sub_patch) <= 512);
    assert!(size_of_val(&f_sub_create) <= 512);
}

#[test]
fn transport_client_typed_futures_stay_compact() {
    let client: TransportClient<MockClient, MockClient> =
        TransportClient::Loopback(MockClient::new());
    let ctx = RequestContext::new(Identity::kube_scheduler());
    let gvr = GroupVersionResource::core_v1("pods");
    let obj = ObjectRef::namespaced(gvr, "default", "web-0");
    let pod = DummyPod(ObjectMeta {
        namespace: "default".to_owned(),
        name: "web-0".to_owned(),
        ..ObjectMeta::default()
    });
    let get_opts = GetOptions::default();
    let list_opts = ListOptions::default();
    let create_opts = CreateOptions::default();
    let update_opts = UpdateOptions::default();
    let patch_opts = PatchOptions::default();
    let delete_opts = DeleteOptions::default();
    let watch_opts = WatchOptions::new();

    let f_get = client.get_typed::<DummyPod>(
        &ctx,
        NamespaceScope::namespaced("default"),
        "web-0",
        &get_opts,
    );
    let f_list = client.list_typed::<DummyPod>(&ctx, NamespaceScope::Cluster, &list_opts);
    let f_create = client.create_typed(&ctx, &pod, &create_opts);
    let f_update = client.update_typed(&ctx, &pod, &update_opts);
    let f_upd_status = client.update_status(&ctx, &pod, &update_opts);
    let f_patch = client.patch_typed::<DummyPod>(
        &ctx,
        NamespaceScope::namespaced("default"),
        "web-0",
        PatchBody::merge_patch(Bytes::new()),
        &patch_opts,
    );
    let f_patch_status = client.patch_status::<DummyPod>(
        &ctx,
        NamespaceScope::namespaced("default"),
        "web-0",
        PatchBody::merge_patch(Bytes::new()),
        &patch_opts,
    );
    let f_delete = client.delete_typed::<DummyPod>(
        &ctx,
        NamespaceScope::namespaced("default"),
        "web-0",
        &delete_opts,
    );
    let f_watch = client.watch_typed::<DummyPod>(&ctx, NamespaceScope::Cluster, &watch_opts);
    let f_sub_get =
        client.get_subresource_typed::<DummyPod>(&ctx, &obj, &Subresource::Status, &get_opts);
    let f_sub_upd =
        client.update_subresource_typed(&ctx, &obj, &Subresource::Status, &pod, &update_opts);
    let f_sub_patch = client.patch_subresource_typed::<DummyPod>(
        &ctx,
        &obj,
        &Subresource::Status,
        PatchBody::merge_patch(Bytes::new()),
        &patch_opts,
    );
    let f_sub_create = client.create_subresource_typed::<DummyPod, DummyPod>(
        &ctx,
        &obj,
        &Subresource::Token,
        &pod,
        &create_opts,
    );
    let f_bind = client.bind_pod(&ctx, "default", "web-0", &pod, &create_opts);
    let f_evict = client.evict_pod(&ctx, "default", "web-0", &pod, &create_opts);
    let f_token =
        client.create_token::<DummyPod, DummyPod>(&ctx, "default", "default", &pod, &create_opts);

    assert!(size_of_val(&f_get) <= 512);
    assert!(size_of_val(&f_list) <= 512);
    assert!(size_of_val(&f_create) <= 512);
    assert!(size_of_val(&f_update) <= 512);
    assert!(size_of_val(&f_upd_status) <= 512);
    assert!(size_of_val(&f_patch) <= 512);
    assert!(size_of_val(&f_patch_status) <= 512);
    assert!(size_of_val(&f_delete) <= 512);
    assert!(size_of_val(&f_watch) <= 512);
    assert!(size_of_val(&f_sub_get) <= 512);
    assert!(size_of_val(&f_sub_upd) <= 512);
    assert!(size_of_val(&f_sub_patch) <= 512);
    assert!(size_of_val(&f_sub_create) <= 512);
    assert!(size_of_val(&f_bind) <= 512);
    assert!(size_of_val(&f_evict) <= 512);
    assert!(size_of_val(&f_token) <= 512);
}

#[test]
fn bytes_payload_is_zero_copy_across_crud_and_watch() {
    let payload = Bytes::from_static(b"k8s\0zero-copy-payload");
    let orig_ptr = payload.as_ptr();

    let mock = MockClient::new();
    let (handle, stream) = MockWatchStream::pair();
    mock.enqueue_watch(stream);

    let client: TransportClient<MockClient, MockClient> = TransportClient::Loopback(mock);
    let ctx = RequestContext::new(Identity::node("worker-1").expect("valid node"));
    let gvr = GroupVersionResource::core_v1("pods");
    let col = CollectionRef::namespaced(gvr.clone(), "default");
    let obj = ObjectRef::namespaced(gvr, "default", "web-0");

    let updated = poll_ready(client.update(
        &ctx,
        &obj,
        EncodedBody::protobuf(payload.clone()),
        &UpdateOptions::default(),
    ))
    .expect("update");
    assert_eq!(updated.as_bytes().as_ptr(), orig_ptr);

    let fetched = poll_ready(client.get(&ctx, &obj, &GetOptions::default())).expect("get");
    assert_eq!(fetched.as_bytes().as_ptr(), orig_ptr);

    let mut watch = poll_ready(client.watch(&ctx, &col, &WatchOptions::new())).expect("watch");
    handle.push_event(ClientWatchEvent::Added(RawObject::new(
        ContentFormat::Protobuf,
        payload,
    )));
    handle.close();

    let ev = poll_ready(watch.next_event()).expect("event").expect("ok");
    let raw = ev.into_object().expect("raw object");
    assert_eq!(raw.as_bytes().as_ptr(), orig_ptr);

    // Cold error preserves status details cleanly.
    let err =
        ClientError::from_status(Status::not_found(GroupResource::new("", "pods"), "missing"));
    assert!(err.is_not_found());
}
