//! # `rk-client-api` — Tier 0 Kubernetes client contract
//!
//! The zero-box, runtime-agnostic client contract shared by all Tier-2 services
//! (`rk-scheduler`, `rk-controller-manager`, `rk-kubelet`, `rk-proxy`), Tier-1
//! libraries (`rk-informer`, `rk-controller-runtime`, `rk-client-remote`), and
//! `rk-apiserver`'s in-process `Loopback` pipeline (Track 10 §2.1–2.2 / ADR-005).
//!
//! Design rules:
//! * **Tier-0 purity & storage isolation (`cargo xtask dep-lint`):** zero async
//!   runtime, zero HTTP/TLS crates, zero `rk-store-*` dependencies.
//! * **No `#[async_trait]`, no `Box<dyn Future>`:** [`RkClient`] uses native
//!   RPITIT `impl Future + Send`, and [`TransportClient`] selects `Loopback` vs
//!   `Remote` via static enum dispatch.
//! * **Runtime-agnostic watch streams:** [`WatchStream`] is a plain `poll_*`
//!   state machine mirroring `rk-store-api::WatchCursor`.
//! * **Compact cold-path errors:** [`ClientError`] is an 8-byte boxed pointer
//!   (`<= 24 B`) with `#[cold] #[inline(never)]` constructors.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod client;
pub mod error;
pub mod identity;
#[cfg(any(test, feature = "testutil"))]
pub mod mock;
pub mod options;
pub mod publication;
pub mod resource;
mod status_codec;
pub mod typed;
pub mod watch;

pub use bytes::Bytes;
pub use rk_api_meta;

pub use client::{RkClient, TransportClient, watch_typed_mapped};
pub use error::{ClientError, ClientErrorKind, is_known_status_reason};
pub use identity::{
    AuditId, GROUP_SYSTEM_AUTHENTICATED, GROUP_SYSTEM_MASTERS, GROUP_SYSTEM_NODES,
    GROUP_SYSTEM_SERVICE_ACCOUNTS, GROUP_SYSTEM_UNAUTHENTICATED, Identity, NODE_USER_PREFIX,
    RequestContext, SERVICE_ACCOUNT_GROUP_PREFIX, SERVICE_ACCOUNT_USER_PREFIX, TraceContext,
    USER_AGENT_KUBE_APISERVER, USER_AGENT_KUBE_CONTROLLER_MANAGER, USER_AGENT_KUBE_PROXY,
    USER_AGENT_KUBE_SCHEDULER, USER_AGENT_KUBELET, USER_ANONYMOUS, USER_APISERVER,
    USER_KUBE_CONTROLLER_MANAGER, USER_KUBE_PROXY, USER_KUBE_SCHEDULER,
};
pub use options::{
    CreateOptions, DeleteCollectionOptions, DeleteOptions, DeletionPropagation, GetOptions,
    ListOptions, PatchOptions, Preconditions, ResourceVersionMatch, UpdateOptions, WatchOptions,
};
pub use resource::{
    CollectionRef, ContentFormat, DeleteCollectionResult, DeleteResult, EncodedBody,
    GroupVersionKind, GroupVersionResource, ListResult, MEDIA_TYPE_APPLY_YAML, MEDIA_TYPE_CBOR,
    MEDIA_TYPE_JSON, MEDIA_TYPE_JSON_PATCH, MEDIA_TYPE_MERGE_PATCH, MEDIA_TYPE_PROTOBUF,
    MEDIA_TYPE_STRATEGIC_MERGE_PATCH, NamespaceScope, ObjectRef, PatchBody, PatchType, RawObject,
    Subresource,
};
pub use typed::ResourceObject;
pub use watch::{
    ClientWatchEvent, MappedWatchStream, NextWatchEvent, TransportWatchStream, WatchStream,
};

#[cfg(test)]
#[allow(
    clippy::unreachable,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
mod tests {
    use core::future::Future;
    use core::pin::{Pin, pin};
    use core::task::{Context, Poll, Waker};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;
    use std::time::Duration;

    use rk_api_meta::{GroupResource, ObjectMeta, Status};

    use crate::mock::{MockClient, MockVerb, MockWatchStream};
    use crate::*;

    fn block_on_ready<F: Future>(fut: F) -> F::Output {
        let mut fut = pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => unreachable!("test future returned Pending"),
        }
    }

    struct CounterWaker(AtomicUsize);
    impl Wake for CounterWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    struct TestPod {
        meta: ObjectMeta,
        phase: String,
    }

    impl ResourceObject for TestPod {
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
            &self.meta
        }

        fn metadata_mut(&mut self) -> &mut ObjectMeta {
            &mut self.meta
        }

        fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
            let line = format!("{}|{}|{}", self.meta.namespace, self.meta.name, self.phase);
            Ok(EncodedBody::new(format, line))
        }

        fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
            let text = core::str::from_utf8(body.as_slice())
                .map_err(|e| ClientError::codec(e.to_string()))?;
            let mut parts = text.splitn(3, '|');
            let ns = parts
                .next()
                .ok_or_else(|| ClientError::codec("missing namespace"))?;
            let name = parts
                .next()
                .ok_or_else(|| ClientError::codec("missing name"))?;
            let phase = parts
                .next()
                .ok_or_else(|| ClientError::codec("missing phase"))?;
            Ok(Self {
                meta: ObjectMeta {
                    namespace: ns.to_owned(),
                    name: name.to_owned(),
                    ..ObjectMeta::default()
                },
                phase: phase.to_owned(),
            })
        }
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    struct TestPayload {
        meta: ObjectMeta,
        value: String,
    }

    impl ResourceObject for TestPayload {
        fn gvr() -> GroupVersionResource {
            GroupVersionResource::core_v1("pods")
        }

        fn gvk() -> GroupVersionKind {
            GroupVersionKind::core_v1("Binding")
        }

        fn is_namespaced() -> bool {
            true
        }

        fn metadata(&self) -> &ObjectMeta {
            &self.meta
        }

        fn metadata_mut(&mut self) -> &mut ObjectMeta {
            &mut self.meta
        }

        fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
            Ok(EncodedBody::new(format, self.value.clone()))
        }

        fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
            let text = core::str::from_utf8(body.as_slice())
                .map_err(|e| ClientError::codec(e.to_string()))?;
            Ok(Self {
                meta: ObjectMeta::default(),
                value: text.to_owned(),
            })
        }
    }

    #[test]
    fn transport_client_dispatches_loopback_and_remote() {
        let loopback = MockClient::with_format(ContentFormat::Protobuf);
        let remote = MockClient::with_format(ContentFormat::Json);
        let lb_client: TransportClient<MockClient, MockClient> =
            TransportClient::Loopback(loopback.clone());
        let rm_client: TransportClient<MockClient, MockClient> =
            TransportClient::Remote(remote.clone());

        assert!(lb_client.is_loopback());
        assert!(!lb_client.is_remote());
        assert!(rm_client.is_remote());
        assert_eq!(lb_client.preferred_format(), ContentFormat::Protobuf);
        assert_eq!(rm_client.preferred_format(), ContentFormat::Json);

        let ctx = RequestContext::new(Identity::kube_scheduler())
            .with_audit_id("audit-1")
            .with_user_agent("rk-scheduler/0.0.1")
            .with_timeout(Duration::from_secs(5))
            .with_trace(TraceContext::new("0123", "abcd", true));

        let pod = TestPod {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: "web-0".to_owned(),
                ..ObjectMeta::default()
            },
            phase: "Pending".to_owned(),
        };

        // Loopback create_typed + update_status + bind_pod
        let created = block_on_ready(lb_client.create_typed(&ctx, &pod, &CreateOptions::default()))
            .expect("loopback create");
        assert_eq!(created, pod);

        let mut running = pod.clone();
        running.phase = "Running".to_owned();
        let updated_status =
            block_on_ready(lb_client.update_status(&ctx, &running, &UpdateOptions::default()))
                .expect("update status");
        assert_eq!(updated_status.phase, "Running");

        let binding = TestPayload {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: "web-0".to_owned(),
                ..ObjectMeta::default()
            },
            value: "node-1".to_owned(),
        };
        let bound = block_on_ready(lb_client.bind_pod(
            &ctx,
            "default",
            "web-0",
            &binding,
            &CreateOptions::default(),
        ))
        .expect("bind pod");
        assert!(bound.is_success());
        assert_eq!(bound.code, 200);

        // Remote subresources: scale, eviction, token
        let scale_target = ObjectRef::namespaced(
            GroupVersionResource::new("apps", "v1", "deployments"),
            "prod",
            "api",
        );
        let scale_payload = TestPayload {
            meta: ObjectMeta::default(),
            value: "replicas=3".to_owned(),
        };
        let scaled = block_on_ready(rm_client.update_subresource_typed(
            &ctx,
            &scale_target,
            &Subresource::Scale,
            &scale_payload,
            &UpdateOptions::default(),
        ))
        .expect("update scale");
        assert_eq!(scaled.value, "replicas=3");

        let fetched_scale: TestPayload = block_on_ready(rm_client.get_subresource_typed(
            &ctx,
            &scale_target,
            &Subresource::Scale,
            &GetOptions::default(),
        ))
        .expect("get scale");
        assert_eq!(fetched_scale.value, "replicas=3");

        let eviction = TestPayload {
            meta: ObjectMeta::default(),
            value: "evict".to_owned(),
        };
        let evicted = block_on_ready(rm_client.evict_pod(
            &ctx,
            "prod",
            "api-0",
            &eviction,
            &CreateOptions::default(),
        ))
        .expect("evict pod");
        assert!(evicted.is_success());
        assert_eq!(evicted.code, 200);

        let token_req = TestPayload {
            meta: ObjectMeta::default(),
            value: "aud=https://k8s".to_owned(),
        };
        let token_resp: TestPayload = block_on_ready(rm_client.create_token(
            &ctx,
            "prod",
            "default",
            &token_req,
            &CreateOptions::default(),
        ))
        .expect("create token");
        assert_eq!(token_resp.value, "aud=https://k8s");

        // Verify isolation between Loopback and Remote call logs.
        let lb_calls = loopback.recorded_calls();
        assert_eq!(lb_calls.len(), 3);
        let lb0 = lb_calls.first().expect("lb0");
        let lb1 = lb_calls.get(1).expect("lb1");
        let lb2 = lb_calls.get(2).expect("lb2");
        assert_eq!(lb0.verb, MockVerb::Create);
        assert_eq!(lb0.path, "/api/v1/namespaces/default/pods");
        assert_eq!(lb1.verb, MockVerb::UpdateSubresource);
        assert_eq!(lb1.path, "/api/v1/namespaces/default/pods/web-0/status");
        assert_eq!(lb2.verb, MockVerb::CreateSubresource);
        assert_eq!(lb2.path, "/api/v1/namespaces/default/pods/web-0/binding");

        let rm_calls = remote.recorded_calls();
        assert_eq!(rm_calls.len(), 4);
        assert_eq!(
            rm_calls.first().expect("rm0").path,
            "/apis/apps/v1/namespaces/prod/deployments/api/scale"
        );
        assert_eq!(
            rm_calls.get(2).expect("rm2").path,
            "/api/v1/namespaces/prod/pods/api-0/eviction"
        );
        assert_eq!(
            rm_calls.get(3).expect("rm3").path,
            "/api/v1/namespaces/prod/serviceaccounts/default/token"
        );
    }

    #[test]
    fn watch_stream_waker_and_typed_decoding() {
        let mock = MockClient::new();
        let (handle, stream) = MockWatchStream::pair();
        mock.enqueue_watch(stream);

        let client: TransportClient<MockClient, MockClient> = TransportClient::Loopback(mock);
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        let mut typed_watch = block_on_ready(client.watch_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &WatchOptions::watch_list(),
        ))
        .expect("open watch");

        // Poll while empty -> Pending and registers waker.
        let wakes = Arc::new(CounterWaker(AtomicUsize::new(0)));
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(matches!(
            Pin::new(&mut typed_watch).poll_next_event(&mut cx),
            Poll::Pending
        ));
        assert_eq!(wakes.0.load(Ordering::SeqCst), 0);

        // Push Added + InitialEventsEnd Bookmark + Error + Close.
        handle.push_event(ClientWatchEvent::Added(RawObject::new(
            ContentFormat::Protobuf,
            "default|web-0|Running",
        )));
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);

        handle.push_event(ClientWatchEvent::initial_events_end_bookmark(
            "1000000000042",
        ));
        handle.push_event(ClientWatchEvent::error(Status::expired("too old")));
        handle.close();

        let ev1 = block_on_ready(typed_watch.next_event())
            .expect("item 1")
            .expect("ok 1");
        assert_eq!(ev1.type_str(), "ADDED");
        let pod = ev1.into_object().expect("pod");
        assert_eq!(pod.meta.name, "web-0");
        assert_eq!(pod.phase, "Running");

        let ev2 = block_on_ready(typed_watch.next_event())
            .expect("item 2")
            .expect("ok 2");
        assert!(ev2.is_initial_events_end());
        assert_eq!(ev2.type_str(), "BOOKMARK");

        let ev3 = block_on_ready(typed_watch.next_event())
            .expect("item 3")
            .expect("ok 3");
        assert_eq!(ev3.type_str(), "ERROR");
        match ev3 {
            ClientWatchEvent::Error(status) => {
                let err = ClientError::from_status(*status);
                assert!(err.is_gone());
                assert!(err.is_resource_expired());
            }
            other => unreachable!("expected Error, got {other:?}"),
        }

        assert!(block_on_ready(typed_watch.next_event()).is_none());
    }

    #[test]
    fn arc_and_ref_clients_forward_verbs_and_impersonation() {
        let mock = Arc::new(MockClient::new());
        let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "ns", "p1");
        mock.seed_object(&target, RawObject::new(ContentFormat::Protobuf, "ns|p1|Ok"))
            .expect("seed");

        let ctx = RequestContext::new(Identity::apiserver())
            .with_impersonate(Identity::service_account("ns", "worker").expect("valid sa"));
        assert!(ctx.is_impersonating());
        assert_eq!(ctx.caller_identity().username, USER_APISERVER);
        assert_eq!(
            ctx.requested_impersonation()
                .and_then(Identity::service_account_parts),
            Some(("ns", "worker"))
        );

        let got = block_on_ready(mock.get_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("ns"),
            "p1",
            &GetOptions::default(),
        ))
        .expect("get via Arc");
        assert_eq!(got.phase, "Ok");

        let del = block_on_ready(mock.delete_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("ns"),
            "p1",
            &DeleteOptions::default(),
        ))
        .expect("delete");
        assert!(matches!(del, DeleteResult::Status(s) if s.is_success()));

        // Deleting again returns 404 NotFound.
        let err = block_on_ready(mock.delete(&ctx, &target, &DeleteOptions::default()))
            .expect_err("second delete should 404");
        assert!(err.is_not_found());
        assert_eq!(err.status_code(), Some(404));

        // Verify caller and unverified requested impersonation were recorded separately.
        let calls = mock.recorded_calls();
        let first = calls.first().expect("recorded call");
        assert_eq!(first.identity.username, USER_APISERVER);
        assert_eq!(
            first
                .requested_impersonation
                .as_ref()
                .map(|id| id.username.as_str()),
            Some("system:serviceaccount:ns:worker")
        );
    }

    #[test]
    fn error_status_classifications_and_retry_after() {
        let gr = GroupResource::new("", "pods");
        let nf = ClientError::from(Status::not_found(gr, "p"));
        assert!(nf.is_not_found() && !nf.is_conflict() && !nf.is_retryable());

        let conflict = ClientError::from(Status::conflict(gr, "p", "stale"));
        assert!(conflict.is_conflict() && !conflict.is_already_exists());

        let exists = ClientError::from(Status::already_exists(gr, "p"));
        assert!(exists.is_already_exists() && !exists.is_conflict());

        let gone = ClientError::from(Status::gone("gone"));
        assert!(gone.is_gone() && !gone.is_resource_expired());

        let expired = ClientError::from(Status::expired("compacted"));
        assert!(expired.is_gone() && expired.is_resource_expired());

        let unauth = ClientError::from(Status::unauthorized(""));
        assert!(unauth.is_unauthorized());

        let forb = ClientError::from(Status::forbidden(gr, "p", "denied"));
        assert!(forb.is_forbidden());

        let tmr = ClientError::from(Status::too_many_requests("slow down", 7));
        assert!(tmr.is_too_many_requests() && tmr.is_retryable());
        assert_eq!(tmr.retry_after_seconds(), Some(7));

        let unavail = ClientError::from(Status::service_unavailable("overloaded"));
        assert!(unavail.is_service_unavailable() && unavail.is_retryable());

        let timeout = ClientError::timeout("deadline");
        assert!(timeout.is_timeout() && timeout.is_retryable());
        assert_eq!(timeout.kind(), ClientErrorKind::Timeout);

        // Codec & selector error conversions.
        let bad_sel = rk_api_meta::LabelSelector {
            match_expressions: vec![rk_api_meta::LabelSelectorRequirement {
                key: "app".to_owned(),
                operator: "Bogus".to_owned(),
                values: Vec::new(),
            }],
            ..rk_api_meta::LabelSelector::default()
        };
        let sel_err = bad_sel.validate().expect_err("invalid selector");
        let ce: ClientError = sel_err.into();
        assert_eq!(ce.kind(), ClientErrorKind::InvalidArgument);

        // GroupVersionKind <-> TypeMeta round-trip.
        let gvk = GroupVersionKind::new("apps", "v1", "Deployment");
        assert_eq!(gvk.api_version(), "apps/v1");
        assert!(!gvk.is_core());
        let tm = gvk.to_type_meta();
        assert_eq!(GroupVersionKind::from_type_meta(&tm), gvk);
    }

    #[test]
    fn typed_list_update_patch_and_delete_collection() {
        let mock = MockClient::new();
        let client: TransportClient<MockClient, MockClient> = TransportClient::Remote(mock.clone());
        let ctx = RequestContext::new(Identity::kube_controller_manager());

        let p1 = TestPod {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: "web-0".to_owned(),
                ..ObjectMeta::default()
            },
            phase: "Pending".to_owned(),
        };
        let updated = block_on_ready(client.update_typed(&ctx, &p1, &UpdateOptions::default()))
            .expect("update typed");
        assert_eq!(updated, p1);

        let listed = block_on_ready(client.list_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &ListOptions::default(),
        ))
        .expect("list typed");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed.items.first(), Some(&p1));

        let patched = block_on_ready(client.patch_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "web-0",
            PatchBody::strategic_merge_patch("default|web-0|Running"),
            &PatchOptions::default(),
        ))
        .expect("patch typed");
        assert_eq!(patched.phase, "Running");

        let status_patched = block_on_ready(client.patch_status::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "web-0",
            PatchBody::merge_patch("default|web-0|Succeeded"),
            &PatchOptions::default(),
        ))
        .expect("patch status");
        assert_eq!(status_patched.phase, "Succeeded");

        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");
        let del_col = block_on_ready(client.delete_collection(
            &ctx,
            &col,
            &DeleteCollectionOptions::default(),
        ))
        .expect("delete collection");
        assert!(del_col.is_success());
        assert!(del_col.as_status().is_some());

        let after_del = block_on_ready(client.list_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &ListOptions::default(),
        ))
        .expect("list after delete_collection");
        assert!(after_del.is_empty());
    }

    #[derive(Clone, Debug, Default, PartialEq)]
    struct TestNode {
        meta: ObjectMeta,
        ready: bool,
    }

    impl ResourceObject for TestNode {
        fn gvr() -> GroupVersionResource {
            GroupVersionResource::core_v1("nodes")
        }

        fn gvk() -> GroupVersionKind {
            GroupVersionKind::core_v1("Node")
        }

        fn is_namespaced() -> bool {
            false
        }

        fn metadata(&self) -> &ObjectMeta {
            &self.meta
        }

        fn metadata_mut(&mut self) -> &mut ObjectMeta {
            &mut self.meta
        }

        fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
            let line = format!("{}|{}", self.meta.name, self.ready);
            Ok(EncodedBody::new(format, line))
        }

        fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
            let text = core::str::from_utf8(body.as_slice())
                .map_err(|e| ClientError::codec(e.to_string()))?;
            let (name, ready) = text
                .split_once('|')
                .ok_or_else(|| ClientError::codec("invalid TestNode"))?;
            Ok(Self {
                meta: ObjectMeta {
                    name: name.to_owned(),
                    ..ObjectMeta::default()
                },
                ready: ready == "true",
            })
        }
    }

    /// Zero-serde typed watch stream backed by pre-built `T` values (no `T::decode`).
    struct SpyTypedWatchStream<T>(std::collections::VecDeque<ClientWatchEvent<T>>);

    impl<T: ResourceObject> WatchStream for SpyTypedWatchStream<T> {
        type Item = T;

        fn poll_next_event(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<ClientWatchEvent<T>, ClientError>>> {
            Poll::Ready(self.get_mut().0.pop_front().map(Ok))
        }
    }

    /// Resource type whose `decode()` always fails, proving zero-serde loopback
    /// `watch_typed` streams pre-built `T` without ever calling `T::decode`.
    #[derive(Clone, Debug, Default, PartialEq)]
    struct NoDecodePod {
        meta: ObjectMeta,
        phase: String,
    }

    impl ResourceObject for NoDecodePod {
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
            &self.meta
        }

        fn metadata_mut(&mut self) -> &mut ObjectMeta {
            &mut self.meta
        }

        fn encode(&self, _format: ContentFormat) -> Result<EncodedBody, ClientError> {
            Err(ClientError::codec(
                "NoDecodePod::encode must not be called on zero-serde loopback",
            ))
        }

        fn decode(_body: &EncodedBody) -> Result<Self, ClientError> {
            Err(ClientError::codec(
                "NoDecodePod::decode must not be called on zero-serde loopback",
            ))
        }
    }

    /// Spy Loopback client that overrides typed verbs to verify zero-serde
    /// forwarding through `TransportClient::Loopback`, `&C`, and `Arc<C>`.
    #[derive(Default)]
    struct SpyLoopback {
        dynamic_create_calls: AtomicUsize,
        typed_create_calls: AtomicUsize,
        dynamic_watch_calls: AtomicUsize,
        typed_watch_calls: AtomicUsize,
        dynamic_patch_sub_calls: AtomicUsize,
        typed_patch_sub_calls: AtomicUsize,
        dynamic_create_sub_calls: AtomicUsize,
        typed_bind_calls: AtomicUsize,
        list_metadata_calls: AtomicUsize,
        watch_metadata_calls: AtomicUsize,
        typed_watch_events: std::sync::Mutex<Option<Box<dyn core::any::Any + Send>>>,
    }

    impl SpyLoopback {
        fn seed_typed_watch<T: ResourceObject>(&self, events: Vec<ClientWatchEvent<T>>) {
            let queue: std::collections::VecDeque<ClientWatchEvent<T>> = events.into();
            let mut guard = self
                .typed_watch_events
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *guard = Some(Box::new(queue));
        }
    }

    impl RkClient for SpyLoopback {
        type Watch = MockWatchStream;
        type TypedWatch<T: ResourceObject> = SpyTypedWatchStream<T>;

        async fn get(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _opts: &GetOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn list(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &ListOptions,
        ) -> Result<ListResult<RawObject>, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn list_metadata(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &ListOptions,
        ) -> Result<ListResult<RawObject>, ClientError> {
            self.list_metadata_calls.fetch_add(1, Ordering::SeqCst);
            Ok(ListResult::new(
                rk_api_meta::ListMeta::default(),
                Vec::new(),
            ))
        }

        async fn create(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _body: EncodedBody,
            _opts: &CreateOptions,
        ) -> Result<RawObject, ClientError> {
            self.dynamic_create_calls.fetch_add(1, Ordering::SeqCst);
            Err(ClientError::transport("dynamic create must not be called"))
        }

        async fn update(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _body: EncodedBody,
            _opts: &UpdateOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn patch(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _patch: PatchBody,
            _opts: &PatchOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn delete(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _opts: &DeleteOptions,
        ) -> Result<DeleteResult<RawObject>, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn delete_collection(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &DeleteCollectionOptions,
        ) -> Result<DeleteCollectionResult, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn watch(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &WatchOptions,
        ) -> Result<Self::Watch, ClientError> {
            self.dynamic_watch_calls.fetch_add(1, Ordering::SeqCst);
            Err(ClientError::transport("dynamic watch must not be called"))
        }

        async fn watch_metadata(
            &self,
            _ctx: &RequestContext,
            _collection: &CollectionRef,
            _opts: &WatchOptions,
        ) -> Result<Self::Watch, ClientError> {
            self.watch_metadata_calls.fetch_add(1, Ordering::SeqCst);
            let (_h, s) = MockWatchStream::pair();
            Ok(s)
        }

        async fn watch_typed<T: ResourceObject>(
            &self,
            _ctx: &RequestContext,
            _namespace: NamespaceScope,
            opts: &WatchOptions,
        ) -> Result<Self::TypedWatch<T>, ClientError> {
            opts.validate()?;
            self.typed_watch_calls.fetch_add(1, Ordering::SeqCst);
            let queued = {
                let mut guard = self
                    .typed_watch_events
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.take()
            };
            let events = queued
                .and_then(|b| {
                    b.downcast::<std::collections::VecDeque<ClientWatchEvent<T>>>()
                        .ok()
                })
                .map(|b| *b)
                .unwrap_or_default();
            Ok(SpyTypedWatchStream(events))
        }

        async fn get_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &Subresource,
            _opts: &GetOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn update_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &Subresource,
            _body: EncodedBody,
            _opts: &UpdateOptions,
        ) -> Result<RawObject, ClientError> {
            Err(ClientError::transport("unused"))
        }

        async fn patch_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &Subresource,
            _patch: PatchBody,
            _opts: &PatchOptions,
        ) -> Result<RawObject, ClientError> {
            self.dynamic_patch_sub_calls.fetch_add(1, Ordering::SeqCst);
            Err(ClientError::transport(
                "dynamic patch_subresource must not be called",
            ))
        }

        async fn create_subresource(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &Subresource,
            _body: EncodedBody,
            _opts: &CreateOptions,
        ) -> Result<RawObject, ClientError> {
            self.dynamic_create_sub_calls.fetch_add(1, Ordering::SeqCst);
            Err(ClientError::transport(
                "dynamic create_subresource must not be called",
            ))
        }

        async fn create_typed<T: ResourceObject>(
            &self,
            _ctx: &RequestContext,
            obj: &T,
            _opts: &CreateOptions,
        ) -> Result<T, ClientError> {
            self.typed_create_calls.fetch_add(1, Ordering::SeqCst);
            // Round-trip via direct decode only to return a T; no dynamic create call.
            let body = obj.encode(ContentFormat::Protobuf)?;
            T::decode(&body)
        }

        async fn patch_subresource_typed<T: ResourceObject>(
            &self,
            _ctx: &RequestContext,
            _target: &ObjectRef,
            _subresource: &Subresource,
            patch: PatchBody,
            _opts: &PatchOptions,
        ) -> Result<T, ClientError> {
            self.typed_patch_sub_calls.fetch_add(1, Ordering::SeqCst);
            T::decode(&EncodedBody::protobuf(patch.bytes))
        }

        async fn bind_pod<B: ResourceObject>(
            &self,
            _ctx: &RequestContext,
            _namespace: &str,
            _pod_name: &str,
            _binding: &B,
            _opts: &CreateOptions,
        ) -> Result<Status, ClientError> {
            self.typed_bind_calls.fetch_add(1, Ordering::SeqCst);
            Ok(Status::ok())
        }
    }

    #[test]
    fn transport_ref_and_arc_forward_typed_loopback_without_dynamic_serde() {
        let spy = Arc::new(SpyLoopback::default());
        let transport: TransportClient<Arc<SpyLoopback>, MockClient> =
            TransportClient::Loopback(Arc::clone(&spy));
        let transport_ref = &transport;
        let transport_arc = Arc::new(TransportClient::<Arc<SpyLoopback>, MockClient>::Loopback(
            Arc::clone(&spy),
        ));

        let ctx = RequestContext::new(Identity::kube_scheduler());
        let pod = TestPod {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: "web-0".to_owned(),
                ..ObjectMeta::default()
            },
            phase: "Pending".to_owned(),
        };

        // Via TransportClient::Loopback, &TransportClient, and Arc<TransportClient>:
        let c1 = block_on_ready(transport.create_typed(&ctx, &pod, &CreateOptions::default()))
            .expect("transport create_typed");
        let c2 = block_on_ready(transport_ref.create_typed(&ctx, &pod, &CreateOptions::default()))
            .expect("ref create_typed");
        let c3 = block_on_ready(transport_arc.create_typed(&ctx, &pod, &CreateOptions::default()))
            .expect("arc create_typed");
        assert_eq!(c1, pod);
        assert_eq!(c2, pod);
        assert_eq!(c3, pod);

        let target =
            ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "web-0");
        let p_sub: TestPayload = block_on_ready(transport.patch_subresource_typed(
            &ctx,
            &target,
            &Subresource::Resize,
            PatchBody::merge_patch("cpu=2"),
            &PatchOptions::default(),
        ))
        .expect("patch_subresource_typed");
        assert_eq!(p_sub.value, "cpu=2");

        let bind_status = block_on_ready(transport_arc.bind_pod(
            &ctx,
            "default",
            "web-0",
            &p_sub,
            &CreateOptions::default(),
        ))
        .expect("bind_pod");
        assert!(bind_status.is_success());

        // True zero-serde typed watch via TransportClient::Loopback, &C, and Arc<C>:
        let pre_built = NoDecodePod {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: "zero-serde-0".to_owned(),
                ..ObjectMeta::default()
            },
            phase: "Running".to_owned(),
        };
        spy.seed_typed_watch(vec![
            ClientWatchEvent::Added(pre_built.clone()),
            ClientWatchEvent::initial_events_end_bookmark("77"),
        ]);
        let mut typed_stream = block_on_ready(transport.watch_typed::<NoDecodePod>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &WatchOptions::watch_list(),
        ))
        .expect("loopback watch_typed");
        let ev1 = block_on_ready(typed_stream.next_event())
            .expect("ev1")
            .expect("ok ev1");
        assert_eq!(ev1.into_object(), Some(pre_built.clone()));
        let ev2 = block_on_ready(typed_stream.next_event())
            .expect("ev2")
            .expect("ok ev2");
        assert!(ev2.is_initial_events_end());
        assert!(block_on_ready(typed_stream.next_event()).is_none());

        // Also forward watch_typed through &TransportClient and Arc<TransportClient>.
        spy.seed_typed_watch(vec![ClientWatchEvent::Modified(pre_built.clone())]);
        let mut ref_stream = block_on_ready(transport_ref.watch_typed::<NoDecodePod>(
            &ctx,
            NamespaceScope::Cluster,
            &WatchOptions::new(),
        ))
        .expect("ref watch_typed");
        assert_eq!(
            block_on_ready(ref_stream.next_event())
                .expect("ref ev")
                .expect("ok ref ev")
                .into_object(),
            Some(pre_built.clone())
        );

        spy.seed_typed_watch(vec![ClientWatchEvent::Deleted(pre_built.clone())]);
        let mut arc_stream = block_on_ready(transport_arc.watch_typed::<NoDecodePod>(
            &ctx,
            NamespaceScope::Cluster,
            &WatchOptions::new(),
        ))
        .expect("arc watch_typed");
        assert_eq!(
            block_on_ready(arc_stream.next_event())
                .expect("arc ev")
                .expect("ok arc ev")
                .into_object(),
            Some(pre_built)
        );

        assert_eq!(spy.typed_create_calls.load(Ordering::SeqCst), 3);
        assert_eq!(spy.dynamic_create_calls.load(Ordering::SeqCst), 0);
        assert_eq!(spy.typed_watch_calls.load(Ordering::SeqCst), 3);
        assert_eq!(spy.dynamic_watch_calls.load(Ordering::SeqCst), 0);
        assert_eq!(spy.typed_patch_sub_calls.load(Ordering::SeqCst), 1);
        assert_eq!(spy.dynamic_patch_sub_calls.load(Ordering::SeqCst), 0);
        assert_eq!(spy.typed_bind_calls.load(Ordering::SeqCst), 1);
        assert_eq!(spy.dynamic_create_sub_calls.load(Ordering::SeqCst), 0);

        // Verify list_metadata & watch_metadata forward through TransportClient, &C, and Arc<C>.
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");
        let _ = block_on_ready(transport.list_metadata(&ctx, &col, &ListOptions::default()))
            .expect("transport list_metadata");
        let _ = block_on_ready(transport_ref.list_metadata(&ctx, &col, &ListOptions::default()))
            .expect("ref list_metadata");
        let _ = block_on_ready(transport_arc.list_metadata(&ctx, &col, &ListOptions::default()))
            .expect("arc list_metadata");
        let _ = block_on_ready(transport.watch_metadata(&ctx, &col, &WatchOptions::default()))
            .expect("transport watch_metadata");
        let _ = block_on_ready(transport_ref.watch_metadata(&ctx, &col, &WatchOptions::default()))
            .expect("ref watch_metadata");
        let _ = block_on_ready(transport_arc.watch_metadata(&ctx, &col, &WatchOptions::default()))
            .expect("arc watch_metadata");
        assert_eq!(spy.list_metadata_calls.load(Ordering::SeqCst), 3);
        assert_eq!(spy.watch_metadata_calls.load(Ordering::SeqCst), 3);
        assert_eq!(spy.dynamic_watch_calls.load(Ordering::SeqCst), 0);

        // Default delegation on MockClient (which does not override list_metadata/watch_metadata).
        let mock = MockClient::new();
        let (_mh, ms) = MockWatchStream::pair();
        mock.enqueue_watch(ms);
        let listed = block_on_ready(mock.list_metadata(&ctx, &col, &ListOptions::default()))
            .expect("mock default list_metadata");
        assert!(listed.is_empty());
        let _watched = block_on_ready(mock.watch_metadata(&ctx, &col, &WatchOptions::default()))
            .expect("mock default watch_metadata");
        let calls = mock.recorded_calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls.first().expect("c0").verb, MockVerb::List);
        assert_eq!(calls.get(1).expect("c1").verb, MockVerb::Watch);
    }

    #[test]
    fn typed_verbs_enforce_resource_namespaced_scope() {
        let mock = MockClient::new();
        let ctx = RequestContext::new(Identity::kube_controller_manager());

        // Seed pods in two namespaces and a cluster-scoped node.
        let p1 = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "ns-a", "p1");
        let p2 = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "ns-b", "p2");
        let n1 = ObjectRef::cluster(GroupVersionResource::core_v1("nodes"), "node-1");
        mock.seed_object(&p1, RawObject::new(ContentFormat::Protobuf, "ns-a|p1|Ok"))
            .expect("seed p1");
        mock.seed_object(&p2, RawObject::new(ContentFormat::Protobuf, "ns-b|p2|Ok"))
            .expect("seed p2");
        mock.seed_object(&n1, RawObject::new(ContentFormat::Protobuf, "node-1|true"))
            .expect("seed n1");

        // All-namespace list_typed and watch_typed on namespaced TestPod are VALID!
        let all_pods = block_on_ready(mock.list_typed::<TestPod>(
            &ctx,
            NamespaceScope::Cluster,
            &ListOptions::default(),
        ))
        .expect("all-namespaces list_typed must succeed");
        assert_eq!(all_pods.len(), 2);

        let (_h, stream) = MockWatchStream::pair();
        mock.enqueue_watch(stream);
        let _all_watch = block_on_ready(mock.watch_typed::<TestPod>(
            &ctx,
            NamespaceScope::Cluster,
            &WatchOptions::new(),
        ))
        .expect("all-namespaces watch_typed must succeed");

        // Single-object verbs on namespaced TestPod with NamespaceScope::Cluster MUST fail!
        let err = block_on_ready(mock.get_typed::<TestPod>(
            &ctx,
            NamespaceScope::Cluster,
            "p1",
            &GetOptions::default(),
        ))
        .expect_err("get_typed cluster on namespaced");
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

        assert_eq!(
            block_on_ready(mock.patch_typed::<TestPod>(
                &ctx,
                NamespaceScope::Cluster,
                "p1",
                PatchBody::merge_patch("ns-a|p1|Ok"),
                &PatchOptions::default(),
            ))
            .expect_err("patch_typed cluster on namespaced")
            .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.patch_status::<TestPod>(
                &ctx,
                NamespaceScope::Cluster,
                "p1",
                PatchBody::merge_patch("ns-a|p1|Ok"),
                &PatchOptions::default(),
            ))
            .expect_err("patch_status cluster on namespaced")
            .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.delete_typed::<TestPod>(
                &ctx,
                NamespaceScope::Cluster,
                "p1",
                &DeleteOptions::default(),
            ))
            .expect_err("delete_typed cluster on namespaced")
            .kind(),
            ClientErrorKind::InvalidArgument
        );

        // Cluster-scoped TestNode + NamespaceScope::Namespaced MUST ALWAYS fail!
        let ns = NamespaceScope::namespaced("default");
        assert_eq!(
            block_on_ready(mock.get_typed::<TestNode>(
                &ctx,
                ns.clone(),
                "node-1",
                &GetOptions::default()
            ))
            .expect_err("get_typed namespaced on cluster")
            .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.list_typed::<TestNode>(&ctx, ns.clone(), &ListOptions::default()))
                .expect_err("list_typed namespaced on cluster")
                .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.watch_typed::<TestNode>(&ctx, ns.clone(), &WatchOptions::new()))
                .expect_err("watch_typed namespaced on cluster")
                .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.patch_typed::<TestNode>(
                &ctx,
                ns.clone(),
                "node-1",
                PatchBody::merge_patch("node-1|true"),
                &PatchOptions::default(),
            ))
            .expect_err("patch_typed namespaced on cluster")
            .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.patch_status::<TestNode>(
                &ctx,
                ns.clone(),
                "node-1",
                PatchBody::merge_patch("node-1|true"),
                &PatchOptions::default(),
            ))
            .expect_err("patch_status namespaced on cluster")
            .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.delete_typed::<TestNode>(
                &ctx,
                ns,
                "node-1",
                &DeleteOptions::default(),
            ))
            .expect_err("delete_typed namespaced on cluster")
            .kind(),
            ClientErrorKind::InvalidArgument
        );

        // Cluster-scoped node with metadata.namespace set fails create_typed / update_typed.
        let bad_node = TestNode {
            meta: ObjectMeta {
                namespace: "default".to_owned(),
                name: "node-2".to_owned(),
                ..ObjectMeta::default()
            },
            ready: true,
        };
        assert_eq!(
            block_on_ready(mock.create_typed(&ctx, &bad_node, &CreateOptions::default()))
                .expect_err("cluster create_typed with namespace")
                .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            block_on_ready(mock.update_typed(&ctx, &bad_node, &UpdateOptions::default()))
                .expect_err("cluster update_typed with namespace")
                .kind(),
            ClientErrorKind::InvalidArgument
        );
    }

    #[test]
    fn typed_subresource_verbs_use_parent_ref_scope() {
        let mock = MockClient::new();
        let ctx = RequestContext::new(Identity::kube_controller_manager());

        // Namespaced Scale-like payload (TestPayload::is_namespaced() == true)
        // served on a cluster-scoped parent CRD ObjectRef must succeed.
        let cluster_crd = ObjectRef::cluster(
            GroupVersionResource::new("example.io", "v1", "clusterwidgets"),
            "global-widget",
        );
        let scale = TestPayload {
            meta: ObjectMeta::default(),
            value: "replicas=5".to_owned(),
        };
        let updated_scale = block_on_ready(mock.update_subresource_typed(
            &ctx,
            &cluster_crd,
            &Subresource::Scale,
            &scale,
            &UpdateOptions::default(),
        ))
        .expect("update_subresource_typed namespaced payload on cluster parent");
        assert_eq!(updated_scale.value, "replicas=5");

        let got_scale: TestPayload = block_on_ready(mock.get_subresource_typed(
            &ctx,
            &cluster_crd,
            &Subresource::Scale,
            &GetOptions::default(),
        ))
        .expect("get_subresource_typed namespaced payload on cluster parent");
        assert_eq!(got_scale.value, "replicas=5");

        let patched_scale: TestPayload = block_on_ready(mock.patch_subresource_typed(
            &ctx,
            &cluster_crd,
            &Subresource::Scale,
            PatchBody::merge_patch("replicas=7"),
            &PatchOptions::default(),
        ))
        .expect("patch_subresource_typed namespaced payload on cluster parent");
        assert_eq!(patched_scale.value, "replicas=7");

        let created_sub: TestPayload = block_on_ready(mock.create_subresource_typed(
            &ctx,
            &cluster_crd,
            &Subresource::Scale,
            &scale,
            &CreateOptions::default(),
        ))
        .expect("create_subresource_typed namespaced payload on cluster parent");
        assert_eq!(created_sub.value, "replicas=5");

        // Vice versa: cluster-scoped payload (TestNode::is_namespaced() == false)
        // on a namespaced parent ObjectRef must also succeed.
        let namespaced_parent = ObjectRef::namespaced(
            GroupVersionResource::new("apps", "v1", "deployments"),
            "prod",
            "api",
        );
        let cluster_payload = TestNode {
            meta: ObjectMeta {
                name: "sub-node".to_owned(),
                ..ObjectMeta::default()
            },
            ready: true,
        };
        let updated_rev = block_on_ready(mock.update_subresource_typed(
            &ctx,
            &namespaced_parent,
            &Subresource::Scale,
            &cluster_payload,
            &UpdateOptions::default(),
        ))
        .expect("update_subresource_typed cluster payload on namespaced parent");
        assert_eq!(updated_rev, cluster_payload);

        let got_rev: TestNode = block_on_ready(mock.get_subresource_typed(
            &ctx,
            &namespaced_parent,
            &Subresource::Scale,
            &GetOptions::default(),
        ))
        .expect("get_subresource_typed cluster payload on namespaced parent");
        assert_eq!(got_rev, cluster_payload);

        let patched_rev: TestNode = block_on_ready(mock.patch_subresource_typed(
            &ctx,
            &namespaced_parent,
            &Subresource::Scale,
            PatchBody::merge_patch("sub-node|false"),
            &PatchOptions::default(),
        ))
        .expect("patch_subresource_typed cluster payload on namespaced parent");
        assert!(!patched_rev.ready);

        let created_rev: TestNode = block_on_ready(mock.create_subresource_typed(
            &ctx,
            &namespaced_parent,
            &Subresource::Scale,
            &cluster_payload,
            &CreateOptions::default(),
        ))
        .expect("create_subresource_typed cluster payload on namespaced parent");
        assert_eq!(created_rev, cluster_payload);
    }

    #[test]
    fn error_upstream_reason_precedence_and_header_retry_after() {
        // Known upstream StatusReason set check.
        for known in [
            "Unauthorized",
            "Forbidden",
            "NotFound",
            "AlreadyExists",
            "Conflict",
            "Gone",
            "Invalid",
            "ServerTimeout",
            "StorageReadError",
            "Timeout",
            "TooManyRequests",
            "BadRequest",
            "MethodNotAllowed",
            "NotAcceptable",
            "RequestEntityTooLarge",
            "UnsupportedMediaType",
            "InternalError",
            "Expired",
            "ServiceUnavailable",
        ] {
            assert!(is_known_status_reason(known), "{known} must be known");
        }
        for unknown in ["", "Unknown", "VendorOverloaded", "CustomProxyError"] {
            assert!(
                !is_known_status_reason(unknown),
                "{unknown} must not be known"
            );
        }

        // HTTP 500 ServerTimeout must match is_server_timeout() and NOT is_internal_error().
        let server_timeout =
            ClientError::from_status(Status::failure(500, "ServerTimeout", "etcd busy"));
        assert!(server_timeout.is_server_timeout());
        assert!(server_timeout.is_timeout());
        assert!(!server_timeout.is_internal_error());
        assert!(server_timeout.is_retryable());

        // HTTP 500 StorageReadError (Go StatusReasonStoreReadError) is a known reason
        // and must NOT fall back to is_internal_error() or is_retryable().
        let storage_read =
            ClientError::from_status(Status::failure(500, "StorageReadError", "corrupt key"));
        assert!(!storage_read.is_internal_error());
        assert!(!storage_read.is_retryable());

        // Unrecognized / vendor-defined reasons fall back to HTTP status code.
        let vendor_503 =
            ClientError::from_status(Status::failure(503, "VendorOverloaded", "try later"));
        assert!(vendor_503.is_service_unavailable());
        assert!(vendor_503.is_retryable());
        let vendor_404 = ClientError::from_status(Status::failure(404, "VendorMissing", "gone"));
        assert!(vendor_404.is_not_found());
        let vendor_504 =
            ClientError::from_status(Status::failure(504, "VendorGatewayTimeout", "slow"));
        assert!(vendor_504.is_timeout());
        assert!(!vendor_504.is_server_timeout());

        // HTTP 404 Forbidden must NOT match is_not_found().
        let masked_forbidden =
            ClientError::from_status(Status::failure(404, "Forbidden", "hidden"));
        assert!(masked_forbidden.is_forbidden());
        assert!(!masked_forbidden.is_not_found());

        // Empty or "Unknown" reason falls back to HTTP status code.
        let bare_404 = ClientError::from_status(Status::failure(404, "", "not found"));
        assert!(bare_404.is_not_found());
        let unknown_500 = ClientError::from_status(Status::failure(500, "Unknown", "boom"));
        assert!(unknown_500.is_internal_error());
        assert!(unknown_500.is_retryable());

        // Explicit 429 compatibility fallback for is_too_many_requests().
        let proxy_429 =
            ClientError::from_status(Status::failure(429, "ServiceUnavailable", "throttled"));
        assert!(proxy_429.is_too_many_requests());
        assert!(proxy_429.is_service_unavailable());
        assert!(proxy_429.is_retryable());

        // Header-only Retry-After must NOT mutate the stored Status.
        let base_status = Status::service_unavailable("busy");
        let with_hdr = ClientError::from_status(base_status.clone()).with_retry_after_seconds(12);
        assert_eq!(with_hdr.retry_after_seconds(), Some(12));
        assert_eq!(with_hdr.status(), Some(&base_status));
        assert!(with_hdr.status().expect("status").details.is_none());

        // Explicit Retry-After: 0 must be preserved as Some(0) (not None and
        // never falling back to a larger StatusDetails.retryAfterSeconds).
        let with_zero = ClientError::from_status(Status::too_many_requests("throttled", 30))
            .with_retry_after_seconds(0);
        assert_eq!(with_zero.retry_after_seconds(), Some(0));
        let without_hdr_zero_body =
            ClientError::from_status(Status::too_many_requests("throttled", 0));
        assert_eq!(without_hdr_zero_body.retry_after_seconds(), None);

        // StreamClosed and 500 InternalError are retryable; 410 Expired is NOT blindly retryable.
        assert!(ClientError::stream_closed("eof").is_retryable());
        assert!(ClientError::from_status(Status::internal_error("panic")).is_retryable());
        let expired = ClientError::from_status(Status::expired("compacted"));
        assert!(expired.is_resource_expired());
        assert!(!expired.is_retryable());
    }

    #[test]
    fn mock_structural_isolation_delete_modes_and_fused_watch() {
        let mock = MockClient::with_format(ContentFormat::Json);
        let ctx = RequestContext::new(Identity::kube_controller_manager());

        // Seed namespaces + pods across two namespaces and check rev bumps.
        let rev0 = mock.current_revision();
        let ns_ref = ObjectRef::cluster(GroupVersionResource::core_v1("namespaces"), "default");
        mock.seed_object(
            &ns_ref,
            RawObject::new(ContentFormat::Json, r#"{"metadata":{"name":"default"}}"#),
        )
        .expect("seed ns");
        assert!(mock.current_revision() > rev0);

        let pod_col_a = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");
        let pod_col_b =
            CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "kube-system");

        // Create JSON pods and verify read-after-write using metadata.name.
        let created_a = block_on_ready(mock.create(
            &ctx,
            &pod_col_a,
            EncodedBody::json(r#"{"metadata":{"name":"web-0"}}"#),
            &CreateOptions::default(),
        ))
        .expect("create web-0");
        assert!(!created_a.resource_version.is_empty());

        let fetched_a = block_on_ready(mock.get(
            &ctx,
            &ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "web-0"),
            &GetOptions::default(),
        ))
        .expect("read-after-write web-0");
        assert_eq!(fetched_a.as_bytes(), br#"{"metadata":{"name":"web-0"}}"#);

        // Duplicate create returns 409 AlreadyExists.
        let dup = block_on_ready(mock.create(
            &ctx,
            &pod_col_a,
            EncodedBody::json(r#"{"metadata":{"name":"web-0"}}"#),
            &CreateOptions::default(),
        ))
        .expect_err("duplicate create must fail");
        assert!(dup.is_already_exists());

        block_on_ready(mock.create(
            &ctx,
            &pod_col_b,
            EncodedBody::json(r#"{"metadata":{"name":"coredns-0"}}"#),
            &CreateOptions::default(),
        ))
        .expect("create coredns-0");

        // Listing namespaces MUST NOT leak pods!
        let ns_list = block_on_ready(mock.list(
            &ctx,
            &CollectionRef::cluster(GroupVersionResource::core_v1("namespaces")),
            &ListOptions::default(),
        ))
        .expect("list namespaces");
        assert_eq!(ns_list.len(), 1);

        // All-namespace list of pods returns both namespaces' pods.
        let all_pods = block_on_ready(mock.list(
            &ctx,
            &CollectionRef::cluster(GroupVersionResource::core_v1("pods")),
            &ListOptions::default(),
        ))
        .expect("all-ns pods");
        assert_eq!(all_pods.len(), 2);

        // delete_collection in "default" removes ONLY default pods and preserves kube-system & namespaces.
        mock.set_delete_collection_returns_list(true);
        let del_col = block_on_ready(mock.delete_collection(
            &ctx,
            &pod_col_a,
            &DeleteCollectionOptions::default(),
        ))
        .expect("delete_collection returning list");
        let deleted_list = del_col
            .as_list()
            .expect("expected DeleteCollectionResult::List");
        assert_eq!(deleted_list.len(), 1);
        assert_eq!(
            block_on_ready(mock.list(&ctx, &pod_col_b, &ListOptions::default()))
                .expect("kube-system pods intact")
                .len(),
            1
        );

        // Exercise delete_typed returning DeleteResult::Object (terminating + snapshot).
        let pod_target =
            ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "ns-del", "p-fin");
        mock.seed_object(
            &pod_target,
            RawObject::new(ContentFormat::Protobuf, "ns-del|p-fin|Terminating"),
        )
        .expect("seed p-fin");
        mock.set_delete_returns_object(&pod_target, true)
            .expect("set finalizer mode");
        let term = block_on_ready(mock.delete_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("ns-del"),
            "p-fin",
            &DeleteOptions::default(),
        ))
        .expect("terminating delete_typed");
        assert!(matches!(term, DeleteResult::Object(ref p) if p.phase == "Terminating"));
        // Still present in store because keep_object == true.
        assert!(block_on_ready(mock.get(&ctx, &pod_target, &GetOptions::default())).is_ok());

        // Now return deleted snapshot (keep_object == false).
        mock.set_delete_returns_object(&pod_target, false)
            .expect("set snapshot mode");
        let snap = block_on_ready(mock.delete_typed::<TestPod>(
            &ctx,
            NamespaceScope::namespaced("ns-del"),
            "p-fin",
            &DeleteOptions::default(),
        ))
        .expect("snapshot delete_typed");
        assert!(matches!(snap, DeleteResult::Object(ref p) if p.meta.name == "p-fin"));
        assert!(
            block_on_ready(mock.get(&ctx, &pod_target, &GetOptions::default()))
                .expect_err("removed after snapshot delete")
                .is_not_found()
        );

        // Watch with no stream enqueued returns Err(Transport), never forever-Pending!
        let watch_err = block_on_ready(mock.watch(&ctx, &pod_col_a, &WatchOptions::new()))
            .expect_err("unseeded watch must error");
        assert_eq!(watch_err.kind(), ClientErrorKind::Transport);

        // Fused MockWatchStream ignores pushes after close().
        let (handle, mut stream) = MockWatchStream::pair();
        assert!(handle.push_event(ClientWatchEvent::bookmark("1")));
        handle.close();
        assert!(!handle.push_event(ClientWatchEvent::bookmark("2")));
        assert!(!handle.push_error(ClientError::transport("ignored")));
        assert!(block_on_ready(stream.next_event()).is_some());
        assert!(block_on_ready(stream.next_event()).is_none());
        assert!(block_on_ready(stream.next_event()).is_none());
    }

    #[test]
    fn status_codec_roundtrips_across_all_content_formats() {
        let sample = Status::unprocessable(
            "apps",
            "Deployment",
            "api",
            vec![rk_api_meta::StatusCause {
                reason: "FieldValueInvalid".to_owned(),
                message: "must be >= 0".to_owned(),
                field: "spec.replicas".to_owned(),
            }],
        );
        let tmr = Status::too_many_requests("slow down", 9);

        for fmt in [
            ContentFormat::Protobuf,
            ContentFormat::Json,
            ContentFormat::Cbor,
        ] {
            let ok_body = EncodedBody::from_status(&Status::ok(), fmt).expect("encode ok");
            let ok_dec = ok_body.decode_status().expect("decode ok");
            assert!(ok_dec.is_success());
            assert_eq!(ok_dec.code, 200);

            let tmr_body = EncodedBody::from_status(&tmr, fmt).expect("encode tmr");
            let tmr_dec = tmr_body.decode_status().expect("decode tmr");
            assert_eq!(tmr_dec.code, 429);
            assert_eq!(tmr_dec.reason, "TooManyRequests");
            assert_eq!(
                tmr_dec.details.as_deref().map(|d| d.retry_after_seconds),
                Some(9)
            );
        }

        // Full metadata + details.causes roundtrip across Protobuf, JSON, and CBOR.
        let mut rich = sample;
        rich.metadata = rk_api_meta::ListMeta {
            self_link: "/apis/apps/v1/namespaces/prod/deployments/api".to_owned(),
            resource_version: "4242".to_owned(),
            continue_: "tok-1".to_owned(),
            remaining_item_count: Some(7),
            ..rk_api_meta::ListMeta::default()
        };
        for fmt in [
            ContentFormat::Protobuf,
            ContentFormat::Json,
            ContentFormat::Cbor,
        ] {
            let body = EncodedBody::from_status(&rich, fmt).expect("encode rich status");
            if fmt == ContentFormat::Cbor {
                assert!(
                    body.as_slice().starts_with(&[0xd9, 0xd9, 0xf7]),
                    "CBOR Status must start with self-described tag 55799"
                );
            }
            let dec = body.decode_status().expect("decode rich status");
            assert_eq!(dec, rich, "format {fmt:?} failed full roundtrip");
        }
    }

    #[test]
    fn status_codec_decodes_upstream_k8s_cbor_with_tag_55799_and_byte_strings() {
        fn put_cbor_head(out: &mut Vec<u8>, major: u8, val: u64) {
            let prefix = major << 5;
            if val < 24 {
                let [lo, ..] = val.to_le_bytes();
                out.push(prefix | lo);
            } else if let Ok(v8) = u8::try_from(val) {
                out.push(prefix | 24);
                out.push(v8);
            } else if let Ok(v16) = u16::try_from(val) {
                out.push(prefix | 25);
                out.extend_from_slice(&v16.to_be_bytes());
            } else if let Ok(v32) = u32::try_from(val) {
                out.push(prefix | 26);
                out.extend_from_slice(&v32.to_be_bytes());
            } else {
                out.push(prefix | 27);
                out.extend_from_slice(&val.to_be_bytes());
            }
        }
        fn put_bstr(out: &mut Vec<u8>, s: &[u8]) {
            put_cbor_head(out, 2, u64::try_from(s.len()).expect("len fits u64"));
            out.extend_from_slice(s);
        }

        // Authentic upstream Kubernetes CBOR Status:
        // tag 55799 + map with byte-string keys & values, populated metadata & details.causes.
        let mut wire = Vec::new();
        wire.extend_from_slice(&[0xd9, 0xd9, 0xf7]); // tag 55799
        put_cbor_head(&mut wire, 5, 8); // 8 top-level entries

        put_bstr(&mut wire, b"kind");
        put_bstr(&mut wire, b"Status");

        put_bstr(&mut wire, b"apiVersion");
        put_bstr(&mut wire, b"v1");

        put_bstr(&mut wire, b"metadata");
        put_cbor_head(&mut wire, 5, 4);
        put_bstr(&mut wire, b"selfLink");
        put_bstr(&mut wire, b"/api/v1/namespaces/default/pods");
        put_bstr(&mut wire, b"resourceVersion");
        put_bstr(&mut wire, b"9001");
        put_bstr(&mut wire, b"continue");
        put_bstr(&mut wire, b"eyJ2IjoiMSJ9");
        put_bstr(&mut wire, b"remainingItemCount");
        put_cbor_head(&mut wire, 0, 12);

        put_bstr(&mut wire, b"status");
        put_bstr(&mut wire, b"Failure");

        put_bstr(&mut wire, b"message");
        put_bstr(&mut wire, b"Pod \"web-0\" is invalid");

        put_bstr(&mut wire, b"reason");
        put_bstr(&mut wire, b"Invalid");

        put_bstr(&mut wire, b"details");
        put_cbor_head(&mut wire, 5, 6);
        put_bstr(&mut wire, b"name");
        put_bstr(&mut wire, b"web-0");
        put_bstr(&mut wire, b"group");
        put_bstr(&mut wire, b"");
        put_bstr(&mut wire, b"kind");
        put_bstr(&mut wire, b"Pod");
        put_bstr(&mut wire, b"uid");
        put_bstr(&mut wire, b"uid-123");
        put_bstr(&mut wire, b"retryAfterSeconds");
        put_cbor_head(&mut wire, 0, 5);
        put_bstr(&mut wire, b"causes");
        put_cbor_head(&mut wire, 4, 2);
        // cause 1
        put_cbor_head(&mut wire, 5, 3);
        put_bstr(&mut wire, b"reason");
        put_bstr(&mut wire, b"FieldValueInvalid");
        put_bstr(&mut wire, b"message");
        put_bstr(&mut wire, b"must be >= 0");
        put_bstr(&mut wire, b"field");
        put_bstr(&mut wire, b"spec.replicas");
        // cause 2
        put_cbor_head(&mut wire, 5, 3);
        put_bstr(&mut wire, b"reason");
        put_bstr(&mut wire, b"FieldValueRequired");
        put_bstr(&mut wire, b"message");
        put_bstr(&mut wire, b"required value");
        put_bstr(&mut wire, b"field");
        put_bstr(&mut wire, b"spec.containers");

        put_bstr(&mut wire, b"code");
        put_cbor_head(&mut wire, 0, 422);

        let decoded = EncodedBody::new(ContentFormat::Cbor, wire.clone())
            .decode_status()
            .expect("decode upstream CBOR Status");

        assert_eq!(decoded.type_meta.kind, "Status");
        assert_eq!(decoded.type_meta.api_version, "v1");
        assert_eq!(
            decoded.metadata.self_link,
            "/api/v1/namespaces/default/pods"
        );
        assert_eq!(decoded.metadata.resource_version, "9001");
        assert_eq!(decoded.metadata.continue_, "eyJ2IjoiMSJ9");
        assert_eq!(decoded.metadata.remaining_item_count, Some(12));
        assert_eq!(decoded.status, "Failure");
        assert_eq!(decoded.message, "Pod \"web-0\" is invalid");
        assert_eq!(decoded.reason, "Invalid");
        assert_eq!(decoded.code, 422);
        let details = decoded.details.as_deref().expect("details present");
        assert_eq!(details.name, "web-0");
        assert_eq!(details.kind, "Pod");
        assert_eq!(details.uid, "uid-123");
        assert_eq!(details.retry_after_seconds, 5);
        assert_eq!(details.causes.len(), 2);
        assert_eq!(
            details.causes.first().expect("cause 0").field,
            "spec.replicas"
        );
        assert_eq!(
            details.causes.get(1).expect("cause 1").reason,
            "FieldValueRequired"
        );

        // Round-trip our own CBOR encoder losslessly (with tag 55799).
        let reencoded =
            EncodedBody::from_status(&decoded, ContentFormat::Cbor).expect("encode CBOR");
        assert!(reencoded.as_slice().starts_with(&[0xd9, 0xd9, 0xf7]));
        let roundtripped = reencoded.decode_status().expect("decode reencoded CBOR");
        assert_eq!(roundtripped, decoded);

        // Untagged CBOR map (without tag 55799) also decodes cleanly.
        let untagged =
            EncodedBody::new(ContentFormat::Cbor, wire.get(3..).expect("slice").to_vec())
                .decode_status()
                .expect("decode untagged CBOR");
        assert_eq!(untagged, decoded);
    }

    #[test]
    fn watch_options_validation_and_subresource_canonicalization() {
        // Negative timeout rejected.
        let neg = WatchOptions::new().with_timeout_seconds(-1);
        assert_eq!(
            neg.validate().expect_err("negative timeout").kind(),
            ClientErrorKind::InvalidArgument
        );

        // Exact is never valid on watch (with or without sendInitialEvents).
        for initial in [None, Some(true), Some(false)] {
            let mut exact =
                WatchOptions::new().with_resource_version_match(ResourceVersionMatch::Exact);
            exact.send_initial_events = initial;
            assert_eq!(
                exact.validate().expect_err("Exact forbidden").kind(),
                ClientErrorKind::InvalidArgument
            );
        }

        // Upstream KEP-3157 rules:
        // 1) sendInitialEvents=Some(true) + NotOlderThan + allowWatchBookmarks=false -> Ok.
        let no_bm = WatchOptions::watch_list().with_bookmarks(false);
        assert!(no_bm.validate().is_ok());
        assert!(WatchOptions::watch_list().allow_watch_bookmarks);
        assert!(WatchOptions::watch_list().validate().is_ok());
        // sendInitialEvents=Some(true) without NotOlderThan -> Err.
        let no_rvm = WatchOptions::new().with_send_initial_events(true);
        assert_eq!(
            no_rvm.validate().expect_err("true without match").kind(),
            ClientErrorKind::InvalidArgument
        );

        // 2) sendInitialEvents=Some(false) with None match -> Err.
        assert_eq!(
            WatchOptions::new()
                .with_send_initial_events(false)
                .validate()
                .expect_err("false without match")
                .kind(),
            ClientErrorKind::InvalidArgument
        );
        // 3) sendInitialEvents=Some(false) + NotOlderThan -> Ok (with or without bookmarks).
        assert!(
            WatchOptions::new()
                .with_send_initial_events(false)
                .with_resource_version_match(ResourceVersionMatch::NotOlderThan)
                .validate()
                .is_ok()
        );
        assert!(
            WatchOptions::new()
                .with_bookmarks(false)
                .with_send_initial_events(false)
                .with_resource_version_match(ResourceVersionMatch::NotOlderThan)
                .validate()
                .is_ok()
        );
        // 4) sendInitialEvents=None rejects NotOlderThan.
        assert_eq!(
            WatchOptions::new()
                .with_resource_version_match(ResourceVersionMatch::NotOlderThan)
                .validate()
                .expect_err("None with NotOlderThan")
                .kind(),
            ClientErrorKind::InvalidArgument
        );

        // ListOptions without watch=true is rejected by from_list_options.
        assert!(WatchOptions::from_list_options(&ListOptions::default()).is_err());

        // Subresource::custom canonicalization & DNS-label validation.
        assert_eq!(Subresource::custom("scale"), Ok(Subresource::Scale));
        assert_eq!(Subresource::custom("status"), Ok(Subresource::Status));
        assert_eq!(
            Subresource::custom("my-sub-1"),
            Ok(Subresource::Custom("my-sub-1".to_owned()))
        );
        for bad in ["", "Status", "-status", "status-", "my_sub", "a/b", "a.b"] {
            assert_eq!(
                Subresource::custom(bad).expect_err(bad).kind(),
                ClientErrorKind::InvalidArgument
            );
        }
    }

    #[test]
    fn identity_constructors_reject_malformed_components() {
        for bad in ["", "a:b", "a/b", "a\\b", "a b", "a\nb", "a\0b"] {
            assert_eq!(
                Identity::node(bad).expect_err(bad).kind(),
                ClientErrorKind::InvalidArgument
            );
            assert_eq!(
                Identity::service_account(bad, "default")
                    .expect_err(bad)
                    .kind(),
                ClientErrorKind::InvalidArgument
            );
            assert_eq!(
                Identity::service_account("default", bad)
                    .expect_err(bad)
                    .kind(),
                ClientErrorKind::InvalidArgument
            );
        }
    }
}
