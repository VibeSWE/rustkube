//! In-process `LoopbackClient` (`RkClient`) over `ApiPipeline<MvccCacher>`.

use std::sync::Arc;

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, TypeMeta};
use rk_apiserver::{ApiPipeline, LoopbackClient};
use rk_client_api::{
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, GroupVersionKind, GroupVersionResource, Identity, ListOptions, NamespaceScope,
    ObjectRef, PatchBody, PatchOptions, RequestContext, ResourceObject, RkClient, Subresource,
    UpdateOptions, WatchOptions, WatchStream,
};
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::{DecodeOptions, WireFormat};

/// Typed wrapper (orphan rule: `ResourceObject` and `ConfigMap` are both
/// foreign to this test crate).
#[derive(Clone, Debug, PartialEq)]
struct Cm(ConfigMap);

fn wire(f: ContentFormat) -> WireFormat {
    if f == ContentFormat::Json {
        WireFormat::Json
    } else {
        WireFormat::Protobuf
    }
}

impl ResourceObject for Cm {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("configmaps")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("ConfigMap")
    }
    fn is_namespaced() -> bool {
        true
    }
    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let mut out = Vec::new();
        let mut tmp = rk_wire::ScratchBuf::new();
        rk_wire::encode(&self.0, wire(format), false, &mut out, &mut tmp)
            .map_err(|e| ClientError::codec(e.to_string()))?;
        Ok(EncodedBody::new(format, out))
    }
    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        let mut w = Vec::new();
        rk_wire::decode::<ConfigMap>(
            &body.bytes,
            wire(body.format),
            &DecodeOptions::default(),
            &mut w,
        )
        .map(Cm)
        .map_err(|e| ClientError::codec(e.to_string()))
    }
}

fn cm(name: &str, tier: &str) -> Cm {
    let mut c = ConfigMap {
        type_meta: TypeMeta::new("v1", "ConfigMap"),
        ..ConfigMap::default()
    };
    name.clone_into(&mut c.metadata.name);
    "ns".clone_into(&mut c.metadata.namespace);
    c.metadata
        .labels
        .get_or_insert_with(Default::default)
        .insert("tier".to_owned(), tier.to_owned());
    Cm(c)
}

fn ctx() -> RequestContext {
    RequestContext::new(Identity::new("system:admin").with_group("system:masters"))
}

fn ns() -> NamespaceScope {
    NamespaceScope::namespaced("ns")
}

fn run(format: ContentFormat) {
    let client =
        LoopbackClient::new(Arc::new(ApiPipeline::new(MvccCacher::new()))).with_format(format);
    let ctx = ctx();
    block_on(async {
        let created: Cm = client
            .create_typed(&ctx, &cm("a", "fe"), &CreateOptions::default())
            .await
            .unwrap();
        assert_eq!(created.0.metadata.namespace, "ns");
        assert_eq!(created.0.metadata.resource_version.len(), 13);
        let err = client
            .create_typed(&ctx, &cm("a", "fe"), &CreateOptions::default())
            .await
            .unwrap_err();
        assert!(err.is_already_exists(), "{err:?}");
        client
            .create_typed(&ctx, &cm("b", "be"), &CreateOptions::default())
            .await
            .unwrap();

        let got: Cm = client
            .get_typed(&ctx, ns(), "a", &GetOptions::default())
            .await
            .unwrap();
        assert_eq!(got, created);
        let missing = client
            .get_typed::<Cm>(&ctx, ns(), "zz", &GetOptions::default())
            .await
            .unwrap_err();
        assert!(missing.is_not_found());

        let list = client
            .list_typed::<Cm>(
                &ctx,
                ns(),
                &ListOptions {
                    label_selector: "tier=fe".to_owned(),
                    ..ListOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].0.metadata.name, "a");
        assert!(!list.resource_version().is_empty());

        // CAS update, then stale conflict.
        let mut upd = got.clone();
        upd.0
            .data
            .get_or_insert_with(Default::default)
            .insert("k".to_owned(), "v".to_owned());
        let updated: Cm = client
            .update_typed(&ctx, &upd, &UpdateOptions::default())
            .await
            .unwrap();
        assert_eq!(
            updated
                .0
                .data
                .as_ref()
                .and_then(|d| d.get("k"))
                .map(String::as_str),
            Some("v")
        );
        let stale = client
            .update_typed(&ctx, &upd, &UpdateOptions::default())
            .await
            .unwrap_err();
        assert!(stale.is_conflict(), "{stale:?}");

        // Merge patch.
        let patched: Cm = client
            .patch_typed(
                &ctx,
                ns(),
                "a",
                PatchBody::merge_patch(&br#"{"data":{"p":"1"}}"#[..]),
                &PatchOptions::default(),
            )
            .await
            .unwrap();
        assert_eq!(
            patched
                .0
                .data
                .as_ref()
                .and_then(|d| d.get("p"))
                .map(String::as_str),
            Some("1")
        );

        // Watch from the creation RV sees the update and patch.
        let mut w = client
            .watch_typed::<Cm>(
                &ctx,
                ns(),
                &WatchOptions::from_resource_version(created.0.metadata.resource_version.clone()),
            )
            .await
            .unwrap();
        let mut kinds = Vec::new();
        while let core::task::Poll::Ready(Some(ev)) = w.try_poll_next_event() {
            kinds.push(ev.unwrap().type_str());
        }
        assert_eq!(kinds, ["ADDED", "MODIFIED", "MODIFIED"]);

        // WatchList.
        let mut w = client
            .watch(
                &ctx,
                &CollectionRef::new(Cm::gvr(), ns()),
                &WatchOptions::watch_list(),
            )
            .await
            .unwrap();
        let mut evs = Vec::new();
        while let core::task::Poll::Ready(Some(ev)) = w.try_poll_next_event() {
            evs.push(ev.unwrap());
        }
        assert_eq!(evs.len(), 3);
        assert!(evs[2].is_initial_events_end(), "{:?}", evs[2]);
        assert!(matches!(evs[0], ClientWatchEvent::Added(_)));

        // Delete returns a Status for configmaps.
        let del = client
            .delete_typed::<Cm>(&ctx, ns(), "a", &DeleteOptions::default())
            .await
            .unwrap();
        assert!(
            matches!(del, DeleteResult::Status(ref s) if s.status == "Success"),
            "{del:?}"
        );

        // Delete collection.
        let dc = client
            .delete_collection(
                &ctx,
                &CollectionRef::new(Cm::gvr(), ns()),
                &DeleteCollectionOptions::default(),
            )
            .await
            .unwrap();
        let DeleteCollectionResult::List(l) = dc else {
            panic!("{dc:?}")
        };
        assert_eq!(l.items.len(), 1);

        // Subresource on a kind without it → 404.
        let target = ObjectRef::new(Cm::gvr(), ns(), "b");
        let err = client
            .get_subresource(&ctx, &target, &Subresource::Status, &GetOptions::default())
            .await
            .unwrap_err();
        assert!(err.is_not_found(), "{err:?}");
    });
}

#[test]
fn loopback_client_protobuf() {
    run(ContentFormat::Protobuf);
}

#[test]
fn loopback_client_json() {
    run(ContentFormat::Json);
}

#[test]
fn loopback_impersonation_requires_impersonate_permission() {
    /// `alice` may write; only `admin` may impersonate (users `alice`).
    struct Policy;
    impl rk_apiserver::Authorizer for Policy {
        fn authorize(&self, a: &rk_apiserver::AuthzAttributes<'_>) -> rk_apiserver::Decision {
            let allowed = if a.verb == "impersonate" {
                a.identity.username == "admin" && a.resource == "users" && a.name == "alice"
            } else {
                a.identity.username == "alice"
            };
            if allowed {
                rk_apiserver::Decision::Allow
            } else {
                rk_apiserver::Decision::Deny("denied".to_owned())
            }
        }
    }
    let client = LoopbackClient::new(Arc::new(
        ApiPipeline::new(MvccCacher::new()).with_authorizer(Policy),
    ));
    block_on(async {
        let bob = RequestContext::new(Identity::new("bob"));
        let err = client
            .create_typed(&bob, &cm("a", "fe"), &CreateOptions::default())
            .await
            .unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        // bob may not impersonate alice: 403 before the identity switches.
        let bob_as_alice = bob.with_impersonate(Identity::new("alice"));
        let err = client
            .create_typed(&bob_as_alice, &cm("a", "fe"), &CreateOptions::default())
            .await
            .unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
        assert!(
            format!("{err:?}").contains("cannot impersonate-on:user-info:create resource"),
            "{err:?}"
        );
        // admin may impersonate alice (but cannot write as itself).
        let admin = RequestContext::new(Identity::new("admin"));
        assert!(
            client
                .create_typed(&admin, &cm("b", "fe"), &CreateOptions::default())
                .await
                .unwrap_err()
                .is_forbidden()
        );
        let admin_as_alice = admin.clone().with_impersonate(Identity::new("alice"));
        client
            .create_typed(&admin_as_alice, &cm("a", "fe"), &CreateOptions::default())
            .await
            .unwrap();
        // ...but not alice plus a group it may not impersonate.
        let mut alice_admins = Identity::new("alice");
        alice_admins.groups.push("system:masters".to_owned());
        let err = client
            .create_typed(
                &admin.with_impersonate(alice_admins),
                &cm("c", "fe"),
                &CreateOptions::default(),
            )
            .await
            .unwrap_err();
        assert!(err.is_forbidden(), "{err:?}");
    });
}

#[test]
fn loopback_watch_honours_timeout_seconds() {
    let client = LoopbackClient::new(Arc::new(ApiPipeline::new(MvccCacher::new())));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let ctx = RequestContext::new(Identity::new("system:admin"));
        let opts = WatchOptions {
            timeout_seconds: Some(1),
            ..WatchOptions::default()
        };
        let mut w = client
            .watch(&ctx, &CollectionRef::new(Cm::gvr(), ns()), &opts)
            .await
            .unwrap();
        let started = std::time::Instant::now();
        let end = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            core::future::poll_fn(|cx| core::pin::Pin::new(&mut w).poll_next_event(cx)),
        )
        .await
        .expect("watch must end at its timeoutSeconds deadline");
        assert!(end.is_none(), "{end:?}");
        assert!(started.elapsed() >= std::time::Duration::from_millis(900));
    });
}

/// Records wake-ups and unparks the polling thread.
struct ParkWaker {
    woke: std::sync::atomic::AtomicBool,
    thread: std::thread::Thread,
}

impl std::task::Wake for ParkWaker {
    fn wake(self: Arc<Self>) {
        self.woke.store(true, std::sync::atomic::Ordering::SeqCst);
        self.thread.unpark();
    }
}

/// R3 P2.2: an idle `LoopbackWatch` polled by a non-tokio executor (a
/// thread-parking waker loop, no tokio runtime anywhere) is woken at its
/// `timeoutSeconds` deadline and ends cleanly.
#[test]
fn loopback_watch_deadline_wakes_non_tokio_executor() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    assert!(tokio::runtime::Handle::try_current().is_err());
    let client = LoopbackClient::new(Arc::new(ApiPipeline::new(MvccCacher::new())));
    let ctx = RequestContext::new(Identity::new("system:admin"));
    let opts = WatchOptions {
        timeout_seconds: Some(1),
        ..WatchOptions::default()
    };
    let mut w = block_on(client.watch(&ctx, &CollectionRef::new(Cm::gvr(), ns()), &opts)).unwrap();
    let flag = Arc::new(ParkWaker {
        woke: std::sync::atomic::AtomicBool::new(false),
        thread: std::thread::current(),
    });
    let waker = std::task::Waker::from(Arc::clone(&flag));
    let mut cx = core::task::Context::from_waker(&waker);
    let started = Instant::now();
    let mut wakeups = 0;
    loop {
        match core::pin::Pin::new(&mut w).poll_next_event(&mut cx) {
            core::task::Poll::Ready(None) => break,
            core::task::Poll::Ready(Some(ev)) => panic!("idle watch produced {ev:?}"),
            core::task::Poll::Pending => {
                // Only a real wake-up may resume polling.
                let parked = Instant::now();
                while !flag.woke.swap(false, Ordering::SeqCst) {
                    assert!(
                        parked.elapsed() < Duration::from_secs(5),
                        "idle LoopbackWatch never woke the task at its deadline"
                    );
                    std::thread::park_timeout(Duration::from_millis(250));
                }
                wakeups += 1;
            }
        }
    }
    let elapsed = started.elapsed();
    assert!(wakeups >= 1);
    assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(5), "{elapsed:?}");
}

/// R3 P1-3: `LoopbackClient` defers `timeoutSeconds` until `WaitFresh` resolves
/// (so `timeoutSeconds=1` + unreachable future RV delivers `504 ResourceVersionTooLarge`
/// instead of closing at 1s), handles `timeoutSeconds=i64::MAX` without overflow,
/// and works on a Tokio runtime built without `.enable_time()`.
#[test]
fn r3_p1_3_loopback_watch_defers_timeout_for_wait_fresh_and_works_without_time_driver() {
    use rk_client_api::ResourceVersionMatch;
    use std::time::{Duration, Instant};

    let client = LoopbackClient::new(Arc::new(ApiPipeline::new(MvccCacher::new())));
    let ctx = RequestContext::new(Identity::new("system:admin"));

    // Part A: Tokio runtime WITHOUT `.enable_time()` must not panic on timeoutSeconds=1!
    let rt_no_time = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    rt_no_time.block_on(async {
        let opts = WatchOptions {
            timeout_seconds: Some(1),
            ..WatchOptions::default()
        };
        let mut w = client
            .watch(&ctx, &CollectionRef::new(Cm::gvr(), ns()), &opts)
            .await
            .unwrap();
        let started = Instant::now();
        let ev = core::future::poll_fn(|cx| core::pin::Pin::new(&mut w).poll_next_event(cx)).await;
        assert!(ev.is_none(), "expected idle watch to close cleanly: {ev:?}");
        assert!(
            started.elapsed() >= Duration::from_millis(900),
            "closed too early: {:?}",
            started.elapsed()
        );
    });

    // Part B: WatchList with unreachable future RV and timeoutSeconds=1 must
    // defer the watch timeout until WaitFresh expires and deliver the 504 ERROR!
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let opts = WatchOptions {
            resource_version: "999999999999999999".to_owned(),
            resource_version_match: Some(ResourceVersionMatch::NotOlderThan),
            send_initial_events: Some(true),
            allow_watch_bookmarks: true,
            timeout_seconds: Some(1),
            ..WatchOptions::default()
        };
        let started = Instant::now();
        let mut w = client
            .watch(&ctx, &CollectionRef::new(Cm::gvr(), ns()), &opts)
            .await
            .unwrap();
        let ev = tokio::time::timeout(
            Duration::from_secs(6),
            core::future::poll_fn(|cx| core::pin::Pin::new(&mut w).poll_next_event(cx)),
        )
        .await
        .expect("LoopbackWatch future-RV must complete within 6s");
        assert!(
            started.elapsed() >= Duration::from_secs(2),
            "LoopbackWatch closed before WaitFresh resolved ({:?})",
            started.elapsed()
        );
        match ev {
            Some(Ok(ClientWatchEvent::Error(status))) => {
                assert_eq!(status.code, 504, "{status:?}");
                assert_eq!(status.reason, "Timeout", "{status:?}");
                let has_too_large = status.details.as_ref().is_some_and(|d| {
                    d.causes
                        .iter()
                        .any(|c| c.reason == "ResourceVersionTooLarge")
                });
                assert!(
                    has_too_large,
                    "expected ResourceVersionTooLarge: {status:?}"
                );
            }
            other => panic!("expected 504 ResourceVersionTooLarge error event, got {other:?}"),
        }

        // Part C: timeoutSeconds=i64::MAX must not overflow Instant::now() + timeout.
        let max_opts = WatchOptions {
            resource_version: "999999999999999999".to_owned(),
            resource_version_match: Some(ResourceVersionMatch::NotOlderThan),
            send_initial_events: Some(true),
            allow_watch_bookmarks: true,
            timeout_seconds: Some(i64::MAX),
            ..WatchOptions::default()
        };
        let mut w_max = client
            .watch(&ctx, &CollectionRef::new(Cm::gvr(), ns()), &max_opts)
            .await
            .unwrap();
        let ev_max = tokio::time::timeout(
            Duration::from_secs(6),
            core::future::poll_fn(|cx| core::pin::Pin::new(&mut w_max).poll_next_event(cx)),
        )
        .await
        .expect("LoopbackWatch timeoutSeconds=i64::MAX must complete within 6s");
        match ev_max {
            Some(Ok(ClientWatchEvent::Error(status))) => {
                assert_eq!(status.code, 504, "{status:?}");
            }
            other => panic!("expected 504 error for i64::MAX timeout, got {other:?}"),
        }
    });
}

fn decode_partial(body: &EncodedBody) -> rk_api_meta::PartialObjectMetadata {
    let mut opts = DecodeOptions::with_validation(rk_wire::FieldValidation::Ignore);
    opts.max_len = opts.max_len.max(body.bytes.len());
    match body.format {
        ContentFormat::Protobuf => {
            let unknown = rk_wire::parse_unknown(&body.bytes).unwrap();
            assert_eq!(unknown.kind, "PartialObjectMetadata");
            assert_eq!(unknown.api_version, "meta.k8s.io/v1");
            rk_wire::decode_protobuf_body(unknown.raw, &opts).unwrap()
        }
        ContentFormat::Json => {
            let mut w = Vec::new();
            let p: rk_api_meta::PartialObjectMetadata =
                rk_wire::decode_json(&body.bytes, &opts, &mut w).unwrap();
            assert_eq!(p.type_meta.kind, "PartialObjectMetadata");
            assert_eq!(p.type_meta.api_version, "meta.k8s.io/v1");
            p
        }
        ContentFormat::Cbor => panic!("unexpected CBOR format"),
    }
}

async fn seed_heavy_objects<C: RkClient>(client: &C, ctx: &RequestContext) {
    use rk_api_core::{Container, EnvVar, Pod, PodSpec, Secret};
    use rk_api_meta::OwnerReference;
    use std::collections::BTreeMap;

    let cm_col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "ns");
    let sec_col = CollectionRef::namespaced(GroupVersionResource::core_v1("secrets"), "ns");
    let pod_col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "ns");

    let big_text = "x".repeat(4096);
    let big_bytes = vec![0xAB_u8; 4096];

    for i in 0..8 {
        let mut cm = ConfigMap {
            type_meta: TypeMeta::new("v1", "ConfigMap"),
            metadata: ObjectMeta {
                name: format!("heavy-cm-{i}"),
                namespace: "ns".to_owned(),
                labels: Some(BTreeMap::from([("app".to_owned(), "heavy".to_owned())])),
                finalizers: vec!["example.com/keep".to_owned()],
                ..ObjectMeta::default()
            },
            data: Some(BTreeMap::from([
                ("payload-a".to_owned(), big_text.clone()),
                ("payload-b".to_owned(), big_text.clone()),
            ])),
            ..ConfigMap::default()
        };
        cm.metadata.owner_references.push(OwnerReference {
            api_version: "v1".to_owned(),
            kind: "Namespace".to_owned(),
            name: "ns".to_owned(),
            uid: "ns-uid-1".to_owned(),
            ..OwnerReference::default()
        });
        let mut out = Vec::new();
        rk_wire::encode_json(&cm, &mut out).unwrap();
        client
            .create(
                ctx,
                &cm_col,
                EncodedBody::json(out),
                &CreateOptions::default(),
            )
            .await
            .unwrap();

        let sec = Secret {
            type_meta: TypeMeta::new("v1", "Secret"),
            metadata: ObjectMeta {
                name: format!("heavy-sec-{i}"),
                namespace: "ns".to_owned(),
                labels: Some(BTreeMap::from([("app".to_owned(), "heavy".to_owned())])),
                ..ObjectMeta::default()
            },
            data: Some(BTreeMap::from([
                ("cert".to_owned(), Some(big_bytes.clone())),
                ("key".to_owned(), Some(big_bytes.clone())),
            ])),
            type_: "Opaque".to_owned(),
            ..Secret::default()
        };
        let mut out = Vec::new();
        rk_wire::encode_json(&sec, &mut out).unwrap();
        client
            .create(
                ctx,
                &sec_col,
                EncodedBody::json(out),
                &CreateOptions::default(),
            )
            .await
            .unwrap();

        let mut env = Vec::new();
        for e in 0..4 {
            env.push(EnvVar {
                name: format!("ENV_VAR_{e}"),
                value: "v".repeat(2048),
                ..EnvVar::default()
            });
        }
        let pod = Pod {
            type_meta: TypeMeta::new("v1", "Pod"),
            metadata: ObjectMeta {
                name: format!("heavy-pod-{i}"),
                namespace: "ns".to_owned(),
                labels: Some(BTreeMap::from([("app".to_owned(), "heavy".to_owned())])),
                ..ObjectMeta::default()
            },
            spec: PodSpec {
                containers: Some(vec![Container {
                    name: "app".to_owned(),
                    image: "registry.example.com/org/service:v1.2.3".to_owned(),
                    command: vec!["/bin/sh".to_owned(), "-c".to_owned()],
                    args: vec!["a".repeat(4096)],
                    env,
                    ..Container::default()
                }]),
                ..PodSpec::default()
            },
            ..Pod::default()
        };
        let mut out = Vec::new();
        rk_wire::encode_json(&pod, &mut out).unwrap();
        client
            .create(
                ctx,
                &pod_col,
                EncodedBody::json(out),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
    }
}

fn assert_metadata_reduction(label: &str, full_bytes: usize, meta_bytes: usize) {
    assert!(full_bytes > 0, "{label}: full_bytes must be > 0");
    assert!(
        meta_bytes * 100 <= full_bytes * 15,
        "{label}: expected >=85% byte reduction, got full={full_bytes} meta={meta_bytes} ({:.2}% reduction)",
        100.0 * (1.0 - (meta_bytes as f64) / (full_bytes as f64))
    );
}

#[test]
fn loopback_list_and_watch_metadata_protobuf_and_json() {
    for format in [ContentFormat::Protobuf, ContentFormat::Json] {
        let client =
            LoopbackClient::new(Arc::new(ApiPipeline::new(MvccCacher::new()))).with_format(format);
        let ctx = ctx();
        block_on(async {
            seed_heavy_objects(&client, &ctx).await;

            for resource in ["configmaps", "secrets", "pods"] {
                let col = CollectionRef::namespaced(GroupVersionResource::core_v1(resource), "ns");
                let full = client
                    .list(&ctx, &col, &ListOptions::default())
                    .await
                    .unwrap();
                let meta = client
                    .list_metadata(&ctx, &col, &ListOptions::default())
                    .await
                    .unwrap();
                assert_eq!(full.items.len(), 8);
                assert_eq!(meta.items.len(), 8);
                assert_eq!(full.resource_version(), meta.resource_version());
                let full_bytes: usize = full.items.iter().map(|i| i.body.bytes.len()).sum();
                let meta_bytes: usize = meta.items.iter().map(|i| i.body.bytes.len()).sum();
                assert_metadata_reduction(
                    &format!("loopback {format:?} list {resource}"),
                    full_bytes,
                    meta_bytes,
                );
                for item in &meta.items {
                    assert_eq!(item.body.format, format);
                    let p = decode_partial(&item.body);
                    assert!(!p.metadata.uid.is_empty());
                    assert_eq!(p.metadata.namespace, "ns");
                    assert_eq!(item.resource_version, p.metadata.resource_version);
                }

                // WatchList metadata: verify ADDED items + initial-events-end BOOKMARK + >=85% reduction.
                let mut wf = client
                    .watch(&ctx, &col, &WatchOptions::watch_list())
                    .await
                    .unwrap();
                let mut wm = client
                    .watch_metadata(&ctx, &col, &WatchOptions::watch_list())
                    .await
                    .unwrap();
                let mut full_watch_bytes = 0_usize;
                let mut meta_watch_bytes = 0_usize;
                let mut saw_bookmark = false;
                while let core::task::Poll::Ready(Some(ev)) = wf.try_poll_next_event() {
                    if let ClientWatchEvent::Added(raw) = ev.unwrap() {
                        full_watch_bytes += raw.body.bytes.len();
                    }
                }
                while let core::task::Poll::Ready(Some(ev)) = wm.try_poll_next_event() {
                    match ev.unwrap() {
                        ClientWatchEvent::Added(raw) => {
                            assert_eq!(raw.body.format, format);
                            meta_watch_bytes += raw.body.bytes.len();
                            let p = decode_partial(&raw.body);
                            assert!(!p.metadata.uid.is_empty());
                            assert_eq!(raw.resource_version, p.metadata.resource_version);
                        }
                        ClientWatchEvent::Bookmark {
                            resource_version,
                            initial_events_end,
                        } => {
                            assert!(!resource_version.is_empty());
                            if initial_events_end {
                                saw_bookmark = true;
                            }
                        }
                        other => panic!("unexpected loopback watch_metadata event: {other:?}"),
                    }
                }
                assert!(saw_bookmark, "expected initial-events-end bookmark");
                assert_metadata_reduction(
                    &format!("loopback {format:?} watch {resource}"),
                    full_watch_bytes,
                    meta_watch_bytes,
                );
            }
        });
    }
}

#[test]
fn remote_client_list_and_watch_metadata_against_real_apiserver() {
    use rk_apiserver::ApiServer;
    use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
    use std::net::SocketAddr;
    use std::time::Duration;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    rt.block_on(async {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()));
        let srv = ApiServer::new(Arc::clone(&pipeline))
            .with_bookmark_interval(Duration::from_millis(150))
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let base_url = format!("http://{}", srv.local_addr());

        let loopback = LoopbackClient::new(Arc::clone(&pipeline));
        let ctx = ctx();
        seed_heavy_objects(&loopback, &ctx).await;

        for (wire_pref, expected_fmt) in [
            (WirePreference::ProtobufPreferred, ContentFormat::Protobuf),
            (WirePreference::JsonOnly, ContentFormat::Json),
        ] {
            let client = RemoteClient::from_config(
                RemoteClientConfig::new(&base_url)
                    .unwrap()
                    .with_wire_format(wire_pref),
            )
            .unwrap();

            for resource in ["configmaps", "secrets", "pods"] {
                let col = CollectionRef::namespaced(GroupVersionResource::core_v1(resource), "ns");

                // 1. Full list vs list_metadata: check item count, metadata fidelity, and >=85% reduction.
                let full = client
                    .list(&ctx, &col, &ListOptions::default())
                    .await
                    .unwrap();
                let meta = RkClient::list_metadata(&client, &ctx, &col, &ListOptions::default())
                    .await
                    .unwrap();
                assert_eq!(full.items.len(), 8);
                assert_eq!(meta.items.len(), 8);
                assert_eq!(full.resource_version(), meta.resource_version());
                let full_bytes: usize = full.items.iter().map(|i| i.body.bytes.len()).sum();
                let meta_bytes: usize = meta.items.iter().map(|i| i.body.bytes.len()).sum();
                assert_metadata_reduction(
                    &format!("remote {wire_pref:?} list {resource}"),
                    full_bytes,
                    meta_bytes,
                );
                for item in &meta.items {
                    assert_eq!(item.body.format, expected_fmt);
                    let p = decode_partial(&item.body);
                    assert!(!p.metadata.uid.is_empty());
                    assert_eq!(p.metadata.namespace, "ns");
                    assert_eq!(item.resource_version, p.metadata.resource_version);
                    if resource == "configmaps" {
                        assert_eq!(p.metadata.finalizers, vec!["example.com/keep"]);
                        assert_eq!(p.metadata.owner_references.len(), 1);
                    }
                }

                // 2. Full watch vs watch_metadata (WatchList): check ADDED + initial-events-end BOOKMARK + >=85% reduction.
                let mut wf = client
                    .watch(&ctx, &col, &WatchOptions::watch_list())
                    .await
                    .unwrap();
                let mut wm = client
                    .watch_metadata(&ctx, &col, &WatchOptions::watch_list())
                    .await
                    .unwrap();
                let mut full_watch_bytes = 0_usize;
                let mut full_added = 0_usize;
                while full_added < 8 {
                    let ev = tokio::time::timeout(Duration::from_secs(5), wf.next_event())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    if let ClientWatchEvent::Added(raw) = ev {
                        full_watch_bytes += raw.body.bytes.len();
                        full_added += 1;
                    }
                }
                let mut meta_watch_bytes = 0_usize;
                let mut meta_added = 0_usize;
                let mut saw_initial_end = false;
                while !saw_initial_end {
                    let ev = tokio::time::timeout(Duration::from_secs(5), wm.next_event())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                    match ev {
                        ClientWatchEvent::Added(raw) => {
                            assert_eq!(raw.body.format, expected_fmt);
                            meta_watch_bytes += raw.body.bytes.len();
                            let p = decode_partial(&raw.body);
                            assert!(!p.metadata.uid.is_empty());
                            assert_eq!(raw.resource_version, p.metadata.resource_version);
                            meta_added += 1;
                        }
                        ClientWatchEvent::Bookmark {
                            resource_version,
                            initial_events_end: true,
                        } => {
                            assert!(!resource_version.is_empty());
                            saw_initial_end = true;
                        }
                        other => panic!("unexpected watch_metadata event: {other:?}"),
                    }
                }
                assert_eq!(meta_added, 8);
                assert_metadata_reduction(
                    &format!("remote {wire_pref:?} watch {resource}"),
                    full_watch_bytes,
                    meta_watch_bytes,
                );
            }

            // 3. Live MODIFIED + progress BOOKMARK on watch_metadata over real ApiServer.
            let cm_col =
                CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "ns");
            let snap = RkClient::list_metadata(&client, &ctx, &cm_col, &ListOptions::default())
                .await
                .unwrap();
            let mut wm = client
                .watch_metadata(
                    &ctx,
                    &cm_col,
                    &WatchOptions {
                        resource_version: snap.resource_version().to_owned(),
                        allow_watch_bookmarks: true,
                        ..WatchOptions::default()
                    },
                )
                .await
                .unwrap();
            let target = ObjectRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                "ns",
                "heavy-cm-0",
            );
            let label_val = if expected_fmt == ContentFormat::Protobuf {
                "proto"
            } else {
                "json"
            };
            client
                .patch(
                    &ctx,
                    &target,
                    PatchBody::merge_patch(format!(
                        r#"{{"metadata":{{"labels":{{"touched":"{label_val}"}}}}}}"#
                    )),
                    &PatchOptions::default(),
                )
                .await
                .unwrap();

            let mut saw_mod = false;
            let mut saw_prog_bm = false;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while !(saw_mod && saw_prog_bm) {
                let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                let ev = tokio::time::timeout(rem, wm.next_event())
                    .await
                    .expect("timed out waiting for MODIFIED + BOOKMARK")
                    .unwrap()
                    .unwrap();
                match ev {
                    ClientWatchEvent::Modified(raw) => {
                        assert_eq!(raw.body.format, expected_fmt);
                        let p = decode_partial(&raw.body);
                        assert_eq!(p.metadata.name, "heavy-cm-0");
                        assert!(raw.body.bytes.len() < 1024);
                        saw_mod = true;
                    }
                    ClientWatchEvent::Bookmark {
                        resource_version,
                        initial_events_end: false,
                    } => {
                        assert!(!resource_version.is_empty());
                        saw_prog_bm = true;
                    }
                    _ => {}
                }
            }
        }

        srv.shutdown().await;
    });
}
