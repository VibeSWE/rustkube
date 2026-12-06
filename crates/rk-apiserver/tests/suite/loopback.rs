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
    c.metadata.name = name.to_owned();
    c.metadata.namespace = "ns".to_owned();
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
