//! White-box regression tests for the Astra R6 CRD-teardown fixes
//! (R6 P1-2, P1-3, P1-4) against real in-process `rk-apiserver` clusters.
//! R6 P1-1 is unit-tested in `target.rs`; R6 P1-5 / P1-6 (`--once`) in
//! `tests/suite.rs`.
#![allow(clippy::panic)]

use core::future::Future;
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_apiserver::{ApiPipeline, ApiServer, ServerHandle};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionResource, NamespaceScope, ObjectRef, RequestContext, RkClient as _,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_informer::ShutdownController;
use rk_mvcc_cacher::MvccCacher;
use serde_json::{Value, json};
use tokio::time::Instant;

use super::{
    ActiveWatcher, CrdPin, MirrorConfig, MirrorContext, MirrorEngine, TornDown, teardown_target_crd,
};
use crate::discovery::{DiscoveredResource, crd_gvr, group_resource};
use crate::error::MirrorError;
use crate::normalize::{SOURCE_UID_ANNOTATION, object_uid};
use crate::owners::resolve_guarded;
use crate::source::ReadOnlySource;
use crate::target::TargetClient;

pub(super) const CRD_NAME: &str = "widgets.w.example.io";

pub(super) struct Cluster {
    _server: ServerHandle,
    pub(super) url: String,
    pub(super) admin: RemoteClient,
}

impl Cluster {
    pub(super) async fn start() -> Self {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()).with_crds());
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server = ApiServer::new(pipeline)
            .bind(addr)
            .await
            .expect("bind rk-apiserver");
        let url = format!("http://{}", server.local_addr());
        let admin = admin_client(&url);
        Self {
            _server: server,
            url,
            admin,
        }
    }
}

pub(super) fn admin_client(url: &str) -> RemoteClient {
    let cfg = RemoteClientConfig::new(url)
        .expect("client cfg")
        .with_wire_format(WirePreference::JsonOnly);
    RemoteClient::from_config(cfg).expect("admin client")
}

fn obj_ref(gvr: GroupVersionResource, namespace: Option<&str>, name: &str) -> ObjectRef {
    match namespace {
        Some(ns) => ObjectRef::namespaced(gvr, ns, name),
        None => ObjectRef::cluster(gvr, name),
    }
}

async fn try_create(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    body: &Value,
) -> Option<Value> {
    let scope = match namespace {
        Some(ns) => NamespaceScope::Namespaced(ns.to_owned()),
        None => NamespaceScope::Cluster,
    };
    let bytes = serde_json::to_vec(body).expect("encode json");
    admin
        .create(
            &RequestContext::default(),
            &CollectionRef::new(gvr, scope),
            EncodedBody::new(ContentFormat::Json, bytes),
            &CreateOptions::default(),
        )
        .await
        .ok()
        .map(|raw| serde_json::from_slice(raw.body.as_slice()).expect("decode create"))
}

/// Creates `body`, retrying while the collection is not yet served.
pub(super) async fn create(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    body: &Value,
) -> Value {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(created) = try_create(admin, gvr.clone(), namespace, body).await {
            return created;
        }
        assert!(Instant::now() < deadline, "create {body} never succeeded");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub(super) async fn get(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    name: &str,
) -> Option<Value> {
    let target = obj_ref(gvr, namespace, name);
    match admin
        .get(&RequestContext::default(), &target, &GetOptions::default())
        .await
    {
        Ok(raw) => Some(serde_json::from_slice(raw.body.as_slice()).expect("decode get")),
        Err(e) if e.is_not_found() => None,
        Err(e) => panic!("get {target:?} failed: {e}"),
    }
}

pub(super) async fn delete(admin: &RemoteClient, gvr: GroupVersionResource, name: &str) {
    let target = obj_ref(gvr, None, name);
    let _ = admin
        .delete(
            &RequestContext::default(),
            &target,
            &DeleteOptions::default(),
        )
        .await
        .unwrap_or_else(|e| panic!("delete {target:?} failed: {e}"));
}

fn established(crd: &Value) -> bool {
    crd.pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Established")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

pub(super) async fn wait_established(admin: &RemoteClient, name: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(crd) = get(admin, crd_gvr(), None, name).await.filter(established) {
            return crd;
        }
        assert!(Instant::now() < deadline, "CRD {name} never established");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

pub(super) async fn wait_crd_gone(admin: &RemoteClient, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while get(admin, crd_gvr(), None, name).await.is_some() {
        assert!(Instant::now() < deadline, "CRD {name} never removed");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// The `widgets.w.example.io` CRD, optionally annotated with a source uid.
pub(super) fn widget_crd(source_uid: Option<&str>) -> Value {
    let mut meta = json!({"name": CRD_NAME});
    if let (Some(m), Some(src)) = (meta.as_object_mut(), source_uid) {
        m.insert(
            "annotations".to_owned(),
            json!({SOURCE_UID_ANNOTATION: src}),
        );
    }
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": meta,
        "spec": {
            "group": "w.example.io",
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object",
                    "properties": {"spec": {"type": "object",
                        "x-kubernetes-preserve-unknown-fields": true}}}}}]
        }
    })
}

pub(super) fn widget_res() -> DiscoveredResource {
    DiscoveredResource {
        gvr: GroupVersionResource::new("w.example.io", "v1", "widgets"),
        kind: "Widget".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    }
}

pub(super) fn crd_res() -> DiscoveredResource {
    DiscoveredResource {
        gvr: crd_gvr(),
        kind: "CustomResourceDefinition".to_owned(),
        namespaced: false,
        has_status: true,
        has_finalize: false,
    }
}

/// A [`MirrorContext`] wired to `source` (read-only) and `target`; the
/// returned controller keeps the root shutdown signal alive.
pub(super) fn test_ctx(source: &Cluster, target: &Cluster) -> (MirrorContext, ShutdownController) {
    let src = ReadOnlySource::from_config(RemoteClientConfig::new(&source.url).expect("cfg"))
        .expect("ro source");
    let tgt =
        TargetClient::from_config(RemoteClientConfig::new(&target.url).expect("cfg")).expect("tgt");
    let cfg = MirrorConfig {
        target_isolation: super::TargetIsolation::ExclusivePassive,
        ..MirrorConfig::default()
    };
    let engine = MirrorEngine::new(src, tgt, cfg.clone());
    let root = ShutdownController::new();
    let ctx = engine.build_context(
        root.signal(),
        cfg,
        engine.target.clone(),
        crate::preflight::TargetCapabilities::default(),
    );
    (ctx, root)
}

/// Registers a fake collection watcher for `res` whose shutdown path runs
/// `on_stop` (an in-flight write finishing) before the task exits; the
/// returned flag is set once it has fully exited.
pub(super) fn fake_watcher<F>(
    ctx: &MirrorContext,
    res: DiscoveredResource,
    on_stop: F,
) -> Arc<AtomicBool>
where
    F: Future<Output = ()> + Send + 'static,
{
    let shutdown = ShutdownController::new();
    let mut signal = shutdown.signal();
    let exited = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&exited);
    let handle = tokio::spawn(async move {
        signal.cancelled().await;
        on_stop.await;
        flag.store(true, Ordering::SeqCst);
    });
    ctx.watchers.insert(
        group_resource(&res),
        ActiveWatcher {
            res,
            custom: true,
            shutdown,
            handle,
        },
    );
    exited
}

// R6 P1-2 -------------------------------------------------------------------

/// A target-uid pinned teardown carries the observed target CRD's source
/// uid annotation; when the pinned CRD is already `Missing`, that source
/// uid's lookup epoch is bumped even though NOTHING is cached, so a
/// concurrent first-time owner lookup that read the dead CRD can never
/// publish its uid into the empty cache.
#[tokio::test]
async fn r6_p1_2_missing_target_uid_pin_bumps_observed_source_uid_epoch() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let (ctx, _root) = test_ctx(&source, &target);

    // The pin is built from the observed target CRD (as the CRD list pass
    // does), carrying both uids.
    let observed = json!({"metadata": {"name": CRD_NAME, "uid": "crd-tgt-dead",
        "annotations": {SOURCE_UID_ANNOTATION: "crd-src"}}});
    let pin = CrdPin::observed(&observed);
    assert!(
        matches!(
            pin,
            CrdPin::TargetUid {
                target_uid: "crd-tgt-dead",
                observed_annotation: Some("crd-src"),
                evict_source_uid: Some("crd-src"),
            }
        ),
        "{pin:?}"
    );
    assert_eq!(ctx.owners.mapping_count(), 0, "empty owner cache");

    let (tx, rx) = tokio::sync::oneshot::channel::<Value>();
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let fetch = async move {
        let _sent = started_tx.send(());
        Ok::<_, MirrorError>(Some(rx.await.expect("gate")))
    };
    let resolver = resolve_guarded(&ctx.owners, "crd-src", None, fetch);
    let crd_res = crd_res();
    let driver = async {
        started_rx.await.expect("lookup started");
        // The target CRD is MISSING: the teardown only evicts.
        let torn = teardown_target_crd(&ctx, &crd_res, CRD_NAME, pin)
            .await
            .expect("missing teardown");
        assert_eq!(torn, TornDown::NotDeleted);
        // The lookup's GET had already observed the dead incarnation.
        let _sent = tx.send(observed.clone());
    };
    let (resolved, ()) = tokio::join!(resolver, driver);
    assert_eq!(resolved.expect("resolve"), None, "dead uid not returned");
    assert_eq!(
        ctx.owners.target_uid_of("crd-src"),
        None,
        "the dead target CRD uid must never be published into the empty cache"
    );
}

// R6 P1-3 -------------------------------------------------------------------

/// A teardown whose pinned CRD is already `Missing` stops AND joins the
/// collection watcher BEFORE evicting the collection's mappings: the
/// watcher's in-flight instance write (which publishes its mapping while
/// the watcher shuts down) is evicted, never left behind — both without a
/// source CRD and with a same-name source replacement (whose watcher the
/// following reconciliation restarts).
#[tokio::test]
async fn r6_p1_3_missing_teardown_joins_watcher_before_eviction() {
    for with_source_replacement in [false, true] {
        let source = Cluster::start().await;
        let target = Cluster::start().await;
        let src_replacement = if with_source_replacement {
            let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
            Some(wait_established(&source.admin, CRD_NAME).await)
        } else {
            None
        };
        let (ctx, _root) = test_ctx(&source, &target);
        let widgets = widget_res();
        let gr = group_resource(&widgets);
        assert!(
            ctx.owners
                .record_mapping_in(&widgets, "w-old-src", "w-old-tgt")
        );

        // The watcher's in-flight write completes (publishing its mapping)
        // while the watcher is being stopped.
        let owners = Arc::clone(&ctx.owners);
        let late_res = widgets.clone();
        let exited = fake_watcher(&ctx, widgets.clone(), async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let _new = owners.record_mapping_in(&late_res, "w-late-src", "w-late-tgt");
        });

        let torn = teardown_target_crd(
            &ctx,
            &crd_res(),
            CRD_NAME,
            CrdPin::TargetUid {
                target_uid: "crd-tgt-gone",
                observed_annotation: Some("crd-src-gone"),
                evict_source_uid: Some("crd-src-gone"),
            },
        )
        .await
        .expect("missing teardown");
        let label = format!("source replacement: {with_source_replacement}");
        match (&src_replacement, &torn) {
            (Some(src), TornDown::SourcePresent(observed)) => {
                assert_eq!(object_uid(observed), object_uid(src), "{label}");
            }
            (None, TornDown::NotDeleted) => {}
            _ => panic!("{label}: unexpected outcome {torn:?}"),
        }
        assert!(
            ctx.watchers.current(&gr).is_none(),
            "{label}: the collection watcher must be stopped"
        );
        assert!(
            exited.load(Ordering::SeqCst),
            "{label}: the collection watcher must be JOINED"
        );
        assert_eq!(
            ctx.owners.target_uid_of("w-late-src"),
            None,
            "{label}: the in-flight write's mapping must be evicted (watcher joined BEFORE eviction)"
        );
        assert_eq!(ctx.owners.target_uid_of("w-old-src"), None, "{label}");
        assert_eq!(ctx.owners.collection_mapping_count(&gr), 0, "{label}");
    }
}

// R6 P1-4 -------------------------------------------------------------------

/// During the instance drain (collection watcher already stopped), the
/// pinned target CRD A is replaced by a DIFFERENT incarnation B holding an
/// instance. The teardown returns `Replaced`: A's CRD and collection
/// mappings are evicted, and NOTHING of B (CRD or instance) is deleted.
#[tokio::test]
async fn r6_p1_4_replacement_during_drain_evicts_old_and_keeps_replacement() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let _ = create(
        &target.admin,
        GroupVersionResource::core_v1("namespaces"),
        None,
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    )
    .await;
    let _ = create(&target.admin, crd_gvr(), None, &widget_crd(Some("src-a"))).await;
    let crd_a = wait_established(&target.admin, CRD_NAME).await;
    let (ctx, _root) = test_ctx(&source, &target);
    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let crd_res = crd_res();
    assert!(
        ctx.owners
            .record_mapping_in(&crd_res, "src-a", object_uid(&crd_a))
    );
    assert!(
        ctx.owners
            .record_mapping_in(&widgets, "a-inst-src", "a-inst-tgt")
    );

    // A -> B swap on target while the watcher is being stopped (i.e. after
    // the teardown pinned A, before the drain's first LIST page).
    let tgt_url = target.url.clone();
    let swapped = Arc::new(std::sync::Mutex::new(None::<(String, String)>));
    let swapped_w = Arc::clone(&swapped);
    let _exited = fake_watcher(&ctx, widgets.clone(), async move {
        let admin = admin_client(&tgt_url);
        delete(&admin, crd_gvr(), CRD_NAME).await;
        wait_crd_gone(&admin, CRD_NAME).await;
        let _ = create(&admin, crd_gvr(), None, &widget_crd(Some("src-b"))).await;
        let crd_b = wait_established(&admin, CRD_NAME).await;
        let keep = create(
            &admin,
            widget_res().gvr,
            Some("default"),
            &json!({"apiVersion": "w.example.io/v1", "kind": "Widget",
                "metadata": {"name": "b-keep", "namespace": "default"},
                "spec": {"x": 1}}),
        )
        .await;
        *swapped_w.lock().expect("swap lock") =
            Some((object_uid(&crd_b).to_owned(), object_uid(&keep).to_owned()));
    });

    let torn = teardown_target_crd(&ctx, &crd_res, CRD_NAME, CrdPin::observed(&crd_a))
        .await
        .expect("a replacement during the drain is an outcome, not an error");
    assert_eq!(torn, TornDown::Replaced);
    let (b_uid, keep_uid) = swapped
        .lock()
        .expect("swap lock")
        .clone()
        .expect("A -> B swap ran inside the teardown");
    assert_ne!(b_uid, object_uid(&crd_a));

    let now_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("replacement CRD B kept");
    assert_eq!(object_uid(&now_b), b_uid, "B never deleted / replaced");
    assert!(
        now_b.pointer("/metadata/deletionTimestamp").is_none(),
        "B never deleted"
    );
    let keep = get(
        &target.admin,
        widgets.gvr.clone(),
        Some("default"),
        "b-keep",
    )
    .await
    .expect("B's instance kept");
    assert_eq!(object_uid(&keep), keep_uid);
    assert!(keep.pointer("/metadata/deletionTimestamp").is_none());

    // The old incarnation's CRD + collection mappings are evicted.
    assert_eq!(ctx.owners.target_uid_of("src-a"), None, "old CRD mapping");
    assert_eq!(
        ctx.owners.target_uid_of("a-inst-src"),
        None,
        "old collection mapping"
    );
    assert_eq!(ctx.owners.collection_mapping_count(&gr), 0);
}
