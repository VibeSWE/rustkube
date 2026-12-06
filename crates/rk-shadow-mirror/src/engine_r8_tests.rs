//! White-box regression tests for the Astra R7 CRD-teardown fixes landed in
//! R8 (P1-1, P1-3 "before the first pin check") against real in-process
//! `rk-apiserver` clusters. R8 P1-2, P1-3 "after the final empty instance
//! page", P1-4 and P1-5 are covered end to end in `tests/suite.rs`; P1-5's
//! classification table in `target.rs`.
#![allow(clippy::panic)]

use core::time::Duration;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use rk_client_api::{GroupVersionResource, ObjectRef};
use rk_informer::ObjectKey;
use serde_json::{Value, json};

use super::r6_tests::{
    CRD_NAME, Cluster, admin_client, crd_res, create, delete, fake_watcher, get, test_ctx,
    wait_crd_gone, wait_established, widget_crd, widget_res,
};
use super::{CrdPin, TornDown, repair_crd_once, teardown_target_crd};
use crate::discovery::{crd_gvr, group_resource};
use crate::normalize::object_uid;

fn ns_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("namespaces")
}

async fn create_default_ns(cluster: &Cluster) {
    let _ = create(
        &cluster.admin,
        ns_gvr(),
        None,
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    )
    .await;
}

fn widget(name: &str) -> Value {
    json!({"apiVersion": "w.example.io/v1", "kind": "Widget",
        "metadata": {"name": name, "namespace": "default"}, "spec": {"x": 1}})
}

async fn widget_on(cluster: &Cluster, name: &str) -> Option<Value> {
    get(&cluster.admin, widget_res().gvr, Some("default"), name).await
}

// R8 P1-1 -------------------------------------------------------------------

/// `--once` CRD repair after a source `404`: source CRD B + target CRD B
/// (with instances) appear between that `404` and the teardown. The repair
/// observes the target incarnation, RECHECKS the source, and reconciles B
/// (its source-only instance mirrored) — B and its instances are never
/// deleted.
#[tokio::test]
async fn r8_p1_1_source_reappearing_after_404_is_reconciled_not_torn_down() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    // Source CRD B (with instances) appears after the repair's first 404 ...
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_b = wait_established(&source.admin, CRD_NAME).await;
    let _ = create(
        &source.admin,
        widget_res().gvr,
        Some("default"),
        &widget("b-inst"),
    )
    .await;
    let _ = create(
        &source.admin,
        widget_res().gvr,
        Some("default"),
        &widget("b-new"),
    )
    .await;
    // ... and so does its target incarnation B (mirrored from B, with an
    // instance).
    let _ = create(
        &target.admin,
        crd_gvr(),
        None,
        &widget_crd(Some(object_uid(&src_b))),
    )
    .await;
    let tgt_b = wait_established(&target.admin, CRD_NAME).await;
    let tgt_inst = create(
        &target.admin,
        widget_res().gvr,
        Some("default"),
        &widget("b-inst"),
    )
    .await;

    let (ctx, _root) = test_ctx(&source, &target);
    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);
    // The deferred repair's FIRST source read returned `404`.
    repair_crd_once(
        &ctx,
        &crd_res(),
        &ObjectKey::cluster(CRD_NAME),
        &crd_ref,
        None,
    )
    .await
    .expect("repair after a 404 that the source recheck disproves");

    let now = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD B must be preserved");
    assert_eq!(object_uid(&now), object_uid(&tgt_b), "B never torn down");
    assert!(
        now.pointer("/metadata/deletionTimestamp").is_none(),
        "B never deleted"
    );
    let inst = widget_on(&target, "b-inst")
        .await
        .expect("B's target instance preserved");
    assert_eq!(
        object_uid(&inst),
        object_uid(&tgt_inst),
        "instance never deleted"
    );
    assert!(
        widget_on(&target, "b-new").await.is_some(),
        "B's collection is reconciled (source-only instance mirrored)"
    );
}

/// The source CRD is still `404` after the target incarnation A was
/// observed, but while A's collection watcher stops, A is replaced by B on
/// target and source CRD B appears: the teardown reports `Replaced` and the
/// bounded repair loops back, reconciling B instead of finishing with it
/// unmirrored.
#[tokio::test]
async fn r8_p1_1_replaced_teardown_loops_back_and_reconciles_current_source() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let _ = create(&target.admin, crd_gvr(), None, &widget_crd(Some("src-a"))).await;
    let crd_a = wait_established(&target.admin, CRD_NAME).await;
    let (ctx, _root) = test_ctx(&source, &target);

    let (src_url, tgt_url) = (source.url.clone(), target.url.clone());
    let swapped = Arc::new(std::sync::Mutex::new(None::<String>));
    let swapped_w = Arc::clone(&swapped);
    let _exited = fake_watcher(&ctx, widget_res(), async move {
        let (src, tgt) = (admin_client(&src_url), admin_client(&tgt_url));
        let _ = create(&src, crd_gvr(), None, &widget_crd(None)).await;
        let src_b = wait_established(&src, CRD_NAME).await;
        let _ = create(&src, widget_res().gvr, Some("default"), &widget("b-inst")).await;
        delete(&tgt, crd_gvr(), CRD_NAME).await;
        wait_crd_gone(&tgt, CRD_NAME).await;
        let _ = create(&tgt, crd_gvr(), None, &widget_crd(Some(object_uid(&src_b)))).await;
        let tgt_b = wait_established(&tgt, CRD_NAME).await;
        *swapped_w.lock().expect("swap lock") = Some(object_uid(&tgt_b).to_owned());
    });

    repair_crd_once(
        &ctx,
        &crd_res(),
        &ObjectKey::cluster(CRD_NAME),
        &ObjectRef::cluster(crd_gvr(), CRD_NAME),
        None,
    )
    .await
    .expect("a Replaced teardown loops back into the bounded repair");
    let b_uid = swapped
        .lock()
        .expect("swap lock")
        .clone()
        .expect("A -> B swap ran inside the teardown");
    assert_ne!(b_uid, object_uid(&crd_a));
    let now = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("replacement B kept");
    assert_eq!(object_uid(&now), b_uid, "B never torn down");
    assert!(
        widget_on(&target, "b-inst").await.is_some(),
        "the current source incarnation B is reconciled"
    );
}

// R8 P1-3 (before the first pin check) ---------------------------------------

/// A target-uid pinned teardown whose incarnation A was REPLACED by B
/// before the first pin check returns `Replaced`: A's collection watcher is
/// stopped AND joined, A's CRD + collection mappings are evicted, and B
/// (CRD and instance) is untouched. A source-uid pin resolving to B (a
/// stale `DELETED` event) stays a no-op.
#[tokio::test]
async fn r8_p1_3_target_uid_pin_replaced_before_first_check_evicts_and_reports_replaced() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&target).await;
    let _ = create(&target.admin, crd_gvr(), None, &widget_crd(Some("src-b"))).await;
    let crd_b = wait_established(&target.admin, CRD_NAME).await;
    let keep = create(
        &target.admin,
        widget_res().gvr,
        Some("default"),
        &widget("b-keep"),
    )
    .await;

    let (ctx, _root) = test_ctx(&source, &target);
    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let crd_res = crd_res();
    assert!(ctx.owners.record_mapping_in(&crd_res, "src-a", "crd-a-uid"));
    assert!(
        ctx.owners
            .record_mapping_in(&widgets, "a-inst-src", "a-inst-tgt")
    );
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    // Preserved: a stale source-uid pin resolving to B is a no-op.
    let torn = teardown_target_crd(&ctx, &crd_res, CRD_NAME, CrdPin::SourceUid("src-a"))
        .await
        .expect("stale delete event");
    assert_eq!(torn, TornDown::NotDeleted);
    assert!(ctx.watchers.current(&gr).is_some(), "watcher untouched");
    assert!(!exited.load(Ordering::SeqCst));
    assert_eq!(
        ctx.owners.target_uid_of("src-a").as_deref(),
        Some("crd-a-uid")
    );

    // The pinned target incarnation A is gone: B holds the name.
    let torn = teardown_target_crd(
        &ctx,
        &crd_res,
        CRD_NAME,
        CrdPin::TargetUid {
            target_uid: "crd-a-uid",
            observed_annotation: Some("src-a"),
            evict_source_uid: Some("src-a"),
        },
    )
    .await
    .expect("a replaced pin is an outcome, not an error");
    assert_eq!(torn, TornDown::Replaced, "never collapsed into NotDeleted");
    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert_eq!(ctx.owners.target_uid_of("src-a"), None, "A's CRD mapping");
    assert_eq!(ctx.owners.target_uid_of("a-inst-src"), None);
    assert_eq!(ctx.owners.collection_mapping_count(&gr), 0);

    let now = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("B kept");
    assert_eq!(object_uid(&now), object_uid(&crd_b));
    assert!(now.pointer("/metadata/deletionTimestamp").is_none());
    let still = widget_on(&target, "b-keep")
        .await
        .expect("B's instance kept");
    assert_eq!(object_uid(&still), object_uid(&keep));
}
