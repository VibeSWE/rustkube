//! White-box regression tests for Astra R10 P1-2, P1-3, and P1-4 (landed in
//! R11) against real in-process `rk-apiserver` clusters. R11 P1-1 and P1-2's
//! end-to-end `410 Gone` relist are also covered in `tests/suite.rs`, and
//! P1-1's built-in vs. custom-resource matrix in `target.rs`.
#![allow(clippy::panic)]

use core::time::Duration;
use std::sync::atomic::Ordering;

use rk_client_api::{
    ContentFormat, EncodedBody, ObjectRef, RequestContext, RkClient as _, UpdateOptions,
};
use rk_informer::ObjectKey;
use serde_json::{Value, json};

use super::r6_tests::{
    CRD_NAME, Cluster, admin_client, crd_res, create, delete, fake_watcher, get, test_ctx,
    wait_crd_gone, wait_established, widget_crd, widget_res,
};
use super::r9_tests::{
    cm_owner_uids, cm_res, create_default_ns, seed_crd_widget_and_owned_cm, widget,
};
use super::{
    CrdMirrored, drain_repairs_sequentially, mirror_crd, mirror_object, reconcile_crds_pass,
    remirror_dependent,
};
use crate::discovery::{crd_gvr, group_resource};
use crate::normalize::{SOURCE_UID_ANNOTATION, object_uid, source_uid_annotation};

fn crd_owned_cm(name: &str, crd_name: &str, crd_uid: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "namespace": "default",
            "ownerReferences": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "name": crd_name,
                "uid": crd_uid,
            }],
        },
        "data": {"k": "v"}
    })
}

// R11 P1-2 ------------------------------------------------------------------

/// Mirrored CRD A disappears from BOTH source and target, an unannotated target
/// CRD B takes its name before `reconcile_crds_pass` runs, and a dependent
/// ConfigMap `cm-crd-dep` is owned directly by CRD A. `reconcile_crds_pass`
/// must evict retained identity A FIRST (stop+join A's watcher, evict A's CRD
/// & CR collection mappings, route dependent repairs, clear A's retained
/// identity) before pruning orphan B — never letting `tgt_names` containing B
/// skip A's eviction!
#[tokio::test]
async fn r11_p1_2_relist_evicts_vanished_crd_a_before_pruning_unannotated_orphan_b() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let cms = cm_res();
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);

    // Seed CRD A, CR instance w1, and a ConfigMap owned directly by CRD A.
    ctx.owners.add_kind(&crd_r);
    let (src_crd_a_uid, src_w1_uid, _tgt_w1_uid) =
        seed_crd_widget_and_owned_cm(&source, &target, &ctx, &crd_r, &widgets, &cms).await;
    let tgt_crd_a = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD A");
    let tgt_crd_a_uid = object_uid(&tgt_crd_a).to_owned();

    let src_cm = create(
        &source.admin,
        cms.gvr.clone(),
        Some("default"),
        &crd_owned_cm("cm-crd-dep", CRD_NAME, &src_crd_a_uid),
    )
    .await;
    let _ = mirror_object(&ctx, &cms, &src_cm, false)
        .await
        .expect("mirror CRD-owned ConfigMap");
    let tgt_cm_before = get(
        &target.admin,
        cms.gvr.clone(),
        Some("default"),
        "cm-crd-dep",
    )
    .await
    .expect("target cm-crd-dep");
    assert_eq!(
        cm_owner_uids(&tgt_cm_before),
        vec![tgt_crd_a_uid.clone()],
        "cm-crd-dep initially references target CRD A"
    );

    let _ = ctx.repairs.take_deferred();
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    // CRD A vanishes from BOTH clusters, then an UNANNOTATED target CRD B takes
    // the exact same name before the relist pass runs.
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    let _ = create(&target.admin, crd_gvr(), None, &widget_crd(None)).await;
    let tgt_crd_b = wait_established(&target.admin, CRD_NAME).await;
    assert_ne!(
        object_uid(&tgt_crd_b),
        tgt_crd_a_uid,
        "orphan target CRD B has a new target UID"
    );
    assert_eq!(
        source_uid_annotation(&tgt_crd_b),
        None,
        "orphan target CRD B is unannotated"
    );

    let pass = reconcile_crds_pass(&ctx, &crd_r)
        .await
        .expect("relist pass evicts A and prunes orphan B");
    assert!(pass.is_some(), "relist pass completes without restart");

    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert!(
        ctx.crd_idents.get(CRD_NAME).is_none(),
        "A's retained identity cleared"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_crd_a_uid),
        None,
        "A's dead CRD mapping evicted"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_w1_uid),
        None,
        "A's dead CR instance mapping evicted"
    );
    assert!(
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_none(),
        "orphan target CRD B pruned"
    );

    drain_repairs_sequentially(&ctx)
        .await
        .expect("drain routed dependent repairs");
    let tgt_cm_after = get(
        &target.admin,
        cms.gvr.clone(),
        Some("default"),
        "cm-crd-dep",
    )
    .await
    .expect("target cm-crd-dep after repair");
    assert!(
        cm_owner_uids(&tgt_cm_after).is_empty(),
        "dead target CRD A UID must be stripped from cm-crd-dep: {tgt_cm_after}"
    );
    remirror_dependent(&ctx, &cms, &ObjectKey::namespaced("default", "cm-crd-dep"))
        .await
        .expect("remirror cm-crd-dep");
    let tgt_cm_final = get(
        &target.admin,
        cms.gvr.clone(),
        Some("default"),
        "cm-crd-dep",
    )
    .await
    .expect("target cm-crd-dep final");
    assert!(
        cm_owner_uids(&tgt_cm_final).is_empty(),
        "dead target CRD A UID must never leak back: {tgt_cm_final}"
    );
}

// R11 P1-3 ------------------------------------------------------------------

/// In `apply_crd_with_provenance`: target GET returns `404` for retained CRD A,
/// so `evict_vanished_retained_crd` stops + joins A's old watcher. While A's
/// old watcher is joining, the source replaces CRD A with CRD B (and instance
/// `b1`). Immediately after `evict_vanished_retained_crd`, the loop MUST
/// restart (`continue`) and re-verify the source CRD UID via GET — detecting
/// staleness (`CrdMirrored::Stale`) and NEVER falling through to
/// `ApplyPin::Absent` to recreate stale CRD A!
#[tokio::test]
async fn r11_p1_3_apply_crd_rechecks_source_uid_after_evicting_vanished_retained_crd() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);

    // Mirror CRD A so it is retained in `ctx.crd_idents`.
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_a = wait_established(&source.admin, CRD_NAME).await;
    let src_a_uid = object_uid(&src_a).to_owned();
    let first = mirror_crd(&ctx, &crd_r, &src_a)
        .await
        .expect("mirror initial CRD A");
    assert_eq!(first, CrdMirrored::Created);
    let _ = wait_established(&target.admin, CRD_NAME).await;

    // Delete target CRD A so the next `apply_crd_with_provenance` target GET
    // returns 404 while retained identity A is still recorded.
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    // Attach A's old watcher: while `stop_watcher` joins it inside
    // `evict_vanished_retained_crd`, replace source CRD A with CRD B + `b1`.
    let src_url = source.url.clone();
    let w_gvr = widgets.gvr.clone();
    let exited = fake_watcher(&ctx, widgets.clone(), async move {
        let src = admin_client(&src_url);
        delete(&src, crd_gvr(), CRD_NAME).await;
        wait_crd_gone(&src, CRD_NAME).await;
        let _ = create(&src, crd_gvr(), None, &widget_crd(None)).await;
        let _ = wait_established(&src, CRD_NAME).await;
        let _ = create(&src, w_gvr, Some("default"), &widget("b1")).await;
    });

    // Call `mirror_crd` with the pre-join source object `src_a`.
    let outcome = mirror_crd(&ctx, &crd_r, &src_a)
        .await
        .expect("mirror_crd must detect staleness cleanly");
    assert_eq!(
        outcome,
        CrdMirrored::Stale,
        "source replaced A with B during watcher join: must return Stale, never create A"
    );
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(
        ctx.crd_idents.get(CRD_NAME).is_none(),
        "A's retained identity cleared"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_a_uid),
        None,
        "A's CRD mapping evicted"
    );
    assert!(
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_none(),
        "stale CRD A must NEVER have been created on target"
    );

    // Subsequent relist mirrors the real current source CRD B cleanly.
    let src_b = get(&source.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("source CRD B");
    let src_b_uid = object_uid(&src_b).to_owned();
    assert_ne!(src_b_uid, src_a_uid);
    let pass = reconcile_crds_pass(&ctx, &crd_r)
        .await
        .expect("relist mirrors B");
    assert!(pass.is_some());
    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD B created");
    assert_eq!(source_uid_annotation(&tgt_b), Some(src_b_uid.as_str()));
}

// R11 P1-4 ------------------------------------------------------------------

/// Target CRD A loses its `source-uid` annotation, and a relist observes
/// same-name source replacement B with compatible schema. Because A's observed
/// target UID matches our retained identity for A whose `source_uid` differs
/// from B's UID, `apply_crd_with_provenance` MUST treat target A as `foreign`
/// — tearing A down cleanly (stopping+joining A's watcher, draining A's stale
/// instance `w1`, evicting A's mappings) and recreating B with a fresh target
/// UID, NEVER updating A in place under A's UID/watcher!
#[tokio::test]
async fn r11_p1_4_unannotated_retained_target_crd_a_is_torn_down_for_source_replacement_b() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let cms = cm_res();
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);

    let (src_crd_a_uid, src_w1_uid, _tgt_w1_uid) =
        seed_crd_widget_and_owned_cm(&source, &target, &ctx, &crd_r, &widgets, &cms).await;
    let mut tgt_a = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD A");
    let tgt_a_uid = object_uid(&tgt_a).to_owned();

    // Strip the `source-uid` annotation from target CRD A in place.
    if let Some(anns) = tgt_a
        .get_mut("metadata")
        .and_then(|m| m.get_mut("annotations"))
        .and_then(Value::as_object_mut)
    {
        let _ = anns.remove(SOURCE_UID_ANNOTATION);
    }
    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);
    let raw = target
        .admin
        .update(
            &RequestContext::default(),
            &crd_ref,
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&tgt_a).expect("encode stripped CRD A"),
            ),
            &UpdateOptions::default(),
        )
        .await
        .expect("strip source-uid annotation from target CRD A");
    let tgt_a_stripped: Value =
        serde_json::from_slice(raw.body.as_slice()).expect("decode stripped CRD A");
    assert_eq!(object_uid(&tgt_a_stripped), tgt_a_uid);
    assert_eq!(
        source_uid_annotation(&tgt_a_stripped),
        None,
        "target CRD A lost its source-uid annotation"
    );

    let _ = ctx.repairs.take_deferred();
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    // Replace source CRD A with same-name source CRD B (identical/compatible schema).
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_b = wait_established(&source.admin, CRD_NAME).await;
    let src_b_uid = object_uid(&src_b).to_owned();
    assert_ne!(src_b_uid, src_crd_a_uid);

    // Relist observes B while unannotated target CRD A still holds the name.
    let pass = reconcile_crds_pass(&ctx, &crd_r)
        .await
        .expect("relist tears down unannotated retained A and recreates B");
    assert!(pass.is_some());

    assert!(
        exited.load(Ordering::SeqCst),
        "A's watcher stopped & JOINED"
    );
    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher cleared");

    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD B recreated");
    assert_ne!(
        object_uid(&tgt_b),
        tgt_a_uid,
        "A must be torn down and B recreated with a new UID, NEVER updated in place"
    );
    assert_eq!(
        source_uid_annotation(&tgt_b),
        Some(src_b_uid.as_str()),
        "target CRD B carries B's source UID"
    );
    assert!(
        get(&target.admin, widgets.gvr.clone(), Some("default"), "w1")
            .await
            .is_none(),
        "A's stale instance w1 drained during teardown"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_crd_a_uid),
        None,
        "A's CRD mapping evicted"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_w1_uid),
        None,
        "A's CR instance mapping evicted"
    );

    drain_repairs_sequentially(&ctx)
        .await
        .expect("drain routed dependent repairs");
    let tgt_cm_after = get(&target.admin, cms.gvr.clone(), Some("default"), "cm-dep")
        .await
        .expect("target cm-dep after repair");
    assert!(
        cm_owner_uids(&tgt_cm_after).is_empty(),
        "dead target CR uid from A stripped from cm-dep: {tgt_cm_after}"
    );
}
