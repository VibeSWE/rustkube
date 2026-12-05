//! White-box regression tests for Astra R9 P1-2 and P1-3 (landed in R10)
//! against real in-process `rk-apiserver` clusters. R10 P1-1, P1-3 (`410 Gone`
//! end-to-end), P1-4, and P1-5 are covered end to end in `tests/suite.rs`, and
//! P1-5's resource+field diagnostic scoping matrix in `target.rs`.
#![allow(clippy::panic)]

use core::time::Duration;
use std::sync::atomic::Ordering;

use rk_client_api::ObjectRef;
use rk_informer::ObjectKey;

use super::r6_tests::{
    CRD_NAME, Cluster, admin_client, crd_res, create, delete, fake_watcher, get, test_ctx,
    wait_crd_gone, wait_established, widget_crd, widget_res,
};
use super::r9_tests::{
    cm_owner_uids, cm_res, create_default_ns, seed_crd_widget_and_owned_cm, widget,
};
use super::{drain_repairs_sequentially, reconcile_crds_pass, remirror_dependent, repair_crd_once};
use crate::discovery::{crd_gvr, group_resource};
use crate::normalize::{object_uid, source_uid_annotation};

// R10 P1-2 ------------------------------------------------------------------

/// Both incarnations of CRD A finalize, and replacement source CRD B is
/// ALREADY present when deferred CRD repair (`repair_crd_once` -> `mirror_crd`)
/// runs. Before creating/recording B, `mirror_crd` proves the retained CRD
/// identity A is gone from target (404), stops + joins A's watcher, evicts A's
/// CRD and CR collection mappings from `OwnerTracker`, and routes dependent
/// repairs — so `cm-dep` owned by A's former instance `w1` is cleanly repaired
/// (zero dead target UID) while replacement B (and its instance `b1`) is
/// mirrored.
#[tokio::test]
async fn r10_p1_2_mirror_crd_evicts_vanished_retained_crd_before_applying_replacement() {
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

    // Clear initial repairs and attach a watcher for A's CR collection.
    let _ = ctx.repairs.take_deferred();
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    // Both source CRD A and target CRD A finalize completely.
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    // Replacement source CRD B (with instance `b1`) is ALREADY present when
    // deferred CRD repair runs.
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_b = wait_established(&source.admin, CRD_NAME).await;
    let src_b_uid = object_uid(&src_b).to_owned();
    assert_ne!(src_b_uid, src_crd_a_uid);
    let _ = create(
        &source.admin,
        widgets.gvr.clone(),
        Some("default"),
        &widget("b1"),
    )
    .await;

    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);
    repair_crd_once(
        &ctx,
        &crd_r,
        &ObjectKey::cluster(CRD_NAME),
        &crd_ref,
        Some(src_b),
    )
    .await
    .expect("repair_crd_once mirrors replacement CRD B after evicting vanished A");

    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert_eq!(
        ctx.owners.target_uid_of(&src_crd_a_uid),
        None,
        "A's CRD mapping evicted"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_w1_uid),
        None,
        "A's former CR instance mapping evicted"
    );

    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("replacement CRD B mirrored on target");
    assert_eq!(
        source_uid_annotation(&tgt_b),
        Some(src_b_uid.as_str()),
        "target CRD mirrors B"
    );
    assert!(
        get(&target.admin, widgets.gvr.clone(), Some("default"), "b1")
            .await
            .is_some(),
        "B's instance b1 mirrored"
    );

    drain_repairs_sequentially(&ctx)
        .await
        .expect("drain routed dependent repairs");
    let tgt_cm_after = get(&target.admin, cms.gvr.clone(), Some("default"), "cm-dep")
        .await
        .expect("target cm-dep after repair");
    assert!(
        cm_owner_uids(&tgt_cm_after).is_empty(),
        "dead target CR uid from A must be stripped from cm-dep: {tgt_cm_after}"
    );

    remirror_dependent(&ctx, &cms, &ObjectKey::namespaced("default", "cm-dep"))
        .await
        .expect("subsequent remirror");
    let tgt_cm_final = get(&target.admin, cms.gvr.clone(), Some("default"), "cm-dep")
        .await
        .expect("target cm-dep final");
    assert!(
        cm_owner_uids(&tgt_cm_final).is_empty(),
        "dead target CR uid must never leak back: {tgt_cm_final}"
    );
}

// R10 P1-3 ------------------------------------------------------------------

/// In a full CRD relist pass (`reconcile_crds_pass`, e.g. after `410 Gone`):
/// 1. When a retained CRD is absent from BOTH source and target lists,
///    `reconcile_crds_pass` runs `forget_vanished_crd` — stopping + joining
///    its watcher, evicting its CRD & CR collection mappings, and routing
///    dependent repairs so `cm-dep` strips the dead target CR UID.
/// 2. If a replacement source CRD appears before `forget_vanished_crd`'s
///    post-eviction source recheck, `reconcile_crds_pass` returns `Ok(None)`
///    so `reconcile_crds_full` restarts and mirrors the replacement.
#[tokio::test]
async fn r10_p1_3_relist_pass_evicts_both_vanished_crd_and_restarts_on_replacement() {
    // Part (a): both clusters finalize CRD A; relist pass evicts A & repairs cm-dep.
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let cms = cm_res();
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);

    let (src_crd_uid, src_w1_uid, _tgt_w1_uid) =
        seed_crd_widget_and_owned_cm(&source, &target, &ctx, &crd_r, &widgets, &cms).await;

    let _ = ctx.repairs.take_deferred();
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    let pass = reconcile_crds_pass(&ctx, &crd_r)
        .await
        .expect("relist pass succeeds");
    assert!(pass.is_some(), "no replacement appeared: pass completes");
    assert!(ctx.watchers.current(&gr).is_none(), "watcher stopped");
    assert!(exited.load(Ordering::SeqCst), "watcher JOINED");
    assert_eq!(ctx.owners.target_uid_of(&src_crd_uid), None);
    assert_eq!(ctx.owners.target_uid_of(&src_w1_uid), None);
    assert_eq!(ctx.owners.collection_mapping_count(&gr), 0);
    assert!(ctx.owners.lookup_kind("w.example.io", "Widget").is_none());

    drain_repairs_sequentially(&ctx)
        .await
        .expect("drain routed dependent repairs");
    let tgt_cm_after = get(&target.admin, cms.gvr.clone(), Some("default"), "cm-dep")
        .await
        .expect("target cm-dep after repair");
    assert!(
        cm_owner_uids(&tgt_cm_after).is_empty(),
        "stale target CR uid must be stripped after relist eviction: {tgt_cm_after}"
    );

    // Part (b): replacement source CRD B appears while A's watcher stops inside
    // `reconcile_crds_pass` (before `forget_vanished_crd`'s source recheck) ->
    // `reconcile_crds_pass` must return `Ok(None)` to restart the relist pass.
    let source2 = Cluster::start().await;
    let target2 = Cluster::start().await;
    create_default_ns(&source2).await;
    create_default_ns(&target2).await;
    let (ctx2, _root2) = test_ctx(&source2, &target2);
    let (src_crd_uid2, src_w1_uid2, _) =
        seed_crd_widget_and_owned_cm(&source2, &target2, &ctx2, &crd_r, &widgets, &cms).await;
    let src_url = source2.url.clone();
    let _exited2 = fake_watcher(&ctx2, widgets.clone(), async move {
        let src = admin_client(&src_url);
        let _ = create(&src, crd_gvr(), None, &widget_crd(None)).await;
        let _ = wait_established(&src, CRD_NAME).await;
    });
    delete(&source2.admin, crd_gvr(), CRD_NAME).await;
    delete(&target2.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source2.admin, CRD_NAME).await;
    wait_crd_gone(&target2.admin, CRD_NAME).await;

    let pass2 = reconcile_crds_pass(&ctx2, &crd_r)
        .await
        .expect("relist pass observing replacement");
    assert!(
        pass2.is_none(),
        "replacement observed on post-eviction source recheck must return Ok(None) to restart relist"
    );
    assert_eq!(ctx2.owners.target_uid_of(&src_crd_uid2), None);
    assert_eq!(ctx2.owners.target_uid_of(&src_w1_uid2), None);
}
