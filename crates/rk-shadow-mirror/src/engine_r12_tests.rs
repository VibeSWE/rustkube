//! White-box regression tests for Astra R11 P1-1 and P1-2 (landed in R12)
//! against real in-process `rk-apiserver` clusters. R12 P1-3's exact
//! `(group, version, resource)` built-in matrix is unit-tested in `target.rs`.
//! The `r13_*` tests at the end close the two Astra R12 findings on that
//! eviction (missing pinned incarnation; eviction ordered before pruning).
#![allow(clippy::panic)]

use core::time::Duration;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rk_client_api::ObjectRef;
use rk_informer::ObjectKey;
use serde_json::{Value, json};

use super::r6_tests::{
    CRD_NAME, Cluster, admin_client, crd_res, create, delete, fake_watcher, get, test_ctx,
    wait_crd_gone, wait_established, widget_crd, widget_res,
};
use super::r9_tests::{cm_owner_uids, cm_res, create_default_ns, seed_crd_widget_and_owned_cm};
use super::{
    ControlLoop, CrdMirrored, CrdPin, MirrorContext, Pending, TornDown, drain_repairs_sequentially,
    mirror_crd, mirror_object, reconcile_crds_pass, remirror_dependent, remove_crd,
    repair_crd_once, teardown_target_crd,
};
use crate::discovery::{DiscoveredResource, crd_gvr, group_resource};
use crate::normalize::{object_uid, source_uid_annotation};

// R12 P1-1 ------------------------------------------------------------------

/// Mirrors CRD A (with instance `w1`), then replaces source CRD A with a
/// same-name source CRD B; returns `(source uid of A, source CRD B)`. Target
/// still holds A, annotated with A's source uid: a `foreign` incarnation for B.
async fn seed_target_a_and_source_replacement_b(
    source: &Cluster,
    target: &Cluster,
    ctx: &MirrorContext,
    crd_r: &DiscoveredResource,
) -> (String, Value) {
    let (src_a_uid, _src_w1_uid, _tgt_w1_uid) =
        seed_crd_widget_and_owned_cm(source, target, ctx, crd_r, &widget_res(), &cm_res()).await;
    let _ = ctx.repairs.take_deferred();
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_b = wait_established(&source.admin, CRD_NAME).await;
    assert_ne!(object_uid(&src_b), src_a_uid, "source CRD B is a new uid");
    (src_a_uid, src_b)
}

/// `apply_crd_with_provenance` tears down the stale target CRD A for source
/// replacement B. While that teardown is in progress (A's watcher joining,
/// before A's instances are drained and A is deleted — `TornDown::Deleted`),
/// source CRD B is DELETED. The pre-teardown `crd` must not be applied
/// unchecked: the loop restarts, the fresh source `GET` proves B vanished
/// (`CrdMirrored::Stale`) and B is NEVER recreated on target.
#[tokio::test]
async fn r12_p1_1_source_deleted_during_teardown_is_rechecked_and_never_recreated() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let gr = group_resource(&widgets);
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let (src_a_uid, src_b) =
        seed_target_a_and_source_replacement_b(&source, &target, &ctx, &crd_r).await;

    // Source B vanishes while the teardown of A joins A's watcher.
    let src_url = source.url.clone();
    let exited = fake_watcher(&ctx, widgets.clone(), async move {
        let src = admin_client(&src_url);
        delete(&src, crd_gvr(), CRD_NAME).await;
        wait_crd_gone(&src, CRD_NAME).await;
    });

    let outcome = mirror_crd(&ctx, &crd_r, &src_b)
        .await
        .expect("mirror_crd must detect the vanished source cleanly");
    assert_eq!(
        outcome,
        CrdMirrored::Stale,
        "source B deleted during the teardown of A: must re-check source and return Stale"
    );
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_none(),
        "A torn down and the vanished B must NEVER be recreated on target"
    );
    assert!(
        get(&target.admin, widgets.gvr.clone(), Some("default"), "w1")
            .await
            .is_none(),
        "A's instance w1 drained"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&src_a_uid),
        None,
        "A's CRD mapping evicted"
    );
    assert!(
        ctx.crd_idents.get(CRD_NAME).is_none(),
        "no retained identity: nothing is mirrored under the name"
    );
}

/// Same race on the `TornDown::NotDeleted` outcome: while A's watcher joins,
/// target CRD A finalizes on its own AND source CRD B is replaced by C. The
/// teardown deletes nothing, yet the stale pre-teardown B must still be
/// re-checked (`Stale`) instead of being created; the following relist then
/// mirrors the CURRENT source CRD C.
#[tokio::test]
async fn r12_p1_1_source_replaced_during_teardown_not_deleted_is_rechecked() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let (_src_a_uid, src_b) =
        seed_target_a_and_source_replacement_b(&source, &target, &ctx, &crd_r).await;
    let src_b_uid = object_uid(&src_b).to_owned();

    let (src_url, tgt_url) = (source.url.clone(), target.url.clone());
    let exited = fake_watcher(&ctx, widgets.clone(), async move {
        let tgt = admin_client(&tgt_url);
        delete(&tgt, crd_gvr(), CRD_NAME).await;
        wait_crd_gone(&tgt, CRD_NAME).await;
        let src = admin_client(&src_url);
        delete(&src, crd_gvr(), CRD_NAME).await;
        wait_crd_gone(&src, CRD_NAME).await;
        let _ = create(&src, crd_gvr(), None, &widget_crd(None)).await;
        let _ = wait_established(&src, CRD_NAME).await;
    });

    let outcome = mirror_crd(&ctx, &crd_r, &src_b)
        .await
        .expect("mirror_crd must detect the replaced source cleanly");
    assert_eq!(
        outcome,
        CrdMirrored::Stale,
        "source B replaced by C during the teardown of A: must return Stale"
    );
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert!(
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_none(),
        "stale B must NEVER be created on target"
    );

    let src_c = get(&source.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("source CRD C");
    let src_c_uid = object_uid(&src_c).to_owned();
    assert_ne!(src_c_uid, src_b_uid);
    let pass = reconcile_crds_pass(&ctx, &crd_r)
        .await
        .expect("relist mirrors C");
    assert!(pass.is_some());
    let tgt_c = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD C created");
    assert_eq!(source_uid_annotation(&tgt_c), Some(src_c_uid.as_str()));
}

/// Budget guard for the restart added by R12 P1-1: the longest NORMAL
/// replacement — evict the vanished retained A (restart, R11 P1-3), tear
/// down a foreign target incarnation C (restart, R12 P1-1), then create B —
/// completes within `MAX_CRD_PROVENANCE_ATTEMPTS`.
#[tokio::test]
async fn r12_p1_1_evict_then_teardown_then_apply_fits_the_provenance_budget() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;

    let widgets = widget_res();
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let (src_a_uid, src_b) =
        seed_target_a_and_source_replacement_b(&source, &target, &ctx, &crd_r).await;
    let src_b_uid = object_uid(&src_b).to_owned();

    // Target A vanishes; a FOREIGN incarnation C (annotated with another
    // source uid) takes its name while A is still the retained identity.
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;
    let foreign = widget_crd(Some("00000000-0000-4000-8000-00000000f012"));
    let _ = create(&target.admin, crd_gvr(), None, &foreign).await;
    let tgt_c = wait_established(&target.admin, CRD_NAME).await;
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    let outcome = mirror_crd(&ctx, &crd_r, &src_b)
        .await
        .expect("evict A -> tear down C -> create B within the attempt budget");
    assert_eq!(outcome, CrdMirrored::Created);
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert_eq!(ctx.owners.target_uid_of(&src_a_uid), None, "A evicted");
    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD B created");
    assert_ne!(object_uid(&tgt_b), object_uid(&tgt_c), "C torn down");
    assert_eq!(source_uid_annotation(&tgt_b), Some(src_b_uid.as_str()));
}

// R12 P1-2 ------------------------------------------------------------------

fn crd_owned_cm(crd_uid: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": "cm-crd-dep",
            "namespace": "default",
            "ownerReferences": [{
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "CustomResourceDefinition",
                "name": CRD_NAME,
                "uid": crd_uid,
            }],
        },
        "data": {"k": "v"}
    })
}

/// State of the "mirrored CRD A vanished from BOTH clusters and an
/// UNANNOTATED target CRD B took its name" scenario.
struct VanishedA {
    /// Source CRD A as last observed (the object of its `DELETED` event).
    src_crd_a: Value,
    src_crd_a_uid: String,
    src_w1_uid: String,
    /// Set once A's collection watcher has fully exited.
    watcher_exited: Arc<AtomicBool>,
}

/// Mirrors CRD A, its instance `w1` and a ConfigMap `cm-crd-dep` owned
/// DIRECTLY by CRD A, attaches A's collection watcher, then finalizes A on
/// both clusters and lets an unannotated target CRD B take the name.
async fn seed_vanished_a_and_unannotated_target_b(
    source: &Cluster,
    target: &Cluster,
    ctx: &MirrorContext,
    crd_r: &DiscoveredResource,
) -> VanishedA {
    let widgets = widget_res();
    let cms = cm_res();
    ctx.owners.add_kind(crd_r);
    let (src_crd_a_uid, src_w1_uid, _tgt_w1_uid) =
        seed_crd_widget_and_owned_cm(source, target, ctx, crd_r, &widgets, &cms).await;
    let src_crd_a = get(&source.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("source CRD A");
    let tgt_crd_a = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD A");
    let tgt_crd_a_uid = object_uid(&tgt_crd_a).to_owned();

    let src_cm = create(
        &source.admin,
        cms.gvr.clone(),
        Some("default"),
        &crd_owned_cm(&src_crd_a_uid),
    )
    .await;
    let _ = mirror_object(ctx, &cms, &src_cm, false)
        .await
        .expect("mirror CRD-owned ConfigMap");
    let tgt_cm = get(
        &target.admin,
        cms.gvr.clone(),
        Some("default"),
        "cm-crd-dep",
    )
    .await
    .expect("target cm-crd-dep");
    assert_eq!(
        cm_owner_uids(&tgt_cm),
        vec![tgt_crd_a_uid.clone()],
        "cm-crd-dep initially references target CRD A"
    );

    let _ = ctx.repairs.take_deferred();
    let watcher_exited = fake_watcher(ctx, widgets, async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;
    let _ = create(&target.admin, crd_gvr(), None, &widget_crd(None)).await;
    let tgt_crd_b = wait_established(&target.admin, CRD_NAME).await;
    assert_ne!(
        object_uid(&tgt_crd_b),
        tgt_crd_a_uid,
        "B is a new target uid"
    );
    assert_eq!(source_uid_annotation(&tgt_crd_b), None, "B is unannotated");
    assert_eq!(
        ctx.crd_idents.get(CRD_NAME).map(|i| i.target_uid),
        Some(tgt_crd_a_uid),
        "A is still the retained identity when the deletion path runs"
    );

    VanishedA {
        src_crd_a,
        src_crd_a_uid,
        src_w1_uid,
        watcher_exited,
    }
}

/// After the deletion path ran: A was evicted BEFORE the orphan B was
/// pruned, and `cm-crd-dep` is repaired with A's dead target uid stripped.
async fn assert_a_evicted_b_pruned_and_cm_repaired(
    target: &Cluster,
    ctx: &MirrorContext,
    seeded: &VanishedA,
) {
    let cms = cm_res();
    let gr = group_resource(&widget_res());
    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(
        seeded.watcher_exited.load(Ordering::SeqCst),
        "A's watcher JOINED"
    );
    assert!(
        ctx.crd_idents.get(CRD_NAME).is_none(),
        "A's retained identity cleared"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&seeded.src_crd_a_uid),
        None,
        "A's dead CRD mapping evicted"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&seeded.src_w1_uid),
        None,
        "A's dead CR instance mapping evicted"
    );
    assert!(
        get(&target.admin, crd_gvr(), None, CRD_NAME)
            .await
            .is_none(),
        "orphan target CRD B pruned"
    );

    drain_repairs_sequentially(ctx)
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
        "dead target CRD A uid must be stripped from cm-crd-dep: {tgt_cm_after}"
    );
    remirror_dependent(ctx, &cms, &ObjectKey::namespaced("default", "cm-crd-dep"))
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
        "dead target CRD A uid must never leak back: {tgt_cm_final}"
    );
}

/// `--once` path: `repair_crd_once` observes the unannotated target B after
/// the source `404` and tears B down pinned to B's uid. The retained
/// incarnation A (a DIFFERENT target uid) must be evicted first.
#[tokio::test]
async fn r12_p1_2_once_repair_evicts_vanished_crd_a_before_pruning_unannotated_b() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let seeded = Box::pin(seed_vanished_a_and_unannotated_target_b(
        &source, &target, &ctx, &crd_r,
    ))
    .await;

    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);
    repair_crd_once(&ctx, &crd_r, &ObjectKey::cluster(CRD_NAME), &crd_ref, None)
        .await
        .expect("repair_crd_once evicts A and prunes orphan B");

    assert_a_evicted_b_pruned_and_cm_repaired(&target, &ctx, &seeded).await;
}

/// Live path: the `DELETED` event of source CRD A resolves its source-uid
/// pin to the unannotated target B (the source `GET` is `404`) and tears B
/// down. The retained incarnation A must be evicted first.
#[tokio::test]
async fn r12_p1_2_live_deleted_evicts_vanished_crd_a_before_pruning_unannotated_b() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let seeded = Box::pin(seed_vanished_a_and_unannotated_target_b(
        &source, &target, &ctx, &crd_r,
    ))
    .await;

    let mut state = ControlLoop {
        crd: Some((crd_r.clone(), String::new())),
        crd_names: BTreeSet::from([CRD_NAME.to_owned()]),
        pending: Pending::default(),
        crd_phase_established: true,
        initial_stream: None,
        initial_needs_relist: false,
        deferred_topology: None,
    };
    let torn = remove_crd(&ctx, &mut state, &crd_r, &seeded.src_crd_a)
        .await
        .expect("live DELETED evicts A and prunes orphan B");
    assert_eq!(torn, TornDown::Deleted, "orphan B deleted by the teardown");
    assert!(
        !state.crd_names.contains(CRD_NAME),
        "the CRD name is no longer tracked"
    );

    assert_a_evicted_b_pruned_and_cm_repaired(&target, &ctx, &seeded).await;
}

// R13 (Astra R12 P1-1 / P1-2) ------------------------------------------------

/// `--once` race: `repair_crd_once` observed the unannotated target B after
/// the source `404` and pinned its teardown to B's uid, but B finalized
/// BEFORE the pin resolved (`PinState::Missing`). The target `404` proves
/// every incarnation of the name gone, so the retained incarnation A (a
/// DIFFERENT target uid than the pin) must be evicted on this path too:
/// otherwise `--once` succeeds while `cm-crd-dep` keeps A's dead target uid.
#[tokio::test]
async fn r13_p1_1_missing_pinned_b_still_evicts_vanished_retained_crd_a() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let seeded = Box::pin(seed_vanished_a_and_unannotated_target_b(
        &source, &target, &ctx, &crd_r,
    ))
    .await;

    // B as `repair_crd_once` observed it; it vanishes before the teardown
    // resolves its pin.
    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("observed target CRD B");
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    let torn = teardown_target_crd(&ctx, &crd_r, CRD_NAME, CrdPin::observed(&tgt_b))
        .await
        .expect("a missing pinned incarnation is a clean no-delete teardown");
    assert_eq!(torn, TornDown::NotDeleted, "nothing left to delete");

    assert_a_evicted_b_pruned_and_cm_repaired(&target, &ctx, &seeded).await;
}

/// ORDER of the eviction: the teardown of the pinned orphan B fails right
/// before its first instance `LIST` (no concurrency permit can be acquired).
/// B is still untouched on target, yet the retained incarnation A — its
/// watcher, retained identity and CRD mapping — is ALREADY evicted. An
/// eviction that ran only after B was pruned would leave A's dead mapping
/// in place whenever pruning B fails.
#[tokio::test]
async fn r13_p1_2_vanished_crd_a_is_evicted_before_any_pruning_of_b() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let seeded = Box::pin(seed_vanished_a_and_unannotated_target_b(
        &source, &target, &ctx, &crd_r,
    ))
    .await;
    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("observed target CRD B");

    ctx.permits.close();
    let err = teardown_target_crd(&ctx, &crd_r, CRD_NAME, CrdPin::observed(&tgt_b))
        .await
        .expect_err("the teardown must stop before B's first instance LIST");
    assert!(
        err.to_string().contains("semaphore closed"),
        "failed at the permit preceding the instance drain: {err}"
    );

    let tgt_now = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("B must not be pruned by the failed teardown");
    assert_eq!(object_uid(&tgt_now), object_uid(&tgt_b), "still B");
    assert!(
        seeded.watcher_exited.load(Ordering::SeqCst),
        "A's watcher JOINED before the teardown failed"
    );
    assert!(
        ctx.crd_idents.get(CRD_NAME).is_none(),
        "A's retained identity cleared BEFORE any pruning of B"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&seeded.src_crd_a_uid),
        None,
        "A's dead CRD mapping evicted BEFORE any pruning of B"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&seeded.src_w1_uid),
        None,
        "A's dead CR instance mapping evicted BEFORE any pruning of B"
    );
}

/// R14 (Astra R13 P1): the eviction on the missing-pin path must stay scoped
/// to A's own identity and uid mappings. Another LIVE CRD may meanwhile serve
/// the same `(group, kind)` under a different plural (`gadgets`): removing
/// A's kind by `(group, kind)` alone would unregister it, and the next repair
/// of an object owned by one of its instances would drop a valid owner.
#[tokio::test]
async fn r14_p1_missing_pin_eviction_keeps_another_plural_serving_the_same_kind() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let seeded = Box::pin(seed_vanished_a_and_unannotated_target_b(
        &source, &target, &ctx, &crd_r,
    ))
    .await;

    // After A vanished, discovery registered the same kind under another
    // plural of the same group.
    let widgets = widget_res();
    let mut gadgets = widgets.clone();
    gadgets.gvr.resource = "gadgets".to_owned();
    ctx.owners.add_kind(&gadgets);

    let tgt_b = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("observed target CRD B");
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    let torn = teardown_target_crd(&ctx, &crd_r, CRD_NAME, CrdPin::observed(&tgt_b))
        .await
        .expect("a missing pinned incarnation is a clean no-delete teardown");
    assert_eq!(torn, TornDown::NotDeleted);

    assert!(
        ctx.crd_idents.get(CRD_NAME).is_none(),
        "A's retained identity cleared"
    );
    assert_eq!(
        ctx.owners.target_uid_of(&seeded.src_crd_a_uid),
        None,
        "A's dead CRD mapping evicted"
    );
    assert_eq!(
        ctx.owners
            .lookup_kind(&widgets.gvr.group, &widgets.kind)
            .map(|r| r.gvr.resource),
        Some("gadgets".to_owned()),
        "the live `gadgets` collection serving the same (group, kind) stays registered"
    );
}

/// R15 (Astra R14 P1): the same guarantee on the PINNED path. B still exists
/// when its pin resolves, so the teardown evicts the retained A
/// (`evict_vanished_retained_crd`) and prunes B, both of which remove their
/// `widgets` kind. `gadgets`, which took over the same `(group, kind)`, must
/// stay registered: `OwnerTracker::remove_kind` only removes the plural it
/// was asked to remove.
#[tokio::test]
async fn r15_p1_pinned_teardown_keeps_another_plural_serving_the_same_kind() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let seeded = Box::pin(seed_vanished_a_and_unannotated_target_b(
        &source, &target, &ctx, &crd_r,
    ))
    .await;

    let widgets = widget_res();
    let mut gadgets = widgets.clone();
    gadgets.gvr.resource = "gadgets".to_owned();
    ctx.owners.add_kind(&gadgets);

    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);
    repair_crd_once(&ctx, &crd_r, &ObjectKey::cluster(CRD_NAME), &crd_ref, None)
        .await
        .expect("repair_crd_once evicts A and prunes orphan B");

    assert_eq!(
        ctx.owners
            .lookup_kind(&widgets.gvr.group, &widgets.kind)
            .map(|r| r.gvr.resource),
        Some("gadgets".to_owned()),
        "the live `gadgets` collection serving the same (group, kind) stays registered"
    );
    assert_a_evicted_b_pruned_and_cm_repaired(&target, &ctx, &seeded).await;
}

/// R15 P1, unit level: `remove_kind` is scoped to the plural it is given.
#[test]
fn r15_p1_remove_kind_only_removes_its_own_plural() {
    let owners = crate::owners::OwnerTracker::new();
    let widgets = widget_res();
    let mut gadgets = widgets.clone();
    gadgets.gvr.resource = "gadgets".to_owned();

    owners.add_kind(&gadgets);
    owners.remove_kind(&widgets);
    assert_eq!(
        owners
            .lookup_kind(&widgets.gvr.group, &widgets.kind)
            .map(|r| r.gvr.resource),
        Some("gadgets".to_owned()),
        "removing the old plural leaves the kind's current plural registered"
    );
    owners.remove_kind(&gadgets);
    assert!(
        owners
            .lookup_kind(&widgets.gvr.group, &widgets.kind)
            .is_none(),
        "removing the registered plural removes the kind"
    );
}

/// R16 (Astra R15 P2): a missing target CRD stops being a dependent of its
/// owners on the path where NO other incarnation is retained (the pin
/// matched, or nothing was cached). Its owner later changing its mapping
/// must not queue a relist of the gone CRD.
#[tokio::test]
async fn r16_p2_missing_target_crd_is_unlinked_from_its_owners_without_a_retained_identity() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    let crd_r = crd_res();
    let (ctx, _root) = test_ctx(&source, &target);
    let key = ObjectKey::cluster(CRD_NAME);
    let _ = ctx.owners.record_dependent(
        &crd_r,
        &key,
        vec![crate::owners::OwnerUse {
            source_uid: "crd-owner-src".to_owned(),
            target_uid: None,
        }],
    );
    assert_eq!(ctx.owners.dependents_of("crd-owner-src").len(), 1);
    assert!(ctx.crd_idents.get(CRD_NAME).is_none(), "nothing retained");

    let torn = teardown_target_crd(&ctx, &crd_r, CRD_NAME, CrdPin::SourceUid("gone-src-uid"))
        .await
        .expect("a missing target CRD is a clean no-delete teardown");
    assert_eq!(torn, TornDown::NotDeleted);
    assert!(
        ctx.owners.dependents_of("crd-owner-src").is_empty(),
        "the gone CRD is no longer indexed as a dependent of its owner"
    );
}
