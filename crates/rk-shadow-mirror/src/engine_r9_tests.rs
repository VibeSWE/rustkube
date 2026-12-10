//! White-box regression tests for Astra R8 P1-3 (both source and target CRDs
//! already vanished before `--once` repair runs) against real in-process
//! `rk-apiserver` clusters. R9 P1-1, P1-2, P1-4 and P1-5 are covered end to
//! end against real `rk-apiserver` clusters in `tests/suite.rs`; P1-5's
//! complete `validate_pod_update` classification table is verified in
//! `target.rs`.
#![allow(clippy::panic)]

use core::time::Duration;
use std::sync::atomic::Ordering;

use rk_client_api::{GroupVersionResource, ObjectRef};
use rk_informer::ObjectKey;
use serde_json::{Value, json};

use super::r6_tests::{
    CRD_NAME, Cluster, crd_res, create, delete, fake_watcher, get, test_ctx, wait_crd_gone,
    wait_established, widget_crd, widget_res,
};
use super::{
    drain_repairs_sequentially, mirror_crd, mirror_object, remirror_dependent, repair_crd_once,
};
use crate::discovery::{DiscoveredResource, crd_gvr, group_resource};
use crate::normalize::object_uid;

fn ns_gvr() -> GroupVersionResource {
    GroupVersionResource::core_v1("namespaces")
}

pub(super) fn cm_res() -> DiscoveredResource {
    DiscoveredResource {
        gvr: GroupVersionResource::core_v1("configmaps"),
        kind: "ConfigMap".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    }
}

pub(super) async fn create_default_ns(cluster: &Cluster) {
    let _ = create(
        &cluster.admin,
        ns_gvr(),
        None,
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    )
    .await;
}

pub(super) fn widget(name: &str) -> Value {
    json!({
        "apiVersion": "w.example.io/v1",
        "kind": "Widget",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"x": 1}
    })
}

fn owned_cm(name: &str, owner_name: &str, owner_uid: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "ConfigMap",
        "metadata": {
            "name": name,
            "namespace": "default",
            "ownerReferences": [{
                "apiVersion": "w.example.io/v1",
                "kind": "Widget",
                "name": owner_name,
                "uid": owner_uid,
            }],
        },
        "data": {"k": "v"}
    })
}

pub(super) fn cm_owner_uids(cm: &Value) -> Vec<String> {
    cm.pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|r| r.get("uid").and_then(Value::as_str).map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

pub(super) async fn seed_crd_widget_and_owned_cm(
    source: &Cluster,
    target: &Cluster,
    ctx: &super::MirrorContext,
    crd_r: &DiscoveredResource,
    widgets: &DiscoveredResource,
    cms: &DiscoveredResource,
) -> (String, String, String) {
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_crd = wait_established(&source.admin, CRD_NAME).await;
    let _ = mirror_crd(ctx, crd_r, &src_crd).await.expect("mirror CRD");
    let tgt_crd = wait_established(&target.admin, CRD_NAME).await;
    ctx.owners.add_kind(widgets);
    let src_crd_uid = object_uid(&src_crd).to_owned();
    assert_eq!(
        ctx.owners.target_uid_of(&src_crd_uid).as_deref(),
        Some(object_uid(&tgt_crd)),
        "CRD mapping cached"
    );

    let src_w1 = create(
        &source.admin,
        widgets.gvr.clone(),
        Some("default"),
        &widget("w1"),
    )
    .await;
    let applied_w1 = mirror_object(ctx, widgets, &src_w1, false)
        .await
        .expect("mirror Widget w1")
        .applied()
        .expect("Widget w1 applied");
    let src_w1_uid = object_uid(&src_w1).to_owned();
    let tgt_w1_uid = applied_w1.target_uid().to_owned();
    assert!(!tgt_w1_uid.is_empty());
    assert_eq!(
        ctx.owners.target_uid_of(&src_w1_uid).as_deref(),
        Some(tgt_w1_uid.as_str()),
        "CR instance mapping cached under collection"
    );

    let src_cm = create(
        &source.admin,
        cms.gvr.clone(),
        Some("default"),
        &owned_cm("cm-dep", "w1", &src_w1_uid),
    )
    .await;
    let _ = mirror_object(ctx, cms, &src_cm, false)
        .await
        .expect("mirror dependent ConfigMap");
    let tgt_cm_before = get(&target.admin, cms.gvr.clone(), Some("default"), "cm-dep")
        .await
        .expect("target cm-dep");
    assert_eq!(
        cm_owner_uids(&tgt_cm_before),
        vec![tgt_w1_uid.clone()],
        "cm-dep initially points at target Widget w1"
    );
    (src_crd_uid, src_w1_uid, tgt_w1_uid)
}

// R9 P1-3 -------------------------------------------------------------------

/// Both the source CRD and the target CRD were already finalized before
/// `repair_crd_once` observed them (`None` branch). The retained last
/// mirrored CRD identity still drives eviction:
/// * any collection watcher is stopped AND joined;
/// * the CRD mapping, every CR collection mapping, and the CR kind are
///   evicted from `OwnerTracker`;
/// * dependent repairs are routed so a `ConfigMap` owned by a former CR
///   instance is repaired and never keeps or leaks the dead target CR UID
///   into `ownerReferences`.
#[tokio::test]
async fn r9_p1_3_both_crds_vanished_evicts_mappings_stops_watcher_and_repairs_dependent() {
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

    // Clear any repairs routed during initial mirroring and attach a watcher.
    let _ = ctx.repairs.take_deferred();
    let exited = fake_watcher(&ctx, widgets.clone(), async {
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    // Both source CRD and target CRD (and its instances) are finalized
    // BEFORE `repair_crd_once` runs.
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    // Run `repair_crd_once` on the `None` (both-vanished) branch.
    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);
    repair_crd_once(&ctx, &crd_r, &ObjectKey::cluster(CRD_NAME), &crd_ref, None)
        .await
        .expect("repair_crd_once succeeds after evicting vanished CRD");

    assert!(ctx.watchers.current(&gr).is_none(), "CR watcher stopped");
    assert!(exited.load(Ordering::SeqCst), "CR watcher JOINED");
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
        "stale target CR uid must be stripped from cm-dep: {tgt_cm_after}"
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
