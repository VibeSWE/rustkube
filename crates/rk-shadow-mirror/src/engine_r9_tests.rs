//! White-box regression tests for the Astra R8 fixes landed in R9 against
//! real in-process `rk-apiserver` clusters: P1-3 (a `--once` CRD repair
//! that finds BOTH the source and the target CRD already finalized) and
//! P1-4 on the update-first write path (live `MODIFIED` replay / `--once`
//! dependent repair). R9 P1-1, P1-2, P1-4 (`--once`) and P1-5 are covered
//! end to end in `tests/suite.rs`; P1-5's classification of every
//! `validate_pod_update` diagnostic in `target.rs`.
#![allow(clippy::panic)]

use std::sync::atomic::Ordering;

use rk_client_api::{GroupVersionResource, ObjectRef};
use rk_informer::ObjectKey;
use serde_json::{Value, json};

use super::r6_tests::{
    CRD_NAME, Cluster, crd_res, create, delete, fake_watcher, get, test_ctx, wait_crd_gone,
    wait_established, widget_crd, widget_res,
};
use super::{mirror_object, remirror_dependent, repair_crd_once};
use crate::discovery::{DiscoveredResource, crd_gvr, group_resource};
use crate::error::MirrorErrorKind;
use crate::normalize::object_uid;

fn cm_res() -> DiscoveredResource {
    DiscoveredResource {
        gvr: GroupVersionResource::core_v1("configmaps"),
        kind: "ConfigMap".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    }
}

async fn create_default_ns(cluster: &Cluster) {
    let _ = create(
        &cluster.admin,
        GroupVersionResource::core_v1("namespaces"),
        None,
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
    )
    .await;
}

fn owner_uids(obj: &Value) -> Vec<String> {
    obj.pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .map(|refs| {
            refs.iter()
                .filter_map(|r| r.get("uid").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Source CRD A and target CRD A (mirrored, with instance `a-inst` owning
/// ConfigMap `dep`) are BOTH finalized before the deferred `--once` CRD
/// repair runs. The repair still stops + joins A's collection watcher,
/// evicts A's CRD mapping and every cached instance mapping of its
/// collection, and routes the dependent repair; re-mirroring `dep` then
/// never writes the deleted target uid of `a-inst` into `ownerReferences`.
#[tokio::test]
async fn r9_p1_3_both_crds_gone_before_deferred_repair_evicts_dead_identity() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&source).await;
    create_default_ns(&target).await;
    let (ctx, _root) = test_ctx(&source, &target);
    let (crds, widgets, cms) = (crd_res(), widget_res(), cm_res());
    let gr = group_resource(&widgets);
    let key = ObjectKey::cluster(CRD_NAME);
    let crd_ref = ObjectRef::cluster(crd_gvr(), CRD_NAME);

    // Mirror source CRD A + its collection through the real --once repair.
    let _ = create(&source.admin, crd_gvr(), None, &widget_crd(None)).await;
    let src_a = wait_established(&source.admin, CRD_NAME).await;
    let src_inst = create(
        &source.admin,
        widgets.gvr.clone(),
        Some("default"),
        &json!({"apiVersion": "w.example.io/v1", "kind": "Widget",
            "metadata": {"name": "a-inst", "namespace": "default"}, "spec": {"x": 1}}),
    )
    .await;
    repair_crd_once(&ctx, &crds, &key, &crd_ref, Some(src_a.clone()))
        .await
        .expect("mirror CRD A");
    let tgt_a = get(&target.admin, crd_gvr(), None, CRD_NAME)
        .await
        .expect("target CRD A");
    let tgt_inst = get(
        &target.admin,
        widgets.gvr.clone(),
        Some("default"),
        "a-inst",
    )
    .await
    .expect("target a-inst");
    let dead_inst_uid = object_uid(&tgt_inst).to_owned();
    assert_eq!(
        ctx.owners.target_uid_of(object_uid(&src_inst)).as_deref(),
        Some(dead_inst_uid.as_str())
    );

    // ConfigMap `dep` owned by a-inst, mirrored with the translated owner.
    let src_cm = create(
        &source.admin,
        cms.gvr.clone(),
        Some("default"),
        &json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": "dep", "namespace": "default",
                "ownerReferences": [{"apiVersion": "w.example.io/v1", "kind": "Widget",
                    "name": "a-inst", "uid": object_uid(&src_inst)}]},
            "data": {"k": "v"}}),
    )
    .await;
    let _ = mirror_object(&ctx, &cms, &src_cm, true)
        .await
        .expect("mirror dep");
    let tgt_cm = get(&target.admin, cms.gvr.clone(), Some("default"), "dep")
        .await
        .expect("target dep");
    assert_eq!(owner_uids(&tgt_cm), std::slice::from_ref(&dead_inst_uid));

    // BOTH CRDs are finalized before the deferred repair runs.
    let exited = fake_watcher(&ctx, widgets.clone(), async {});
    delete(&source.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&source.admin, CRD_NAME).await;
    delete(&target.admin, crd_gvr(), CRD_NAME).await;
    wait_crd_gone(&target.admin, CRD_NAME).await;

    repair_crd_once(&ctx, &crds, &key, &crd_ref, None)
        .await
        .expect("deferred repair with both CRDs gone");
    assert!(ctx.watchers.current(&gr).is_none(), "A's watcher stopped");
    assert!(exited.load(Ordering::SeqCst), "A's watcher JOINED");
    assert_eq!(
        ctx.owners.target_uid_of(object_uid(&src_a)),
        None,
        "CRD mapping"
    );
    assert_eq!(
        ctx.owners.target_uid_of(object_uid(&src_inst)),
        None,
        "a-inst mapping"
    );
    assert_eq!(ctx.owners.collection_mapping_count(&gr), 0);
    assert!(
        ctx.owners.lookup_kind("w.example.io", "Widget").is_none(),
        "A's kind is no longer mirrored"
    );
    assert_ne!(object_uid(&tgt_a), "");
    let deferred = ctx.repairs.take_deferred();
    let dep_key = ObjectKey::namespaced("default", "dep");
    assert!(
        deferred
            .iter()
            .any(|(res, k)| res.gvr == cms.gvr && *k == dep_key),
        "dep's repair is routed: {deferred:?}"
    );

    // The later repair of `dep` never writes the deleted target uid.
    remirror_dependent(&ctx, &cms, &dep_key)
        .await
        .expect("repair dep");
    let now = get(&target.admin, cms.gvr.clone(), Some("default"), "dep")
        .await
        .expect("target dep");
    assert!(
        !owner_uids(&now).contains(&dead_inst_uid),
        "dead a-inst uid written into ownerReferences: {now}"
    );
}

/// R9 P1-4: a source Pod MODIFIED to carry `spec.ephemeralContainers`
/// (`kubectl debug`) is replayed update-first (`prefer_update`, exactly as
/// a live `MODIFIED` event or a `--once` dependent repair) onto a LEGACY
/// target Pod. The real target rejects the update with the immutable
/// Pod-spec diagnostic, but a Pod CREATE rejects ephemeral containers, so
/// the existing target Pod is NEVER deleted: the replay fails `Incomplete`.
#[tokio::test]
async fn r9_p1_4_update_first_replay_never_deletes_legacy_pod_for_ephemeral_containers() {
    let source = Cluster::start().await;
    let target = Cluster::start().await;
    create_default_ns(&target).await;
    let (ctx, _root) = test_ctx(&source, &target);
    let pods = DiscoveredResource {
        gvr: GroupVersionResource::core_v1("pods"),
        kind: "Pod".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    let legacy = create(
        &target.admin,
        pods.gvr.clone(),
        Some("default"),
        &json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": "dbg", "namespace": "default"},
            "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}}),
    )
    .await;
    let mut src = legacy.clone();
    if let Some(meta) = src.get_mut("metadata").and_then(Value::as_object_mut) {
        meta.insert("uid".to_owned(), json!("src-dbg-uid"));
    }
    if let Some(spec) = src.get_mut("spec").and_then(Value::as_object_mut) {
        spec.insert(
            "ephemeralContainers".to_owned(),
            json!([{"name": "debugger", "image": "busybox:1.36",
                "terminationMessagePath": "/dev/termination-log",
                "terminationMessagePolicy": "File", "imagePullPolicy": "IfNotPresent"}]),
        );
    }

    let err = mirror_object(&ctx, &pods, &src, true)
        .await
        .expect_err("an ephemeral-container Pod is never replaced");
    assert_eq!(err.kind(), MirrorErrorKind::Incomplete, "{err}");
    let now = get(&target.admin, pods.gvr.clone(), Some("default"), "dbg")
        .await
        .expect("existing target Pod preserved (never deleted)");
    assert_eq!(object_uid(&now), object_uid(&legacy), "{err}");
    assert!(
        now.pointer("/metadata/deletionTimestamp").is_none(),
        "never deleted: {err}"
    );
}
