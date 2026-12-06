//! CD4 (round-2 audit): `pod-template-hash` is now upstream's byte-exact
//! `controller.ComputeHash`, which changes every hash RustKube computed
//! before. These tests pin the upgrade path: objects written by the OLD
//! hash (ReplicaSets named / labelled with it, DaemonSet
//! `ControllerRevision`s and pods carrying it) are adopted by a restarted
//! controller manager without creating a new ReplicaSet or revision and
//! without touching a single pod. Upstream finds the new ReplicaSet by
//! template equality ignoring the hash label (`EqualIgnoreHash`,
//! `pkg/controller/deployment/util/deployment_util.go`) and a DaemonSet's
//! current history by data equality (`Match`,
//! `pkg/controller/daemon/update.go`), never by recomputing names.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rk_api_apps::{ControllerRevision, Deployment, ReplicaSet};
use rk_api_core::{Pod, PodTemplateSpec};
use rk_api_meta::{LabelSelector, ObjectMeta};
use rk_controller_manager::ControllerName;
use rk_controller_manager::deployment::util::{POD_TEMPLATE_HASH_LABEL, REVISION_ANNOTATION};
use rk_controller_manager::util::{compute_hash, fnv32a, safe_encode_string};
use rk_controller_manager::workloads::history::CONTROLLER_REVISION_HASH_LABEL;

use super::super::fake::FakeServer;
use super::super::{deployment, live_pods};
use super::{
    base_config, consistently, controller_ref_to, daemonset, ds_status_is, eventually, labels,
    make_ns, meta, node, owned_crs, pods_of, set_of, start, stop, update_retry,
};

/// The pre-CD4 RustKube hash: FNV-32a over the rk-wire JSON of the template
/// plus the collision count as 4 little-endian bytes.
fn legacy_hash(t: &PodTemplateSpec, collision_count: Option<i32>) -> String {
    let mut buf = Vec::new();
    rk_wire::encode_json(t, &mut buf).unwrap();
    let h = match collision_count {
        Some(c) => fnv32a(&[&buf, &c.to_le_bytes()]),
        None => fnv32a(&[&buf]),
    };
    safe_encode_string(&h.to_string())
}

fn uids(pods: &[Pod]) -> BTreeSet<String> {
    pods.iter().map(|p| p.metadata.uid.clone()).collect()
}

/// A Deployment whose ReplicaSet (and pods) carry the legacy hash is
/// adopted as the new ReplicaSet after a controller restart: no second
/// ReplicaSet, no pod created or deleted, the hash label left untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_restarted_controller_adopts_replicaset_with_legacy_hash() {
    let server = FakeServer::new();
    make_ns(&server, "up").await;
    let d = server.create_now(deployment("up", "web", 3, "v1"));
    let legacy = legacy_hash(&d.spec.template, None);
    assert_ne!(
        legacy,
        compute_hash(&d.spec.template, None),
        "the upgrade must actually change the hash"
    );

    // The state an older RustKube left behind.
    let mut tmpl = d.spec.template.clone();
    tmpl.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert(POD_TEMPLATE_HASH_LABEL.to_owned(), legacy.clone());
    let mut rs = ReplicaSet {
        metadata: meta("up", &format!("web-{legacy}")),
        ..ReplicaSet::default()
    };
    rs.metadata.labels.clone_from(&tmpl.metadata.labels);
    rs.metadata.annotations = Some(labels(&[
        (REVISION_ANNOTATION, "1"),
        ("deployment.kubernetes.io/desired-replicas", "3"),
        ("deployment.kubernetes.io/max-replicas", "4"),
    ]));
    rs.metadata.owner_references = vec![controller_ref_to(
        "Deployment",
        "apps/v1",
        "web",
        &d.metadata.uid,
    )];
    rs.spec.replicas = Some(3);
    rs.spec.selector = Some(Box::new(LabelSelector {
        match_labels: Some(labels(&[
            ("app", "web"),
            (POD_TEMPLATE_HASH_LABEL, legacy.as_str()),
        ])),
        ..LabelSelector::default()
    }));
    rs.spec.template = tmpl;
    let rs = server.create_now(rs);
    let h = start(&server, base_config(&[ControllerName::ReplicaSet])).await;
    eventually(&server, "up", "legacy RS pods up", || {
        server
            .get::<ReplicaSet>("up", &rs.metadata.name)
            .is_some_and(|r| r.status.ready_replicas == 3 && r.status.available_replicas == 3)
    })
    .await;
    stop(h).await;
    let before = uids(&live_pods(&server, "up"));
    assert_eq!(before.len(), 3);

    // Restart with the upstream hash and the Deployment controller on.
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;
    eventually(
        &server,
        "up",
        "deployment synced onto the legacy RS",
        || {
            server.get::<Deployment>("up", "web").is_some_and(|d| {
                d.status.observed_generation >= d.metadata.generation
                    && d.status.updated_replicas == 3
                    && d.status.available_replicas == 3
                    && d.status.replicas == 3
            })
        },
    )
    .await;
    consistently(
        "no new ReplicaSet and no pod churn",
        Duration::from_millis(600),
        || {
            let rss: Vec<String> = server
                .list::<ReplicaSet>(Some("up"))
                .into_iter()
                .map(|r| r.metadata.name)
                .collect();
            rss == [rs.metadata.name.clone()]
                && server.list::<Pod>(Some("up")).len() == 3
                && uids(&live_pods(&server, "up")) == before
        },
    )
    .await;
    let live = server.get::<ReplicaSet>("up", &rs.metadata.name).unwrap();
    assert_eq!(live.spec.replicas, Some(3));
    assert_eq!(
        live.metadata.label(POD_TEMPLATE_HASH_LABEL),
        Some(legacy.as_str())
    );
    assert_eq!(live.metadata.annotation(REVISION_ANNOTATION), Some("1"));
    stop(h).await;
}

/// A DaemonSet whose `ControllerRevision` and pods carry the legacy hash
/// keeps that revision (matched by data, not by name) after a restart: no
/// new revision, no pod replaced, every pod still counted as updated.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_restarted_daemonset_keeps_revision_with_legacy_hash() {
    let server = FakeServer::new();
    make_ns(&server, "ds").await;
    server.create_now(node("n1", &[]));
    server.create_now(node("n2", &[]));
    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    let ds = server.create_now(daemonset("ds", "agent", "v1"));
    eventually(&server, "ds", "agent on n1+n2+fake-node", || {
        ds_status_is(&server, "ds", "agent", (3, 3, 3, 3, 3, 0, 0))
    })
    .await;
    stop(h).await;

    // Rewrite the history into what an older RustKube wrote: the revision
    // renamed/relabelled to the legacy hash, the pods relabelled.
    let legacy = legacy_hash(&ds.spec.template, None);
    let crs = owned_crs(&server, "ds", &ds.metadata.uid);
    assert_eq!(crs.len(), 1);
    let cur = crs[0].clone();
    assert_ne!(
        cur.metadata.label(CONTROLLER_REVISION_HASH_LABEL),
        Some(legacy.as_str())
    );
    let old = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "ds".to_owned(),
            name: format!("agent-{legacy}"),
            labels: Some(labels(&[
                ("app", "agent"),
                (CONTROLLER_REVISION_HASH_LABEL, legacy.as_str()),
            ])),
            owner_references: cur.metadata.owner_references.clone(),
            ..ObjectMeta::default()
        },
        data: cur.data.clone(),
        revision: cur.revision,
        ..ControllerRevision::default()
    };
    let old = server.create_now(old);
    server.delete_now::<ControllerRevision>("ds", &cur.metadata.name);
    for p in pods_of(&server, "ds", "agent") {
        update_retry::<Pod, _>(&server, "ds", &p.metadata.name, |p| {
            p.metadata
                .labels
                .get_or_insert_with(BTreeMap::new)
                .insert(CONTROLLER_REVISION_HASH_LABEL.to_owned(), legacy.clone());
        });
    }
    let before = uids(&pods_of(&server, "ds", "agent"));
    assert_eq!(before.len(), 3);

    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    eventually(&server, "ds", "status re-synced", || {
        ds_status_is(&server, "ds", "agent", (3, 3, 3, 3, 3, 0, 0))
    })
    .await;
    consistently(
        "legacy revision kept, no pod churn",
        Duration::from_millis(600),
        || {
            let names: BTreeSet<String> = owned_crs(&server, "ds", &ds.metadata.uid)
                .into_iter()
                .map(|c| c.metadata.name)
                .collect();
            names == set_of(&[old.metadata.name.as_str()])
                && server.list::<Pod>(Some("ds")).len() == 3
                && uids(&pods_of(&server, "ds", "agent")) == before
        },
    )
    .await;
    stop(h).await;
}
