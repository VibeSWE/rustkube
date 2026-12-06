//! CD4 (round-2 audit): `pod-template-hash` is now upstream's byte-exact
//! `controller.ComputeHash` and `ControllerRevision.data` / StatefulSet
//! revision hashes are now upstream's byte-exact `getPatch` +
//! `history.HashControllerRevision`, which changes every hash RustKube
//! computed before. These tests pin the upgrade path: objects written by
//! the OLD hash (ReplicaSets named / labelled with it, DaemonSet and
//! StatefulSet `ControllerRevision`s and pods carrying it) are adopted by a
//! restarted controller manager without creating a new ReplicaSet or
//! revision and without touching a single pod. Upstream finds:
//!
//! * the new ReplicaSet by template equality ignoring the hash label
//!   (`EqualIgnoreHash`, `pkg/controller/deployment/util/deployment_util.go`),
//! * a DaemonSet's current history by data equality (`Match`,
//!   `pkg/controller/daemon/update.go:493-499`), and
//! * a StatefulSet's equal revision by data equality (`history.FindEqualRevisions`,
//!   `pkg/controller/history/controller_history.go:155-172`, and
//!   `setMatchesLatestExistingRevision`,
//!   `pkg/controller/statefulset/stateful_set_control.go:238-316`), never by
//!   recomputing names.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rk_api_apps::{ControllerRevision, DaemonSet, Deployment, ReplicaSet, StatefulSet};
use rk_api_core::{Pod, PodTemplateSpec, ResourceRequirements};
use rk_api_meta::{LabelSelector, ObjectMeta, Quantity, RawExtension};
use rk_controller_manager::ControllerName;
use rk_controller_manager::deployment::util::{POD_TEMPLATE_HASH_LABEL, REVISION_ANNOTATION};
use rk_controller_manager::util::{compute_hash, fnv32a, safe_encode_string};
use rk_controller_manager::workloads::history::{
    CONTROLLER_HASH_LABEL, CONTROLLER_REVISION_HASH_LABEL, daemon_revision_patch, revision_hash,
    revision_patch,
};

use super::super::fake::FakeServer;
use super::super::{deployment, live_pods};
use super::{
    base_config, consistently, controller_ref_to, daemonset, ds_status_is, eventually, labels,
    make_ns, meta, node, owned_crs, pods_of, set_of, start, statefulset, stop, sts_status,
    update_retry,
};

/// The pre-CD4 RustKube `pod-template-hash`: FNV-32a over the rk-wire JSON of
/// the template plus the collision count as 4 little-endian bytes.
fn legacy_hash(t: &PodTemplateSpec, collision_count: Option<i32>) -> String {
    let mut buf = Vec::new();
    rk_wire::encode_json(t, &mut buf).unwrap();
    let h = match collision_count {
        Some(c) => fnv32a(&[&buf, &c.to_le_bytes()]),
        None => fnv32a(&[&buf]),
    };
    safe_encode_string(&h.to_string())
}

/// The pre-CD4-R2 RustKube `revision_patch`: rk-wire struct-field-order JSON
/// wrapped in `{"spec":{"template":{"$patch":"replace",...}}}` without
/// recursive key sorting.
fn legacy_revision_patch(t: &PodTemplateSpec) -> Vec<u8> {
    let mut tmpl = Vec::new();
    rk_wire::encode_json(t, &mut tmpl).unwrap();
    let body = tmpl
        .strip_prefix(b"{")
        .and_then(|rest| rest.strip_suffix(b"}"))
        .unwrap_or_default();
    let mut out = Vec::with_capacity(body.len() + 48);
    out.extend_from_slice(b"{\"spec\":{\"template\":{\"$patch\":\"replace\"");
    if !body.is_empty() {
        out.push(b',');
        out.extend_from_slice(body);
    }
    out.extend_from_slice(b"}}}");
    out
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

    // Verify DaemonSet revision Data bytes and labels match upstream
    // (`pkg/controller/daemon/update.go:505-545`: sorted-key JSON patch,
    // `controller-revision-hash` label only, no `controller.kubernetes.io/hash`).
    let expected_hash = compute_hash(&ds.spec.template, None);
    let legacy = legacy_hash(&ds.spec.template, None);
    let crs = owned_crs(&server, "ds", &ds.metadata.uid);
    assert_eq!(crs.len(), 1);
    let cur = crs[0].clone();
    assert_eq!(cur.metadata.name, format!("agent-{expected_hash}"));
    assert_eq!(
        cur.metadata.label(CONTROLLER_REVISION_HASH_LABEL),
        Some(expected_hash.as_str())
    );
    assert_eq!(cur.metadata.label(CONTROLLER_HASH_LABEL), None);
    assert_eq!(
        cur.data.raw(),
        Some(daemon_revision_patch(&ds.spec.template).as_slice())
    );
    assert_ne!(
        cur.metadata.label(CONTROLLER_REVISION_HASH_LABEL),
        Some(legacy.as_str())
    );
    // Rewrite the history into the EXACT bytes pre-W2-8 RustKube (`bb42f904`)
    // wrote: struct-field-order JSON (`"name"` before `"image"`, unsorted keys),
    // legacy hash name, both hash labels, and pods carrying the legacy hash.
    // On restart, `construct_daemon_history` must retain the original revision
    // name and preserve every pod UID without rolling pods.
    let legacy_data = legacy_revision_patch(&ds.spec.template);
    let legacy_str = std::str::from_utf8(&legacy_data).unwrap();
    let name_pos = legacy_str.find("\"name\":").expect("legacy JSON has name");
    let image_pos = legacy_str
        .find("\"image\":")
        .expect("legacy JSON has image");
    assert!(
        name_pos < image_pos,
        "bb42f904 writer emits \"name\" before \"image\": {legacy_str}"
    );
    assert_ne!(
        Some(legacy_data.as_slice()),
        cur.data.raw(),
        "bb42f904 unsorted patch bytes must differ from new sorted-key writer"
    );
    let old = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "ds".to_owned(),
            name: format!("agent-{legacy}"),
            labels: Some(labels(&[
                ("app", "agent"),
                (CONTROLLER_REVISION_HASH_LABEL, legacy.as_str()),
                (CONTROLLER_HASH_LABEL, legacy.as_str()),
            ])),
            owner_references: cur.metadata.owner_references.clone(),
            ..ObjectMeta::default()
        },
        data: RawExtension::new(legacy_data),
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

/// CD4-R2: a StatefulSet whose existing `ControllerRevision` was created by
/// legacy RustKube (unsorted struct-field-order patch bytes + legacy FNV-1
/// hash name + both hash labels) keeps that revision after a controller
/// restart without creating a duplicate revision or churning any pods
/// (matching upstream `setMatchesLatestExistingRevision` at
/// `pkg/controller/statefulset/stateful_set_control.go:238-262` and
/// `history.FindEqualRevisions` at
/// `pkg/controller/history/controller_history.go:155-172`). Subsequent
/// template updates create byte-exact upstream revisions, and rolling back
/// to the original template reuses the legacy revision by bumping its
/// revision number (`stateful_set_control.go:298-306`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_restarted_statefulset_keeps_revision_with_legacy_hash() {
    let server = FakeServer::new();
    make_ns(&server, "sts").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    let mut sts = statefulset("sts", "web", 3, "v1");
    sts.metadata.annotations = Some(labels(&[("example.com/note", "v1")]));
    rk_api_apps::defaults::apply_defaults_stateful_set(&mut sts);
    let sts = server.create_now(sts);
    eventually(&server, "sts", "web pods up", || {
        sts_status(&server, "sts", "web").is_some_and(|s| {
            (
                s.replicas,
                s.ready_replicas,
                s.available_replicas,
                s.current_replicas,
                s.updated_replicas,
            ) == (3, 3, 3, 3, 3)
                && !s.update_revision.is_empty()
                && s.current_revision == s.update_revision
        })
    })
    .await;
    stop(h).await;

    // Verify the freshly created StatefulSet CR matches upstream bytes,
    // hash, labels (`controller.kubernetes.io/hash` only) and annotations.
    let new_data = revision_patch(&sts.spec.template);
    let new_hash = revision_hash(&new_data, 0);
    let crs = owned_crs(&server, "sts", &sts.metadata.uid);
    assert_eq!(crs.len(), 1);
    let cur = crs[0].clone();
    assert_eq!(cur.metadata.name, format!("web-{new_hash}"));
    assert_eq!(cur.data.raw(), Some(new_data.as_slice()));
    assert_eq!(
        cur.metadata.label(CONTROLLER_HASH_LABEL),
        Some(new_hash.as_str())
    );
    assert_eq!(cur.metadata.label(CONTROLLER_REVISION_HASH_LABEL), None);
    assert_eq!(cur.metadata.annotation("example.com/note"), Some("v1"));

    // Rewrite state to what pre-CD4-R2 RustKube persisted: struct-field-order
    // patch bytes, legacy hash name, both labels, pods + status pointing there.
    let legacy_data = legacy_revision_patch(&sts.spec.template);
    let legacy_hash = revision_hash(&legacy_data, 0);
    assert_ne!(
        legacy_data, new_data,
        "sorted patch must differ from legacy struct-order patch"
    );
    assert_ne!(
        legacy_hash, new_hash,
        "upstream revision hash must differ from legacy hash"
    );
    let legacy_name = format!("web-{legacy_hash}");
    let legacy_cr = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "sts".to_owned(),
            name: legacy_name.clone(),
            labels: Some(labels(&[
                ("app", "web"),
                (CONTROLLER_REVISION_HASH_LABEL, legacy_hash.as_str()),
                (CONTROLLER_HASH_LABEL, legacy_hash.as_str()),
            ])),
            owner_references: cur.metadata.owner_references.clone(),
            ..ObjectMeta::default()
        },
        data: RawExtension::new(legacy_data),
        revision: 1,
        ..ControllerRevision::default()
    };
    server.create_now(legacy_cr);
    server.delete_now::<ControllerRevision>("sts", &cur.metadata.name);
    for p in pods_of(&server, "sts", "web") {
        update_retry::<Pod, _>(&server, "sts", &p.metadata.name, |p| {
            p.metadata.labels.get_or_insert_with(BTreeMap::new).insert(
                CONTROLLER_REVISION_HASH_LABEL.to_owned(),
                legacy_name.clone(),
            );
        });
    }
    let mut cur_sts = server.get::<StatefulSet>("sts", "web").unwrap();
    cur_sts.status.current_revision.clone_from(&legacy_name);
    cur_sts.status.update_revision.clone_from(&legacy_name);
    server.update_status_now(cur_sts);

    let before = uids(&pods_of(&server, "sts", "web"));
    assert_eq!(before.len(), 3);

    // Restart with the upstream StatefulSet revision hash: legacy CR must be
    // kept with zero pod churn.
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    consistently(
        "legacy StatefulSet revision kept, no pod churn",
        Duration::from_millis(600),
        || {
            let names: BTreeSet<String> = owned_crs(&server, "sts", &sts.metadata.uid)
                .into_iter()
                .map(|c| c.metadata.name)
                .collect();
            let st_ok = sts_status(&server, "sts", "web").is_some_and(|s| {
                s.current_revision == legacy_name
                    && s.update_revision == legacy_name
                    && s.replicas == 3
                    && s.ready_replicas == 3
                    && s.current_replicas == 3
                    && s.updated_replicas == 3
            });
            names == set_of(&[legacy_name.as_str()])
                && st_ok
                && server.list::<Pod>(Some("sts")).len() == 3
                && uids(&pods_of(&server, "sts", "web")) == before
        },
    )
    .await;

    // Template update to v2 creates a new byte-exact upstream CR.
    update_retry::<StatefulSet, _>(&server, "sts", "web", |s| {
        s.spec.template.spec.containers.as_mut().unwrap()[0].image = "v2".to_owned();
    });
    let v2_sts = server.get::<StatefulSet>("sts", "web").unwrap();
    let v2_data = revision_patch(&v2_sts.spec.template);
    let v2_hash = revision_hash(&v2_data, 0);
    let v2_name = format!("web-{v2_hash}");
    eventually(&server, "sts", "rolled out to v2 upstream revision", || {
        sts_status(&server, "sts", "web").is_some_and(|s| {
            s.current_revision == v2_name
                && s.update_revision == v2_name
                && s.updated_replicas == 3
                && s.ready_replicas == 3
        })
    })
    .await;
    let v2_cr = server.get::<ControllerRevision>("sts", &v2_name).unwrap();
    assert_eq!(v2_cr.revision, 2);
    assert_eq!(v2_cr.data.raw(), Some(v2_data.as_slice()));
    assert_eq!(
        v2_cr.metadata.label(CONTROLLER_HASH_LABEL),
        Some(v2_hash.as_str())
    );
    assert_eq!(v2_cr.metadata.label(CONTROLLER_REVISION_HASH_LABEL), None);

    // Rolling back to v1: because `legacy_cr` is no longer the latest revision
    // and its raw patch bytes are non-canonical, upstream `FindEqualRevisions`
    // (`controller_history.go:155-172`) does NOT match it — it creates the
    // canonical `web-<new_hash>` revision at revision 3, and a subsequent
    // rollback to v2 reuses `v2_cr` by exact raw byte match (revision 4).
    update_retry::<StatefulSet, _>(&server, "sts", "web", |s| {
        s.spec.template.spec.containers.as_mut().unwrap()[0].image = "v1".to_owned();
    });
    let v1_canon_name = format!("web-{new_hash}");
    eventually(&server, "sts", "rolled back to canonical v1 CR", || {
        sts_status(&server, "sts", "web").is_some_and(|s| {
            s.current_revision == v1_canon_name
                && s.update_revision == v1_canon_name
                && s.updated_replicas == 3
                && s.ready_replicas == 3
        })
    })
    .await;
    let v1_canon_cr = server
        .get::<ControllerRevision>("sts", &v1_canon_name)
        .unwrap();
    assert_eq!(v1_canon_cr.revision, 3);

    update_retry::<StatefulSet, _>(&server, "sts", "web", |s| {
        s.spec.template.spec.containers.as_mut().unwrap()[0].image = "v2".to_owned();
    });
    eventually(&server, "sts", "reused canonical v2 CR on rollback", || {
        sts_status(&server, "sts", "web").is_some_and(|s| {
            s.current_revision == v2_name
                && s.update_revision == v2_name
                && s.updated_replicas == 3
                && s.ready_replicas == 3
        })
    })
    .await;
    let crs_after = owned_crs(&server, "sts", &sts.metadata.uid);
    let names_after: BTreeSet<String> = crs_after.iter().map(|c| c.metadata.name.clone()).collect();
    assert_eq!(
        names_after,
        set_of(&[
            legacy_name.as_str(),
            v2_name.as_str(),
            v1_canon_name.as_str()
        ])
    );
    let reused = server.get::<ControllerRevision>("sts", &v2_name).unwrap();
    assert_eq!(reused.revision, 4);
    stop(h).await;
}

/// CD4-R2: upstream `history.FindEqualRevisions`
/// (`pkg/controller/history/controller_history.go:155-172`) compares
/// `ControllerRevision`s strictly by `Data` equality, never by name. When an
/// equal revision already exists under a different name (e.g. created under a
/// prior `collisionCount`), restarting the controller reuses it with zero
/// pod churn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_statefulset_reuses_equal_data_under_different_name() {
    let server = FakeServer::new();
    make_ns(&server, "sts-eq").await;
    let sts = server.create_now(statefulset("sts-eq", "db", 2, "v1"));
    let data = revision_patch(&sts.spec.template);
    let collided_hash = revision_hash(&data, 5);
    let collided_name = format!("db-{collided_hash}");
    assert_ne!(collided_hash, revision_hash(&data, 0));

    let cr = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "sts-eq".to_owned(),
            name: collided_name.clone(),
            labels: Some(labels(&[
                ("app", "db"),
                (CONTROLLER_HASH_LABEL, collided_hash.as_str()),
            ])),
            owner_references: vec![controller_ref_to(
                "StatefulSet",
                "apps/v1",
                "db",
                &sts.metadata.uid,
            )],
            ..ObjectMeta::default()
        },
        data: RawExtension::new(data),
        revision: 1,
        ..ControllerRevision::default()
    };
    server.create_now(cr);
    // Start controller with status.collisionCount = None (would compute cc=0
    // if it did not match by Data first).
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    eventually(&server, "sts-eq", "db pods running on existing CR", || {
        sts_status(&server, "sts-eq", "db").is_some_and(|s| {
            s.replicas == 2
                && s.ready_replicas == 2
                && s.current_revision == collided_name
                && s.update_revision == collided_name
        })
    })
    .await;
    let before = uids(&pods_of(&server, "sts-eq", "db"));
    assert_eq!(before.len(), 2);
    consistently(
        "no duplicate revision created and no pod churn",
        Duration::from_millis(600),
        || {
            let names: BTreeSet<String> = owned_crs(&server, "sts-eq", &sts.metadata.uid)
                .into_iter()
                .map(|c| c.metadata.name)
                .collect();
            names == set_of(&[collided_name.as_str()])
                && uids(&pods_of(&server, "sts-eq", "db")) == before
        },
    )
    .await;
    stop(h).await;
}

/// W2-8 P1: changing memory request from `"1Gi"` to `"1073741824"` changes the
/// raw patch bytes, so both StatefulSet (`stateful_set_control.go:247,292`) and
/// DaemonSet (`update.go:493`) MUST create a new `ControllerRevision` rather
/// than suppressing it via numeric `Quantity` equality.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_quantity_1gi_to_bytes_creates_new_revision_sts_and_ds() {
    let server = FakeServer::new();
    make_ns(&server, "qrev").await;
    server.create_now(node("n1", &[]));

    let mut sts = statefulset("qrev", "ss1", 1, "busybox:1.36");
    sts.spec.template.spec.containers.as_mut().unwrap()[0].resources = ResourceRequirements {
        requests: Some(BTreeMap::from([(
            "memory".to_owned(),
            Quantity::parse("1Gi").unwrap(),
        )])),
        ..ResourceRequirements::default()
    };
    rk_api_apps::defaults::apply_defaults_stateful_set(&mut sts);
    let sts = server.create_now(sts);

    let mut ds = daemonset("qrev", "ds1", "busybox:1.36");
    ds.spec.template.spec.containers.as_mut().unwrap()[0].resources = ResourceRequirements {
        requests: Some(BTreeMap::from([(
            "memory".to_owned(),
            Quantity::parse("1Gi").unwrap(),
        )])),
        ..ResourceRequirements::default()
    };
    rk_api_apps::defaults::apply_defaults_daemon_set(&mut ds);
    let ds = server.create_now(ds);

    let h = start(
        &server,
        base_config(&[ControllerName::StatefulSet, ControllerName::DaemonSet]),
    )
    .await;

    eventually(&server, "qrev", "ss1 and ds1 initial revisions", || {
        owned_crs(&server, "qrev", &sts.metadata.uid).len() == 1
            && owned_crs(&server, "qrev", &ds.metadata.uid).len() == 1
            && sts_status(&server, "qrev", "ss1").is_some_and(|s| s.ready_replicas == 1)
    })
    .await;
    let sts_rev1 = sts_status(&server, "qrev", "ss1").unwrap().update_revision;
    let ds_rev1 = owned_crs(&server, "qrev", &ds.metadata.uid)[0]
        .metadata
        .name
        .clone();

    update_retry::<StatefulSet, _>(&server, "qrev", "ss1", |s| {
        s.spec.template.spec.containers.as_mut().unwrap()[0]
            .resources
            .requests
            .as_mut()
            .unwrap()
            .insert("memory".to_owned(), Quantity::parse("1073741824").unwrap());
    });
    update_retry::<DaemonSet, _>(&server, "qrev", "ds1", |d| {
        d.spec.template.spec.containers.as_mut().unwrap()[0]
            .resources
            .requests
            .as_mut()
            .unwrap()
            .insert("memory".to_owned(), Quantity::parse("1073741824").unwrap());
    });

    eventually(&server, "qrev", "ss1 and ds1 create rev 2", || {
        owned_crs(&server, "qrev", &sts.metadata.uid).len() == 2
            && owned_crs(&server, "qrev", &ds.metadata.uid).len() == 2
            && sts_status(&server, "qrev", "ss1")
                .is_some_and(|s| s.update_revision != sts_rev1 && s.current_revision != sts_rev1)
    })
    .await;
    let ds_names: BTreeSet<String> = owned_crs(&server, "qrev", &ds.metadata.uid)
        .into_iter()
        .map(|c| c.metadata.name)
        .collect();
    assert_eq!(ds_names.len(), 2);
    assert!(ds_names.contains(&ds_rev1));
    stop(h).await;
}

/// W2-8 P1 upgrade safety: a StatefulSet whose latest existing revision holds
/// `terminationGracePeriodSeconds: 9007199254740993` (int64 exact) or omits
/// defaulted fields MUST NOT create a new revision or replace pods on restart
/// (`stateful_set_control.go:247`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_statefulset_upgrade_safety_int64_and_omitted_defaults_no_rollout() {
    let server = FakeServer::new();
    make_ns(&server, "sts-up").await;

    let mut sts = statefulset("sts-up", "ss-big", 1, "busybox:1.36");
    sts.spec.template.spec.termination_grace_period_seconds = Some(9_007_199_254_740_993);
    rk_api_apps::defaults::apply_defaults_stateful_set(&mut sts);
    let mut sts = server.create_now(sts);

    // Seed legacy revision preserving exact int64 9007199254740993 (differs from
    // Go float64-rounded 9007199254740992 emitted by `revision_patch`).
    let legacy_raw = daemon_revision_patch(&sts.spec.template);
    assert_ne!(legacy_raw, revision_patch(&sts.spec.template));
    let legacy_name = "ss-big-legacy993".to_owned();
    let legacy_cr = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "sts-up".to_owned(),
            name: legacy_name.clone(),
            labels: Some(labels(&[
                ("app", "ss-big"),
                (CONTROLLER_HASH_LABEL, "legacy993"),
            ])),
            owner_references: vec![controller_ref_to(
                "StatefulSet",
                "apps/v1",
                "ss-big",
                &sts.metadata.uid,
            )],
            ..ObjectMeta::default()
        },
        data: RawExtension::new(legacy_raw),
        revision: 1,
        ..ControllerRevision::default()
    };
    server.create_now(legacy_cr);
    let mut pod = rk_controller_manager::workloads::statefulset::new_set_pod(
        &sts,
        &sts.spec.template,
        0,
        &legacy_name,
    )
    .0;
    pod.status.phase = "Running".to_owned();
    pod.status.conditions = vec![rk_api_core::PodCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        ..rk_api_core::PodCondition::default()
    }];
    let pod = server.create_now(pod);
    sts.status.current_revision.clone_from(&legacy_name);
    sts.status.update_revision.clone_from(&legacy_name);
    server.update_status_now(sts.clone());

    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    eventually(&server, "sts-up", "ss-big synced without rolling", || {
        sts_status(&server, "sts-up", "ss-big").is_some_and(|s| {
            s.observed_generation == sts.metadata.generation
                && s.current_revision == legacy_name
                && s.update_revision == legacy_name
                && s.ready_replicas == 1
        })
    })
    .await;
    consistently(
        "no new revision and pod UID preserved",
        Duration::from_millis(600),
        || {
            owned_crs(&server, "sts-up", &sts.metadata.uid).len() == 1
                && server
                    .get::<Pod>("sts-up", "ss-big-0")
                    .is_some_and(|p| p.metadata.uid == pod.metadata.uid)
        },
    )
    .await;
    stop(h).await;
}

/// W2-8 P2: duplicate current DaemonSet revisions with identical patch bytes
/// and different hash labels relabel existing pods in place (preserving UIDs)
/// and delete the duplicate revision (`update.go:421`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_daemonset_duplicate_current_revisions_relabels_pods_in_place() {
    let server = FakeServer::new();
    make_ns(&server, "ds-dedup").await;
    let mut ds = daemonset("ds-dedup", "ds1", "busybox:1.36");
    rk_api_apps::defaults::apply_defaults_daemon_set(&mut ds);
    let ds = server.create_now(ds);
    let patch = daemon_revision_patch(&ds.spec.template);

    let cr_old = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "ds-dedup".to_owned(),
            name: "ds1-oldhash".to_owned(),
            labels: Some(labels(&[
                ("app", "ds1"),
                (CONTROLLER_REVISION_HASH_LABEL, "oldhash"),
            ])),
            owner_references: vec![controller_ref_to(
                "DaemonSet",
                "apps/v1",
                "ds1",
                &ds.metadata.uid,
            )],
            ..ObjectMeta::default()
        },
        data: RawExtension::new(patch.clone()),
        revision: 1,
        ..ControllerRevision::default()
    };
    let cr_new = ControllerRevision {
        metadata: ObjectMeta {
            namespace: "ds-dedup".to_owned(),
            name: "ds1-newhash".to_owned(),
            labels: Some(labels(&[
                ("app", "ds1"),
                (CONTROLLER_REVISION_HASH_LABEL, "newhash"),
            ])),
            owner_references: vec![controller_ref_to(
                "DaemonSet",
                "apps/v1",
                "ds1",
                &ds.metadata.uid,
            )],
            ..ObjectMeta::default()
        },
        data: RawExtension::new(patch),
        revision: 2,
        ..ControllerRevision::default()
    };
    server.create_now(cr_old);
    server.create_now(cr_new);

    let mut pod = Pod {
        metadata: ObjectMeta {
            namespace: "ds-dedup".to_owned(),
            name: "ds1-existing".to_owned(),
            labels: Some(labels(&[
                ("app", "ds1"),
                (CONTROLLER_REVISION_HASH_LABEL, "oldhash"),
            ])),
            owner_references: vec![controller_ref_to(
                "DaemonSet",
                "apps/v1",
                "ds1",
                &ds.metadata.uid,
            )],
            ..ObjectMeta::default()
        },
        spec: ds.spec.template.spec.clone(),
        ..Pod::default()
    };
    pod.spec.node_name = "fake-node".to_owned();
    pod.status.phase = "Running".to_owned();
    pod.status.conditions = vec![rk_api_core::PodCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        ..rk_api_core::PodCondition::default()
    }];
    let pod = server.create_now(pod);

    let h = start(&server, base_config(&[ControllerName::DaemonSet])).await;
    eventually(
        &server,
        "ds-dedup",
        "pod relabeled in place and duplicate CR deleted",
        || {
            let crs = owned_crs(&server, "ds-dedup", &ds.metadata.uid);
            let p = server.get::<Pod>("ds-dedup", "ds1-existing");
            crs.len() == 1
                && crs[0].metadata.name == "ds1-newhash"
                && p.is_some_and(|p| {
                    p.metadata.uid == pod.metadata.uid
                        && p.metadata.label(CONTROLLER_REVISION_HASH_LABEL) == Some("newhash")
                })
        },
    )
    .await;
    consistently("pod UID never replaced", Duration::from_millis(500), || {
        let pods = pods_of(&server, "ds-dedup", "ds1");
        pods.len() == 1 && pods[0].metadata.uid == pod.metadata.uid
    })
    .await;
    stop(h).await;
}

/// W2-8 P2: StatefulSet collision keeps the initial `controller.kubernetes.io/hash`
/// label and changes only the revision name on retry (`controller_history.go:299`);
/// DaemonSet collision persists `status.collisionCount` and retries on a later
/// sync (`update.go:570`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cd4_collision_semantics_sts_label_and_ds_status_retry() {
    let server = FakeServer::new();
    make_ns(&server, "col").await;

    // StatefulSet collision: occupy probe-0 name with unrelated data.
    let mut sts = statefulset("col", "ss1", 1, "busybox:1.36");
    rk_api_apps::defaults::apply_defaults_stateful_set(&mut sts);
    let sts_data = revision_patch(&sts.spec.template);
    let sts_h0 = revision_hash(&sts_data, 0);
    let sts_h1 = revision_hash(&sts_data, 1);
    assert_ne!(sts_h0, sts_h1);
    server.create_now(ControllerRevision {
        metadata: ObjectMeta {
            namespace: "col".to_owned(),
            name: format!("ss1-{sts_h0}"),
            ..ObjectMeta::default()
        },
        data: RawExtension::new(br#"{"spec":{"template":{"$patch":"replace"}}}"#.to_vec()),
        revision: 1,
        ..ControllerRevision::default()
    });
    let sts = server.create_now(sts);

    // DaemonSet collision: occupy nil-probe name with unrelated data.
    let mut ds = daemonset("col", "ds1", "busybox:1.36");
    rk_api_apps::defaults::apply_defaults_daemon_set(&mut ds);
    let ds_h0 = compute_hash(&ds.spec.template, None);
    let ds_h1 = compute_hash(&ds.spec.template, Some(1));
    assert_ne!(ds_h0, ds_h1);
    server.create_now(ControllerRevision {
        metadata: ObjectMeta {
            namespace: "col".to_owned(),
            name: format!("ds1-{ds_h0}"),
            ..ObjectMeta::default()
        },
        data: RawExtension::new(br#"{"spec":{"template":{"$patch":"replace"}}}"#.to_vec()),
        revision: 1,
        ..ControllerRevision::default()
    });
    let ds = server.create_now(ds);

    let h = start(
        &server,
        base_config(&[ControllerName::StatefulSet, ControllerName::DaemonSet]),
    )
    .await;

    eventually(
        &server,
        "col",
        "sts and ds resolve collisions with upstream names/labels/status",
        || {
            let sts_cr = server.get::<ControllerRevision>("col", &format!("ss1-{sts_h1}"));
            let ds_cr = server.get::<ControllerRevision>("col", &format!("ds1-{ds_h1}"));
            let ds_cc = server
                .get::<DaemonSet>("col", "ds1")
                .and_then(|d| d.status.collision_count);
            let sts_cc = sts_status(&server, "col", "ss1").and_then(|s| s.collision_count);
            sts_cr.is_some() && ds_cr.is_some() && ds_cc == Some(1) && sts_cc == Some(1)
        },
    )
    .await;

    let sts_cr = server
        .get::<ControllerRevision>("col", &format!("ss1-{sts_h1}"))
        .unwrap();
    // Upstream `CreateControllerRevision` keeps the probe-0 hash in the label.
    assert_eq!(
        sts_cr.metadata.label(CONTROLLER_HASH_LABEL),
        Some(sts_h0.as_str())
    );
    let ds_cr = server
        .get::<ControllerRevision>("col", &format!("ds1-{ds_h1}"))
        .unwrap();
    assert_eq!(
        ds_cr.metadata.label(CONTROLLER_REVISION_HASH_LABEL),
        Some(ds_h1.as_str())
    );
    assert_eq!(owned_crs(&server, "col", &sts.metadata.uid).len(), 1);
    assert_eq!(owned_crs(&server, "col", &ds.metadata.uid).len(), 1);
    stop(h).await;
}
