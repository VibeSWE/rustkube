//! Consolidated end-to-end suite for `rk-controller-manager`: every
//! controller runs inside a real [`ControllerManager`] (shared informers,
//! workqueues, write sinks) against an in-memory fake API server.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::large_futures
)]

mod clusterroleaggregation;
mod conformance_controllers;
mod csr_pin;
mod ephemeral;
mod fake;
mod patch_writes;
mod podgc;
mod prop_w5b;
mod pvc_unused;
mod pvexpand;
mod rc17_gc_absent_owner;
mod regress;
mod regress_f113;
mod regress_r10;
mod regress_r11;
mod regress_r12;
mod regress_r2;
mod regress_r3;
mod regress_r4;
mod regress_r5;
mod regress_r6;
mod regress_r7;
mod regress_r8;
mod regress_r9;
mod regress_rest_r6;
mod resourceclaim;
mod satoken;
mod servicelb;
mod shadow;
mod storage;
mod storageversionmigrator;
mod workloads;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fake::FakeServer;
use rk_api_apps::{Deployment, DeploymentStrategy, ReplicaSet, RollingUpdateDeployment};
use rk_api_core::{
    ConfigMap, Container, ContainerPort, Namespace, Pod, PodCondition, PodTemplateSpec, Service,
    ServiceAccount, ServicePort,
};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{IntOrString, LabelSelector, ObjectMeta, OwnerReference};
use rk_client_api::{
    NamespaceScope, ObjectRef, ResourceObject, RkClient, Subresource, UpdateOptions,
};
use rk_controller_manager::deployment::util::{
    POD_TEMPLATE_HASH_LABEL, REVISION_ANNOTATION, REVISION_HISTORY_ANNOTATION,
    ROLLBACK_TO_ANNOTATION,
};
use rk_controller_manager::rootca::{ROOT_CA_CONFIGMAP, ROOT_CA_KEY};
use rk_controller_manager::{
    ControllerManager, ControllerManagerConfig, ControllerName, Kube, ManagerHandle,
};
use rk_controller_runtime::LeaderElectionConfig;

const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBfake\n-----END CERTIFICATE-----\n";

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

async fn eventually(server: &FakeServer, ns: &str, what: &str, f: impl FnMut() -> bool) {
    eventually_within(server, ns, what, Duration::from_secs(20), f).await;
}

/// [`eventually`] with an explicit budget, for bulk tests whose healthy
/// runtime on a loaded debug-build runner approaches the default 20 s
/// (F-136: the 1000-pod suspended-Job drain passes in 20-42 s total).
async fn eventually_within(
    server: &FakeServer,
    ns: &str,
    what: &str,
    budget: Duration,
    mut f: impl FnMut() -> bool,
) {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for: {what}\nSTATE:{}", server.dump(ns));
}

/// Asserts `f` stays true for `dur`.
async fn consistently(what: &str, dur: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + dur;
    while Instant::now() < deadline {
        assert!(f(), "condition violated: {what}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn base_config(controllers: &[ControllerName]) -> ControllerManagerConfig {
    ControllerManagerConfig {
        controllers: controllers.to_vec(),
        workers: 2,
        root_ca_pem: Some(PEM.to_owned()),
        namespace_requeue: Duration::from_millis(100),
        ..ControllerManagerConfig::default()
    }
}

async fn start(server: &FakeServer, config: ControllerManagerConfig) -> ManagerHandle {
    let h = ControllerManager::new(server.clone(), config)
        .start()
        .unwrap();
    h.wait_for_cache_sync().await.unwrap();
    h
}

async fn stop(h: ManagerHandle) {
    let report = h.shutdown().await;
    assert!(report.is_clean(), "unclean shutdown: {report:?}");
}

fn meta(ns: &str, name: &str) -> ObjectMeta {
    ObjectMeta {
        namespace: ns.to_owned(),
        name: name.to_owned(),
        ..ObjectMeta::default()
    }
}

async fn make_ns(server: &FakeServer, name: &str) -> Namespace {
    server
        .create_obj(Namespace {
            metadata: meta("", name),
            ..Namespace::default()
        })
        .await
}

fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn template(app: &str, image: &str) -> PodTemplateSpec {
    let mut t = PodTemplateSpec::default();
    t.metadata.labels = Some(labels(&[("app", app)]));
    t.spec.containers = Some(vec![Container {
        name: "c".to_owned(),
        image: image.to_owned(),
        ports: vec![ContainerPort {
            name: "http".to_owned(),
            container_port: 8080,
            protocol: "TCP".to_owned(),
            ..ContainerPort::default()
        }],
        ..Container::default()
    }]);
    t
}

fn selector(app: &str) -> Option<Box<LabelSelector>> {
    Some(Box::new(LabelSelector {
        match_labels: Some(labels(&[("app", app)])),
        ..LabelSelector::default()
    }))
}

fn deployment(ns: &str, name: &str, replicas: i32, image: &str) -> Deployment {
    let mut d = Deployment {
        metadata: meta(ns, name),
        ..Deployment::default()
    };
    d.spec.replicas = Some(replicas);
    d.spec.selector = selector(name);
    d.spec.template = template(name, image);
    d
}

fn image_of(t: &PodTemplateSpec) -> String {
    t.spec
        .containers
        .as_ref()
        .and_then(|c| c.first())
        .map(|c| c.image.clone())
        .unwrap_or_default()
}

fn owned_by(meta: &ObjectMeta, uid: &str) -> bool {
    meta.owner_references
        .iter()
        .any(|r| r.uid == uid && r.controller == Some(true))
}

fn rs_of(server: &FakeServer, d: &Deployment) -> Vec<ReplicaSet> {
    server
        .list::<ReplicaSet>(Some(&d.metadata.namespace))
        .into_iter()
        .filter(|rs| owned_by(&rs.metadata, &d.metadata.uid))
        .collect()
}

fn live_pods(server: &FakeServer, ns: &str) -> Vec<Pod> {
    server
        .list::<Pod>(Some(ns))
        .into_iter()
        .filter(|p| p.metadata.deletion_timestamp.is_none())
        .collect()
}

fn deployment_done(server: &FakeServer, ns: &str, name: &str, replicas: i32, image: &str) -> bool {
    let Some(d) = server.get::<Deployment>(ns, name) else {
        return false;
    };
    let rss = rs_of(server, &d);
    let new_ok = rss.iter().any(|rs| {
        image_of(&rs.spec.template) == image
            && rs.spec.replicas == Some(replicas)
            && rs.status.available_replicas == replicas
    });
    let old_zero = rss
        .iter()
        .filter(|rs| image_of(&rs.spec.template) != image)
        .all(|rs| rs.spec.replicas == Some(0) && rs.status.replicas == 0);
    new_ok
        && old_zero
        && d.status.observed_generation >= d.metadata.generation
        && d.status.updated_replicas == replicas
        && d.status.available_replicas == replicas
        && d.status.replicas == replicas
}

fn cm_with_owner(ns: &str, name: &str, owners: &[(&str, &str, bool)]) -> ConfigMap {
    let mut cm = ConfigMap {
        metadata: meta(ns, name),
        ..ConfigMap::default()
    };
    cm.metadata.owner_references = owners
        .iter()
        .map(|(oname, uid, block)| OwnerReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: (*oname).to_owned(),
            uid: (*uid).to_owned(),
            controller: None,
            block_owner_deletion: Some(*block),
        })
        .collect();
    cm
}

async fn set_pod_ready(server: &FakeServer, ns: &str, name: &str, ready: bool) {
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    pod.status.conditions = vec![PodCondition {
        type_: "Ready".to_owned(),
        status: if ready { "True" } else { "False" }.to_owned(),
        ..PodCondition::default()
    }];
    let obj = Kube::new(pod);
    let body = obj.encode(rk_client_api::ContentFormat::Json).unwrap();
    let target = ObjectRef::new(
        Kube::<Pod>::gvr(),
        NamespaceScope::namespaced(ns.to_owned()),
        name,
    );
    server
        .update_subresource(
            &rk_client_api::RequestContext::default(),
            &target,
            &Subresource::Status,
            body,
            &UpdateOptions::default(),
        )
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------
// Deployment + ReplicaSet
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployment_rolling_update_respects_surge_and_unavailable() {
    let server = FakeServer::new();
    make_ns(&server, "roll").await;
    // Upstream rolling-update invariants, checked on every ReplicaSet write:
    // sum(spec.replicas) <= replicas + maxSurge, and once the first rollout
    // is complete sum(status.availableReplicas) >= replicas - maxUnavailable.
    let max_spec = Arc::new(AtomicUsize::new(0));
    let min_available = Arc::new(AtomicUsize::new(usize::MAX));
    let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trace: Arc<Mutex<Vec<String>>> = Arc::default();
    {
        let (max_spec, min_available, armed, trace) = (
            Arc::clone(&max_spec),
            Arc::clone(&min_available),
            Arc::clone(&armed),
            Arc::clone(&trace),
        );
        server.set_rs_observer(move |rss| {
            let web: Vec<&ReplicaSet> = rss
                .iter()
                .filter(|r| r.metadata.namespace == "roll")
                .collect();
            trace.lock().unwrap().push(
                web.iter()
                    .map(|r| {
                        format!(
                            "{}:spec={}/avail={}/rv={}",
                            r.metadata.name,
                            r.spec.replicas.unwrap_or(0),
                            r.status.available_replicas,
                            r.metadata.resource_version
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(" "),
            );
            let spec: i32 = web.iter().map(|r| r.spec.replicas.unwrap_or(0)).sum();
            max_spec.fetch_max(usize::try_from(spec).unwrap(), Ordering::SeqCst);
            if armed.load(Ordering::SeqCst) {
                let avail: i32 = web.iter().map(|r| r.status.available_replicas).sum();
                min_available.fetch_min(usize::try_from(avail).unwrap(), Ordering::SeqCst);
            }
        });
    }
    // Expectations: every pod ever created, grouped by pod-template-hash.
    let created: Arc<Mutex<BTreeMap<String, BTreeSet<String>>>> = Arc::default();
    {
        let created = Arc::clone(&created);
        server.set_observer(move |pods| {
            let mut c = created.lock().unwrap();
            for p in pods.iter().filter(|p| p.metadata.namespace == "roll") {
                let hash = p
                    .metadata
                    .label(POD_TEMPLATE_HASH_LABEL)
                    .unwrap_or("")
                    .to_owned();
                c.entry(hash).or_default().insert(p.metadata.uid.clone());
            }
        });
    }
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;

    let mut d = deployment("roll", "web", 4, "v1");
    d.spec.strategy = DeploymentStrategy {
        type_: "RollingUpdate".to_owned(),
        rolling_update: Some(Box::new(RollingUpdateDeployment {
            max_surge: Some(IntOrString::from(1)),
            max_unavailable: Some(IntOrString::from(1)),
        })),
    };
    server.create_obj(d).await;
    let progressed = |server: &FakeServer| {
        server.get::<Deployment>("roll", "web").is_some_and(|d| {
            d.status
                .conditions
                .iter()
                .any(|c| c.type_ == "Progressing" && c.reason == "NewReplicaSetAvailable")
        })
    };
    eventually(&server, "roll", "v1 rollout", || {
        deployment_done(&server, "roll", "web", 4, "v1") && progressed(&server)
    })
    .await;
    let d1 = server.get::<Deployment>("roll", "web").unwrap();
    assert_eq!(d1.metadata.annotation(REVISION_ANNOTATION), Some("1"));
    let v1_rs = rs_of(&server, &d1);
    assert_eq!(v1_rs.len(), 1);
    let v1_hash = v1_rs[0]
        .metadata
        .label(POD_TEMPLATE_HASH_LABEL)
        .unwrap()
        .to_owned();
    assert_eq!(v1_rs[0].metadata.name, format!("web-{v1_hash}"));
    assert_eq!(
        v1_rs[0]
            .metadata
            .annotation("deployment.kubernetes.io/desired-replicas"),
        Some("4")
    );
    assert_eq!(
        v1_rs[0]
            .metadata
            .annotation("deployment.kubernetes.io/max-replicas"),
        Some("5")
    );
    let avail = d1.status.conditions.iter().find(|c| c.type_ == "Available");
    assert!(
        avail.is_some_and(|c| c.status == "True"),
        "{:?}",
        d1.status.conditions
    );
    let prog = d1
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "Progressing");
    assert!(
        prog.is_some_and(|c| c.reason == "NewReplicaSetAvailable"),
        "{:?}",
        d1.status.conditions
    );

    // Roll to v2.
    armed.store(true, Ordering::SeqCst);
    let mut d2 = d1.clone();
    d2.spec.template = template("web", "v2");
    server.update_obj(d2).await.unwrap();
    eventually(&server, "roll", "v2 rollout", || {
        deployment_done(&server, "roll", "web", 4, "v2")
    })
    .await;
    let d2 = server.get::<Deployment>("roll", "web").unwrap();
    assert_eq!(d2.metadata.annotation(REVISION_ANNOTATION), Some("2"));
    assert!(
        max_spec.load(Ordering::SeqCst) <= 5,
        "maxSurge violated: {}\n{}",
        max_spec.load(Ordering::SeqCst),
        trace.lock().unwrap().join("\n")
    );
    assert!(
        min_available.load(Ordering::SeqCst) >= 3,
        "maxUnavailable violated: {}",
        min_available.load(Ordering::SeqCst)
    );
    // Expectations: exactly `replicas` pods were ever created per template.
    let created = created.lock().unwrap().clone();
    assert_eq!(
        created.get(&v1_hash).map(BTreeSet::len),
        Some(4),
        "{created:?}"
    );
    let v2_hash = rs_of(&server, &d2)
        .into_iter()
        .find(|rs| image_of(&rs.spec.template) == "v2")
        .and_then(|rs| {
            rs.metadata
                .label(POD_TEMPLATE_HASH_LABEL)
                .map(str::to_owned)
        })
        .unwrap();
    assert_ne!(v1_hash, v2_hash);
    assert_eq!(
        created.get(&v2_hash).map(BTreeSet::len),
        Some(4),
        "{created:?}"
    );
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployment_recreate_rollback_and_history_limit() {
    let server = FakeServer::new();
    make_ns(&server, "rec").await;
    let mixed = Arc::new(AtomicUsize::new(0));
    {
        let mixed = Arc::clone(&mixed);
        server.set_observer(move |pods| {
            let images: BTreeSet<String> = pods
                .iter()
                .filter(|p| p.metadata.namespace == "rec")
                .filter_map(|p| {
                    p.spec
                        .containers
                        .as_ref()
                        .and_then(|c| c.first())
                        .map(|c| c.image.clone())
                })
                .collect();
            if images.len() > 1 {
                mixed.fetch_add(1, Ordering::SeqCst);
            }
        });
    }
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;
    let mut d = deployment("rec", "app", 2, "v1");
    d.spec.strategy.type_ = "Recreate".to_owned();
    d.spec.revision_history_limit = Some(1);
    server.create_obj(d).await;
    eventually(&server, "rec", "v1", || {
        deployment_done(&server, "rec", "app", 2, "v1")
    })
    .await;
    for img in ["v2", "v3"] {
        let mut cur = server.get::<Deployment>("rec", "app").unwrap();
        cur.spec.template = template("app", img);
        server.update_obj(cur).await.unwrap();
        eventually(&server, "rec", img, || {
            deployment_done(&server, "rec", "app", 2, img)
        })
        .await;
    }
    assert_eq!(
        mixed.load(Ordering::SeqCst),
        0,
        "Recreate ran old and new pods together"
    );
    // revisionHistoryLimit = 1 → only v3 (new) + one old ReplicaSet survive.
    eventually(&server, "rec", "history pruned", || {
        let d = server.get::<Deployment>("rec", "app").unwrap();
        let rss = rs_of(&server, &d);
        rss.len() == 2 && rss.iter().any(|r| image_of(&r.spec.template) == "v2")
    })
    .await;
    let d = server.get::<Deployment>("rec", "app").unwrap();
    assert_eq!(d.metadata.annotation(REVISION_ANNOTATION), Some("3"));

    // Roll back to the previous revision (v2).
    let mut rb = d.clone();
    rb.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(ROLLBACK_TO_ANNOTATION.to_owned(), "0".to_owned());
    server.update_obj(rb).await.unwrap();
    eventually(&server, "rec", "rollback to v2", || {
        deployment_done(&server, "rec", "app", 2, "v2")
    })
    .await;
    let d = server.get::<Deployment>("rec", "app").unwrap();
    assert_eq!(image_of(&d.spec.template), "v2");
    assert!(d.metadata.annotation(ROLLBACK_TO_ANNOTATION).is_none());
    assert_eq!(d.metadata.annotation(REVISION_ANNOTATION), Some("4"));
    let v2 = rs_of(&server, &d)
        .into_iter()
        .find(|r| image_of(&r.spec.template) == "v2")
        .unwrap();
    assert_eq!(v2.metadata.annotation(REVISION_ANNOTATION), Some("4"));
    assert_eq!(
        v2.metadata.annotation(REVISION_HISTORY_ANNOTATION),
        Some("2")
    );
    assert_eq!(mixed.load(Ordering::SeqCst), 0);
    stop(h).await;
}

/// Regression test for PA-1 / WV7 / DL5 / CD5: the Deployment controller
/// persists `deployment.kubernetes.io/revision` through `/status` (matching
/// upstream `pkg/controller/deployment/sync.go:171-188,289-298`), so a fresh
/// Deployment stays at `generation = 1` / `observedGeneration = 1` and each
/// rollout advances generation by 1 (`1 -> 2 -> 3`, never `2 -> 4 -> 6`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployment_revision_via_status_preserves_generation_parity() {
    assert!(
        ControllerManagerConfig::default()
            .request
            .user_agent
            .starts_with("kube-controller-manager/"),
        "default ControllerManagerConfig must set kube-controller-manager User-Agent"
    );
    let server = FakeServer::new();
    make_ns(&server, "gen").await;
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;

    let mut d = Deployment {
        metadata: meta("gen", "web"),
        ..Deployment::default()
    };
    d.spec.replicas = Some(2);
    d.spec.selector = selector("web");
    d.spec.template = template("web", "v1");
    server.create_obj(d).await;
    eventually(&server, "gen", "initial rollout", || {
        deployment_done(&server, "gen", "web", 2, "v1")
    })
    .await;
    let d1 = server.get::<Deployment>("gen", "web").unwrap();
    assert_eq!(d1.metadata.generation, 1);
    assert_eq!(d1.status.observed_generation, 1);
    assert_eq!(d1.metadata.annotation(REVISION_ANNOTATION), Some("1"));

    // Template change -> generation 2 (not 4).
    let mut upd = d1.clone();
    upd.spec.template = template("web", "v2");
    server.update_obj(upd).await.unwrap();
    eventually(&server, "gen", "v2 rollout", || {
        deployment_done(&server, "gen", "web", 2, "v2")
    })
    .await;
    let d2 = server.get::<Deployment>("gen", "web").unwrap();
    assert_eq!(d2.metadata.generation, 2);
    assert_eq!(d2.status.observed_generation, 2);
    assert_eq!(d2.metadata.annotation(REVISION_ANNOTATION), Some("2"));

    // Template back to v1 (exercises existing-new-RS branch) -> generation 3 (not 6).
    let mut upd2 = d2.clone();
    upd2.spec.template = template("web", "v1");
    server.update_obj(upd2).await.unwrap();
    eventually(&server, "gen", "back to v1", || {
        deployment_done(&server, "gen", "web", 2, "v1")
    })
    .await;
    let d3 = server.get::<Deployment>("gen", "web").unwrap();
    assert_eq!(d3.metadata.generation, 3);
    assert_eq!(d3.status.observed_generation, 3);
    assert_eq!(d3.metadata.annotation(REVISION_ANNOTATION), Some("3"));

    stop(h).await;
}

/// Regression test mirroring upstream `deploymentStatusStrategy.PrepareForUpdate`
/// (`pkg/registry/apps/deployment/strategy.go:159-177`): a `/status` update
/// keeps stored `spec`, `metadata.labels`, and `metadata.generation` while
/// accepting `status` and metadata changes such as `finalizers` and `annotations`.
#[tokio::test]
async fn deployment_status_update_preserves_spec_labels_and_accepts_finalizers_and_annotations() {
    let server = FakeServer::new();
    make_ns(&server, "st").await;

    let mut d = Deployment {
        metadata: meta("st", "web"),
        ..Deployment::default()
    };
    d.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("app".to_owned(), "web".to_owned());
    d.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert("existing".to_owned(), "keep".to_owned());
    d.metadata.finalizers = vec!["example.com/keep".to_owned()];
    d.spec.replicas = Some(1);
    d.spec.selector = selector("web");
    d.spec.template = template("web", "v1");
    server.create_obj(d).await;

    let mut upd = server.get::<Deployment>("st", "web").unwrap();
    upd.spec.replicas = Some(9);
    upd.metadata
        .labels
        .get_or_insert_with(BTreeMap::new)
        .insert("app".to_owned(), "mutated".to_owned());
    upd.metadata
        .annotations
        .get_or_insert_with(BTreeMap::new)
        .insert(REVISION_ANNOTATION.to_owned(), "1".to_owned());
    upd.metadata.finalizers.push("example.com/added".to_owned());
    upd.status.observed_generation = 1;
    upd.status.replicas = 1;

    let stored = server.update_status_now(upd);
    assert_eq!(
        stored.spec.replicas,
        Some(1),
        "status update must keep spec"
    );
    assert_eq!(
        stored
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("app"))
            .map(String::as_str),
        Some("web"),
        "status update must keep labels"
    );
    assert_eq!(
        stored.metadata.generation, 1,
        "status update must not bump generation"
    );
    assert_eq!(stored.status.observed_generation, 1);
    assert_eq!(stored.status.replicas, 1);
    assert_eq!(stored.metadata.annotation(REVISION_ANNOTATION), Some("1"));
    assert_eq!(stored.metadata.annotation("existing"), Some("keep"));
    assert_eq!(
        stored.metadata.finalizers,
        vec![
            "example.com/keep".to_owned(),
            "example.com/added".to_owned()
        ],
        "status update must accept finalizer changes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicaset_expectations_adoption_and_scaling() {
    let server = FakeServer::new();
    make_ns(&server, "rs").await;
    let seen: Arc<Mutex<BTreeSet<String>>> = Arc::default();
    {
        let seen = Arc::clone(&seen);
        server.set_observer(move |pods| {
            let mut s = seen.lock().unwrap();
            s.extend(pods.iter().map(|p| p.metadata.uid.clone()));
        });
    }
    let h = start(&server, base_config(&[ControllerName::ReplicaSet])).await;
    let mut rs = ReplicaSet {
        metadata: meta("rs", "frontend"),
        ..ReplicaSet::default()
    };
    rs.spec.replicas = Some(3);
    rs.spec.selector = selector("fe");
    rs.spec.template = template("fe", "v1");
    let rs = server.create_obj(rs).await;
    eventually(&server, "rs", "3 replicas", || {
        server
            .get::<ReplicaSet>("rs", "frontend")
            .is_some_and(|r| r.status.ready_replicas == 3 && r.status.available_replicas == 3)
    })
    .await;
    consistently("no duplicate creations", Duration::from_millis(300), || {
        seen.lock().unwrap().len() == 3
    })
    .await;

    // An orphan matching the selector is adopted, then the surplus pod is removed.
    let mut orphan = Pod {
        metadata: meta("rs", "stray"),
        ..Pod::default()
    };
    orphan.metadata.labels = Some(labels(&[("app", "fe")]));
    orphan.spec = template("fe", "v1").spec;
    server.create_obj(orphan).await;
    eventually(&server, "rs", "surplus removed + all owned", || {
        let pods = live_pods(&server, "rs");
        pods.len() == 3 && pods.iter().all(|p| owned_by(&p.metadata, &rs.metadata.uid))
    })
    .await;

    // Scale down.
    let mut cur = server.get::<ReplicaSet>("rs", "frontend").unwrap();
    cur.spec.replicas = Some(1);
    server.update_obj(cur).await.unwrap();
    eventually(&server, "rs", "scaled to 1", || {
        live_pods(&server, "rs").len() == 1
            && server
                .get::<ReplicaSet>("rs", "frontend")
                .is_some_and(|r| r.status.replicas == 1)
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Garbage collector
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_background_foreground_orphan_uid_mismatch_and_cycles() {
    let server = FakeServer::new();
    make_ns(&server, "gc").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let gone = |name: &str| server.get::<ConfigMap>("gc", name).is_none();

    // Background.
    let owner = server
        .create_obj(cm_with_owner("gc", "bg-owner", &[]))
        .await;
    for i in 0..3 {
        server
            .create_obj(cm_with_owner(
                "gc",
                &format!("bg-dep-{i}"),
                &[("bg-owner", &owner.metadata.uid, false)],
            ))
            .await;
    }
    server
        .delete_obj::<ConfigMap>("gc", "bg-owner", Some("Background"))
        .await
        .unwrap();
    eventually(&server, "gc", "background dependents deleted", || {
        (0..3).all(|i| gone(&format!("bg-dep-{i}")))
    })
    .await;

    // Foreground: owner waits for blocking dependents.
    let owner = server
        .create_obj(cm_with_owner("gc", "fg-owner", &[]))
        .await;
    let dep = server
        .create_obj(cm_with_owner(
            "gc",
            "fg-dep",
            &[("fg-owner", &owner.metadata.uid, true)],
        ))
        .await;
    let _grand = server
        .create_obj(cm_with_owner(
            "gc",
            "fg-grand",
            &[("fg-dep", &dep.metadata.uid, true)],
        ))
        .await;
    server
        .delete_obj::<ConfigMap>("gc", "fg-owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "gc", "foreground chain deleted", || {
        gone("fg-owner") && gone("fg-dep") && gone("fg-grand")
    })
    .await;

    // Orphan: dependents survive with the owner reference stripped.
    let owner = server
        .create_obj(cm_with_owner("gc", "or-owner", &[]))
        .await;
    server
        .create_obj(cm_with_owner(
            "gc",
            "or-dep",
            &[("or-owner", &owner.metadata.uid, true)],
        ))
        .await;
    server
        .delete_obj::<ConfigMap>("gc", "or-owner", Some("Orphan"))
        .await
        .unwrap();
    eventually(&server, "gc", "orphaned", || {
        gone("or-owner")
            && server
                .get::<ConfigMap>("gc", "or-dep")
                .is_some_and(|c| c.metadata.owner_references.is_empty())
    })
    .await;

    // UID mismatch: a same-name owner with a different UID never adopts.
    let impostor = server
        .create_obj(cm_with_owner("gc", "named-owner", &[]))
        .await;
    server
        .create_obj(cm_with_owner(
            "gc",
            "stale-dep",
            &[("named-owner", "uid-does-not-exist", false)],
        ))
        .await;
    eventually(&server, "gc", "stale dependent collected", || {
        gone("stale-dep")
    })
    .await;
    let still = server.get::<ConfigMap>("gc", "named-owner").unwrap();
    assert_eq!(still.metadata.uid, impostor.metadata.uid);

    // Cycles: A <-> B under foreground deletion, and a self-reference.
    let a = server.create_obj(cm_with_owner("gc", "cyc-a", &[])).await;
    let b = server
        .create_obj(cm_with_owner(
            "gc",
            "cyc-b",
            &[("cyc-a", &a.metadata.uid, true)],
        ))
        .await;
    let mut a2 = server.get::<ConfigMap>("gc", "cyc-a").unwrap();
    a2.metadata.owner_references = cm_with_owner("gc", "x", &[("cyc-b", &b.metadata.uid, true)])
        .metadata
        .owner_references;
    server.update_obj(a2).await.unwrap();
    let s = server.create_obj(cm_with_owner("gc", "self", &[])).await;
    let mut s2 = s.clone();
    s2.metadata.owner_references = cm_with_owner("gc", "x", &[("self", &s.metadata.uid, true)])
        .metadata
        .owner_references;
    server.update_obj(s2).await.unwrap();
    // A live, undeleted cycle is left alone.
    let p = server.create_obj(cm_with_owner("gc", "live-p", &[])).await;
    let q = server
        .create_obj(cm_with_owner(
            "gc",
            "live-q",
            &[("live-p", &p.metadata.uid, true)],
        ))
        .await;
    let mut p2 = server.get::<ConfigMap>("gc", "live-p").unwrap();
    p2.metadata.owner_references = cm_with_owner("gc", "x", &[("live-q", &q.metadata.uid, true)])
        .metadata
        .owner_references;
    server.update_obj(p2).await.unwrap();

    let state = h.gc_state().unwrap().clone();
    eventually(&server, "gc", "cycle visible in graph", || {
        state.detect_cycles().len() >= 3
    })
    .await;
    server
        .delete_obj::<ConfigMap>("gc", "cyc-a", Some("Foreground"))
        .await
        .unwrap();
    server
        .delete_obj::<ConfigMap>("gc", "self", Some("Foreground"))
        .await
        .unwrap();
    eventually(
        &server,
        "gc",
        "cyclic foreground deletion terminates",
        || gone("cyc-a") && gone("cyc-b") && gone("self"),
    )
    .await;
    assert!(state.stats.cycles_detected.load(Ordering::Relaxed) >= 1);
    consistently("live cycle untouched", Duration::from_millis(300), || {
        !gone("live-p") && !gone("live-q")
    })
    .await;
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gc_cascades_deployment_to_replicasets_and_pods() {
    let server = FakeServer::new();
    make_ns(&server, "casc").await;
    let h = start(
        &server,
        base_config(&[
            ControllerName::Deployment,
            ControllerName::ReplicaSet,
            ControllerName::GarbageCollector,
        ]),
    )
    .await;
    server.create_obj(deployment("casc", "api", 3, "v1")).await;
    eventually(&server, "casc", "rolled out", || {
        deployment_done(&server, "casc", "api", 3, "v1")
    })
    .await;
    server
        .delete_obj::<Deployment>("casc", "api", Some("Background"))
        .await
        .unwrap();
    eventually(&server, "casc", "cascade", || {
        server.list::<ReplicaSet>(Some("casc")).is_empty()
            && server.list::<Pod>(Some("casc")).is_empty()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Namespace
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn namespace_deletion_removes_content_then_finalizes() {
    let server = FakeServer::new();
    make_ns(&server, "doomed").await;
    make_ns(&server, "keep").await;
    let mut third = Namespace {
        metadata: meta("", "third"),
        ..Namespace::default()
    };
    third.spec.finalizers = vec!["kubernetes".to_owned(), "example.com/other".to_owned()];
    server.create_obj(third).await;
    for ns in ["doomed", "keep", "third"] {
        server.create_obj(cm_with_owner(ns, "cfg", &[])).await;
        let mut p = Pod {
            metadata: meta(ns, "pod"),
            ..Pod::default()
        };
        p.spec = template("x", "v1").spec;
        server.create_obj(p).await;
    }
    let mut held = cm_with_owner("doomed", "held", &[]);
    held.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server.create_obj(held).await;
    let h = start(&server, base_config(&[ControllerName::Namespace])).await;

    server
        .delete_obj::<Namespace>("", "doomed", None)
        .await
        .unwrap();
    server
        .delete_obj::<Namespace>("", "third", None)
        .await
        .unwrap();
    eventually(&server, "doomed", "content removed, finalizer blocks", || {
        let Some(ns) = server.get::<Namespace>("", "doomed") else {
            return false;
        };
        let cond = |t: &str| ns.status.conditions.iter().find(|c| c.type_ == t).cloned();
        server.list::<Pod>(Some("doomed")).is_empty()
            && server.get::<ConfigMap>("doomed", "cfg").is_none()
            && cond("NamespaceContentRemaining").is_some_and(|c| c.status == "True" && c.message == "Some resources are remaining: configmaps. has 1 resource instances")
            && cond("NamespaceFinalizersRemaining").is_some_and(|c| {
                c.status == "True" && c.message == "Some content in the namespace has finalizers remaining: example.com/hold in 1 resource instances"
            })
            && cond("NamespaceDeletionDiscoveryFailure").is_some_and(|c| c.status == "False")
            && cond("NamespaceDeletionContentFailure").is_some_and(|c| c.status == "False")
            && ns.status.phase == "Terminating"
            && ns.spec.finalizers == ["kubernetes"]
    })
    .await;
    // Release the content finalizer → namespace finalized and removed.
    let mut held = server.get::<ConfigMap>("doomed", "held").unwrap();
    held.metadata.finalizers.clear();
    server.update_obj(held).await.unwrap();
    eventually(&server, "doomed", "doomed namespace removed", || {
        server.get::<Namespace>("", "doomed").is_none()
    })
    .await;
    // Third-party spec finalizer is preserved; only `kubernetes` is removed.
    eventually(&server, "doomed", "third finalized by us only", || {
        server.get::<Namespace>("", "third").is_some_and(|n| {
            n.spec.finalizers == ["example.com/other"]
                && server.list::<Pod>(Some("third")).is_empty()
        })
    })
    .await;
    // Active namespaces are never touched.
    assert!(server.get::<ConfigMap>("keep", "cfg").is_some());
    assert!(server.get::<Pod>("keep", "pod").is_some());
    let keep = server.get::<Namespace>("", "keep").unwrap();
    assert!(keep.status.conditions.is_empty() && keep.status.phase == "Active");
    stop(h).await;
}

// ---------------------------------------------------------------------------
// EndpointSlice
// ---------------------------------------------------------------------------

fn slices_for(server: &FakeServer, ns: &str, svc: &str) -> Vec<EndpointSlice> {
    server
        .list::<EndpointSlice>(Some(ns))
        .into_iter()
        .filter(|s| s.metadata.label("kubernetes.io/service-name") == Some(svc))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn endpointslices_track_pods_and_split() {
    let server = FakeServer::new();
    make_ns(&server, "eps").await;
    let mut cfg = base_config(&[
        ControllerName::EndpointSlice,
        ControllerName::GarbageCollector,
    ]);
    cfg.max_endpoints_per_slice = 2;
    let h = start(&server, cfg).await;
    for i in 0..4 {
        let mut p = Pod {
            metadata: meta("eps", &format!("web-{i}")),
            ..Pod::default()
        };
        p.metadata.labels = Some(labels(&[("app", "web")]));
        p.spec = template("web", "v1").spec;
        server.create_obj(p).await;
    }
    // A pod not matching the selector is ignored.
    let mut other = Pod {
        metadata: meta("eps", "other"),
        ..Pod::default()
    };
    other.metadata.labels = Some(labels(&[("app", "db")]));
    server.create_obj(other).await;
    set_pod_ready(&server, "eps", "web-3", false).await;

    let mut svc = Service {
        metadata: meta("eps", "web"),
        ..Service::default()
    };
    svc.spec.selector = Some(labels(&[("app", "web")]));
    // Allocated by the apiserver in a real cluster.
    svc.spec.cluster_ip = "10.96.0.10".to_owned();
    svc.spec.cluster_ips = vec!["10.96.0.10".to_owned()];
    svc.spec.ip_families = vec!["IPv4".to_owned()];
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from("http"),
        ..ServicePort::default()
    }];
    server.create_obj(svc).await;

    let summary = |server: &FakeServer| -> (usize, usize, usize, bool) {
        let slices = slices_for(server, "eps", "web");
        let eps: Vec<_> = slices
            .iter()
            .flat_map(|s| s.endpoints.clone().unwrap_or_default())
            .collect();
        let ready = eps
            .iter()
            .filter(|e| e.conditions.ready == Some(true))
            .count();
        let ports_ok = slices.iter().all(|s| {
            s.address_type == "IPv4"
                && s.metadata.label("endpointslice.kubernetes.io/managed-by")
                    == Some("endpointslice-controller.k8s.io")
                && s.ports.as_ref().is_some_and(|p| {
                    p.len() == 1
                        && p[0].port == Some(8080)
                        && p[0].name.as_deref() == Some("http")
                        && p[0].protocol.as_deref() == Some("TCP")
                })
                && s.endpoints.as_ref().is_some_and(|e| e.len() <= 2)
        });
        (slices.len(), eps.len(), ready, ports_ok)
    };
    eventually(&server, "eps", "4 endpoints over 2 slices, 3 ready", || {
        summary(&server) == (2, 4, 3, true)
    })
    .await;
    let not_ready = slices_for(&server, "eps", "web")
        .into_iter()
        .flat_map(|s| s.endpoints.unwrap_or_default())
        .find(|e| e.conditions.ready == Some(false))
        .unwrap();
    assert_eq!(not_ready.conditions.serving, Some(false));
    assert_eq!(not_ready.conditions.terminating, Some(false));
    assert_eq!(
        not_ready.target_ref.as_ref().map(|r| r.name.as_str()),
        Some("web-3")
    );

    // publishNotReadyAddresses: every endpoint reports ready.
    let mut svc = server.get::<Service>("eps", "web").unwrap();
    svc.spec.publish_not_ready_addresses = true;
    server.update_obj(svc).await.unwrap();
    eventually(&server, "eps", "all ready", || {
        summary(&server) == (2, 4, 4, true)
    })
    .await;

    // Pod removal shrinks the set.
    server
        .delete_obj::<Pod>("eps", "web-0", None)
        .await
        .unwrap();
    server
        .delete_obj::<Pod>("eps", "web-1", None)
        .await
        .unwrap();
    eventually(&server, "eps", "2 endpoints left", || {
        summary(&server).1 == 2
    })
    .await;

    // Service deletion cleans up its slices.
    server
        .delete_obj::<Service>("eps", "web", None)
        .await
        .unwrap();
    eventually(&server, "eps", "slices removed", || {
        slices_for(&server, "eps", "web").is_empty()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// ServiceAccount + root CA publisher + per-controller shutdown
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn serviceaccount_and_root_ca_created_and_healed() {
    let server = FakeServer::new();
    make_ns(&server, "pre").await;
    let mut h = start(
        &server,
        base_config(&[
            ControllerName::ServiceAccount,
            ControllerName::RootCaPublisher,
        ]),
    )
    .await;
    make_ns(&server, "post").await;
    let cm_ok = |ns: &str| {
        server
            .get::<ConfigMap>(ns, ROOT_CA_CONFIGMAP)
            .is_some_and(|c| {
                c.data
                    .as_ref()
                    .and_then(|d| d.get(ROOT_CA_KEY))
                    .map(String::as_str)
                    == Some(PEM)
                    && c.metadata.annotation("kubernetes.io/description").is_some()
            })
    };
    eventually(&server, "pre", "SA + CA in both namespaces", || {
        ["pre", "post"]
            .iter()
            .all(|ns| server.get::<ServiceAccount>(ns, "default").is_some() && cm_ok(ns))
    })
    .await;

    // Deleted SA is recreated.
    let old_uid = server
        .get::<ServiceAccount>("post", "default")
        .unwrap()
        .metadata
        .uid;
    server
        .delete_obj::<ServiceAccount>("post", "default", None)
        .await
        .unwrap();
    eventually(&server, "pre", "SA recreated", || {
        server
            .get::<ServiceAccount>("post", "default")
            .is_some_and(|s| s.metadata.uid != old_uid)
    })
    .await;

    // Tampered and deleted CA ConfigMaps are healed.
    let mut cm = server.get::<ConfigMap>("pre", ROOT_CA_CONFIGMAP).unwrap();
    cm.data = Some(labels(&[(ROOT_CA_KEY, "tampered"), ("extra", "x")]));
    server.update_obj(cm).await.unwrap();
    eventually(&server, "pre", "tamper healed", || {
        cm_ok("pre")
            && server
                .get::<ConfigMap>("pre", ROOT_CA_CONFIGMAP)
                .is_some_and(|c| c.data.as_ref().is_some_and(|d| d.len() == 1))
    })
    .await;
    server
        .delete_obj::<ConfigMap>("post", ROOT_CA_CONFIGMAP, None)
        .await
        .unwrap();
    eventually(&server, "pre", "deleted CA recreated", || cm_ok("post")).await;

    // Stopping one controller leaves the others running.
    let r = h.stop_controller(ControllerName::ServiceAccount).await;
    assert!(r.is_some_and(|r| r.is_ok()));
    make_ns(&server, "late").await;
    eventually(&server, "pre", "CA still published", || cm_ok("late")).await;
    consistently("SA controller stopped", Duration::from_millis(300), || {
        server.get::<ServiceAccount>("late", "default").is_none()
    })
    .await;
    assert!(
        h.stats(ControllerName::RootCaPublisher)
            .is_some_and(|s| s.reconciles > 0)
    );
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Manager modes: dry-run and fenced leader election
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dry_run_records_writes_without_mutating() {
    let server = FakeServer::new();
    make_ns(&server, "dry").await;
    let mut cfg = base_config(&ControllerName::ALL);
    cfg.dry_run = true;
    let h = start(&server, cfg).await;
    server.create_obj(deployment("dry", "web", 2, "v1")).await;
    let before = server.writes.load(Ordering::SeqCst);
    eventually(
        &server,
        "dry",
        "dry-run recorded RS create + SA + CA",
        || h.dry_run_writes().is_some_and(|w| w.len() >= 3),
    )
    .await;
    assert_eq!(
        server.writes.load(Ordering::SeqCst),
        before,
        "dry-run reached the API server"
    );
    assert!(server.list::<ReplicaSet>(Some("dry")).is_empty());
    assert!(server.get::<ServiceAccount>("dry", "default").is_none());
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leader_election_gates_and_fences_writes() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    make_ns(&server, "le").await;
    server.set_fencing_lease("kube-system", "kcm");
    let mut cfg = base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]);
    cfg.leader_election = Some(
        LeaderElectionConfig::new("kube-system", "kcm", "me").with_timings(
            Duration::from_secs(3),
            Duration::from_secs(2),
            Duration::from_millis(200),
        ),
    );
    let h = ControllerManager::new(server.clone(), cfg)
        .with_fencing(server.clone())
        .start()
        .unwrap();
    h.wait_for_cache_sync().await.unwrap();
    eventually(&server, "le", "leading", || h.is_leading()).await;
    server.create_obj(deployment("le", "one", 2, "v1")).await;
    eventually(&server, "le", "reconciled while leading", || {
        deployment_done(&server, "le", "one", 2, "v1")
    })
    .await;
    assert_eq!(h.observed_leader().as_deref(), Some("me"));

    // Another holder takes over the Lease.
    let mut lease = server
        .get::<rk_api_coordination::Lease>("kube-system", "kcm")
        .unwrap();
    lease.spec.holder_identity = Some("intruder".to_owned());
    lease.spec.lease_transitions = Some(lease.spec.lease_transitions.unwrap_or(0) + 1);
    lease.spec.lease_duration_seconds = Some(3600);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    lease.spec.renew_time = Some(rk_api_meta::MicroTime::from_unix(
        i64::try_from(now.as_secs()).unwrap(),
        i64::from(now.subsec_micros()) * 1000,
    ));
    server.update_obj(lease).await.unwrap();
    eventually(&server, "le", "stepped down", || !h.is_leading()).await;
    server.create_obj(deployment("le", "two", 2, "v1")).await;
    consistently(
        "no writes after losing the lease",
        Duration::from_millis(800),
        || {
            server
                .list::<ReplicaSet>(Some("le"))
                .iter()
                .all(|r| !r.metadata.name.starts_with("two-"))
        },
    )
    .await;
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deployment_and_replicaset_emit_scaling_and_pod_events() {
    let server = FakeServer::new();
    make_ns(&server, "ev").await;
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;
    server.create_obj(deployment("ev", "web", 2, "v1")).await;
    eventually(&server, "ev", "initial rollout complete", || {
        deployment_done(&server, "ev", "web", 2, "v1")
    })
    .await;

    let mut d = server.get::<Deployment>("ev", "web").unwrap();
    d.spec.replicas = Some(0);
    server.update_obj(d).await.unwrap();
    eventually(&server, "ev", "scaled to zero", || {
        server.list::<Pod>(Some("ev")).is_empty()
    })
    .await;

    eventually(&server, "ev", "events recorded", || {
        let evs = server.list::<rk_api_core::Event>(Some("ev"));
        let has_scale_up = evs.iter().any(|e| {
            e.involved_object.kind == "Deployment"
                && e.involved_object.name == "web"
                && e.reason == "ScalingReplicaSet"
                && e.message.contains("Scaled up replica set")
        });
        let has_scale_down = evs.iter().any(|e| {
            e.involved_object.kind == "Deployment"
                && e.involved_object.name == "web"
                && e.reason == "ScalingReplicaSet"
                && e.message.contains("Scaled down replica set")
        });
        let has_create = evs
            .iter()
            .any(|e| e.involved_object.kind == "ReplicaSet" && e.reason == "SuccessfulCreate");
        let has_delete = evs
            .iter()
            .any(|e| e.involved_object.kind == "ReplicaSet" && e.reason == "SuccessfulDelete");
        has_scale_up && has_scale_down && has_create && has_delete
    })
    .await;
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replicaset_scale_down_does_not_stall_on_hanging_event_writes() {
    let server = FakeServer::new();
    make_ns(&server, "ev-hang").await;
    let h = start(&server, base_config(&[ControllerName::ReplicaSet])).await;

    let mut rs = ReplicaSet {
        metadata: meta("ev-hang", "web-rs"),
        ..ReplicaSet::default()
    };
    rs.spec.replicas = Some(3);
    rs.spec.selector = selector("web-hang");
    rs.spec.template = template("web-hang", "v1");
    server.create_obj(rs).await;
    eventually(&server, "ev-hang", "3 ready pods", || {
        live_pods(&server, "ev-hang").len() == 3
            && server
                .get::<ReplicaSet>("ev-hang", "web-rs")
                .is_some_and(|r| r.status.ready_replicas == 3)
    })
    .await;

    // Make every subsequent `POST /api/v1/.../events` stay pending forever.
    server.hang_creates("", "events");

    // Scale ReplicaSet down from 3 to 0; ALL 3 Pods must be deleted promptly
    // without stalling behind the hung Event write.
    let mut cur = server.get::<ReplicaSet>("ev-hang", "web-rs").unwrap();
    cur.spec.replicas = Some(0);
    server.update_obj(cur).await.unwrap();

    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let pods_empty = live_pods(&server, "ev-hang").is_empty();
            let rs_zero = server
                .get::<ReplicaSet>("ev-hang", "web-rs")
                .is_some_and(|r| r.status.replicas == 0);
            if pods_empty && rs_zero {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("ReplicaSet scale-down from 3 to 0 stalled on hanging Event POST");

    eventually(
        &server,
        "ev-hang",
        "background event recorder hit hung sink",
        || server.hung_creates.load(Ordering::SeqCst) >= 1,
    )
    .await;

    // Manager shutdown must cancel the in-flight hung Event POST cleanly.
    let report = tokio::time::timeout(Duration::from_secs(5), h.shutdown())
        .await
        .expect("ControllerManager::shutdown stalled on hanging Event POST");
    assert!(report.is_clean(), "unclean shutdown: {report:?}");
}
