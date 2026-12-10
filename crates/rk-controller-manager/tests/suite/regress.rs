//! Regression tests for the Astra 6.2 R1 review findings (P1-1..P1-9 merge
//! blockers, P2-1..P2-12 correctness). Each test names the finding it pins;
//! pure-logic findings (P2-2, P2-3, P2-4, P2-6, P2-7, P2-9, P2-10) are also
//! covered by unit tests next to the code.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rk_api_apps::{Deployment, DeploymentStrategy, ReplicaSet};
use rk_api_coordination::Lease;
use rk_api_core::{ConfigMap, Namespace, Node, Pod, Service, ServiceAccount, ServicePort};
use rk_api_discovery::EndpointSlice;
use rk_api_meta::{IntOrString, MicroTime, OwnerReference};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, GroupVersionResource,
    NamespaceScope, ObjectRef, RequestContext, ResourceObject, RkClient,
};
use rk_controller_manager::rootca::{ROOT_CA_CONFIGMAP, ROOT_CA_KEY};
use rk_controller_manager::{
    ControllerManager, ControllerManagerConfig, ControllerName, Kube, ManagerHandle, ResourceInfo,
    default_holder_identity,
};
use rk_controller_runtime::{
    ControllerErrorKind, FencedWriteClient, FencingToken, LeaderElectionConfig,
};

use super::fake::{FakeServer, job};
use super::{
    PEM, base_config, cm_with_owner, consistently, deployment, deployment_done, eventually,
    image_of, labels, live_pods, make_ns, meta, rs_of, selector, slices_for, start, stop, template,
};

fn owner_ref(api_version: &str, kind: &str, name: &str, uid: &str, block: bool) -> OwnerReference {
    OwnerReference {
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        name: name.to_owned(),
        uid: uid.to_owned(),
        controller: None,
        block_owner_deletion: Some(block),
    }
}

fn condition_true(conds: &[(String, String, String)], type_: &str) -> Option<String> {
    conds
        .iter()
        .find(|(t, s, _)| t == type_ && s == "True")
        .map(|(_, _, r)| r.clone())
}

fn rs_conditions(rs: &ReplicaSet) -> Vec<(String, String, String)> {
    rs.status
        .conditions
        .iter()
        .map(|c| (c.type_.clone(), c.status.clone(), c.reason.clone()))
        .collect()
}

fn le_config(controllers: &[ControllerName], identity: &str) -> ControllerManagerConfig {
    let mut cfg = base_config(controllers);
    cfg.leader_election = Some(
        LeaderElectionConfig::new("kube-system", "kcm", identity).with_timings(
            Duration::from_secs(3),
            Duration::from_secs(2),
            Duration::from_millis(200),
        ),
    );
    cfg
}

async fn start_fenced(server: &FakeServer, cfg: ControllerManagerConfig) -> ManagerHandle {
    let h = ControllerManager::new_fenced(server.clone(), cfg)
        .start()
        .unwrap();
    h.wait_for_cache_sync().await.unwrap();
    h
}

fn add_finalizer<T>(server: &FakeServer, ns: &str, name: &str)
where
    T: rk_controller_manager::ApiKind,
    Kube<T>: super::fake::Obj,
{
    let mut o = server.get::<T>(ns, name).unwrap();
    o.meta_mut().finalizers.push("example.com/hold".to_owned());
    server.update_now(o);
}

fn clear_finalizers<T>(server: &FakeServer, ns: &str, name: &str)
where
    T: rk_controller_manager::ApiKind,
    Kube<T>: super::fake::Obj,
{
    let mut o = server.get::<T>(ns, name).unwrap();
    o.meta_mut().finalizers.clear();
    server.update_now(o);
}

async fn raw_delete(server: &FakeServer, gvr: GroupVersionResource, ns: &str, name: &str) {
    server
        .delete(
            &RequestContext::default(),
            &ObjectRef::new(gvr, NamespaceScope::namespaced(ns.to_owned()), name),
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
}

fn web_service(ns: &str) -> Service {
    let mut svc = Service {
        metadata: meta(ns, "web"),
        ..Service::default()
    };
    svc.spec.selector = Some(labels(&[("app", "web")]));
    svc.spec.cluster_ip = "10.96.0.10".to_owned();
    svc.spec.cluster_ips = vec!["10.96.0.10".to_owned()];
    svc.spec.ip_families = vec!["IPv4".to_owned()];
    svc.spec.ports = vec![ServicePort {
        name: "http".to_owned(),
        port: 80,
        target_port: IntOrString::from("http"),
        ..ServicePort::default()
    }];
    svc
}

fn web_pod(ns: &str, name: &str) -> Pod {
    let mut p = Pod {
        metadata: meta(ns, name),
        ..Pod::default()
    };
    p.metadata.labels = Some(labels(&[("app", "web")]));
    p.spec = template("web", "v1").spec;
    p
}

// ---------------------------------------------------------------------------
// Namespace (P1-1, P1-2)
// ---------------------------------------------------------------------------

/// P1-1: a failed content LIST is never mistaken for "no content"; the
/// namespace keeps its `kubernetes` finalizer and reports `ContentFailure`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_1_namespace_list_failure_fails_closed() {
    let server = FakeServer::new();
    make_ns(&server, "lf").await;
    server.create_obj(cm_with_owner("lf", "cfg", &[])).await;
    server.fail_list("", "configmaps", Some("lf"));
    let h = start(&server, base_config(&[ControllerName::Namespace])).await;
    server
        .delete_obj::<Namespace>("", "lf", None)
        .await
        .unwrap();
    eventually(&server, "lf", "content failure recorded", || {
        server.get::<Namespace>("", "lf").is_some_and(|n| {
            n.status
                .conditions
                .iter()
                .any(|c| c.type_ == "NamespaceDeletionContentFailure" && c.status == "True")
        })
    })
    .await;
    consistently(
        "namespace not finalized while LIST fails",
        Duration::from_millis(500),
        || {
            server
                .get::<Namespace>("", "lf")
                .is_some_and(|n| n.spec.finalizers == ["kubernetes"])
                && server.get::<ConfigMap>("lf", "cfg").is_some()
        },
    )
    .await;
    server.clear_list_faults();
    eventually(&server, "lf", "namespace removed after recovery", || {
        server.get::<Namespace>("", "lf").is_none()
    })
    .await;
    stop(h).await;
}

/// P1-2: Pods are deleted first and must be GONE before any other content
/// (ConfigMaps, Services, ...) is touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_2_pods_are_gone_before_other_content_is_deleted() {
    let server = FakeServer::new();
    make_ns(&server, "pf").await;
    let mut pod = web_pod("pf", "held");
    pod.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server.create_obj(pod).await;
    server.create_obj(cm_with_owner("pf", "cfg", &[])).await;
    server.create_obj(web_service("pf")).await;
    let h = start(&server, base_config(&[ControllerName::Namespace])).await;
    server
        .delete_obj::<Namespace>("", "pf", None)
        .await
        .unwrap();
    eventually(&server, "pf", "pod terminating", || {
        server
            .get::<Pod>("pf", "held")
            .is_some_and(|p| p.metadata.deletion_timestamp.is_some())
    })
    .await;
    consistently(
        "non-pod content untouched while a pod remains",
        Duration::from_millis(500),
        || {
            server
                .get::<ConfigMap>("pf", "cfg")
                .is_some_and(|c| c.metadata.deletion_timestamp.is_none())
                && server
                    .get::<Service>("pf", "web")
                    .is_some_and(|s| s.metadata.deletion_timestamp.is_none())
        },
    )
    .await;
    clear_finalizers::<Pod>(&server, "pf", "held");
    eventually(&server, "pf", "namespace removed", || {
        server.get::<Namespace>("", "pf").is_none()
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Garbage collector (P1-3, P1-4, P1-5, P2-1)
// ---------------------------------------------------------------------------

/// P1-3: the collector monitors every registry kind (here `batch/v1` Job,
/// which has no typed informer) and kinds registered at runtime (a CRD).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_3_gc_watches_all_registry_kinds_including_runtime_ones() {
    let server = FakeServer::new();
    server.serve_generic("example.com", "widgets", true);
    make_ns(&server, "jobs").await;
    let cfg = base_config(&[ControllerName::GarbageCollector]);
    let registry = cfg.registry.clone();
    let h = start(&server, cfg).await;
    let jobs = GroupVersionResource::new("batch", "v1", "jobs");

    // (a) A Job with a finalizer blocks its ConfigMap owner's foreground
    // deletion.
    let owner = server.create_obj(cm_with_owner("jobs", "owner", &[])).await;
    let mut blocker = job("jobs", "blocker");
    blocker.0.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "owner",
        &owner.metadata.uid,
        true,
    )];
    blocker.0.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server.create_generic("batch", "v1", "jobs", blocker).await;
    server
        .delete_obj::<ConfigMap>("jobs", "owner", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "jobs", "blocking Job deleted by the GC", || {
        server
            .get_meta("batch", "jobs", "jobs", "blocker")
            .is_some_and(|m| m.deletion_timestamp.is_some())
    })
    .await;
    consistently(
        "owner waits for its Job dependent",
        Duration::from_millis(400),
        || server.get::<ConfigMap>("jobs", "owner").is_some(),
    )
    .await;
    let mut m = server.get_meta("batch", "jobs", "jobs", "blocker").unwrap();
    m.finalizers.clear();
    server.update_meta("batch", "v1", "jobs", m).unwrap();
    eventually(
        &server,
        "jobs",
        "owner released after the Job is gone",
        || {
            server.get::<ConfigMap>("jobs", "owner").is_none()
                && server
                    .get_meta("batch", "jobs", "jobs", "blocker")
                    .is_none()
        },
    )
    .await;

    // (b) Deleting a Job owner cascades to its ConfigMap dependents.
    let parent = server
        .create_generic("batch", "v1", "jobs", job("jobs", "parent"))
        .await;
    let mut child = cm_with_owner("jobs", "child", &[]);
    child.metadata.owner_references =
        vec![owner_ref("batch/v1", "Job", "parent", &parent.uid, false)];
    server.create_obj(child).await;
    consistently(
        "child kept while its Job lives",
        Duration::from_millis(300),
        || server.get::<ConfigMap>("jobs", "child").is_some(),
    )
    .await;
    raw_delete(&server, jobs, "jobs", "parent").await;
    eventually(&server, "jobs", "Job cascade", || {
        server.get::<ConfigMap>("jobs", "child").is_none()
    })
    .await;

    // (c) A kind registered after start gets a monitor.
    registry.register(ResourceInfo::new(
        "example.com",
        "v1",
        "widgets",
        "Widget",
        true,
    ));
    let mut w = job("jobs", "w");
    w.0.type_meta.api_version = "example.com/v1".to_owned();
    w.0.type_meta.kind = "Widget".to_owned();
    let w = server
        .create_generic("example.com", "v1", "widgets", w)
        .await;
    let mut wchild = cm_with_owner("jobs", "widget-child", &[]);
    wchild.metadata.owner_references =
        vec![owner_ref("example.com/v1", "Widget", "w", &w.uid, false)];
    server.create_obj(wchild).await;
    consistently("widget child kept", Duration::from_millis(300), || {
        server.get::<ConfigMap>("jobs", "widget-child").is_some()
    })
    .await;
    raw_delete(
        &server,
        GroupVersionResource::new("example.com", "v1", "widgets"),
        "jobs",
        "w",
    )
    .await;
    eventually(&server, "jobs", "CRD owner cascade", || {
        server.get::<ConfigMap>("jobs", "widget-child").is_none()
    })
    .await;
    stop(h).await;
}

/// P1-4: GC DELETEs carry `uid` + `resourceVersion` preconditions and owner
/// reference PATCHes carry `resourceVersion`; on `409` the item is re-read
/// and re-classified instead of clobbering a concurrent writer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_4_gc_writes_are_preconditioned_and_reclassified_on_conflict() {
    let server = FakeServer::new();
    make_ns(&server, "pre").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let new_owner = server
        .create_obj(cm_with_owner("pre", "new-owner", &[]))
        .await;
    let third = server.create_obj(cm_with_owner("pre", "third", &[])).await;

    // (a) The dependent is adopted between the GC's read and its DELETE.
    let adopt = owner_ref(
        "v1",
        "ConfigMap",
        "new-owner",
        &new_owner.metadata.uid,
        false,
    );
    let adopt2 = adopt.clone();
    server.on_write("", "configmaps", "adoptee", move |s| {
        let mut cm = s.get::<ConfigMap>("pre", "adoptee").unwrap();
        cm.metadata.owner_references.push(adopt2);
        s.update_now(cm);
    });
    server
        .create_obj(cm_with_owner(
            "pre",
            "adoptee",
            &[("gone-owner", "uid-missing", false)],
        ))
        .await;
    eventually(&server, "pre", "adoptee kept, dangling ref removed", || {
        server
            .get::<ConfigMap>("pre", "adoptee")
            .is_some_and(|c| c.metadata.owner_references == [adopt.clone()])
    })
    .await;

    // (b) Another owner reference is added between the GC's read and its
    // owner-reference PATCH; it must survive.
    let solid = server.create_obj(cm_with_owner("pre", "solid", &[])).await;
    let extra = owner_ref("v1", "ConfigMap", "third", &third.metadata.uid, false);
    let extra2 = extra.clone();
    server.on_write("", "configmaps", "patched", move |s| {
        let mut cm = s.get::<ConfigMap>("pre", "patched").unwrap();
        cm.metadata.owner_references.push(extra2);
        s.update_now(cm);
    });
    server
        .create_obj(cm_with_owner(
            "pre",
            "patched",
            &[
                ("solid", &solid.metadata.uid, false),
                ("dangling", "uid-nope", false),
            ],
        ))
        .await;
    eventually(&server, "pre", "concurrent owner ref preserved", || {
        server.get::<ConfigMap>("pre", "patched").is_some_and(|c| {
            let uids: Vec<&str> = c
                .metadata
                .owner_references
                .iter()
                .map(|r| r.uid.as_str())
                .collect();
            uids == [solid.metadata.uid.as_str(), extra.uid.as_str()]
        })
    })
    .await;
    stop(h).await;
}

/// P1-5: an acyclic chain `A <- B <- C` under foreground deletion is not a
/// cycle; `C`'s blocking reference to `B` is never cleared, so `A` and `B`
/// wait for `C` (held by a third-party finalizer).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_5_acyclic_chain_is_never_unblocked() {
    let server = FakeServer::new();
    make_ns(&server, "chain").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    let a = server.create_obj(cm_with_owner("chain", "a", &[])).await;
    let b = server
        .create_obj(cm_with_owner("chain", "b", &[("a", &a.metadata.uid, true)]))
        .await;
    let mut c = cm_with_owner("chain", "c", &[("b", &b.metadata.uid, true)]);
    c.metadata.finalizers = vec!["example.com/hold".to_owned()];
    server.create_obj(c).await;
    server
        .delete_obj::<ConfigMap>("chain", "a", Some("Foreground"))
        .await
        .unwrap();
    eventually(&server, "chain", "C deleted (held by finalizer)", || {
        server
            .get::<ConfigMap>("chain", "c")
            .is_some_and(|c| c.metadata.deletion_timestamp.is_some())
    })
    .await;
    consistently(
        "A and B wait; C still blocks B",
        Duration::from_millis(500),
        || {
            server.get::<ConfigMap>("chain", "a").is_some()
                && server.get::<ConfigMap>("chain", "b").is_some()
                && server.get::<ConfigMap>("chain", "c").is_some_and(|c| {
                    c.metadata
                        .owner_references
                        .iter()
                        .all(|r| r.block_owner_deletion == Some(true))
                })
        },
    )
    .await;
    clear_finalizers::<ConfigMap>(&server, "chain", "c");
    eventually(&server, "chain", "whole chain collected", || {
        ["a", "b", "c"]
            .iter()
            .all(|n| server.get::<ConfigMap>("chain", n).is_none())
    })
    .await;
    stop(h).await;
}

/// P2-1: owner references never cross namespaces, and a cluster-scoped
/// dependent of a namespaced owner is uncollectable (no empty-namespace GET).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_1_gc_scope_rules() {
    let server = FakeServer::new();
    make_ns(&server, "sa").await;
    make_ns(&server, "sb").await;
    let h = start(&server, base_config(&[ControllerName::GarbageCollector])).await;
    // A dependent in `sb` naming an owner that only exists in `sa`.
    let owner = server.create_obj(cm_with_owner("sa", "own", &[])).await;
    server
        .create_obj(cm_with_owner(
            "sb",
            "dep",
            &[("own", &owner.metadata.uid, true)],
        ))
        .await;
    eventually(
        &server,
        "sb",
        "cross-namespace reference is dangling",
        || server.get::<ConfigMap>("sb", "dep").is_none(),
    )
    .await;
    assert!(server.get::<ConfigMap>("sa", "own").is_some());

    // Cluster-scoped dependent with a namespaced owner.
    let cm = server
        .create_obj(cm_with_owner("sa", "ns-owner", &[]))
        .await;
    let mut node = Node {
        metadata: meta("", "n1"),
        ..Node::default()
    };
    node.metadata.owner_references = vec![owner_ref(
        "v1",
        "ConfigMap",
        "ns-owner",
        &cm.metadata.uid,
        false,
    )];
    server.create_obj(node).await;
    server
        .delete_obj::<ConfigMap>("sa", "ns-owner", Some("Background"))
        .await
        .unwrap();
    consistently(
        "cluster-scoped dependent of a namespaced owner is never collected",
        Duration::from_millis(600),
        || server.get::<Node>("", "n1").is_some(),
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Deployment / ReplicaSet (P1-6, P1-7, P2-5, P2-8)
// ---------------------------------------------------------------------------

/// P1-6: Recreate waits for every Pod controlled (by controllerRef UID) by
/// an old ReplicaSet — including a terminating Pod whose labels no longer
/// match the selector.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_6_recreate_waits_for_old_pods_by_controller_ref() {
    let server = FakeServer::new();
    make_ns(&server, "rec").await;
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;
    let mut d = deployment("rec", "rc", 2, "v1");
    d.spec.strategy = DeploymentStrategy {
        type_: "Recreate".to_owned(),
        rolling_update: None,
    };
    server.create_obj(d).await;
    eventually(&server, "rec", "v1 rolled out", || {
        deployment_done(&server, "rec", "rc", 2, "v1")
    })
    .await;
    // Make one old pod linger: terminating, held by a finalizer, labels gone.
    let lingering = live_pods(&server, "rec")[0].metadata.name.clone();
    add_finalizer::<Pod>(&server, "rec", &lingering);
    server
        .delete_obj::<Pod>("rec", &lingering, None)
        .await
        .unwrap();
    let mut p = server.get::<Pod>("rec", &lingering).unwrap();
    p.metadata.labels = None;
    server.update_obj(p).await.unwrap();
    eventually(&server, "rec", "replacement created", || {
        deployment_done(&server, "rec", "rc", 2, "v1")
    })
    .await;

    // Retry on 409: controllers may write status between our read and write.
    loop {
        let mut d = server.get::<Deployment>("rec", "rc").unwrap();
        d.spec.template = template("rc", "v2");
        match server.update_obj(d).await {
            Ok(_) => break,
            Err(e) if e.is_conflict() => {}
            Err(e) => panic!("{e}"),
        }
    }
    let v2_pods = |server: &FakeServer| {
        server
            .list::<Pod>(Some("rec"))
            .iter()
            .filter(|p| {
                p.spec
                    .containers
                    .as_ref()
                    .is_some_and(|c| c[0].image == "v2")
            })
            .count()
    };
    eventually(&server, "rec", "old RS scaled down", || {
        let d = server.get::<Deployment>("rec", "rc").unwrap();
        rs_of(&server, &d)
            .iter()
            .filter(|rs| image_of(&rs.spec.template) == "v1")
            .all(|rs| rs.spec.replicas == Some(0) && rs.status.replicas == 0)
    })
    .await;
    consistently(
        "no new pods while an old controlled pod terminates",
        Duration::from_millis(800),
        || v2_pods(&server) == 0 && server.get::<Pod>("rec", &lingering).is_some(),
    )
    .await;
    clear_finalizers::<Pod>(&server, "rec", &lingering);
    eventually(&server, "rec", "v2 rolled out", || {
        deployment_done(&server, "rec", "rc", 2, "v2")
    })
    .await;
    stop(h).await;
}

/// P1-7: a plain `403` (quota / RBAC / webhook) is a failure, not a terminal
/// skip: ReplicaSet → `ReplicaFailure`/`FailedCreate` (surfaced on the
/// Deployment); ServiceAccount and root-CA controllers retry.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_7_plain_forbidden_records_replica_failure_and_retries() {
    let server = FakeServer::new();
    make_ns(&server, "quota").await;
    server.forbid_create("", "pods", true);
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;
    server.create_obj(deployment("quota", "q", 2, "v1")).await;
    eventually(
        &server,
        "quota",
        "ReplicaFailure on RS and Deployment",
        || {
            let Some(d) = server.get::<Deployment>("quota", "q") else {
                return false;
            };
            let rs_failed = rs_of(&server, &d).iter().any(|rs| {
                condition_true(&rs_conditions(rs), "ReplicaFailure").as_deref()
                    == Some("FailedCreate")
            });
            rs_failed
                && d.status
                    .conditions
                    .iter()
                    .any(|c| c.type_ == "ReplicaFailure" && c.status == "True")
        },
    )
    .await;
    assert!(server.list::<Pod>(Some("quota")).is_empty());
    server.forbid_create("", "pods", false);
    eventually(&server, "quota", "recovers once quota allows", || {
        let Some(d) = server.get::<Deployment>("quota", "q") else {
            return false;
        };
        deployment_done(&server, "quota", "q", 2, "v1")
            && rs_of(&server, &d)
                .iter()
                .all(|rs| condition_true(&rs_conditions(rs), "ReplicaFailure").is_none())
    })
    .await;
    stop(h).await;

    // ServiceAccount + root CA: a quota 403 is retried, never swallowed.
    let server = FakeServer::new();
    server.forbid_create("", "serviceaccounts", true);
    server.forbid_create("", "configmaps", true);
    let h = start(
        &server,
        base_config(&[
            ControllerName::ServiceAccount,
            ControllerName::RootCaPublisher,
        ]),
    )
    .await;
    make_ns(&server, "q2").await;
    eventually(&server, "q2", "both controllers report errors", || {
        h.stats(ControllerName::ServiceAccount)
            .is_some_and(|s| s.errors > 0)
            && h.stats(ControllerName::RootCaPublisher)
                .is_some_and(|s| s.errors > 0)
    })
    .await;
    assert!(server.get::<ServiceAccount>("q2", "default").is_none());
    server.forbid_create("", "serviceaccounts", false);
    server.forbid_create("", "configmaps", false);
    eventually(&server, "q2", "SA + CA created after retry", || {
        server.get::<ServiceAccount>("q2", "default").is_some()
            && server.get::<ConfigMap>("q2", ROOT_CA_CONFIGMAP).is_some()
    })
    .await;
    stop(h).await;
}

/// P2-5: `status.terminatingReplicas` is computed for ReplicaSets and
/// Deployments.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_5_terminating_replicas_are_reported() {
    let server = FakeServer::new();
    make_ns(&server, "term").await;
    let h = start(
        &server,
        base_config(&[ControllerName::Deployment, ControllerName::ReplicaSet]),
    )
    .await;
    server.create_obj(deployment("term", "t", 2, "v1")).await;
    eventually(&server, "term", "rolled out", || {
        deployment_done(&server, "term", "t", 2, "v1")
    })
    .await;
    let victim = live_pods(&server, "term")[0].metadata.name.clone();
    add_finalizer::<Pod>(&server, "term", &victim);
    server
        .delete_obj::<Pod>("term", &victim, None)
        .await
        .unwrap();
    let terminating = |n: i32| {
        let Some(d) = server.get::<Deployment>("term", "t") else {
            return false;
        };
        d.status.terminating_replicas == Some(n)
            && rs_of(&server, &d)
                .iter()
                .any(|rs| rs.status.terminating_replicas == Some(n))
    };
    eventually(&server, "term", "one terminating replica", || {
        terminating(1)
    })
    .await;
    clear_finalizers::<Pod>(&server, "term", &victim);
    eventually(&server, "term", "no terminating replicas", || {
        terminating(0)
    })
    .await;
    stop(h).await;
}

/// P2-8: stale ReplicaSet (history cleanup) and EndpointSlice deletes carry
/// a `uid` precondition, so a same-name object recreated after the cache
/// snapshot is never deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_8_stale_deletes_carry_uid_preconditions() {
    let server = FakeServer::new();
    make_ns(&server, "uidp").await;
    let h = start(
        &server,
        base_config(&[
            ControllerName::Deployment,
            ControllerName::ReplicaSet,
            ControllerName::EndpointSlice,
        ]),
    )
    .await;

    // Deployment history cleanup.
    let mut d = deployment("uidp", "hist", 1, "v1");
    d.spec.revision_history_limit = Some(0);
    server.create_obj(d).await;
    eventually(&server, "uidp", "v1 rolled out", || {
        deployment_done(&server, "uidp", "hist", 1, "v1")
    })
    .await;
    let d = server.get::<Deployment>("uidp", "hist").unwrap();
    let old_rs = rs_of(&server, &d)[0].metadata.name.clone();
    let foreign_rs = old_rs.clone();
    // Set at the END of the hook, once the foreign RS has replaced the old
    // one (setting it first let the check run inside the delete/create gap).
    let swapped = Arc::new(AtomicBool::new(false));
    let swapped_in_hook = Arc::clone(&swapped);
    server.on_write("apps", "replicasets", &old_rs, move |s| {
        eprintln!(
            "F202 DIAG hook fired:\n{}",
            std::backtrace::Backtrace::force_capture()
                .to_string()
                .lines()
                .filter(|l| l.contains("rk_controller_manager::") && !l.contains("tests"))
                .take(12)
                .collect::<Vec<_>>()
                .join("\n")
        );
        s.delete_now::<ReplicaSet>("uidp", &foreign_rs);
        let mut rs = ReplicaSet {
            metadata: meta("uidp", &foreign_rs),
            ..ReplicaSet::default()
        };
        rs.spec.replicas = Some(0);
        rs.spec.selector = selector("foreign");
        rs.spec.template = template("foreign", "x");
        s.create_now(rs);
        swapped_in_hook.store(true, Ordering::SeqCst);
    });
    let mut d2 = d.clone();
    d2.spec.template = template("hist", "v2");
    server.update_obj(d2).await.unwrap();
    eventually(&server, "uidp", "v2 rolled out", || {
        deployment_done(&server, "uidp", "hist", 1, "v2")
    })
    .await;
    // F-202: "v2 rolled out" holds once the old RS is scaled to 0, BEFORE
    // history cleanup deletes it; checking survival from then raced the
    // cleanup (the old, still-owned RS failed the check at once). Wait until
    // the first write to the old RS has fired the hook and the foreign RS is
    // in place; any later stale DELETE carries the old UID and must miss it.
    eventually(
        &server,
        "uidp",
        "history cleanup reached the old ReplicaSet",
        || swapped.load(Ordering::SeqCst),
    )
    .await;
    consistently(
        "recreated same-name ReplicaSet survives cleanup",
        Duration::from_millis(400),
        || {
            let rs = server.get::<ReplicaSet>("uidp", &old_rs);
            let ok = rs
                .as_ref()
                .is_some_and(|rs| rs.metadata.owner_references.is_empty());
            if !ok {
                eprintln!(
                    "F202 DIAG violated: swapped={} rs={:?}",
                    swapped.load(Ordering::SeqCst),
                    rs.as_ref().map(|r| (
                        r.metadata.uid.clone(),
                        r.metadata.resource_version.clone(),
                        r.metadata.labels.clone(),
                        r.metadata
                            .owner_references
                            .iter()
                            .map(|o| (o.kind.clone(), o.name.clone()))
                            .collect::<Vec<_>>(),
                        r.spec.replicas,
                        r.metadata.deletion_timestamp.is_some()
                    ))
                );
            }
            ok
        },
    )
    .await;

    // EndpointSlice cleanup on Service deletion.
    server.create_obj(web_pod("uidp", "w0")).await;
    server.create_obj(web_service("uidp")).await;
    eventually(&server, "uidp", "slice published", || {
        slices_for(&server, "uidp", "web").len() == 1
    })
    .await;
    let slice = slices_for(&server, "uidp", "web")[0].metadata.name.clone();
    let foreign = slice.clone();
    server.on_write("discovery.k8s.io", "endpointslices", &slice, move |s| {
        s.delete_now::<EndpointSlice>("uidp", &foreign);
        let mut es = EndpointSlice {
            metadata: meta("uidp", &foreign),
            address_type: "IPv4".to_owned(),
            ..EndpointSlice::default()
        };
        es.metadata.labels = Some(labels(&[
            ("kubernetes.io/service-name", "web"),
            ("endpointslice.kubernetes.io/managed-by", "someone-else"),
        ]));
        s.create_now(es);
    });
    let before = server
        .get::<EndpointSlice>("uidp", &slice)
        .unwrap()
        .metadata
        .uid;
    server
        .delete_obj::<Service>("uidp", "web", None)
        .await
        .unwrap();
    eventually(&server, "uidp", "slice replaced by a foreign one", || {
        server
            .get::<EndpointSlice>("uidp", &slice)
            .is_some_and(|s| s.metadata.uid != before)
    })
    .await;
    consistently(
        "foreign same-name slice survives",
        Duration::from_millis(400),
        || {
            server
                .get::<EndpointSlice>("uidp", &slice)
                .is_some_and(|s| {
                    s.metadata.label("endpointslice.kubernetes.io/managed-by")
                        == Some("someone-else")
                })
        },
    )
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Root CA (P2-11)
// ---------------------------------------------------------------------------

/// P2-11: repairing a tampered root-CA ConfigMap rewrites `data` to exactly
/// `ca.crt` but preserves `binaryData`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_11_root_ca_repair_preserves_binary_data() {
    let server = FakeServer::new();
    make_ns(&server, "bin").await;
    let h = start(&server, base_config(&[ControllerName::RootCaPublisher])).await;
    eventually(&server, "bin", "CA published", || {
        server.get::<ConfigMap>("bin", ROOT_CA_CONFIGMAP).is_some()
    })
    .await;
    let mut cm = server.get::<ConfigMap>("bin", ROOT_CA_CONFIGMAP).unwrap();
    cm.data = Some(labels(&[(ROOT_CA_KEY, "tampered"), ("extra", "x")]));
    cm.binary_data = Some(
        [("blob".to_owned(), Some(vec![1u8, 2, 3]))]
            .into_iter()
            .collect(),
    );
    server.update_obj(cm).await.unwrap();
    eventually(&server, "bin", "repaired, binaryData kept", || {
        server
            .get::<ConfigMap>("bin", ROOT_CA_CONFIGMAP)
            .is_some_and(|c| {
                c.data == Some(labels(&[(ROOT_CA_KEY, PEM)]))
                    && c.binary_data
                        .as_ref()
                        .and_then(|b| b.get("blob").cloned().flatten())
                        == Some(vec![1, 2, 3])
            })
    })
    .await;
    stop(h).await;
}

// ---------------------------------------------------------------------------
// Leader election and fencing (P1-8, P1-9, P2-12)
// ---------------------------------------------------------------------------

fn wall(secs: i64) -> MicroTime {
    MicroTime::from_unix(secs, 0)
}

fn token_for(lease: &Lease) -> FencingToken {
    FencingToken {
        holder_identity: lease.spec.holder_identity.clone().unwrap().into(),
        lease_uid: lease.metadata.uid.clone().into(),
        lease_transitions: lease.spec.lease_transitions.unwrap_or(0),
        acquire_time: lease.spec.acquire_time.unwrap(),
        resource_version: lease.metadata.resource_version.clone().into(),
    }
}

async fn fenced_create(
    server: &FakeServer,
    token: &FencingToken,
    name: &str,
) -> Result<(), rk_controller_runtime::ControllerError> {
    let body = Kube::new(cm_with_owner("fx", name, &[]))
        .encode(ContentFormat::Json)
        .unwrap();
    let collection = CollectionRef::new(
        Kube::<ConfigMap>::gvr(),
        NamespaceScope::namespaced("fx".to_owned()),
    );
    server
        .create_fenced(
            &RequestContext::default(),
            token,
            &collection,
            body,
            &CreateOptions::default(),
        )
        .await
        .map(|_| ())
}

/// P1-8 / P2-12: the commit-boundary check validates the FULL token
/// (holder, lease UID, transitions, acquireTime) atomically with the
/// mutation: a same-holder reacquisition (only `acquireTime` advances) and a
/// takeover racing an in-flight write are both rejected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_8_full_token_fencing_is_atomic_at_the_commit_boundary() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    make_ns(&server, "fx").await;
    let mut lease = Lease {
        metadata: meta("kube-system", "kcm"),
        ..Lease::default()
    };
    lease.spec.holder_identity = Some("me".to_owned());
    lease.spec.lease_transitions = Some(1);
    lease.spec.acquire_time = Some(wall(1_000));
    lease.spec.renew_time = Some(wall(1_000));
    lease.spec.lease_duration_seconds = Some(15);
    let lease = server.create_obj(lease).await;
    server.set_fencing_lease("kube-system", "kcm");

    let t1 = token_for(&lease);
    fenced_create(&server, &t1, "ok").await.unwrap();
    assert!(server.get::<ConfigMap>("fx", "ok").is_some());

    // Same holder re-acquires (new term): holder, UID and transitions are
    // unchanged; only acquireTime advances. The old term's token is stale.
    server.mutate_lease("kube-system", "kcm", |l| {
        l.spec.acquire_time = Some(wall(2_000));
    });
    let err = fenced_create(&server, &t1, "stale").await.unwrap_err();
    assert_eq!(err.kind(), ControllerErrorKind::FencingRejected, "{err:?}");
    assert!(server.get::<ConfigMap>("fx", "stale").is_none());
    assert_eq!(server.fenced_rejections.load(Ordering::SeqCst), 1);

    // A takeover lands after the write is dispatched but before it commits.
    let t2 = token_for(&server.get::<Lease>("kube-system", "kcm").unwrap());
    fenced_create(&server, &t2, "fresh").await.unwrap();
    let s2 = server.clone();
    server.set_fence_hook(move || {
        s2.mutate_lease("kube-system", "kcm", |l| {
            l.spec.holder_identity = Some("other".to_owned());
            l.spec.lease_transitions = Some(2);
            l.spec.acquire_time = Some(wall(3_000));
        });
    });
    let err = fenced_create(&server, &t2, "raced").await.unwrap_err();
    assert_eq!(err.kind(), ControllerErrorKind::FencingRejected, "{err:?}");
    assert!(server.get::<ConfigMap>("fx", "raced").is_none());
    assert_eq!(server.fenced_rejections.load(Ordering::SeqCst), 2);
}

/// P1-8: default identities are unique per process instance, so two
/// managers never both lead; the default elected sink of `new_fenced`
/// routes every write through the commit-boundary fencing client.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_8_two_managers_with_default_identities_never_both_lead() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    make_ns(&server, "duo").await;
    server.set_fencing_lease("kube-system", "kcm");
    let controllers = [ControllerName::Deployment, ControllerName::ReplicaSet];
    let (ida, idb) = (default_holder_identity(), default_holder_identity());
    assert_ne!(ida, idb);
    let ha = start_fenced(&server, le_config(&controllers, &ida)).await;
    let hb = start_fenced(&server, le_config(&controllers, &idb)).await;
    eventually(&server, "duo", "exactly one leader", || {
        ha.is_leading() != hb.is_leading()
    })
    .await;
    consistently("never two leaders", Duration::from_millis(600), || {
        !(ha.is_leading() && hb.is_leading())
    })
    .await;
    let rejections = server.fenced_rejections.load(Ordering::SeqCst);
    let writes = server.fenced_writes.load(Ordering::SeqCst);
    server.create_obj(deployment("duo", "web", 2, "v1")).await;
    eventually(&server, "duo", "reconciled by the leader", || {
        deployment_done(&server, "duo", "web", 2, "v1")
    })
    .await;
    assert!(
        server.fenced_writes.load(Ordering::SeqCst) > writes,
        "writes bypassed the fencing client"
    );
    assert_eq!(server.fenced_rejections.load(Ordering::SeqCst), rejections);
    // Hand-over: the leader releases on shutdown and the follower takes over.
    let (leader, follower) = if ha.is_leading() { (ha, hb) } else { (hb, ha) };
    stop(leader).await;
    eventually(&server, "duo", "follower takes over", || {
        follower.is_leading()
    })
    .await;
    stop(follower).await;
}

/// P1-9: stopping one controller never revokes the shared leadership term
/// or disturbs its siblings.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_9_stopping_one_controller_keeps_the_shared_term() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    make_ns(&server, "p9").await;
    server.set_fencing_lease("kube-system", "kcm");
    let mut h = start_fenced(
        &server,
        le_config(
            &[
                ControllerName::Deployment,
                ControllerName::ReplicaSet,
                ControllerName::RootCaPublisher,
            ],
            "solo",
        ),
    )
    .await;
    eventually(&server, "p9", "leading and publishing", || {
        h.is_leading() && server.get::<ConfigMap>("p9", ROOT_CA_CONFIGMAP).is_some()
    })
    .await;
    let r = h.stop_controller(ControllerName::RootCaPublisher).await;
    assert!(r.is_some_and(|r| r.is_ok()));
    assert!(h.is_leading());
    server.create_obj(deployment("p9", "web", 2, "v1")).await;
    eventually(&server, "p9", "siblings keep reconciling", || {
        deployment_done(&server, "p9", "web", 2, "v1")
    })
    .await;
    consistently("still leading", Duration::from_millis(400), || {
        h.is_leading()
            && server
                .get::<Lease>("kube-system", "kcm")
                .is_some_and(|l| l.spec.holder_identity.as_deref() == Some("solo"))
    })
    .await;
    stop(h).await;
}

/// P2-12: a failed Lease release on shutdown is reported, never discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p2_12_lease_release_failure_is_reported() {
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    server.set_fencing_lease("kube-system", "kcm");
    let h = start_fenced(&server, le_config(&[ControllerName::Deployment], "rel")).await;
    eventually(&server, "kube-system", "leading", || h.is_leading()).await;
    server.fail_update("coordination.k8s.io", "leases", true);
    let report = h.shutdown().await;
    assert!(
        report.lease_release.as_ref().is_some_and(Result::is_err),
        "{report:?}"
    );
    assert!(!report.is_clean());

    // A successful release is reported too.
    let server = FakeServer::new();
    make_ns(&server, "kube-system").await;
    let h = start_fenced(&server, le_config(&[ControllerName::Deployment], "rel")).await;
    eventually(&server, "kube-system", "leading", || h.is_leading()).await;
    let report = h.shutdown().await;
    assert!(matches!(report.lease_release, Some(Ok(true))), "{report:?}");
    assert!(report.is_clean());
    let lease = server.get::<Lease>("kube-system", "kcm").unwrap();
    assert_eq!(lease.spec.holder_identity.as_deref(), Some(""));
}

/// coredns-stock R1 P1-5: every typed informer lists and watches as the
/// configured controller identity (`config.request`), the same principal the
/// controllers write with — never the built-in `system:kube-controller-manager`
/// default — so reads and writes are authorized against one RBAC subject.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p1_5_informers_use_the_configured_controller_identity() {
    let server = FakeServer::new();
    let mut cfg = base_config(&[
        ControllerName::ReplicaSet,
        ControllerName::Deployment,
        ControllerName::EndpointSlice,
        ControllerName::Namespace,
        ControllerName::RootCaPublisher,
        ControllerName::GarbageCollector,
        ControllerName::NodeLifecycle,
    ]);
    cfg.request = RequestContext::new(rk_client_api::Identity::new("system:rk-controller-manager"));
    let h = start(&server, cfg).await;
    let users = server.reader_users.lock().unwrap().clone();
    stop(h).await;
    assert!(!users.is_empty(), "no informer LIST/WATCH observed");
    assert_eq!(
        users.into_iter().collect::<Vec<_>>(),
        ["system:rk-controller-manager"],
        "informers must read as the configured identity only"
    );
}
