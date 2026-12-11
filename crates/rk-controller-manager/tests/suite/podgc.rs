//! End-to-end tests for the pod garbage collector
//! ([`rk_controller_manager::podgc`]) inside [`ControllerManager`] against
//! [`FakeServer`] (fake kubelet off: pods keep the phase they are given).

use std::time::Duration;

use rk_api_core::{Node, NodeCondition, Pod, Taint};
use rk_api_meta::{DeleteOptions, ObjectMeta, Time};
use rk_client_api::{NamespaceScope, RequestContext, RkClient};
use rk_controller_manager::podgc::{
    ORPHAN_MESSAGE, PodGcConfig, REASON_DELETION_BY_POD_GC, TAINT_OUT_OF_SERVICE,
};
use rk_controller_manager::{ControllerManagerConfig, ControllerName, Kube};

use crate::fake::{FAKE_NODE, FakeServer};
use crate::{base_config, consistently, eventually, make_ns, start, stop};

const NS: &str = "podgc";
const HOLD: &str = "example.com/hold";

fn config(threshold: usize) -> ControllerManagerConfig {
    ControllerManagerConfig {
        pod_gc: PodGcConfig {
            terminated_pod_gc_threshold: threshold,
            check_period: Duration::from_millis(50),
            quarantine: Duration::from_millis(150),
        },
        ..base_config(&[ControllerName::PodGarbageCollector])
    }
}

fn pod(name: &str, node: &str, phase: &str, hold: bool) -> Pod {
    let mut p = Pod {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        ..Pod::default()
    };
    node.clone_into(&mut p.spec.node_name);
    phase.clone_into(&mut p.status.phase);
    if hold {
        p.metadata.finalizers.push(HOLD.to_owned());
    }
    p
}

fn node(name: &str, ready: bool, out_of_service: bool) -> Node {
    let mut n = Node {
        metadata: ObjectMeta {
            name: name.to_owned(),
            ..ObjectMeta::default()
        },
        ..Node::default()
    };
    n.status.conditions.push(NodeCondition {
        type_: "Ready".to_owned(),
        status: if ready { "True" } else { "False" }.to_owned(),
        ..NodeCondition::default()
    });
    if out_of_service {
        n.spec.taints.push(Taint {
            key: TAINT_OUT_OF_SERVICE.to_owned(),
            effect: "NoExecute".to_owned(),
            ..Taint::default()
        });
    }
    n
}

async fn setup(server: &FakeServer) {
    server.set_kubelet(false);
    make_ns(server, NS).await;
}

/// Starts a graceful delete (a pod kept by its [`HOLD`] finalizer stays,
/// terminating).
async fn terminate(server: &FakeServer, name: &str) {
    server
        .delete_typed::<Kube<Pod>>(
            &RequestContext::default(),
            NamespaceScope::namespaced(NS.to_owned()),
            name,
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
}

fn phase(server: &FakeServer, name: &str) -> Option<String> {
    server.get::<Pod>(NS, name).map(|p| p.status.phase)
}

fn pod_deletes(server: &FakeServer, name: &str) -> usize {
    server.deletes_of("", "pods", name)
}

/// `gcOrphaned`: a pod bound to a node that no longer exists is marked
/// `Failed` with `DisruptionTarget=True` (`DeletionByPodGC`) and deleted;
/// a pod on a live node is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pod_on_deleted_node_is_failed_and_deleted() {
    let server = FakeServer::new();
    setup(&server).await;
    server.create_obj(node("doomed", true, false)).await;
    // Held by a finalizer so the status write stays observable.
    server
        .create_obj(pod("orphan", "doomed", "Running", true))
        .await;
    server
        .create_obj(pod("healthy", FAKE_NODE, "Running", false))
        .await;
    let h = start(&server, config(0)).await;
    consistently("no node is missing yet", Duration::from_millis(300), || {
        pod_deletes(&server, "orphan") == 0
    })
    .await;
    server
        .delete_typed::<Kube<Node>>(
            &RequestContext::default(),
            NamespaceScope::Cluster,
            "doomed",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    eventually(&server, NS, "orphan force-deleted", || {
        pod_deletes(&server, "orphan") > 0
    })
    .await;
    let p = server.get::<Pod>(NS, "orphan").unwrap();
    assert_eq!(p.status.phase, "Failed");
    let c = p
        .status
        .conditions
        .iter()
        .find(|c| c.type_ == "DisruptionTarget")
        .unwrap();
    assert_eq!(
        (c.status.as_str(), c.reason.as_str(), c.message.as_str()),
        ("True", REASON_DELETION_BY_POD_GC, ORPHAN_MESSAGE)
    );
    assert!(p.metadata.deletion_timestamp.is_some());
    assert_eq!(pod_deletes(&server, "healthy"), 0);
    assert_eq!(phase(&server, "healthy").as_deref(), Some("Running"));
    stop(h).await;
}

/// Force the LIST-to-WATCH gap used by the lagging node cache test below.
#[tokio::test]
async fn held_events_respect_watch_start_and_release() {
    use rk_client_api::mock::MockWatchStream;
    use rk_client_api::{
        ClientWatchEvent, CollectionRef, ListOptions, ResourceObject, WatchOptions, WatchStream,
    };
    use std::pin::Pin;
    use std::task::{Context, Poll, Waker};

    let server = FakeServer::new();
    let ctx = RequestContext::default();
    let nodes = CollectionRef::cluster(Kube::<Node>::gvr());
    let list = RkClient::list(&server, &ctx, &nodes, &ListOptions::default())
        .await
        .unwrap();
    let mut opts = WatchOptions {
        resource_version: list.metadata.resource_version,
        ..WatchOptions::default()
    };
    server.hold_watch_events("", "nodes");
    let late = server.create_now(node("late", true, false));
    let mut behind = server.watch(&ctx, &nodes, &opts).await.unwrap();
    opts.resource_version = late.metadata.resource_version;
    let mut current = server.watch(&ctx, &nodes, &opts).await.unwrap();
    let poll = |stream: &mut MockWatchStream| {
        Pin::new(stream).poll_next_event(&mut Context::from_waker(Waker::noop()))
    };
    assert!(poll(&mut behind).is_pending());
    server.release_watch_events("", "nodes");
    assert!(
        matches!(poll(&mut behind), Poll::Ready(Some(Ok(ClientWatchEvent::Added(obj))))
        if obj.resource_version == opts.resource_version)
    );
    assert!(poll(&mut behind).is_pending());
    assert!(poll(&mut current).is_pending());
}

/// `discoverDeletedNodes`: a node missing from the cache but still served
/// by the API (the informer lags) is never treated as deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn node_missing_only_from_the_cache_keeps_its_pods() {
    let server = FakeServer::new();
    setup(&server).await;
    let h = start(&server, config(0)).await;
    server.hold_watch_events("", "nodes");
    server.create_obj(node("late", true, false)).await;
    server.create_obj(pod("p", "late", "Running", false)).await;
    eventually(&server, NS, "quarantined node checked live", || {
        server.gets_of("", "nodes", "late") > 0
    })
    .await;
    consistently(
        "pod on a live node survives",
        Duration::from_millis(400),
        || pod_deletes(&server, "p") == 0 && phase(&server, "p").as_deref() == Some("Running"),
    )
    .await;
    server.release_watch_events("", "nodes");
    stop(h).await;
}

/// `gcUnscheduledTerminating`: a terminating pod never bound to a node is
/// marked `Failed` and force deleted; a bound terminating pod is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unscheduled_terminating_pod_is_force_deleted() {
    let server = FakeServer::new();
    setup(&server).await;
    server.create_obj(pod("unbound", "", "Pending", true)).await;
    server
        .create_obj(pod("bound", FAKE_NODE, "Running", true))
        .await;
    terminate(&server, "unbound").await;
    terminate(&server, "bound").await;
    let h = start(&server, config(0)).await;
    eventually(&server, NS, "unbound pod force-deleted", || {
        pod_deletes(&server, "unbound") > 1
    })
    .await;
    assert_eq!(phase(&server, "unbound").as_deref(), Some("Failed"));
    consistently("bound pod untouched", Duration::from_millis(300), || {
        pod_deletes(&server, "bound") == 1 && phase(&server, "bound").as_deref() == Some("Running")
    })
    .await;
    stop(h).await;
}

/// `gcTerminating`: terminating pods on a not-`Ready` node tainted
/// `node.kubernetes.io/out-of-service` are force deleted; the same pod on a
/// `Ready` tainted node, or a not-`Ready` untainted one, is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_service_taint_force_deletes_terminating_pods() {
    let server = FakeServer::new();
    setup(&server).await;
    server.create_obj(node("oos", false, true)).await;
    server.create_obj(node("ready-oos", true, true)).await;
    server.create_obj(node("down", false, false)).await;
    for (name, n) in [("a", "oos"), ("b", "ready-oos"), ("c", "down")] {
        server.create_obj(pod(name, n, "Running", true)).await;
        terminate(&server, name).await;
    }
    server.create_obj(pod("live", "oos", "Running", true)).await;
    let h = start(&server, config(0)).await;
    eventually(&server, NS, "pod a force-deleted", || {
        pod_deletes(&server, "a") > 1
    })
    .await;
    assert_eq!(phase(&server, "a").as_deref(), Some("Failed"));
    consistently("other pods untouched", Duration::from_millis(300), || {
        pod_deletes(&server, "b") == 1
            && pod_deletes(&server, "c") == 1
            && pod_deletes(&server, "live") == 0
            && phase(&server, "live").as_deref() == Some("Running")
    })
    .await;
    stop(h).await;
}

/// `gcTerminated`: above `--terminated-pod-gc-threshold` the oldest
/// terminated pods go first; running pods never count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn terminated_pods_above_the_threshold_are_deleted_oldest_first() {
    let server = FakeServer::new();
    setup(&server).await;
    for (name, phase) in [
        ("t0", "Succeeded"),
        ("t1", "Failed"),
        ("t2", "Succeeded"),
        ("r", "Running"),
    ] {
        server.create_obj(pod(name, FAKE_NODE, phase, false)).await;
    }
    // Creation order t2 < t0 < t1 < r: t2 is the oldest.
    for (name, at) in [("t2", 10), ("t0", 20), ("t1", 30), ("r", 5)] {
        server.set_creation_timestamp::<Pod>(NS, name, Time::from_unix_seconds(at));
    }
    let h = start(&server, config(1)).await;
    eventually(&server, NS, "two oldest terminated pods gone", || {
        server.get::<Pod>(NS, "t2").is_none() && server.get::<Pod>(NS, "t0").is_none()
    })
    .await;
    consistently(
        "newest terminated and running stay",
        Duration::from_millis(300),
        || server.get::<Pod>(NS, "t1").is_some() && server.get::<Pod>(NS, "r").is_some(),
    )
    .await;
    stop(h).await;
}
