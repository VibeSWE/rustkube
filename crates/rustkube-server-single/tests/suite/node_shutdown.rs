//! Graceful node shutdown through the shipped server path: real apiserver,
//! admission chain, kubelet status writer and event recorder, with the fake
//! runtime and a channel-fed shutdown source standing in for logind.

use super::*;
use rk_api_core::Event;
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::node_shutdown::{
    ADMIT_MESSAGE, ADMIT_REASON, ChannelShutdownSource, NodeShutdownConfig, NodeShutdownPhase,
    POD_REASON,
};

test_obj!(GnsEventObj, Event, "", "v1", "events", "Event", true);

const NODE: &str = "gns-node";
const NS: &str = "default";

fn bound_pod(name: &str) -> PodObj {
    let mut p = sample_pod(NS, name);
    p.0.spec.node_name = NODE.to_owned();
    p.0.spec.termination_grace_period_seconds = Some(30);
    p
}

async fn get_pod(r: &RemoteClient, name: &str) -> Option<Pod> {
    r.get_typed::<PodObj>(
        &RequestContext::new(Identity::default()),
        NamespaceScope::Namespaced(NS.to_owned()),
        name,
        &GetOptions::default(),
    )
    .await
    .ok()
    .map(|p| p.0)
}

async fn node_not_ready(r: &RemoteClient) -> bool {
    r.get_typed::<NodeObj>(
        &RequestContext::new(Identity::default()),
        NamespaceScope::Cluster,
        NODE,
        &GetOptions::default(),
    )
    .await
    .is_ok_and(|n| {
        n.0.status
            .conditions
            .iter()
            .any(|c| c.type_ == "Ready" && c.status == "False")
    })
}

async fn events_for(r: &RemoteClient, involved: &str) -> Vec<Event> {
    r.list_typed::<GnsEventObj>(
        &RequestContext::new(Identity::default()),
        NamespaceScope::Namespaced(NS.to_owned()),
        &ListOptions::default(),
    )
    .await
    .expect("list events")
    .items
    .into_iter()
    .map(|e| e.0)
    .filter(|e| e.involved_object.name == involved)
    .collect()
}

/// A pod bound to the node WHILE a pod group is still draining (its
/// container ignores SIGTERM, so the group takes its full grace) is rejected
/// at once, as upstream's `nodeshutdown` admit handler + `rejectPod`:
/// `Failed` / `NodeShutdown` / "Pod was rejected: Pod was rejected as the
/// node is shutting down." with a Warning event, long before the drain ends,
/// and nothing of it ever reaches the runtime.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pod_bound_mid_drain_is_rejected_at_once_through_the_shipped_path() {
    let dir = TempDir::new().unwrap();
    let mut cfg = ServerConfig::for_tests(dir.path());
    cfg.node_name = NODE.to_owned();
    // Regular group: 14 s - 2 s = 12 s.
    cfg.node_shutdown = NodeShutdownConfig::new(Duration::from_secs(14), Duration::from_secs(2));
    let handle = SingleNodeServer::start(cfg).await.unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let fake = handle.fake_kubelet().unwrap().clone();
    fake.runtime
        .script("app", ContainerScript::default().ignoring_sigterm());

    remote
        .create_typed(&ctx, &bound_pod("draining"), &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, "draining", Duration::from_secs(30)).await;

    let (source, tx) = ChannelShutdownSource::pair();
    let mut ns = handle
        .arm_fake_node_shutdown(Box::new(source))
        .expect("node shutdown enabled");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !matches!(ns.phase(), NodeShutdownPhase::Armed(_)) {
        assert!(Instant::now() < deadline, "never armed: {:?}", ns.phase());
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    tx.send(true).await.expect("announce");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !node_not_ready(&remote).await {
        assert!(Instant::now() < deadline, "node never NotReady");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(ns.started());

    let announced = Instant::now();
    remote
        .create_typed(&ctx, &bound_pod("late"), &CreateOptions::default())
        .await
        .unwrap();
    let late = loop {
        if let Some(p) = get_pod(&remote, "late")
            .await
            .filter(|p| p.status.phase == "Failed")
        {
            break p;
        }
        assert!(
            announced.elapsed() < Duration::from_secs(8),
            "late not rejected within 8 s of the announcement: {:?}",
            get_pod(&remote, "late").await.map(|p| p.status)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(
        (late.status.reason.as_str(), late.status.message.as_str()),
        (
            ADMIT_REASON,
            format!("Pod was rejected: {ADMIT_MESSAGE}").as_str()
        )
    );
    // Still mid-drain: the regular group has not finished.
    assert_eq!(ns.phase(), NodeShutdownPhase::ShuttingDown);
    assert_ne!(
        get_pod(&remote, "draining")
            .await
            .expect("draining")
            .status
            .phase,
        "Failed"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while !events_for(&remote, "late")
        .await
        .iter()
        .any(|e| e.reason == ADMIT_REASON && e.type_ == "Warning")
    {
        assert!(
            Instant::now() < deadline,
            "no NodeShutdown Warning event for late"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let uid = late.metadata.uid.clone();
    assert!(
        !fake.runtime.op_names().iter().any(|op| op.contains(&uid)),
        "late reached the runtime: {:?}",
        fake.runtime.op_names()
    );

    tokio::time::timeout(Duration::from_secs(60), ns.drained())
        .await
        .expect("drained");
    // The SIGTERM-ignoring container is SIGKILLed exactly at the group grace,
    // which is also the drain's deadline: its terminal status may land just
    // after `Drained`.
    let deadline = Instant::now() + Duration::from_secs(30);
    let draining = loop {
        let p = get_pod(&remote, "draining").await.expect("draining");
        if p.status.phase == "Failed" || Instant::now() >= deadline {
            break p;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(
        (
            draining.status.phase.as_str(),
            draining.status.reason.as_str()
        ),
        ("Failed", POD_REASON)
    );
    handle.shutdown().await.unwrap();
}

/// F-336: stopping the server never waits out a pod's graceful kill. A pod
/// deleted with a 3600 s grace whose container ignores `SIGTERM` is
/// mid-kill when the server stops; the stop still finishes promptly (the
/// kubelet abandons the kill, as upstream's does on its signal:
/// `cmd/kubelet/app/server.go:304,1004-1009`). After the restart the pod is
/// still in the API (terminating, or already finished by the new kubelet)
/// and a force delete removes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn server_stop_does_not_wait_out_a_long_graceful_kill() {
    let dir = TempDir::new().unwrap();
    let node = "f336-node";
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .unwrap();
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    let ctx = RequestContext::new(Identity::default());
    let fake = handle.fake_kubelet().unwrap().clone();
    fake.runtime
        .script("app", ContainerScript::default().ignoring_sigterm());
    let mut p = sample_pod(NS, "slow-kill");
    p.0.spec.node_name = node.to_owned();
    p.0.spec.termination_grace_period_seconds = Some(3600);
    remote
        .create_typed(&ctx, &p, &CreateOptions::default())
        .await
        .unwrap();
    wait_for_pod_running(&remote, &ctx, NS, "slow-kill", Duration::from_secs(30)).await;
    remote
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced(NS),
            "slow-kill",
            &DeleteOptions::default(),
        )
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while !fake
        .runtime
        .op_names()
        .iter()
        .any(|op| op.starts_with("stop app#0 grace=3"))
    {
        assert!(
            Instant::now() < deadline,
            "graceful kill never started: {:?}",
            fake.runtime.op_names()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let stopping = Instant::now();
    let stopped = tokio::time::timeout(Duration::from_secs(60), handle.shutdown()).await;
    let took = stopping.elapsed();
    assert!(
        stopped.is_ok(),
        "server stop waited out the 3600 s graceful kill (still stopping after {took:?})"
    );
    stopped.unwrap().unwrap();
    assert!(took < Duration::from_secs(30), "server stop took {took:?}");

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), node))
        .await
        .expect("restart");
    let remote = RemoteClient::from_kubeconfig_file(handle.kubeconfig_path()).unwrap();
    if let Some(pod) = get_pod(&remote, "slow-kill").await {
        assert!(
            pod.metadata.deletion_timestamp.is_some(),
            "{:?}",
            pod.metadata
        );
        let forced = remote
            .delete_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced(NS),
                "slow-kill",
                &DeleteOptions {
                    grace_period_seconds: Some(0),
                    ..DeleteOptions::default()
                },
            )
            .await;
        assert!(
            forced.as_ref().is_ok() || forced.as_ref().is_err_and(ClientError::is_not_found),
            "{forced:?}"
        );
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while get_pod(&remote, "slow-kill").await.is_some() {
        assert!(Instant::now() < deadline, "slow-kill never removed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    handle.shutdown().await.unwrap();
}
