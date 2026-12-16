//! `rustkube agent drain` / `rejoin` / `status` ("leave but stay
//! connected") end to end: a real
//! control plane in agent-join mode, an agent on the fake runtime, and its
//! control socket. Proves the agent's own cordon write passes the Node
//! authorizer and `NodeRestriction`, the node stays `Ready` while drained,
//! its pod ends `Failed` / `Terminated`, and the rejoin lifts the cordon
//! and admits pods again.

use rk_kubelet::node_drain::{DRAINED_ANNOTATION, POD_MESSAGE};
use rustkube::agent::control::{ControlServer, Request, Response, drain_budget, request};

use super::*;

/// A pod bound straight to `node` (no scheduler involved).
fn bound_pod(name: &str, node: &str) -> Kube<Pod> {
    Kube::new(Pod {
        metadata: meta(name, NS),
        spec: PodSpec {
            node_name: node.to_owned(),
            automount_service_account_token: Some(false),
            containers: Some(vec![Container {
                name: "app".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}

/// `(spec.unschedulable, DRAINED_ANNOTATION present)`.
async fn cordon(admin: &RemoteClient, node: &str) -> (bool, bool) {
    let n: Kube<Node> = get(admin, None, node).await.unwrap();
    let ours =
        n.0.metadata
            .annotations
            .as_ref()
            .is_some_and(|a| a.contains_key(DRAINED_ANNOTATION));
    (n.0.spec.unschedulable, ours)
}

async fn call(sock: &Path, req: Request) -> Response {
    let sock = sock.to_path_buf();
    tokio::task::spawn_blocking(move || request(&sock, &req))
        .await
        .unwrap()
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_and_rejoin_over_the_control_socket() {
    let dir = test_dir("drain");
    let server = Box::pin(SingleNodeServer::start(join_config(
        &dir,
        vec![TOKEN.to_owned()],
    )))
    .await
    .unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
    let url = server.server_url().to_owned();
    let node = "node-d";
    let agent = Box::pin(start_agent(agent_config(
        &url,
        &ca,
        node,
        &dir,
        "10.244.7.0/24",
        0.7,
    )))
    .await
    .unwrap();
    eventually("node Ready", WAIT, || node_ready(&admin, node)).await;
    admin
        .create_typed(&ctx(), &bound_pod("p1", node), &CreateOptions::default())
        .await
        .unwrap();
    let running = eventually("p1 Running", WAIT, || running_on(&admin, "p1")).await;

    // Short path: `sun_path` is 108 bytes; the data dir under the target
    // tree can be longer.
    let sock = std::env::temp_dir().join(format!("rk-drain-{}.sock", std::process::id()));
    let ctl = ControlServer::bind(&sock).unwrap();
    let default = drain_budget(Duration::from_secs(5), Duration::ZERO).unwrap();
    let serving = tokio::spawn(ctl.serve(agent.leave_ops(), default));

    let r = call(&sock, Request::Drain(None)).await;
    assert_eq!(
        r,
        Response::Ok("drained: cordon done; 1 pod(s) terminated".to_owned())
    );
    assert_eq!(
        cordon(&admin, node).await,
        (true, true),
        "self-cordon admitted"
    );
    // The drain acknowledges reclamation once the outcome is durable.
    // Its independent status publisher may still be delivering the update.
    let p1 = eventually("drained p1 leaves Running", WAIT, || async {
        let p: Kube<Pod> = get(&admin, Some(NS), "p1").await.unwrap();
        assert_eq!(p.0.metadata.uid, running.metadata.uid);
        (p.0.status.phase != "Running").then_some(p)
    })
    .await;
    assert_eq!(
        (p1.0.status.phase.as_str(), p1.0.status.reason.as_str()),
        ("Failed", "Terminated")
    );
    assert_eq!(p1.0.status.message, POD_MESSAGE);
    let disruption =
        p1.0.status
            .conditions
            .iter()
            .find(|c| c.type_ == "DisruptionTarget")
            .expect("drain disruption");
    assert_eq!(
        (
            disruption.status.as_str(),
            disruption.reason.as_str(),
            disruption.message.as_str()
        ),
        ("True", "TerminationByKubelet", POD_MESSAGE)
    );
    // Drained, not gone: the heartbeat goes on and the node stays Ready
    // well past the lease grace.
    tokio::time::sleep(LEASE_GRACE * 2).await;
    eventually("node still Ready", WAIT, || node_ready(&admin, node)).await;
    let Response::Ok(status) = call(&sock, Request::Status).await else {
        panic!("status failed");
    };
    assert!(
        status.contains("mode=drain") && status.contains("cordoned by an agent drain"),
        "{status}"
    );

    // A pod bound while drained is rejected by the kubelet.
    admin
        .create_typed(&ctx(), &bound_pod("p2", node), &CreateOptions::default())
        .await
        .unwrap();
    let p2 = eventually("p2 rejected", WAIT, || async {
        let p: Kube<Pod> = get(&admin, Some(NS), "p2").await.ok()?;
        (p.0.status.phase == "Failed").then_some(p.0)
    })
    .await;
    assert_eq!(p2.status.reason, "NodeShutdown");

    let r = call(&sock, Request::Rejoin).await;
    assert_eq!(
        r,
        Response::Ok("rejoined: admitting pods; uncordon done".to_owned())
    );
    assert_eq!(cordon(&admin, node).await, (false, false));
    admin
        .create_typed(&ctx(), &bound_pod("p3", node), &CreateOptions::default())
        .await
        .unwrap();
    eventually("p3 Running", WAIT, || running_on(&admin, "p3")).await;
    let Response::Ok(status) = call(&sock, Request::Status).await else {
        panic!("status failed");
    };
    assert!(
        status.contains("mode=none") && status.contains("node is schedulable"),
        "{status}"
    );

    serving.abort();
    drop(serving.await);
    assert!(!sock.exists());
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}
