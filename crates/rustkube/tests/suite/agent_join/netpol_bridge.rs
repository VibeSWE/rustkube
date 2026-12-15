//! F-208: when native NetworkPolicy owns a worker's policy but the bridge
//! filtering prerequisite (`br_netfilter`, here an injected failing probe)
//! fails, the worker holds new pod networks: the Node is `Ready=False`
//! naming the reason and a pod bound to it gets no network (no start)
//! while the prerequisite is retried. Once a retry succeeds the Node turns
//! Ready and the pod starts. Before the fix the failure was only logged and
//! workloads ran with bridged traffic unfiltered.

use std::sync::atomic::AtomicBool;

use rk_kubelet::node::POD_NETWORK_HELD_MESSAGE;
use rk_proxy::bridge_nf::BridgeNfOutcome;
use rustkube::agent::{AgentNetpol, NetpolBridgeProbe};

use super::*;

pub(super) async fn ready_message(admin: &RemoteClient, node: &str) -> Option<(String, String)> {
    let n: Kube<Node> = get(admin, None, node).await.ok()?;
    n.0.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready")
        .map(|c| (c.status.clone(), c.message.clone()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn failed_bridge_prerequisite_holds_pods_until_a_retry_succeeds() {
    let dir = test_dir("netpol-bridge");
    let mut config = join_config(&dir, vec![TOKEN.to_owned()]);
    config.network_policy = rk_proxy::NetworkPolicyMode::Native;
    let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
    let ca = dir.join("ca.crt");
    std::fs::write(&ca, server.pki().ca_cert_pem()).unwrap();
    let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();

    let fixed = Arc::new(AtomicBool::new(false));
    let f = Arc::clone(&fixed);
    let mut cfg = agent_config(
        server.server_url(),
        &ca,
        "node-br",
        &dir,
        "10.244.12.0/24",
        0.7,
    );
    cfg.network_policy = AgentNetpol::Fake(Arc::new(FakeNftBackend::new()));
    cfg.netpol_bridge_probe = Some(NetpolBridgeProbe(Arc::new(move || {
        if f.load(Ordering::SeqCst) {
            BridgeNfOutcome::Enabled {
                loaded_module: true,
            }
        } else {
            BridgeNfOutcome::Failed("br_netfilter: module not found".to_owned())
        }
    })));
    let agent = Box::pin(start_agent(cfg)).await.unwrap();

    eventually("node-br NotReady: pod network held", WAIT, || async {
        ready_message(&admin, "node-br")
            .await
            .filter(|(s, m)| s == "False" && m == POD_NETWORK_HELD_MESSAGE)
    })
    .await;
    admin
        .create_typed(
            &ctx(),
            &pvc_free_pod("held-pod", "node-br"),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        running_on(&admin, "held-pod").await.is_none(),
        "no pod network (and no start) while held"
    );

    fixed.store(true, Ordering::SeqCst);
    let released = Duration::from_secs(90);
    eventually("node-br Ready after the retry", released, || {
        node_ready(&admin, "node-br")
    })
    .await;
    eventually("held-pod running", released, || {
        running_on(&admin, "held-pod")
    })
    .await;
    assert!(agent.shutdown().await.is_none());
    server.shutdown().await.unwrap();
}

/// A Pod bound directly to `node` (no scheduling, no volumes).
pub(super) fn pvc_free_pod(name: &str, node: &str) -> Kube<Pod> {
    Kube::new(Pod {
        metadata: meta(name, NS),
        spec: PodSpec {
            node_name: node.to_owned(),
            automount_service_account_token: Some(false),
            containers: Some(vec![Container {
                name: "c".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..Container::default()
            }]),
            ..PodSpec::default()
        },
        ..Pod::default()
    })
}
