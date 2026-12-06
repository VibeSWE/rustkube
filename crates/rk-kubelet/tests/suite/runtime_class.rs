//! `spec.runtimeClassName` → `RuntimeClass.handler` resolution
//! (`SandboxConfig::runtime_handler`) and runtime-owned pod networking
//! (`PodRuntime::sandbox_ips`, e.g. a CRI runtime running CNI itself).

use std::time::Duration;

use rk_api_node::RuntimeClass;

use crate::harness::{Harness, container, pod, wait_until};

fn runtime_class(name: &str, handler: &str) -> RuntimeClass {
    let mut rc = RuntimeClass {
        handler: handler.to_owned(),
        ..RuntimeClass::default()
    };
    rc.metadata.name = name.to_owned();
    rc
}

fn running(h: &Harness, name: &str) -> bool {
    h.pod(name).is_some_and(|p| p.status.phase == "Running")
}

#[tokio::test(start_paused = true)]
async fn runtime_class_handler_reaches_the_sandbox_config() {
    let h = Harness::start().await;
    h.api
        .create(&runtime_class(
            "delegated",
            "cri:/run/containerd/containerd.sock",
        ))
        .expect("runtimeclass");
    let mut p = pod("rc", vec![container("app")]);
    p.spec.runtime_class_name = Some("delegated".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "rc")).await;
    let cfg = h.rt.sandbox_config(&uid).expect("sandbox");
    assert_eq!(cfg.runtime_handler, "cri:/run/containerd/containerd.sock");

    // No class: the default (empty) handler.
    let plain = h
        .create_pod(&pod("plain", vec![container("app")]))
        .metadata
        .uid;
    wait_until("running", Duration::from_secs(10), || running(&h, "plain")).await;
    assert_eq!(
        h.rt.sandbox_config(&plain)
            .expect("sandbox")
            .runtime_handler,
        ""
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn missing_runtime_class_fails_closed_then_recovers() {
    let h = Harness::start().await;
    let mut p = pod("norc", vec![container("app")]);
    p.spec.runtime_class_name = Some("missing".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    wait_until("FailedCreatePodSandBox", Duration::from_secs(10), || {
        h.has_event(
            "FailedCreatePodSandBox",
            "runtimeClass \"missing\" not found",
        )
    })
    .await;
    assert_eq!(
        h.rt.sandbox_ready(&uid),
        None,
        "never falls back to the default runtime"
    );
    assert!(!running(&h, "norc"));

    h.api
        .create(&runtime_class("missing", "runc"))
        .expect("runtimeclass");
    wait_until("running after back-off", Duration::from_secs(120), || {
        running(&h, "norc")
    })
    .await;
    assert_eq!(
        h.rt.sandbox_config(&uid).expect("sandbox").runtime_handler,
        "runc"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn runtime_owned_network_skips_kubelet_cni() {
    let mut h = Harness::start().await;
    h.rt.manage_network(Some(vec!["10.244.0.7".to_owned()]));
    let created = h.create_pod(&pod("crinet", vec![container("app")]));
    wait_until("running", Duration::from_secs(10), || running(&h, "crinet")).await;
    let p = h.pod("crinet").expect("pod");
    assert_eq!(p.status.pod_ip, "10.244.0.7");
    assert!(h.net.setups().is_empty(), "no kubelet CNI ADD");

    // Kubelet restart: the Ready sandbox is adopted with the runtime's IPs.
    h.restart_kubelet().await;
    wait_until("still running", Duration::from_secs(10), || {
        running(&h, "crinet")
    })
    .await;
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {}", created.metadata.uid))
            .len(),
        1,
        "adopted, not recreated"
    );
    assert!(h.net.setups().is_empty());
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn runtime_owned_network_without_ip_recreates_the_sandbox() {
    let h = Harness::start().await;
    h.rt.manage_network(Some(Vec::new()));
    let created = h.create_pod(&pod("noip", vec![container("app")]));
    wait_until("no IP event", Duration::from_secs(10), || {
        h.has_event("FailedCreatePodSandBox", "runtime reported no pod IP")
    })
    .await;
    assert!(
        h.net.setups().is_empty(),
        "the kubelet never attaches it itself"
    );
    h.rt.manage_network(Some(vec!["10.244.0.9".to_owned()]));
    wait_until("running after back-off", Duration::from_secs(120), || {
        running(&h, "noip")
    })
    .await;
    assert!(
        h.ops_matching(&format!("create_sandbox {}", created.metadata.uid))
            .len()
            >= 2
    );
    assert_eq!(h.pod("noip").expect("pod").status.pod_ip, "10.244.0.9");
    h.kubelet.shutdown().await;
}
