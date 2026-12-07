//! `hostNetwork` (CNI skipped) vs CNI pods, and cleanup on sandbox /
//! network / volume setup failures with back-off retries.

use std::time::Duration;

use rk_api_core::core_v1 as v1;

use crate::harness::{HOST_IP, Harness, config, container, pod, wait_until};

#[tokio::test(start_paused = true)]
async fn host_network_pods_skip_cni_and_use_the_host_ip() {
    let h = Harness::start().await;
    let mut p = pod("hostnet", vec![container("app")]);
    p.spec.host_network = true;
    let created = h.create_pod(&p);
    wait_until("running", Duration::from_secs(10), || {
        h.pod("hostnet")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("hostnet").expect("pod");
    assert_eq!(p.status.pod_ip, HOST_IP);
    assert_eq!(p.status.pod_ips.len(), 1);
    assert!(h.net.setups().is_empty(), "no CNI ADD for hostNetwork");

    h.api
        .delete::<v1::Pod>("default", "hostnet", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("hostnet").is_none()
    })
    .await;
    assert!(
        !h.net.teardowns().contains(&created.metadata.uid),
        "no CNI DEL for hostNetwork"
    );
    h.kubelet.shutdown().await;
}

/// B4 (cutover blocker): the `hostNetwork` flag reaches the runtime's
/// sandbox request (so `rustkube-rt` creates no netns), the pod never touches
/// CNI (`ADD` / `CHECK`-style status / `DEL`), and every node InternalIP is
/// reported as `podIP` / `podIPs` (upstream: dual-stack host IPs, in order)
/// — also after a kubelet restart adopts the running sandbox.
#[tokio::test(start_paused = true)]
async fn host_network_sandbox_request_and_dual_stack_host_ips_survive_restart() {
    const HOST_IP6: &str = "fd00::10";
    let mut cfg = config();
    cfg.internal_ips = vec![HOST_IP.to_owned(), HOST_IP6.to_owned()];
    let mut h = Harness::start_with(cfg).await;
    let mut p = pod("hostnet-ds", vec![container("app")]);
    p.spec.host_network = true;
    p.spec.dns_policy = "ClusterFirstWithHostNet".to_owned();
    let uid = h.create_pod(&p).metadata.uid;
    let host_ips =
        |p: &v1::Pod| -> Vec<String> { p.status.pod_ips.iter().map(|ip| ip.ip.clone()).collect() };
    wait_until("running", Duration::from_secs(10), || {
        h.pod("hostnet-ds")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let req = h.rt.sandbox_request(&uid).expect("sandbox requested");
    assert!(req.host_network, "hostNetwork reaches the runtime: {req:?}");
    assert!(h.rt.sandbox_config(&uid).is_some_and(|c| c.host_network));
    let got = h.pod("hostnet-ds").expect("pod");
    assert_eq!(got.status.pod_ip, HOST_IP);
    assert_eq!(host_ips(&got), [HOST_IP, HOST_IP6]);
    assert_eq!(got.status.host_ip, HOST_IP);
    assert!(h.net.setups().is_empty(), "no CNI ADD for hostNetwork");
    assert!(!h.net.attached().contains(&uid), "no CNI attachment");

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let got = h.pod("hostnet-ds").expect("pod");
    assert_eq!(got.status.phase, "Running");
    assert_eq!(got.status.pod_ip, HOST_IP, "adopted: still the node IP");
    assert_eq!(host_ips(&got), [HOST_IP, HOST_IP6]);
    assert!(h.net.setups().is_empty(), "no CNI ADD after a restart");
    assert_eq!(h.rt.sandbox_uids(), std::slice::from_ref(&uid));
    assert_eq!(
        h.ops_matching("start app#").len(),
        1,
        "sandbox + container adopted, not recreated"
    );

    h.api
        .delete::<v1::Pod>("default", "hostnet-ds", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("hostnet-ds").is_none()
    })
    .await;
    assert!(
        !h.net.teardowns().contains(&uid),
        "no CNI DEL for hostNetwork"
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cni_pods_get_a_pod_ip_and_are_detached_on_deletion() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("cni", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(10), || {
        h.pod("cni").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let p = h.pod("cni").expect("pod");
    assert!(p.status.pod_ip.starts_with("10.88."));
    assert_eq!(h.net.setups(), vec![uid.clone()]);
    assert!(h.net.attached().contains(&uid));
    h.api
        .delete::<v1::Pod>("default", "cni", Some(1))
        .expect("delete");
    wait_until("deleted", Duration::from_secs(10), || {
        h.pod("cni").is_none()
    })
    .await;
    assert!(!h.net.attached().contains(&uid));
    assert!(h.net.teardowns().contains(&uid));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn cni_failure_cleans_up_the_sandbox_and_retries_with_back_off() {
    let h = Harness::start().await;
    h.net.fail_setups(2);
    let created = h.create_pod(&pod("flaky-net", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    wait_until("running", Duration::from_secs(120), || {
        h.pod("flaky-net")
            .is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert_eq!(h.net.setups().len(), 3);
    assert_eq!(
        h.net.teardowns().iter().filter(|u| **u == uid).count(),
        2,
        "every failed ADD is followed by DEL"
    );
    let removes = h.ops_matching(&format!("remove_sandbox {uid}"));
    assert_eq!(removes.len(), 2, "failed sandboxes are removed");
    let creates = h.ops_matching(&format!("create_sandbox {uid}"));
    assert_eq!(creates.len(), 3);
    let gaps: Vec<u64> = creates
        .windows(2)
        .map(|w| w[1].at.duration_since(w[0].at).as_secs())
        .collect();
    assert_eq!(gaps, vec![10, 20], "sandbox retries back off");
    assert!(h.has_event(
        "FailedCreatePodSandBox",
        "failed to setup network for sandbox"
    ));
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn sandbox_and_volume_failures_are_retried() {
    let h = Harness::start().await;
    h.rt.fail_sandbox_creates(1);
    h.vols.fail_setups(1);
    h.create_pod(&pod("retry", vec![container("app")]));
    wait_until("running", Duration::from_secs(120), || {
        h.pod("retry").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    assert!(h.has_event("FailedMount", "injected volume setup failure"));
    assert!(h.has_event(
        "FailedCreatePodSandBox",
        "injected sandbox creation failure"
    ));
    h.kubelet.shutdown().await;
}
