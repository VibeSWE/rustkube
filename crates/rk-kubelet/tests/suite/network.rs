//! `hostNetwork` (CNI skipped) vs CNI pods, and cleanup on sandbox /
//! network / volume setup failures with back-off retries.

use std::time::Duration;

use rk_api_core::core_v1 as v1;

use crate::harness::{HOST_IP, Harness, container, pod, wait_until};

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
