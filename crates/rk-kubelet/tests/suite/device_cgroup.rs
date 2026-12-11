//! F-301 s1b: the runtime's device cgroup state is a node condition
//! (`DeviceCgroupUnavailable`, one kubelet-owned copy that follows the
//! runtime both ways), and a start the runtime refuses for a `hostPath`
//! device bind without the device program is reported as its own Warning
//! event with the container waiting in `CreateContainerError`.

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_kubelet::events::reason::DEVICE_CGROUP_UNAVAILABLE;
use rk_kubelet::runtime::{
    DEVICE_CGROUP_CONDITION, DEVICE_CGROUP_CONDITION_ATTACHED, DEVICE_CGROUP_CONDITION_MISSING,
};

use crate::harness::{Harness, NODE, container, pod, wait_until, waiting_reason};

/// `(status, reason)` of the node's only `DeviceCgroupUnavailable` entry;
/// panics on a duplicate.
fn node_condition(h: &Harness) -> Option<(String, String)> {
    let n = h.api.get::<v1::Node>("", NODE)?;
    let all: Vec<_> = n
        .status
        .conditions
        .iter()
        .filter(|c| c.type_ == DEVICE_CGROUP_CONDITION)
        .map(|c| (c.status.clone(), c.reason.clone()))
        .collect();
    assert!(
        all.len() <= 1,
        "one {DEVICE_CGROUP_CONDITION} entry: {all:?}"
    );
    all.into_iter().next()
}

#[tokio::test(start_paused = true)]
async fn device_cgroup_condition_follows_the_runtime() {
    let h = Harness::start().await;
    h.rt.set_device_cgroup(Some(false));
    wait_until("condition True", Duration::from_secs(120), || {
        node_condition(&h)
            == Some((
                "True".to_owned(),
                DEVICE_CGROUP_CONDITION_MISSING.to_owned(),
            ))
    })
    .await;
    h.rt.set_device_cgroup(Some(true));
    wait_until("condition False", Duration::from_secs(120), || {
        node_condition(&h)
            == Some((
                "False".to_owned(),
                DEVICE_CGROUP_CONDITION_ATTACHED.to_owned(),
            ))
    })
    .await;
    // No answer this time: the last status stays, still one copy.
    h.rt.set_device_cgroup(None);
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(
        node_condition(&h),
        Some((
            "False".to_owned(),
            DEVICE_CGROUP_CONDITION_ATTACHED.to_owned()
        ))
    );
    h.kubelet.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn refused_device_bind_is_its_own_event_and_create_container_error() {
    let h = Harness::start().await;
    // Refused until cleared below (the not-ready retries are fast), so the
    // waiting reason is reported while the refusal lasts.
    h.rt.refuse_starts_device_cgroup("app", u32::MAX);
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("refusal event", Duration::from_secs(60), || {
        h.has_event(DEVICE_CGROUP_UNAVAILABLE, "device cgroup")
    })
    .await;
    let mut seen = Vec::new();
    wait_until("CreateContainerError", Duration::from_secs(120), || {
        let w = h.pod("web").and_then(|p| waiting_reason(&p, "app"));
        if seen.last() != Some(&w) {
            println!("waiting reason of app: {w:?}");
            seen.push(w.clone());
        }
        w.as_deref() == Some("CreateContainerError")
    })
    .await;
    assert!(
        !h.has_event("Failed", "device cgroup"),
        "reported as {DEVICE_CGROUP_UNAVAILABLE}, not as a generic Failed"
    );
    // The refusal is not sticky: once the runtime can attach, a retry runs it.
    h.rt.refuse_starts_device_cgroup("app", 0);
    wait_until("retried and running", Duration::from_secs(900), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    h.kubelet.shutdown().await;
}
