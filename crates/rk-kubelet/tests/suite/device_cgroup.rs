//! F-301 s1b: the runtime's device cgroup state is a node condition
//! (`DeviceCgroupUnavailable`, one kubelet-owned copy that follows the
//! runtime both ways), and a start the runtime refuses for a `hostPath`
//! device bind without the device program is reported as its own Warning
//! event (`DeviceCgroupUnavailable`, never a generic `Failed`).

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
async fn refused_device_bind_is_its_own_event() {
    let h = Harness::start().await;
    // Three refusals, then the runtime can attach.
    h.rt.refuse_starts_device_cgroup("app", 3);
    h.create_pod(&pod("web", vec![container("app")]));
    wait_until("refusal event", Duration::from_secs(60), || {
        h.has_event(DEVICE_CGROUP_UNAVAILABLE, "device cgroup")
    })
    .await;
    assert!(
        !h.has_event("Failed", "device cgroup"),
        "reported as {DEVICE_CGROUP_UNAVAILABLE}, not as a generic Failed"
    );
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        h.pod("web")
            .and_then(|p| waiting_reason(&p, "app"))
            .as_deref(),
        Some("CreateContainerError")
    );
    // The refusal is not sticky: once the runtime can attach, a retry runs it.
    wait_until("retried and running", Duration::from_secs(900), || {
        h.pod("web").is_some_and(|p| p.status.phase == "Running")
    })
    .await;
    let mut attempts = h.ops_matching("start_failed app");
    attempts.extend(h.ops_matching("start app#"));
    let gaps: Vec<_> = attempts
        .iter()
        .zip(attempts.iter().skip(1))
        .map(|(a, b)| b.at.duration_since(a.at).as_secs())
        .collect();
    assert_eq!(gaps, [10, 20, 40], "{attempts:?}");
    h.kubelet.shutdown().await;
}
