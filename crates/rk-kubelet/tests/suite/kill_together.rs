//! Upstream v1.38 (kubernetes#142842): containers that must be restarted
//! while their pod goes on are stopped at the same time, so a slow one delays
//! no other one.

use std::collections::BTreeMap;
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_kubelet::fake::ContainerScript;

use crate::harness::{Harness, container, pod, wait_until};
use crate::termination::{running, with_pre_stop};

const DRAIN: Duration = Duration::from_secs(20);

/// A two-container pod whose `preStop` hooks each take [`DRAIN`] of a 60 s
/// grace.
fn draining_pod(h: &Harness) -> v1::Pod {
    let app = |name: &str| {
        h.rt.script(
            name,
            ContainerScript::default().with_exec(|_| (DRAIN, 0, String::new())),
        );
        with_pre_stop(container(name), &["/bin/drain"])
    };
    let mut p = pod("web", vec![app("a"), app("b")]);
    p.spec.termination_grace_period_seconds = Some(60);
    p
}

/// Both hooks ran, at the same time, and both containers are replaced.
async fn assert_stopped_together(h: &Harness, uid: &str) {
    wait_until("both replaced", Duration::from_secs(90), || {
        ["a", "b"].iter().all(|name| {
            h.containers_named(uid, name)
                .iter()
                .any(|c| c.attempt == 1 && c.is_running())
        })
    })
    .await;
    for op in ["exec a /bin/drain", "stop a#0"] {
        let of = |op: &str| h.ops_matching(op)[0].at;
        let (a, b) = (of(op), of(&op.replacen(" a", " b", 1)));
        let apart = a.max(b).duration_since(a.min(b));
        assert!(
            apart < Duration::from_secs(1),
            "{op}: {apart:?} apart: {:?}",
            h.rt.op_names()
        );
    }
}

#[tokio::test(start_paused = true)]
async fn changed_containers_are_stopped_together() {
    let h = Harness::start().await;
    let uid = h.create_pod(&draining_pod(&h)).metadata.uid;
    running(&h, "web").await;
    let mut p = h.pod("web").expect("pod");
    for c in p.spec.containers.iter_mut().flatten() {
        c.image = format!("registry.local/{}:2.0", c.name);
    }
    h.api.force_update(&p).expect("update");
    assert_stopped_together(&h, &uid).await;
    h.kubelet.shutdown().await;
}

/// A resize whose policy restarts both containers.
#[tokio::test(start_paused = true)]
async fn containers_restarted_by_a_resize_are_stopped_together() {
    let h = Harness::start().await;
    let mut p = draining_pod(&h);
    let sized = |memory: &str| {
        let list = BTreeMap::from([(
            "memory".to_owned(),
            Quantity::parse(memory).expect("quantity"),
        )]);
        v1::ResourceRequirements {
            requests: Some(list.clone()),
            limits: Some(list),
            ..v1::ResourceRequirements::default()
        }
    };
    for c in p.spec.containers.iter_mut().flatten() {
        c.resources = sized("100Mi");
        c.resize_policy = vec![v1::ContainerResizePolicy {
            resource_name: "memory".to_owned(),
            restart_policy: "RestartContainer".to_owned(),
        }];
    }
    let uid = h.create_pod(&p).metadata.uid;
    running(&h, "web").await;
    let mut p = h.pod("web").expect("pod");
    for c in p.spec.containers.iter_mut().flatten() {
        c.resources = sized("200Mi");
    }
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("resize");
    assert_stopped_together(&h, &uid).await;
    h.kubelet.shutdown().await;
}
