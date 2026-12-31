//! Build-graph node `rk-kubelet-advanced`: native sidecar termination
//! ordering, in-place pod resize, node-pressure eviction, ephemeral
//! containers and user namespaces — the kubelet against fakes on paused
//! tokio time. Upstream test names are quoted where a case is a port.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::Quantity;
use rk_kubelet::WorkerStage;
use rk_kubelet::checkpoint::CheckpointDir;
use rk_kubelet::error::Result;
use rk_kubelet::eviction::{
    EvictionConfig, Observation, PodUsage, Signal, Summary, SummaryProvider, parse_thresholds,
};
use rk_kubelet::fake::ContainerScript;
use rk_kubelet::node_shutdown::{ChannelShutdownSource, NodeShutdownConfig, NodeShutdownPhase};

use crate::harness::{
    Harness, NS, condition, config, container, exec_handler, exec_probe, pod, status_of, wait_until,
};

const MI: i64 = 1 << 20;
const GI: i64 = 1 << 30;

fn q(s: &str) -> Quantity {
    Quantity::parse(s).expect("quantity")
}

fn list(cpu: &str, mem: &str) -> Option<BTreeMap<String, Quantity>> {
    let mut m = BTreeMap::new();
    if !cpu.is_empty() {
        m.insert("cpu".to_owned(), q(cpu));
    }
    if !mem.is_empty() {
        m.insert("memory".to_owned(), q(mem));
    }
    (!m.is_empty()).then_some(m)
}

/// Container with `requests == limits`.
fn sized(name: &str, cpu: &str, mem: &str) -> v1::Container {
    let mut c = container(name);
    c.resources.requests = list(cpu, mem);
    c.resources.limits = list(cpu, mem);
    c
}

fn sidecar(name: &str) -> v1::Container {
    v1::Container {
        restart_policy: Some("Always".to_owned()),
        ..container(name)
    }
}

fn with_pre_stop(mut c: v1::Container, cmd: &[&str]) -> v1::Container {
    c.lifecycle = Some(Box::new(v1::Lifecycle {
        pre_stop: Some(Box::new(v1::LifecycleHandler {
            exec: exec_handler(cmd),
            ..v1::LifecycleHandler::default()
        })),
        ..v1::Lifecycle::default()
    }));
    c
}

async fn ready(h: &Harness, name: &str) {
    wait_until("Ready", Duration::from_secs(60), || {
        h.pod(name)
            .is_some_and(|p| condition(&p, "Ready").as_deref() == Some("True"))
    })
    .await;
}

fn op_at(h: &Harness, prefix: &str) -> tokio::time::Instant {
    let ops = h.ops_matching(prefix);
    assert_eq!(
        ops.len(),
        1,
        "exactly one {prefix:?} op: {:?}",
        h.rt.op_names()
    );
    ops.first().expect("one op").at
}

fn cond(p: &v1::Pod, ty: &str) -> Option<v1::PodCondition> {
    p.status.conditions.iter().find(|c| c.type_ == ty).cloned()
}

/// Applies `f` to the pod's spec like an API write would (new generation).
fn update_spec(h: &Harness, name: &str, f: impl FnOnce(&mut v1::PodSpec)) -> v1::Pod {
    let mut p = h.pod(name).expect("pod");
    f(&mut p.spec);
    p.metadata.generation += 1;
    h.api.force_update(&p).expect("update")
}

fn resize(h: &Harness, name: &str, container: &str, cpu: &str, mem: &str) -> v1::Pod {
    update_spec(h, name, |spec| {
        for c in spec.containers.iter_mut().flatten() {
            if c.name == container {
                c.resources.requests = list(cpu, mem);
                c.resources.limits = list(cpu, mem);
            }
        }
    })
}

fn limits_of(p: &v1::Pod, name: &str) -> Option<(String, String)> {
    let r = status_of(p, name)?.resources.as_deref()?;
    let l = r.limits.as_ref()?;
    Some((
        l.get("cpu")?.as_str().to_owned(),
        l.get("memory")?.as_str().to_owned(),
    ))
}

fn allocated_cpu(p: &v1::Pod, name: &str) -> Option<String> {
    let a = status_of(p, name)?.allocated_resources.as_ref()?;
    Some(a.get("cpu")?.as_str().to_owned())
}

// ---------------------------------------------------------------------------
// Native sidecars: start ordering and restarts
// ---------------------------------------------------------------------------

/// Upstream e2e_node `container_lifecycle_test.go`: "should launch
/// restartable init containers serially considering the startup probe".
#[tokio::test(start_paused = true)]
async fn sidecars_start_serially_once_their_startup_probe_succeeded() {
    let h = Harness::start().await;
    for name in ["proxy", "agent"] {
        let calls = AtomicU32::new(0);
        h.rt.script(
            name,
            ContainerScript::default().with_exec(move |cmd| {
                if cmd.first().map(String::as_str) == Some("startup") {
                    // The first two startup probes fail.
                    let n = calls.fetch_add(1, AtomicOrdering::SeqCst);
                    return (Duration::ZERO, i32::from(n < 2), String::new());
                }
                (Duration::ZERO, 0, String::new())
            }),
        );
    }
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = ["proxy", "agent"]
        .into_iter()
        .map(|name| {
            let mut c = sidecar(name);
            c.startup_probe = Some(exec_probe(&["startup"], 1, 10));
            c
        })
        .collect();
    h.create_pod(&p);
    ready(&h, "web").await;

    let names = h.rt.op_names();
    let started = |name: &str| {
        let probe = format!("exec {name} startup");
        names
            .iter()
            .enumerate()
            .filter(|(_, o)| o.starts_with(&probe))
            .nth(2)
            .map(|(i, _)| i)
            .expect("third startup probe (the first success)")
    };
    let start = |name: &str| {
        let op = format!("start {name}#0");
        names
            .iter()
            .position(|o| o.starts_with(&op))
            .expect("container started")
    };
    assert!(start("proxy") < started("proxy"), "{names:?}");
    assert!(started("proxy") < start("agent"), "{names:?}");
    assert!(started("agent") < start("app"), "{names:?}");
    let p = h.pod("web").expect("pod");
    for name in ["proxy", "agent"] {
        let st = status_of(&p, name).expect("sidecar status");
        assert_eq!(st.started, Some(true));
        assert!(st.state.running.is_some() && st.ready);
        assert_eq!(st.restart_count, 0);
    }
    assert_eq!(condition(&p, "Initialized").as_deref(), Some("True"));
    h.kubelet.shutdown().await;
}

/// Upstream e2e_node (pod `restartPolicy: Never`, "a restartable init
/// container starts and exits with exit code 1 continuously"): "should
/// restart a restartable init container after the regular container
/// started" and "should start a regular container".
#[tokio::test(start_paused = true)]
async fn a_crashing_sidecar_is_restarted_while_the_pod_runs_under_restart_policy_never() {
    let h = Harness::start().await;
    h.rt.script(
        "proxy",
        ContainerScript::exits_after(Duration::from_secs(5), 1),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.restart_policy = "Never".to_owned();
    p.spec.init_containers = vec![sidecar("proxy")];
    h.create_pod(&p);
    wait_until("sidecar restarted twice", Duration::from_secs(300), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "proxy").is_some_and(|s| s.restart_count >= 2)
                && status_of(&p, "app").is_some_and(|s| s.state.running.is_some())
        })
    })
    .await;

    let p = h.pod("web").expect("pod");
    assert_eq!(p.status.phase, "Running");
    assert_eq!(status_of(&p, "app").map(|s| s.restart_count), Some(0));
    let names = h.rt.op_names();
    let starts = |name: &str| {
        let op = format!("start {name}#");
        names
            .iter()
            .enumerate()
            .filter(|(_, o)| o.starts_with(&op))
            .map(|(i, _)| i)
            .collect::<Vec<_>>()
    };
    let (proxy, app) = (starts("proxy"), starts("app"));
    assert_eq!(app.len(), 1, "the app is never restarted: {names:?}");
    assert!(proxy.len() >= 3, "{names:?}");
    assert!(proxy.first() < app.first(), "{names:?}");
    assert!(proxy.last() > app.first(), "{names:?}");
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Native sidecars: termination ordering
// ---------------------------------------------------------------------------

/// Upstream e2e_node `container_lifecycle_test.go`: "should terminate
/// sidecars in reverse order after all main containers have exited".
#[tokio::test(start_paused = true)]
async fn sidecars_terminate_in_reverse_order_after_all_main_containers_exited() {
    let h = Harness::start().await;
    let slow = |secs| ContainerScript {
        sigterm_exit_after: Some(Duration::from_secs(secs)),
        ..ContainerScript::default()
    };
    h.rt.script("app", slow(3));
    h.rt.script("app2", slow(5));
    for s in ["s1", "s2", "s3"] {
        h.rt.script(s, slow(1));
    }
    let mut p = pod("web", vec![container("app"), container("app2")]);
    p.spec.init_containers = vec![sidecar("s1"), sidecar("s2"), sidecar("s3")];
    p.spec.termination_grace_period_seconds = Some(60);
    h.create_pod(&p);
    ready(&h, "web").await;

    h.api.delete::<v1::Pod>(NS, "web", None).expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;

    // Main containers are signalled together, at once.
    let t0 = op_at(&h, "stop app#0");
    assert_eq!(op_at(&h, "stop app2#0"), t0);
    // Sidecars: only after *every* main container exited, last one first,
    // each waiting for the sidecar declared after it.
    let main_gone = op_at(&h, "exited app2#0");
    assert_eq!(main_gone - t0, Duration::from_secs(5));
    assert_eq!(op_at(&h, "stop s3#0"), main_gone);
    assert_eq!(op_at(&h, "stop s2#0"), op_at(&h, "exited s3#0"));
    assert_eq!(op_at(&h, "stop s1#0"), op_at(&h, "exited s2#0"));
    assert_eq!(op_at(&h, "exited s1#0") - t0, Duration::from_secs(8));
    // The sidecars get what is left of the pod's grace period.
    assert!(
        h.op_index("stop s3#0 grace=55s").is_some(),
        "{:?}",
        h.rt.op_names()
    );
    assert!(
        h.op_index("stop s1#0 grace=53s").is_some(),
        "{:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// Upstream e2e_node: "should call sidecar container PreStop hook
/// simultaneously" — every preStop hook (main and sidecar) starts as soon
/// as termination begins; only the sidecar's SIGTERM waits for its turn.
#[tokio::test(start_paused = true)]
async fn sidecar_pre_stop_hooks_run_at_once_but_the_stop_waits_for_main() {
    let h = Harness::start().await;
    h.rt.script(
        "app",
        ContainerScript {
            sigterm_exit_after: Some(Duration::from_secs(4)),
            ..ContainerScript::default()
        },
    );
    h.rt.script(
        "proxy",
        ContainerScript::default().with_exec(|_| (Duration::from_secs(1), 0, String::new())),
    );
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![with_pre_stop(sidecar("proxy"), &["/bin/drain"])];
    h.create_pod(&p);
    ready(&h, "web").await;

    h.api.delete::<v1::Pod>(NS, "web", None).expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;

    let t0 = op_at(&h, "stop app#0");
    assert_eq!(
        op_at(&h, "exec proxy /bin/drain"),
        t0,
        "hook starts immediately"
    );
    assert_eq!(
        op_at(&h, "stop proxy#0") - t0,
        Duration::from_secs(4),
        "stop waits for app"
    );
    assert!(h.has_event("Killing", "Stopping container proxy"));
    h.kubelet.shutdown().await;
}

/// Upstream e2e_node: "should terminate sidecars simultaneously if prestop
/// doesn't exit" / `TestTerminationOrderingObeysGrace`: a main container
/// that outlives the grace period never blocks the sidecars past it.
#[tokio::test(start_paused = true)]
async fn sidecars_are_stopped_when_the_grace_period_expires() {
    let h = Harness::start().await;
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let mut p = pod("web", vec![container("app")]);
    p.spec.init_containers = vec![sidecar("s1"), sidecar("s2")];
    p.spec.termination_grace_period_seconds = Some(10);
    h.create_pod(&p);
    ready(&h, "web").await;

    h.api.delete::<v1::Pod>(NS, "web", None).expect("delete");
    wait_until("deleted", Duration::from_secs(120), || {
        h.pod("web").is_none()
    })
    .await;

    let t0 = op_at(&h, "stop app#0");
    // Both sidecars give up waiting at the deadline and get the minimal 2 s.
    for s in ["stop s1#0 grace=2s", "stop s2#0 grace=2s"] {
        assert_eq!(op_at(&h, s) - t0, Duration::from_secs(10));
    }
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// In-place pod resize
// ---------------------------------------------------------------------------

/// Upstream e2e `pod_resize.go`: "Guaranteed QoS pod, one container -
/// increase CPU & memory" — the container is resized without a restart.
#[tokio::test(start_paused = true)]
async fn in_place_resize_updates_the_running_container_without_restart() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![sized("c1", "100m", "100Mi")]));
    let uid = created.metadata.uid.clone();
    ready(&h, "web").await;
    let before = h.pod("web").unwrap();
    assert_eq!(
        limits_of(&before, "c1"),
        Some(("100m".into(), "100Mi".into()))
    );
    assert_eq!(allocated_cpu(&before, "c1").as_deref(), Some("100m"));
    let id = status_of(&before, "c1").unwrap().container_id.clone();

    let updated = resize(&h, "web", "c1", "200m", "200Mi");
    wait_until("actuated", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| limits_of(&p, "c1") == Some(("200m".into(), "200Mi".into())))
    })
    .await;
    let p = h.pod("web").unwrap();
    // The cgroup was rewritten in place: same container, never restarted.
    assert_eq!(
        h.ops_matching("update c1#0")
            .first()
            .map(|o| o.op.clone())
            .as_deref(),
        Some("update c1#0 memory=209715200 cpu=20000/100000 shares=204")
    );
    let st = status_of(&p, "c1").unwrap();
    assert_eq!(st.container_id, id);
    assert_eq!(st.restart_count, 0);
    assert_eq!(h.containers_named(&uid, "c1").len(), 1);
    assert!(h.op_index("stop c1#0").is_none());
    assert_eq!(allocated_cpu(&p, "c1").as_deref(), Some("200m"));
    assert_eq!(p.status.qos_class, "Guaranteed");
    // No resize condition is left, and the status observed the new generation.
    assert_eq!(cond(&p, "PodResizePending"), None);
    assert_eq!(cond(&p, "PodResizeInProgress"), None);
    assert_eq!(p.status.observed_generation, updated.metadata.generation);
    let started = format!(
        "Pod resize started: {{\"containers\":[{{\"name\":\"c1\",\"resources\":{{\"limits\":\
         {{\"cpu\":\"200m\",\"memory\":\"200Mi\"}},\"requests\":{{\"cpu\":\"200m\",\"memory\":\
         \"200Mi\"}}}}}}],\"generation\":{}}}",
        updated.metadata.generation
    );
    assert!(h.has_event("ResizeStarted", &started), "{:?}", h.events());
    assert!(h.has_event("ResizeCompleted", "Pod resize completed: {"));
    // The allocation manager accounts the new requests.
    assert_eq!(h.kubelet.allocation().admitted_total(), (200, 200 * MI));
    h.kubelet.shutdown().await;
}

/// Upstream e2e: "Burstable QoS pod, one container with cpu & memory
/// requests + limits - decrease memory limit, RestartContainer policy" and
/// `TestComputePodActionsForPodResize` "Update container memory resources
/// with Restart policy for memory" / "…CPU (NotRequired)".
#[tokio::test(start_paused = true)]
async fn resize_policy_restart_container_restarts_only_for_that_resource() {
    let h = Harness::start().await;
    let mut c = sized("c1", "100m", "100Mi");
    c.resize_policy = vec![
        v1::ContainerResizePolicy {
            resource_name: "cpu".to_owned(),
            restart_policy: "NotRequired".to_owned(),
        },
        v1::ContainerResizePolicy {
            resource_name: "memory".to_owned(),
            restart_policy: "RestartContainer".to_owned(),
        },
    ];
    h.create_pod(&pod("web", vec![c, sized("c2", "100m", "100Mi")]));
    ready(&h, "web").await;

    // CPU only: in place.
    resize(&h, "web", "c1", "300m", "100Mi");
    wait_until("cpu actuated", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| limits_of(&p, "c1") == Some(("300m".into(), "100Mi".into())))
    })
    .await;
    assert!(
        h.op_index("stop c1#0").is_none(),
        "cpu resize must not restart"
    );

    // Memory: the policy demands a restart — of c1 only.
    resize(&h, "web", "c1", "300m", "256Mi");
    wait_until("restarted", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
                && limits_of(&p, "c1") == Some(("300m".into(), "256Mi".into()))
        })
    })
    .await;
    assert!(h.has_event("Killing", "Container c1 resize requires restart"));
    let p = h.pod("web").unwrap();
    assert_eq!(status_of(&p, "c2").unwrap().restart_count, 0);
    assert!(h.op_index("stop c2#0").is_none());
    // The new incarnation was created with the new limits (no in-place
    // update of memory was ever attempted).
    assert!(
        h.rt.op_names()
            .iter()
            .all(|o| !o.contains("memory=268435456"))
    );
    wait_until("no condition", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_none())
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Upstream `TestHandlePodResourcesResize` "Request CPU increase beyond
/// current capacity - expect Deferred" + the e2e "pod-resize-deferred" flow:
/// the pod keeps running with its allocation, and the resize is admitted as
/// soon as the node has room.
#[tokio::test(start_paused = true)]
async fn resize_that_does_not_fit_is_deferred_until_the_node_has_room() {
    let h = Harness::start().await;
    h.create_pod(&pod("a", vec![sized("c1", "500m", "100Mi")]));
    h.create_pod(&pod("b", vec![sized("c1", "1000m", "100Mi")]));
    ready(&h, "a").await;
    ready(&h, "b").await;

    resize(&h, "a", "c1", "1500m", "100Mi");
    wait_until("pending", Duration::from_secs(30), || {
        h.pod("a")
            .is_some_and(|p| cond(&p, "PodResizePending").is_some())
    })
    .await;
    let p = h.pod("a").unwrap();
    let c = cond(&p, "PodResizePending").unwrap();
    assert_eq!((c.status.as_str(), c.reason.as_str()), ("True", "Deferred"));
    assert_eq!(
        c.message,
        "Node didn't have enough resource: cpu, requested: 1500, used: 1000, capacity: 2000"
    );
    assert_eq!(c.observed_generation, p.metadata.generation);
    // Nothing was actuated: the container still runs with its allocation.
    assert_eq!(allocated_cpu(&p, "c1").as_deref(), Some("500m"));
    assert_eq!(limits_of(&p, "c1"), Some(("500m".into(), "100Mi".into())));
    assert!(h.ops_matching("update c1#0").is_empty());
    assert!(h.has_event("ResizeDeferred", "Pod resize OutOfcpu: {"));
    assert_eq!(h.kubelet.allocation().admitted_total().0, 1500);

    // Room appears: the deferred resize is retried and goes through.
    h.api.delete::<v1::Pod>(NS, "b", Some(0)).expect("delete");
    wait_until("resized", Duration::from_secs(60), || {
        h.pod("a").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("1500m".into(), "100Mi".into()))
                && cond(&p, "PodResizePending").is_none()
        })
    })
    .await;
    assert_eq!(
        status_of(&h.pod("a").unwrap(), "c1").unwrap().restart_count,
        0
    );
    h.kubelet.shutdown().await;
}

/// Extended E2E `sig-node` deferred-resize retry scenario
/// (`pod_resize.go` `pod-resize-retry-deferred-test-2`): the central queue
/// admits high-priority pod2 ahead of Guaranteed pod3, then Guaranteed pod3
/// ahead of older Burstable pod4, wakes the accepted pod worker immediately
/// (without waiting for its resync timer), and clears entries on revert.
#[tokio::test(start_paused = true)]
async fn deferred_resize_retry_queue_orders_priority_qos_and_wakes_workers() {
    let mut cfg = config();
    cfg.resources.cpu_millis = 2000;
    cfg.resources.pods = 16;
    let h = Harness::start_with(cfg).await;
    h.create_pod(&pod("pod1", vec![sized("c1", "1200m", "100Mi")]));
    let mut p2 = pod("pod2", vec![sized("c1", "100m", "100Mi")]);
    p2.spec.priority = Some(1000);
    h.create_pod(&p2);
    let mut p3 = pod("pod3", vec![sized("c1", "100m", "100Mi")]);
    p3.spec.priority = Some(0);
    h.create_pod(&p3);
    let mut p4c = sized("c1", "100m", "100Mi");
    p4c.resources
        .limits
        .get_or_insert_with(BTreeMap::new)
        .insert("memory".to_owned(), q("200Mi"));
    let mut p4 = pod("pod4", vec![p4c]);
    p4.spec.priority = Some(0);
    h.create_pod(&p4);
    let mut p5c = sized("c1", "200m", "100Mi");
    p5c.resources.limits = list("300m", "150Mi");
    let mut p5 = pod("pod5", vec![p5c]);
    p5.spec.priority = Some(-1);
    h.create_pod(&p5);
    for name in ["pod1", "pod2", "pod3", "pod4", "pod5"] {
        ready(&h, name).await;
    }
    assert_eq!(h.pod("pod3").unwrap().status.qos_class, "Guaranteed");
    assert_eq!(h.pod("pod4").unwrap().status.qos_class, "Burstable");

    let cpu_resize = |name: &str, cpu: &str| {
        update_spec(&h, name, |spec| {
            for c in spec.containers.iter_mut().flatten() {
                c.resources
                    .requests
                    .get_or_insert_with(BTreeMap::new)
                    .insert("cpu".to_owned(), q(cpu));
                c.resources
                    .limits
                    .get_or_insert_with(BTreeMap::new)
                    .insert("cpu".to_owned(), q(cpu));
            }
        });
    };
    // Defer pod4 (oldest), pod3 (Guaranteed), pod2 (priority 1000) and pod5
    // (lowest priority) while pod1 occupies 1200m.
    cpu_resize("pod4", "750m");
    wait_until("pod4 pending", Duration::from_secs(30), || {
        cond(&h.pod("pod4").unwrap(), "PodResizePending").is_some_and(|c| c.reason == "Deferred")
    })
    .await;
    cpu_resize("pod3", "750m");
    wait_until("pod3 pending", Duration::from_secs(30), || {
        cond(&h.pod("pod3").unwrap(), "PodResizePending").is_some_and(|c| c.reason == "Deferred")
    })
    .await;
    cpu_resize("pod2", "1000m");
    wait_until("pod2 pending", Duration::from_secs(30), || {
        cond(&h.pod("pod2").unwrap(), "PodResizePending").is_some_and(|c| c.reason == "Deferred")
    })
    .await;
    cpu_resize("pod5", "900m");
    wait_until("pod5 pending", Duration::from_secs(30), || {
        cond(&h.pod("pod5").unwrap(), "PodResizePending").is_some_and(|c| c.reason == "Deferred")
    })
    .await;
    wait_until(
        "four deferred resizes queued",
        Duration::from_secs(30),
        || h.kubelet.allocation().pending_resize_count() == 4,
    )
    .await;

    // Deleting pod1 frees capacity: high-priority pod2 must win ahead of
    // Guaranteed pod3 and older Burstable pod4, and its worker must wake and
    // actuate well before the pod resync timer would fire.
    h.api
        .delete::<v1::Pod>(NS, "pod1", Some(0))
        .expect("delete");
    wait_until("pod2 resized and woken", Duration::from_secs(5), || {
        h.pod("pod2").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("1".into(), "100Mi".into()))
                && cond(&p, "PodResizePending").is_none()
        })
    })
    .await;
    let p2 = h.pod("pod2").unwrap();
    assert_eq!(allocated_cpu(&p2, "c1").as_deref(), Some("1"));
    assert_eq!(
        allocated_cpu(&h.pod("pod3").unwrap(), "c1").as_deref(),
        Some("100m")
    );
    assert!(cond(&h.pod("pod3").unwrap(), "PodResizePending").is_some());
    assert!(cond(&h.pod("pod4").unwrap(), "PodResizePending").is_some());
    assert!(cond(&h.pod("pod5").unwrap(), "PodResizePending").is_some());
    assert_eq!(h.kubelet.allocation().pending_resize_count(), 3);
    assert!(h.has_event("ResizeDeferred", "Pod resize OutOfcpu: {"));
    assert!(h.has_event("ResizeCompleted", "Pod resize completed: {"));

    // Deleting pod5 frees 200m: Guaranteed pod3 must be admitted ahead of
    // older Burstable pod4; pod4 stays Deferred.
    h.api
        .delete::<v1::Pod>(NS, "pod5", Some(0))
        .expect("delete");
    wait_until("pod3 resized and woken", Duration::from_secs(5), || {
        h.pod("pod3").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("750m".into(), "100Mi".into()))
                && cond(&p, "PodResizePending").is_none()
        })
    })
    .await;
    assert_eq!(
        allocated_cpu(&h.pod("pod4").unwrap(), "c1").as_deref(),
        Some("100m")
    );
    assert!(cond(&h.pod("pod4").unwrap(), "PodResizePending").is_some());
    assert_eq!(h.kubelet.allocation().pending_resize_count(), 1);

    // Reverting pod4's spec to its allocated CPU removes the pending entry
    // and clears PodResizePending.
    cpu_resize("pod4", "100m");
    wait_until("pod4 reverted", Duration::from_secs(30), || {
        let p = h.pod("pod4").unwrap();
        cond(&p, "PodResizePending").is_none() && h.kubelet.allocation().pending_resize_count() == 0
    })
    .await;
    h.kubelet.shutdown().await;
}

/// A runtime that cannot update cgroups in place: no `resources` in the
/// container status (the API server then rejects `pods/resize`), and a
/// resize that still arrives is `Infeasible` (upstream
/// `IsInPlacePodVerticalScalingAllowed`), never applied by a restart.
#[tokio::test(start_paused = true)]
async fn resize_is_infeasible_without_runtime_support() {
    let h = Harness::start().await;
    h.rt.set_resource_update(false);
    h.create_pod(&pod("web", vec![sized("c1", "100m", "100Mi")]));
    ready(&h, "web").await;
    assert!(
        status_of(&h.pod("web").unwrap(), "c1")
            .unwrap()
            .resources
            .is_none()
    );

    resize(&h, "web", "c1", "200m", "100Mi");
    wait_until("pending", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| cond(&p, "PodResizePending").is_some())
    })
    .await;
    let c = cond(&h.pod("web").unwrap(), "PodResizePending").unwrap();
    assert_eq!(c.reason, "Infeasible");
    assert_eq!(
        c.message,
        "In-place pod resize is not supported on this node"
    );
    assert!(h.has_event("ResizeInfeasible", "Pod resize Infeasible: {"));
    assert!(h.op_index("stop c1#0").is_none());
    h.kubelet.shutdown().await;
}

/// Upstream `doPodResizeAction` error path: a failed cgroup update is
/// reported as `PodResizeInProgress` / `Error` and retried.
#[tokio::test(start_paused = true)]
async fn failed_actuation_is_reported_and_retried() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![sized("c1", "100m", "200Mi")]));
    ready(&h, "web").await;
    h.rt.fail_updates("c1", u32::MAX);
    resize(&h, "web", "c1", "100m", "100Mi");
    wait_until("error", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_some_and(|c| c.reason == "Error"))
    })
    .await;
    let p = h.pod("web").unwrap();
    assert!(
        cond(&p, "PodResizeInProgress")
            .unwrap()
            .message
            .contains("below current usage"),
        "{:?}",
        cond(&p, "PodResizeInProgress")
    );
    // Allocated, but not actuated yet.
    assert_eq!(limits_of(&p, "c1"), Some(("100m".into(), "200Mi".into())));
    assert!(h.has_event("ResizeError", "Pod resize error: {"));
    assert_eq!(
        status_of(&p, "c1").unwrap().restart_count,
        0,
        "never applied by a restart"
    );
    // The cause goes away (usage dropped): the next retry actuates.
    h.rt.fail_updates("c1", 0);
    wait_until("retried", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| {
            cond(&p, "PodResizeInProgress").is_none()
                && limits_of(&p, "c1") == Some(("100m".into(), "100Mi".into()))
        })
    })
    .await;
    assert_eq!(
        status_of(&h.pod("web").unwrap(), "c1")
            .unwrap()
            .restart_count,
        0
    );
    h.kubelet.shutdown().await;
}

/// Behaviour across a kubelet restart: the checkpointed allocation is the
/// source of truth (upstream `AddPod`), running containers are adopted
/// untouched, and a deferred resize is still deferred afterwards.
#[tokio::test(start_paused = true)]
async fn allocations_and_pending_resizes_survive_a_kubelet_restart() {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    let mut h = Harness::start_with(cfg).await;
    h.create_pod(&pod("a", vec![sized("c1", "500m", "100Mi")]));
    h.create_pod(&pod("b", vec![sized("c1", "1000m", "100Mi")]));
    ready(&h, "a").await;
    ready(&h, "b").await;
    resize(&h, "a", "c1", "600m", "100Mi");
    wait_until("actuated", Duration::from_secs(30), || {
        h.pod("a")
            .is_some_and(|p| limits_of(&p, "c1") == Some(("600m".into(), "100Mi".into())))
    })
    .await;
    resize(&h, "a", "c1", "1500m", "100Mi");
    wait_until("pending", Duration::from_secs(30), || {
        h.pod("a")
            .is_some_and(|p| cond(&p, "PodResizePending").is_some())
    })
    .await;
    let updates = h.ops_matching("update c1#0").len();

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    let p = h.pod("a").unwrap();
    assert_eq!(
        status_of(&p, "c1").unwrap().restart_count,
        0,
        "adopted, not restarted"
    );
    assert_eq!(allocated_cpu(&p, "c1").as_deref(), Some("600m"));
    assert_eq!(limits_of(&p, "c1"), Some(("600m".into(), "100Mi".into())));
    assert_eq!(cond(&p, "PodResizePending").unwrap().reason, "Deferred");
    assert_eq!(
        h.ops_matching("update c1#0").len(),
        updates,
        "nothing re-actuated"
    );
    assert_eq!(h.kubelet.allocation().admitted_total().0, 1600);
    assert_eq!(h.kubelet.allocation().persist_failures(), 0);
    h.kubelet.shutdown().await;
}

/// Upstream `canAdmitPod` / `rejectPod`: a pod bound to the node that does
/// not fit allocatable never starts and fails with `OutOfcpu`.
#[tokio::test(start_paused = true)]
async fn pods_that_do_not_fit_node_allocatable_are_rejected() {
    let h = Harness::start().await;
    h.create_pod(&pod("big", vec![sized("c1", "1500m", "1Gi")]));
    ready(&h, "big").await;
    let created = h.create_pod(&pod("late", vec![sized("c1", "1000m", "1Gi")]));
    wait_until("rejected", Duration::from_secs(30), || {
        h.pod("late").is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let p = h.pod("late").unwrap();
    assert_eq!(p.status.reason, "OutOfcpu");
    assert_eq!(
        p.status.message,
        "Pod was rejected: Node didn't have enough resource: cpu, requested: 1000, used: 1500, \
         capacity: 2000"
    );
    assert!(h.has_event("OutOfcpu", "Node didn't have enough resource: cpu"));
    let uid = &created.metadata.uid;
    assert!(!h.rt.op_names().contains(&format!("create_sandbox {uid}")));
    // The rejected pod never counted against the node.
    assert_eq!(h.kubelet.allocation().admitted_total(), (1500, GI));
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Node-pressure eviction
// ---------------------------------------------------------------------------

#[derive(Default)]
struct FakeStats(Mutex<Summary>);

impl SummaryProvider for FakeStats {
    fn summary(&self) -> Result<Summary> {
        Ok(self.0.lock().expect("stats lock").clone())
    }
}

impl FakeStats {
    fn set_disk_usage(&self, pod: &str, bytes: u64) {
        self.0.lock().expect("stats lock").pods.insert(
            format!("{NS}/{pod}"),
            PodUsage {
                disk_bytes: Some(bytes),
                ..PodUsage::default()
            },
        );
    }

    fn set_memory_available(&self, bytes: i64) {
        self.0.lock().expect("stats lock").observations.insert(
            Signal::MemoryAvailable,
            Observation {
                available: bytes,
                capacity: 4 * GI,
                time: None,
            },
        );
    }

    fn set_usage(&self, pod: &str, mem: i64) {
        let mem = u64::try_from(mem).expect("non-negative");
        self.0.lock().expect("stats lock").pods.insert(
            format!("{NS}/{pod}"),
            PodUsage {
                memory_working_set: mem,
                containers: vec![("app".to_owned(), mem)],
                ..PodUsage::default()
            },
        );
    }
}

fn local_storage_pod(name: &str, limit: &str) -> v1::Pod {
    let mut c = container("app");
    let mut limits = BTreeMap::new();
    limits.insert("ephemeral-storage".to_owned(), q(limit));
    c.resources.limits = Some(limits);
    pod(name, vec![c])
}

/// Local storage pressure is resolved once a victim's resources are
/// reclaimed. The API can retain the pod far beyond the next sample.
#[tokio::test(start_paused = true)]
async fn local_storage_eviction_continues_after_retained_victim() {
    let interval = Duration::from_secs(5);
    let mut cfg = config();
    cfg.eviction = EvictionConfig {
        thresholds: Vec::new(),
        pressure_transition_period: Duration::from_secs(30),
        max_pod_grace_period: 0,
        monitoring_interval: interval,
        ..EvictionConfig::default()
    };
    let h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);

    h.create_pod(&local_storage_pod("ls-a", "1Mi"));
    h.create_pod(&local_storage_pod("ls-b", "1Mi"));
    ready(&h, "ls-a").await;
    ready(&h, "ls-b").await;
    let uid_a = h.pod("ls-a").expect("ls-a").metadata.uid;
    let uid_b = h.pod("ls-b").expect("ls-b").metadata.uid;

    let over_limit = u64::try_from(4 * MI).expect("positive usage");
    stats.set_disk_usage("ls-a", over_limit);
    wait_until(
        "first local storage victim retained",
        Duration::from_secs(20),
        || h.kubelet.stage(&uid_a) == Some(WorkerStage::Retained),
    )
    .await;
    assert!(
        h.pod("ls-a")
            .expect("retained")
            .metadata
            .deletion_timestamp
            .is_none()
    );
    assert_ne!(h.kubelet.stage(&uid_b), Some(WorkerStage::Retained));
    stats.set_disk_usage("ls-b", over_limit);
    let budget = 3 * interval;
    assert!(budget < rk_kubelet::eviction::POD_CLEANUP_TIMEOUT);
    wait_until(
        "second local storage victim retained before cleanup timeout",
        budget,
        || h.kubelet.stage(&uid_b) == Some(WorkerStage::Retained),
    )
    .await;
    for (name, uid) in [("ls-a", &uid_a), ("ls-b", &uid_b)] {
        wait_until("evicted victim status", Duration::from_secs(15), || {
            h.pod(name).is_some_and(|p| {
                p.status.phase == "Failed"
                    && p.status.reason == "Evicted"
                    && p.metadata.deletion_timestamp.is_none()
            })
        })
        .await;
        assert_eq!(h.kubelet.stage(uid), Some(WorkerStage::Retained));
    }
    h.kubelet.shutdown().await;
}

fn eviction_config() -> rk_kubelet::KubeletConfig {
    let mut cfg = config();
    cfg.eviction = EvictionConfig {
        thresholds: parse_thresholds("memory.available<500Mi", "", "", "").expect("thresholds"),
        pressure_transition_period: Duration::from_secs(30),
        max_pod_grace_period: 0,
        monitoring_interval: Duration::from_secs(10),
        ..EvictionConfig::default()
    };
    cfg
}

fn mem_pod(name: &str, request: &str, limit: &str) -> v1::Pod {
    let mut c = container("app");
    c.resources.requests = list(if request.is_empty() { "" } else { "100m" }, request);
    c.resources.limits = list(if limit.is_empty() { "" } else { "100m" }, limit);
    pod(name, vec![c])
}

fn evicted(h: &Harness) -> Vec<String> {
    let mut v: Vec<(v1::Pod, tokio::time::Instant)> = Vec::new();
    for name in ["best-effort", "burstable", "guaranteed"] {
        if let Some(p) = h.pod(name).filter(|p| p.status.reason == "Evicted") {
            let uid = p.metadata.uid.clone();
            let at =
                h.rt.ops()
                    .into_iter()
                    .find(|o| o.op == format!("remove_sandbox {uid}"))
                    .map_or_else(tokio::time::Instant::now, |o| o.at);
            v.push((p, at));
        }
    }
    v.sort_by_key(|(_, at)| *at);
    v.into_iter().map(|(p, _)| p.metadata.name).collect()
}

/// Exit criterion "node-pressure eviction ordering by QoS": upstream e2e_node
/// `eviction_test.go` "PriorityMemoryEvictionOrdering" /
/// `TestMemoryPressure` — under a hard `memory.available` threshold the
/// kubelet evicts one pod per interval, BestEffort first, then the Burstable
/// pod over its request, and the Guaranteed pod last (never while the
/// others can still be reclaimed).
#[tokio::test(start_paused = true)]
async fn memory_pressure_evicts_one_pod_per_interval_in_qos_order() {
    let h = Harness::start_with(eviction_config()).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);
    h.create_pod(&mem_pod("guaranteed", "1Gi", "1Gi"));
    h.create_pod(&mem_pod("burstable", "100Mi", "1Gi"));
    h.create_pod(&mem_pod("best-effort", "", ""));
    for (name, used) in [
        ("guaranteed", 900),
        ("burstable", 300),
        ("best-effort", 500),
    ] {
        ready(&h, name).await;
        stats.set_usage(name, used * MI);
    }
    // No pressure: several housekeeping passes evict nothing.
    tokio::time::sleep(Duration::from_secs(35)).await;
    assert!(evicted(&h).is_empty());
    assert!(!h.kubelet.health().snapshot().memory_pressure);

    stats.set_memory_available(200 * MI);
    wait_until("first eviction", Duration::from_secs(30), || {
        !evicted(&h).is_empty()
    })
    .await;
    assert_eq!(evicted(&h), ["best-effort"], "exactly one pod per interval");
    assert!(h.kubelet.health().snapshot().memory_pressure);

    let p = h.pod("best-effort").unwrap();
    assert_eq!(p.status.phase, "Failed");
    assert_eq!(
        p.status.message,
        "The node was low on resource: memory. Threshold quantity: 500Mi, available: 200Mi. \
         Container app was using 500Mi, request is 0, has larger consumption of memory. "
    );
    let d = cond(&p, "DisruptionTarget").expect("DisruptionTarget");
    assert_eq!(
        (d.status.as_str(), d.reason.as_str()),
        ("True", "TerminationByKubelet")
    );
    assert_eq!(d.message, p.status.message);
    assert!(h.has_event("Evicted", "The node was low on resource: memory."));
    assert!(h.has_event("EvictionThresholdMet", "Attempting to reclaim memory"));
    // Hard threshold: 1 s grace override, raised to the 2 s minimum.
    assert!(
        h.op_index("stop app#0 grace=2s").is_some(),
        "{:?}",
        h.rt.op_names()
    );
    // The evicted pod stays in the API (Failed); its sandbox is stopped (retained
    // for log retention until the pod itself is deleted).
    assert_eq!(h.rt.sandbox_ready(&p.metadata.uid), Some(false));

    // Pressure persists: the Burstable pod over its request goes next.
    wait_until("second eviction", Duration::from_secs(30), || {
        evicted(&h).len() == 2
    })
    .await;
    assert_eq!(evicted(&h), ["best-effort", "burstable"]);
    assert_eq!(h.pod("guaranteed").unwrap().status.phase, "Running");

    // Pressure relieved: the Guaranteed pod survives; the node condition
    // only clears after the transition period.
    stats.set_memory_available(2 * GI);
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert!(
        h.kubelet.health().snapshot().memory_pressure,
        "transition period"
    );
    tokio::time::sleep(Duration::from_secs(40)).await;
    assert!(!h.kubelet.health().snapshot().memory_pressure);
    assert_eq!(evicted(&h).len(), 2);
    assert_eq!(h.pod("guaranteed").unwrap().status.phase, "Running");
    h.kubelet.shutdown().await;
}

/// Upstream `TestAdmitUnderNodeConditions` through the kubelet: while
/// `MemoryPressure` is reported, a new BestEffort pod is rejected
/// (`Evicted`), a Burstable one is admitted.
#[tokio::test(start_paused = true)]
async fn pods_are_rejected_while_the_node_is_under_pressure() {
    let h = Harness::start_with(eviction_config()).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(100 * MI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);
    wait_until("pressure", Duration::from_secs(30), || {
        h.kubelet.health().snapshot().memory_pressure
    })
    .await;
    h.create_pod(&mem_pod("best-effort", "", ""));
    wait_until("rejected", Duration::from_secs(30), || {
        h.pod("best-effort")
            .is_some_and(|p| p.status.phase == "Failed")
    })
    .await;
    let p = h.pod("best-effort").unwrap();
    assert_eq!(p.status.reason, "Evicted");
    assert_eq!(
        p.status.message,
        "Pod was rejected: The node had condition: [MemoryPressure]. "
    );
    assert!(
        h.rt.sandbox_uids().is_empty(),
        "a rejected pod never starts"
    );

    stats.set_memory_available(2 * GI);
    h.create_pod(&mem_pod("burstable", "100Mi", "1Gi"));
    ready(&h, "burstable").await;
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// Ephemeral containers
// ---------------------------------------------------------------------------

fn add_debugger(h: &Harness, target: &str) -> v1::Pod {
    update_spec(h, "web", |spec| {
        spec.ephemeral_containers.push(v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "debugger".to_owned(),
                image: "registry.local/debug:1.0".to_owned(),
                stdin: true,
                tty: true,
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: target.to_owned(),
        });
    })
}

fn eph_status(p: &v1::Pod) -> Option<&v1::ContainerStatus> {
    p.status
        .ephemeral_container_statuses
        .iter()
        .find(|s| s.name == "debugger")
}

/// Upstream e2e `ephemeral_containers.go` "will start an ephemeral
/// container in an existing pod" + `TestComputePodActions` "ephemeral
/// containers are never restarted".
#[tokio::test(start_paused = true)]
async fn ephemeral_container_starts_once_in_the_running_pod() {
    let h = Harness::start().await;
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    ready(&h, "web").await;
    let app_id = h.containers_named(&uid, "app").first().unwrap().id.clone();

    add_debugger(&h, "app");
    wait_until("debugger running", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.running.is_some()))
    })
    .await;
    let dbg = h.containers_named(&uid, "debugger");
    let dbg = dbg.first().unwrap();
    // Same pod (sandbox), joined to the target's process namespace.
    assert_eq!(dbg.pod_uid, uid);
    let cfg = h.rt.container_config(&dbg.id).unwrap();
    assert_eq!(cfg.pid_target.as_deref(), Some(app_id.as_str()));
    assert!(cfg.tty);
    let p = h.pod("web").unwrap();
    let st = eph_status(&p).unwrap();
    assert!(!st.ready && st.restart_count == 0);
    assert_eq!(st.image, "registry.local/debug:1.0");
    assert!(st.container_id.ends_with(&dbg.id));
    assert!(h.has_event("Started", "Started container debugger"));
    // The app was not touched and the pod stays Ready.
    assert_eq!(status_of(&p, "app").unwrap().restart_count, 0);
    assert_eq!(condition(&p, "Ready").as_deref(), Some("True"));

    // It exits: reported terminated, never restarted — whatever the pod's
    // restartPolicy (Always here).
    h.rt.crash(&dbg.id, 1);
    wait_until("terminated", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.terminated.is_some()))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(h.containers_named(&uid, "debugger").len(), 1);
    assert_eq!(h.ops_matching("start debugger").len(), 1);
    let p = h.pod("web").unwrap();
    assert_eq!(
        eph_status(&p)
            .unwrap()
            .state
            .terminated
            .as_ref()
            .unwrap()
            .exit_code,
        1
    );
    assert_eq!(p.status.phase, "Running");
    h.kubelet.shutdown().await;
}

/// Astra R2 P2-1: `hostPID` (NODE) and `shareProcessNamespace` (POD) take
/// precedence over `targetContainerName` BEFORE the target lookup: with the
/// target exited, the debug container still starts (no
/// `CreateContainerConfigError`) and no `pid_target` reaches the runtime.
#[tokio::test(start_paused = true)]
async fn pod_level_pid_namespace_ignores_an_exited_debug_target() {
    for host_pid in [false, true] {
        let h = Harness::start().await;
        let mut p = pod("web", vec![container("app"), container("keep")]);
        p.spec.restart_policy = "Never".to_owned();
        if host_pid {
            p.spec.host_pid = true;
        } else {
            p.spec.share_process_namespace = Some(true);
        }
        let uid = h.create_pod(&p).metadata.uid;
        ready(&h, "web").await;
        let app_id = h.containers_named(&uid, "app").first().unwrap().id.clone();
        h.rt.crash(&app_id, 0);
        wait_until("target exited", Duration::from_secs(30), || {
            h.pod("web")
                .is_some_and(|p| status_of(&p, "app").is_some_and(|s| s.state.terminated.is_some()))
        })
        .await;

        add_debugger(&h, "app");
        wait_until("debugger running", Duration::from_secs(30), || {
            h.pod("web")
                .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.running.is_some()))
        })
        .await;
        let dbg = h.containers_named(&uid, "debugger");
        let cfg = h.rt.container_config(&dbg.first().unwrap().id).unwrap();
        assert_eq!(cfg.pid_target, None, "hostPID={host_pid}");
        h.kubelet.shutdown().await;
    }
}

/// A runtime that cannot join another container's pid namespace still runs
/// the debugger in the pod (network / volumes), says so, and a running
/// ephemeral container is stopped with the pod.
#[tokio::test(start_paused = true)]
async fn ephemeral_container_without_target_support_warns_and_dies_with_the_pod() {
    let h = Harness::start().await;
    h.rt.set_pid_target(false);
    let created = h.create_pod(&pod("web", vec![container("app")]));
    let uid = created.metadata.uid.clone();
    ready(&h, "web").await;
    add_debugger(&h, "app");
    wait_until("debugger running", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.running.is_some()))
    })
    .await;
    let dbg = h.containers_named(&uid, "debugger");
    assert_eq!(
        h.rt.container_config(&dbg.first().unwrap().id)
            .unwrap()
            .pid_target,
        None
    );
    assert!(h.has_event(
        "TargetContainerUnsupported",
        "runs in its own process namespace"
    ));

    h.api.delete::<v1::Pod>(NS, "web", None).expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    assert!(h.op_index("stop debugger#0").is_some());
    assert!(h.rt.containers().is_empty());
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// User namespaces
// ---------------------------------------------------------------------------

fn userns_pod(name: &str) -> v1::Pod {
    let mut p = pod(name, vec![container("app")]);
    p.spec.host_users = Some(false);
    p
}

/// `hostUsers: false` on a runtime without user namespaces fails closed:
/// the pod is never started on host IDs, and an event says why.
#[tokio::test(start_paused = true)]
async fn host_users_false_fails_closed_without_runtime_support() {
    let h = Harness::start().await;
    let created = h.create_pod(&userns_pod("web"));
    tokio::time::sleep(Duration::from_secs(60)).await;
    let p = h.pod("web").unwrap();
    assert_eq!(p.status.phase, "Pending");
    assert!(
        h.rt.op_names()
            .iter()
            .all(|o| !o.starts_with("create_sandbox"))
    );
    assert!(h.rt.containers().is_empty());
    let needle = "user namespaces are not supported by runtime handler";
    assert!(
        h.has_event("FailedCreatePodSandBox", needle),
        "{:?}",
        h.events()
    );
    assert_eq!(h.kubelet.userns().allocated(), 0);
    // It is still cleaned up normally.
    h.api.delete::<v1::Pod>(NS, "web", Some(0)).expect("delete");
    wait_until("deleted", Duration::from_secs(60), || {
        h.pod("web").is_none()
    })
    .await;
    wait_until("torn down", Duration::from_secs(60), || {
        h.kubelet
            .stage(&created.metadata.uid)
            .is_none_or(|s| s == WorkerStage::Terminated)
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Upstream e2e "should create a user-namespaced pod that fails": the start
/// is counted, and its failure once whichever step failed. Other tests of
/// this process may count too, never less.
#[tokio::test(start_paused = true)]
async fn started_pods_and_their_errors_are_counted() {
    let h = Harness::start().await;
    h.rt.set_user_namespaces(true);
    let m = rk_metrics::global().kubelet();
    let pods = || {
        [
            m.started_pods_total.get(),
            m.started_pods_errors_total.get(),
            m.started_user_namespaced_pods_total.get(),
            m.started_user_namespaced_pods_errors_total.get(),
        ]
    };
    let errors = |name: &str, why: &str| {
        m.started_containers_errors_total
            .get_by_labels([name, why])
            .map_or(0, rk_metrics::Counter::get)
    };
    let grew = |before: [u64; 4], by: [u64; 4]| {
        let now = pods();
        (0..4).all(|i| now[i] >= before[i] + by[i])
    };

    let before = pods();
    let refused = errors("container", "RunContainerError");
    h.rt.fail_starts("app", 1);
    h.create_pod(&userns_pod("bogus"));
    wait_until("container error", Duration::from_secs(30), || {
        grew(before, [1, 0, 1, 1]) && errors("container", "RunContainerError") > refused
    })
    .await;
    ready(&h, "bogus").await;

    // The runtime may report a refused start as exited at once.
    let before = pods();
    let refused = errors("container", "RunContainerError");
    h.rt.fail_starts("app", 0);
    h.rt.roll_back_starts("app", 1);
    h.create_pod(&userns_pod("exited"));
    wait_until("exited container error", Duration::from_secs(30), || {
        grew(before, [1, 0, 1, 1]) && errors("container", "RunContainerError") > refused
    })
    .await;
    ready(&h, "exited").await;

    let before = pods();
    h.rt.fail_sandbox_creates(1);
    h.create_pod(&userns_pod("no-sandbox"));
    ready(&h, "no-sandbox").await;
    assert!(grew(before, [2, 1, 2, 1]), "{before:?} -> {:?}", pods());

    let started = m.started_containers_total.get_by_labels(["container"]);
    assert!(started.is_some_and(|c| c.get() >= 3));
    h.kubelet.shutdown().await;
}

/// Upstream `userns_manager_test.go` through the kubelet: each pod gets its
/// own 65536-ID range, keeps it across a kubelet restart, and the range is
/// released once the pod is torn down.
#[tokio::test(start_paused = true)]
async fn host_users_false_pods_get_a_persistent_id_range() {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    let mut h = Harness::start_with(cfg).await;
    h.rt.set_user_namespaces(true);
    let a = h.create_pod(&userns_pod("a")).metadata.uid;
    ready(&h, "a").await;
    let b = h.create_pod(&userns_pod("b")).metadata.uid;
    ready(&h, "b").await;
    let host = h
        .create_pod(&pod("host", vec![container("app")]))
        .metadata
        .uid;
    ready(&h, "host").await;

    let map_a = h.rt.sandbox_config(&a).unwrap().user_ns.expect("mapping");
    let map_b = h.rt.sandbox_config(&b).unwrap().user_ns.expect("mapping");
    for map in [map_a, map_b] {
        assert_eq!((map.host_start % 65_536, map.length), (0, 65_536));
        assert_ne!(map.host_start, 0, "the host's own IDs");
    }
    assert_ne!(map_a.host_start, map_b.host_start);
    assert_eq!(h.rt.sandbox_config(&host).unwrap().user_ns, None);

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(h.kubelet.userns().get(&a), Some(map_a));
    assert_eq!(h.kubelet.userns().get(&b), Some(map_b));
    assert_eq!(
        h.ops_matching("create_sandbox").len(),
        3,
        "adopted, not recreated"
    );

    h.api.delete::<v1::Pod>(NS, "a", Some(0)).expect("delete");
    wait_until("deleted", Duration::from_secs(60), || h.pod("a").is_none()).await;
    wait_until("released", Duration::from_secs(30), || {
        h.kubelet.userns().get(&a).is_none()
    })
    .await;
    assert_eq!(h.kubelet.userns().get(&b), Some(map_b));
    let c = h.create_pod(&userns_pod("c")).metadata.uid;
    ready(&h, "c").await;
    let map_c = h.rt.sandbox_config(&c).unwrap().user_ns.expect("mapping");
    assert_ne!(map_c.host_start, map_b.host_start);
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// R2 regression tests (Findings 3, 4, 5, 6, 7, 29, 30 & Burstable decrease)
// ---------------------------------------------------------------------------

/// Burstable QoS pod with `requests < limits`: decreasing memory limit under
/// `RestartContainer` policy restarts the container and preserves Burstable QoS.
#[tokio::test(start_paused = true)]
async fn burstable_memory_decrease_with_restart_container_policy() {
    let h = Harness::start().await;
    let mut c = container("c1");
    c.resources.requests = list("100m", "100Mi");
    c.resources.limits = list("300m", "256Mi");
    c.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "memory".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    h.create_pod(&pod("web", vec![c]));
    ready(&h, "web").await;
    assert_eq!(h.pod("web").unwrap().status.qos_class, "Burstable");

    update_spec(&h, "web", |spec| {
        let c1 = &mut spec.containers.as_mut().unwrap()[0];
        c1.resources.limits = list("300m", "128Mi");
    });
    wait_until("restarted decrease", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
                && limits_of(&p, "c1") == Some(("300m".into(), "128Mi".into()))
        })
    })
    .await;
    assert_eq!(h.pod("web").unwrap().status.qos_class, "Burstable");
    h.kubelet.shutdown().await;
}

/// Finding 3: adoption must NEVER seed unknown `actuated` from the desired
/// spec — when the actuated checkpoint is absent, the kubelet reconciles
/// against the runtime before reporting `status.containerStatuses[].resources`.
#[tokio::test(start_paused = true)]
async fn adoption_reconciles_unknown_actuated_resources_instead_of_seeding_desired() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    h.create_pod(&pod("web", vec![sized("c1", "100m", "100Mi")]));
    ready(&h, "web").await;
    assert_eq!(
        limits_of(&h.pod("web").unwrap(), "c1"),
        Some(("100m".into(), "100Mi".into()))
    );

    // Wipe the actuated checkpoint while keeping the allocated checkpoint.
    cp.store("actuated_pods_state", b"v1\n")
        .expect("wipe actuated");
    let (entered, release) = h.rt.block_updates("c1");
    let before_updates = h.ops_matching("update c1#0").len();

    h.restart_kubelet().await;
    // The restarted kubelet must reconcile c1 against the runtime rather than
    // assuming desired == actuated.
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("expected runtime reconciliation after missing actuated checkpoint");
    // While actuation is in flight, status.containerStatuses[0].resources must
    // NOT report unactuated desired resources.
    assert!(
        h.pod("web")
            .and_then(|p| status_of(&p, "c1").and_then(|s| s.resources.clone()))
            .is_none(),
        "must not report unactuated desired resources before runtime confirmation"
    );

    release.notify_one();
    wait_until("reconciled", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("100m".into(), "100Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    assert!(h.ops_matching("update c1#0").len() > before_updates);
    h.kubelet.shutdown().await;
}

/// Finding 4: orphan cleanup releases both resource allocation and userns
/// reservations after confirmed teardown, and keeps failed checkpoint releases
/// pending until a subsequent sweep succeeds.
#[tokio::test(start_paused = true)]
async fn orphan_cleanup_releases_allocation_and_userns_and_retries_on_persist_failure() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    h.rt.set_user_namespaces(true);

    let mut p = pod("orphan-pod", vec![sized("c1", "500m", "100Mi")]);
    p.spec.host_users = Some(false);
    h.create_pod(&p);
    ready(&h, "orphan-pod").await;
    assert_eq!(h.kubelet.allocation().admitted_total(), (500, 100 * MI));
    assert_eq!(h.kubelet.userns().allocated(), 1);

    // Delete the pod while kubelet is shut down so it becomes an orphan.
    h.kubelet.shutdown().await;
    h.api
        .delete::<v1::Pod>(NS, "orphan-pod", Some(0))
        .expect("delete");
    cp.set_fail_writes(true);

    h.kubelet = rk_kubelet::Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");

    wait_until("orphan torn down", Duration::from_secs(30), || {
        h.rt.containers().is_empty() && h.rt.sandbox_uids().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    // Persist failed: allocation was rolled back and orphan release stays pending.
    assert_eq!(h.kubelet.allocation().admitted_total(), (500, 100 * MI));
    assert!(
        h.kubelet.orphans_pending(),
        "failed release must stay pending"
    );

    // Heal checkpoint writes: next sweep releases both alloc and userns.
    cp.set_fail_writes(false);
    wait_until("orphan released", Duration::from_secs(60), || {
        h.kubelet.allocation().admitted_total() == (0, 0)
            && h.kubelet.userns().allocated() == 0
            && !h.kubelet.orphans_pending()
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Astra post-merge P0 (cbc51413): when an orphan `hostNetwork: true` pod's
/// sandbox is removed during the first sweep and persisting its allocation
/// release then fails, the subsequent retry sweep MUST NOT treat the missing
/// sandbox/marker as a pod-network sandbox and invoke CNI `DEL`.
#[tokio::test(start_paused = true)]
async fn orphan_host_network_checkpoint_persist_retry_never_calls_cni_del() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;

    let mut p = pod("orphan-hostnet", vec![sized("c1", "500m", "100Mi")]);
    p.spec.host_network = true;
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "orphan-hostnet").await;
    assert_eq!(h.kubelet.allocation().admitted_total(), (500, 100 * MI));
    assert!(
        !h.net.attached().contains(&uid),
        "hostNetwork pod never attaches to CNI"
    );

    // Delete the pod while kubelet is shut down so it becomes an orphan.
    h.kubelet.shutdown().await;
    h.api
        .delete::<v1::Pod>(NS, "orphan-hostnet", Some(0))
        .expect("delete");
    cp.set_fail_writes(true);

    h.kubelet = rk_kubelet::Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
    h.kubelet.start().await.expect("restart");

    wait_until("orphan torn down", Duration::from_secs(30), || {
        h.rt.containers().is_empty() && h.rt.sandbox_uids().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    // Persist failed: allocation was rolled back and orphan release stays pending.
    assert_eq!(h.kubelet.allocation().admitted_total(), (500, 100 * MI));
    assert!(
        h.kubelet.orphans_pending(),
        "failed release must stay pending"
    );

    // Heal checkpoint writes: next sweep releases the allocation without ever
    // calling CNI DEL on the hostNetwork pod.
    cp.set_fail_writes(false);
    wait_until("orphan released", Duration::from_secs(60), || {
        h.kubelet.allocation().admitted_total() == (0, 0) && !h.kubelet.orphans_pending()
    })
    .await;
    let dels = h.net.teardowns();
    assert!(
        !dels.contains(&uid),
        "retry sweep must NEVER invoke CNI DEL for hostNetwork pod {uid}: {dels:?}"
    );
    h.kubelet.shutdown().await;
}

/// Finding 16: the eviction loop must wait until the first victim finishes
/// cleanup (not merely until it leaves `Syncing` for `Terminating`).
#[tokio::test(start_paused = true)]
async fn finding_16_eviction_loop_waits_for_terminating_victim_cleanup() {
    let mut cfg = config();
    cfg.eviction = EvictionConfig {
        thresholds: parse_thresholds("", "memory.available<500Mi", "memory.available=1s", "")
            .expect("thresholds"),
        pressure_transition_period: Duration::from_secs(30),
        max_pod_grace_period: 20,
        monitoring_interval: Duration::from_secs(5),
        ..EvictionConfig::default()
    };
    let h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);
    // First victim ignores SIGTERM so stop_container blocks for its full 20 s grace period.
    h.rt.script("app", ContainerScript::default().ignoring_sigterm());
    let p_burst = h.create_pod(&mem_pod("burstable", "100Mi", "1Gi"));
    let p_be = h.create_pod(&mem_pod("best-effort", "", ""));
    ready(&h, "burstable").await;
    ready(&h, "best-effort").await;
    stats.set_usage("burstable", 300 * MI);
    stats.set_usage("best-effort", 500 * MI);

    stats.set_memory_available(200 * MI);
    // Wait until best-effort enters Terminating (soft grace 1s + monitoring 5s).
    wait_until("best-effort terminating", Duration::from_secs(20), || {
        h.kubelet.stage(&p_be.metadata.uid) == Some(WorkerStage::Terminating)
    })
    .await;
    // Advance 15 s while best-effort is STILL Terminating (3 monitoring intervals).
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        h.kubelet.stage(&p_be.metadata.uid),
        Some(WorkerStage::Terminating),
        "first victim must still be terminating"
    );
    assert_eq!(
        h.kubelet.stage(&p_burst.metadata.uid),
        Some(WorkerStage::Syncing),
        "second victim must NOT be evicted while first victim is still Terminating"
    );
    // Once best-effort finishes cleanup, burstable is evicted on the next pass.
    wait_until("burstable evicted", Duration::from_secs(40), || {
        h.pod("burstable")
            .is_some_and(|p| p.status.reason == "Evicted")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Audit F349-R2-4: a soft eviction's kill (60 s grace) of a 90 s pod fails
/// its inventory; a node shutdown with a 10 s regular-group grace reaches
/// the evicted pod during the back-off. Once listing recovers the kill
/// takes the shorter shutdown grace (upstream `pod_workers.go:1014-1029`,
/// `nodeshutdown_manager.go:183-222`): one 1 s hook, then a 9 s stop; the
/// pod keeps its eviction outcome.
#[tokio::test(start_paused = true)]
async fn a_shutdown_during_an_eviction_inventory_retry_caps_its_grace() {
    let mut cfg = config();
    cfg.eviction = EvictionConfig {
        thresholds: parse_thresholds("", "memory.available<500Mi", "memory.available=1s", "")
            .expect("thresholds"),
        pressure_transition_period: Duration::from_secs(30),
        max_pod_grace_period: 60,
        monitoring_interval: Duration::from_secs(5),
        ..EvictionConfig::default()
    };
    cfg.node_shutdown = NodeShutdownConfig::new(Duration::from_secs(20), Duration::from_secs(10));
    let h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|_| (Duration::from_secs(1), 0, String::new())),
    );
    // BestEffort (no requests / limits), like `mem_pod("best-effort", "", "")`.
    let mut p = pod(
        "best-effort",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(90);
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "best-effort").await;
    stats.set_usage("best-effort", 500 * MI);
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    wait_until("shutdown armed", Duration::from_secs(30), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;

    let failed = h.rt.list_containers_failures();
    h.rt.fail_container_listing_of(&uid, true);
    stats.set_memory_available(200 * MI);
    wait_until(
        "eviction kill waiting on its inventory",
        Duration::from_secs(30),
        || {
            h.kubelet.stage(&uid) == Some(WorkerStage::Terminating)
                && h.rt.list_containers_failures() > failed
        },
    )
    .await;
    let untouched = || {
        h.ops_matching("exec app /bin/drain").is_empty() && h.ops_matching("stop app#0").is_empty()
    };
    assert!(untouched(), "{:?}", h.rt.op_names());
    tx.send(true).await.expect("announce");
    // The shutdown reaches the evicted pod during its inventory retries.
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(untouched(), "{:?}", h.rt.op_names());
    h.rt.fail_container_listing_of(&uid, false);
    wait_until("stopped", Duration::from_secs(60), || {
        !h.ops_matching("stop app#0").is_empty()
    })
    .await;
    assert_eq!(
        h.ops_matching("exec app /bin/drain").len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    let stop = h.ops_matching("stop app#0");
    assert_eq!(
        stop[0].op, "stop app#0 grace=9s",
        "want the 10 s shutdown grace less the 1 s hook, not the 60 s eviction grace"
    );
    wait_until("evicted", Duration::from_secs(60), || {
        h.pod("best-effort")
            .is_some_and(|p| p.status.reason == "Evicted")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Audit F349-R4-1: a hard eviction's kill (1 s grace) of a 30 s pod fails
/// its inventories until the back-off passed 10 s; the runtime recovers and
/// a node shutdown (20 s regular group, so the effective 1 s grace is
/// unchanged) reaches the evicted pod. The newly consumed request gets the
/// kill one prompt retry (upstream queues the new kill,
/// `pod_workers.go:988-1003,1240-1248,1550-1565`): the hook and the 2 s
/// minimum stop come at once, and the pod keeps its eviction outcome.
#[tokio::test(start_paused = true)]
async fn a_shutdown_retries_a_failed_hard_eviction_kill_at_once() {
    let mut cfg = config();
    cfg.eviction = EvictionConfig {
        thresholds: parse_thresholds("memory.available<500Mi", "", "", "").expect("thresholds"),
        pressure_transition_period: Duration::from_secs(30),
        max_pod_grace_period: 60,
        monitoring_interval: Duration::from_secs(5),
        ..EvictionConfig::default()
    };
    cfg.node_shutdown = NodeShutdownConfig::new(Duration::from_secs(30), Duration::from_secs(10));
    let h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);
    h.rt.script(
        "app",
        ContainerScript::default()
            .ignoring_sigterm()
            .with_exec(|_| (Duration::ZERO, 0, String::new())),
    );
    let mut p = pod(
        "best-effort",
        vec![with_pre_stop(container("app"), &["/bin/drain"])],
    );
    p.spec.termination_grace_period_seconds = Some(30);
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "best-effort").await;
    stats.set_usage("best-effort", 500 * MI);
    let (source, tx) = ChannelShutdownSource::pair();
    let handle = h
        .kubelet
        .start_node_shutdown(Box::new(source), true)
        .expect("enabled");
    wait_until("shutdown armed", Duration::from_secs(30), || {
        matches!(handle.phase(), NodeShutdownPhase::Armed(_))
    })
    .await;

    let failed = h.rt.list_containers_failures();
    h.rt.fail_container_listing_of(&uid, true);
    stats.set_memory_available(200 * MI);
    wait_until("eviction kill failing", Duration::from_secs(30), || {
        h.kubelet.stage(&uid) == Some(WorkerStage::Terminating)
            && h.rt.list_containers_failures() > failed
    })
    .await;
    let base = h.rt.list_containers_failures();
    wait_until("back-off past 10 s", Duration::from_secs(120), || {
        h.rt.list_containers_failures() >= base + 5
    })
    .await;
    assert!(
        h.ops_matching("exec app ").is_empty() && h.ops_matching("stop app#0").is_empty(),
        "{:?}",
        h.rt.op_names()
    );
    h.rt.fail_container_listing_of(&uid, false);
    let announced = tokio::time::Instant::now();
    tx.send(true).await.expect("announce");
    wait_until(
        "evicted pod stopped well inside the shutdown group",
        Duration::from_secs(10),
        || !h.ops_matching("stop app#0").is_empty(),
    )
    .await;
    assert_eq!(h.ops_matching("exec app /bin/drain").len(), 1);
    let stop = &h.ops_matching("stop app#0")[0];
    assert_eq!(stop.op, "stop app#0 grace=2s");
    assert!(stop.at.duration_since(announced) < Duration::from_secs(3));
    wait_until("evicted", Duration::from_secs(60), || {
        h.pod("best-effort")
            .is_some_and(|p| p.status.reason == "Evicted")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Finding 5: an `OnFailure` pod whose container exits 0 on a `RestartContainer`
/// resize stop must still recreate the container after a kubelet restart rather
/// than completing as `Succeeded`, and must clear the obligation once started.
#[tokio::test(start_paused = true)]
async fn restart_container_resize_survives_kubelet_restart_on_onfailure_pod() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;

    let mut c = sized("c1", "100m", "100Mi");
    c.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "memory".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    let mut p = pod("job", vec![c]);
    p.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&p);
    ready(&h, "job").await;

    // On SIGTERM the container exits 0 cleanly, and replacement creation fails
    // until after the kubelet restarts.
    h.rt.script(
        "c1",
        ContainerScript {
            sigterm_exit_code: 0,
            fail_create: true,
            ..ContainerScript::default()
        },
    );
    resize(&h, "job", "c1", "100m", "256Mi");
    wait_until("stopped cleanly", Duration::from_secs(30), || {
        h.op_index("stop c1#0").is_some()
            && !h.rt.containers().is_empty()
            && h.rt
                .containers()
                .iter()
                .all(rk_kubelet::runtime::ContainerInfo::succeeded)
    })
    .await;

    // Crash/restart kubelet while c1#0 is Exited(0) and before c1#1 exists.
    h.restart_kubelet().await;
    h.rt.script("c1", ContainerScript::default());

    wait_until("replacement running", Duration::from_secs(60), || {
        h.pod("job").is_some_and(|p| {
            p.status.phase == "Running"
                && status_of(&p, "c1")
                    .is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
                && limits_of(&p, "c1") == Some(("100m".into(), "256Mi".into()))
        })
    })
    .await;

    // Once the replacement is running, the persisted obligation is cleared so a
    // subsequent clean exit 0 completes the OnFailure pod normally.
    let raw_id = status_of(&h.pod("job").unwrap(), "c1")
        .unwrap()
        .container_id
        .clone();
    let new_id = raw_id.strip_prefix("rustkube://").unwrap_or(&raw_id);
    h.rt.crash(new_id, 0);
    wait_until("succeeded", Duration::from_secs(30), || {
        h.pod("job").is_some_and(|p| p.status.phase == "Succeeded")
    })
    .await;
    h.kubelet.shutdown().await;
}

/// F340-R3-5: the same `RestartContainer` resize stop, then the kubelet
/// restarts over a runtime that lost everything (no sandbox, no container
/// to adopt). The replacement owed by the resize is durable: the sandbox
/// is re-created and the container runs again as attempt 1 with the new
/// limits, never completing the pod on the clean exit of the stop.
#[tokio::test(start_paused = true)]
async fn f340_r3_5_a_resize_restart_survives_a_lost_runtime() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    let mut c = sized("c1", "100m", "100Mi");
    c.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "memory".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    let mut p = pod("job", vec![c]);
    p.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&p);
    ready(&h, "job").await;
    h.rt.script(
        "c1",
        ContainerScript {
            sigterm_exit_code: 0,
            fail_create: true,
            ..ContainerScript::default()
        },
    );
    resize(&h, "job", "c1", "100m", "256Mi");
    wait_until("stopped cleanly", Duration::from_secs(30), || {
        h.op_index("stop c1#0").is_some()
            && !h.rt.containers().is_empty()
            && h.rt
                .containers()
                .iter()
                .all(rk_kubelet::runtime::ContainerInfo::succeeded)
    })
    .await;
    // The runtime loses everything while the kubelet restarts.
    h.rt = Arc::new(rk_kubelet::fake::FakeRuntime::new(Arc::clone(&h.clock)));
    h.restart_kubelet().await;
    wait_until("replacement running", Duration::from_secs(120), || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
                && limits_of(&p, "c1") == Some(("100m".into(), "256Mi".into()))
        })
    })
    .await;
    assert!(
        h.op_index("start c1#1").is_some(),
        "the resize replacement did not run: {:?}",
        h.rt.op_names()
    );
    assert_ne!(
        h.pod("job").map(|p| p.status.phase),
        Some("Succeeded".to_owned())
    );
    h.kubelet.shutdown().await;
}

/// Finding 6: resize acceptance (`allocatedResources` + `PodResizeInProgress`)
/// is published BEFORE runtime RPCs run, and `PodResizeInProgress` clears even
/// when its prior reason was `"Error"` once the pod converges.
#[tokio::test(start_paused = true)]
async fn resize_publishes_in_progress_before_runtime_rpc_and_clears_after_error() {
    let h = Harness::start().await;
    h.create_pod(&pod("web", vec![sized("c1", "100m", "100Mi")]));
    ready(&h, "web").await;

    let (entered, release) = h.rt.block_updates("c1");
    resize(&h, "web", "c1", "200m", "200Mi");
    tokio::time::timeout(Duration::from_secs(30), entered.notified())
        .await
        .expect("update RPC entered");

    // While the runtime RPC is still blocked, API status MUST already advertise
    // the new allocatedResources and PodResizeInProgress=True.
    let in_flight = h.pod("web").unwrap();
    assert_eq!(allocated_cpu(&in_flight, "c1").as_deref(), Some("200m"));
    let c = cond(&in_flight, "PodResizeInProgress").expect("PodResizeInProgress while blocked");
    assert_eq!((c.status.as_str(), c.reason.as_str()), ("True", ""));

    release.notify_one();
    wait_until("converged", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("200m".into(), "200Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;

    // Trigger an actuation Error, then revert desired back to the already-actuated
    // 200m/200Mi: PodResizeInProgress(reason="Error") must clear cleanly.
    h.rt.fail_updates("c1", u32::MAX);
    resize(&h, "web", "c1", "100m", "150Mi");
    wait_until("error cond", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_some_and(|c| c.reason == "Error"))
    })
    .await;
    h.rt.fail_updates("c1", 0);
    resize(&h, "web", "c1", "200m", "200Mi");
    wait_until("error cleared", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_none())
    })
    .await;
    h.kubelet.shutdown().await;
}

/// Finding 7: pod-level `spec.resources` updates the parent pod cgroup before
/// children when growing and after children when shrinking.
#[tokio::test(start_paused = true)]
async fn pod_level_resize_orders_parent_cgroup_grow_before_and_shrink_after_children() {
    let h = Harness::start().await;
    let mut p = pod("web", vec![sized("c1", "100m", "100Mi")]);
    p.spec.resources = Some(Box::new(v1::ResourceRequirements {
        requests: list("300m", "300Mi"),
        limits: list("300m", "300Mi"),
        ..v1::ResourceRequirements::default()
    }));
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "web").await;
    let init_pod = h.rt.pod_resources(&uid).expect("initial pod cgroup limits");
    assert_eq!(init_pod.memory_max, u64::try_from(300 * MI).unwrap());
    assert_eq!(init_pod.cpu_quota_us, 30_000);

    // Grow both pod-level and container resources: parent MUST update first.
    update_spec(&h, "web", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("500m", "500Mi"),
            limits: list("500m", "500Mi"),
            ..v1::ResourceRequirements::default()
        }));
        let c1 = &mut spec.containers.as_mut().unwrap()[0];
        c1.resources.requests = list("200m", "200Mi");
        c1.resources.limits = list("200m", "200Mi");
    });
    wait_until("grown", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("200m".into(), "200Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    let ops = h.rt.op_names();
    let grow_pod = ops
        .iter()
        .position(|o| o.contains("update-pod") && o.contains("memory=524288000 cpu=50000/100000"))
        .expect("grow pod op");
    let grow_c1 = ops
        .iter()
        .position(|o| o.contains("update c1#0") && o.contains("memory=209715200 cpu=20000/100000"))
        .expect("grow c1 op");
    assert!(grow_pod < grow_c1, "parent must grow before child: {ops:?}");

    // Shrink both pod-level and container resources: child MUST shrink first.
    update_spec(&h, "web", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("250m", "250Mi"),
            limits: list("250m", "250Mi"),
            ..v1::ResourceRequirements::default()
        }));
        let c1 = &mut spec.containers.as_mut().unwrap()[0];
        c1.resources.requests = list("100m", "100Mi");
        c1.resources.limits = list("100m", "100Mi");
    });
    wait_until("shrunk", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("100m".into(), "100Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    let ops = h.rt.op_names();
    let shrink_c1 = ops
        .iter()
        .rposition(|o| o.contains("update c1#0") && o.contains("memory=104857600 cpu=10000/100000"))
        .expect("shrink c1 op");
    let shrink_pod = ops
        .iter()
        .rposition(|o| o.contains("update-pod") && o.contains("memory=262144000 cpu=25000/100000"))
        .expect("shrink pod op");
    assert!(
        shrink_c1 < shrink_pod,
        "child must shrink before parent: {ops:?}"
    );
    h.kubelet.shutdown().await;
}

/// Finding 29: a CPU-request-only resize updates `cpu_shares` (`cpu.weight`)
/// in place without altering CPU quota or memory limit.
#[tokio::test(start_paused = true)]
async fn cpu_request_only_resize_updates_cpu_shares_without_quota_change() {
    let h = Harness::start().await;
    let mut c = container("c1");
    c.resources.requests = list("100m", "100Mi");
    c.resources.limits = list("500m", "200Mi");
    h.create_pod(&pod("web", vec![c]));
    ready(&h, "web").await;
    let raw_id = status_of(&h.pod("web").unwrap(), "c1")
        .unwrap()
        .container_id
        .clone();
    let id = raw_id
        .strip_prefix("rustkube://")
        .unwrap_or(&raw_id)
        .to_owned();
    let before = h.rt.container_resources(&id).expect("initial resources");
    assert_eq!(before.cpu_shares, 102);
    assert_eq!(before.cpu_quota_us, 50_000);

    update_spec(&h, "web", |spec| {
        let c1 = &mut spec.containers.as_mut().unwrap()[0];
        c1.resources.requests = list("300m", "100Mi");
    });
    wait_until("shares updated", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            allocated_cpu(&p, "c1").as_deref() == Some("300m")
                && cond(&p, "PodResizeInProgress").is_none()
                && h.rt
                    .container_resources(&id)
                    .is_some_and(|r| r.cpu_shares == 307)
        })
    })
    .await;
    let after = h.rt.container_resources(&id).expect("updated resources");
    assert_eq!(after.cpu_shares, 307);
    assert_eq!(after.cpu_quota_us, 50_000);
    assert_eq!(after.memory_max, u64::try_from(200 * MI).unwrap());
    assert_eq!(
        status_of(&h.pod("web").unwrap(), "c1")
            .unwrap()
            .restart_count,
        0
    );
    h.kubelet.shutdown().await;
}

fn runtime_id(h: &Harness, pod_name: &str, c: &str) -> String {
    let raw = status_of(&h.pod(pod_name).expect("pod"), c)
        .expect("container status")
        .container_id
        .clone();
    raw.strip_prefix("rustkube://").unwrap_or(&raw).to_owned()
}

/// Conformance `Pod InPlace Resize Container burstable pods - extended`
/// (6 containers / equivalents): a memory-only container carries "no CPU
/// request" (`cpu_shares = 0`, which the runtime turns into the best-effort
/// `MinShares` floor, `cpu.weight = 1`), so ADDING a CPU request raises its
/// shares; an explicit `2m` request is the distinct value `2`; adding then removing a
/// CPU limit goes quota -> unlimited (`max 100000`); and an "equivalent"
/// resize (`2m/10m -> 1m/5m`) completes with the same cgroup values while
/// `allocatedResources` reports the new quantities.
#[tokio::test(start_paused = true)]
async fn resize_adds_requests_and_limits_and_handles_equivalents() {
    let h = Harness::start().await;
    let mut mem_only = container("c5");
    mem_only.resources.requests = list("", "35Mi");
    let mut cpu_req = container("c1");
    cpu_req.resources.requests = list("20m", "");
    let mut eq = container("c6");
    eq.resources.requests = list("2m", "");
    eq.resources.limits = list("10m", "");
    h.create_pod(&pod("web", vec![mem_only, cpu_req, eq]));
    ready(&h, "web").await;
    let (c5, c1, c6) = (
        runtime_id(&h, "web", "c5"),
        runtime_id(&h, "web", "c1"),
        runtime_id(&h, "web", "c6"),
    );
    let r5 = h.rt.container_resources(&c5).expect("c5 resources");
    assert_eq!((r5.cpu_quota_us, r5.cpu_shares), (0, 0));
    let r1 = h.rt.container_resources(&c1).expect("c1 resources");
    assert_eq!((r1.cpu_quota_us, r1.cpu_shares), (0, 20));
    let r6 = h.rt.container_resources(&c6).expect("c6 resources");
    assert_eq!(
        (r6.cpu_quota_us, r6.cpu_period_us, r6.cpu_shares),
        (1000, 100_000, 2)
    );

    update_spec(&h, "web", |spec| {
        for c in spec.containers.iter_mut().flatten() {
            match c.name.as_str() {
                "c5" => c.resources.requests = list("20m", "40Mi"),
                "c1" => {
                    c.resources.requests = list("25m", "");
                    c.resources.limits = list("35m", "");
                }
                "c6" => {
                    c.resources.requests = list("1m", "");
                    c.resources.limits = list("5m", "");
                }
                _ => {}
            }
        }
    });
    wait_until("resize actuated", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            allocated_cpu(&p, "c5").as_deref() == Some("20m")
                && allocated_cpu(&p, "c1").as_deref() == Some("25m")
                && allocated_cpu(&p, "c6").as_deref() == Some("1m")
                && cond(&p, "PodResizeInProgress").is_none()
                && cond(&p, "PodResizePending").is_none()
        })
    })
    .await;
    let r5b = h.rt.container_resources(&c5).expect("c5 resized");
    assert_eq!((r5b.cpu_quota_us, r5b.cpu_shares), (0, 20));
    assert!(
        r5b.cpu_shares > r5.cpu_shares,
        "adding a CPU request lowered cpu.weight"
    );
    let r1b = h.rt.container_resources(&c1).expect("c1 resized");
    assert_eq!(
        (r1b.cpu_quota_us, r1b.cpu_period_us, r1b.cpu_shares),
        (3500, 100_000, 25)
    );
    assert_eq!(h.rt.container_resources(&c6).expect("c6 resized"), r6);

    // Rollback of c1: the CPU limit is removed again -> unlimited quota.
    update_spec(&h, "web", |spec| {
        for c in spec.containers.iter_mut().flatten() {
            if c.name == "c1" {
                c.resources.requests = list("20m", "");
                c.resources.limits = None;
            }
        }
    });
    wait_until("rollback actuated", Duration::from_secs(30), || {
        h.pod("web").is_some_and(|p| {
            allocated_cpu(&p, "c1").as_deref() == Some("20m")
                && cond(&p, "PodResizeInProgress").is_none()
                && h.rt
                    .container_resources(&c1)
                    .is_some_and(|r| r.cpu_quota_us == 0)
        })
    })
    .await;
    let r1c = h.rt.container_resources(&c1).expect("c1 rolled back");
    assert_eq!((r1c.cpu_quota_us, r1c.cpu_shares), (0, 20));
    let p = h.pod("web").unwrap();
    for c in ["c1", "c5", "c6"] {
        assert_eq!(status_of(&p, c).unwrap().restart_count, 0, "{c} restarted");
    }
    h.kubelet.shutdown().await;
}

/// Finding 30: a partial cgroup failure invalidates persisted actuation so even
/// reverting desired resources back to the prior spec across a kubelet restart
/// reconciles the kernel cgroup.
#[tokio::test(start_paused = true)]
async fn partial_cgroup_failure_invalidates_actuation_and_reconciles_on_revert_and_restart() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    h.create_pod(&pod("web", vec![sized("c1", "100m", "200Mi")]));
    ready(&h, "web").await;
    let raw_id = status_of(&h.pod("web").unwrap(), "c1")
        .unwrap()
        .container_id
        .clone();
    let id = raw_id
        .strip_prefix("rustkube://")
        .unwrap_or(&raw_id)
        .to_owned();

    h.rt.fail_updates_partial("c1", u32::MAX);
    resize(&h, "web", "c1", "300m", "100Mi");
    wait_until("partial error", Duration::from_secs(30), || {
        h.pod("web")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_some_and(|c| c.reason == "Error"))
    })
    .await;
    // The partial failure mutated memory_max in the runtime to 100Mi.
    assert_eq!(
        h.rt.container_resources(&id).unwrap().memory_max,
        u64::try_from(100 * MI).unwrap()
    );

    // Clear the fault, revert desired resources back to the original 100m/200Mi
    // AND restart kubelet: the persisted dirty mark must force reconciliation
    // back to 200Mi.
    h.rt.fail_updates_partial("c1", 0);
    resize(&h, "web", "c1", "100m", "200Mi");
    h.restart_kubelet().await;
    wait_until("reconciled after revert", Duration::from_secs(60), || {
        h.pod("web").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("100m".into(), "200Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    assert_eq!(
        h.rt.container_resources(&id).unwrap().memory_max,
        u64::try_from(200 * MI).unwrap()
    );
    h.kubelet.shutdown().await;
}

/// Finding 17: a kubelet restart between container teardown and the terminal
/// status write must NOT resurrect an evicted pod.
#[tokio::test(start_paused = true)]
async fn finding_17_kubelet_restart_after_teardown_does_not_resurrect_evicted_pod() {
    let mut cfg = eviction_config();
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    cfg.eviction.monitoring_interval = Duration::from_secs(5);
    let mut h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);
    let created = h.create_pod(&mem_pod("victim", "", ""));
    ready(&h, "victim").await;
    stats.set_usage("victim", 500 * MI);

    // Every `pods/status` write fails, so containers are torn down while the
    // API pod still says Running (F-330 r3: the status publisher retries
    // them in the background; the worker never waits for it).
    let status_writes = |h: &Harness| {
        h.api
            .calls()
            .iter()
            .filter(|c| c.verb == rk_kubelet::fake::FakeVerb::PatchStatus && c.resource == "pods")
            .count()
    };
    let before = status_writes(&h);
    for _ in 0..1_000 {
        h.api.inject_fault(
            rk_kubelet::fake::FakeVerb::PatchStatus,
            "pods",
            rk_client_api::ClientError::from_status(rk_api_meta::Status::internal_error("boom")),
        );
    }
    stats.set_memory_available(200 * MI);
    // Wait until container was stopped and sandbox removed/failed-status attempted.
    wait_until("victim stopped", Duration::from_secs(20), || {
        h.ops_matching("stop app#0").len() == 1
    })
    .await;
    // Wait until several status writes failed (API still Running).
    wait_until("status writes failed", Duration::from_secs(60), || {
        status_writes(&h) >= before + rk_kubelet::status::MAX_STATUS_RETRIES
    })
    .await;
    assert_eq!(
        h.pod("victim").unwrap().status.phase,
        "Running",
        "API pod has not yet recorded Failed/Evicted"
    );

    // Restart kubelet with healthy memory and no remaining status faults.
    h.api.clear_faults();
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        h.ops_matching("start app#").len(),
        1,
        "evicted pod must NEVER start a new container after kubelet restart; ops: {:?}",
        h.rt.op_names()
    );
    let p = h.pod("victim").unwrap();
    assert_eq!(p.status.phase, "Failed", "status: {:?}", p.status);
    assert_eq!(p.status.reason, "Evicted");
    assert_eq!(
        cond(&p, "DisruptionTarget").map(|c| c.reason),
        Some("TerminationByKubelet".to_owned())
    );
    assert_ne!(h.rt.sandbox_ready(&created.metadata.uid), Some(true));
    h.kubelet.shutdown().await;
}

/// Finding 18 (kubelet integration): under disk pressure, the eviction loop
/// runs node-level reclamation (dead containers + unused images) and
/// re-samples before choosing a victim; if reclamation resolves pressure, no
/// active pod is evicted.
#[tokio::test(start_paused = true)]
async fn finding_18_disk_pressure_reclaims_unused_images_and_dead_containers_before_eviction() {
    struct ReclaimAwareStats {
        images: Arc<rk_kubelet::fake::FakeImages>,
        samples: Mutex<u32>,
    }
    impl SummaryProvider for ReclaimAwareStats {
        fn summary(&self) -> rk_kubelet::Result<Summary> {
            let mut n = self.samples.lock().expect("lock");
            *n += 1;
            let freed = self
                .images
                .reclaimed()
                .iter()
                .any(|i| i == "registry.local/unused:old");
            let mut s = Summary::default();
            s.observations.insert(
                Signal::ImageFsAvailable,
                Observation {
                    // Once unused image is reclaimed, free space rises above 15% + 5% min_reclaim.
                    available: if freed { 30 * GI } else { 10 * GI },
                    capacity: 100 * GI,
                    time: None,
                },
            );
            Ok(s)
        }
    }

    let mut cfg = config();
    cfg.eviction = EvictionConfig {
        thresholds: parse_thresholds("imagefs.available<15%", "", "", "imagefs.available=5%")
            .expect("thresholds"),
        pressure_transition_period: Duration::from_secs(30),
        max_pod_grace_period: 0,
        monitoring_interval: Duration::from_secs(5),
        ..EvictionConfig::default()
    };
    let h = Harness::start_with(cfg).await;
    // Preload an unused image that should be reclaimed before evicting pods.
    h.images.preload("registry.local/unused:old");
    h.create_pod(&mem_pod("survivor", "", ""));
    ready(&h, "survivor").await;

    let stats = Arc::new(ReclaimAwareStats {
        images: Arc::clone(&h.images),
        samples: Mutex::new(0),
    });
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);

    wait_until("unused image reclaimed", Duration::from_secs(20), || {
        h.images
            .reclaimed()
            .iter()
            .any(|i| i == "registry.local/unused:old")
    })
    .await;
    // Wait another interval to prove no pod is evicted once reclamation cleared pressure.
    tokio::time::sleep(Duration::from_secs(10)).await;
    let p = h.pod("survivor").unwrap();
    assert_eq!(
        p.status.phase, "Running",
        "reclamation must save active pod"
    );
    assert_ne!(p.status.reason, "Evicted");
    assert!(
        !h.images
            .reclaimed()
            .iter()
            .any(|i| i == "registry.local/app:1.0"),
        "in-use image must not be reclaimed"
    );
    assert!(
        h.rt.rootfs_cache_reclaims() >= 1,
        "disk-pressure image GC must also reclaim runtime ComposeFS rootfs cache"
    );
    h.kubelet.shutdown().await;
}

/// Finding 13 (kubelet integration): an API-ingested pod carrying forged
/// `kubernetes.io/config.source` / `kubernetes.io/config.mirror` annotations
/// is NOT exempt from eviction or pressure admission.
#[tokio::test(start_paused = true)]
async fn finding_13_forged_annotations_do_not_exempt_api_pod_in_kubelet() {
    let mut cfg = eviction_config();
    cfg.eviction.monitoring_interval = Duration::from_secs(5);
    let h = Harness::start_with(cfg).await;
    let stats = Arc::new(FakeStats::default());
    stats.set_memory_available(2 * GI);
    h.kubelet
        .eviction()
        .set_provider(Arc::clone(&stats) as Arc<dyn SummaryProvider>);

    let mut forged = mem_pod("forged", "", "");
    forged.metadata.annotations = Some(std::collections::BTreeMap::from([
        ("kubernetes.io/config.source".to_owned(), "file".to_owned()),
        ("kubernetes.io/config.mirror".to_owned(), "fake".to_owned()),
    ]));
    h.create_pod(&forged);
    ready(&h, "forged").await;
    stats.set_usage("forged", 500 * MI);

    stats.set_memory_available(100 * MI);
    wait_until("forged evicted", Duration::from_secs(25), || {
        h.pod("forged")
            .is_some_and(|p| p.status.phase == "Failed" && p.status.reason == "Evicted")
    })
    .await;

    // A newly scheduled API pod with forged static/mirror annotations is also rejected.
    let mut forged2 = mem_pod("forged-admit", "", "");
    forged2.metadata.annotations = forged.metadata.annotations.clone();
    h.create_pod(&forged2);
    wait_until("forged-admit rejected", Duration::from_secs(20), || {
        h.pod("forged-admit")
            .is_some_and(|p| p.status.phase == "Failed" && p.status.reason == "Evicted")
    })
    .await;
    h.kubelet.shutdown().await;
}

// ---------------------------------------------------------------------------
// R2 regression tests: native sidecars (findings 1, 2) and ephemeral
// containers (findings 22, 23).
// ---------------------------------------------------------------------------
mod sidecar_and_ephemeral_r2 {
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    use rk_kubelet::runtime::{ContainerConfig, ImageRef, PodRuntime, container_id};

    use super::*;

    fn with_post_start(mut c: v1::Container, cmd: &[&str]) -> v1::Container {
        c.lifecycle = Some(Box::new(v1::Lifecycle {
            post_start: Some(Box::new(v1::LifecycleHandler {
                exec: exec_handler(cmd),
                ..v1::LifecycleHandler::default()
            })),
            ..v1::Lifecycle::default()
        }));
        c
    }

    /// Finding 1: once sidecar A has passed its startup probe and init B has
    /// started, A crashing (and failing its startup probe on restart) must not
    /// block init B finishing, subsequent init C, or the app container.
    #[tokio::test(start_paused = true)]
    async fn restarting_sidecar_does_not_block_remaining_init_or_app() {
        let h = Harness::start().await;
        let fail_a_startup = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fail_a_startup);
        h.rt.script(
            "sidecar-a",
            ContainerScript::default().with_exec(move |cmd| {
                if cmd.first().map(String::as_str) == Some("startup") {
                    let code = i32::from(flag.load(AtomicOrdering::SeqCst));
                    return (Duration::ZERO, code, String::new());
                }
                (Duration::ZERO, 0, String::new())
            }),
        );
        // init-c succeeds quickly once started.
        h.rt.script(
            "init-c",
            ContainerScript::exits_after(Duration::from_secs(1), 0),
        );

        let mut s_a = sidecar("sidecar-a");
        s_a.startup_probe = Some(exec_probe(&["startup"], 1, 10));
        let mut p = pod("web", vec![container("app")]);
        p.spec.init_containers = vec![s_a, container("init-b"), container("init-c")];
        let created = h.create_pod(&p);
        let uid = created.metadata.uid.clone();

        // Wait until sidecar-a passed its startup probe and init-b is running.
        wait_until("init-b running", Duration::from_secs(30), || {
            h.containers_named(&uid, "init-b")
                .first()
                .is_some_and(rk_kubelet::runtime::ContainerInfo::is_running)
        })
        .await;
        let sa_id = h
            .containers_named(&uid, "sidecar-a")
            .first()
            .unwrap()
            .id
            .clone();
        let ib_id = h
            .containers_named(&uid, "init-b")
            .first()
            .unwrap()
            .id
            .clone();

        // Now sidecar-a's startup probe will fail on every future attempt, and
        // sidecar-a crashes while init-b finishes cleanly.
        fail_a_startup.store(true, AtomicOrdering::SeqCst);
        h.rt.crash(&sa_id, 1);
        // Let the kubelet observe sidecar-a's crash while init-b is still running.
        tokio::time::sleep(Duration::from_secs(2)).await;
        h.rt.crash(&ib_id, 0);

        // Even though sidecar-a has not passed its startup probe again, init-c
        // and app must still run to completion / Running.
        wait_until(
            "app running despite sidecar-a restart",
            Duration::from_secs(60),
            || {
                h.containers_named(&uid, "app")
                    .first()
                    .is_some_and(rk_kubelet::runtime::ContainerInfo::is_running)
            },
        )
        .await;
        assert!(
            h.containers_named(&uid, "init-c")
                .first()
                .is_some_and(rk_kubelet::runtime::ContainerInfo::succeeded),
            "init-c must have run and succeeded"
        );
        h.kubelet.shutdown().await;
    }

    /// Finding 1 (restart recovery): if the kubelet restarts after init-b has
    /// started and sidecar-a crashed, adoption recovers initialization progress
    /// from init-b's runtime state so init-b completing still starts app.
    #[tokio::test(start_paused = true)]
    async fn restarting_sidecar_does_not_block_init_after_kubelet_restart() {
        let mut h = Harness::start().await;
        let fail_a_startup = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&fail_a_startup);
        h.rt.script(
            "sidecar-a",
            ContainerScript::default().with_exec(move |cmd| {
                if cmd.first().map(String::as_str) == Some("startup") {
                    let code = i32::from(flag.load(AtomicOrdering::SeqCst));
                    return (Duration::ZERO, code, String::new());
                }
                (Duration::ZERO, 0, String::new())
            }),
        );
        let mut s_a = sidecar("sidecar-a");
        s_a.startup_probe = Some(exec_probe(&["startup"], 1, 10));
        let mut p = pod("web", vec![container("app")]);
        p.spec.init_containers = vec![s_a, container("init-b")];
        let created = h.create_pod(&p);
        let uid = created.metadata.uid.clone();

        wait_until("init-b running", Duration::from_secs(30), || {
            h.containers_named(&uid, "init-b")
                .first()
                .is_some_and(rk_kubelet::runtime::ContainerInfo::is_running)
        })
        .await;
        let sa_id = h
            .containers_named(&uid, "sidecar-a")
            .first()
            .unwrap()
            .id
            .clone();
        let ib_id = h
            .containers_named(&uid, "init-b")
            .first()
            .unwrap()
            .id
            .clone();

        fail_a_startup.store(true, AtomicOrdering::SeqCst);
        h.kubelet.shutdown().await;
        // Crash sidecar-a and finish init-b while the kubelet is down.
        h.rt.crash(&sa_id, 1);
        h.rt.crash(&ib_id, 0);
        let next = rk_kubelet::Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
        h.kubelet = next;
        h.kubelet.start().await.expect("restart");

        wait_until(
            "app running after kubelet restart",
            Duration::from_secs(60),
            || {
                h.containers_named(&uid, "app")
                    .first()
                    .is_some_and(rk_kubelet::runtime::ContainerInfo::is_running)
            },
        )
        .await;
        h.kubelet.shutdown().await;
    }

    /// Finding 2: when the last application container and a sidecar both exit
    /// between observations under `OnFailure`, the sidecar is NOT restarted and
    /// its `postStart` hook is NOT run again.
    #[tokio::test(start_paused = true)]
    async fn completed_job_does_not_restart_sidecar_or_run_post_start() {
        let h = Harness::start().await;
        let mut p = pod("job-pod", vec![container("app")]);
        p.spec.restart_policy = "OnFailure".to_owned();
        p.spec.init_containers = vec![with_post_start(sidecar("proxy"), &["/bin/post-start"])];
        let created = h.create_pod(&p);
        let uid = created.metadata.uid.clone();
        ready(&h, "job-pod").await;

        let proxy_id = h
            .containers_named(&uid, "proxy")
            .first()
            .unwrap()
            .id
            .clone();
        let app_id = h.containers_named(&uid, "app").first().unwrap().id.clone();
        assert_eq!(h.ops_matching("start proxy#").len(), 1);
        assert_eq!(h.ops_matching("exec proxy /bin/post-start").len(), 1);

        // Both exit before the worker's next observation.
        h.rt.crash(&proxy_id, 1);
        h.rt.crash(&app_id, 0);

        wait_until(
            "pod Succeeded and sandbox torn down",
            Duration::from_secs(60),
            || {
                h.pod("job-pod")
                    .is_some_and(|p| p.status.phase == "Succeeded")
                    && h.rt.sandbox_ready(&uid) == Some(false)
            },
        )
        .await;

        assert_eq!(
            h.ops_matching("start proxy#").len(),
            1,
            "sidecar must not be restarted after Job completed: {:?}",
            h.rt.op_names()
        );
        assert_eq!(
            h.ops_matching("exec proxy /bin/post-start").len(),
            1,
            "sidecar postStart must not run again after Job completed: {:?}",
            h.rt.op_names()
        );
        h.kubelet.shutdown().await;
    }

    /// Finding 2 (Never init failure): if a regular init container fails under
    /// `restartPolicy: Never` and an earlier sidecar also exited, the pod
    /// terminates without restarting the sidecar.
    #[tokio::test(start_paused = true)]
    async fn failed_init_under_never_does_not_restart_sidecar() {
        let h = Harness::start().await;
        let mut p = pod("never-init", vec![container("app")]);
        p.spec.restart_policy = "Never".to_owned();
        p.spec.init_containers = vec![
            with_post_start(sidecar("proxy"), &["/bin/post-start"]),
            container("setup"),
        ];
        let created = h.create_pod(&p);
        let uid = created.metadata.uid.clone();

        wait_until("setup running", Duration::from_secs(30), || {
            h.containers_named(&uid, "setup")
                .first()
                .is_some_and(rk_kubelet::runtime::ContainerInfo::is_running)
        })
        .await;
        let proxy_id = h
            .containers_named(&uid, "proxy")
            .first()
            .unwrap()
            .id
            .clone();
        let setup_id = h
            .containers_named(&uid, "setup")
            .first()
            .unwrap()
            .id
            .clone();

        h.rt.crash(&proxy_id, 1);
        h.rt.crash(&setup_id, 1);

        wait_until(
            "pod Failed and sandbox torn down",
            Duration::from_secs(60),
            || {
                h.pod("never-init")
                    .is_some_and(|p| p.status.phase == "Failed")
                    && h.rt.sandbox_ready(&uid) == Some(false)
            },
        )
        .await;

        assert_eq!(
            h.ops_matching("start proxy#").len(),
            1,
            "sidecar must not restart when init failed under Never: {:?}",
            h.rt.op_names()
        );
        assert_eq!(h.ops_matching("exec proxy /bin/post-start").len(), 1);
        h.kubelet.shutdown().await;
    }

    /// Finding 22: ConfigMaps and Secrets referenced only by a newly appended
    /// ephemeral container's `env` / `envFrom` are fetched and injected.
    #[tokio::test(start_paused = true)]
    async fn ephemeral_container_fetches_ephemeral_only_configmap_and_secret_env() {
        let h = Harness::start().await;
        let mut cm = v1::ConfigMap::default();
        cm.metadata.namespace = NS.to_owned();
        cm.metadata.name = "eph-cm".to_owned();
        cm.data = Some(BTreeMap::from([(
            "CM_KEY".to_owned(),
            "from-cm".to_owned(),
        )]));
        h.api.create(&cm).expect("create cm");

        let mut sec = v1::Secret::default();
        sec.metadata.namespace = NS.to_owned();
        sec.metadata.name = "eph-sec".to_owned();
        sec.string_data = Some(BTreeMap::from([(
            "SEC_KEY".to_owned(),
            "from-sec".to_owned(),
        )]));
        h.api.create(&sec).expect("create secret");

        let mut opt_sec = v1::Secret::default();
        opt_sec.metadata.namespace = NS.to_owned();
        opt_sec.metadata.name = "eph-opt-sec".to_owned();
        opt_sec.string_data = Some(BTreeMap::from([(
            "OPT_KEY".to_owned(),
            "from-opt-sec".to_owned(),
        )]));
        h.api.create(&opt_sec).expect("create optional secret");

        let created = h.create_pod(&pod("web", vec![container("app")]));
        let uid = created.metadata.uid.clone();
        ready(&h, "web").await;

        update_spec(&h, "web", |spec| {
            spec.ephemeral_containers.push(v1::EphemeralContainer {
                ephemeral_container_common: v1::EphemeralContainerCommon {
                    name: "debugger".to_owned(),
                    image: "registry.local/debug:1.0".to_owned(),
                    env: vec![v1::EnvVar {
                        name: "INJECTED_CM".to_owned(),
                        value_from: Some(Box::new(v1::EnvVarSource {
                            config_map_key_ref: Some(Box::new(v1::ConfigMapKeySelector {
                                local_object_reference: v1::LocalObjectReference {
                                    name: "eph-cm".to_owned(),
                                },
                                key: "CM_KEY".to_owned(),
                                optional: Some(false),
                            })),
                            ..v1::EnvVarSource::default()
                        })),
                        ..v1::EnvVar::default()
                    }],
                    env_from: vec![
                        v1::EnvFromSource {
                            secret_ref: Some(Box::new(v1::SecretEnvSource {
                                local_object_reference: v1::LocalObjectReference {
                                    name: "eph-sec".to_owned(),
                                },
                                optional: Some(false),
                            })),
                            ..v1::EnvFromSource::default()
                        },
                        v1::EnvFromSource {
                            secret_ref: Some(Box::new(v1::SecretEnvSource {
                                local_object_reference: v1::LocalObjectReference {
                                    name: "eph-opt-sec".to_owned(),
                                },
                                optional: Some(true),
                            })),
                            ..v1::EnvFromSource::default()
                        },
                    ],
                    ..v1::EphemeralContainerCommon::default()
                },
                target_container_name: "app".to_owned(),
            });
        });

        wait_until("debugger running with env", Duration::from_secs(30), || {
            h.pod("web")
                .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.running.is_some()))
        })
        .await;
        let dbg = h.containers_named(&uid, "debugger");
        let cfg = h.rt.container_config(&dbg.first().unwrap().id).unwrap();
        assert!(
            cfg.env
                .iter()
                .any(|(k, v)| k == "INJECTED_CM" && v == "from-cm"),
            "missing INJECTED_CM in {:?}",
            cfg.env
        );
        assert!(
            cfg.env
                .iter()
                .any(|(k, v)| k == "SEC_KEY" && v == "from-sec"),
            "missing SEC_KEY in {:?}",
            cfg.env
        );
        assert!(
            cfg.env
                .iter()
                .any(|(k, v)| k == "OPT_KEY" && v == "from-opt-sec"),
            "missing OPT_KEY in {:?}",
            cfg.env
        );
        assert!(
            !h.has_event("Failed", "eph-sec"),
            "sources must be refreshed on ephemeral append without a spurious failure: {:?}",
            h.events()
        );
        h.kubelet.shutdown().await;
    }

    /// Finding 23: an ephemeral container left in `Created` state by a kubelet
    /// crash between create and start is recovered to `Running`, while an
    /// exited ephemeral container remains strictly one-shot.
    #[tokio::test(start_paused = true)]
    async fn created_ephemeral_container_is_recovered_without_breaking_one_shot() {
        let mut h = Harness::start().await;
        let created = h.create_pod(&pod("web", vec![container("app")]));
        let uid = created.metadata.uid.clone();
        ready(&h, "web").await;

        // Shut down the kubelet, leave a `Created` (never-started) ephemeral
        // container in the runtime alongside the appended spec, then restart.
        h.kubelet.shutdown().await;
        add_debugger(&h, "app");
        let orphan_cfg = ContainerConfig {
            pod_uid: uid.clone(),
            pod_name: "web".to_owned(),
            pod_namespace: NS.to_owned(),
            name: "debugger".to_owned(),
            attempt: 0,
            id: container_id(&uid, "debugger", 0),
            image: ImageRef::default(),
            argv: vec!["/bin/sh".to_owned()],
            working_dir: String::new(),
            env: Vec::new(),
            mounts: Vec::new(),
            devices: Vec::new(),
            security: rk_kubelet::runtime::SecurityConfig::default(),
            resources: rk_kubelet::runtime::ResourceLimits::default(),
            log_path: "/tmp/debugger.log".to_owned(),
            tty: true,
            pid_target: None,
            ..ContainerConfig::default()
        };
        h.rt.create_container(&orphan_cfg)
            .await
            .expect("seed Created ephemeral container");

        let next = rk_kubelet::Kubelet::new(h.deps(), h.config.clone()).expect("kubelet");
        h.kubelet = next;
        h.kubelet.start().await.expect("restart");

        wait_until(
            "Created ephemeral container recovered to Running",
            Duration::from_secs(30),
            || {
                h.pod("web")
                    .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.running.is_some()))
            },
        )
        .await;
        let dbg = h.containers_named(&uid, "debugger");
        assert_eq!(dbg.len(), 1);
        let dbg_id = dbg.first().unwrap().id.clone();

        // Once it exits, one-shot behaviour is preserved: never restarted.
        h.rt.crash(&dbg_id, 0);
        wait_until("debugger terminated", Duration::from_secs(30), || {
            h.pod("web")
                .is_some_and(|p| eph_status(&p).is_some_and(|s| s.state.terminated.is_some()))
        })
        .await;
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(h.ops_matching("start debugger").len(), 1);
        assert_eq!(h.containers_named(&uid, "debugger").len(), 1);
        h.kubelet.shutdown().await;
    }
}

/// Finding 25 (P0): an existing Ready host-ID sandbox (e.g. from an older
/// kubelet version that ignored `hostUsers: false`) must NEVER be adopted for
/// a `hostUsers: false` pod. The kubelet must stop its containers, replace the
/// sandbox with a properly mapped user-namespace sandbox, and never leave
/// host-ID workloads running.
#[tokio::test(start_paused = true)]
async fn host_users_false_replaces_mismatched_host_id_sandbox_on_adoption() {
    use rk_kubelet::runtime::{
        ContainerConfig, NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig, container_id,
    };

    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    h.rt.set_user_namespaces(true);

    // First create a pod and get its UID, while kubelet is shut down to plant
    // an existing pre-upgrade host-ID sandbox + container + CNI attachment,
    // even when the kubelet's userns checkpoint already holds the pod's range.
    h.kubelet.shutdown().await;
    let created = h.create_pod(&userns_pod("upgraded"));
    let uid = created.metadata.uid.clone();
    let expected = rk_kubelet::userns::UserNsManager::new(110, Arc::clone(&cp))
        .unwrap()
        .get_or_create(&uid)
        .unwrap();
    let old_sb = SandboxConfig {
        pod_uid: uid.clone(),
        name: "upgraded".to_owned(),
        namespace: NS.to_owned(),
        hostname: "upgraded".to_owned(),
        host_network: false,
        share_pid: false,
        user_ns: None,
        runtime_handler: String::new(),
        ..SandboxConfig::default()
    };
    h.rt.create_sandbox(&old_sb).await.unwrap();
    let old_cid = container_id(&uid, "app", 0);
    h.rt.create_container(&ContainerConfig {
        pod_uid: uid.clone(),
        pod_name: "upgraded".to_owned(),
        pod_namespace: NS.to_owned(),
        name: "app".to_owned(),
        attempt: 0,
        id: old_cid.clone(),
        ..ContainerConfig::default()
    })
    .await
    .unwrap();
    h.rt.start_container(&old_cid).await.unwrap();
    h.net
        .setup(&NetworkAttachment {
            pod_uid: uid.clone(),
            name: "upgraded".to_owned(),
            namespace: NS.to_owned(),
            netns: h.rt.sandbox_netns(&uid),
            ..NetworkAttachment::default()
        })
        .await
        .unwrap();

    // Restart kubelet: it must NOT adopt the host-ID sandbox!
    h.restart_kubelet().await;
    ready(&h, "upgraded").await;

    let sb_cfg = h.rt.sandbox_config(&uid).expect("sandbox");
    let mapped = sb_cfg
        .user_ns
        .expect("host-ID sandbox must be replaced with a user-namespaced sandbox");
    assert_eq!(mapped, expected);
    assert_eq!(h.kubelet.userns().get(&uid), Some(mapped));
    assert!(
        h.op_index(&format!("remove_sandbox {uid}")).is_some(),
        "stale host-ID sandbox must have been removed before recreation: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// Finding 25 (P0) fail-closed variant: if an older host-ID sandbox exists for
/// a `hostUsers: false` pod and the runtime does NOT support user namespaces,
/// the kubelet must tear down the host-ID sandbox instead of adopting it.
#[tokio::test(start_paused = true)]
async fn host_users_false_tears_down_host_id_sandbox_when_runtime_lacks_userns() {
    use rk_kubelet::runtime::{NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig};

    let mut h = Harness::start().await;
    h.kubelet.shutdown().await;
    let created = h.create_pod(&userns_pod("legacy"));
    let uid = created.metadata.uid.clone();
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "legacy".to_owned(),
        namespace: NS.to_owned(),
        hostname: "legacy".to_owned(),
        host_network: false,
        share_pid: false,
        user_ns: None,
        runtime_handler: String::new(),
        ..SandboxConfig::default()
    })
    .await
    .unwrap();
    h.net
        .setup(&NetworkAttachment {
            pod_uid: uid.clone(),
            name: "legacy".to_owned(),
            namespace: NS.to_owned(),
            netns: h.rt.sandbox_netns(&uid),
            ..NetworkAttachment::default()
        })
        .await
        .unwrap();

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(
        h.rt.sandbox_config(&uid).is_none(),
        "stale host-ID sandbox must be torn down, never kept in service"
    );
    assert!(h.rt.containers().is_empty());
    assert!(h.has_event(
        "FailedCreatePodSandBox",
        "user namespaces are not supported"
    ));
    h.kubelet.shutdown().await;
}

/// Finding 20: `FakeRuntime` enforces live `pid_target` consistency just like
/// the real runtime: if the target container exits between create and start,
/// starting the ephemeral container fails clearly.
#[tokio::test(start_paused = true)]
async fn fake_runtime_enforces_live_pid_target_at_create_and_start() {
    use rk_kubelet::runtime::{ContainerConfig, PodRuntime, SandboxConfig, container_id};

    let rt = rk_kubelet::fake::FakeRuntime::default();
    let uid = "pod-pid-target-1";
    rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.to_owned(),
        name: "web".to_owned(),
        namespace: NS.to_owned(),
        hostname: "web".to_owned(),
        ..SandboxConfig::default()
    })
    .await
    .unwrap();
    let app_id = container_id(uid, "app", 0);
    let dbg_id = container_id(uid, "debugger", 0);
    rt.create_container(&ContainerConfig {
        pod_uid: uid.to_owned(),
        name: "app".to_owned(),
        id: app_id.clone(),
        ..ContainerConfig::default()
    })
    .await
    .unwrap();
    // Target is still Created (not Running): create_container with pid_target fails.
    let err_not_running = rt
        .create_container(&ContainerConfig {
            pod_uid: uid.to_owned(),
            name: "debugger".to_owned(),
            id: dbg_id.clone(),
            pid_target: Some(app_id.clone()),
            ..ContainerConfig::default()
        })
        .await
        .expect_err("target container is not running");
    assert!(
        err_not_running.detail().contains("not running"),
        "{err_not_running}"
    );

    // Start target, create debugger, then crash target before starting debugger.
    rt.start_container(&app_id).await.unwrap();
    rt.create_container(&ContainerConfig {
        pod_uid: uid.to_owned(),
        name: "debugger".to_owned(),
        id: dbg_id.clone(),
        pid_target: Some(app_id.clone()),
        ..ContainerConfig::default()
    })
    .await
    .unwrap();
    rt.crash(&app_id, 1);
    let err_gone = rt
        .start_container(&dbg_id)
        .await
        .expect_err("target container exited before start");
    assert!(err_gone.detail().contains("not running"), "{err_gone}");
}

/// Blocker 2 regression:
/// 1. A worker registering and allocating a user-ID range concurrently with an
///    in-flight orphan sweep never has its range pruned by a stale snapshot, so
///    a second pod can never be handed the same host ID range.
/// 2. Incomplete rootfs/volume inventory never prunes checkpointed user-ID
///    ranges; once inventory recovers, truly orphaned ranges are released under
///    a reap claim.
#[tokio::test(start_paused = true)]
async fn orphan_sweep_protects_concurrent_worker_userns_and_incomplete_inventory() {
    let h = Harness::start().await;
    h.rt.set_user_namespaces(true);

    // Pause an orphan sweep mid-pass (inside `list_leaked_pod_uids`) while a
    // brand-new `hostUsers: false` pod registers and allocates its ID range.
    let (entered, release) = h.rt.arm_list_leaked_barrier();
    let (sweep_res, (uid1, m1)) = tokio::join!(h.kubelet.recover_existing_pods(), async {
        entered.notified().await;
        let p1 = h.create_pod(&userns_pod("concurrent-1"));
        let uid1 = p1.metadata.uid.clone();
        ready(&h, "concurrent-1").await;
        let m1 = h
            .kubelet
            .userns()
            .get(&uid1)
            .expect("concurrent worker must hold an allocated userns range");
        release.notify_one();
        (uid1, m1)
    });
    sweep_res.expect("sweep");
    assert_eq!(
        h.kubelet.userns().get(&uid1),
        Some(m1),
        "orphan sweep must never release a concurrently registered live pod's user-ID range"
    );

    // A second pod must receive a strictly disjoint host ID range.
    let p2 = h.create_pod(&userns_pod("concurrent-2"));
    let uid2 = p2.metadata.uid.clone();
    ready(&h, "concurrent-2").await;
    let m2 = h
        .kubelet
        .userns()
        .get(&uid2)
        .expect("second pod must have a userns range");
    assert_ne!(
        m1.host_start, m2.host_start,
        "two live pods must never collide on host user-ID ranges"
    );

    // Incomplete inventory (unreadable rootfs markers or failed listing) must
    // NEVER prune checkpointed userns ranges.
    let stale_uid = "stale-orphan-userns-uid";
    let stale_map = h.kubelet.userns().get_or_create(stale_uid).unwrap();
    h.rt.set_unreadable_markers(1);
    h.kubelet.recover_existing_pods().await.expect("sweep 1");
    assert_eq!(
        h.kubelet.userns().get(stale_uid),
        Some(stale_map),
        "incomplete rootfs inventory (unreadable marker) must not prune userns ranges"
    );
    h.rt.set_unreadable_markers(0);
    h.rt.fail_leaked_listing(1);
    h.kubelet.recover_existing_pods().await.expect("sweep 2");
    assert_eq!(
        h.kubelet.userns().get(stale_uid),
        Some(stale_map),
        "failed leaked-rootfs inventory must not prune userns ranges"
    );

    // Once inventory is complete, the truly orphaned checkpoint range is
    // claimed and released while live pods keep theirs.
    h.kubelet.recover_existing_pods().await.expect("sweep 3");
    assert!(
        h.kubelet.userns().get(stale_uid).is_none(),
        "stale orphan range should be released once inventory is complete"
    );
    assert_eq!(h.kubelet.userns().get(&uid1), Some(m1));
    assert_eq!(h.kubelet.userns().get(&uid2), Some(m2));
    h.kubelet.shutdown().await;
}

/// Blocker 3 regression: `spec.runtimeClassName` is resolved and enforced on
/// BOTH sandbox creation and restart adoption, including per-handler user
/// namespace capability checks.
#[tokio::test(start_paused = true)]
async fn runtime_class_enforced_on_userns_creation_and_adoption() {
    use rk_kubelet::runtime::{NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig};

    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    // Default runtime supports userns; `kata` does NOT; `isolated` DOES.
    h.rt.set_user_namespaces(true);
    h.rt.set_runtime_handler("kata", false);
    h.rt.set_runtime_handler("isolated", true);

    let mk_rc = |name: &str, handler: &str| rk_api_node::RuntimeClass {
        metadata: rk_api_meta::ObjectMeta {
            name: name.to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        handler: handler.to_owned(),
        ..rk_api_node::RuntimeClass::default()
    };
    h.api
        .create(&mk_rc("rc-no-userns", "kata"))
        .expect("create rc-no-userns");
    h.api
        .create(&mk_rc("rc-userns", "isolated"))
        .expect("create rc-userns");

    // 1. Unknown RuntimeClass fails closed (never starts on default runtime).
    let mut p_unknown = userns_pod("rc-unknown-pod");
    p_unknown.spec.runtime_class_name = Some("does-not-exist".to_owned());
    let u_unknown = h.create_pod(&p_unknown).metadata.uid;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(h.rt.sandbox_config(&u_unknown).is_none());
    assert!(h.kubelet.userns().get(&u_unknown).is_none());
    assert!(h.has_event("FailedCreatePodSandBox", "not found"));

    // 2. RuntimeClass whose handler lacks userns fails closed even though the
    //    default handler supports userns.
    let mut p_no_userns = userns_pod("rc-kata-pod");
    p_no_userns.spec.runtime_class_name = Some("rc-no-userns".to_owned());
    let u_no_userns = h.create_pod(&p_no_userns).metadata.uid;
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert!(
        h.rt.sandbox_config(&u_no_userns).is_none(),
        "pod requesting handler without userns must not start on default runtime"
    );
    assert!(h.kubelet.userns().get(&u_no_userns).is_none());

    // 3. RuntimeClass whose handler supports userns succeeds and receives the
    //    resolved handler in `SandboxConfig`.
    let mut p_ok = userns_pod("rc-ok-pod");
    p_ok.spec.runtime_class_name = Some("rc-userns".to_owned());
    let u_ok = h.create_pod(&p_ok).metadata.uid;
    ready(&h, "rc-ok-pod").await;
    let cfg_ok = h.rt.sandbox_config(&u_ok).expect("sandbox created");
    assert_eq!(cfg_ok.runtime_handler, "isolated");
    assert!(cfg_ok.user_ns.is_some());

    // 4. Adoption: an existing Ready sandbox created on the default runtime
    //    (`runtime_handler == ""`) MUST NOT be adopted by a pod requesting
    //    `rc-userns` (`handler: "isolated"`); it must be torn down and
    //    recreated with handler `"isolated"`.
    h.kubelet.shutdown().await;
    let mut p_adopt = userns_pod("rc-adopt-pod");
    p_adopt.spec.runtime_class_name = Some("rc-userns".to_owned());
    let u_adopt = h.create_pod(&p_adopt).metadata.uid;
    let preexisting_userns = rk_kubelet::userns::UserNsManager::new(110, Arc::clone(&cp))
        .unwrap()
        .get_or_create(&u_adopt)
        .unwrap();
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: u_adopt.clone(),
        name: "rc-adopt-pod".to_owned(),
        namespace: NS.to_owned(),
        hostname: "rc-adopt-pod".to_owned(),
        host_network: false,
        share_pid: false,
        user_ns: Some(preexisting_userns),
        runtime_handler: String::new(),
        ..SandboxConfig::default()
    })
    .await
    .unwrap();
    h.net
        .setup(&NetworkAttachment {
            pod_uid: u_adopt.clone(),
            name: "rc-adopt-pod".to_owned(),
            namespace: NS.to_owned(),
            netns: h.rt.sandbox_netns(&u_adopt),
            ..NetworkAttachment::default()
        })
        .await
        .unwrap();

    h.restart_kubelet().await;
    ready(&h, "rc-adopt-pod").await;
    let adopted_cfg = h.rt.sandbox_config(&u_adopt).expect("recreated sandbox");
    assert_eq!(
        adopted_cfg.runtime_handler, "isolated",
        "mismatched default-runtime sandbox must be replaced with requested handler"
    );
    assert!(
        h.op_index(&format!("remove_sandbox {u_adopt}")).is_some(),
        "stale mismatched sandbox must have been removed before recreation"
    );
    h.kubelet.shutdown().await;
}

/// Blocker 4 integration regression: ephemeral containers propagate effective
/// (pod-inherited or explicit) seccomp profiles into `ContainerConfig`, and
/// fail container creation explicitly when the runtime cannot enforce the
/// requested profile.
#[tokio::test(start_paused = true)]
async fn ephemeral_container_propagates_seccomp_and_fails_unsupported_profile() {
    use rk_kubelet::runtime::{SeccompProfile, container_id};

    let h = Harness::start().await;
    let mut p = pod("sec-pod", vec![container("app")]);
    p.spec.security_context = Some(Box::new(v1::PodSecurityContext {
        seccomp_profile: Some(Box::new(v1::SeccompProfile {
            type_: "RuntimeDefault".to_owned(),
            localhost_profile: None,
            ..v1::SeccompProfile::default()
        })),
        ..v1::PodSecurityContext::default()
    }));
    let created = h.create_pod(&p);
    let uid = created.metadata.uid.clone();
    ready(&h, "sec-pod").await;

    // 1. Ephemeral container without its own seccompProfile inherits RuntimeDefault.
    let mut updated = h.pod("sec-pod").unwrap();
    updated
        .spec
        .ephemeral_containers
        .push(v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "dbg-inherit".to_owned(),
                image: "busybox:latest".to_owned(),
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: "app".to_owned(),
        });
    h.api.force_update(&updated).expect("add dbg-inherit");
    let dbg_id = container_id(&uid, "dbg-inherit", 0);
    wait_until("dbg-inherit running", Duration::from_secs(30), || {
        h.rt.container_config(&dbg_id).is_some()
    })
    .await;
    let cfg = h.rt.container_config(&dbg_id).unwrap();
    assert_eq!(
        cfg.security.seccomp_profile,
        SeccompProfile::RuntimeDefault,
        "ephemeral container must inherit pod RuntimeDefault seccomp profile"
    );

    // 2. Ephemeral container with unsupported Localhost profile fails closed
    //    explicitly (never silently launched unconfined).
    let mut updated2 = h.pod("sec-pod").unwrap();
    updated2
        .spec
        .ephemeral_containers
        .push(v1::EphemeralContainer {
            ephemeral_container_common: v1::EphemeralContainerCommon {
                name: "dbg-local".to_owned(),
                image: "busybox:latest".to_owned(),
                security_context: Some(Box::new(v1::SecurityContext {
                    seccomp_profile: Some(Box::new(v1::SeccompProfile {
                        type_: "Localhost".to_owned(),
                        localhost_profile: Some("profiles/audit.json".to_owned()),
                        ..v1::SeccompProfile::default()
                    })),
                    ..v1::SecurityContext::default()
                })),
                ..v1::EphemeralContainerCommon::default()
            },
            target_container_name: "app".to_owned(),
        });
    h.api.force_update(&updated2).expect("add dbg-local");
    tokio::time::sleep(Duration::from_secs(20)).await;
    let dbg_local_id = container_id(&uid, "dbg-local", 0);
    assert!(
        h.rt.container_config(&dbg_local_id).is_none(),
        "unsupported Localhost seccomp profile must fail container creation explicitly"
    );
    h.kubelet.shutdown().await;
}

/// Blocker 5 regression: if initial pod-level parent cgroup setup fails,
/// containers MUST NOT start until the required parent cgroup limits succeed.
#[tokio::test(start_paused = true)]
async fn initial_pod_cgroup_failure_gates_container_startup() {
    let h = Harness::start().await;
    // Held until checked (never a count of syncs: how often a pod's own
    // status echo resyncs it is not what this test is about).
    h.rt.fail_pod_resource_updates(u32::MAX);

    let mut p = pod("pod-cg-gate", vec![sized("app", "500m", "128Mi")]);
    p.spec.resources = Some(Box::new(v1::ResourceRequirements {
        requests: list("500m", "256Mi"),
        limits: list("1", "256Mi"),
        ..v1::ResourceRequirements::default()
    }));
    let uid = h.create_pod(&p).metadata.uid;

    // While the first failure hits, no container may have been created/started.
    wait_until("failed sync recorded", Duration::from_secs(10), || {
        h.has_event("FailedSync", "initial pod cgroup setup failed")
    })
    .await;
    assert!(
        h.rt.containers().is_empty(),
        "containers must not start while initial pod cgroup setup is failing: {:?}",
        h.rt.op_names()
    );
    assert!(h.rt.pod_resources(&uid).is_none());
    h.rt.fail_pod_resource_updates(0);

    // Once retries clear the injected failures, pod cgroup limits are applied
    // first and only then does the container start.
    ready(&h, "pod-cg-gate").await;
    let applied =
        h.rt.pod_resources(&uid)
            .expect("pod cgroup limits applied before containers");
    assert_eq!(applied.memory_max, u64::try_from(256 * MI).unwrap());
    let pod_update_idx = h
        .op_index(&format!("update-pod {uid}"))
        .expect("update-pod op");
    let start_idx = h.op_index("start app#0").expect("start app#0 op");
    assert!(
        pod_update_idx < start_idx,
        "pod cgroup update must precede container start: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// Blocker 6 regression: a deferred (`Pending`) first pod-level resize when
/// prior pod-level allocation was `None` MUST NOT leak into the projected pod
/// or issue any `update_pod_resources` call to the runtime.
#[tokio::test(start_paused = true)]
async fn deferred_first_pod_level_resize_never_reaches_runtime() {
    let mut cfg = config();
    cfg.resources.cpu_millis = 2000;
    cfg.resources.memory_bytes = 2 * GI;
    cfg.resources.reserved_cpu_millis = 0;
    cfg.resources.reserved_memory_bytes = 0;
    let h = Harness::start_with(cfg).await;

    // Start Guaranteed pod with NO pod-level `spec.resources`: upstream
    // `ResourceConfigForPod` still applies the aggregated container limits
    // (500m / 512Mi) to the pod cgroup.
    let p = pod("defer-pod-lvl", vec![sized("app", "500m", "512Mi")]);
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "defer-pod-lvl").await;
    let initial =
        h.rt.pod_resources(&uid)
            .expect("Guaranteed pod cgroup initialized from container limits");
    assert_eq!(initial.memory_max, u64::try_from(512 * MI).unwrap());
    let before_ops = h.ops_matching(&format!("update-pod {uid}")).len();

    // Request a first pod-level resize exceeding node capacity -> Deferred/Pending.
    let mut updated = h.pod("defer-pod-lvl").unwrap();
    updated.spec.resources = Some(Box::new(v1::ResourceRequirements {
        requests: list("4", "4Gi"),
        limits: list("4", "4Gi"),
        ..v1::ResourceRequirements::default()
    }));
    h.api
        .force_update(&updated)
        .expect("request pod-level resize");

    wait_until("PodResizePending", Duration::from_secs(30), || {
        h.pod("defer-pod-lvl")
            .is_some_and(|p| condition(&p, "PodResizePending").as_deref() == Some("True"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(20)).await;

    assert_eq!(
        h.rt.pod_resources(&uid),
        Some(initial),
        "deferred first pod-level resize must NEVER be applied to runtime"
    );
    assert_eq!(
        h.ops_matching(&format!("update-pod {uid}")).len(),
        before_ops,
        "no update-pod call may be issued for a deferred first pod-level resize: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// R3 blocker 3 regression: on kubelet restart, a running default-handler
/// sandbox left behind for a pod whose `RuntimeClass` now resolves to an
/// unsupported handler MUST be torn down (as steady-state reconciliation
/// would), never left running on the wrong handler across retries.
#[tokio::test(start_paused = true)]
async fn restart_tears_down_default_sandbox_for_unsupported_runtime_class() {
    use rk_kubelet::runtime::{NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig};

    let mut h = Harness::start().await;
    h.api
        .create(&rk_api_node::RuntimeClass {
            metadata: rk_api_meta::ObjectMeta {
                name: "rc-gvisor".to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            // The fake runtime has no `gvisor` handler registered.
            handler: "gvisor".to_owned(),
            ..rk_api_node::RuntimeClass::default()
        })
        .expect("create rc-gvisor");

    h.kubelet.shutdown().await;
    let mut p = pod("rc-unsupported-adopt", vec![container("app")]);
    p.spec.runtime_class_name = Some("rc-gvisor".to_owned());
    let uid = h.create_pod(&p).metadata.uid;
    // The previous kubelet left a Ready default-handler sandbox + CNI attachment.
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "rc-unsupported-adopt".to_owned(),
        namespace: NS.to_owned(),
        hostname: "rc-unsupported-adopt".to_owned(),
        host_network: false,
        share_pid: false,
        user_ns: None,
        runtime_handler: String::new(),
        ..SandboxConfig::default()
    })
    .await
    .unwrap();
    h.net
        .setup(&NetworkAttachment {
            pod_uid: uid.clone(),
            name: "rc-unsupported-adopt".to_owned(),
            namespace: NS.to_owned(),
            netns: h.rt.sandbox_netns(&uid),
            ..NetworkAttachment::default()
        })
        .await
        .unwrap();
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));

    h.restart_kubelet().await;
    wait_until(
        "mismatched sandbox torn down",
        Duration::from_secs(30),
        || h.rt.sandbox_ready(&uid).is_none(),
    )
    .await;
    assert!(
        h.op_index(&format!("remove_sandbox {uid}")).is_some(),
        "mismatched default-handler sandbox must be removed: {:?}",
        h.rt.op_names()
    );
    assert!(h.has_event("SandboxChanged", "will be killed and re-created"));
    assert!(h.has_event("FailedCreatePodSandBox", "not supported"));
    assert!(
        h.net.teardowns().contains(&uid),
        "stale CNI attachment of the mismatched sandbox released"
    );

    // Retries never resurrect a sandbox on the default handler.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(h.rt.sandbox_config(&uid).is_none());
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {uid}")).len(),
        1,
        "only the pre-restart sandbox was ever created: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// R4 blocker 1 regression: on kubelet restart, a running sandbox left on
/// the default handler for a pod whose `RuntimeClass` now resolves to a
/// different (supported) handler MUST be torn down even while a required
/// volume (a missing `ConfigMap`) keeps failing `MountVolume.SetUp` — the
/// isolation check runs before volume setup, so the wrong-handler workload
/// never survives the volume retries.
#[tokio::test(start_paused = true)]
async fn restart_tears_down_wrong_handler_sandbox_while_required_volume_is_missing() {
    use rk_kubelet::runtime::{NetworkAttachment, PodNetwork, PodRuntime, SandboxConfig};

    let mut h = Harness::start().await;
    h.rt.set_runtime_handler("kata", false);
    h.api
        .create(&rk_api_node::RuntimeClass {
            metadata: rk_api_meta::ObjectMeta {
                name: "rc-kata".to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            handler: "kata".to_owned(),
            ..rk_api_node::RuntimeClass::default()
        })
        .expect("create rc-kata");

    h.kubelet.shutdown().await;
    let mut p = pod("rc-wrong-handler-novol", vec![container("app")]);
    p.spec.runtime_class_name = Some("rc-kata".to_owned());
    p.spec.volumes = vec![v1::Volume {
        name: "config".to_owned(),
        volume_source: v1::VolumeSource {
            config_map: Some(Box::new(v1::ConfigMapVolumeSource {
                local_object_reference: v1::LocalObjectReference {
                    name: "missing-config".to_owned(),
                },
                ..v1::ConfigMapVolumeSource::default()
            })),
            ..v1::VolumeSource::default()
        },
    }];
    let uid = h.create_pod(&p).metadata.uid;
    // The previous kubelet left a Ready default-handler sandbox + CNI attachment.
    h.rt.create_sandbox(&SandboxConfig {
        pod_uid: uid.clone(),
        name: "rc-wrong-handler-novol".to_owned(),
        namespace: NS.to_owned(),
        hostname: "rc-wrong-handler-novol".to_owned(),
        host_network: false,
        share_pid: false,
        user_ns: None,
        runtime_handler: String::new(),
        ..SandboxConfig::default()
    })
    .await
    .unwrap();
    h.net
        .setup(&NetworkAttachment {
            pod_uid: uid.clone(),
            name: "rc-wrong-handler-novol".to_owned(),
            namespace: NS.to_owned(),
            netns: h.rt.sandbox_netns(&uid),
            ..NetworkAttachment::default()
        })
        .await
        .unwrap();
    assert_eq!(h.rt.sandbox_ready(&uid), Some(true));

    h.restart_kubelet().await;
    wait_until(
        "wrong-handler sandbox torn down despite the missing volume",
        Duration::from_secs(30),
        || h.rt.sandbox_ready(&uid).is_none(),
    )
    .await;
    assert!(
        h.op_index(&format!("remove_sandbox {uid}")).is_some(),
        "wrong-handler sandbox must be removed: {:?}",
        h.rt.op_names()
    );
    assert!(h.has_event("SandboxChanged", "will be killed and re-created"));
    assert!(
        h.net.teardowns().contains(&uid),
        "stale CNI attachment of the wrong-handler sandbox released"
    );
    wait_until("FailedMount", Duration::from_secs(30), || {
        h.has_event("FailedMount", "missing-config")
    })
    .await;

    // Volume retries never resurrect (or create) a sandbox while the
    // required volume is still missing.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(h.rt.sandbox_config(&uid).is_none());
    assert_eq!(
        h.ops_matching(&format!("create_sandbox {uid}")).len(),
        1,
        "only the pre-restart sandbox was ever created: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// R3 blocker 6 regression: recreating the sandbox of the same pod UID
/// replaces its pod parent cgroup (fresh, unlimited), so the pod-level cgroup
/// limits MUST be re-applied to the new sandbox before any container starts
/// in it — even though the desired allocation equals the previously
/// checkpointed `pod_level_actuated` value.
#[tokio::test(start_paused = true)]
async fn recreated_sandbox_reapplies_pod_cgroup_before_container_start() {
    let h = Harness::start().await;
    let mut p = pod("pod-cg-recreate", vec![sized("app", "500m", "128Mi")]);
    p.spec.resources = Some(Box::new(v1::ResourceRequirements {
        requests: list("500m", "256Mi"),
        limits: list("1", "256Mi"),
        ..v1::ResourceRequirements::default()
    }));
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "pod-cg-recreate").await;
    assert!(h.rt.pod_resources(&uid).is_some());
    assert_eq!(h.ops_matching(&format!("update-pod {uid}")).len(), 1);

    h.rt.lose_sandbox(&uid);
    wait_until(
        "app restarted in a new sandbox",
        Duration::from_secs(120),
        || {
            h.ops_matching(&format!("create_sandbox {uid}")).len() == 2
                && h.ops_matching("start app#").len() == 2
        },
    )
    .await;

    let names = h.rt.op_names();
    let positions = |prefix: &str| -> Vec<usize> {
        names
            .iter()
            .enumerate()
            .filter(|(_, o)| o.starts_with(prefix))
            .map(|(i, _)| i)
            .collect()
    };
    let creates = positions(&format!("create_sandbox {uid}"));
    let removes = positions(&format!("remove_sandbox {uid}"));
    let updates = positions(&format!("update-pod {uid}"));
    let starts = positions("start app#");
    let (second_create, second_start) = (creates[1], starts[1]);
    assert!(
        removes.iter().any(|&r| r < second_create),
        "old sandbox (and its parent cgroup) removed before recreation: {names:?}"
    );
    assert!(
        updates
            .iter()
            .any(|&u| u > second_create && u < second_start),
        "pod-level cgroup update must hit the replacement sandbox before its container starts: {names:?}"
    );
    let applied =
        h.rt.pod_resources(&uid)
            .expect("pod cgroup limits re-applied to the new sandbox");
    assert_eq!(applied.memory_max, u64::try_from(256 * MI).unwrap());
    h.kubelet.shutdown().await;
}

/// R3 blocker 2 regression: an orphan whose rootfs owner marker is readable
/// during the sweep inventory but unreadable during teardown (the runtime
/// then reports a "successful" teardown while the rootfs survives
/// unattributed) MUST keep its user-ID range: the range is released only
/// after a complete post-cleanup inventory, taken under the reap claim,
/// confirms zero remaining references.
#[tokio::test(start_paused = true)]
async fn orphan_range_kept_when_marker_unreadable_at_teardown() {
    let h = Harness::start().await;
    h.rt.set_user_namespaces(true);
    let orphan = "orphan-unreadable-at-teardown";
    let range = h.kubelet.userns().get_or_create(orphan).unwrap();
    h.rt.leak_rootfs(orphan);
    h.rt.unreadable_marker_on_remove(orphan);

    let cleaned = h.kubelet.recover_existing_pods().await.expect("sweep 1");
    assert_eq!(
        cleaned, 1,
        "remove_sandbox of the orphan itself reported success"
    );
    assert_eq!(
        h.kubelet.userns().get(orphan),
        Some(range),
        "range must NOT be released when the post-cleanup inventory cannot confirm teardown"
    );
    assert!(h.kubelet.orphans_pending(), "release stays pending");

    // While the marker stays unreadable, retries never release the range.
    h.kubelet.recover_existing_pods().await.expect("sweep 2");
    assert_eq!(h.kubelet.userns().get(orphan), Some(range));

    // A new pod can never be handed the protected range meanwhile.
    let fresh = h.kubelet.userns().get_or_create("fresh-pod-uid").unwrap();
    assert_ne!(fresh.host_start, range.host_start);
    h.kubelet.userns().release("fresh-pod-uid").unwrap();

    // Once the leftover is repaired (no unreadable marker, nothing leaked),
    // a complete post-cleanup inventory confirms teardown and releases it.
    h.rt.set_unreadable_markers(0);
    h.kubelet.recover_existing_pods().await.expect("sweep 3");
    assert!(
        h.kubelet.userns().get(orphan).is_none(),
        "confirmed teardown releases the orphan range"
    );
    assert!(!h.kubelet.orphans_pending());
    h.kubelet.shutdown().await;
}

/// F340-R4-10 (and F-330 (1)): the `RestartContainer` resize stop exits
/// cleanly, its replacement's creation fails (`waiting`, `lastState` 0),
/// then the runtime loses everything and the first creation on the new one
/// fails too. The durable replacement obligation keeps the pod from ever
/// completing on the old clean exit; once creation works, attempt 1 runs
/// with the new limits.
#[tokio::test(start_paused = true)]
async fn f340_r4_10_a_failed_replacement_keeps_the_obligation() {
    let cp = Arc::new(CheckpointDir::in_memory());
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::clone(&cp));
    let mut h = Harness::start_with(cfg).await;
    let mut c = sized("c1", "100m", "100Mi");
    c.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "memory".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    let mut p = pod("job", vec![c]);
    p.spec.restart_policy = "OnFailure".to_owned();
    h.create_pod(&p);
    ready(&h, "job").await;
    let failing = ContainerScript {
        sigterm_exit_code: 0,
        fail_create: true,
        ..ContainerScript::default()
    };
    h.rt.script("c1", failing.clone());
    resize(&h, "job", "c1", "100m", "256Mi");
    let create_failed = |h: &Harness| {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| {
                s.state
                    .waiting
                    .as_ref()
                    .is_some_and(|w| w.reason == "CreateContainerError")
            })
        })
    };
    wait_until(
        "replacement creation failed, lastState 0",
        Duration::from_secs(60),
        || {
            create_failed(&h)
                && h.pod("job").is_some_and(|p| {
                    status_of(&p, "c1").is_some_and(|s| {
                        s.last_state
                            .terminated
                            .as_ref()
                            .is_some_and(|t| t.exit_code == 0)
                    })
                })
        },
    )
    .await;
    h.rt = Arc::new(rk_kubelet::fake::FakeRuntime::new(Arc::clone(&h.clock)));
    h.rt.script("c1", failing);
    let before = h.api.history::<v1::Pod>(crate::harness::NS, "job").len();
    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    h.rt.script("c1", ContainerScript::default());
    wait_until("attempt 1 running", Duration::from_secs(300), || {
        h.pod("job").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count >= 1 && s.state.running.is_some())
                && limits_of(&p, "c1") == Some(("100m".into(), "256Mi".into()))
        })
    })
    .await;
    let terminal = h
        .api
        .history::<v1::Pod>(crate::harness::NS, "job")
        .into_iter()
        .skip(before)
        .any(|p| p.status.phase == "Succeeded" || p.status.phase == "Failed");
    assert!(!terminal, "the old clean exit completed the pod");
    h.kubelet.shutdown().await;
}

/// F340-R4-11: a `RestartContainer` resize stops the container (it exits
/// at once on `SIGTERM`); no other restart kill acts on the stale snapshot:
/// the container is stopped once, never again after it exited.
#[tokio::test(start_paused = true)]
async fn f340_r4_11_a_resize_stop_is_never_repeated() {
    let h = Harness::start().await;
    h.rt.reject_stops_of_exited(true);
    let mut c = sized("c1", "100m", "100Mi");
    c.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "memory".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    h.create_pod(&pod("web", vec![c]));
    ready(&h, "web").await;
    h.rt.script(
        "c1",
        ContainerScript {
            sigterm_exit_code: 0,
            sigterm_exit_after: Some(Duration::ZERO),
            ..ContainerScript::default()
        },
    );
    resize(&h, "web", "c1", "100m", "256Mi");
    wait_until("replacement running", Duration::from_secs(120), || {
        h.pod("web").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
        })
    })
    .await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(
        h.ops_matching("stop c1#0").len(),
        1,
        "{:?}",
        h.rt.op_names()
    );
    assert!(
        h.ops_matching("stop_exited").is_empty(),
        "an exited container was stopped again: {:?}",
        h.rt.op_names()
    );
    h.kubelet.shutdown().await;
}

/// Upstream v1.38 conformance `pod_level_resources.go`: "should support
/// pod-level resource limits and requests specification", plus its Burstable
/// sibling with containers that are Guaranteed on their own: the QoS class of
/// a Running pod comes from `spec.resources`, which stays as submitted.
#[tokio::test(start_paused = true)]
async fn running_pod_qos_comes_from_pod_level_resources() {
    let h = Harness::start().await;
    let bare = vec![container("c1"), container("c2")];
    let guaranteed = vec![sized("c1", "20m", "20Mi"), sized("c2", "30m", "30Mi")];
    for (name, requests, containers, qos, oom_score_adj) in [
        ("plr-g", ("100m", "100Mi"), bare, "Guaranteed", Some(-997)),
        ("plr-b", ("50m", "50Mi"), guaranteed, "Burstable", None),
    ] {
        let resources = Some(Box::new(v1::ResourceRequirements {
            requests: list(requests.0, requests.1),
            limits: list("100m", "100Mi"),
            ..v1::ResourceRequirements::default()
        }));
        let mut p = pod(name, containers);
        p.spec.resources.clone_from(&resources);
        let submitted = h.create_pod(&p);
        ready(&h, name).await;

        let live = h.pod(name).expect("pod");
        assert_eq!(live.status.phase, "Running", "{name}");
        assert_eq!(live.status.qos_class, qos, "{name}");
        assert_eq!(live.spec.resources, resources, "{name}");
        assert_eq!(live.spec.containers, submitted.spec.containers, "{name}");
        assert_eq!(live.status.resources, resources, "{name}");
        assert_eq!(
            live.status.allocated_resources,
            list(requests.0, requests.1),
            "{name}"
        );
        for c in ["c1", "c2"] {
            let st = status_of(&live, c).expect("container status");
            assert!(st.ready && st.state.running.is_some(), "{name}/{c}");
            let adj =
                h.rt.container_oom_score_adj(&runtime_id(&h, name, c))
                    .expect("oom_score_adj");
            match oom_score_adj {
                Some(want) => assert_eq!(adj, want, "{name}/{c}"),
                None => assert!((3..1000).contains(&adj), "{name}/{c}: {adj}"),
            }
        }
    }
    h.kubelet.shutdown().await;
}

/// PLR (`InPlacePodLevelResourcesVerticalScaling`): `pod.status.allocatedResources`
/// and `pod.status.resources`, container cgroup inheritance of `spec.resources.limits`,
/// `oom_score_adj` for Guaranteed pods (`-997`), in-place propagation when
/// `spec.resources` grows/shrinks, no `ResizeCompleted` on initial creation, and
/// single restart when `RestartContainer` is set on an inheriting container.
#[tokio::test(start_paused = true)]
async fn pod_level_resize_status_inherited_limits_oom_and_restart() {
    let h = Harness::start().await;
    let mut p = pod("plr-inplace", vec![container("c1")]);
    p.spec.resources = Some(Box::new(v1::ResourceRequirements {
        requests: list("80m", "95Mi"),
        limits: list("80m", "95Mi"),
        ..v1::ResourceRequirements::default()
    }));
    let uid = h.create_pod(&p).metadata.uid;
    ready(&h, "plr-inplace").await;

    let live = h.pod("plr-inplace").expect("pod");
    let alloc = live
        .status
        .allocated_resources
        .as_ref()
        .expect("pod.status.allocatedResources");
    assert_eq!(
        alloc.get("cpu").map(rk_api_meta::Quantity::as_str),
        Some("80m")
    );
    assert_eq!(
        alloc.get("memory").map(rk_api_meta::Quantity::as_str),
        Some("95Mi")
    );
    let st_res = live
        .status
        .resources
        .as_deref()
        .expect("pod.status.resources");
    assert_eq!(
        st_res
            .limits
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("80m")
    );

    let cid = runtime_id(&h, "plr-inplace", "c1");
    let init_lim = h.rt.container_resources(&cid).expect("c1 limits");
    assert_eq!(init_lim.cpu_quota_us, 8_000);
    assert_eq!(init_lim.memory_max, u64::try_from(95 * MI).unwrap());
    assert_eq!(h.rt.container_oom_score_adj(&cid), Some(-997));
    // Container status resources must remain empty (no inherited limits leaked).
    let cs = status_of(&live, "c1").expect("c1 status");
    assert!(
        cs.resources
            .as_deref()
            .and_then(|r| r.limits.as_ref())
            .is_none_or(std::collections::BTreeMap::is_empty)
    );
    assert!(
        !h.events()
            .iter()
            .any(|e| e.involved_object.name == "plr-inplace" && e.reason == "ResizeCompleted"),
        "must not emit ResizeCompleted on initial creation"
    );

    // Grow pod-level resources: inheriting container cgroup updates in place.
    update_spec(&h, "plr-inplace", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("100m", "120Mi"),
            limits: list("100m", "120Mi"),
            ..v1::ResourceRequirements::default()
        }));
    });
    wait_until("plr grown", Duration::from_secs(30), || {
        h.pod("plr-inplace").is_some_and(|p| {
            p.status
                .allocated_resources
                .as_ref()
                .and_then(|m| m.get("cpu"))
                .map(rk_api_meta::Quantity::as_str)
                == Some("100m")
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    let grown_lim = h.rt.container_resources(&cid).expect("c1 grown limits");
    assert_eq!(grown_lim.cpu_quota_us, 10_000);
    assert_eq!(grown_lim.memory_max, u64::try_from(120 * MI).unwrap());
    assert_eq!(
        status_of(&h.pod("plr-inplace").unwrap(), "c1")
            .unwrap()
            .restart_count,
        0
    );

    // Shrink pod-level resources: inheriting container shrinks in place too.
    update_spec(&h, "plr-inplace", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("60m", "64Mi"),
            limits: list("60m", "64Mi"),
            ..v1::ResourceRequirements::default()
        }));
    });
    wait_until("plr shrunk", Duration::from_secs(30), || {
        h.pod("plr-inplace").is_some_and(|p| {
            p.status
                .resources
                .as_deref()
                .and_then(|r| r.limits.as_ref())
                .and_then(|m| m.get("cpu"))
                .map(rk_api_meta::Quantity::as_str)
                == Some("60m")
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    let shrunk_lim = h.rt.container_resources(&cid).expect("c1 shrunk limits");
    assert_eq!(shrunk_lim.cpu_quota_us, 6_000);
    assert_eq!(shrunk_lim.memory_max, u64::try_from(64 * MI).unwrap());
    assert_eq!(h.rt.pod_resources(&uid).unwrap().cpu_quota_us, 6_000);

    // RestartContainer policy on an inheriting container restarts it exactly once.
    let mut c_restart = container("c1");
    c_restart.resize_policy = vec![v1::ContainerResizePolicy {
        resource_name: "cpu".to_owned(),
        restart_policy: "RestartContainer".to_owned(),
    }];
    let mut pr = pod("plr-restart", vec![c_restart]);
    pr.spec.resources = Some(Box::new(v1::ResourceRequirements {
        requests: list("80m", "95Mi"),
        limits: list("80m", "95Mi"),
        ..v1::ResourceRequirements::default()
    }));
    h.create_pod(&pr);
    ready(&h, "plr-restart").await;
    update_spec(&h, "plr-restart", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("100m", "95Mi"),
            limits: list("100m", "95Mi"),
            ..v1::ResourceRequirements::default()
        }));
    });
    wait_until("plr restarted once", Duration::from_secs(60), || {
        h.pod("plr-restart").is_some_and(|p| {
            status_of(&p, "c1").is_some_and(|s| s.restart_count == 1 && s.state.running.is_some())
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    let new_cid = runtime_id(&h, "plr-restart", "c1");
    assert_eq!(
        h.rt.container_resources(&new_cid).unwrap().cpu_quota_us,
        10_000
    );
    assert_eq!(h.rt.container_oom_score_adj(&new_cid), Some(-997));
    h.kubelet.shutdown().await;
}

/// Adding `spec.resources` to a pod updates `pod.status.allocatedResources` from
/// aggregated container requests to the pod-level requests, and a deferred
/// pod-level resize keeps the prior `allocatedResources` until admitted.
#[tokio::test(start_paused = true)]
async fn pod_level_resize_adds_resources_and_preserves_allocated_when_deferred() {
    let mut cfg = config();
    cfg.resources.cpu_millis = 2000;
    cfg.resources.memory_bytes = 2 * GI;
    cfg.resources.reserved_cpu_millis = 0;
    cfg.resources.reserved_memory_bytes = 0;
    let h = Harness::start_with(cfg).await;
    let mut c1 = container("c1");
    c1.resources.requests = list("2m", "");
    c1.resources.limits = list("10m", "");
    h.create_pod(&pod("plr-add", vec![c1]));
    ready(&h, "plr-add").await;

    let initial = h.pod("plr-add").expect("pod");
    assert_eq!(
        initial
            .status
            .allocated_resources
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("2m")
    );
    assert!(initial.status.resources.is_none());

    update_spec(&h, "plr-add", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("5m", ""),
            limits: list("25m", ""),
            ..v1::ResourceRequirements::default()
        }));
    });
    wait_until("plr added", Duration::from_secs(30), || {
        h.pod("plr-add").is_some_and(|p| {
            p.status
                .allocated_resources
                .as_ref()
                .and_then(|m| m.get("cpu"))
                .map(rk_api_meta::Quantity::as_str)
                == Some("5m")
                && p.status
                    .resources
                    .as_deref()
                    .and_then(|r| r.limits.as_ref())
                    .and_then(|m| m.get("cpu"))
                    .map(rk_api_meta::Quantity::as_str)
                    == Some("25m")
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;

    // Request more than node capacity -> PodResizePending (Deferred), allocatedResources stays 5m.
    update_spec(&h, "plr-add", |spec| {
        spec.resources = Some(Box::new(v1::ResourceRequirements {
            requests: list("4", ""),
            limits: list("4", ""),
            ..v1::ResourceRequirements::default()
        }));
    });
    wait_until("plr pending", Duration::from_secs(30), || {
        h.pod("plr-add").is_some_and(|p| {
            cond(&p, "PodResizePending")
                .is_some_and(|c| matches!(c.reason.as_str(), "Deferred" | "Infeasible"))
        })
    })
    .await;
    assert_eq!(
        h.pod("plr-add")
            .unwrap()
            .status
            .allocated_resources
            .as_ref()
            .and_then(|m| m.get("cpu"))
            .map(rk_api_meta::Quantity::as_str),
        Some("5m")
    );
    h.kubelet.shutdown().await;
}

/// Astra 6.3 H4 regression: Guaranteed pod WITHOUT explicit `spec.resources`
/// must reconcile its parent cgroup on grow (parent BEFORE container) and
/// shrink (container BEFORE parent), never leaving the parent cgroup stale.
#[tokio::test(start_paused = true)]
async fn guaranteed_pod_without_spec_resources_reconciles_parent_cgroup_on_grow_and_shrink() {
    let h = Harness::start().await;
    let uid = h
        .create_pod(&pod("guar-cg", vec![sized("c1", "100m", "100Mi")]))
        .metadata
        .uid;
    ready(&h, "guar-cg").await;
    assert_eq!(
        h.rt.pod_resources(&uid)
            .map(|r| (r.cpu_quota_us, r.memory_max)),
        Some((10_000, u64::try_from(100 * MI).unwrap()))
    );
    assert!(
        h.pod("guar-cg").unwrap().status.resources.is_none(),
        "implicit Guaranteed pod must not fabricate Pod.status.resources"
    );

    // Grow 100m/100Mi -> 200m/200Mi: parent cgroup MUST grow BEFORE container update.
    resize(&h, "guar-cg", "c1", "200m", "200Mi");
    wait_until("guaranteed grow converged", Duration::from_secs(30), || {
        h.pod("guar-cg").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("200m".into(), "200Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    assert_eq!(
        h.rt.pod_resources(&uid)
            .map(|r| (r.cpu_quota_us, r.memory_max)),
        Some((20_000, u64::try_from(200 * MI).unwrap()))
    );
    let ops = h.rt.op_names();
    let grow_pod = ops
        .iter()
        .position(|o| {
            o.contains(&format!("update-pod {uid}"))
                && o.contains("memory=209715200 cpu=20000/100000")
        })
        .expect("parent grow op");
    let grow_ctr = ops
        .iter()
        .position(|o| o.contains("update c1#0 memory=209715200 cpu=20000/100000"))
        .expect("container grow op");
    assert!(
        grow_pod < grow_ctr,
        "Guaranteed parent cgroup must grow before container: {ops:?}"
    );

    // Shrink 200m/200Mi -> 100m/100Mi: container MUST shrink BEFORE parent cgroup.
    resize(&h, "guar-cg", "c1", "100m", "100Mi");
    wait_until(
        "guaranteed shrink converged",
        Duration::from_secs(30),
        || {
            h.pod("guar-cg").is_some_and(|p| {
                limits_of(&p, "c1") == Some(("100m".into(), "100Mi".into()))
                    && cond(&p, "PodResizeInProgress").is_none()
            })
        },
    )
    .await;
    assert_eq!(
        h.rt.pod_resources(&uid)
            .map(|r| (r.cpu_quota_us, r.memory_max)),
        Some((10_000, u64::try_from(100 * MI).unwrap()))
    );
    let ops = h.rt.op_names();
    let shrink_ctr = ops
        .iter()
        .rposition(|o| o.contains("update c1#0 memory=104857600 cpu=10000/100000"))
        .expect("container shrink op");
    let shrink_pod = ops
        .iter()
        .rposition(|o| {
            o.contains(&format!("update-pod {uid}"))
                && o.contains("memory=104857600 cpu=10000/100000")
        })
        .expect("parent shrink op");
    assert!(
        shrink_ctr < shrink_pod,
        "container must shrink before Guaranteed parent cgroup: {ops:?}"
    );
    assert_eq!(
        status_of(&h.pod("guar-cg").unwrap(), "c1")
            .unwrap()
            .restart_count,
        0
    );
    h.kubelet.shutdown().await;
}

/// Astra 6.3 H4 regression: a deferred container resize on a Guaranteed pod
/// without `spec.resources` must NOT touch the parent cgroup until accepted.
#[tokio::test(start_paused = true)]
async fn guaranteed_pod_deferred_resize_keeps_parent_cgroup_unchanged_until_admitted() {
    let mut cfg = config();
    cfg.resources.cpu_millis = 1_000;
    cfg.resources.memory_bytes = GI;
    cfg.resources.reserved_cpu_millis = 0;
    cfg.resources.reserved_memory_bytes = 0;
    let h = Harness::start_with(cfg).await;

    let uid = h
        .create_pod(&pod("guar-def", vec![sized("c1", "400m", "256Mi")]))
        .metadata
        .uid;
    let other_uid = h
        .create_pod(&pod("occupier", vec![sized("o1", "400m", "256Mi")]))
        .metadata
        .uid;
    ready(&h, "guar-def").await;
    ready(&h, "occupier").await;
    let initial = h.rt.pod_resources(&uid).expect("initial guaranteed parent");
    let before_ops = h.ops_matching(&format!("update-pod {uid}")).len();

    // Exceeds remaining node capacity (600m free, need +500m -> total 900m > 600m free): Deferred.
    resize(&h, "guar-def", "c1", "900m", "256Mi");
    wait_until("deferred", Duration::from_secs(30), || {
        h.pod("guar-def")
            .is_some_and(|p| cond(&p, "PodResizePending").is_some_and(|c| c.reason == "Deferred"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(h.rt.pod_resources(&uid), Some(initial));
    assert_eq!(
        h.ops_matching(&format!("update-pod {uid}")).len(),
        before_ops,
        "deferred resize must not update parent cgroup"
    );

    // Delete occupier -> deferred resize is admitted and parent cgroup grows to 900m.
    h.api
        .delete::<v1::Pod>("default", "occupier", Some(0))
        .unwrap();
    wait_until("occupier gone", Duration::from_secs(30), || {
        h.rt.pod_resources(&other_uid).is_none() || h.pod("occupier").is_none()
    })
    .await;
    wait_until("admitted after free", Duration::from_secs(60), || {
        h.pod("guar-def").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("900m".into(), "256Mi".into()))
                && cond(&p, "PodResizePending").is_none()
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    assert_eq!(
        h.rt.pod_resources(&uid).map(|r| r.cpu_quota_us),
        Some(90_000)
    );
    h.kubelet.shutdown().await;
}

/// Astra 6.3 H4 regression: initial parent-cgroup setup failure on a
/// Guaranteed pod without `spec.resources` must NOT be silently dropped; it
/// gates container start until retried, and resize parent failures report
/// `PodResizeInProgress(Error)` and recover cleanly on retry.
#[tokio::test(start_paused = true)]
async fn guaranteed_pod_parent_cgroup_failures_gate_start_and_recover_on_resize() {
    let h = Harness::start().await;
    h.rt.fail_pod_resource_updates(u32::MAX);

    let uid = h
        .create_pod(&pod("guar-fail", vec![sized("c1", "100m", "100Mi")]))
        .metadata
        .uid;
    wait_until(
        "initial pod cgroup failure reported",
        Duration::from_secs(10),
        || h.has_event("FailedSync", "initial pod cgroup setup failed"),
    )
    .await;
    assert!(
        h.rt.containers().is_empty(),
        "Guaranteed pod containers must not start while initial parent cgroup setup fails"
    );
    assert!(h.rt.pod_resources(&uid).is_none());

    // Clear initial failure: parent cgroup applied BEFORE container start.
    h.rt.fail_pod_resource_updates(0);
    ready(&h, "guar-fail").await;
    let pod_idx = h
        .op_index(&format!("update-pod {uid}"))
        .expect("initial update-pod");
    let start_idx = h.op_index("start c1#0").expect("start c1#0");
    assert!(pod_idx < start_idx);

    // Inject failure during grow resize -> Error reported, container not updated yet.
    h.rt.fail_pod_resource_updates(u32::MAX);
    resize(&h, "guar-fail", "c1", "250m", "200Mi");
    wait_until("resize error reported", Duration::from_secs(30), || {
        h.pod("guar-fail")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_some_and(|c| c.reason == "Error"))
    })
    .await;
    assert!(
        h.ops_matching("update c1#0").is_empty(),
        "container must not grow while parent cgroup grow is failing"
    );

    // Clear resize failure -> parent grows, container updates, resize completes.
    h.rt.fail_pod_resource_updates(0);
    wait_until("resize recovered", Duration::from_secs(60), || {
        h.pod("guar-fail").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("250m".into(), "200Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    assert_eq!(
        h.rt.pod_resources(&uid)
            .map(|r| (r.cpu_quota_us, r.memory_max)),
        Some((25_000, u64::try_from(200 * MI).unwrap()))
    );
    h.kubelet.shutdown().await;
}

/// Astra 6.3 H4 regression: checkpointed Guaranteed parent cgroup actuation
/// survives kubelet restart (no spurious updates in steady state, and pending
/// dirty/failed parent updates finish reconciling after restart).
#[tokio::test(start_paused = true)]
async fn guaranteed_pod_parent_cgroup_survives_and_recovers_across_kubelet_restart() {
    let mut cfg = config();
    cfg.checkpoints = Some(Arc::new(CheckpointDir::in_memory()));
    let mut h = Harness::start_with(cfg).await;

    let uid = h
        .create_pod(&pod("guar-rst", vec![sized("c1", "100m", "100Mi")]))
        .metadata
        .uid;
    ready(&h, "guar-rst").await;

    // Grow and converge, then restart in steady state -> zero extra update-pod calls.
    resize(&h, "guar-rst", "c1", "200m", "200Mi");
    wait_until("grown before restart", Duration::from_secs(30), || {
        h.pod("guar-rst").is_some_and(|p| {
            limits_of(&p, "c1") == Some(("200m".into(), "200Mi".into()))
                && cond(&p, "PodResizeInProgress").is_none()
        })
    })
    .await;
    let steady_ops = h.ops_matching(&format!("update-pod {uid}")).len();

    h.restart_kubelet().await;
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(
        h.ops_matching(&format!("update-pod {uid}")).len(),
        steady_ops,
        "steady-state restart must reuse checkpointed Guaranteed parent actuation"
    );

    // Now fail the shrink parent update after container shrinks, restart kubelet,
    // and verify the restarted kubelet finishes shrinking the parent cgroup.
    h.rt.fail_pod_resource_updates(u32::MAX);
    resize(&h, "guar-rst", "c1", "100m", "100Mi");
    wait_until("shrink parent error", Duration::from_secs(30), || {
        h.pod("guar-rst")
            .is_some_and(|p| cond(&p, "PodResizeInProgress").is_some_and(|c| c.reason == "Error"))
    })
    .await;
    assert_eq!(
        h.rt.pod_resources(&uid)
            .map(|r| (r.cpu_quota_us, r.memory_max)),
        Some((20_000, u64::try_from(200 * MI).unwrap())),
        "parent cgroup still at 200m/200Mi before restart"
    );

    h.rt.fail_pod_resource_updates(0);
    h.restart_kubelet().await;
    wait_until(
        "parent shrink recovered after restart",
        Duration::from_secs(60),
        || {
            h.rt.pod_resources(&uid).is_some_and(|r| {
                r.cpu_quota_us == 10_000 && r.memory_max == u64::try_from(100 * MI).unwrap()
            }) && h
                .pod("guar-rst")
                .is_some_and(|p| cond(&p, "PodResizeInProgress").is_none())
        },
    )
    .await;
    assert_eq!(
        status_of(&h.pod("guar-rst").unwrap(), "c1")
            .unwrap()
            .restart_count,
        0
    );
    h.kubelet.shutdown().await;
}
