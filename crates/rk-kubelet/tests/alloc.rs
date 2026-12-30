//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate for the steady-state
//! `pods/status` path: [`status_differs`] never clones the statuses it compares,
//! and an unchanged [`StatusManager::sync`] allocates nothing and writes nothing.
//! The same holds for an idle node's `nodes/status` tick
//! ([`NodeStatusReporter::sync`]).
//!
//! Counting is thread-isolated via `const`-initialised native TLS, so
//! allocations made by libtest's other threads never pollute the measurement.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1 as v1;
use rk_api_meta::wellknown::Time;
use rk_client_api::{Identity, RequestContext};
use rk_kubelet::api::Typed;
use rk_kubelet::clock::SystemClock;
use rk_kubelet::config::KubeletConfig;
use rk_kubelet::fake::FakeApiServer;
use rk_kubelet::node::{HealthSnapshot, NodeStatusOutcome, NodeStatusReporter, register_node};
use rk_kubelet::runtime::{ContainerExit, ContainerInfo, ContainerRunState};
use rk_kubelet::status::{
    ContainerView, PodStatusInput, PodStatusMemo, StatusManager, StatusWrite, compute_pod_status,
    status_differs,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
}

thread_local! {
    static THREAD_ALLOC: Cell<ThreadAllocState> = const {
        Cell::new(ThreadAllocState { tracking: false, calls: 0, bytes: 0 })
    };
}

#[inline]
fn record_alloc(size: usize) {
    if let Ok(()) = THREAD_ALLOC.try_with(|cell| {
        let mut state = cell.get();
        if state.tracking {
            state.calls = state.calls.saturating_add(1);
            state.bytes = state.bytes.saturating_add(size);
            cell.set(state);
        }
    }) {}
}

// SAFETY: Delegates every allocator operation directly to `std::alloc::System`
// while counting only the measuring thread's calls via `const` native TLS.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        record_alloc(layout.size());
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        record_alloc(new_size);
        // SAFETY: Delegates directly to the standard `System` allocator.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

fn arm() {
    THREAD_ALLOC.with(|cell| {
        cell.set(ThreadAllocState {
            tracking: true,
            calls: 0,
            bytes: 0,
        });
    });
}

fn disarm() -> (usize, usize) {
    THREAD_ALLOC.with(|cell| {
        let state = cell.get();
        cell.set(ThreadAllocState {
            tracking: false,
            calls: 0,
            bytes: 0,
        });
        (state.calls, state.bytes)
    })
}

fn sample_status() -> v1::PodStatus {
    v1::PodStatus {
        observed_generation: 4,
        phase: "Running".to_owned(),
        conditions: vec![
            v1::PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                last_probe_time: Time::from_unix(10, 0),
                last_transition_time: Time::from_unix(5, 0),
                ..v1::PodCondition::default()
            },
            v1::PodCondition {
                type_: "PodScheduled".to_owned(),
                status: "True".to_owned(),
                last_transition_time: Time::from_unix(4, 0),
                ..v1::PodCondition::default()
            },
        ],
        host_ip: "10.0.0.1".to_owned(),
        pod_ip: "10.1.0.2".to_owned(),
        pod_ips: vec![v1::PodIP {
            ip: "10.1.0.2".to_owned(),
        }],
        start_time: Some(Time::from_unix(1, 0)),
        container_statuses: vec![
            v1::ContainerStatus {
                name: "c1".to_owned(),
                image: "busybox".to_owned(),
                container_id: "rustkube://k1-0".to_owned(),
                ..v1::ContainerStatus::default()
            },
            v1::ContainerStatus {
                name: "c2".to_owned(),
                image: "busybox".to_owned(),
                container_id: "rustkube://k2-0".to_owned(),
                ..v1::ContainerStatus::default()
            },
        ],
        qos_class: "Burstable".to_owned(),
        ..v1::PodStatus::default()
    }
}

/// The pre-optimization implementation (two deep clones), kept as the
/// before-measurement.
fn clone_based_status_differs(a: &v1::PodStatus, b: &v1::PodStatus) -> bool {
    let strip = |s: &v1::PodStatus| {
        let mut s = s.clone();
        for c in &mut s.conditions {
            c.last_probe_time = Time::ZERO;
        }
        s
    };
    strip(a) != strip(b)
}

#[test]
fn status_differs_allocates_nothing() {
    let a = sample_status();
    let mut probe_only = a.clone();
    probe_only.conditions[0].last_probe_time = Time::from_unix(11, 0);
    let mut changed = a.clone();
    changed.container_statuses[0].image = "other".to_owned();

    arm();
    let same = status_differs(&a, &a);
    let probed = status_differs(&a, &probe_only);
    let differs = status_differs(&a, &changed);
    let (calls, bytes) = disarm();

    assert!(!same);
    assert!(!probed, "lastProbeTime alone is not a difference");
    assert!(differs);
    assert_eq!((calls, bytes), (0, 0), "status_differs must not allocate");
}

#[test]
fn clone_based_reference_allocates() {
    let a = sample_status();
    let mut probe_only = a.clone();
    probe_only.conditions[0].last_probe_time = Time::from_unix(11, 0);

    arm();
    let probed = clone_based_status_differs(&a, &probe_only);
    let (calls, bytes) = disarm();

    assert!(!probed);
    assert!(
        calls > 0 && bytes > 0,
        "the old implementation cloned both statuses ({calls} allocs, {bytes} bytes)"
    );
}

#[tokio::test]
async fn unchanged_status_sync_allocates_nothing_and_writes_nothing() {
    let api = Arc::new(FakeApiServer::new(Arc::new(SystemClock)));
    let status = sample_status();
    let pod = api
        .create::<v1::Pod>(&v1::Pod {
            metadata: rk_api_meta::meta_v1::ObjectMeta {
                namespace: "default".to_owned(),
                name: "p".to_owned(),
                ..rk_api_meta::meta_v1::ObjectMeta::default()
            },
            ..v1::Pod::default()
        })
        .unwrap();
    let mgr = StatusManager::new(
        Arc::clone(&api),
        RequestContext::new(Identity::node("n1").unwrap()),
    );

    assert_eq!(
        Box::pin(mgr.sync(&pod, &status)).await.unwrap(),
        StatusWrite::Updated
    );
    assert_eq!(mgr.writes(), 1);

    // Box the (large) future before arming so the pin allocation is not counted.
    let fut = Box::pin(mgr.sync(&pod, &status));
    arm();
    let second = fut.await.unwrap();
    let (calls, bytes) = disarm();

    assert_eq!(second, StatusWrite::Unchanged);
    assert_eq!(mgr.writes(), 1, "no redundant pods/status write");
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "steady-state sync must not allocate"
    );
}

/// An idle node's status tick compares its inputs in place; a changed input
/// is still written at once.
#[tokio::test]
async fn unchanged_node_status_sync_allocates_nothing() {
    let api = Arc::new(FakeApiServer::new(Arc::new(SystemClock)));
    let ctx = RequestContext::new(Identity::node("n1").unwrap());
    let mut cfg = KubeletConfig::new("n1");
    cfg.internal_ips = vec!["10.0.0.1".to_owned()];
    cfg.node_info.machine_id = "machine".to_owned();
    let health = HealthSnapshot {
        runtime_ready: true,
        network_ready: true,
        ..HealthSnapshot::default()
    };
    let now = SystemTime::now();
    register_node(&*api, &ctx, &cfg, health, now).await.unwrap();
    let mut reporter = NodeStatusReporter::default();
    reporter.set_runtime_handlers(vec![v1::NodeRuntimeHandler::default()]);
    reporter.set_device_resources(vec![("example.com/gpu".to_owned(), 2, 1)]);
    assert_eq!(
        Box::pin(reporter.sync(&*api, &ctx, &cfg, health, now))
            .await
            .unwrap(),
        NodeStatusOutcome::Updated
    );

    // Box the (large) future before arming so the pin allocation is not counted.
    let fut = Box::pin(reporter.sync(&*api, &ctx, &cfg, health, now));
    arm();
    let second = fut.await.unwrap();
    let counted = disarm();
    assert_eq!(second, NodeStatusOutcome::Skipped);
    assert_eq!(counted, (0, 0), "an unchanged tick must not allocate");

    // Every kind of input still forces a write.
    let pressured = HealthSnapshot {
        memory_pressure: true,
        ..health
    };
    macro_rules! assert_written {
        ($health:expr) => {
            assert_eq!(
                Box::pin(reporter.sync(&*api, &ctx, &cfg, $health, now))
                    .await
                    .unwrap(),
                NodeStatusOutcome::Updated
            );
        };
    }
    assert_written!(pressured);
    assert_written!(health);
    reporter.set_device_resources(vec![("example.com/gpu".to_owned(), 2, 2)]);
    assert_written!(health);
    reporter.set_runtime_handlers(Vec::new());
    assert_written!(health);
    cfg.resources.pods += 1;
    assert_written!(health);
    cfg.internal_ips = vec!["10.0.0.2".to_owned()];
    assert_written!(health);
    cfg.hostname = "renamed".to_owned();
    assert_written!(health);
    cfg.kubelet_port += 1;
    assert_written!(health);
    cfg.node_info.boot_id = "rebooted".to_owned();
    assert_written!(health);
}

/// A steady-state pod: one init container done, two app containers running
/// and ready, `pod.status` already carrying the previous computation (so
/// every condition keeps its recorded `lastTransitionTime`).
fn steady_pod_and_input() -> (v1::Pod, PodStatusInput) {
    let info = |id: &str, name: &str, state: ContainerRunState, exit: Option<i32>| ContainerInfo {
        id: id.to_owned(),
        pod_uid: "u1".to_owned(),
        name: name.to_owned(),
        attempt: 0,
        state,
        created_ns: 1,
        started_ns: 2_000_000_000,
        exit: exit.map(|code| ContainerExit {
            code,
            signal: 0,
            reason: "Completed".to_owned(),
            finished_ns: 3_000_000_000,
        }),
        logs_drained: Some(exit.is_some()),
    };
    let view = |name: &str, current: ContainerInfo, ready: bool| ContainerView {
        name: name.to_owned(),
        image: "busybox".to_owned(),
        current: Some(current),
        started: ready,
        ready,
        image_id: "sha256:abc".to_owned(),
        started_image: Some("busybox".to_owned()),
        ..ContainerView::default()
    };
    let input = PodStatusInput {
        init: vec![view(
            "init",
            info("i1-0", "init", ContainerRunState::Exited, Some(0)),
            false,
        )],
        app: vec![
            view(
                "c1",
                info("k1-0", "c1", ContainerRunState::Running, None),
                true,
            ),
            view(
                "c2",
                info("k2-0", "c2", ContainerRunState::Running, None),
                true,
            ),
        ],
        sandbox_ready: true,
        host_ip: "10.0.0.1".to_owned(),
        pod_ips: vec!["10.1.0.2".to_owned()],
        start_time: Some(Time::from_unix(1, 0)),
        ..PodStatusInput::default()
    };
    let mut pod = v1::Pod {
        metadata: rk_api_meta::meta_v1::ObjectMeta {
            namespace: "default".to_owned(),
            name: "p".to_owned(),
            uid: "u1".to_owned(),
            ..rk_api_meta::meta_v1::ObjectMeta::default()
        },
        ..v1::Pod::default()
    };
    pod.status = compute_pod_status(&pod, &input, SystemTime::UNIX_EPOCH);
    (pod, input)
}

/// Probe: allocations to produce the `PodStatus` of an unchanged pod with
/// the full [`compute_pod_status`] (the pre-memo per-sync cost).
#[test]
fn unchanged_pod_full_status_compute_allocations() {
    let (pod, input) = steady_pod_and_input();
    let later = SystemTime::UNIX_EPOCH + Duration::from_secs(60);

    arm();
    let status = compute_pod_status(&pod, &input, later);
    let (n, _bytes) = disarm();

    assert!(!status_differs(&status, &pod.status), "steady state");
    const UNCHANGED_POD_FULL_COMPUTE_ALLOCS_BUDGET: usize = 73;
    assert!(
        n <= UNCHANGED_POD_FULL_COMPUTE_ALLOCS_BUDGET,
        "UNCHANGED_POD_FULL_COMPUTE_ALLOCS measured {n}"
    );
}

/// Probe: allocations to produce the `PodStatus` of an unchanged pod through
/// the worker's [`PodStatusMemo`] (skip path: one clone of the cached
/// status, no recomputation).
#[test]
fn unchanged_pod_memo_status_allocations() {
    let (pod, input) = steady_pod_and_input();
    let pod = Arc::new(Typed(pod));
    let later = SystemTime::UNIX_EPOCH + Duration::from_secs(60);
    let mut memo = PodStatusMemo::new();
    let first = memo.compute(&pod, input.clone(), later);
    let again = input.clone();

    arm();
    let status = memo.compute(&pod, again, later + Duration::from_secs(30));
    let (n, _bytes) = disarm();

    assert_eq!(memo.hits(), 1, "served from the memo");
    assert_eq!(
        format!("{status:?}"),
        format!("{:?}", compute_pod_status(&pod, &input, later)),
    );
    assert!(!status_differs(&status, &first));
    const UNCHANGED_POD_MEMO_ALLOCS_BUDGET: usize = 38;
    assert!(
        n <= UNCHANGED_POD_MEMO_ALLOCS_BUDGET,
        "UNCHANGED_POD_MEMO_ALLOCS measured {n}"
    );
}
