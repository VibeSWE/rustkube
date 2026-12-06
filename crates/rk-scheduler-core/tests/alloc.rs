//! Checked-in `#[global_allocator]` (`CountingAlloc`) gate proving **0 heap
//! allocations** for steady-state scheduling: hundreds of **fresh, never
//! scheduled** precompiled pods (a disjoint warm-up batch sizes the scratch;
//! the measured batch is not a replay of it)
//! (resources, extended resources, host ports, tolerations, node affinity,
//! required anti-affinity, preferred affinity, hard + soft topology spread)
//! scheduled across 200 zoned/tainted nodes with
//! [`GenericScheduler::schedule_pod`] + [`ClusterSnapshot::assume_pod`], then
//! rolled back with [`ClusterSnapshot::forget_pod`], all reusing one
//! [`ScheduleScratch`].
//!
//! The DRA structured-parameters search ([`DraState::solve_node`]) is held
//! to the same bar: once its [`DraScratch`] is warmed, evaluating fresh pods'
//! claims (exact counts, constraints, shared capacity) across every node does
//! not allocate.
//!
//! Counting is thread-isolated via `const`-initialised native TLS so libtest's
//! other threads never pollute the measurement. Also reports per-cycle latency.

#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use rk_scheduler_core::{
    AcceptAllSelectors, DeviceClassInput, DraAllocationMode, DraAttributeValue, DraCapacity,
    DraConstraintInput, DraDeviceInput, DraNodeSelection, DraRequestInput, DraRequestMode,
    DraScratch, DraState, DraSubRequestInput, NANO, PodDraClaimRef, ResourceClaimInput,
    ResourceSliceInput,
};
use rk_scheduler_core::{
    ClusterSnapshot, GenericScheduler, LabelSelectorInput, NodeId, NodeInput,
    NodeSelectorTermInput, PodAffinityTermInput, PodInfo, PodInput, ScheduleOutcome,
    ScheduleScratch, SchedulerConfig, units,
};

struct CountingAlloc;

#[derive(Clone, Copy)]
struct ThreadAllocState {
    tracking: bool,
    calls: usize,
    bytes: usize,
}

thread_local! {
    /// Per-thread counter in `const`-initialised native TLS (no destructor, no
    /// lazy heap allocation).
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

fn measure_allocs<R>(f: impl FnOnce() -> R) -> (R, usize, usize) {
    let set_tracking = |on: bool| {
        THREAD_ALLOC.with(|cell| {
            let mut state = cell.get();
            state.tracking = on;
            cell.set(state);
        });
    };
    let before = THREAD_ALLOC.with(Cell::get);
    set_tracking(true);
    let result = f();
    set_tracking(false);
    let after = THREAD_ALLOC.with(Cell::get);
    (
        result,
        after.calls.saturating_sub(before.calls),
        after.bytes.saturating_sub(before.bytes),
    )
}

const NODES: usize = 200;
const PODS: usize = 400;
const GI: i64 = 1 << 30;
const ZONE: &str = "topology.kubernetes.io/zone";
const HOST: &str = "kubernetes.io/hostname";

fn cluster() -> ClusterSnapshot {
    let mut s = ClusterSnapshot::new();
    s.reserve(NODES, PODS * 3);
    s.upsert_namespace("prod", &[("env".into(), "prod".into())]);
    s.upsert_namespace("dev", &[("env".into(), "dev".into())]);
    for i in 0..NODES {
        let mut n = NodeInput::new(&format!("node-{i:03}"), 32_000, 128 * GI, 110)
            .label(ZONE, &format!("zone-{}", i % 10))
            .label("disk", if i % 3 == 0 { "ssd" } else { "hdd" })
            .label("gen", &(i % 7).to_string());
        if i % 4 == 0 {
            n = n.allocatable("example.com/gpu", units(8));
        }
        if i % 25 == 0 {
            n = n.taint("dedicated", "batch", "NoSchedule");
        }
        if i % 9 == 0 {
            n = n.taint("soft", "", "PreferNoSchedule");
        }
        s.upsert_node(&n).unwrap();
    }
    // Background bound pods so every index has real entries.
    for i in 0..NODES {
        let mut p = PodInput::new("prod", &format!("bg-{i}"))
            .label("app", &format!("svc-{}", i % 5))
            .request(500, GI)
            .on_node(&format!("node-{i:03}"));
        if i % 10 == 0 {
            p.pod_anti_affinity.required.push(PodAffinityTermInput::new(
                HOST,
                LabelSelectorInput::labels(&[("app", "web-0")]),
            ));
        }
        if i % 15 == 0 {
            p.pod_affinity.preferred.push((
                20,
                PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("tier", "cache")])),
            ));
        }
        s.upsert_pod(&p).unwrap();
    }
    s
}

fn workload(i: usize) -> PodInput {
    let ns = if i % 2 == 0 { "prod" } else { "dev" };
    let app = format!("web-{}", i % 8);
    let mut p = PodInput::new(ns, &format!("w-{i}"))
        .label("app", &app)
        .label("tier", if i % 3 == 0 { "cache" } else { "front" })
        .request(100 + i64::try_from(i % 7).unwrap() * 50, GI / 4)
        .priority(i32::try_from(i % 3).unwrap());
    match i % 8 {
        0 => {
            p = p.spread(
                1,
                ZONE,
                "DoNotSchedule",
                LabelSelectorInput::labels(&[("app", &app)]),
            );
        }
        1 => {
            p.pod_anti_affinity.required.push(PodAffinityTermInput::new(
                HOST,
                LabelSelectorInput::labels(&[("app", &app)]),
            ));
        }
        2 => {
            let mut term =
                PodAffinityTermInput::new(ZONE, LabelSelectorInput::labels(&[("app", "svc-1")]));
            term.namespace_selector = Some(LabelSelectorInput::labels(&[("env", "prod")]));
            p.pod_affinity.preferred.push((50, term));
        }
        3 => {
            p = p.host_port("", "TCP", 8000 + i32::try_from(i % 4).unwrap());
        }
        4 => {
            p.required_node_affinity = Some(vec![
                NodeSelectorTermInput::expr("disk", "In", &["ssd"]),
                NodeSelectorTermInput::expr("gen", "Gt", &["4"]),
            ]);
            p.preferred_node_affinity =
                vec![(30, NodeSelectorTermInput::expr("gen", "Lt", &["2"]))];
        }
        5 => {
            p = p.request_res("example.com/gpu", units(1)).toleration(
                "dedicated",
                "Equal",
                "batch",
                "NoSchedule",
            );
        }
        6 => {
            p = p.spread(
                2,
                HOST,
                "ScheduleAnyway",
                LabelSelectorInput::labels(&[("app", &app)]),
            );
        }
        _ => {
            p = p.toleration("soft", "Exists", "", "PreferNoSchedule");
        }
    }
    p
}

/// One round: schedule + assume every pod (choices recorded in `placed`), then
/// forget them all. Returns the number scheduled.
fn round(
    sched: &mut GenericScheduler,
    snap: &mut ClusterSnapshot,
    pods: &[Arc<PodInfo>],
    scratch: &mut ScheduleScratch,
    placed: &mut Vec<NodeId>,
    latencies: Option<&mut Vec<u64>>,
) -> usize {
    placed.clear();
    let mut lat = latencies;
    for pod in pods {
        let t0 = Instant::now();
        let outcome = sched.schedule_pod(snap, pod, scratch);
        if let ScheduleOutcome::Scheduled(r) = outcome {
            snap.assume_pod(Arc::clone(pod), r.node).unwrap();
            placed.push(r.node);
        }
        if let Some(l) = lat.as_deref_mut() {
            l.push(u64::try_from(t0.elapsed().as_nanos()).unwrap_or(u64::MAX));
        }
    }
    let scheduled = placed.len();
    for pod in pods {
        if snap.is_assumed(&pod.key) {
            snap.forget_pod(&pod.key).unwrap();
        }
    }
    scheduled
}

#[test]
fn steady_state_schedule_assume_forget_is_allocation_free() {
    let mut snap = cluster();
    // Disjoint batches: `warmup` sizes scratch/index capacity, `fresh` is a
    // different set of pods (distinct keys/UIDs) that has never been through a
    // cycle, so no lazily-grown buffer can hide behind a replay.
    let warmup: Vec<Arc<PodInfo>> = (0..PODS)
        .map(|i| snap.compile_pod(&workload(i)).unwrap())
        .collect();
    let fresh: Vec<Arc<PodInfo>> = (PODS..2 * PODS)
        .map(|i| snap.compile_pod(&workload(i)).unwrap())
        .collect();
    let mut scratch = ScheduleScratch::with_capacity_for(NODES, PODS * 3);
    let mut placed = Vec::with_capacity(PODS);
    let mut latencies = Vec::with_capacity(PODS);
    let baseline = snap.digest();

    let warm = round(
        &mut GenericScheduler::new(SchedulerConfig::default()),
        &mut snap,
        &warmup,
        &mut scratch,
        &mut placed,
        None,
    );
    assert!(warm >= PODS / 2, "most pods schedule: {warm}");
    assert!(
        warm < PODS,
        "some anti-affinity / port pods must be unschedulable"
    );
    assert_eq!(snap.digest(), baseline, "warm-up fully rolled back");

    let mut sched = GenericScheduler::new(SchedulerConfig::default());
    let (measured, calls, bytes) = measure_allocs(|| {
        black_box(round(
            &mut sched,
            &mut snap,
            &fresh,
            &mut scratch,
            &mut placed,
            Some(&mut latencies),
        ))
    });
    assert!(measured >= PODS / 2, "fresh batch schedules: {measured}");
    assert!(measured < PODS, "fresh batch hits unschedulable paths too");
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "fresh (un-replayed) schedule/assume/forget must not allocate"
    );
    snap.verify_indexes().unwrap();
    assert_eq!(
        snap.digest(),
        baseline,
        "forget restores the snapshot exactly"
    );

    // Determinism: an unmeasured re-run of the fresh batch picks the same nodes.
    let first = placed.clone();
    let again = round(
        &mut GenericScheduler::new(SchedulerConfig::default()),
        &mut snap,
        &fresh,
        &mut scratch,
        &mut placed,
        None,
    );
    assert_eq!(again, measured);
    assert_eq!(placed, first, "deterministic placement");

    latencies.sort_unstable();
    let pct = |p: usize| {
        latencies
            .get(latencies.len() * p / 100)
            .copied()
            .unwrap_or(0)
    };
    let total: u64 = latencies.iter().sum();
    eprintln!(
        "rk-scheduler-core alloc gate: {PODS} pods x {NODES} nodes, {} scheduled, \
         0 allocs; per-cycle (schedule+assume) mean {} ns, p50 {} ns, p99 {} ns, max {} ns",
        measured,
        total / u64::try_from(latencies.len()).unwrap(),
        pct(50),
        pct(99),
        latencies.last().copied().unwrap_or(0),
    );
}

#[test]
fn unschedulable_diagnosis_path_is_allocation_free() {
    let mut snap = cluster();
    // Too big for any node: every node records Insufficient cpu/memory + taints.
    let big = snap
        .compile_pod(
            &PodInput::new("prod", "huge")
                .request(64_000, 512 * GI)
                .request_res("example.com/fpga", units(1)),
        )
        .unwrap();
    let mut scratch = ScheduleScratch::with_capacity(NODES);
    let mut sched = GenericScheduler::new(SchedulerConfig::default());
    assert_eq!(
        sched.schedule_pod(&snap, &big, &mut scratch),
        ScheduleOutcome::Unschedulable
    );
    let (outcome, calls, bytes) = measure_allocs(|| {
        let mut last = ScheduleOutcome::Unschedulable;
        for _ in 0..50 {
            last = black_box(sched.schedule_pod(&snap, &big, &mut scratch));
        }
        last
    });
    assert_eq!(outcome, ScheduleOutcome::Unschedulable);
    assert_eq!((calls, bytes), (0, 0), "diagnosis path must not allocate");
    let msg = scratch.diagnosis().message(snap.interner());
    assert!(msg.starts_with("0/200 nodes are available: "), "{msg}");
    assert!(msg.contains("Insufficient cpu"), "{msg}");
    assert!(msg.contains("Insufficient example.com/fpga"), "{msg}");
}

fn dra_inventory(snap: &ClusterSnapshot) -> DraState {
    let mut dra = DraState::new();
    dra.upsert_device_class(DeviceClassInput {
        name: "gpu".to_owned(),
        cel_selectors: Vec::new(),
    });
    for n in 0..NODES {
        let node = format!("node-{n:03}");
        assert!(snap.node_id(&node).is_some());
        let devices = (0..8)
            .map(|d| DraDeviceInput {
                name: format!("gpu-{d}"),
                attributes: vec![("numa".to_owned(), DraAttributeValue::Int(i64::from(d % 2)))],
                capacity: vec![DraCapacity::new(
                    "memory",
                    i128::from(16 * GI) * NANO,
                    "16Gi",
                )],
                allow_multiple_allocations: d >= 6,
                ..DraDeviceInput::default()
            })
            .collect();
        dra.upsert_resource_slice(ResourceSliceInput {
            name: format!("{node}-gpus"),
            driver: "gpu.example.com".to_owned(),
            pool_name: node.clone(),
            pool_generation: 1,
            resource_slice_count: 1,
            node_selection: DraNodeSelection::NodeName(node),
            devices,
        });
    }
    dra
}

fn dra_claims(dra: &mut DraState, i: usize) -> Vec<PodDraClaimRef> {
    let sub = |count: u64, mem_gi: i64| DraSubRequestInput {
        device_class_name: "gpu".to_owned(),
        allocation_mode: DraAllocationMode::ExactCount(count),
        capacity_requests: vec![("memory".to_owned(), i128::from(mem_gi * GI) * NANO)],
        ..DraSubRequestInput::default()
    };
    let pair = ResourceClaimInput {
        namespace: "prod".to_owned(),
        name: format!("pair-{i}"),
        uid: format!("uid-pair-{i}"),
        requests: vec![DraRequestInput {
            name: "r".to_owned(),
            mode: DraRequestMode::Exactly(sub(2, 8)),
        }],
        constraints: vec![DraConstraintInput {
            requests: Vec::new(),
            match_attribute: Some("gpu.example.com/numa".to_owned()),
            distinct_attribute: None,
        }],
        ..ResourceClaimInput::default()
    };
    let shared = ResourceClaimInput {
        namespace: "prod".to_owned(),
        name: format!("slice-{i}"),
        uid: format!("uid-slice-{i}"),
        requests: vec![DraRequestInput {
            name: "r".to_owned(),
            mode: DraRequestMode::FirstAvailable(vec![
                DraSubRequestInput {
                    name: "big".to_owned(),
                    ..sub(1, 32)
                },
                DraSubRequestInput {
                    name: "small".to_owned(),
                    ..sub(1, 4)
                },
            ]),
        }],
        ..ResourceClaimInput::default()
    };
    let refs = vec![
        PodDraClaimRef {
            pod_claim_name: "pair".to_owned(),
            claim_key: pair.key(),
            from_template: false,
        },
        PodDraClaimRef {
            pod_claim_name: "slice".to_owned(),
            claim_key: shared.key(),
            from_template: false,
        },
    ];
    dra.upsert_resource_claim(pair);
    dra.upsert_resource_claim(shared);
    refs
}

#[test]
fn dra_solve_node_steady_state_is_allocation_free() {
    let snap = cluster();
    let mut dra = dra_inventory(&snap);
    let node_ids: Vec<NodeId> = (0..NODES)
        .map(|n| snap.node_id(&format!("node-{n:03}")).unwrap())
        .collect();
    // Warm-up and measured pods are disjoint (fresh claims, fresh UIDs).
    let prefilters: Vec<_> = (0..40)
        .map(|i| {
            let refs = dra_claims(&mut dra, i);
            dra.prefilter_pod(&format!("pod-{i}"), &refs).unwrap()
        })
        .collect();
    let usage = dra.usage(&[]);
    let mut scratch = DraScratch::new();
    let mut eval = AcceptAllSelectors;
    let (warm, measured) = prefilters.split_at(8);
    for pf in warm {
        scratch.begin_pod();
        for &n in &node_ids {
            dra.solve_node(&snap, n, pf, &[], &usage, &mut eval, &mut scratch)
                .unwrap();
        }
    }
    let (feasible, calls, bytes) = measure_allocs(|| {
        let mut feasible = 0usize;
        for pf in measured {
            scratch.begin_pod();
            for &n in &node_ids {
                let rank = dra
                    .solve_node(&snap, n, pf, &[], &usage, &mut eval, &mut scratch)
                    .unwrap();
                feasible += usize::from(black_box(rank) >= 0);
            }
        }
        feasible
    });
    assert_eq!(feasible, measured.len() * NODES);
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "steady-state DRA solve_node must not allocate"
    );
    // The `firstAvailable` fallback (32Gi > 16Gi) was taken.
    let plan = dra
        .materialize(&snap, node_ids[0], &measured[0], &{
            scratch.begin_pod();
            let rank = dra
                .solve_node(
                    &snap,
                    node_ids[0],
                    &measured[0],
                    &[],
                    &usage,
                    &mut eval,
                    &mut scratch,
                )
                .unwrap();
            scratch.solution(rank)
        })
        .unwrap();
    assert!(
        plan.new_allocations
            .iter()
            .flat_map(|(_, a)| &a.results)
            .any(|r| r.request == "r/small")
    );
}
