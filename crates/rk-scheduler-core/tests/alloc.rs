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
//! Counting is thread-isolated via `const`-initialised native TLS so libtest's
//! other threads never pollute the measurement. Also reports per-cycle latency.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines
)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;
use std::sync::Arc;
use std::time::Instant;

use rk_scheduler_core::{
    ClusterSnapshot, ExtVerdict, GenericScheduler, LabelSelectorInput, NodeExtension, NodeId,
    NodeInput, NodeSelectorTermInput, PodAffinityTermInput, PodInfo, PodInput, ScheduleOutcome,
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
    let ns = if i.is_multiple_of(2) { "prod" } else { "dev" };
    let app = format!("web-{}", i % 8);
    let mut p = PodInput::new(ns, &format!("w-{i}"))
        .label("app", &app)
        .label(
            "tier",
            if i.is_multiple_of(3) {
                "cache"
            } else {
                "front"
            },
        )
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

#[test]
fn dra_steady_state_solve_node_is_allocation_free() {
    use rk_scheduler_core::{
        AcceptAllSelectors, DeviceClassInput, DraAllocatedDevice, DraAllocationMode,
        DraAttributeValue, DraCapacity, DraClaimAllocation, DraConstraintInput, DraConsumerRef,
        DraCounterConsumption, DraCounterSet, DraDeviceInput, DraNodeSelection, DraRequestInput,
        DraRequestMode, DraScratch, DraState, DraSubRequestInput,
        FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE, NANO, PodDraClaimRef, RequirementInput,
        ResourceClaimInput, ResourceSliceInput,
    };

    let mut snap = ClusterSnapshot::new();
    let n1 = snap
        .upsert_node(&NodeInput::new("n1", 8_000, 32 * GI, 110))
        .unwrap();
    let mut dra = DraState::new();
    dra.upsert_device_class(DeviceClassInput {
        name: "gpu".to_owned(),
        cel_selectors: Vec::new(),
        ..DeviceClassInput::default()
    });
    dra.upsert_resource_slice(ResourceSliceInput {
        name: "s-n1".to_owned(),
        driver: "gpu.example.com".to_owned(),
        pool_name: "n1".to_owned(),
        pool_generation: 1,
        resource_slice_count: 2,
        node_selection: DraNodeSelection::NodeName("n1".to_owned()),
        skip_node_operations: Vec::new(),
        devices: (0..8)
            .map(|i| DraDeviceInput {
                name: format!("g{i}"),
                attributes: vec![(
                    "fabric".to_owned(),
                    DraAttributeValue::Strings(vec![format!("f{}", i / 4), "shared".to_owned()]),
                )],
                capacity: vec![DraCapacity::new("memory", 40 * NANO, "40")],
                allow_multiple_allocations: true,
                // Every device draws on the pool's shared counter set, so the
                // steady-state search below also runs the counter accounting.
                consumes_counters: vec![DraCounterConsumption {
                    counter_set: "board".to_owned(),
                    counters: vec![("memory".to_owned(), 40 * NANO)],
                    ..DraCounterConsumption::default()
                }],
                ..DraDeviceInput::default()
            })
            .collect(),
    });
    dra.upsert_counter_slice(
        ResourceSliceInput {
            name: "s-n1-counters".to_owned(),
            driver: "gpu.example.com".to_owned(),
            pool_name: "n1".to_owned(),
            pool_generation: 1,
            resource_slice_count: 2,
            node_selection: DraNodeSelection::NodeName("n1".to_owned()),
            skip_node_operations: Vec::new(),
            devices: Vec::new(),
        },
        vec![DraCounterSet {
            name: "board".to_owned(),
            counters: vec![("memory".to_owned(), 320 * NANO)],
            ..DraCounterSet::default()
        }],
    );
    dra.upsert_resource_claim(ResourceClaimInput {
        namespace: "ns".to_owned(),
        name: "c1".to_owned(),
        uid: "uid-c1".to_owned(),
        resource_version: "1".to_owned(),
        requests: vec![DraRequestInput {
            name: "r1".to_owned(),
            mode: DraRequestMode::FirstAvailable(vec![DraSubRequestInput {
                name: "sub0".to_owned(),
                device_class_name: "gpu".to_owned(),
                allocation_mode: DraAllocationMode::ExactCount(2),
                capacity_requests: vec![("memory".to_owned(), 10 * NANO)],
                ..DraSubRequestInput::default()
            }]),
        }],
        constraints: vec![DraConstraintInput {
            requests: vec!["r1".to_owned()],
            match_attribute: Some("fabric".to_owned()),
            distinct_attribute: None,
        }],
        ..ResourceClaimInput::default()
    });
    // Also include an already-allocated claim with existing consumers and a
    // `nodeSelector` to prove `check_allocated` performs zero allocations too.
    dra.upsert_resource_claim(ResourceClaimInput {
        namespace: "ns".to_owned(),
        name: "c-alloc".to_owned(),
        uid: "uid-c-alloc".to_owned(),
        resource_version: "2".to_owned(),
        requests: vec![DraRequestInput {
            name: "pre".to_owned(),
            mode: DraRequestMode::FirstAvailable(vec![
                DraSubRequestInput {
                    name: "fast".to_owned(),
                    device_class_name: "gpu".to_owned(),
                    ..DraSubRequestInput::default()
                },
                DraSubRequestInput {
                    name: "slow".to_owned(),
                    device_class_name: "gpu".to_owned(),
                    ..DraSubRequestInput::default()
                },
            ]),
        }],
        allocation: Some(DraClaimAllocation {
            results: vec![DraAllocatedDevice {
                request: "pre/slow".to_owned(),
                driver: "gpu.example.com".to_owned(),
                pool: "n1".to_owned(),
                device: "g7".to_owned(),
                share_id: Some("00000000-0000-5000-8000-000000000001".to_owned()),
                consumed_capacity: vec![("memory".to_owned(), 10 * NANO)],
                ..DraAllocatedDevice::default()
            }],
            node_selector: Some(vec![NodeSelectorTermInput {
                match_expressions: Vec::new(),
                match_fields: vec![RequirementInput::new("metadata.name", "In", &["n1"])],
            }]),
        }),
        reserved_for: vec![
            DraConsumerRef {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "other-1".to_owned(),
                uid: "uid-other-1".to_owned(),
            },
            DraConsumerRef {
                api_group: String::new(),
                resource: "pods".to_owned(),
                name: "other-2".to_owned(),
                uid: "uid-other-2".to_owned(),
            },
        ],
        ..ResourceClaimInput::default()
    });
    let pf = dra
        .prefilter_pod(
            "pod-uid",
            &[
                PodDraClaimRef {
                    pod_claim_name: "gpu".to_owned(),
                    claim_key: "ns/c1".to_owned(),
                    from_template: false,
                },
                PodDraClaimRef {
                    pod_claim_name: "pre".to_owned(),
                    claim_key: "ns/c-alloc".to_owned(),
                    from_template: false,
                },
            ],
        )
        .unwrap();
    let usage = dra.usage(&[]);
    let mut scratch = DraScratch::new();
    let mut eval = AcceptAllSelectors;

    // Warm up reusable scratch buffers once.
    dra.solve_node(&snap, n1, &pf, &[], &usage, &mut eval, &mut scratch)
        .unwrap();

    // Steady-state node evaluation (unallocated + already-allocated claims)
    // must perform zero heap allocations.
    let (res, calls, bytes) = measure_allocs(|| {
        let mut last = 0i64;
        for _ in 0..50 {
            last = black_box(
                dra.solve_node(&snap, n1, &pf, &[], &usage, &mut eval, &mut scratch)
                    .unwrap(),
            );
        }
        last
    });
    assert_eq!(
        res,
        FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE + (FIRST_AVAILABLE_DEVICE_REQUEST_MAX_SIZE - 1)
    );
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "steady-state DRA solve_node (including already-allocated claims) must not allocate"
    );
}

#[test]
fn dra_extended_resource_solve_node_steady_state_zero_allocs() {
    use rk_scheduler_core::{
        AcceptAllSelectors, DeviceClassInput, DraAllocationMode, DraDeviceInput,
        DraExtendedResourceRequest, DraNodeSelection, DraPodPreFilter, DraRequestInput,
        DraRequestMode, DraScratch, DraState, DraSubRequestInput, ResourceSliceInput,
    };

    let mut snap = ClusterSnapshot::new();
    let mut node = NodeInput::new("n1", 4000, 8 * GI, 110);
    node.labels
        .push(("kubernetes.io/hostname".to_owned(), "n1".to_owned()));
    let n1 = snap.upsert_node(&node).unwrap();

    let mut dra = DraState::new();
    dra.upsert_device_class(DeviceClassInput {
        name: "gpu".to_owned(),
        extended_resource_name: Some("example.com/gpu".to_owned()),
        ..DeviceClassInput::default()
    });
    dra.upsert_device_class(DeviceClassInput {
        name: "nic".to_owned(),
        extended_resource_name: Some("example.com/nic".to_owned()),
        ..DeviceClassInput::default()
    });
    dra.upsert_resource_slice(ResourceSliceInput {
        name: "s-ext-n1".to_owned(),
        driver: "gpu.example.com".to_owned(),
        pool_name: "n1".to_owned(),
        pool_generation: 1,
        resource_slice_count: 1,
        node_selection: DraNodeSelection::NodeName("n1".to_owned()),
        skip_node_operations: Vec::new(),
        devices: (0..4)
            .map(|i| DraDeviceInput {
                name: format!("d{i}"),
                ..DraDeviceInput::default()
            })
            .collect(),
    });

    // Two DRA-backed extended resource groups with unsorted request names so
    // the per-node request gathering and sorting path is fully exercised.
    let pf = DraPodPreFilter {
        pod_uid: "pod-ext-uid".to_owned(),
        extended_resources: vec![
            DraExtendedResourceRequest {
                resource_name: "example.com/gpu".to_owned(),
                device_class_name: "gpu".to_owned(),
                requests: vec![DraRequestInput {
                    name: "container-1-request-0".to_owned(),
                    mode: DraRequestMode::Exactly(DraSubRequestInput {
                        device_class_name: "gpu".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(1),
                        ..DraSubRequestInput::default()
                    }),
                }],
            },
            DraExtendedResourceRequest {
                resource_name: "example.com/nic".to_owned(),
                device_class_name: "nic".to_owned(),
                requests: vec![DraRequestInput {
                    name: "container-0-request-0".to_owned(),
                    mode: DraRequestMode::Exactly(DraSubRequestInput {
                        device_class_name: "nic".to_owned(),
                        allocation_mode: DraAllocationMode::ExactCount(1),
                        ..DraSubRequestInput::default()
                    }),
                }],
            },
        ],
        extended_claim_key: Some("ns/<extended-resources>/pod-ext-uid".to_owned()),
        ..DraPodPreFilter::default()
    };

    let usage = dra.usage(&[]);
    let mut scratch = DraScratch::new();
    let mut eval = AcceptAllSelectors;

    // Warm up reusable scratch buffers once.
    dra.solve_node(&snap, n1, &pf, &[], &usage, &mut eval, &mut scratch)
        .unwrap();

    // Steady-state extended-resource Filter evaluation must perform zero heap allocations.
    let (res, calls, bytes) = measure_allocs(|| {
        let mut last = 0i64;
        for _ in 0..50 {
            last = black_box(
                dra.solve_node(&snap, n1, &pf, &[], &usage, &mut eval, &mut scratch)
                    .unwrap(),
            );
        }
        last
    });
    assert_eq!(res, 0);
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "steady-state extended-resource DRA solve_node must not allocate"
    );
}

#[test]
fn soft_hostname_spread_over_4096_matching_pods_zero_allocs() {
    // Regression test for Astra Track D Medium #4: 50 nodes * 100 matching pods
    // = 5,000 matching pods (> 4,096 tuple / 64 KiB scratch trim threshold).
    // Pre-populating `soft_host_counts` by feasible node and incrementing in
    // place keeps steady-state scheduling strictly zero-allocation.
    let mut snap = ClusterSnapshot::new();
    let num_nodes = 50usize;
    let pods_per_node = 100usize;
    snap.reserve(num_nodes, num_nodes * pods_per_node + 16);
    snap.upsert_namespace("prod", &[]);
    for i in 0..num_nodes {
        let name = format!("host-{i:02}");
        let n = NodeInput::new(&name, 64_000, 256 * GI, 200).label(HOST, &name);
        snap.upsert_node(&n).unwrap();
        for j in 0..pods_per_node {
            let p = PodInput::new("prod", &format!("m-{i}-{j}"))
                .label("app", "spread-big")
                .request(10, GI / 64)
                .on_node(&name);
            snap.upsert_pod(&p).unwrap();
        }
    }
    let incoming = snap
        .compile_pod(
            &PodInput::new("prod", "incoming")
                .label("app", "spread-big")
                .request(10, GI / 64)
                .spread(
                    1,
                    HOST,
                    "ScheduleAnyway",
                    LabelSelectorInput::labels(&[("app", "spread-big")]),
                ),
        )
        .unwrap();
    let mut sched = GenericScheduler::new(SchedulerConfig::default());
    let mut scratch = ScheduleScratch::new();
    // Warm up scratch buffers once (resets + trims at end of cycle).
    assert!(matches!(
        sched.schedule_pod(&snap, &incoming, &mut scratch),
        ScheduleOutcome::Scheduled(_)
    ));

    // Repeated cycles must perform zero allocations despite 5,000 matching pods.
    let (ok, calls, bytes) = measure_allocs(|| {
        let mut scheduled = 0usize;
        for _ in 0..20 {
            if matches!(
                black_box(sched.schedule_pod(&snap, &incoming, &mut scratch)),
                ScheduleOutcome::Scheduled(_)
            ) {
                scheduled += 1;
            }
        }
        scheduled
    });
    assert_eq!(ok, 20);
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "soft hostname spread over 5,000 matching pods must not allocate in steady state"
    );
}

#[test]
fn feasible_extension_path_with_dynamic_failure_detail_is_allocation_free() {
    struct Ext(usize);
    impl NodeExtension for Ext {
        fn active(&self) -> bool {
            true
        }
        fn filter(&mut self, _node: NodeId, _name: &str) -> ExtVerdict {
            ExtVerdict::PASS
        }
        fn take_failure_detail(&mut self, _node: NodeId, _name: &str) -> Option<String> {
            self.0 += 1;
            None
        }
    }
    let mut snap = ClusterSnapshot::new();
    snap.upsert_node(&NodeInput::new("n1", 4000, 8 * GI, 110))
        .unwrap();
    let pod = snap
        .compile_pod(&PodInput::new("ns", "p").request(100, GI / 4))
        .unwrap();
    let mut scratch = ScheduleScratch::new();
    let mut sched = GenericScheduler::new(SchedulerConfig::default());
    let mut ext = Ext(0);
    assert!(matches!(
        sched.schedule_pod_with(&snap, &pod, &mut scratch, &mut ext),
        ScheduleOutcome::Scheduled(_)
    ));
    let (outcome, calls, bytes) = measure_allocs(|| {
        let mut last = ScheduleOutcome::Unschedulable;
        for _ in 0..20 {
            last = black_box(sched.schedule_pod_with(&snap, &pod, &mut scratch, &mut ext));
        }
        last
    });
    assert!(matches!(outcome, ScheduleOutcome::Scheduled(_)));
    assert_eq!(
        ext.0, 0,
        "failure detail hook must not run for a feasible node"
    );
    assert_eq!(
        (calls, bytes),
        (0, 0),
        "feasible extension path with diagnosis detail storage must stay allocation-free"
    );
}
