//! `status.extraNodeAllocatableResources` and the node's capacity. Cases
//! follow `nodeallocatabledynamicresources_test.go` and the
//! `node-allocatable-*` cases of `dynamicresources_test.go`.

use super::*;

const CPU: &str = "dra.example.com/cpu";
const MEMORY: &str = "dra.example.com/memory";

/// The devices of `TestBuildNodeAllocatableDRAInfo`.
fn devices() -> Vec<Device> {
    let gpu = |name| uses(device(name), "memory", &[("container", "1Gi")]);
    let cpu_mem = uses(device("cpu-mem"), "cpu", &[("key", CPU)]);
    let gpu_aux = uses(device("gpu-aux"), "cpu", &[("device", "2")]);
    let combined = [("device", "2"), ("pod", "1"), ("container", "500m")];
    let overhead = [("pod", "1Gi"), ("container", "500Mi")];
    let mixed = [("device", "2Gi"), ("pod", "1Gi"), ("container", "500Mi")];
    let cores = [("key", "dra.example.com/cores"), ("multiplier", "2")];
    vec![
        uses(device("cpu0"), "cpu", &[("device", "1")]),
        uses(device("cpu-capacity"), "cpu", &[("key", CPU)]),
        uses(cpu_mem, "memory", &[("key", MEMORY)]),
        uses(gpu_aux, "memory", &[("device", "4Gi")]),
        uses(device("combined"), "cpu", &combined),
        gpu("gpu0"),
        gpu("gpu1"),
        gpu("gpu2"),
        device("plain"),
        uses(device("overhead"), "memory", &overhead),
        uses(device("per-pod"), "memory", &[("pod", "1Gi")]),
        uses(device("per-container"), "memory", &[("container", "500Mi")]),
        uses(device("cores"), "cpu", &cores),
        uses(device("mixed"), "memory", &mixed),
    ]
}

struct Case<'a> {
    name: &'a str,
    init: Vec<Container>,
    containers: Vec<Container>,
    claims: &'a [(&'a str, &'a [Allocated<'a>])],
    want: &'a [Entry<'a>],
}

fn check(case: Case<'_>) {
    let Case {
        name,
        init,
        containers,
        claims,
        want,
    } = case;
    let (mut c, _) = dra_core(devices());
    add_node(
        &mut c,
        declares(node("n1", "100", "100Gi"), &["Other", FEATURE]),
    );
    for (claim, results) in claims {
        add_claim(&mut c, allocated(claim, results));
    }
    let names: Vec<&str> = claims.iter().map(|(claim, _)| *claim).collect();
    add_pod(&mut c, web(init, containers, &names));
    match c.schedule_one() {
        Some(CycleOutcome::Bind(req)) => {
            let want = (!want.is_empty()).then(|| entries(want));
            assert_eq!(recorded(&req), want, "{name}");
        }
        other => panic!("{name}: {other:?}"),
    }
}

/// `TestBuildNodeAllocatableDRAInfo`, one container.
#[test]
fn entries_of_a_pod_with_one_container() {
    let case = |name, container, claims, want| Case {
        name,
        init: Vec::new(),
        containers: vec![container],
        claims,
        want,
    };
    let c1 = || ctr("c1", &["claim1"]);
    check(case(
        "one container, one claim, per instance quantity",
        c1(),
        &[("claim1", &[("gpu", "cpu0", &[])])],
        &[
            ("", &[("cpu", "1")], &[("cpu", "1")]),
            ("c1", &[], &[("cpu", "1")]),
        ],
    ));
    check(case(
        "Pod with Standard and DRA CPU and Memory Request",
        needs(c1(), &[("cpu", "100m"), ("memory", "100Mi")], &[]),
        &[(
            "claim1",
            &[("gpu", "cpu-mem", &[(CPU, "4"), (MEMORY, "8Gi")])],
        )],
        &[
            (
                "",
                &[("cpu", "4"), ("memory", "8Gi")],
                &[("cpu", "4"), ("memory", "8Gi")],
            ),
            ("c1", &[], &[("cpu", "4"), ("memory", "8Gi")]),
        ],
    ));
    check(case(
        "Fungible GPU/CPU claim - GPU selected",
        needs(c1(), &[("cpu", "1")], &[]),
        &[("claim1", &[("gpu", "plain", &[])])],
        &[],
    ));
    check(case(
        "Fungible GPU/CPU claim - CPU selected",
        needs(c1(), &[("cpu", "1")], &[]),
        &[("claim1", &[("gpu", "cpu-capacity", &[(CPU, "30")])])],
        &[
            ("", &[("cpu", "30")], &[("cpu", "30")]),
            ("c1", &[], &[("cpu", "30")]),
        ],
    ));
    check(case(
        "Combined CPU request and Auxiliary Request",
        needs(
            ctr("c1", &["gpu-claim", "cpu-claim"]),
            &[("cpu", "100m")],
            &[],
        ),
        &[
            ("cpu-claim", &[("gpu", "cpu-capacity", &[(CPU, "10")])]),
            ("gpu-claim", &[("gpu", "gpu-aux", &[])]),
        ],
        &[
            (
                "",
                &[("cpu", "12"), ("memory", "4Gi")],
                &[("cpu", "12"), ("memory", "4Gi")],
            ),
            ("c1", &[], &[("cpu", "12"), ("memory", "4Gi")]),
        ],
    ));
    check(case(
        "Multiple Claims per Container",
        needs(ctr("c1", &["claim1", "claim2"]), &[("cpu", "100m")], &[]),
        &[
            ("claim1", &[("gpu", "cpu-capacity", &[(CPU, "4")])]),
            ("claim2", &[("gpu", "cpu-mem", &[(MEMORY, "8Gi")])]),
        ],
        &[
            (
                "",
                &[("cpu", "4"), ("memory", "8Gi")],
                &[("cpu", "4"), ("memory", "8Gi")],
            ),
            ("c1", &[], &[("cpu", "4"), ("memory", "8Gi")]),
        ],
    ));
    check(case(
        "Unreferenced Claims",
        ctr("c1", &[]),
        &[("claim1", &[("gpu", "cpu-capacity", &[(CPU, "4")])])],
        &[("", &[("cpu", "4")], &[("cpu", "4")])],
    ));
    check(case(
        "Unreferenced Claims with Overhead",
        ctr("c1", &[]),
        &[("claim1", &[("gpu", "overhead", &[])])],
        &[("", &[("memory", "1Gi")], &[("memory", "1Gi")])],
    ));
    check(case(
        "Unreferenced Claims with Overhead Per Container Only",
        ctr("c1", &[]),
        &[("claim1", &[("gpu", "per-container", &[])])],
        &[],
    ));
    check(case(
        "Combined Capacity and PerAllocatedUnitQuantity",
        c1(),
        &[(
            "claim1",
            &[("gpu", "cores", &[("dra.example.com/cores", "4")])],
        )],
        &[
            ("", &[("cpu", "8")], &[("cpu", "8")]),
            ("c1", &[], &[("cpu", "8")]),
        ],
    ));
    check(case(
        "Capacity Key Missing in Allocation - Should be Ignored",
        c1(),
        &[(
            "claim1",
            &[("gpu", "cpu-capacity", &[("dra.example.com/wrong", "4")])],
        )],
        &[],
    ));
    check(case(
        "Overhead Mappings",
        c1(),
        &[("claim1", &[("gpu", "overhead", &[])])],
        &[
            ("", &[("memory", "1524Mi")], &[("memory", "1524Mi")]),
            ("c1", &[("memory", "500Mi")], &[("memory", "1524Mi")]),
        ],
    ));
    check(case(
        "Overhead Mappings - Only PerPod",
        c1(),
        &[("claim1", &[("gpu", "per-pod", &[])])],
        &[
            ("", &[("memory", "1Gi")], &[("memory", "1Gi")]),
            ("c1", &[], &[("memory", "1Gi")]),
        ],
    ));
    check(case(
        "Overhead Mappings - Only PerContainer",
        c1(),
        &[("claim1", &[("gpu", "per-container", &[])])],
        &[
            ("", &[("memory", "500Mi")], &[("memory", "500Mi")]),
            ("c1", &[("memory", "500Mi")], &[("memory", "500Mi")]),
        ],
    ));
    check(case(
        "Container using the whole claim with several requests",
        c1(),
        &[(
            "claim1",
            &[
                ("req-1", "cpu0", &[]),
                ("req-1", "gpu1", &[]),
                ("req-2", "gpu-aux", &[]),
                ("req-2", "gpu2", &[]),
            ],
        )],
        &[
            (
                "",
                &[("cpu", "3"), ("memory", "6Gi")],
                &[("cpu", "3"), ("memory", "6Gi")],
            ),
            (
                "c1",
                &[("memory", "2Gi")],
                &[("cpu", "3"), ("memory", "6Gi")],
            ),
        ],
    ));
    check(case(
        "Combined direct mapped and overhead mappings for the same resource",
        c1(),
        &[("claim1", &[("gpu", "mixed", &[])])],
        &[
            ("", &[("memory", "3572Mi")], &[("memory", "3572Mi")]),
            ("c1", &[("memory", "500Mi")], &[("memory", "3572Mi")]),
        ],
    ));
    check(case(
        "device with both mapped and overhead",
        c1(),
        &[("claim1", &[("gpu", "combined", &[])])],
        &[
            ("", &[("cpu", "3500m")], &[("cpu", "3500m")]),
            ("c1", &[("cpu", "500m")], &[("cpu", "3500m")]),
        ],
    ));
    check(case(
        "Request that no container references",
        ctr("c1", &["claim1/req-1"]),
        &[("claim1", &[("req-1", "gpu0", &[]), ("req-2", "gpu1", &[])])],
        &[
            ("", &[("memory", "1Gi")], &[("memory", "1Gi")]),
            ("c1", &[("memory", "1Gi")], &[("memory", "1Gi")]),
        ],
    ));
}

/// `TestBuildNodeAllocatableDRAInfo`, several containers.
#[test]
fn entries_of_a_pod_with_several_containers() {
    let gi = |n: &'static str| [("memory", n)];
    check(Case {
        name: "Overhead Mappings - Multiple Containers",
        init: Vec::new(),
        containers: vec![ctr("c1", &["claim1"]), ctr("c2", &["claim1"])],
        claims: &[("claim1", &[("gpu", "overhead", &[])])],
        want: &[
            ("", &gi("2024Mi"), &gi("2024Mi")),
            ("c1", &gi("500Mi"), &gi("1524Mi")),
            ("c2", &gi("500Mi"), &gi("1524Mi")),
        ],
    });
    check(Case {
        name: "Containers using different requests of a claim",
        init: Vec::new(),
        containers: vec![ctr("c1", &["claim1/req-1"]), ctr("c2", &["claim1/req-2"])],
        claims: &[("claim1", &[("req-1", "gpu0", &[]), ("req-2", "gpu1", &[])])],
        want: &[
            ("", &gi("2Gi"), &gi("2Gi")),
            ("c1", &gi("1Gi"), &gi("1Gi")),
            ("c2", &gi("1Gi"), &gi("1Gi")),
        ],
    });
    check(Case {
        name: "Container using the whole claim and container using a request with an allocated \
               subrequest",
        init: Vec::new(),
        containers: vec![ctr("c1", &["claim1"]), ctr("c2", &["claim1/req-2"])],
        claims: &[(
            "claim1",
            &[("req-1", "gpu0", &[]), ("req-2/large", "gpu1", &[])],
        )],
        want: &[
            ("", &gi("3Gi"), &gi("3Gi")),
            ("c1", &gi("2Gi"), &gi("2Gi")),
            ("c2", &gi("1Gi"), &gi("1Gi")),
        ],
    });
    // init needs 1Gi + 1Gi and c1 needs 2Gi, so the overhead does not raise
    // the peak of the spec.
    check(Case {
        name: "Init container overhead within the peak of the spec",
        init: vec![needs(ctr("init", &["claim1"]), &gi("1Gi"), &gi("1Gi"))],
        containers: vec![needs(ctr("c1", &[]), &gi("2Gi"), &gi("2Gi"))],
        claims: &[("claim1", &[("gpu", "gpu0", &[])])],
        want: &[("", &gi("0"), &gi("0")), ("init", &gi("1Gi"), &gi("1Gi"))],
    });
    // The requests peak at c1 and the limits at init.
    check(Case {
        name: "Init container overhead above the peak of the spec requests and limits",
        init: vec![needs(ctr("init", &["claim1"]), &gi("512Mi"), &gi("2Gi"))],
        containers: vec![needs(ctr("c1", &[]), &gi("1Gi"), &gi("1Gi"))],
        claims: &[("claim1", &[("gpu", "gpu0", &[])])],
        want: &[
            ("", &gi("512Mi"), &gi("1Gi")),
            ("init", &gi("1Gi"), &gi("1Gi")),
        ],
    });
    // The init container's spec covers c1 with its overhead, but the pod
    // entry must still cover the entry of the regular container.
    check(Case {
        name: "Regular container overhead within the peak of the init container spec",
        init: vec![needs(ctr("init", &[]), &gi("4Gi"), &gi("4Gi"))],
        containers: vec![needs(ctr("c1", &["claim1"]), &gi("1Gi"), &gi("1Gi"))],
        claims: &[("claim1", &[("gpu", "gpu0", &[])])],
        want: &[("", &gi("1Gi"), &gi("1Gi")), ("c1", &gi("1Gi"), &gi("1Gi"))],
    });
}

/// "AdminAccess result contributes no footprint and no status entry" and
/// "Driver name collision with same pool and device name".
#[test]
fn only_the_allocated_device_counts() {
    let (mut c, _) = dra_core(devices());
    let mut admin = allocated("claim1", &[("gpu", "combined", &[])]);
    admin.status.allocation.as_mut().unwrap().devices.results[0].admin_access = Some(true);
    add_claim(&mut c, admin);
    add_pod(
        &mut c,
        web(vec![], vec![ctr("c1", &["claim1"])], &["claim1"]),
    );
    assert_eq!(recorded(&bind(&mut c)), None);

    let (mut c, _) = dra_core(vec![uses(device("cpu0"), "cpu", &[("device", "1")])]);
    let other = uses(device("cpu0"), "cpu", &[("device", "8")]);
    add_slice(
        &mut c,
        slice("slice-b", "driver-b.example.com", vec![other]),
    );
    let mut claim = allocated("claim1", &[("gpu", "cpu0", &[])]);
    "driver-b.example.com"
        .clone_into(&mut claim.status.allocation.as_mut().unwrap().devices.results[0].driver);
    add_claim(&mut c, claim);
    add_pod(
        &mut c,
        web(vec![], vec![ctr("c1", &["claim1"])], &["claim1"]),
    );
    let want: &[Entry<'_>] = &[
        ("", &[("cpu", "8")], &[("cpu", "8")]),
        ("c1", &[], &[("cpu", "8")]),
    ];
    assert_eq!(recorded(&bind(&mut c)), Some(entries(want)));
}

/// "Invalid - Negative ConsumedCapacity" and an amount beyond `int64`.
#[test]
fn an_impossible_amount_is_an_error() {
    for (amount, want) in [("-8", "must not be negative"), ("9223372036854775807", "")] {
        let (mut c, _) = dra_core(devices());
        let claim = allocated("claim1", &[("gpu", "cpu-capacity", &[(CPU, amount)])]);
        add_claim(&mut c, claim);
        add_pod(
            &mut c,
            web(vec![], vec![ctr("c1", &["claim1"])], &["claim1"]),
        );
        match c.schedule_one() {
            Some(CycleOutcome::Error(rep)) => assert!(rep.message.contains(want), "{rep:?}"),
            // A huge amount may also just not fit.
            Some(CycleOutcome::Unschedulable(rep)) => {
                assert!(want.is_empty() && rep.message.contains("Insufficient cpu"));
            }
            other => panic!("{amount}: {other:?}"),
        }
    }
}

/// "node-allocatable-resource-multiplier" and
/// "node-allocatable-mapping-and-overhead-in-same-device", then what the
/// assumed and the observed pod take from the node.
#[test]
fn devices_take_from_the_node_capacity() {
    let d = uses(device("d0"), "cpu", &[("device", "6")]);
    let d = uses(d, "memory", &[("pod", "100Mi"), ("container", "10Mi")]);
    let (mut c, clock) = dra_core(vec![d]);
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    let p = user("web", "c1", "1");
    add_pod(&mut c, p.clone());
    let req = bind(&mut c);
    let total: Amounts<'_> = &[("cpu", "6"), ("memory", "110Mi")];
    let want = entries(&[("", total, total), ("app", &[("memory", "10Mi")], total)]);
    assert_eq!(recorded(&req), Some(want.clone()));

    // 7 of 10 cpu are gone, first with the assumed pod.
    let big = pod("ns", "big", "4", "1Gi");
    add_pod(&mut c, big.clone());
    assert_eq!(refused(&mut c), "Insufficient cpu.");
    assert!(c.on_bind_result(&req.key, &req.uid, req.attempt, BindOutcome::Bound));
    let mut running = on_node(p, "n1");
    running.status.extra_node_allocatable_resources = want;
    add_pod(&mut c, running.clone());
    clock.advance(Duration::from_secs(600));
    assert_eq!(refused(&mut c), "Insufficient cpu.");

    // All of it comes back with the pod.
    c.on_pod_event(&deleted(PodObject(bump(running.clone()))));
    clock.advance(Duration::from_secs(600));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));

    // The other 3 cpu are free.
    c.on_pod_event(&deleted(PodObject(on_node(big, "n1"))));
    running.metadata.uid = "uid-again".to_owned();
    add_pod(&mut c, bump(running));
    add_pod(&mut c, pod("ns", "small", "3", "1Gi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// "node-allocatable-resource-insufficient-resources-with-multiplier" and
/// "insufficient cpu", which another pod leaving can cure.
#[test]
fn devices_need_room_on_the_node() {
    let (mut c, clock) = dra_core(vec![uses(device("d0"), "cpu", &[("device", "6")])]);
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    let other = on_node(pod("ns", "other", "4", "64Mi"), "n1");
    add_pod(&mut c, other.clone());
    add_pod(&mut c, user("web", "c1", "1"));
    assert_eq!(refused(&mut c), "Insufficient cpu.");
    c.on_pod_event(&deleted(PodObject(bump(other))));
    clock.advance(Duration::from_secs(60));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));

    let (mut c, clock) = dra_core(vec![uses(device("d0"), "cpu", &[("device", "11")])]);
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    add_pod(&mut c, user("web", "c1", "0"));
    assert_eq!(refused(&mut c), "Insufficient cpu.");
    // The driver corrects its slice.
    let fixed = uses(device("d0"), "cpu", &[("device", "10")]);
    add_slice(&mut c, slice("slice1", DRIVER, vec![fixed]));
    clock.advance(Duration::from_secs(60));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// A pod with devices preempts for the resources they need.
#[test]
fn devices_count_when_victims_are_picked() {
    let (mut c, _) = dra_core(vec![uses(device("d0"), "cpu", &[("device", "6")])]);
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    for name in ["low-1", "low-2"] {
        add_pod(&mut c, on_node(pod("ns", name, "3", "64Mi"), "n1"));
    }
    add_pod(&mut c, with_priority(user("web", "c1", "1"), 100));
    match c.schedule_one() {
        Some(CycleOutcome::Preempt(req)) => assert_eq!(req.victims.len(), 1, "{req:?}"),
        other => panic!("expected a preemption, got {other:?}"),
    }
}

/// "node-allocatable-node-without-declared-feature".
#[test]
fn the_node_must_declare_the_feature() {
    let (mut c, clock) = dra_core(vec![uses(device("d0"), "cpu", &[("device", "1")])]);
    let plain = |features| declares(node("n1", "10", "10Gi"), features);
    // Upstream's test checks the gate name, which is not the feature.
    add_node(&mut c, plain(&["DRANodeAllocatableResources"]));
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    add_pod(&mut c, user("web", "c1", "1"));
    assert_eq!(refused(&mut c), format!("{NEEDS_FEATURE}."));
    clock.advance(Duration::from_secs(60));
    assert!(c.schedule_one().is_none());
    add_node(&mut c, plain(&[FEATURE]));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// "node-allocatable-direct-mapped-sharing-rejected",
/// "node-allocatable-mapping-and-overhead-sharing-rejected" and
/// "node-allocatable-overhead-only-sharing-allowed".
#[test]
fn a_claim_with_a_mapped_device_is_not_shared() {
    let reserved = |device: &str, uid: &str| {
        let mut claim = allocated("c1", &[("gpu", device, &[])]);
        claim.status.reserved_for = vec![ResourceClaimConsumerReference {
            resource: "pods".to_owned(),
            name: "other".to_owned(),
            uid: uid.to_owned(),
            ..ResourceClaimConsumerReference::default()
        }];
        claim
    };
    for (device, shareable) in [("cpu0", false), ("combined", false), ("per-pod", true)] {
        let (mut c, _) = dra_core(devices());
        add_claim(&mut c, reserved(device, "uid-other"));
        add_pod(&mut c, user("web", "c1", "1"));
        if shareable {
            assert_eq!(cycle(&mut c).as_deref(), Some("n1"), "{device}");
        } else {
            assert_eq!(
                refused(&mut c),
                "node allocatable resource claim c1 has a mapped device and cannot be shared \
                 across pods.",
                "{device}"
            );
        }
        // Reserved for the pod itself by an earlier attempt.
        let (mut c, _) = dra_core(devices());
        add_claim(&mut c, reserved(device, "uid-ns-web"));
        add_pod(&mut c, user("web", "c1", "1"));
        assert_eq!(cycle(&mut c).as_deref(), Some("n1"), "{device}");
    }
}

/// `TestValidatePodLevelResourcesCoverDRA`, with devices that make the
/// entries of its cases.
#[test]
fn pod_level_resources_must_cover_the_devices() {
    let gi = |n: &'static str| [("memory", n)];
    let covers = "is insufficient to cover the aggregated container and node-allocatable DRA \
                  requests.";
    let limit_of = |container: &str| {
        format!(
            "pod level limit for memory is insufficient to cover the limit and DRA overhead for \
             container {container}."
        )
    };
    let c1 = || ctr("c1", &["claim1"]);
    let gpu: &[Allocated<'_>] = &[("gpu", "gpu0", &[])];
    let overhead: &[Allocated<'_>] = &[("gpu", "overhead", &[])];
    let half: &[Allocated<'_>] = &[("gpu", "cpu-mem", &[(CPU, "500m"), (MEMORY, "512Mi")])];
    let two: &[Allocated<'_>] = &[("req-1", "gpu0", &[]), ("req-2", "gpu1", &[])];
    let own = [("cpu", "1"), ("memory", "1Gi")];
    let cases = [
        (
            "PodLevelResources enabled, no pod resources set",
            web(vec![], vec![needs(c1(), &own, &[])], &["claim1"]),
            (vec![], vec![]),
            half,
            None,
        ),
        (
            "PodLevel resources sufficient",
            web(vec![], vec![needs(c1(), &own, &[])], &["claim1"]),
            (vec![("cpu", "2"), ("memory", "2Gi")], vec![]),
            half,
            None,
        ),
        (
            "PodLevel insufficient for one of the resource",
            web(vec![], vec![needs(c1(), &own, &[])], &["claim1"]),
            (vec![("cpu", "1400m"), ("memory", "2Gi")], vec![]),
            half,
            Some(format!("pod level request for cpu {covers}")),
        ),
        (
            "PodLevel resources sufficient with DRA Overhead",
            web(vec![], vec![needs(c1(), &own, &[])], &["claim1"]),
            (vec![("cpu", "2"), ("memory", "2548Mi")], vec![]),
            overhead,
            None,
        ),
        (
            "PodLevel resources insufficient with DRA Overhead",
            web(vec![], vec![needs(c1(), &own, &[])], &["claim1"]),
            (vec![("cpu", "2"), ("memory", "2547Mi")], vec![]),
            overhead,
            Some(format!("pod level request for memory {covers}")),
        ),
        (
            "PodLevel limits cover DRA",
            web(vec![], vec![needs(c1(), &[], &gi("1Gi"))], &["claim1"]),
            (vec![], vec![("memory", "2Gi")]),
            gpu,
            None,
        ),
        (
            "PodLevel limits does not cover DRA",
            web(vec![], vec![needs(c1(), &[], &gi("1.5Gi"))], &["claim1"]),
            (vec![], vec![("memory", "2Gi")]),
            gpu,
            Some(limit_of("c1")),
        ),
        (
            "PodLevel limits cover container limits with devices of one claim for different \
             containers",
            web(
                vec![],
                vec![
                    needs(ctr("c1", &["claim1/req-1"]), &[], &gi("3Gi")),
                    needs(ctr("c2", &["claim1/req-2"]), &[], &gi("3Gi")),
                ],
                &["claim1"],
            ),
            (vec![], vec![("memory", "4Gi")]),
            two,
            None,
        ),
        (
            "PodLevel limits does not cover init container limit and DRA overhead",
            web(
                vec![needs(ctr("init-1", &["claim1"]), &[], &gi("1.5Gi"))],
                vec![needs(ctr("c1", &[]), &[], &gi("1Gi"))],
                &["claim1"],
            ),
            (vec![], vec![("memory", "2Gi")]),
            gpu,
            Some(limit_of("init-1")),
        ),
    ];
    for (name, mut p, (requests, limits), results, want) in cases {
        let (mut c, _) = dra_core(devices());
        if !(requests.is_empty() && limits.is_empty()) {
            p.spec.resources = Some(Box::new(ResourceRequirements {
                requests: amounts(&requests),
                limits: amounts(&limits),
                ..ResourceRequirements::default()
            }));
        }
        add_claim(&mut c, allocated("claim1", results));
        add_pod(&mut c, p);
        match want {
            Some(want) => assert_eq!(refused(&mut c), want, "{name}"),
            None => assert_eq!(cycle(&mut c).as_deref(), Some("n1"), "{name}"),
        }
    }
}

/// "Pod Level Resources with shared CPU claim and sidecar containers": the
/// pod-level requests already include the devices, so the node is charged
/// with nothing on top of them.
#[test]
fn pod_level_requests_include_the_devices() {
    let (mut c, _) = dra_core(devices());
    add_node(&mut c, declares(node("n1", "12", "100Gi"), &[FEATURE]));
    let containers = vec![
        ctr("c1", &["claim1"]),
        ctr("c2", &["claim1"]),
        ctr("sidecar1", &[]),
        ctr("sidecar2", &[]),
    ];
    let mut p = web(vec![], containers, &["claim1"]);
    p.spec.resources = Some(Box::new(ResourceRequirements {
        requests: amounts(&[("cpu", "11"), ("memory", "10Gi")]),
        ..ResourceRequirements::default()
    }));
    let results: &[Allocated<'_>] = &[("gpu", "cpu-capacity", &[(CPU, "10")])];
    add_claim(&mut c, allocated("claim1", results));
    add_pod(&mut c, p);
    let ten: Amounts<'_> = &[("cpu", "10")];
    let want = entries(&[("", ten, ten), ("c1", &[], ten), ("c2", &[], ten)]);
    assert_eq!(recorded(&bind(&mut c)), Some(want));
    add_pod(&mut c, pod("ns", "more", "1", "1Gi"));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

/// Entries that are not on a bound pod are left over from a failed attempt:
/// they are neither counted nor kept
/// ("node-allocatable-stale-entries-cleared-in-prebind").
#[test]
fn stale_entries_do_not_count_and_are_cleared() {
    let (mut c, _) = dra_core(vec![device("d0")]);
    add_claim(&mut c, mk_claim("ns", "c1", "gpu", &[], 1, "ExactCount"));
    let twenty: Amounts<'_> = &[("cpu", "20")];
    for p in [user("web", "c1", "1"), pod("ns", "no-claims", "1", "1Gi")] {
        let mut p = p;
        p.status.extra_node_allocatable_resources = entries(&[("", twenty, twenty)]);
        add_pod(&mut c, p);
        assert_eq!(recorded(&bind(&mut c)), Some(Vec::new()));
    }
}
