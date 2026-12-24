//! Kubernetes v1.38 behaviour of the DRA allocator. Case names follow
//! `dynamic-resource-allocation/structured/internal/allocatortesting`.

use rk_scheduler_core::{
    AcceptAllSelectors, DeviceClassInput, DraAllocError, DraAllocatedDevice, DraAllocationMode,
    DraAttributeValue, DraCapacity, DraClaimAllocation, DraConstraintInput, DraConsumerRef,
    DraCounterConsumption, DraCounterSet, DraDeviceInput, DraNodeSelection, DraPodAllocationPlan,
    DraRequestInput, DraRequestMode, DraRequestPolicy, DraState, DraSubRequestInput, DraValidRange,
    NANO, PodDraClaimRef, ResourceClaimInput, ResourceSliceInput,
};

use super::*;

const DRIVER: &str = "driver-a";
const ONE: DraAllocationMode = DraAllocationMode::ExactCount(1);

fn device(name: &str) -> DraDeviceInput {
    DraDeviceInput {
        name: name.to_owned(),
        ..DraDeviceInput::default()
    }
}

/// A shareable device with 10 units of `memory`.
fn shared(name: &str) -> DraDeviceInput {
    DraDeviceInput {
        allow_multiple_allocations: true,
        capacity: vec![DraCapacity::new("memory", 10 * NANO, "10")],
        ..device(name)
    }
}

fn versioned(name: &str, value: DraAttributeValue) -> DraDeviceInput {
    DraDeviceInput {
        attributes: vec![("version".to_owned(), value)],
        ..device(name)
    }
}

fn slice(pool: &str, devices: Vec<DraDeviceInput>) -> ResourceSliceInput {
    ResourceSliceInput {
        name: format!("slice-{pool}"),
        driver: DRIVER.to_owned(),
        pool_name: pool.to_owned(),
        pool_generation: 1,
        resource_slice_count: 1,
        node_selection: DraNodeSelection::AllNodes,
        skip_node_operations: Vec::new(),
        devices,
    }
}

fn state(devices: Vec<DraDeviceInput>) -> DraState {
    let mut dra = DraState::new();
    dra.upsert_device_class(DeviceClassInput {
        name: "class".to_owned(),
        ..DeviceClassInput::default()
    });
    dra.upsert_resource_slice(slice("pool-1", devices));
    dra
}

fn request(name: &str, admin: bool, capacity: &[(&str, i128)]) -> DraRequestInput {
    DraRequestInput {
        name: name.to_owned(),
        mode: DraRequestMode::Exactly(DraSubRequestInput {
            device_class_name: "class".to_owned(),
            allocation_mode: ONE,
            admin_access: admin,
            capacity_requests: capacity
                .iter()
                .map(|(n, v)| ((*n).to_owned(), *v))
                .collect(),
            ..DraSubRequestInput::default()
        }),
    }
}

fn all(mut r: DraRequestInput) -> DraRequestInput {
    if let DraRequestMode::Exactly(s) = &mut r.mode {
        s.allocation_mode = DraAllocationMode::All;
    }
    r
}

fn claim(name: &str, requests: Vec<DraRequestInput>) -> ResourceClaimInput {
    ResourceClaimInput {
        namespace: "ns".to_owned(),
        name: name.to_owned(),
        uid: format!("uid-{name}"),
        resource_version: "1".to_owned(),
        requests,
        ..ResourceClaimInput::default()
    }
}

/// Plan for a pod with `claims` on node `n1`, or the failure's text.
fn plan_on(
    dra: &DraState,
    snap: &ClusterSnapshot,
    claims: &[&str],
) -> Result<DraPodAllocationPlan, String> {
    let refs: Vec<PodDraClaimRef> = claims
        .iter()
        .map(|c| PodDraClaimRef {
            pod_claim_name: (*c).to_owned(),
            claim_key: format!("ns/{c}"),
            from_template: false,
        })
        .collect();
    let node = snap.node_id("n1").unwrap();
    let pf = dra
        .prefilter_pod("pod", &refs)
        .map_err(|r| r.message().to_owned())?;
    dra.allocate_for_node(snap, node, &pf, &[], &mut AcceptAllSelectors)
        .map_err(|e| match e {
            DraAllocError::Unschedulable(r) => r.message().to_owned(),
            DraAllocError::Eval(e) => e.to_string(),
        })
}

/// Allocates one claim per request list for one pod.
fn allocate(
    dra: &mut DraState,
    claims: Vec<Vec<DraRequestInput>>,
) -> Result<Vec<DraAllocatedDevice>, String> {
    let names: Vec<String> = (0..claims.len()).map(|i| format!("claim-{i}")).collect();
    for (name, requests) in names.iter().zip(claims) {
        dra.upsert_resource_claim(claim(name, requests));
    }
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let plan = plan_on(dra, &snap_with(&[node("n1")]), &names)?;
    // Whatever the search finds must also be reservable.
    let consumer = DraConsumerRef {
        resource: "pods".to_owned(),
        name: "pod".to_owned(),
        uid: "pod".to_owned(),
        ..DraConsumerRef::default()
    };
    dra.clone()
        .reserve("pod", 1, &consumer, &plan)
        .map_err(|e| e.to_string())?;
    Ok(plan
        .new_allocations
        .into_iter()
        .flat_map(|(_, a)| a.results)
        .collect())
}

fn allocated(name: &str, result: DraAllocatedDevice) -> ResourceClaimInput {
    ResourceClaimInput {
        allocation: Some(DraClaimAllocation {
            results: vec![result],
            node_selector: None,
        }),
        ..claim(name, Vec::new())
    }
}

fn result(device: &str) -> DraAllocatedDevice {
    DraAllocatedDevice {
        request: "req".to_owned(),
        driver: DRIVER.to_owned(),
        pool: "pool-1".to_owned(),
        device: device.to_owned(),
        ..DraAllocatedDevice::default()
    }
}

fn share(device: &str, memory: i128) -> DraAllocatedDevice {
    DraAllocatedDevice {
        share_id: Some("00000000-0000-0000-0000-000000000001".to_owned()),
        consumed_capacity: vec![("memory".to_owned(), memory * NANO)],
        ..result(device)
    }
}

const CANNOT: &str = "cannot allocate dynamic resources";

fn names(results: &[DraAllocatedDevice]) -> Vec<&str> {
    results.iter().map(|r| r.device.as_str()).collect()
}

// ----------------------------------------------------------------------------
// Admin access
// ----------------------------------------------------------------------------

/// "consumable-capacity-admin-access-capacity-request-fits",
/// "...-exceeds-capacity", "...-ignores-remaining-capacity" and
/// "...-does-not-reserve-capacity-across-requests".
#[test]
fn admin_access_consumes_no_capacity() {
    let mem = |n: i128| [("memory", n * NANO)];
    let mut dra = state(vec![shared("dev")]);
    let got = allocate(&mut dra, vec![vec![request("r", true, &mem(6))]]).unwrap();
    assert!(got[0].admin_access);
    assert_eq!(got[0].share_id, None);
    assert!(got[0].consumed_capacity.is_empty());

    let err = allocate(&mut dra, vec![vec![request("r", true, &mem(11))]]).unwrap_err();
    assert!(err.contains(CANNOT), "{err}");

    // Neither what others consume nor the same claim's other request counts.
    dra.upsert_resource_claim(allocated("other", share("dev", 9)));
    let two = vec![request("a", true, &mem(6)), request("b", true, &mem(6))];
    assert_eq!(names(&allocate(&mut dra, vec![two]).unwrap()), ["dev"; 2]);
    let regular = vec![vec![request("r", false, &mem(6))]];
    assert!(allocate(&mut dra, regular).unwrap_err().contains(CANNOT));
    let regular = vec![vec![request("r", false, &mem(1))]];
    let got = allocate(&mut dra, regular).unwrap();
    assert!(got[0].share_id.is_some());
    assert_eq!(got[0].consumed_capacity, [("memory".to_owned(), NANO)]);
}

/// "consumable-capacity-admin-access-skips-request-policy".
#[test]
fn admin_access_skips_the_request_policy() {
    let mut dev = shared("dev");
    dev.capacity[0].request_policy = Some(DraRequestPolicy {
        default: Some(NANO),
        valid_values: vec![NANO, 2 * NANO],
        valid_range: None,
    });
    let mut dra = state(vec![dev]);
    let want = [("memory", 5 * NANO)];
    assert!(allocate(&mut dra, vec![vec![request("r", true, &want)]]).is_ok());
    let err = allocate(&mut dra, vec![vec![request("r", false, &want)]]).unwrap_err();
    assert!(err.contains(CANNOT), "{err}");
}

/// "consumable-capacity-admin-access-does-not-consume-capacity-from-later-claim".
#[test]
fn admin_access_leaves_capacity_to_a_later_claim() {
    let mut dra = state(vec![shared("dev")]);
    let full = [("memory", 10 * NANO)];
    let claims = vec![
        vec![request("r", true, &full)],
        vec![request("r", false, &full)],
    ];
    let got = allocate(&mut dra, claims).unwrap();
    assert_eq!(names(&got), ["dev"; 2]);
    assert_eq!(got[0].share_id, None);
    assert!(got[1].share_id.is_some());
}

fn partition(name: &str, set: &str) -> DraDeviceInput {
    DraDeviceInput {
        consumes_counters: vec![DraCounterConsumption {
            counter_set: set.to_owned(),
            counters: vec![("memory".to_owned(), 4 * NANO)],
            ..DraCounterConsumption::default()
        }],
        ..device(name)
    }
}

/// `devices` in a pool whose counter set `set` has 4 units of `memory`.
fn partitioned(devices: Vec<DraDeviceInput>, value: i128) -> DraState {
    let mut dra = state(Vec::new());
    dra.upsert_resource_slice(ResourceSliceInput {
        resource_slice_count: 2,
        ..slice("pool-1", devices)
    });
    let counters = ResourceSliceInput {
        name: "counters".to_owned(),
        resource_slice_count: 2,
        ..slice("pool-1", Vec::new())
    };
    let set = DraCounterSet {
        name: "set".to_owned(),
        counters: vec![("memory".to_owned(), value * NANO)],
        overflow_counters: Vec::new(),
    };
    dra.upsert_counter_slice(counters, vec![set]);
    dra
}

/// "partitionable-devices-admin-access-does-not-reserve-counters-across-requests",
/// "partitionable-devices-regular-allocation-then-admin-access" and
/// "partitionable-devices-regular-allocation-then-regular-allocation".
#[test]
fn admin_access_reserves_no_counters() {
    let two = || vec![partition("dev-1", "set"), partition("dev-2", "set")];
    let mut dra = partitioned(two(), 4);
    let mixed = vec![request("a", true, &[]), request("b", false, &[])];
    let got = allocate(&mut dra, vec![mixed]).unwrap();
    assert_eq!(names(&got), ["dev-1", "dev-2"]);

    dra.upsert_resource_claim(allocated("other", result("dev-1")));
    let admin = vec![all(request("r", true, &[]))];
    assert_eq!(
        names(&allocate(&mut dra, vec![admin]).unwrap()),
        ["dev-1", "dev-2"]
    );
    let regular = vec![vec![request("r", false, &[])]];
    assert!(allocate(&mut dra, regular).unwrap_err().contains(CANNOT));
}

/// "partitionable-devices-device-counter-consumption-negative-value" and
/// `getAndValidateCounterSets`: such a pool is invalid.
#[test]
fn negative_counters_invalidate_the_pool() {
    let r = || vec![vec![request("r", false, &[])]];
    assert!(allocate(&mut partitioned(vec![partition("d", "set")], 4), r()).is_ok());
    assert!(allocate(&mut partitioned(vec![device("d")], -1), r()).is_err());
    let mut credit = partition("credit", "set");
    credit.consumes_counters[0].counters[0].1 = -NANO;
    let devices = vec![credit, partition("d", "set")];
    assert!(allocate(&mut partitioned(devices, 4), r()).is_err());
}

// ----------------------------------------------------------------------------
// Capacity requests
// ----------------------------------------------------------------------------

/// "consumable-capacity-negative-request-with-range-policy-aborts",
/// "...-with-valid-values-policy-aborts" and, for a stored negative default,
/// "shared-consumable-capacity-negative-default-aborts".
#[test]
fn negative_capacity_aborts_the_allocation() {
    let range = DraRequestPolicy {
        valid_range: Some(DraValidRange {
            min: 2 * NANO,
            max: None,
            step: Some(NANO),
        }),
        ..DraRequestPolicy::default()
    };
    let values = DraRequestPolicy {
        valid_values: vec![2 * NANO],
        ..DraRequestPolicy::default()
    };
    for policy in [None, Some(range), Some(values)] {
        let mut bad = shared("bad");
        bad.capacity[0].request_policy = policy;
        // A second device does not hide the invalid request.
        let mut dra = state(vec![bad, shared("other")]);
        for admin in [false, true] {
            let r = request("r", admin, &[("memory", -NANO)]);
            let err = allocate(&mut dra, vec![vec![r]]).unwrap_err();
            assert!(
                err.contains("capacity \"memory\": capacity value is negative"),
                "{err}"
            );
        }
    }
    let mut dev = shared("dev");
    dev.capacity[0].request_policy = Some(DraRequestPolicy {
        default: Some(-NANO),
        ..DraRequestPolicy::default()
    });
    let err = allocate(&mut state(vec![dev]), vec![vec![request("r", false, &[])]]).unwrap_err();
    assert!(err.contains("capacity value is negative"), "{err}");
}

/// `TestRoundUpRange` / `errCapacityRequestNotRepresentable`.
#[test]
fn unrepresentable_capacity_requests_abort_the_allocation() {
    const MILLI: i128 = NANO / 1000;
    let max = i128::from(i64::MAX);
    let consumed = |min: i128, step: i128, want: i128| {
        let mut dev = shared("dev");
        dev.capacity = vec![DraCapacity::new("memory", i128::MAX, "")];
        dev.capacity[0].request_policy = Some(DraRequestPolicy {
            valid_range: Some(DraValidRange {
                min,
                max: None,
                step: Some(step),
            }),
            ..DraRequestPolicy::default()
        });
        let r = request("r", false, &[("memory", want)]);
        allocate(&mut state(vec![dev]), vec![vec![r]]).map(|r| r[0].consumed_capacity[0].1)
    };
    // Below the minimum, rounded up, and in milli-units.
    assert_eq!(consumed(4 * NANO, 2 * NANO, NANO), Ok(4 * NANO));
    assert_eq!(consumed(4 * NANO, 2 * NANO, 7 * NANO), Ok(8 * NANO));
    assert_eq!(
        consumed(500 * MILLI, 500 * MILLI, 700 * MILLI),
        Ok(1000 * MILLI)
    );
    // A step that milli-units cannot express: whole units.
    assert_eq!(consumed(NANO, 1, 1500 * MILLI), Ok(2 * NANO));
    for (step, want) in [
        // Not representable in milli-units.
        (NANO, NANO + 1),
        (NANO, (max / 1000 + 1) * NANO),
        // Rounding up passes the largest whole number.
        ((max / 2) * NANO, max * NANO),
        (1, (max + 1) * NANO),
    ] {
        let err = consumed(0, step, want).unwrap_err();
        assert!(
            err.contains("cannot be represented in the device's range arithmetic"),
            "{step} {want}: {err}"
        );
    }
}

/// "consumable-capacity-request-with-unqualified-and-qualified-capacity-request-names-*".
#[test]
fn a_capacity_must_not_be_requested_twice() {
    let both = [("driver-a/memory", NANO), ("memory", NANO)];
    let foreign = [("driver-b/memory", NANO), ("memory", NANO)];
    for dev in [shared("dev"), {
        let mut d = shared("dev");
        d.allow_multiple_allocations = false;
        d
    }] {
        let mut dra = state(vec![dev]);
        let err = allocate(&mut dra, vec![vec![request("r", false, &both)]]).unwrap_err();
        assert!(
            err.contains(
                "capacity \"memory\" requested both as \"memory\" and as \"driver-a/memory\""
            ),
            "{err}"
        );
        // Another domain is another capacity, which the device does not have.
        let err = allocate(&mut dra, vec![vec![request("r", false, &foreign)]]).unwrap_err();
        assert!(err.contains(CANNOT), "{err}");
    }
    // "...-not-on-device-exclusive": nothing to conflict about.
    let err = allocate(
        &mut state(vec![device("dev")]),
        vec![vec![request("r", false, &both)]],
    )
    .unwrap_err();
    assert!(err.contains(CANNOT), "{err}");
}

/// "consumable-capacity-dedicated-request-blocked-by-persisted-share" and
/// "...-falls-back-past-persisted-share".
#[test]
fn a_device_with_a_live_share_is_not_allocated_exclusively() {
    let mut dra = state(vec![device("dev-1")]);
    dra.upsert_resource_claim(allocated("other", share("dev-1", 1)));
    let r = || vec![vec![request("r", false, &[])]];
    assert!(allocate(&mut dra, r()).unwrap_err().contains(CANNOT));
    dra.upsert_resource_slice(slice("pool-1", vec![device("dev-1"), device("dev-2")]));
    assert_eq!(names(&allocate(&mut dra, r()).unwrap()), ["dev-2"]);
}

// ----------------------------------------------------------------------------
// Constraints (`DRAListTypeAttributes`)
// ----------------------------------------------------------------------------

fn constrained(values: [DraAttributeValue; 2], distinct: bool) -> Result<(), String> {
    let [a, b] = values;
    let mut dra = state(vec![versioned("dev-1", a), versioned("dev-2", b)]);
    let attribute = Some("driver-a/version".to_owned());
    let mut c = claim(
        "claim",
        vec![request("a", false, &[]), request("b", false, &[])],
    );
    c.constraints = vec![if distinct {
        DraConstraintInput {
            distinct_attribute: attribute,
            ..DraConstraintInput::default()
        }
    } else {
        DraConstraintInput {
            match_attribute: attribute,
            ..DraConstraintInput::default()
        }
    }];
    dra.upsert_resource_claim(c);
    plan_on(&dra, &snap_with(&[node("n1")]), &["claim"]).map(|_| ())
}

/// "with-constraint-matching-version-attribute-differing-only-in-build-metadata",
/// "with-constraint-distinct-version-attribute-differing-*" and the
/// "list-attributes-*-list-of-version-values-*" cases.
#[test]
fn versions_compare_without_build_metadata() {
    let version = |v: &str| DraAttributeValue::Version(v.to_owned());
    let versions =
        |v: &[&str]| DraAttributeValue::Versions(v.iter().map(|x| (*x).to_owned()).collect());
    for (a, b, equal) in [
        (version("1.0.0+a"), version("1.0.0+b"), true),
        (version("1.0.0"), version("1.0.0+b"), true),
        (version("1.0.0-rc.1+a"), version("1.0.0-rc.2+a"), false),
        (
            versions(&["1.0.0", "2.0.0+a"]),
            versions(&["2.0.0+b", "3.0.0"]),
            true,
        ),
        (
            versions(&["1.0.0", "2.0.0-x+a"]),
            versions(&["2.0.0-y+a"]),
            false,
        ),
        (versions(&["1.0.0+a"]), version("1.0.0"), true),
        // "with-distinct-constraints-mixed-types".
        (
            version("1.0.0"),
            DraAttributeValue::String("1.0.0".to_owned()),
            false,
        ),
    ] {
        let label = format!("{a:?} {b:?}");
        let matches = constrained([a.clone(), b.clone()], false);
        assert_eq!(matches.is_ok(), equal, "match {label}");
        assert_eq!(constrained([a, b], true).is_ok(), !equal, "{label}");
    }
}

// ----------------------------------------------------------------------------
// `skipNodeOperations` (`DRAOptionalNodeOperations`)
// ----------------------------------------------------------------------------

/// "optional-node-operations-missing-capability", and `Filter` for a claim
/// that is allocated already.
#[test]
fn skip_node_operations_needs_a_node_that_declares_the_feature() {
    let skip = vec!["All".to_owned()];
    let old = snap_with(&[node("n1")]);
    let new = snap_with(&[node("n1").features(&["DRAOptionalNodeOperations"])]);
    let mut dra = state(Vec::new());
    dra.upsert_resource_slice(ResourceSliceInput {
        skip_node_operations: skip.clone(),
        ..slice("pool-1", vec![device("dev")])
    });
    dra.upsert_resource_claim(claim("claim", vec![request("r", false, &[])]));
    assert!(
        plan_on(&dra, &old, &["claim"])
            .unwrap_err()
            .contains(CANNOT)
    );
    let plan = plan_on(&dra, &new, &["claim"]).unwrap();
    assert_eq!(
        plan.new_allocations[0].1.results[0].skip_node_operations,
        skip
    );

    // Ordinary devices do not need the feature.
    dra.upsert_resource_slice(slice("pool-2", vec![device("dev")]));
    let plan = plan_on(&dra, &old, &["claim"]).unwrap();
    assert_eq!(plan.new_allocations[0].1.results[0].pool, "pool-2");

    let mut held = result("dev");
    held.skip_node_operations = skip;
    dra.upsert_resource_claim(allocated("claim", held));
    let err = plan_on(&dra, &old, &["claim"]).unwrap_err();
    assert!(err.contains(FailReason::DraNodeMismatch.message()), "{err}");
    assert!(plan_on(&dra, &new, &["claim"]).is_ok());
    let pf = dra
        .prefilter_pod(
            "pod",
            &[PodDraClaimRef {
                pod_claim_name: "claim".to_owned(),
                claim_key: "ns/claim".to_owned(),
                from_template: false,
            }],
        )
        .unwrap();
    // PostFilter may deallocate it.
    let mut off_node = Vec::new();
    let n1 = old.node_id("n1").unwrap();
    dra.allocated_claims_off_node(&old, n1, &pf, &mut off_node);
    assert_eq!(off_node, ["ns/claim"]);
}
