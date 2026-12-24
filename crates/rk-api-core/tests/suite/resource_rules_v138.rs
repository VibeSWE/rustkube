//! Resource name, quantity and requirement rules that Kubernetes v1.38
//! changed, one case per upstream case name
//! (`pkg/apis/core/validation/validation_test.go`).

use crate::fixtures::{self, resources};

use rk_api_core::core_v1::{
    Container, LimitRange, LimitRangeItem, LimitRangeSpec, Pod, ResourceClaim, ResourceRequirements,
};
use rk_api_core::validation::{
    ErrorList, validate_limit_range, validate_pod, validate_pod_update,
    validate_resource_quantity_value, validate_resource_requirements,
};
use rk_api_meta::Quantity;
use rk_api_meta::validation::FieldPath;

type List<'a> = &'a [(&'a str, &'a str)];

/// `field: body` of every error.
fn msgs(errs: &ErrorList) -> Vec<String> {
    errs.iter()
        .map(|e| format!("{}: {}", e.field, e.body()))
        .collect()
}

#[track_caller]
fn assert_msgs(case: &str, errs: &ErrorList, want: &[&str]) {
    assert_eq!(msgs(errs), want, "{case}");
}

fn reqs(requests: List<'_>, limits: List<'_>) -> ResourceRequirements {
    ResourceRequirements {
        requests: (!requests.is_empty()).then(|| resources(requests)),
        limits: (!limits.is_empty()).then(|| resources(limits)),
        ..ResourceRequirements::default()
    }
}

/// A valid Pod whose containers set no resources, with this pod-level list.
fn pod(pod_level: ResourceRequirements) -> Pod {
    let mut p = fixtures::pod();
    for c in p.spec.containers.iter_mut().flatten() {
        c.resources = ResourceRequirements::default();
        c.resize_policy.clear();
    }
    p.spec.init_containers.clear();
    p.spec.resources = Some(Box::new(pod_level));
    p
}

fn init(resources: ResourceRequirements) -> Container {
    Container {
        name: "init".to_owned(),
        image: "busybox".to_owned(),
        image_pull_policy: "Always".to_owned(),
        termination_message_policy: "File".to_owned(),
        resources,
        ..Container::default()
    }
}

/// `TestValidatePodResourceRequirements_PID`, with the `PerPodPIDLimit` gate
/// at its v1.38 default (off): every pod-level pids limit is refused, and the
/// quantity is checked as well.
#[test]
fn pod_level_pids_are_refused() {
    const GATE: &str =
        "spec.resources.limits[pids]: Forbidden: requires the PerPodPIDLimit feature gate";
    const REQUEST: &str = "spec.resources.requests[pids]: Forbidden: pids may only be specified in limits, not requests";
    let pids: List<'_> = &[("pids", "2048")];
    for (case, r, want) in [
        ("valid pid limit only", reqs(&[], pids), vec![GATE]),
        (
            "requests.pid is forbidden even when equal to limits",
            reqs(pids, pids),
            vec![REQUEST, GATE],
        ),
        (
            "requests.pid alone is forbidden",
            reqs(pids, &[]),
            vec![REQUEST],
        ),
        (
            "negative pid value rejected",
            reqs(&[], &[("pids", "-1")]),
            vec![
                "spec.resources.limits[pids]: Invalid value: \"-1\": must be greater than or equal to 0",
                GATE,
            ],
        ),
        (
            "fractional pid value rejected as non-integer",
            reqs(&[], &[("pids", "2500m")]),
            vec![
                "spec.resources.limits[pids]: Invalid value: \"2500m\": must be an integer",
                GATE,
            ],
        ),
    ] {
        assert_msgs(case, &validate_pod(&pod(r)), &want);
    }
}

/// `TestValidateContainerResourceName_PID`, `TestValidateResourceNameSwap`:
/// a container may set neither, and is told so once.
#[test]
fn containers_may_not_set_limit_only_resources() {
    for name in ["pids", "swap"] {
        let list: List<'_> = &[(name, "128")];
        let errs = validate_resource_requirements(&reqs(list, &[]), &FieldPath::new("resources"));
        assert_msgs(
            name,
            &errs,
            &[
                &format!(
                    "resources.requests[{name}]: Invalid value: \"{name}\": must be a standard resource type or fully qualified"
                ),
                &format!(
                    "resources.requests[{name}]: Invalid value: \"{name}\": must be a standard resource for containers"
                ),
            ],
        );
    }
    assert_msgs(
        "swap at pod level",
        &validate_pod(&pod(reqs(&[], &[("swap", "1Gi")]))),
        &[
            "spec.resources.limits[swap]: Invalid value: \"swap\": must be a standard resource type or fully qualified",
        ],
    );
}

/// `TestValidateLimitRangeResourceName_PID`.
#[test]
fn limit_ranges_may_not_name_limit_only_resources() {
    for limit_type in ["Pod", "Container", "PersistentVolumeClaim"] {
        let mut max = resources(&[("pids", "10")]);
        if limit_type == "PersistentVolumeClaim" {
            max.extend(resources(&[("storage", "1Gi")]));
        }
        let lr = LimitRange {
            metadata: fixtures::meta("abc", "foo", &[]),
            spec: LimitRangeSpec {
                limits: Some(vec![LimitRangeItem {
                    type_: limit_type.to_owned(),
                    max: Some(max),
                    ..LimitRangeItem::default()
                }]),
            },
            ..LimitRange::default()
        };
        assert_msgs(
            limit_type,
            &validate_limit_range(&lr),
            &[
                "spec.limits[0].max[pids]: Forbidden: pids may only be specified in pod and container limits, not in a LimitRange",
            ],
        );
    }
}

/// `isIntegerResourceValue`: whole numbers of every size pass, a fraction
/// passes only when it rounds up to a whole number of milli-units.
#[test]
fn counted_resources_need_whole_numbers() {
    let check = |name: &str, q: &str| {
        let q = Quantity::parse(q).unwrap();
        msgs(&validate_resource_quantity_value(
            name,
            &q,
            &FieldPath::new("r"),
        ))
    };
    for q in [
        "0",
        "1",
        "1000m",
        "1e30",
        "1000E",
        "9223372036854775808",
        "999999999999n",
    ] {
        assert!(check("example.com/gpu", q).is_empty(), "{q}");
        assert!(check("pods", q).is_empty(), "{q}");
    }
    for q in ["1500m", "0.5", "1u"] {
        let shown = Quantity::parse(q).unwrap();
        for name in ["example.com/gpu", "pods", "pids", "services.nodeports"] {
            assert_eq!(
                check(name, q),
                [format!("r: Invalid value: \"{shown}\": must be an integer")],
                "{name} {q}"
            );
        }
        assert!(check("cpu", q).is_empty(), "{q}");
    }
    // Not whole, and too large for an `int64` count of milli-units.
    assert_eq!(
        check("pods", "9223372036854775807.5"),
        ["r: Invalid value: \"9223372036854775807500m\": must be an integer"]
    );
}

/// `TestValidatePodResourceConsistency`, the init-container cases
/// (`PodLevelResourcesFixInitContainerLimits`).
#[test]
fn init_container_limits_stay_within_the_pod_limits() {
    let limits: List<'_> = &[("cpu", "10"), ("memory", "10Mi")];
    let mut new = pod(reqs(limits, limits));
    new.spec.init_containers = vec![init(reqs(
        &[("cpu", "1"), ("memory", "1Mi")],
        &[("cpu", "11"), ("memory", "12Mi")],
    ))];
    let want = [
        "spec.initContainers[0].resources.limits[cpu]: Invalid value: \"11\": must be less than or equal to pod limits of 10",
        "spec.initContainers[0].resources.limits[memory]: Invalid value: \"12Mi\": must be less than or equal to pod limits of 10Mi",
    ];
    assert_msgs(
        "individual init container limits greater than pod limits",
        &validate_pod(&new),
        &want,
    );
    let old = new.clone();
    new.metadata
        .labels
        .get_or_insert_default()
        .insert("a".to_owned(), "b".to_owned());
    assert_msgs(
        "individual init container limits greater than pod limits allowed when ratcheted on update",
        &validate_pod_update(&new, &old),
        &[],
    );
}

/// `TestValidatePodResourceConsistency`: sums past `int64` are compared
/// exactly instead of being skipped.
#[test]
fn aggregate_requests_with_a_large_exponent() {
    let mut p = pod(reqs(&[("memory", "1Gi")], &[]));
    let first = p.spec.containers.as_ref().unwrap()[0].clone();
    let with = |name: &str, memory: &str| Container {
        name: name.to_owned(),
        resources: reqs(&[("memory", memory)], &[]),
        ports: Vec::new(),
        ..first.clone()
    };
    p.spec.containers = Some(vec![with("a", "1Gi"), with("b", "1e2147483646")]);
    assert_msgs(
        "aggregate container requests of a binary value and a large exponent greater than pod requests",
        &validate_pod(&p),
        &[
            "spec.resources.requests[memory]: Invalid value: \"1Gi\": must be greater than or equal to aggregate container requests of 1000000000000000000000000000010e2147483616",
        ],
    );
}

/// `TestValidatePodResources`: pod-level claims are refused even when empty,
/// and a named one is still looked up in `spec.resourceClaims`.
#[test]
fn pod_level_claims_are_refused() {
    const FORBIDDEN: &str =
        "spec.resources.claims: Forbidden: claims may not be set for Resources at pod-level";
    let with = |claims| ResourceRequirements {
        claims: Some(claims),
        ..reqs(&[("cpu", "1")], &[])
    };
    assert_msgs("empty", &validate_pod(&pod(with(vec![]))), &[FORBIDDEN]);
    let claim = ResourceClaim {
        name: "gpu".to_owned(),
        ..ResourceClaim::default()
    };
    assert_msgs(
        "unknown",
        &validate_pod(&pod(with(vec![claim]))),
        &[
            FORBIDDEN,
            "spec.resources.claims[0]: Not found: \"gpu\": must be one of the names in pod.spec.resourceClaims which is empty",
        ],
    );
}
