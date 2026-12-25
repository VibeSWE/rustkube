//! `pods/status` rules of Kubernetes v1.38, one case per upstream case name
//! (`TestValidateExtraNodeAllocatableResources`, `TestPodStatusPrepareForUpdate`
//! and the declarative rules of `Validate_PodStatus`).

use crate::fixtures::resources;

use rk_api_core::core_v1::{
    Container, EphemeralContainer, EphemeralContainerCommon, ExtraNodeAllocatableResource,
    PodCondition, PodExtendedResourceClaimStatus, PodResourceClaimStatus, PodSpec, PodStatus,
    PodVolumeStatus,
};
use rk_api_core::validation::{FieldPath, prepare_pod_status_update, validate_pod_status};

type List<'a> = &'a [(&'a str, &'a str)];

fn extra(container: &str, requests: List<'_>, limits: List<'_>) -> ExtraNodeAllocatableResource {
    ExtraNodeAllocatableResource {
        container_name: container.to_owned(),
        requests: (!requests.is_empty()).then(|| resources(requests)),
        limits: (!limits.is_empty()).then(|| resources(limits)),
    }
}

/// A sidecar, an init container, two containers and an ephemeral container.
fn spec() -> PodSpec {
    let container = |name: &str, restart: Option<&str>| Container {
        name: name.to_owned(),
        image: "image".to_owned(),
        restart_policy: restart.map(str::to_owned),
        ..Container::default()
    };
    PodSpec {
        init_containers: vec![
            container("sidecar", Some("Always")),
            container("init", None),
        ],
        containers: Some(vec![container("c1", None), container("c2", None)]),
        ephemeral_containers: vec![EphemeralContainer {
            ephemeral_container_common: EphemeralContainerCommon {
                name: "debug".to_owned(),
                image: "image".to_owned(),
                ..EphemeralContainerCommon::default()
            },
            ..EphemeralContainer::default()
        }],
        ..PodSpec::default()
    }
}

/// Validates a status and compares `field: body` of every error, in any
/// order, with the shared `status.extraNodeAllocatableResources` left out.
#[track_caller]
fn check(case: &str, entries: Vec<ExtraNodeAllocatableResource>, want: &[&str]) {
    let status = PodStatus {
        extra_node_allocatable_resources: entries,
        ..PodStatus::default()
    };
    let errs = validate_pod_status(&status, &spec(), &FieldPath::new("status"));
    let mut got: Vec<String> = errs
        .iter()
        .map(|e| {
            let field = e.field.strip_prefix("status.extraNodeAllocatableResources");
            format!("{}: {}", field.expect("a status path"), e.body())
        })
        .collect();
    got.sort_unstable();
    let mut want = want.to_vec();
    want.sort_unstable();
    assert_eq!(got, want, "{case}");
}

const NOT_A_CONTAINER: &str =
    "must be empty or match the name of an entry in `spec.initContainers` or `spec.containers`";

#[test]
fn extra_node_allocatable_resources_valid() {
    let gi: List<'_> = &[("memory", "1Gi")];
    let two: List<'_> = &[("memory", "2Gi")];
    let device: List<'_> = &[("cpu", "8"), ("memory", "2Gi")];
    let shared: List<'_> = &[("cpu", "8"), ("memory", "1536Mi")];
    let half: List<'_> = &[("memory", "512Mi")];
    let all: List<'_> = &[
        ("cpu", "1"),
        ("memory", "1Gi"),
        ("ephemeral-storage", "1Gi"),
        ("hugepages-2Mi", "4Mi"),
    ];
    let cpu: List<'_> = &[("cpu", "8")];
    for (case, entries) in [
        ("no entries", vec![]),
        ("pod level entry only", vec![extra("", device, device)]),
        (
            "all node allocatable resource names",
            vec![extra("", all, all)],
        ),
        (
            "container entries of a device shared by two containers",
            vec![
                extra("", device, device),
                extra("c1", half, shared),
                extra("c2", half, shared),
            ],
        ),
        (
            "pod level entry does not have to cover the init container entry",
            vec![
                extra("", gi, gi),
                extra("init", two, two),
                extra("c1", gi, gi),
            ],
        ),
        (
            "sidecar requests add to the regular container requests",
            vec![
                extra("", two, two),
                extra("sidecar", gi, gi),
                extra("init", two, two),
                extra("c1", gi, gi),
            ],
        ),
        (
            "container limit for a resource that the pod level entry does not limit",
            vec![extra("", cpu, cpu), extra("c1", &[], gi)],
        ),
    ] {
        check(case, entries, &[]);
    }
}

#[test]
fn extra_node_allocatable_resources_cover_the_containers() {
    let gi: List<'_> = &[("memory", "1Gi")];
    let two: List<'_> = &[("memory", "2Gi")];
    let one: List<'_> = &[("cpu", "1")];
    let above = "[0].requests[memory]: Invalid value: \"1Gi\": must be greater than or equal to the aggregate requests of the container entries (2Gi)";
    check(
        "aggregate container requests with a sidecar exceed the pod level requests",
        vec![
            extra("", gi, &[("memory", "3Gi")]),
            extra("sidecar", gi, gi),
            extra("init", two, two),
            extra("c1", gi, gi),
        ],
        &[above],
    );
    check(
        "aggregate requests of regular containers exceed the pod level requests",
        vec![extra("", gi, gi), extra("c1", gi, gi), extra("c2", gi, gi)],
        &[above],
    );
    check(
        "container requests for a resource that the pod level entry does not request",
        vec![
            extra("", gi, &[("memory", "1Gi"), ("cpu", "1")]),
            extra("c1", one, one),
        ],
        &[
            "[0].requests[cpu]: Invalid value: \"0\": must be greater than or equal to the aggregate requests of the container entries (1)",
        ],
    );
    check(
        "container limit exceeds the pod level limit",
        vec![
            extra("", &[("cpu", "8")], &[("cpu", "8")]),
            extra("c1", &[], &[("cpu", "9")]),
        ],
        &[
            "[1].limits[cpu]: Invalid value: \"9\": must be less than or equal to the limit of the entry with an empty containerName (8)",
        ],
    );
    check(
        "container request exceeds its limit",
        vec![extra("", two, two), extra("c1", two, gi)],
        &[
            "[1].requests[memory]: Invalid value: \"2Gi\": must be less than or equal to memory limit of 1Gi",
        ],
    );
    check(
        "request for a resource that has no limit",
        vec![extra("", &[("cpu", "1"), ("memory", "1Gi")], one)],
        &[
            "[0].requests[memory]: Invalid value: \"1Gi\": must be less than or equal to memory limit of 0",
        ],
    );
}

#[test]
fn extra_node_allocatable_resources_entries() {
    let one: List<'_> = &[("cpu", "1")];
    check(
        "container entries without a pod level entry",
        vec![extra("c1", one, one)],
        &[": Required value: must have an entry with an empty containerName"],
    );
    for name in ["unknown", "debug"] {
        check(
            "unknown container, ephemeral container",
            vec![extra("", one, one), extra(name, one, one)],
            &[&format!(
                "[1].containerName: Invalid value: \"{name}\": {NOT_A_CONTAINER}"
            )],
        );
    }
    // The missing limits are refused by the declarative rule, which the
    // upstream unit test does not run.
    check(
        "resource that is not node allocatable",
        vec![extra("", &[("example.com/gpu", "1")], &[])],
        &[
            "[0].requests[example.com/gpu]: Invalid value: \"example.com/gpu\": must be a node allocatable resource name",
            "[0].requests[example.com/gpu]: Invalid value: \"1\": must be less than or equal to example.com/gpu limit of 0",
            "[0].limits: Required value",
        ],
    );
    check(
        "negative quantity",
        vec![extra("", &[("memory", "1Gi")], &[("memory", "-1Gi")])],
        &[
            "[0].limits[memory]: Invalid value: \"-1Gi\": must be greater than or equal to 0",
            "[0].requests[memory]: Invalid value: \"1Gi\": must be less than or equal to memory limit of -1Gi",
        ],
    );
    check(
        "two entries for one container",
        vec![
            extra("", &[("cpu", "2")], &[("cpu", "2")]),
            extra("c1", one, one),
            extra("c1", one, one),
        ],
        &["[2]: Duplicate value"],
    );
}

fn condition(type_: &str, generation: i64) -> PodCondition {
    PodCondition {
        type_: type_.to_owned(),
        status: "True".to_owned(),
        observed_generation: generation,
        ..PodCondition::default()
    }
}

#[test]
fn observed_generation_is_not_negative() {
    let status = PodStatus {
        observed_generation: -1,
        conditions: vec![condition("Ready", 1), condition("Initialized", -2)],
        ..PodStatus::default()
    };
    let errs = validate_pod_status(&status, &spec(), &FieldPath::new("status"));
    let got: Vec<String> = errs.iter().map(ToString::to_string).collect();
    assert_eq!(
        got,
        [
            "status.conditions[1].observedGeneration: Invalid value: -2: must be a non-negative integer",
            "status.observedGeneration: Invalid value: -1: must be a non-negative integer",
        ]
    );
}

/// `preserveOldObservedGeneration`.
#[test]
fn status_update_preserves_observed_generation() {
    let generations = |s: &PodStatus| -> Vec<i64> {
        s.conditions.iter().map(|c| c.observed_generation).collect()
    };
    let old = PodStatus {
        observed_generation: 20,
        conditions: vec![
            condition("old", 20),
            condition("twice", 21),
            condition("twice", 22),
        ],
        ..PodStatus::default()
    };
    let mut cleared = PodStatus {
        conditions: vec![
            condition("twice", 0),
            condition("new", 0),
            condition("twice", 0),
            condition("old", 0),
        ],
        ..PodStatus::default()
    };
    prepare_pod_status_update(&mut cleared, &old);
    assert_eq!(cleared.observed_generation, 20);
    assert_eq!(generations(&cleared), [21, 0, 22, 20]);

    let mut set = PodStatus {
        observed_generation: 30,
        conditions: vec![condition("twice", 31), condition("twice", 0)],
        ..PodStatus::default()
    };
    prepare_pod_status_update(&mut set, &old);
    assert_eq!(set.observed_generation, 30);
    assert_eq!(generations(&set), [31, 22], "a set value uses up its match");
}

/// `podStatusStrategy.PrepareForUpdate`: a client that does not know the DRA
/// fields does not clear them, `extraNodeAllocatableResources` is only kept
/// where the stored Pod uses it, and `volumeStatuses` needs an alpha gate.
#[test]
fn status_update_preserves_dra_fields_and_drops_volume_statuses() {
    let one: List<'_> = &[("cpu", "1")];
    let claim = |name: &str| PodResourceClaimStatus {
        name: name.to_owned(),
        resource_claim_name: Some(format!("{name}-claim")),
    };
    let old = PodStatus {
        qos_class: "Burstable".to_owned(),
        resource_claim_statuses: vec![claim("a")],
        extended_resource_claim_status: Some(Box::new(PodExtendedResourceClaimStatus {
            resource_claim_name: "extended".to_owned(),
            ..PodExtendedResourceClaimStatus::default()
        })),
        extra_node_allocatable_resources: vec![extra("", one, one)],
        ..PodStatus::default()
    };
    let mut new = PodStatus::default();
    prepare_pod_status_update(&mut new, &old);
    assert_eq!(new, old);

    let changed = PodStatus {
        qos_class: "BestEffort".to_owned(),
        resource_claim_statuses: vec![claim("a"), claim("b")],
        extra_node_allocatable_resources: vec![extra("", &[], one)],
        extended_resource_claim_status: old.extended_resource_claim_status.clone(),
        ..PodStatus::default()
    };
    let mut new = changed.clone();
    new.volume_statuses = vec![PodVolumeStatus {
        name: "vol".to_owned(),
        host_phase: "Mounted".to_owned(),
        ..PodVolumeStatus::default()
    }];
    prepare_pod_status_update(&mut new, &old);
    assert_eq!(new, changed);

    let unused = PodStatus {
        extra_node_allocatable_resources: vec![],
        ..old
    };
    prepare_pod_status_update(&mut new, &unused);
    assert!(new.extra_node_allocatable_resources.is_empty());
    assert_eq!(new.resource_claim_statuses, changed.resource_claim_statuses);
}
