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

#[test]
fn status_update_consumes_duplicate_generations_across_the_small_list_boundary() {
    for len in [1, 8, 63, 64, 65, 128] {
        let old = PodStatus {
            conditions: (1..=len)
                .map(|i| condition(if i % 2 == 0 { "A" } else { "B" }, i))
                .collect(),
            ..Default::default()
        };
        let mut new = PodStatus {
            conditions: (1..=len + 3)
                .map(|i| {
                    condition(
                        if i % 2 == 0 { "B" } else { "A" },
                        if i % 3 == 0 { 900 } else { 0 },
                    )
                })
                .collect(),
            ..Default::default()
        };
        let mut remaining = old.conditions.clone();
        let mut expected = new.conditions.clone();
        for c in &mut expected {
            if let Some(i) = remaining.iter().position(|p| p.type_ == c.type_) {
                let prior = remaining.remove(i);
                if c.observed_generation == 0 {
                    c.observed_generation = prior.observed_generation;
                }
            }
        }
        prepare_pod_status_update(&mut new, &old);
        assert_eq!(new.conditions, expected, "old length {len}");
    }
}

#[test]
fn pod_status_ip_validation_grandfathers_only_stored_values_in_the_same_list() {
    use rk_api_core::{HostIP, PodIP, validation::validate_pod_status_update};
    let legacy = "010.2.3.4";
    let old = PodStatus {
        pod_ip: legacy.into(),
        pod_ips: vec![PodIP { ip: legacy.into() }],
        ..Default::default()
    };
    let path = FieldPath::new("status");
    let mut spec = PodSpec::default();
    let mut new = old.clone();
    new.pod_ip = "2001:db8::1".into();
    new.pod_ips.insert(
        0,
        PodIP {
            ip: new.pod_ip.clone(),
        },
    );
    new.host_ip = "10.1.2.3".into();
    assert!(validate_pod_status_update(&new, &old, &spec, &path).is_empty());
    new.host_ip = legacy.into();
    new.host_ips.push(HostIP { ip: legacy.into() });
    let fields = |new: &PodStatus, spec: &PodSpec| {
        validate_pod_status_update(new, &old, spec, &path)
            .iter()
            .map(|err| err.field.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(fields(&new, &spec), ["status.hostIPs[0]"]);
    new.host_ips.clear();
    new.pod_ips.push(PodIP {
        ip: "10.2.3.5".into(),
    });
    assert_eq!(fields(&new, &spec), ["status.podIPs"]);
    new.pod_ips.pop();
    new.pod_ip = "2001:db8::2".into();
    assert_eq!(fields(&new, &spec), ["status.podIPs[0].ip"]);
    spec.pod_network = Some("Isolated".into());
    assert_eq!(fields(&new, &spec), ["status.podIP", "status.podIPs"]);
}

#[test]
fn pod_status_allocations_match_requests_claims_and_extended_resource_mappings() {
    use rk_api_core::{
        ContainerExtendedResourceRequest, ContainerStatus, ResourceClaim, ResourceRequirements,
        ResourceStatus,
    };
    let mut spec = PodSpec {
        containers: Some(vec![Container {
            name: "worker".into(),
            resources: ResourceRequirements {
                requests: Some(resources(&[
                    ("example.com/gpu", "1"),
                    ("example.com/empty", "0"),
                ])),
                claims: Some(vec![
                    ResourceClaim {
                        name: "full".into(),
                        request: String::new(),
                    },
                    ResourceClaim {
                        name: "partial".into(),
                        request: "a".into(),
                    },
                ]),
                ..Default::default()
            },
            ..Default::default()
        }]),
        ..Default::default()
    };
    let mut status = PodStatus {
        extended_resource_claim_status: Some(Box::new(PodExtendedResourceClaimStatus {
            resource_claim_name: "generated".into(),
            request_mappings: Some(
                ["gpu", "empty"]
                    .map(|name| ContainerExtendedResourceRequest {
                        container_name: "worker".into(),
                        resource_name: format!("example.com/{name}"),
                        request_name: name.into(),
                    })
                    .into(),
            ),
        })),
        container_statuses: vec![ContainerStatus {
            name: "worker".into(),
            allocated_resources_status: [
                "example.com/gpu",
                "claim:full",
                "claim:partial/a",
                "claim:generated/gpu",
            ]
            .map(|name| ResourceStatus {
                name: name.into(),
                ..Default::default()
            })
            .into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let path = FieldPath::new("status");
    assert!(validate_pod_status(&status, &spec, &path).is_empty());
    status.container_statuses[0].allocated_resources_status = [
        "unknown",
        "claim:full/a",
        "claim:partial",
        "claim:generated/empty",
        "claim:other/gpu",
        "claim:full/",
    ]
    .map(|name| ResourceStatus {
        name: name.into(),
        ..Default::default()
    })
    .into();
    let errors = validate_pod_status(&status, &spec, &path);
    assert_eq!(errors.len(), 6);
    for (i, error) in errors.iter().enumerate() {
        assert_eq!(
            error.field,
            format!("status.containerStatuses[0].allocatedResourcesStatus[{i}].name")
        );
    }
    spec.containers = None;
    status.extended_resource_claim_status = None;
    assert!(validate_pod_status(&status, &spec, &path).is_empty());
}

#[test]
fn pod_status_restarts_follow_exit_rules_and_use_old_indexes() {
    use rk_api_core::{
        ContainerRestartRule, ContainerRestartRuleOnExitCodes, ContainerState,
        ContainerStateTerminated, ContainerStatus, validation::validate_pod_status_update,
    };
    let state = |name: &str, code: Option<i32>| ContainerStatus {
        name: name.into(),
        state: ContainerState {
            terminated: code.map(|exit_code| {
                Box::new(ContainerStateTerminated {
                    exit_code,
                    ..Default::default()
                })
            }),
            ..Default::default()
        },
        ..Default::default()
    };
    let old = PodStatus {
        container_statuses: vec![state("missing", Some(0)), state("worker", Some(5))],
        init_container_statuses: vec![state("init", Some(0))],
        ephemeral_container_statuses: vec![state("debug", Some(5))],
        ..Default::default()
    };
    let new = PodStatus {
        container_statuses: vec![state("worker", None)],
        init_container_statuses: vec![state("init", None)],
        ephemeral_container_statuses: vec![state("debug", None)],
        ..Default::default()
    };
    let mut spec = PodSpec {
        restart_policy: "OnFailure".into(),
        containers: Some(vec![Container {
            name: "worker".into(),
            ..Default::default()
        }]),
        init_containers: vec![Container {
            name: "init".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let errors = |spec: &PodSpec| {
        validate_pod_status_update(&new, &old, spec, &FieldPath::new("status"))
            .iter()
            .map(|e| e.field.clone())
            .collect::<Vec<_>>()
    };
    let debug = "status.ephemeralContainerStatuses[0].state";
    let init = "status.initContainerStatuses[0].state";
    let worker = "status.containerStatuses[1].state";
    assert_eq!(errors(&spec), [init, debug]);
    spec.restart_policy = "Never".into();
    assert_eq!(errors(&spec), [worker, init, debug]);
    spec.init_containers[0].restart_policy = Some("Always".into());
    let c = &mut spec.containers.as_mut().unwrap()[0];
    c.restart_policy = Some("Never".into());
    c.restart_policy_rules.push(ContainerRestartRule {
        action: "Restart".into(),
        exit_codes: Some(Box::new(ContainerRestartRuleOnExitCodes {
            operator: "In".into(),
            values: vec![5],
        })),
    });
    assert_eq!(errors(&spec), [debug]);
    spec.containers.as_mut().unwrap()[0].restart_policy_rules[0]
        .exit_codes
        .as_mut()
        .unwrap()
        .operator = "NotIn".into();
    assert_eq!(errors(&spec), [worker, debug]);
    spec.containers.as_mut().unwrap()[0].restart_policy_rules[0].action =
        "RestartAllContainers".into();
    assert_eq!(errors(&spec), [debug]);
}

#[test]
fn pod_status_device_duplicates_retain_their_indexes_across_the_small_list_boundary() {
    use rk_api_core::{ContainerStatus, ResourceHealth, ResourceStatus};
    for count in [8, 9, 32] {
        let resources = (0..count)
            .map(|i| ResourceHealth {
                resource_id: format!("device-{}", i % (count - 2)),
                health: "Healthy".into(),
                message: None,
            })
            .collect();
        let status = PodStatus {
            container_statuses: vec![ContainerStatus {
                name: "missing".into(),
                allocated_resources_status: vec![ResourceStatus {
                    name: "example.org/gpu".into(),
                    resources,
                }],
                ..Default::default()
            }],
            ..Default::default()
        };
        let errors = validate_pod_status(&status, &PodSpec::default(), &FieldPath::new("status"));
        assert_eq!(errors.len(), 2);
        for (error, index) in errors.iter().zip(count - 2..count) {
            assert_eq!(
                error.field,
                format!(
                    "status.containerStatuses[0].allocatedResourcesStatus[0].resources[{index}].resourceID"
                )
            );
        }
    }
}

#[test]
fn pod_status_claim_errors_precede_extended_mappings_and_ip_errors() {
    let mut spec = PodSpec::default();
    spec.resource_claims.push(rk_api_core::PodResourceClaim {
        name: "slot".into(),
        ..Default::default()
    });
    let status = PodStatus {
        resource_claim_statuses: vec![
            PodResourceClaimStatus {
                name: "slot".into(),
                resource_claim_name: Some("valid".into()),
            },
            PodResourceClaimStatus {
                name: "slot".into(),
                resource_claim_name: Some("Bad_Name".into()),
            },
            PodResourceClaimStatus {
                name: "missing".into(),
                resource_claim_name: None,
            },
        ],
        extended_resource_claim_status: Some(Box::default()),
        pod_ip: "10.0.0.1".into(),
        ..Default::default()
    };
    let errors = validate_pod_status(&status, &spec, &FieldPath::new("status"));
    let fields: Vec<_> = errors.iter().map(|e| e.field.as_str()).collect();
    assert_eq!(
        fields,
        [
            "status.resourceClaimStatuses[1].name",
            "status.resourceClaimStatuses[1].resourceClaimName",
            "status.resourceClaimStatuses[2].name",
            "status.extendedResourceClaimStatus.requestMappings",
            "status.extendedResourceClaimStatus.resourceClaimName",
            "status.podIPs",
        ]
    );
}
