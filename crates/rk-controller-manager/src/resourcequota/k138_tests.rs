//! The v1.38 changes to what a pod charges against a quota, from upstream's
//! `pkg/quota/v1/evaluator/core/pods_test.go` and
//! `component-helpers/resource/helpers_test.go` (rows named in each test).

use rk_api_core::{
    ContainerState, ContainerStateRunning, ContainerStateTerminated, ExtraNodeAllocatableResource,
};

use super::*;

type Entries<'a> = &'a [(&'a str, &'a str)];

fn extra(name: &str, requests: Entries<'_>, limits: Entries<'_>) -> ExtraNodeAllocatableResource {
    ExtraNodeAllocatableResource {
        container_name: name.to_owned(),
        requests: (!requests.is_empty()).then(|| list(requests)),
        limits: Some(list(limits)),
    }
}

fn named(name: &str, requests: Entries<'_>, limits: Entries<'_>) -> Container {
    Container {
        name: name.to_owned(),
        ..with_resources(requests, limits)
    }
}

fn status_of(name: &str, requests: Entries<'_>, limits: Entries<'_>) -> ContainerStatus {
    ContainerStatus {
        name: name.to_owned(),
        resources: Some(Box::new(ResourceRequirements {
            requests: (!requests.is_empty()).then(|| list(requests)),
            limits: (!limits.is_empty()).then(|| list(limits)),
            ..Default::default()
        })),
        ..Default::default()
    }
}

fn running() -> ContainerState {
    ContainerState {
        running: Some(Box::new(ContainerStateRunning::default())),
        ..Default::default()
    }
}

/// The usage without the two pod counts.
fn charged(pod: &Pod) -> BTreeMap<String, String> {
    let mut usage: BTreeMap<_, _> = strings(&pod_usage(pod, NOW)).into_iter().collect();
    usage.remove("pods");
    usage.remove("count/pods");
    usage
}

fn want(entries: Entries<'_>) -> BTreeMap<String, String> {
    strings(&list(entries)).into_iter().collect()
}

/// The extra node allocatable rows of `TestPodEvaluatorUsage`.
#[test]
fn k138_quota_counts_extra_node_allocatable_resources() {
    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![named(
        "c1",
        &[("cpu", "100m"), ("memory", "100Mi")],
        &[],
    )]);
    let before = pod.clone();
    let total = [
        ("cpu", "750m"),
        ("memory", "200Mi"),
        ("hugepages-2Mi", "64Mi"),
    ];
    pod.status.extra_node_allocatable_resources = vec![
        extra("", &total, &total),
        extra("c1", &[("cpu", "50m")], &total),
    ];
    assert_eq!(
        charged(&pod),
        want(&[
            ("cpu", "850m"),
            ("requests.cpu", "850m"),
            ("memory", "300Mi"),
            ("requests.memory", "300Mi"),
            ("hugepages-2Mi", "64Mi"),
            ("requests.hugepages-2Mi", "64Mi"),
        ]),
        "extra node allocatable resources mapping and overhead"
    );
    // `DefaultUpdateFilter`: clearing them replenishes the quota.
    assert_ne!(pod_usage(&pod, NOW), pod_usage(&before, NOW));

    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![named("c1", &[], &[])]);
    pod.spec.resources = Some(Box::new(resources(&[("cpu", "2")], &[])));
    let total = [("cpu", "500m"), ("memory", "200Mi")];
    pod.status.extra_node_allocatable_resources =
        vec![extra("", &total, &total), extra("c1", &[], &total)];
    assert_eq!(
        charged(&pod),
        want(&[
            ("cpu", "2"),
            ("requests.cpu", "2"),
            ("memory", "200Mi"),
            ("requests.memory", "200Mi"),
        ]),
        "pod-level resources override extra node allocatable resources for covered resource"
    );

    let mut pod = Pod::default();
    let one = [("cpu", "1")];
    pod.spec.containers = Some(vec![named("c1", &[], &one), named("c2", &[], &one)]);
    pod.status.container_statuses = vec![
        status_of("c1", &[], &[("cpu", "9")]),
        status_of("c2", &[], &[("cpu", "9")]),
    ];
    pod.status.resources = status_of("", &[], &[("cpu", "10")]).resources;
    let eight = [("cpu", "8")];
    pod.status.extra_node_allocatable_resources = vec![
        extra("", &eight, &eight),
        extra("c1", &[], &eight),
        extra("c2", &[], &eight),
    ];
    assert_eq!(
        charged(&pod),
        want(&[("cpu", "8"), ("requests.cpu", "8"), ("limits.cpu", "10")]),
        "containers sharing a device are charged its limits once"
    );
}

/// `TestPodEvaluatorUsageRemovedContainers`: a running container that is no
/// longer in the spec keeps its charge until it stops.
#[test]
fn k138_quota_counts_running_containers_removed_from_the_spec() {
    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![named(
        "c",
        &[("cpu", "100m"), ("memory", "200Mi")],
        &[("cpu", "200m"), ("memory", "400Mi")],
    )]);
    let removed = [("cpu", "300m"), ("memory", "100Mi")];
    let stopped = [("cpu", "1"), ("memory", "1Gi")];
    pod.status.container_statuses = vec![
        ContainerStatus {
            name: "c".to_owned(),
            state: running(),
            ..Default::default()
        },
        ContainerStatus {
            state: running(),
            ..status_of("removed", &removed, &removed)
        },
        ContainerStatus {
            state: ContainerState {
                terminated: Some(Box::new(ContainerStateTerminated::default())),
                ..Default::default()
            },
            ..status_of("stopped", &stopped, &stopped)
        },
    ];
    assert_eq!(
        charged(&pod),
        want(&[
            ("cpu", "400m"),
            ("requests.cpu", "400m"),
            ("limits.cpu", "500m"),
            ("memory", "300Mi"),
            ("requests.memory", "300Mi"),
            ("limits.memory", "500Mi"),
        ])
    );
}

/// The limit rows of `TestAggregateContainerRequestsAndLimits` and
/// `TestPodResourceLimits`.
#[test]
fn k138_quota_leaves_out_partially_set_limits() {
    let limits = |pod: &Pod| -> BTreeMap<String, String> {
        charged(pod)
            .into_iter()
            .filter(|(name, _)| name.starts_with("limits."))
            .collect()
    };
    let both = [("cpu", "2"), ("memory", "1Gi")];
    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![named("a", &[], &both), named("b", &[], &[])]);
    assert_eq!(
        limits(&pod),
        want(&[]),
        "omitted cpu and memory limits in one container"
    );
    pod.spec.containers = Some(vec![
        named("a", &[], &both),
        named("b", &[], &[("cpu", "0"), ("memory", "1Gi")]),
    ]);
    assert_eq!(
        limits(&pod),
        want(&[("limits.memory", "2Gi")]),
        "a zero limit is no limit"
    );
    pod.spec.containers = Some(vec![named("a", &[], &both)]);
    pod.spec.init_containers = vec![named("init", &[], &[("memory", "1Gi")])];
    assert_eq!(
        limits(&pod),
        want(&[("limits.memory", "1Gi")]),
        "omitted in one init container"
    );
    // The pod-level limit bounds the whole pod, whatever the containers set.
    pod.spec.resources = Some(Box::new(resources(&[], &[("cpu", "3")])));
    assert_eq!(
        limits(&pod),
        want(&[("limits.cpu", "3"), ("limits.memory", "1Gi")]),
        "pod-level cpu limit when the limit is omitted in one container"
    );

    let storage = [("ephemeral-storage", "1Gi")];
    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![named("a", &[], &[]), named("b", &[], &[])]);
    pod.status.extra_node_allocatable_resources =
        vec![extra("", &storage, &storage), extra("a", &[], &storage)];
    assert_eq!(
        limits(&pod),
        want(&[]),
        "Ephemeral-storage mapping without a container limit does not create a pod limit"
    );
    pod.spec.containers = Some(vec![named("a", &[], &[]), named("b", &[], &storage)]);
    assert_eq!(
        limits(&pod),
        want(&[("limits.ephemeral-storage", "2Gi")]),
        "Ephemeral-storage mapping adds to the limit of another container"
    );
}

/// The pod-level status rows of `TestPodLevelResourceRequests`: the kubelet
/// reports the totals with the pod overhead, which is charged once.
#[test]
fn k138_quota_uses_the_pod_level_status_without_overhead() {
    let mut pod = Pod::default();
    pod.spec.containers = Some(vec![named("c", &[("cpu", "1")], &[])]);
    pod.spec.overhead = Some(list(&[("cpu", "500m")]));
    pod.spec.resources = Some(Box::new(resources(&[("cpu", "2")], &[])));
    pod.status.allocated_resources = Some(list(&[("cpu", "2500m")]));
    pod.status.resources = status_of("", &[("cpu", "2500m")], &[]).resources;
    let requests = |pod: &Pod| pod_usage(pod, NOW).get("requests.cpu").cloned();
    assert_eq!(
        requests(&pod),
        Some(q("2500m")),
        "status resources include overhead for all pod-level resources"
    );
    // A resize down that is not actuated yet still holds the larger amount.
    pod.spec.resources = Some(Box::new(resources(&[("cpu", "1")], &[])));
    assert_eq!(requests(&pod), Some(q("2500m")), "allocated is highest");
    pod.status.resources = None;
    assert_eq!(
        requests(&pod),
        Some(q("2500m")),
        "status.resources nil, status.allocatedResources set"
    );
    pod.spec.resources = Some(Box::new(resources(&[("cpu", "8")], &[])));
    assert_eq!(requests(&pod), Some(q("8500m")), "spec is highest");
    pod.status.conditions = vec![PodCondition {
        type_: "PodResizePending".to_owned(),
        reason: "Infeasible".to_owned(),
        ..Default::default()
    }];
    assert_eq!(requests(&pod), Some(q("2500m")), "infeasible resize");
}
