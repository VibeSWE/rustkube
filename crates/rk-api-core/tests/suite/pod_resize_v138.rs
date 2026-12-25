//! `pods/resize`, `pods/ephemeralcontainers` and QoS rules that Kubernetes
//! v1.38 changed, one case per upstream case name (`TestValidatePodResize`,
//! `TestValidatePodEphemeralContainersUpdate` and `TestComputePodQOS`).

use crate::fixtures::{self, resources};

use rk_api_core::core_v1::{
    Container, ContainerState, ContainerStatus, EmptyDirVolumeSource, EphemeralContainer,
    EphemeralContainerCommon, ExtraNodeAllocatableResource, Pod, ResourceRequirements, Volume,
    VolumeSource,
};
use rk_api_core::validation::{
    ErrorList, compute_pod_qos, drop_non_resize_updates, validate_pod_ephemeral_containers_update,
    validate_pod_resize,
};
use rk_api_meta::Quantity;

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

/// The fixture pod whose only container `web` has these resources.
fn pod(web: ResourceRequirements) -> Pod {
    let mut p = fixtures::pod();
    p.spec.containers.as_mut().expect("containers")[0].resources = web;
    p
}

/// A sidecar named `init-container`.
fn sidecar(resources: ResourceRequirements) -> Container {
    Container {
        name: "init-container".to_owned(),
        image: "registry.example.com/init:1".to_owned(),
        termination_message_policy: "File".to_owned(),
        image_pull_policy: "IfNotPresent".to_owned(),
        restart_policy: Some("Always".to_owned()),
        resources,
        ..Container::default()
    }
}

fn empty_dir(medium: &str, size_limit: Option<&str>) -> Volume {
    Volume {
        name: "vol-1".to_owned(),
        volume_source: VolumeSource {
            empty_dir: Some(Box::new(EmptyDirVolumeSource {
                medium: medium.to_owned(),
                size_limit: size_limit.map(|q| Quantity::parse(q).expect("quantity")),
                ..EmptyDirVolumeSource::default()
            })),
            ..VolumeSource::default()
        },
    }
}

fn with_volume(volume: Volume) -> Pod {
    let mut p = pod(reqs(&[("cpu", "100m")], &[]));
    p.spec.volumes.push(volume);
    p
}

/// `TestValidatePodResize`: the size limit of a memory-backed `emptyDir`
/// volume may be added, removed and changed, any other one may not
/// (`InPlacePodVerticalScalingMemoryBackedVolumes`).
#[test]
fn memory_backed_volumes_are_resizable() {
    const ONLY_MEMORY: &str = "spec.volumes[1].emptyDir.sizeLimit: Forbidden: sizeLimit is only mutable for memory-backed emptyDir volumes";
    let cases = [
        ("change of", Some("100Mi"), Some("200Mi")),
        ("addition of", None, Some("100Mi")),
        ("removal of", Some("100Mi"), None),
        ("transition from non-zero to zero", Some("100Mi"), Some("0")),
        ("transition from zero to non-zero", Some("0"), Some("100Mi")),
        ("transition from zero to nil", Some("0"), None),
        ("transition from nil to zero", None, Some("0")),
    ];
    for (case, from, to) in cases {
        let resize = |medium: &str| {
            let old = with_volume(empty_dir(medium, from));
            validate_pod_resize(&with_volume(empty_dir(medium, to)), &old)
        };
        assert_msgs(&format!("valid {case}"), &resize("Memory"), &[]);
        assert_msgs(
            &format!("invalid {case} on non-memory emptyDir"),
            &resize(""),
            &[ONLY_MEMORY],
        );
    }
    let same = with_volume(empty_dir("", Some("1Gi")));
    let spelled = with_volume(empty_dir("", Some("1024Mi")));
    assert_msgs("same size", &validate_pod_resize(&spelled, &same), &[]);
}

/// `TestValidatePodResize`: nothing else about a volume may change.
#[test]
fn volumes_are_otherwise_immutable_on_resize() {
    let old = with_volume(empty_dir("Memory", Some("100Mi")));
    let resize = |f: fn(&mut Pod)| {
        let mut new = old.clone();
        f(&mut new);
        validate_pod_resize(&new, &old)
    };
    assert_msgs(
        "volume removal",
        &resize(|p| p.spec.volumes.truncate(1)),
        &["spec.volumes: Forbidden: volumes may not be added or removed on resize"],
    );
    assert_msgs(
        "volume reorder",
        &resize(|p| p.spec.volumes.reverse()),
        &[
            "spec.volumes[0].name: Forbidden: volumes may not be renamed or reordered on resize",
            "spec.volumes[1].name: Forbidden: volumes may not be renamed or reordered on resize",
        ],
    );
    assert_msgs(
        "medium change",
        &resize(|p| p.spec.volumes[1] = empty_dir("HugePages", Some("100Mi"))),
        &[
            "spec.volumes[1]: Forbidden: only sizeLimit of memory-backed emptyDir volumes is mutable on resize",
        ],
    );
}

/// `podResizeStrategy.PrepareForUpdate`: the volumes of the request reach
/// validation, everything else that is not resizable is the stored one.
#[test]
fn resize_requests_carry_volumes() {
    let old = with_volume(empty_dir("Memory", Some("100Mi")));
    let want = with_volume(empty_dir("Memory", Some("200Mi")));
    let mut request = want.clone();
    request.spec.hostname = "other".to_owned();
    drop_non_resize_updates(&mut request, &old);
    assert_eq!(request, want);
}

/// `podResizeStrategy.PrepareForUpdate`: a request without pod-level
/// resources keeps the stored ones, and a new pod-level list is completed
/// from the containers.
#[test]
fn resize_requests_default_pod_level_resources() {
    let mut old = pod(reqs(
        &[("cpu", "100m"), ("memory", "100Mi")],
        &[("cpu", "200m"), ("memory", "200Mi")],
    ));
    let mut added = old.clone();
    added.spec.resources = Some(Box::new(reqs(&[("cpu", "1")], &[("cpu", "2")])));
    drop_non_resize_updates(&mut added, &old);
    assert_eq!(
        added.spec.resources.as_deref(),
        Some(&reqs(
            &[("cpu", "1"), ("memory", "100Mi")],
            &[("cpu", "2"), ("memory", "200Mi")],
        ))
    );
    old.spec.resources.clone_from(&added.spec.resources);
    let mut dropped = old.clone();
    dropped.spec.resources = None;
    drop_non_resize_updates(&mut dropped, &old);
    assert_eq!(dropped, old);
}

/// v1.38 no longer asks a running container's status for its resources.
#[test]
fn resize_does_not_need_resources_in_the_status() {
    let mut old = pod(reqs(&[], &[("cpu", "100m")]));
    old.status.container_statuses = vec![ContainerStatus {
        name: "web".to_owned(),
        state: ContainerState {
            running: Some(Box::default()),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    }];
    let new = pod(reqs(&[], &[("cpu", "200m")]));
    assert_msgs("resize", &validate_pod_resize(&new, &old), &[]);
}

/// Without pod-level compute resources there is nothing to resize at pod
/// level (`TestValidatePodResize_PIDLimitIsImmutableOnResize`, seen with
/// lists that hold no resource at all).
#[test]
fn empty_pod_level_resources_do_not_appear_on_resize() {
    let old = pod(reqs(&[("cpu", "100m")], &[]));
    let mut new = pod(reqs(&[("cpu", "200m")], &[]));
    new.spec.resources = Some(Box::default());
    assert_msgs(
        "resize",
        &validate_pod_resize(&new, &old),
        &["spec: Forbidden: only cpu and memory resources are mutable"],
    );
}

/// `TestValidatePodResize`, the init-container cases of
/// `PodLevelResourcesFixInitContainerLimits`.
#[test]
fn init_container_limits_on_resize() {
    let make = |init_cpu: &str, ctr_cpu: &str, pod_cpu: &str| {
        let limits = |cpu: &str, memory: &str| {
            let list = [("cpu", cpu), ("memory", memory)];
            reqs(&list, &list)
        };
        let mut p = pod(limits(ctr_cpu, "100Mi"));
        p.spec.init_containers = vec![sidecar(limits(init_cpu, "100Mi"))];
        p.spec.resources = Some(Box::new(reqs(
            &[("cpu", "1m"), ("memory", "1Mi")],
            &[("cpu", pod_cpu), ("memory", "200Mi")],
        )));
        // Requests are not what these cases are about.
        for c in p
            .spec
            .init_containers
            .iter_mut()
            .chain(p.spec.containers.iter_mut().flatten())
        {
            c.resources.requests = Some(resources(&[("cpu", "0"), ("memory", "0")]));
        }
        p
    };
    for (case, old, new, want) in [
        (
            "resizing sidecar init container limit above pod limit fails",
            make("100m", "100m", "200m"),
            make("300m", "100m", "200m"),
            vec![
                "spec.initContainers[0].resources.limits[cpu]: Invalid value: \"300m\": must be less than or equal to pod limits of 200m",
            ],
        ),
        (
            "shrinking pod limit below init container limit fails",
            make("200m", "100m", "200m"),
            make("200m", "100m", "150m"),
            vec![
                "spec.initContainers[0].resources.limits[cpu]: Invalid value: \"200m\": must be less than or equal to pod limits of 150m",
            ],
        ),
        (
            "ratcheted on resize when existing pod has init container limit > pod limit (still invalid)",
            make("400m", "100m", "200m"),
            make("300m", "150m", "200m"),
            vec![],
        ),
        (
            "ratcheted on resize when existing pod has init container limit > pod limit (becomes valid)",
            make("300m", "100m", "200m"),
            make("200m", "100m", "200m"),
            vec![],
        ),
    ] {
        assert_msgs(case, &validate_pod_resize(&new, &old), &want);
    }
}

fn extra(container: &str, requests: List<'_>, limits: List<'_>) -> ExtraNodeAllocatableResource {
    ExtraNodeAllocatableResource {
        container_name: container.to_owned(),
        requests: Some(resources(requests)),
        limits: Some(resources(limits)),
    }
}

/// `TestValidatePodResize`: pod-level resources must still cover the
/// containers plus what DRA allocated to them (`DRANodeAllocatableResources`).
#[test]
fn pod_level_resources_cover_dra() {
    let cpu: List<'_> = &[("cpu", "100m")];
    let make = |web: ResourceRequirements, pod_level: ResourceRequirements| {
        let mut p = pod(web);
        p.spec.resources = Some(Box::new(pod_level));
        p.status.extra_node_allocatable_resources =
            vec![extra("", cpu, cpu), extra("web", cpu, cpu)];
        p
    };
    let sized = |req: &str, lim: &str| {
        reqs(
            &[("cpu", req), ("memory", "200Mi")],
            &[("cpu", lim), ("memory", "400Mi")],
        )
    };
    let old = make(sized("100m", "200m"), sized("200m", "300m"));
    let bad_value = |req: &str, lim: &str| {
        format!(
            "spec.resources: Invalid value: {{\"Limits\":{{\"cpu\":\"{lim}\",\"memory\":\"400Mi\"}},\"Requests\":{{\"cpu\":\"{req}\",\"memory\":\"200Mi\"}},\"Claims\":null}}: "
        )
    };
    assert_msgs(
        "pod level requests and limits cover container and DRA resources",
        &validate_pod_resize(&make(sized("200m", "300m"), sized("300m", "400m")), &old),
        &[],
    );
    assert_msgs(
        "pod level request insufficient to cover container and DRA resources",
        &validate_pod_resize(&make(sized("200m", "300m"), sized("250m", "400m")), &old),
        &[&format!(
            "{}pod level request for cpu is insufficient to cover the aggregated container and node-allocatable DRA requests",
            bad_value("250m", "400m")
        )],
    );
    assert_msgs(
        "pod level limit insufficient to cover container limit and DRA resources",
        &validate_pod_resize(&make(sized("200m", "300m"), sized("300m", "350m")), &old),
        &[&format!(
            "{}pod level limit for cpu is insufficient to cover the limit and DRA overhead for container web",
            bad_value("300m", "350m")
        )],
    );
}

/// `TestValidatePodResize`: the same rule for a sidecar, unless the stored
/// pod breaks it already.
#[test]
fn pod_level_resources_cover_dra_of_init_containers() {
    let make = |init_cpu: &str, web_cpu: &str, pod_cpu: &str| {
        let sized = |cpu: &str| {
            let limits = [("cpu", cpu), ("memory", "100Mi")];
            reqs(&[("cpu", "10m"), ("memory", "10Mi")], &limits)
        };
        let mut p = pod(sized(web_cpu));
        p.spec.init_containers = vec![sidecar(sized(init_cpu))];
        p.spec.resources = Some(Box::new(reqs(
            &[("cpu", "150m"), ("memory", "20Mi")],
            &[("cpu", pod_cpu), ("memory", "200Mi")],
        )));
        let cpu: List<'_> = &[("cpu", "100m")];
        p.status.extra_node_allocatable_resources = vec![
            extra("", cpu, cpu),
            extra("init-container", &[("cpu", "50m")], cpu),
        ];
        p
    };
    let errs = validate_pod_resize(&make("250m", "200m", "250m"), &make("200m", "200m", "400m"));
    let text = msgs(&errs);
    assert_eq!(text.len(), 1, "{text:?}");
    assert!(
        text[0].ends_with("pod level limit for cpu is insufficient to cover the limit and DRA overhead for container init-container"),
        "pod level limit insufficient to cover init container limit and DRA resources: {text:?}"
    );
    assert_msgs(
        "ratcheted on resize when existing pod has init container limit + DRA exceeding pod limit",
        &validate_pod_resize(&make("200m", "150m", "200m"), &make("200m", "100m", "200m")),
        &[],
    );
}

/// `usePodLevelResourcesForQOS`: only a pod-level `cpu` or `memory` decides
/// the QoS class.
#[test]
fn pod_level_resources_decide_qos_only_with_cpu_or_memory() {
    let both: List<'_> = &[("cpu", "1"), ("memory", "1Gi")];
    let mut p = pod(reqs(both, both));
    let huge: List<'_> = &[("hugepages-2Mi", "2Mi")];
    for (case, pod_level, want) in [
        ("none", None, "Guaranteed"),
        ("empty", Some(reqs(&[], &[])), "Guaranteed"),
        ("huge pages only", Some(reqs(huge, huge)), "Guaranteed"),
        ("cpu only", Some(reqs(&both[..1], &both[..1])), "Burstable"),
        ("cpu and memory", Some(reqs(both, both)), "Guaranteed"),
    ] {
        p.spec.resources = pod_level.map(Box::new);
        assert_eq!(compute_pod_qos(&p.spec), want, "{case}");
    }
}

/// `TestValidatePodEphemeralContainersUpdate`, the cases about statuses.
#[test]
fn ephemeral_container_may_not_reuse_a_name_with_a_status() {
    let debug = |name: &str| EphemeralContainer {
        ephemeral_container_common: EphemeralContainerCommon {
            name: name.to_owned(),
            image: "busybox".to_owned(),
            image_pull_policy: "IfNotPresent".to_owned(),
            termination_message_policy: "File".to_owned(),
            ..EphemeralContainerCommon::default()
        },
        target_container_name: String::new(),
    };
    let status = |name: &str| ContainerStatus {
        name: name.to_owned(),
        ..ContainerStatus::default()
    };
    let mut old = fixtures::pod();
    let mut new = old.clone();
    new.spec.ephemeral_containers = vec![debug("removed")];
    old.status.container_statuses = vec![status("removed")];
    assert_msgs(
        "Add an Ephemeral Container with the name of a removed container that still has a status",
        &validate_pod_ephemeral_containers_update(&new, &old),
        &[
            "spec.ephemeralContainers[0].name: Forbidden: a status for container \"removed\" is still present; the name may not be reused until the previous container's status is removed",
        ],
    );
    // Taken by a container of the pod: only the duplicate is reported.
    old.status.container_statuses = vec![status("web")];
    new.spec.ephemeral_containers = vec![debug("web")];
    let errs = validate_pod_ephemeral_containers_update(&new, &old);
    assert_msgs(
        "Name Collision with Container.Containers",
        &errs,
        &["spec.ephemeralContainers[0].name: Duplicate value: \"web\""],
    );
    old.spec.ephemeral_containers = vec![debug("debugger")];
    old.status.ephemeral_container_statuses = vec![status("debugger")];
    new.spec.ephemeral_containers = vec![debug("debugger")];
    assert_msgs(
        "Existing Ephemeral Container with a status",
        &validate_pod_ephemeral_containers_update(&new, &old),
        &[],
    );
}
