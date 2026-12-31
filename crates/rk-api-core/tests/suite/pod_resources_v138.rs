//! Pod resource sums and defaults that Kubernetes v1.38 changed, by upstream
//! case name (`component-helpers/resource/helpers_test.go`,
//! `pkg/apis/core/v1/defaults_test.go`, `pkg/api/pod/util_test.go`).

use crate::fixtures;

use rk_api_core::core_v1::{
    Container, ContainerStateRunning, ContainerStateTerminated, ContainerStateWaiting,
    ContainerStatus, EphemeralContainer, ExtraNodeAllocatableResource, HTTPGetAction, Lifecycle,
    LifecycleHandler, Pod, PodCondition, PodTemplateSpec, Probe, ProbeHandler,
    ResourceRequirements,
};
use rk_api_core::defaults::{
    apply_defaults_pod, apply_defaults_pod_template_spec, default_pod_level_resources,
};
use rk_api_core::resource::{PodResourcesOptions, ResourceList, pod_limits, pod_requests};

type List<'a> = &'a [(&'a str, &'a str)];

const USE_STATUS: PodResourcesOptions = PodResourcesOptions {
    use_status_resources: true,
    exclude_overhead: false,
    skip_pod_level_resources: false,
    use_extra_node_allocatable_resources: false,
};
const USE_EXTRA: PodResourcesOptions = PodResourcesOptions {
    use_status_resources: false,
    use_extra_node_allocatable_resources: true,
    ..USE_STATUS
};
const USE_BOTH: PodResourcesOptions = PodResourcesOptions {
    use_status_resources: true,
    ..USE_EXTRA
};

fn list(l: List<'_>) -> ResourceList {
    fixtures::resources(l)
}

fn opt(l: List<'_>) -> Option<ResourceList> {
    (!l.is_empty()).then(|| list(l))
}

fn reqs(requests: List<'_>, limits: List<'_>) -> ResourceRequirements {
    ResourceRequirements {
        requests: opt(requests),
        limits: opt(limits),
        ..ResourceRequirements::default()
    }
}

fn ctr(name: &str, requests: List<'_>, limits: List<'_>) -> Container {
    Container {
        name: name.to_owned(),
        resources: reqs(requests, limits),
        ..Container::default()
    }
}

fn sidecar(name: &str, requests: List<'_>, limits: List<'_>) -> Container {
    Container {
        restart_policy: Some("Always".to_owned()),
        ..ctr(name, requests, limits)
    }
}

fn pod(containers: Vec<Container>) -> Pod {
    let mut p = Pod::default();
    p.spec.containers = Some(containers);
    p
}

#[track_caller]
fn assert_sums(case: &str, p: &Pod, opts: PodResourcesOptions, requests: List<'_>, lims: List<'_>) {
    assert_eq!(
        pod_requests(p, opts),
        Ok(list(requests)),
        "{case}: requests"
    );
    assert_eq!(pod_limits(p, opts), Ok(list(lims)), "{case}: limits");
}

/// `TestPodResourceLimits`: a `cpu` or `memory` limit counts only when every
/// container sets it; other limits add up as before.
#[test]
fn partially_set_cpu_and_memory_limits_are_omitted() {
    let limit = |l: List<'_>| ctr("c", &[], l);
    let both: List<'_> = &[("cpu", "1"), ("memory", "1Gi")];
    let limits = |p: &Pod| pod_limits(p, PodResourcesOptions::default()).unwrap();

    let p = pod(vec![limit(both), limit(&[])]);
    assert_eq!(limits(&p), list(&[]), "omitted in one container");
    let p = pod(vec![limit(both), limit(&[("cpu", "0"), ("memory", "0")])]);
    assert_eq!(limits(&p), list(&[]), "zero in one container");
    let mut p = pod(vec![limit(both)]);
    p.spec.init_containers = vec![limit(&[])];
    assert_eq!(limits(&p), list(&[]), "omitted in one init container");
    p.spec.init_containers = vec![sidecar("s", &[], &[])];
    assert_eq!(
        limits(&p),
        list(&[]),
        "omitted in a restartable init container"
    );

    for name in ["ephemeral-storage", "hugepages-2Mi", "example.com/gpu"] {
        let p = pod(vec![limit(&[(name, "4Mi")]), limit(&[])]);
        assert_eq!(limits(&p), list(&[(name, "4Mi")]), "{name}");
    }

    let mut p = pod(vec![limit(&[("cpu", "1")]), limit(&[])]);
    p.spec.resources = Some(Box::new(reqs(&[], &[("cpu", "4")])));
    assert_eq!(
        limits(&p),
        list(&[("cpu", "4")]),
        "aggregate contains pod-level cpu limit when limit is omitted in one container"
    );

    let mut p = pod(vec![limit(both), limit(&[("memory", "1Gi")])]);
    p.spec.overhead = Some(list(&[("cpu", "100m"), ("memory", "64Mi")]));
    assert_eq!(
        limits(&p),
        list(&[("memory", "2112Mi")]),
        "aggregate does not contain cpu limit or its overhead when limit is omitted in one container"
    );
}

/// `TestPodResourcesWithPIDLimit`: `pids` and `swap` never surface in a sum.
#[test]
fn limit_only_resources_are_not_counted() {
    for name in ["pids", "swap"] {
        let c = ctr("c1", &[("cpu", "100m")], &[("cpu", "100m"), (name, "1Gi")]);
        let mut p = pod(vec![c]);
        p.spec.resources = Some(Box::new(reqs(&[], &[(name, "2048")])));
        assert_sums(
            "only pod-level limits",
            &p,
            PodResourcesOptions::default(),
            &[("cpu", "100m")],
            &[("cpu", "100m")],
        );
        p.spec.resources = Some(Box::new(reqs(&[], &[("cpu", "200m"), (name, "2048")])));
        assert_sums(
            "alongside pod-level cpu limits",
            &p,
            PodResourcesOptions::default(),
            &[("cpu", "100m")],
            &[("cpu", "200m")],
        );
    }
}

/// `TestPodLevelResourceRequests` / `TestPodLevelResourceLimits`: the
/// pod-level status lists include `spec.overhead`, which counts once.
#[test]
fn overhead_in_the_pod_level_status_counts_once() {
    let status = |p: &mut Pod, requests: List<'_>, limits: List<'_>, allocated: List<'_>| {
        p.status.resources = Some(Box::new(reqs(requests, limits)));
        p.status.allocated_resources = opt(allocated);
    };
    let mut p = pod(vec![ctr("c1", &[], &[])]);
    p.spec.overhead = Some(list(&[("cpu", "100m"), ("memory", "10Mi")]));
    let spec: List<'_> = &[("cpu", "1"), ("memory", "100Mi")];
    let with_overhead: List<'_> = &[("cpu", "1100m"), ("memory", "110Mi")];
    p.spec.resources = Some(Box::new(reqs(spec, spec)));
    status(&mut p, with_overhead, with_overhead, with_overhead);
    assert_sums(
        "status resources include overhead for all pod-level resources",
        &p,
        USE_STATUS,
        with_overhead,
        with_overhead,
    );
    status(&mut p, spec, spec, &[("cpu", "1050m"), ("memory", "105Mi")]);
    assert_sums(
        "allocated resources include stale overhead during resize",
        &p,
        USE_STATUS,
        with_overhead,
        with_overhead,
    );

    let big: List<'_> = &[("cpu", "10"), ("memory", "1000Mi")];
    let actual: List<'_> = &[("cpu", "2100m"), ("memory", "250Mi")];
    p.spec.resources = Some(Box::new(reqs(big, big)));
    status(&mut p, actual, actual, actual);
    p.status.conditions = vec![PodCondition {
        type_: "PodResizePending".to_owned(),
        status: "True".to_owned(),
        reason: "Infeasible".to_owned(),
        ..PodCondition::default()
    }];
    assert_sums("infeasible resize", &p, USE_STATUS, actual, actual);

    let mut p = pod(vec![ctr("c1", spec, spec)]);
    p.spec.overhead = Some(list(&[("cpu", "100m"), ("memory", "10Mi")]));
    status(&mut p, with_overhead, with_overhead, with_overhead);
    assert_sums(
        "status with overhead when pod-level spec is unset",
        &p,
        USE_STATUS,
        with_overhead,
        with_overhead,
    );
    assert_sums(
        "status with overhead excluded",
        &p,
        PodResourcesOptions {
            exclude_overhead: true,
            ..USE_STATUS
        },
        spec,
        spec,
    );
}

fn extra(name: &str, requests: List<'_>, limits: List<'_>) -> ExtraNodeAllocatableResource {
    ExtraNodeAllocatableResource {
        container_name: name.to_owned(),
        requests: opt(requests),
        limits: opt(limits),
    }
}

/// `TestPodResourcesRunningRemovedContainers`.
#[test]
fn running_removed_containers_are_counted() {
    let (r, l): (List<'_>, List<'_>) = (
        &[("cpu", "1"), ("memory", "1Gi")],
        &[("cpu", "2"), ("memory", "2Gi")],
    );
    let new_pod = |set_state: fn(&mut ContainerStatus)| {
        let mut p = pod(vec![ctr("c", r, l)]);
        let mut kept = ContainerStatus {
            name: "c".to_owned(),
            ..ContainerStatus::default()
        };
        kept.state.running = Some(Box::default());
        let mut removed = ContainerStatus {
            name: "removed".to_owned(),
            resources: Some(Box::new(reqs(
                &[("cpu", "500m"), ("memory", "512Mi")],
                &[("cpu", "1"), ("memory", "1Gi")],
            ))),
            ..ContainerStatus::default()
        };
        set_state(&mut removed);
        p.status.container_statuses = vec![kept, removed];
        p
    };
    let running = new_pod(|s| s.state.running = Some(Box::new(ContainerStateRunning::default())));
    let terminated =
        new_pod(|s| s.state.terminated = Some(Box::new(ContainerStateTerminated::default())));
    let waiting = new_pod(|s| s.state.waiting = Some(Box::new(ContainerStateWaiting::default())));
    let counted: (List<'_>, List<'_>) = (
        &[("cpu", "1500m"), ("memory", "1536Mi")],
        &[("cpu", "3"), ("memory", "3Gi")],
    );
    assert_sums("running", &running, USE_STATUS, counted.0, counted.1);
    assert_sums("terminated", &terminated, USE_STATUS, r, l);
    assert_sums("waiting", &waiting, USE_STATUS, r, l);
    assert_sums(
        "without UseStatusResources",
        &running,
        PodResourcesOptions::default(),
        r,
        l,
    );

    let mem: List<'_> = &[("memory", "512Mi")];
    let with_dra = |mut p: Pod| {
        p.status.extra_node_allocatable_resources =
            vec![extra("", mem, mem), extra("removed", mem, mem)];
        p
    };
    let mut overhead = with_dra(running.clone());
    overhead.status.container_statuses[1].resources = Some(Box::new(reqs(
        &[("cpu", "500m"), ("memory", "64Mi")],
        &[("cpu", "1"), ("memory", "1Gi")],
    )));
    assert_sums(
        "per-container DRA overhead of a running removed container",
        &overhead,
        USE_BOTH,
        counted.0,
        counted.1,
    );
    assert_sums(
        "per-container DRA overhead of a terminated removed container stays in the pod entry",
        &with_dra(terminated),
        USE_BOTH,
        &[("cpu", "1"), ("memory", "1536Mi")],
        &[("cpu", "2"), ("memory", "2560Mi")],
    );

    let (pr, pl): (List<'_>, List<'_>) = (
        &[("cpu", "2"), ("memory", "2Gi")],
        &[("cpu", "4"), ("memory", "4Gi")],
    );
    let mut p = running.clone();
    p.spec.resources = Some(Box::new(reqs(pr, pl)));
    assert_sums("pod-level resources override", &p, USE_STATUS, pr, pl);

    let mut p = running;
    p.status.allocated_resources = opt(r);
    let actual: List<'_> = &[("cpu", "1200m"), ("memory", "1Gi")];
    p.status.resources = Some(Box::new(reqs(actual, l)));
    assert_sums(
        "pod-level status resources are used as reported",
        &p,
        USE_STATUS,
        actual,
        l,
    );
}

/// `TestPodRequestsAndLimitsWithDRA`: the ephemeral-storage and cpu cases.
#[test]
fn extra_node_allocatable_resources_raise_but_never_create_a_limit() {
    let storage: List<'_> = &[("ephemeral-storage", "500Mi")];
    let with_entry = |containers| {
        let mut p = pod(containers);
        p.status.extra_node_allocatable_resources =
            vec![extra("", storage, storage), extra("c1", &[], storage)];
        p
    };
    assert_sums(
        "Ephemeral-storage mapping without a container ephemeral-storage limit does not create a pod limit",
        &with_entry(vec![ctr("c1", &[("ephemeral-storage", "100Mi")], &[])]),
        USE_EXTRA,
        &[("ephemeral-storage", "600Mi")],
        &[],
    );
    assert_sums(
        "Ephemeral-storage mapping on a container without a limit adds to the limit of another container",
        &with_entry(vec![
            ctr("c2", &[], &[("ephemeral-storage", "1Gi")]),
            ctr("c1", &[], &[]),
        ]),
        USE_EXTRA,
        storage,
        &[("ephemeral-storage", "1524Mi")],
    );
    let mut p = pod(vec![ctr("c1", &[("cpu", "1")], &[])]);
    let cpu: List<'_> = &[("cpu", "2")];
    p.status.extra_node_allocatable_resources = vec![extra("", cpu, cpu)];
    assert_sums("undeclared cpu limit", &p, USE_EXTRA, &[("cpu", "3")], &[]);
    assert_sums(
        "UseExtraNodeAllocatableResources flag disabled",
        &p,
        PodResourcesOptions::default(),
        &[("cpu", "1")],
        &[],
    );
}

/// `TestSetDefaultsPodLimitOnlyResources`.
#[test]
fn limit_only_resources_do_not_default_requests() {
    let mut p = pod(vec![ctr("app", &[], &[("swap", "1Gi")])]);
    p.spec.init_containers = vec![ctr("init-c", &[], &[("pids", "512")])];
    p.spec.resources = Some(Box::new(reqs(&[], &[("swap", "2Gi")])));
    apply_defaults_pod(&mut p);
    default_pod_level_resources(&mut p);
    let c = &p.spec.containers.as_ref().unwrap()[0];
    assert_eq!(c.resources.requests, None);
    assert_eq!(p.spec.init_containers[0].resources.requests, None);
    assert_eq!(p.spec.resources.as_ref().unwrap().requests, None);

    let mut p = pod(vec![ctr(
        "app",
        &[],
        &[("cpu", "500m"), ("memory", "1Gi"), ("swap", "1Gi")],
    )]);
    apply_defaults_pod(&mut p);
    let c = &p.spec.containers.as_ref().unwrap()[0];
    assert_eq!(
        c.resources.requests,
        opt(&[("cpu", "500m"), ("memory", "1Gi")])
    );
}

/// `TestDefaultPodLevelResources` for `pids`-only pod-level resources.
#[test]
fn pod_level_defaults_need_a_supported_resource() {
    let all: List<'_> = &[
        ("cpu", "100m"),
        ("memory", "100Mi"),
        ("hugepages-2Mi", "4Mi"),
    ];
    let default = |requests: List<'_>, limits: List<'_>| {
        let mut p = pod(vec![ctr("c", all, all)]);
        p.spec.resources = Some(Box::new(reqs(requests, limits)));
        default_pod_level_resources(&mut p);
        *p.spec.resources.unwrap()
    };
    assert_eq!(
        default(&[], &[("pids", "2048")]),
        reqs(&[], &[("pids", "2048")]),
        "pids-only pod-level limits with hugepage containers are not expanded"
    );
    assert_eq!(
        default(&[], &[("cpu", "200m")]),
        reqs(
            all,
            &[
                ("cpu", "200m"),
                ("memory", "100Mi"),
                ("hugepages-2Mi", "4Mi")
            ]
        ),
        "pod-level cpu limit still defaults requests"
    );
}

/// `defaultHTTPProbeProtocol`: Pods get `protocol: HTTP1`, templates
/// stay as written.
#[test]
fn http_probe_protocol_is_defaulted_on_pods_only() {
    let action = |protocol: Option<&str>| {
        Some(Box::new(HTTPGetAction {
            protocol: protocol.map(ToOwned::to_owned),
            ..HTTPGetAction::default()
        }))
    };
    let probe = |protocol| {
        Some(Box::new(Probe {
            probe_handler: ProbeHandler {
                http_get: action(protocol),
                ..ProbeHandler::default()
            },
            ..Probe::default()
        }))
    };
    let hook = || {
        Some(Box::new(LifecycleHandler {
            http_get: action(None),
            ..LifecycleHandler::default()
        }))
    };
    let set = |c: &mut Container| {
        c.liveness_probe = probe(None);
        c.readiness_probe = probe(Some("HTTP2"));
        c.startup_probe = probe(None);
        c.lifecycle = Some(Box::new(Lifecycle {
            post_start: hook(),
            pre_stop: hook(),
            ..Lifecycle::default()
        }));
    };
    let mut c = ctr("c", &[], &[]);
    set(&mut c);
    let mut p = pod(vec![c.clone()]);
    p.spec.init_containers = vec![c];
    let mut e = EphemeralContainer::default();
    e.ephemeral_container_common.liveness_probe = probe(None);
    p.spec.ephemeral_containers = vec![e];

    let protocol = |p: &Option<Box<Probe>>| {
        let get = p.as_ref().unwrap().probe_handler.http_get.as_ref();
        get.unwrap().protocol.clone()
    };
    let hook_protocol = |h: &Option<Box<LifecycleHandler>>| {
        let get = h.as_ref().unwrap().http_get.as_ref();
        get.unwrap().protocol.clone()
    };
    let http1 = Some("HTTP1".to_owned());

    let mut template = PodTemplateSpec {
        spec: p.spec.clone(),
        ..PodTemplateSpec::default()
    };
    apply_defaults_pod_template_spec(&mut template);
    let c = &template.spec.containers.as_ref().unwrap()[0];
    assert_eq!(protocol(&c.liveness_probe), None);

    apply_defaults_pod(&mut p);
    for c in [
        &p.spec.containers.as_ref().unwrap()[0],
        &p.spec.init_containers[0],
    ] {
        assert_eq!(protocol(&c.liveness_probe), http1);
        assert_eq!(protocol(&c.readiness_probe), Some("HTTP2".to_owned()));
        assert_eq!(protocol(&c.startup_probe), http1);
        let l = c.lifecycle.as_ref().unwrap();
        assert_eq!(hook_protocol(&l.post_start), http1);
        assert_eq!(hook_protocol(&l.pre_stop), http1);
    }
    let e = &p.spec.ephemeral_containers[0].ephemeral_container_common;
    assert_eq!(protocol(&e.liveness_probe), http1);
}

#[test]
fn pod_level_defaults_include_init_container_hugepages_with_complete_cpu_and_memory() {
    let both: List<'_> = &[("cpu", "100m"), ("memory", "100Mi")];
    let pages: List<'_> = &[("hugepages-2Mi", "4Mi")];
    let mut p = pod(vec![ctr("main", &[], &[])]);
    p.spec.resources = Some(Box::new(reqs(both, both)));
    p.spec.init_containers = vec![ctr("init", pages, pages)];
    default_pod_level_resources(&mut p);
    let expected: List<'_> = &[
        ("cpu", "100m"),
        ("memory", "100Mi"),
        ("hugepages-2Mi", "4Mi"),
    ];
    assert_eq!(p.spec.resources.as_deref(), Some(&reqs(expected, expected)));
    let once = p.clone();
    default_pod_level_resources(&mut p);
    assert_eq!(p, once);
}
