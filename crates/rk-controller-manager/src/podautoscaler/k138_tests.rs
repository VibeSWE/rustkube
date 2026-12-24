//! The v1.38 replica calculator changes, from upstream's
//! `replica_calculator_test.go`, `metrics/utilization_test.go` and
//! `horizontal_test.go` (rows named in each test).

use rk_api_core::{ExtraNodeAllocatableResource, ResourceRequirements};

use super::super::metrics::{get_metric_usage_ratio, get_resource_utilization_ratio};
use super::super::replica_calculator::calculate_requests;
use super::*;

const TOLERANCES: Tolerances = Tolerances {
    scale_down: 0.1,
    scale_up: 0.1,
};

fn samples(values: &[i64]) -> PodMetricsInfo {
    values
        .iter()
        .enumerate()
        .map(|(i, &value)| {
            let metric = PodMetric {
                timestamp: NOW,
                window: Duration::from_secs(60),
                value,
            };
            (format!("test-pod-{i}"), metric)
        })
        .collect()
}

fn requests(values: &[i64]) -> BTreeMap<String, i64> {
    values
        .iter()
        .enumerate()
        .map(|(i, &v)| (format!("test-pod-{i}"), v))
        .collect()
}

/// `TestGetResourceUtilizationRatio`: totals past `i64` stay exact and the
/// percentage is clamped to `i32`.
#[test]
fn k138_resource_utilization_ratio_is_exact_past_i64() {
    const HALF: i64 = i64::MAX / 2 + 1;
    let top = f64::from(i32::MAX) / 50.0;
    for (name, metrics, reqs, want) in [
        (
            "metrics and requests totals exceed int64",
            vec![HALF, HALF],
            vec![HALF, HALF],
            (2.0, 100, HALF),
        ),
        (
            "metrics total times 100 exceeds int64",
            vec![1 << 62],
            vec![1 << 62],
            (2.0, 100, 1 << 62),
        ),
        (
            "utilization percentage exceeds int32",
            vec![1 << 40],
            vec![1],
            (top, i32::MAX, 1 << 40),
        ),
        (
            "metrics total exceeds int64 and percentage exceeds int32",
            vec![HALF, HALF],
            vec![1, 1],
            (top, i32::MAX, HALF),
        ),
    ] {
        let got = get_resource_utilization_ratio(&samples(&metrics), &requests(&reqs), 50);
        assert_eq!(got, Ok(want), "{name}");
    }
}

/// `TestMetricUsageRatio`.
#[test]
fn k138_metric_usage_ratio_is_exact_past_i64() {
    const HALF: i64 = i64::MAX / 2 + 1;
    let got = get_metric_usage_ratio(&samples(&[HALF, HALF]), HALF);
    assert_eq!(got, (1.0, HALF), "metrics total exceeds int64");
    let third = i64::MAX / 3;
    let (ratio, usage) = get_metric_usage_ratio(&samples(&[i64::MAX, i64::MAX, 0]), third);
    assert_eq!(usage, third * 2, "mixed values");
    assert!((ratio - 2.0).abs() < 0.01, "{ratio}");
}

/// The "succeeded pods ignored" rows of `TestReplicaCalc`: a finished pod is
/// neither a missing nor an unready one.
#[test]
fn k138_succeeded_pods_are_ignored() {
    let phases = |running: usize| {
        let mut phases = vec!["Running"; running];
        phases.extend(["Succeeded", "Succeeded"]);
        Some(phases)
    };
    let ready = |running: usize| {
        let mut ready = vec![true; running];
        ready.extend([false, false]);
        Some(ready)
    };
    let up = Scenario {
        reported_pod_phase: phases(2),
        reported_pod_readiness: ready(2),
        ..cpu(1, 10, 2, 30, &[500, 700], &[1000; 4])
    };
    let down = Scenario {
        reported_pod_phase: phases(5),
        reported_pod_readiness: ready(5),
        recommendations: Some(Vec::new()),
        ..cpu(1, 10, 5, 50, &[100, 300, 500, 250, 250], &[1000; 7])
    };
    let container = |mut s: Scenario| {
        s.metrics_target = vec![container_cpu_metric("container2", s.cpu_target)];
        s.cpu_target = 0;
        s
    };
    for (name, fixture, want) in [
        ("scale up: succeeded pods ignored", up.clone(), 4),
        (
            "scale up: container metric with succeeded pods ignored",
            container(up),
            4,
        ),
        ("scale down: succeeded pods ignored", down.clone(), 3),
        (
            "scale down: container metric with succeeded pods ignored",
            container(down),
            3,
        ),
    ] {
        let out = fixture.run();
        assert_eq!(out.result, Ok(()), "{name}");
        assert_eq!(out.scale_updates, vec![want], "{name}");
    }
}

/// `TestReplicaLimits` "upscale with overflowing replica calculation clamped
/// to max replicas".
#[test]
fn k138_overflowing_replica_count_is_clamped_to_max_replicas() {
    let out = cpu(1, 10, 3, 1, &[15_000_000_000; 3], &[1000; 3]).run();
    // The default scale-up rules allow doubling, at least 4 pods.
    assert_eq!(out.scale_updates, vec![6]);
    let out = cpu(1, 10, 6, 1, &[15_000_000_000; 6], &[1000; 6]).run();
    assert_eq!(out.scale_updates, vec![10]);
    assert!(out.has_condition("ScalingLimited", "True", "TooManyReplicas"));
}

fn average_target(average_milli: i64) -> MetricTarget {
    MetricTarget {
        type_: "AverageValue".to_owned(),
        average_value: Some(Quantity::new_milli(average_milli, Format::DecimalSI)),
        ..MetricTarget::default()
    }
}

/// The per-pod rows of `TestReplicaCalcObjectPerPodMetric` and
/// `TestReplicaCalcExternalPerPodMetric`: `(replicas, reported usage)`.
#[test]
fn k138_per_pod_metrics_with_zero_or_huge_values() {
    const PAST_I32: u64 = 1 << 31;
    let object = CrossVersionObjectReference {
        kind: "Deployment".to_owned(),
        name: "some-deployment".to_owned(),
        ..CrossVersionObjectReference::default()
    };
    for (name, status_replicas, total, target, want) in [
        (
            "statusReplicas zero does not overflow usage",
            0,
            20_000,
            5000,
            (4, 0),
        ),
        (
            "statusReplicas zero and metric zero does not underflow",
            0,
            0,
            5000,
            (0, 0),
        ),
        (
            "usage overflow with huge target leaves replicas unchanged",
            1,
            i64::MAX.unsigned_abs(),
            i64::MAX,
            (1, i64::MAX),
        ),
        (
            "scale up: replica count overflow saturates to MaxInt32",
            3,
            PAST_I32,
            1,
            (i32::MAX, 715_827_883),
        ),
    ] {
        let calc = ReplicaCalculator {
            metrics: FakeMetrics {
                levels: vec![total],
                ..FakeMetrics::default()
            },
            pods: Arc::new(|_: &str, _: &Selector| Vec::new()),
            cpu_initialization_period: Duration::ZERO,
            delay_of_initial_readiness_status: Duration::ZERO,
        };
        let got = block_on(calc.get_object_per_pod_metric_replicas(
            status_replicas,
            target,
            "qps",
            TOLERANCES,
            "test-namespace",
            &object,
            &Selector::everything(),
        ));
        assert_eq!(got, Ok(want), "object: {name}");
        let got = block_on(calc.get_external_per_pod_metric_replicas(
            status_replicas,
            target,
            "qps",
            TOLERANCES,
            "test-namespace",
            None,
        ));
        assert_eq!(got, Ok(want), "external: {name}");
    }
}

/// `computeStatusForObjectMetric`: an averageValue target names the metric
/// after the described object, like a value target.
#[test]
fn k138_object_average_metric_name_in_the_rescale_reason() {
    let mut metric = object_metric("qps", 0);
    metric.object.as_mut().unwrap().target = average_target(1000);
    let out = Scenario {
        min_replicas: 1,
        max_replicas: 10,
        spec_replicas: 2,
        status_replicas: 2,
        metrics_target: vec![metric],
        reported_levels: vec![4000],
        ..Scenario::default()
    }
    .run();
    assert_eq!(out.scale_updates, vec![4]);
    assert_eq!(
        out.events.last().unwrap().message,
        "New size: 4; reason: Deployment metric qps above target"
    );
}

type Milli<'a> = Option<&'a str>;

fn cpu_list(cpu: Milli<'_>) -> Option<BTreeMap<String, Quantity>> {
    cpu.map(|q| BTreeMap::from([("cpu".to_owned(), Quantity::parse(q).unwrap())]))
}

fn container(name: &str, request: Milli<'_>) -> Container {
    Container {
        name: name.to_owned(),
        resources: ResourceRequirements {
            requests: cpu_list(request),
            ..ResourceRequirements::default()
        },
        ..Container::default()
    }
}

fn extra(name: &str, request: Milli<'_>, limit: &str) -> ExtraNodeAllocatableResource {
    ExtraNodeAllocatableResource {
        container_name: name.to_owned(),
        requests: cpu_list(request),
        limits: cpu_list(Some(limit)),
    }
}

fn pod(containers: Vec<Container>, extra: Vec<ExtraNodeAllocatableResource>) -> Pod {
    let mut pod = Pod::default();
    "test-pod".clone_into(&mut pod.metadata.name);
    pod.spec.containers = Some(containers);
    pod.status.extra_node_allocatable_resources = extra;
    pod
}

fn request_of(pod: Pod, container: &str) -> Result<i64, String> {
    calculate_requests(&[Arc::new(Kube::new(pod))], container, "cpu").map(|r| r["test-pod"])
}

fn missing(container: &str) -> Result<i64, String> {
    Err(format!(
        "missing request for cpu in container {container} of Pod test-pod"
    ))
}

/// The pod-level rows of `TestCalculateRequests`.
#[test]
fn k138_calculate_requests_pod_level() {
    let overhead = |mut p: Pod| {
        p.spec.overhead = cpu_list(Some("200m"));
        p
    };
    let pod_level = |mut p: Pod, resource: &str, quantity: &str| {
        p.spec.resources = Some(Box::new(ResourceRequirements {
            requests: Some(BTreeMap::from([(
                resource.to_owned(),
                Quantity::parse(quantity).unwrap(),
            )])),
            ..ResourceRequirements::default()
        }));
        p
    };
    let bare = || pod(vec![container("container1", None)], Vec::new());
    let small = || pod(vec![container("container1", Some("100m"))], Vec::new());

    assert_eq!(
        request_of(pod_level(overhead(bare()), "cpu", "800m"), ""),
        Ok(800),
        "Pod-level resources exclude overhead when calculating requests"
    );
    assert_eq!(
        request_of(overhead(small()), ""),
        Ok(100),
        "Container requests exclude overhead when calculating requests"
    );
    let mut two = bare();
    let more = container("container2", Some("50m"));
    two.spec.containers.as_mut().unwrap().push(more);
    assert_eq!(
        request_of(pod_level(two, "memory", "1Gi"), ""),
        missing("container1"),
        "Pod-level request set only for another resource: fail if a container is missing the request"
    );
    let mut with_init = small();
    let init = container("init-container1", Some("500m"));
    with_init.spec.init_containers.push(init);
    assert_eq!(
        request_of(pod_level(with_init, "memory", "1Gi"), ""),
        Ok(100),
        "Pod-level request set only for another resource: sum container requests, ignoring non-restartable init containers"
    );
    let dra = vec![
        extra("", Some("400m"), "400m"),
        extra("container1", None, "400m"),
    ];
    let mut covered = small();
    covered.status.extra_node_allocatable_resources = dra;
    assert_eq!(
        request_of(pod_level(covered, "cpu", "800m"), ""),
        Ok(800),
        "Pod-level resources cover DRA without double-counting"
    );
}

/// The `DRANodeAllocatableResources` rows of `TestCalculateRequests`.
#[test]
fn k138_calculate_requests_extra_node_allocatable() {
    let c = container;
    let two = || vec![c("container1", Some("100m")), c("container2", Some("50m"))];
    for (name, containers, extras, target, want) in [
        (
            "DRA node allocatable resources added to container spec requests",
            two(),
            vec![
                extra("", Some("400m"), "400m"),
                extra("container1", Some("25m"), "375m"),
                extra("container2", Some("25m"), "375m"),
            ],
            "",
            Ok(550),
        ),
        (
            "DRA-only pod with no pod.spec CPU request succeeds",
            vec![c("container1", None)],
            vec![
                extra("", Some("400m"), "400m"),
                extra("container1", None, "400m"),
            ],
            "",
            Ok(400),
        ),
        (
            "Multi-container pod fails if one container lacks both spec and DRA request",
            vec![c("container1", None), c("container2", None)],
            vec![
                extra("", Some("400m"), "400m"),
                extra("container1", None, "400m"),
            ],
            "",
            missing("container2"),
        ),
        (
            "Container includes DRA allocation for target container",
            two(),
            vec![
                extra("", Some("300m"), "300m"),
                extra("container1", None, "300m"),
            ],
            "container1",
            Ok(400),
        ),
        (
            "DRA-only target container with no spec request",
            vec![c("container1", None)],
            vec![
                extra("", Some("300m"), "300m"),
                extra("container1", None, "300m"),
            ],
            "container1",
            Ok(300),
        ),
        (
            "shared DRA claim counts in full for the target container",
            two(),
            vec![
                extra("", Some("600m"), "600m"),
                extra("container1", None, "600m"),
                extra("container2", None, "600m"),
            ],
            "container1",
            Ok(700),
        ),
        (
            "shared DRA claim counted once for pod",
            vec![c("container1", Some("100m")), c("container2", None)],
            vec![
                extra("", Some("600m"), "600m"),
                extra("container1", None, "600m"),
                extra("container2", None, "600m"),
            ],
            "",
            Ok(700),
        ),
    ] {
        assert_eq!(request_of(pod(containers, extras), target), want, "{name}");
    }

    for (name, total, sidecar, want) in [
        (
            "DRA claim used only by plain init container is excluded while sidecar init container claim is included",
            "2300m",
            extra("sidecar1", None, "300m"),
            Ok(600),
        ),
        (
            "per-container overhead of a sidecar claim counts once when a claim used only by a plain init container is excluded",
            "2350m",
            extra("sidecar1", Some("50m"), "350m"),
            Ok(650),
        ),
    ] {
        let extras = vec![
            extra("", Some(total), total),
            extra("init1", None, "2000m"),
            sidecar,
        ];
        let mut p = pod(vec![c("container1", Some("100m"))], extras);
        p.spec.init_containers = vec![
            c("init1", Some("500m")),
            Container {
                restart_policy: Some("Always".to_owned()),
                ..c("sidecar1", Some("200m"))
            },
        ];
        assert_eq!(request_of(p, ""), want, "{name}");
    }
}
