//! F-173: a partial metrics view (pods on a node whose kubelet is not
//! scraped — an unapproved serving CSR, an unreachable node) must never make
//! the replica calculator scale the wrong way. Upstream's rules, pinned here:
//! a pod with no sample counts as using `max(target, 100%)` of its request on
//! a scale-down and nothing on a scale-up, and a proposal whose direction
//! flips once the missing pods are filled in keeps the current replicas.

use core::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rk_api_autoscaling::autoscaling_v2::CrossVersionObjectReference;
use rk_api_core::{Container, Pod, PodCondition};
use rk_api_meta::Time;
use rk_api_meta::wellknown::{Format, Quantity};
use rk_meta_soa::LabelSelector as Selector;

use super::metrics::{MetricsClient, Nanos, PodMetric, PodMetricsInfo};
use super::replica_calculator::{ReplicaCalculator, Tolerances};
use crate::resource::Kube;

const NOW: Nanos = 1_700_000_000 * 1_000_000_000;
const TOL: Tolerances = Tolerances {
    scale_down: 0.1,
    scale_up: 0.1,
};

/// Samples only for the pods on scraped nodes.
struct Partial(PodMetricsInfo);

impl MetricsClient for Partial {
    async fn get_resource_metric(
        &self,
        _resource: &str,
        _namespace: &str,
        _selector: &Selector,
        _container: &str,
    ) -> Result<PodMetricsInfo, String> {
        Ok(self.0.clone())
    }

    async fn get_raw_metric(
        &self,
        _metric_name: &str,
        _namespace: &str,
        _selector: &Selector,
        _metric_selector: &Selector,
    ) -> Result<PodMetricsInfo, String> {
        Ok(self.0.clone())
    }

    async fn get_object_metric(
        &self,
        _metric_name: &str,
        _namespace: &str,
        _object: &CrossVersionObjectReference,
        _metric_selector: &Selector,
    ) -> Result<i64, String> {
        Err("unused".to_owned())
    }

    async fn get_external_metric(
        &self,
        _metric_name: &str,
        _namespace: &str,
        _selector: &Selector,
    ) -> Result<Vec<i64>, String> {
        Err("unused".to_owned())
    }
}

/// A Running, long-Ready pod requesting 1000m CPU.
fn pod(i: usize) -> Arc<Kube<Pod>> {
    let mut pod = Pod::default();
    pod.metadata.name = format!("p{i}");
    "ns".clone_into(&mut pod.metadata.namespace);
    "Running".clone_into(&mut pod.status.phase);
    let start = Time::from_unix_seconds(0);
    pod.status.conditions.push(PodCondition {
        type_: "Ready".to_owned(),
        status: "True".to_owned(),
        last_transition_time: start,
        ..PodCondition::default()
    });
    pod.status.start_time = Some(start);
    let mut c = Container::default();
    "c".clone_into(&mut c.name);
    c.resources.requests = Some(
        [(
            "cpu".to_owned(),
            Quantity::new_milli(1000, Format::DecimalSI),
        )]
        .into_iter()
        .collect(),
    );
    pod.spec.containers = Some(vec![c]);
    Arc::new(Kube::new(pod))
}

/// `pods` pods; `scraped[i]` is the sample of `p{i}` (the rest are missing).
fn calc(pods: usize, scraped: &[i64]) -> ReplicaCalculator<Partial> {
    let samples = scraped
        .iter()
        .enumerate()
        .map(|(i, &value)| {
            let metric = PodMetric {
                timestamp: NOW,
                window: Duration::from_secs(60),
                value,
            };
            (format!("p{i}"), metric)
        })
        .collect();
    let all: Vec<_> = (0..pods).map(pod).collect();
    ReplicaCalculator {
        metrics: Partial(samples),
        pods: Arc::new(move |_: &str, _: &Selector| all.clone()),
        cpu_initialization_period: Duration::from_secs(120),
        delay_of_initial_readiness_status: Duration::from_secs(10),
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime")
        .block_on(f)
}

/// CPU utilization replicas for `pods` current replicas at `target` %.
fn cpu_replicas(pods: usize, scraped: &[i64], target: i32) -> Result<i32, String> {
    let current = i32::try_from(pods).expect("small");
    block_on(calc(pods, scraped).get_resource_replicas(
        current,
        target,
        "cpu",
        TOL,
        "ns",
        &Selector::everything(),
        "",
        NOW,
    ))
    .map(|(replicas, _, _)| replicas)
}

#[test]
fn an_idle_partial_view_does_not_scale_down_past_the_unseen_pods() {
    // 2 of 4 pods seen at 10% (target 40%: ratio 0.25, which alone would
    // propose 1). Filled in at 100% the ratio is 1.375 — the direction
    // flips, so the replicas stay.
    assert_eq!(cpu_replicas(4, &[100, 100], 40), Ok(4));
    // Above-100% target: the unseen pods count at the target itself
    // (2000m) and the scale-down is only to 3, never to 1.
    assert_eq!(cpu_replicas(4, &[100, 100], 200), Ok(3));
}

#[test]
fn a_busy_partial_view_never_proposes_a_scale_down() {
    // 2 of 6 pods seen at 120% (target 50%: ratio 2.4). Ignoring the unseen
    // pods would propose ceil(2.4 * 2) = 5 < 6, a scale-DOWN of a hot
    // workload. Counted at 0% the ratio is 0.8: flipped, so 6 stays.
    assert_eq!(cpu_replicas(6, &[1200, 1200], 50), Ok(6));
    // Hot enough that the unseen pods at 0% still leave ratio 1.8: scale up.
    assert_eq!(cpu_replicas(4, &[1800, 1800], 50), Ok(8));
}

#[test]
fn a_view_without_any_targeted_pod_is_an_error_not_a_proposal() {
    // Every pod on unscraped nodes: no proposal (the controller keeps the
    // replicas and reports ScalingActive=False), as upstream.
    let err = cpu_replicas(3, &[], 50).expect_err("no samples");
    assert!(err.contains("did not receive metrics"), "{err}");
}

#[test]
fn a_partial_pods_metric_view_fills_the_unseen_pods_at_the_target() {
    // Per-pod custom metric, target 100m: 2 of 4 seen at 20m (ratio 0.2,
    // alone 1 replica). Filled at the target the average is 60m: 3.
    let replicas = block_on(calc(4, &[20, 20]).get_metric_replicas(
        4,
        100,
        "qps",
        TOL,
        "ns",
        &Selector::everything(),
        &Selector::everything(),
        NOW,
    ))
    .map(|(replicas, _)| replicas);
    assert_eq!(replicas, Ok(3));
}
