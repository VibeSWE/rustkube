//! Controller halves of the WORKLOADS conformance cluster (run c31075a8),
//! driven the way the release server serves the e2e specs:
//!
//! * `[sig-apps] Job should allow to use a pod failure policy to ignore
//!   failure matching on DisruptionTarget condition`: `pods/eviction` stamps
//!   `DisruptionTarget=True` (`EvictionByEvictionAPI`) before deleting, the
//!   kubelet kills the container (`137`) and reports `Failed`; the Job's
//!   `Ignore` rule must not count any of the three evictions against
//!   `backoffLimit: 2`, and the replacements complete the Job.
//! * `[sig-apps] Job should allow to use the pod failure policy on exit code
//!   to fail the job early`: the first exit code `1` fails the Job through
//!   its `FailJob` rule long before `backoffLimit: 6`.
//! * `[sig-apps] StatefulSet … Should recreate evicted statefulset`: a
//!   replica the kubelet rejects at admission (`Failed`, reason `NodePorts`)
//!   is deleted and re-created under the same identity until it can run.

use std::time::Duration;

use rk_api_apps::StatefulSet;
use rk_api_batch::{
    PodFailurePolicy, PodFailurePolicyOnExitCodesRequirement,
    PodFailurePolicyOnPodConditionsPattern, PodFailurePolicyRule,
};
use rk_api_core::{ContainerState, ContainerStateTerminated, ContainerStatus, Pod, PodCondition};
use rk_controller_manager::ControllerName;
use rk_controller_manager::workloads::job::{
    COMPLETE, FAILED, FAILURE_TARGET, REASON_POD_FAILURE_POLICY,
};

use super::super::fake::FakeServer;
use super::super::{base_config, consistently, eventually, make_ns, start, stop};
use super::{
    SHORT, active_pods, config_with, job, job_cond, job_has, manual_clock, mark_all_ready,
    mark_ready, statefulset, terminate, tracked,
};

/// Every pod of `app`, terminating ones included.
fn all_pods(server: &FakeServer, ns: &str, app: &str) -> Vec<Pod> {
    server
        .list::<Pod>(Some(ns))
        .into_iter()
        .filter(|p| p.metadata.label("app") == Some(app))
        .collect()
}

/// `kubectl evict` as the release server serves it: the eviction
/// subresource writes `DisruptionTarget=True` and then deletes the pod (the
/// Job tracking finalizer keeps it); after the grace period the kubelet
/// SIGKILLs the container (`137`) and reports `Failed`, preserving the
/// condition it does not own.
fn evict_and_kill(server: &FakeServer, ns: &str, name: &str) {
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    pod.status.conditions.push(PodCondition {
        type_: "DisruptionTarget".to_owned(),
        status: "True".to_owned(),
        reason: "EvictionByEvictionAPI".to_owned(),
        message: "Eviction API: evicting".to_owned(),
        ..PodCondition::default()
    });
    server.update_status_now(pod);
    server.delete_now::<Pod>(ns, name);
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    assert!(
        pod.metadata.deletion_timestamp.is_some(),
        "tracked pod held"
    );
    "Failed".clone_into(&mut pod.status.phase);
    for c in &mut pod.status.conditions {
        if c.type_ == "Ready" {
            "False".clone_into(&mut c.status);
        }
    }
    pod.status.container_statuses = vec![ContainerStatus {
        name: "c".to_owned(),
        state: ContainerState {
            terminated: Some(Box::new(ContainerStateTerminated {
                exit_code: 137,
                reason: "Error".to_owned(),
                ..ContainerStateTerminated::default()
            })),
            ..ContainerState::default()
        },
        ..ContainerStatus::default()
    }];
    server.update_status_now(pod);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conf_job_ignores_evictions_matching_disruption_target() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "cw1").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("cw1", "evicted", Some(3), 3);
    j.spec.completion_mode = Some("Indexed".to_owned());
    j.spec.backoff_limit = Some(2);
    j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
        rules: Some(vec![PodFailurePolicyRule {
            action: "Ignore".to_owned(),
            on_exit_codes: None,
            on_pod_conditions: vec![PodFailurePolicyOnPodConditionsPattern {
                type_: "DisruptionTarget".to_owned(),
                status: "True".to_owned(),
            }],
            ..PodFailurePolicyRule::default()
        }]),
    }));
    server.create_now(j);
    eventually(&server, "cw1", "three indexes run", || {
        active_pods(&server, "cw1", "evicted").len() == 3
    })
    .await;
    let first = active_pods(&server, "cw1", "evicted");
    mark_all_ready(&server, &first);
    eventually(&server, "cw1", "all pods ready", || {
        server
            .get::<rk_api_batch::Job>("cw1", "evicted")
            .is_some_and(|j| j.status.ready == Some(3))
    })
    .await;
    for p in &first {
        evict_and_kill(&server, "cw1", &p.metadata.name);
    }
    // Upstream e2e waits for every evicted pod to be gone: the controller
    // releases the finalizer once the ignored failure is accounted for.
    eventually(&server, "cw1", "evicted pods released", || {
        first
            .iter()
            .all(|p| server.get::<Pod>("cw1", &p.metadata.name).is_none())
    })
    .await;
    // Ignored failures add no backoff: replacements without a clock step.
    eventually(&server, "cw1", "three fresh replacements", || {
        let live = active_pods(&server, "cw1", "evicted");
        live.len() == 3
            && live
                .iter()
                .all(|p| first.iter().all(|f| f.metadata.uid != p.metadata.uid))
    })
    .await;
    let j = server.get::<rk_api_batch::Job>("cw1", "evicted").unwrap();
    assert_eq!(j.status.failed, 0, "evictions are ignored, never counted");
    assert!(job_cond(&j, FAILED).is_none() && job_cond(&j, FAILURE_TARGET).is_none());
    // The replacements find their marker file and exit 0.
    for p in active_pods(&server, "cw1", "evicted") {
        terminate(&server, "cw1", &p.metadata.name, "Succeeded", 0);
    }
    eventually(&server, "cw1", "Job complete", || {
        server
            .get::<rk_api_batch::Job>("cw1", "evicted")
            .is_some_and(|j| {
                job_cond(&j, COMPLETE).is_some_and(|(s, _)| s == "True")
                    && j.status.succeeded == 3
                    && j.status.failed == 0
            })
    })
    .await;
    stop(h).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conf_job_fails_early_on_exit_code_rule() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "cw2").await;
    let clock = manual_clock();
    let h = start(&server, config_with(&[ControllerName::Job], &clock)).await;
    let mut j = job("cw2", "failjob", Some(4), 2);
    j.spec.backoff_limit = Some(6);
    j.spec.pod_failure_policy = Some(Box::new(PodFailurePolicy {
        rules: Some(vec![PodFailurePolicyRule {
            action: "FailJob".to_owned(),
            on_exit_codes: Some(Box::new(PodFailurePolicyOnExitCodesRequirement {
                container_name: None,
                operator: "In".to_owned(),
                values: Some(vec![1]),
            })),
            on_pod_conditions: Vec::new(),
            ..PodFailurePolicyRule::default()
        }]),
    }));
    server.create_now(j);
    eventually(&server, "cw2", "two pods run", || {
        active_pods(&server, "cw2", "failjob").len() == 2
    })
    .await;
    let pods = active_pods(&server, "cw2", "failjob");
    mark_all_ready(&server, &pods);
    let (failing, other) = (&pods[0], &pods[1]);
    terminate(&server, "cw2", &failing.metadata.name, "Failed", 1);
    eventually(
        &server,
        "cw2",
        "FailureTarget from the FailJob rule",
        || {
            server
                .get::<rk_api_batch::Job>("cw2", "failjob")
                .and_then(|j| job_cond(&j, FAILURE_TARGET))
                .is_some_and(|(s, r)| s == "True" && r == REASON_POD_FAILURE_POLICY)
        },
    )
    .await;
    // The surviving pod is terminated by the controller; the kubelet then
    // reports it `Failed` (SIGTERM'd `sleep`).
    eventually(&server, "cw2", "survivor deleted", || {
        server
            .get::<Pod>("cw2", &other.metadata.name)
            .is_none_or(|p| p.metadata.deletion_timestamp.is_some())
    })
    .await;
    if server.get::<Pod>("cw2", &other.metadata.name).is_some() {
        terminate(&server, "cw2", &other.metadata.name, "Failed", 143);
    }
    eventually(&server, "cw2", "Job Failed: PodFailurePolicy", || {
        server
            .get::<rk_api_batch::Job>("cw2", "failjob")
            .and_then(|j| job_cond(&j, FAILED))
            == Some(("True".to_owned(), REASON_POD_FAILURE_POLICY.to_owned()))
    })
    .await;
    assert!(!job_has(&server, "cw2", "failjob", COMPLETE, "True"));
    eventually(&server, "cw2", "no pod still tracked", || {
        all_pods(&server, "cw2", "failjob")
            .iter()
            .all(|p| !tracked(p))
    })
    .await;
    consistently("no replacement after FailJob", SHORT, || {
        active_pods(&server, "cw2", "failjob").is_empty()
    })
    .await;
    clock.advance(Duration::from_secs(60));
    consistently("still none after the backoff window", SHORT, || {
        active_pods(&server, "cw2", "failjob").is_empty()
    })
    .await;
    stop(h).await;
}

/// The kubelet's `NodePorts` admission rejection (`rk-kubelet`
/// `allocation::REASON_NODE_PORTS`) as written to `pods/status`.
fn reject_node_ports(server: &FakeServer, ns: &str, name: &str) {
    let mut pod = server.get::<Pod>(ns, name).unwrap();
    "Failed".clone_into(&mut pod.status.phase);
    "NodePorts".clone_into(&mut pod.status.reason);
    "Pod was rejected: Predicate NodePorts failed: node(s) didn't have \
                          free ports for the requested pod ports"
        .clone_into(&mut pod.status.message);
    server.update_status_now(pod);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn conf_statefulset_recreates_a_replica_rejected_by_the_kubelet() {
    let server = FakeServer::new();
    server.set_kubelet(false);
    make_ns(&server, "cw3").await;
    let h = start(&server, base_config(&[ControllerName::StatefulSet])).await;
    server.create_now(statefulset("cw3", "ss", 1, "agnhost"));
    let mut seen = Vec::new();
    // The conflicting `test-pod` still holds the port: every incarnation of
    // ss-0 is rejected, deleted and re-created under the same name.
    for round in 0..3 {
        eventually(&server, "cw3", &format!("ss-0 incarnation {round}"), || {
            server
                .get::<Pod>("cw3", "ss-0")
                .is_some_and(|p| !seen.contains(&p.metadata.uid))
        })
        .await;
        let p = server.get::<Pod>("cw3", "ss-0").unwrap();
        seen.push(p.metadata.uid);
        reject_node_ports(&server, "cw3", "ss-0");
    }
    // `test-pod` deleted: the next incarnation is admitted and runs.
    eventually(
        &server,
        "cw3",
        "ss-0 re-created after the port frees",
        || {
            server
                .get::<Pod>("cw3", "ss-0")
                .is_some_and(|p| !seen.contains(&p.metadata.uid))
        },
    )
    .await;
    let running = server.get::<Pod>("cw3", "ss-0").unwrap();
    mark_ready(&server, "cw3", "ss-0");
    eventually(&server, "cw3", "ss ready", || {
        server
            .get::<StatefulSet>("cw3", "ss")
            .is_some_and(|s| s.status.ready_replicas == 1)
    })
    .await;
    consistently("the running replica is kept", SHORT, || {
        server
            .get::<Pod>("cw3", "ss-0")
            .is_some_and(|p| p.metadata.uid == running.metadata.uid)
    })
    .await;
    stop(h).await;
}
