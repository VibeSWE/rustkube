//! Deferred in-place resizes in the scheduler
//! (`InPlacePodVerticalScalingSchedulerPreemption`, on by default in v1.38).
//! Cases follow `test/integration/scheduler/preemption/deferred_resize_preemption_test.go`
//! and `TestEventHandlers_DeferredResize`.

use rk_api_core::core_v1::NodePodPreemptionPolicy;
use rk_scheduler::{
    CONDITION_SCHEDULER_EVALUATION_COMPLETED, PreemptionResult, REASON_DEFERRED_POD_RESIZE,
    ResizeCycle, ResizeVerdict,
};

use super::*;

const ACKED: PreemptionResult = PreemptionResult::Nominated { ack_rv: None };

fn resize_opts() -> SchedulerOptions {
    SchedulerOptions {
        default_spread: false,
        preemption: Some(PreemptionOptions {
            watch_pdbs: false,
            watch_priority_classes: false,
        }),
        ..SchedulerOptions::default()
    }
}

fn condition(type_: &str, reason: &str, generation: i64) -> PodCondition {
    PodCondition {
        type_: type_.to_owned(),
        status: "True".to_owned(),
        reason: reason.to_owned(),
        observed_generation: generation,
        ..PodCondition::default()
    }
}

/// A running pod on `n1` whose resize from `actual` to `desired` cpu the
/// kubelet deferred.
fn deferred(ns: &str, name: &str, desired: &str, actual: &str, prio: i32) -> Pod {
    let mut p = with_priority(on_node(pod(ns, name, desired, "64Mi"), "n1"), prio);
    let actual = qmap(&[("cpu", actual), ("memory", "64Mi")]);
    p.metadata.generation = 2;
    p.status.container_statuses = vec![ContainerStatus {
        name: "app".to_owned(),
        allocated_resources: Some(actual.clone()),
        resources: Some(Box::new(ResourceRequirements {
            requests: Some(actual),
            ..ResourceRequirements::default()
        })),
        ..ContainerStatus::default()
    }];
    p.status
        .conditions
        .push(condition("PodResizePending", "Deferred", 2));
    p
}

fn evaluated(mut p: Pod) -> Pod {
    let generation = p.metadata.generation;
    p.status.conditions.push(condition(
        CONDITION_SCHEDULER_EVALUATION_COMPLETED,
        REASON_DEFERRED_POD_RESIZE,
        generation,
    ));
    bump(p)
}

fn running(name: &str, cpu: &str, prio: i32) -> Pod {
    with_priority(on_node(pod("ns", name, cpu, "64Mi"), "n1"), prio)
}

fn resize_core(cpu: &str) -> (Core, Arc<FakeClock>) {
    let clock = FakeClock::new();
    let mut c = SchedulerCore::new(&resize_opts(), Arc::clone(&clock));
    add_node(&mut c, node("n1", cpu, "8Gi"));
    (c, clock)
}

fn resize(c: &mut Core) -> ResizeCycle {
    match c.schedule_one() {
        Some(CycleOutcome::Resize(r)) => *r,
        other => panic!("expected a resize evaluation, got {other:?}"),
    }
}

fn refused(c: &mut Core) -> String {
    match resize(c).verdict {
        ResizeVerdict::Unschedulable { message } => message,
        other => panic!("expected an unschedulable resize, got {other:?}"),
    }
}

fn victims(verdict: &ResizeVerdict) -> Vec<&str> {
    match verdict {
        ResizeVerdict::Preempt { node, victims, .. } if node == "n1" => {
            victims.iter().map(|v| &*v.key).collect()
        }
        other => panic!("expected a preemption on n1, got {other:?}"),
    }
}

/// "sets SchedulerEvaluationCompleted=True and leaves queue when deferred
/// resize fits immediately".
#[test]
fn deferred_resize_that_fits_leaves_the_queue_once_evaluated() {
    let (mut c, _) = resize_core("4");
    let p = deferred("ns", "web", "3", "1", 0);
    add_pod(&mut c, p.clone());
    let r = resize(&mut c);
    assert_eq!((&*r.key, &r.verdict), ("ns/web", &ResizeVerdict::Fits));
    c.on_resize_done(&r.key, r.attempt_id, &ACKED);
    assert_eq!(c.queue().location("ns/web"), None);
    assert!(c.schedule_one().is_none());

    // The kubelet keeps reporting `Deferred` until it retries.
    add_pod(&mut c, evaluated(p.clone()));
    assert!(!c.awaits_resize("ns/web"));
    assert!(c.schedule_one().is_none());

    // Another resize voids the condition.
    let mut again = evaluated(p);
    again.metadata.generation = 3;
    add_pod(&mut c, again);
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
}

/// "UpdatePod handler re-enqueues pod when Kubelet clears
/// SchedulerEvaluationCompleted while Deferred remains".
#[test]
fn deferred_resize_is_evaluated_again_when_its_condition_is_dropped() {
    let (mut c, _) = resize_core("4");
    let p = deferred("ns", "web", "3", "1", 0);
    add_pod(&mut c, p.clone());
    for _ in 0..2 {
        let r = resize(&mut c);
        // An update from before the patch does not count as a dropped
        // condition, one from after it does.
        let late = bump(p.clone());
        let ack_rv = next_rv().parse().ok();
        c.on_resize_done(
            &r.key,
            r.attempt_id,
            &PreemptionResult::Nominated { ack_rv },
        );
        add_pod(&mut c, late);
        assert!(c.schedule_one().is_none());
        add_pod(&mut c, bump(p.clone()));
    }
    let r = resize(&mut c);
    c.on_resize_done(&r.key, r.attempt_id, &ACKED);
    add_pod(&mut c, evaluated(p.clone()));
    assert!(c.schedule_one().is_none());
    add_pod(&mut c, bump(p));
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
}

/// `TestEventHandlers_DeferredResize`: which pods get into the queue and which
/// leave it.
#[test]
fn only_pending_deferred_resizes_are_queued() {
    let p = deferred("ns", "web", "3", "1", 0);
    let mut in_progress = p.clone();
    in_progress.status.conditions = vec![condition("PodResizeInProgress", "", 2)];
    let mut infeasible = p.clone();
    infeasible.status.conditions = vec![condition("PodResizePending", "Infeasible", 2)];
    let mut terminating = p.clone();
    terminating.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
    let mut finished = p.clone();
    "Succeeded".clone_into(&mut finished.status.phase);
    let mut foreign = p.clone();
    "other".clone_into(&mut foreign.spec.scheduler_name);
    for (name, other) in [
        ("in progress", in_progress),
        ("infeasible", infeasible),
        ("terminating", terminating),
        ("finished", finished),
        ("other scheduler", foreign),
        ("already evaluated", evaluated(p.clone())),
    ] {
        let (mut c, _) = resize_core("4");
        add_pod(&mut c, bump(other.clone()));
        assert!(c.schedule_one().is_none(), "{name}: not queued");
        let (mut c, _) = resize_core("4");
        add_pod(&mut c, bump(p.clone()));
        assert!(c.awaits_resize("ns/web"), "{name}");
        add_pod(&mut c, bump(other));
        assert!(!c.awaits_resize("ns/web"), "{name}: leaves the queue");
        assert!(c.queue().is_empty(), "{name}");
        assert!(c.schedule_one().is_none(), "{name}");
    }
    let (mut c, _) = resize_core("4");
    add_pod(&mut c, bump(p.clone()));
    c.on_pod_event(&deleted(PodObject(bump(p))));
    assert!(c.queue().is_empty() && !c.awaits_resize("ns/web"));
}

/// "preempt single low priority pod".
#[test]
fn deferred_resize_preempts_and_waits_for_its_victims() {
    let (mut c, clock) = resize_core("4");
    add_pod(&mut c, deferred("ns", "high", "3", "1", 100));
    let low = running("low", "2", 0);
    add_pod(&mut c, low.clone());
    let r = resize(&mut c);
    assert_eq!(victims(&r.verdict), ["ns/low"]);
    let ResizeVerdict::Preempt { message, .. } = &r.verdict else {
        panic!("expected a preemption, got {r:?}")
    };
    assert_eq!(
        message,
        "0/1 nodes are available: 1 Insufficient cpu. preemption: found potential victims for \
         pod resize on node n1, preempting 1 victims"
    );
    assert_eq!(c.active_nomination("ns/high"), None);
    assert_eq!(c.snapshot().nominated_node("uid-ns-high"), None);

    // The victim leaving must not start a second preemption while the first
    // one is still at work.
    c.on_pod_event(&deleted(PodObject(bump(low))));
    clock.advance(Duration::from_secs(60));
    assert!(matches!(c.schedule_one(), Some(CycleOutcome::Skipped(_))));
    assert!(c.schedule_one().is_none());
    assert!(r.cancel.as_ref().unwrap().has_changed().is_ok());
    c.on_resize_done(&r.key, r.attempt_id, &ACKED);
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
}

/// "terminating victim from preemption suppresses double preemption of second
/// victim".
#[test]
fn deferred_resize_waits_for_a_terminating_victim() {
    let (mut c, clock) = resize_core("4");
    add_pod(&mut c, deferred("ns", "high", "3", "1", 100));
    let mut low = running("low", "2", 0);
    add_pod(&mut c, low.clone());
    let r = resize(&mut c);
    c.on_resize_done(&r.key, r.attempt_id, &ACKED);
    low.metadata.deletion_timestamp = Some(Time::from_unix_seconds(1_700_000_000));
    low.status.conditions = vec![condition(
        "DisruptionTarget",
        rk_scheduler::REASON_PREEMPTION_BY_SCHEDULER,
        0,
    )];
    add_pod(&mut c, bump(low.clone()));
    clock.advance(Duration::from_secs(60));
    assert_eq!(
        refused(&mut c),
        "0/1 nodes are available: 1 Insufficient cpu. preemption: not eligible due to a \
         terminating pod on the assigned node."
    );
    c.on_pod_event(&deleted(PodObject(bump(low))));
    clock.advance(Duration::from_secs(60));
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
}

/// `TestBindingCycleForDeferredResizeStaleGeneration` and
/// `TestBindingCycleForDeferredResizeConcurrentUpdate`.
#[test]
fn a_new_resize_voids_the_running_evaluation() {
    for cpu in ["8", "4"] {
        let (mut c, _) = resize_core(cpu);
        let p = deferred("ns", "high", "3", "1", 100);
        add_pod(&mut c, p.clone());
        add_pod(&mut c, running("low", "2", 0));
        let old = resize(&mut c);
        // Only the status changed: the evaluation still holds.
        let cancel = old.cancel.clone().unwrap();
        add_pod(&mut c, bump(p.clone()));
        assert!(cancel.has_changed().is_ok(), "{cpu}: still running");

        let mut again = p;
        again.metadata.generation = 3;
        add_pod(&mut c, bump(again));
        assert!(cancel.has_changed().is_err(), "{cpu}: cancelled");
        let new = resize(&mut c);
        assert!(new.attempt_id > old.attempt_id);
        c.on_resize_done(&old.key, old.attempt_id, &PreemptionResult::Cancelled);
        assert!(new.cancel.as_ref().unwrap().has_changed().is_ok());
        assert!(c.awaits_resize("ns/high"));
    }
}

/// "feature gate on, patch fails -> error, so the binding cycle requeues the
/// pod", and the same for an eviction.
#[test]
fn a_failed_evaluation_is_retried_with_backoff() {
    for cpu in ["8", "4"] {
        for result in [
            PreemptionResult::Failed("boom".to_owned()),
            PreemptionResult::Cancelled,
        ] {
            let (mut c, clock) = resize_core(cpu);
            add_pod(&mut c, deferred("ns", "high", "3", "1", 100));
            add_pod(&mut c, running("low", "2", 0));
            let first = resize(&mut c);
            c.on_resize_done(&first.key, first.attempt_id, &result);
            assert!(c.schedule_one().is_none(), "backs off");
            clock.advance(Duration::from_secs(10));
            assert_eq!(resize(&mut c).verdict, first.verdict);
        }
    }
}

/// `TestDeferredResizeQueueingHints`.
#[test]
fn a_refused_resize_is_woken_by_its_node() {
    let refused_core = || {
        let (mut c, clock) = resize_core("4");
        add_pod(&mut c, deferred("ns", "web", "3", "1", 0));
        add_pod(&mut c, running("other", "2", 0));
        assert_eq!(
            refused(&mut c),
            "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are available: \
             1 No preemption victims found for pod resize."
        );
        clock.advance(Duration::from_secs(600));
        assert!(c.schedule_one().is_none(), "nothing polls");
        c
    };
    // "assigned pod scale down on same node wakes queue"
    let mut c = refused_core();
    add_pod(&mut c, running("other", "1", 0));
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
    // "assigned pod deletion on same node wakes queue"
    let mut c = refused_core();
    c.on_pod_event(&deleted(PodObject(running("other", "2", 0))));
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
    // "assigned node capacity increase wakes queue"
    let mut c = refused_core();
    add_node(&mut c, node("n1", "5", "8Gi"));
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
    // "target pod spec scale down wakes queue"
    let mut c = refused_core();
    let mut down = deferred("ns", "web", "2", "1", 0);
    down.metadata.generation = 3;
    add_pod(&mut c, down);
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
}

/// `TestDeferredResizeNodePreemptionPolicy`.
#[test]
fn the_node_can_disable_resize_preemption() {
    let with_policy = |disabled: bool| {
        let mut n = node("n1", "4", "8Gi");
        let owners = if disabled { &["autoscaler"][..] } else { &[] };
        n.spec.pod_preemption_policy = Some(Box::new(NodePodPreemptionPolicy {
            disable_resize_preemption: owners.iter().map(|o| (*o).to_owned()).collect(),
        }));
        n
    };
    let (mut c, clock) = resize_core("4");
    add_node(&mut c, with_policy(true));
    add_pod(&mut c, deferred("ns", "high", "3", "1", 100));
    assert_eq!(
        refused(&mut c),
        "0/1 nodes are available: 1 node had resize preemption disabled. preemption: 0/1 nodes \
         are available: 1 Preemption is not helpful for pod resize."
    );
    clock.advance(Duration::from_secs(600));
    assert!(c.schedule_one().is_none());
    // "enabling node preemption policy wakes queue"
    add_node(&mut c, with_policy(false));
    assert_eq!(resize(&mut c).verdict, ResizeVerdict::Fits);
}

/// Without `DefaultPreemption` nothing is evicted.
#[test]
fn resizes_do_not_evict_without_the_preemption_plugin() {
    let mut c = SchedulerCore::new(&SchedulerOptions::default(), FakeClock::new());
    add_node(&mut c, node("n1", "4", "8Gi"));
    add_pod(&mut c, deferred("ns", "high", "3", "1", 100));
    add_pod(&mut c, running("low", "2", 0));
    assert!(refused(&mut c).contains("Insufficient cpu"));
}

/// The names of a freed pod are reused: nothing of the old pod's resize may
/// stick to the new one.
#[test]
fn a_replaced_pod_leaves_no_resize_behind() {
    let (mut c, _) = resize_core("4");
    add_pod(&mut c, deferred("ns", "web", "3", "1", 0));
    assert!(c.awaits_resize("ns/web"));
    let mut new = pod("ns", "web", "1", "64Mi");
    new.metadata.uid = "uid-new".to_owned();
    add_pod(&mut c, new);
    assert!(!c.awaits_resize("ns/web"));
    assert_eq!(cycle(&mut c).as_deref(), Some("n1"));
}

async fn next_event(rx: &mut mpsc::Receiver<SchedulerEvent>) -> SchedulerEvent {
    tokio::time::timeout(Duration::from_secs(20), rx.recv())
        .await
        .expect("scheduler event")
        .expect("observer open")
}

/// `TestDeferredPodScheduling_Bind`: the condition is patched, nothing else
/// is written.
#[tokio::test(start_paused = true)]
async fn e2e_deferred_resize_sets_scheduler_evaluation_completed() {
    let cluster = Cluster::new(
        &[node("n1", "4", "8Gi")],
        &[deferred("default", "web", "3", "1", 0)],
    );
    let (jh, ctl, mut rx) = cluster.start_with(resize_opts(), None);
    assert_eq!(
        next_event(&mut rx).await,
        SchedulerEvent::ResizeEvaluated {
            pod: "default/web".to_owned()
        }
    );
    let body = status_body(&cluster, "web").await;
    let prefix = r#"{"metadata":{"uid":"uid-default-web"},"status":{"conditions":[{"type":"SchedulerEvaluationCompleted","status":"True","observedGeneration":2,"reason":"DeferredPodResize","lastProbeTime":null,"lastTransitionTime":""#;
    assert!(body.starts_with(prefix), "{body}");
    settle().await;
    assert!(cluster.events().await.is_empty(), "no Scheduled event");
    let writes: Vec<_> = cluster
        .router
        .pods
        .recorded_calls()
        .into_iter()
        .filter(|c| {
            use MockVerb::{Get, GetSubresource, List, Watch};
            !matches!(c.verb, List | Watch | Get | GetSubresource)
        })
        .map(|c| (c.verb, c.path))
        .collect();
    let path = "/api/v1/namespaces/default/pods/web/status".to_owned();
    assert_eq!(writes, [(MockVerb::PatchSubresource, path)]);
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.cycles, stats.status_patches, stats.bound), (1, 1, 0));
}

/// `TestDeferredResizePodPreemption`: the victims are evicted with the usual
/// condition and Events, the pod itself is not patched.
#[tokio::test(start_paused = true)]
async fn e2e_deferred_resize_evicts_lower_priority_pods() {
    let mut low = running("low", "2", 0);
    "default".clone_into(&mut low.metadata.namespace);
    let cluster = Cluster::new(
        &[node("n1", "4", "8Gi")],
        &[deferred("default", "high", "3", "1", 100), low],
    );
    let (jh, ctl, mut rx) = cluster.start_with(resize_opts(), None);
    assert_eq!(
        next_event(&mut rx).await,
        SchedulerEvent::Preempted {
            pod: "default/high".to_owned(),
            nominated_node: "n1".to_owned(),
            victims: vec!["default/low".to_owned()],
        }
    );
    settle().await;
    let pods = &cluster.router.pods;
    let low = "/api/v1/namespaces/default/pods/low";
    assert_eq!(Cluster::calls(pods, MockVerb::Delete, low), 1);
    assert_eq!(
        Cluster::calls(pods, MockVerb::PatchSubresource, "/pods/low/status"),
        1
    );
    assert_eq!(
        Cluster::calls(pods, MockVerb::PatchSubresource, "/pods/high/status"),
        0,
        "no nomination and no PodScheduled=False"
    );
    let mut events = cluster.events().await;
    events.sort();
    assert_eq!(
        events,
        [
            (
                "Normal".to_owned(),
                "Preempted".to_owned(),
                "Preempted by default/high on node n1".to_owned()
            ),
            (
                "Warning".to_owned(),
                "FailedScheduling".to_owned(),
                "0/1 nodes are available: 1 Insufficient cpu. preemption: found potential \
                 victims for pod resize on node n1, preempting 1 victims"
                    .to_owned()
            ),
        ]
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!((stats.preemptions, stats.victims_evicted), (1, 1));
}

/// `TestHandleSchedulingFailureForResolvedDeferredResize`, for evictions: a
/// resize the kubelet got room for in the meantime (its watch event is still
/// on the way) costs nobody their pod.
#[tokio::test]
async fn e2e_a_resolved_resize_evicts_nobody() {
    let mut low = running("low", "2", 0);
    "default".clone_into(&mut low.metadata.namespace);
    let high = deferred("default", "high", "3", "1", 100);
    let mut cluster = Cluster::new(&[node("n1", "4", "8Gi")], &[high.clone(), low]);
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(Semaphore::new(0));
    cluster.router.patch_entered = Some(Arc::clone(&entered));
    cluster.router.patch_gate = Some(Arc::clone(&gate));
    let (jh, ctl, mut rx) = cluster.start_with(resize_opts(), None);
    tokio::time::timeout(Duration::from_secs(20), entered.notified())
        .await
        .expect("the DisruptionTarget patch");
    let mut resolved = bump(high);
    resolved.status.conditions.clear();
    cluster
        .router
        .pods
        .seed_object(
            &ObjectRef::namespaced(PodObject::gvr(), "default", "high"),
            raw(&PodObject(resolved)),
        )
        .unwrap();
    gate.add_permits(64);
    assert_eq!(
        next_event(&mut rx).await,
        SchedulerEvent::PreemptionCancelled {
            pod: "default/high".to_owned()
        }
    );
    let stats = stop(jh, &ctl).await;
    assert_eq!(stats.victims_evicted, 0);
    assert_eq!(
        Cluster::calls(&cluster.router.pods, MockVerb::Delete, "/pods/low"),
        0
    );
}
