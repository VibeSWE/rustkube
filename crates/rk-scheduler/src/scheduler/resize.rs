//! Deferred in-place pod resizes in the run loop
//! (`InPlacePodVerticalScalingSchedulerPreemption`,
//! `k8s.io/kubernetes@v1.38.0/pkg/scheduler`: the deferred resize paths of
//! `eventhandlers.go` and `schedule_one.go`, `deferredpodscheduling`).
//!
//! A bound pod whose resize the kubelet deferred goes through the scheduling
//! queue like a pending one, but is only evaluated against its own node
//! ([`evaluate_deferred_resize`]): it is never assumed, nominated or bound.
//!
//! * There is room: the scheduler sets `SchedulerEvaluationCompleted` for the
//!   generation it evaluated, and the kubelet goes on by itself.
//! * Lower-priority pods can make room: they are evicted, and the pod waits
//!   for them to go.
//! * Otherwise a `FailedScheduling` Event says why, and the pod waits for a
//!   change of its node.
//!
//! The pod leaves the queue as soon as the watch shows it without a deferred
//! resize of an unevaluated generation ([`resize_awaits_evaluation`]).

use std::future::Future;
use std::sync::Arc;
use std::time::SystemTime;

use rk_api_core::core_v1::Pod;
use rk_client_api::RkClient;
use rk_scheduler_core::{
    Plugin, PluginSet, PreemptionCandidate, ResizeOutcome, VictimPod, evaluate_deferred_resize,
};
use tokio::sync::watch;

use super::evict::{Evictions, Evictor, Preemptor};
use super::pod_status::patch_status;
use super::{
    CycleOutcome, Io, NomineeRef, PatchResult, PreemptionResult, ReportDone, ReportKind, RunStats,
    SchedulerCore, SchedulerEvent, event_suffix, ticket_is_retired,
};
use crate::objects::PodObject;
use crate::queue::Clock;
use crate::report::{EventType, REASON_FAILED_SCHEDULING, pod_event, resize_evaluated_patch};
use crate::translate::{resize_awaits_evaluation, responsible_for};

/// The plugins whose events make a parked resize worth another evaluation.
fn resize_plugins() -> PluginSet {
    PluginSet::of(&[Plugin::NodeResourcesFit])
}

/// A bound pod with a deferred resize the scheduler has to evaluate.
#[derive(Debug)]
pub(super) struct DeferredResize {
    /// The pod as last observed.
    pod: Arc<PodObject>,
    /// The last evaluation while its API writes run: its id, and what cancels
    /// them when dropped.
    running: Option<(u64, watch::Sender<()>)>,
    /// The queue handed the pod out again while [`Self::running`].
    woken: bool,
    /// resourceVersion that acknowledged `SchedulerEvaluationCompleted`: from
    /// there on the watch shows the condition, or somebody dropped it.
    completed_at: Option<u64>,
}

/// One evaluation of a deferred resize, with the API writes left to do.
#[derive(Clone, Debug)]
pub struct ResizeCycle {
    /// `namespace/name`.
    pub key: Arc<str>,
    /// The pod as evaluated.
    pub pod: Arc<PodObject>,
    /// Unique id of the evaluation ([`SchedulerCore::on_resize_done`]).
    pub attempt_id: u64,
    /// Closed when the evaluation does not count any more: the pod was
    /// deleted or resized again, or the kubelet no longer defers the resize.
    pub cancel: Option<watch::Receiver<()>>,
    /// What came out of it.
    pub verdict: ResizeVerdict,
}

/// What the evaluation of a deferred resize came to.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ResizeVerdict {
    /// The node has room: `SchedulerEvaluationCompleted` is to be set.
    Fits,
    /// The node has no room and no pod can be evicted for it.
    Unschedulable {
        /// `FailedScheduling` message.
        message: String,
    },
    /// Evicting the victims makes room.
    Preempt {
        /// `FailedScheduling` message.
        message: String,
        /// The pod's node.
        node: String,
        /// Lower-priority pods of the node to delete.
        victims: Vec<VictimPod>,
        /// Lower-priority pods nominated on the node, which lose their
        /// nomination.
        clear_nominees: Vec<NomineeRef>,
    },
}

impl<K: Clock> SchedulerCore<K> {
    /// `true` while the deferred resize of the bound pod `key` is tracked.
    pub fn awaits_resize(&self, key: &str) -> bool {
        self.resizes.contains_key(key)
    }

    /// Queues the bound pod `obj`, which the snapshot already accounts, if it
    /// has a deferred resize to evaluate, and forgets it otherwise.
    pub(super) fn update_resize(&mut self, key: &str, obj: &Arc<PodObject>) {
        let m = &obj.0.metadata;
        let wanted = self.owns_pods
            && m.deletion_timestamp.is_none()
            && resize_awaits_evaluation(&obj.0)
            && responsible_for(&obj.0, &self.scheduler_name);
        if !wanted {
            self.forget_resize(key);
            return;
        }
        if let Some(r) = self.resizes.get_mut(key) {
            let old = &r.pod.0.metadata;
            let rv: u64 = m.resource_version.parse().unwrap_or(0);
            let same = old.uid == m.uid
                && old.generation == m.generation
                && r.completed_at.is_none_or(|ack| rv < ack);
            if same {
                r.pod = Arc::clone(obj);
                return;
            }
        }
        // New, or resized again: whatever was found out before is void.
        self.forget_resize(key);
        let key: Arc<str> = Arc::from(key);
        let tracked = DeferredResize {
            pod: Arc::clone(obj),
            running: None,
            woken: false,
            completed_at: None,
        };
        self.resizes.insert(Arc::clone(&key), tracked);
        let priority = self.resolved_priority(&obj.0);
        self.queue.add_or_update_shared(&key, priority);
    }

    /// Drops the deferred resize of `key`, cancelling the API writes of its
    /// last evaluation.
    pub(super) fn forget_resize(&mut self, key: &str) {
        if self.resizes.remove(key).is_some() {
            self.queue.delete(key);
        }
    }

    /// The scheduling cycle of `key` when the queue handed out a deferred
    /// resize (`None`: it is a pending pod).
    pub(super) fn schedule_resize(&mut self, key: &Arc<str>) -> Option<CycleOutcome> {
        let tracked = self.resizes.get_mut(key)?;
        if tracked.running.is_some() {
            // Its own victims leaving is what usually wakes it up here: only
            // look again once they are all dealt with.
            tracked.woken = true;
            self.queue.done_waiting(key, resize_plugins());
            return Some(CycleOutcome::Skipped(Arc::clone(key)));
        }
        let pod = Arc::clone(&tracked.pod);
        let dra = self.dra.as_ref();
        let delegated = |name: &str| dra.is_some_and(|d| d.provides_extended_resource(name));
        let (verdict, runs) = match evaluate_deferred_resize(&self.snapshot, key, &delegated) {
            ResizeOutcome::Fits => {
                self.queue.binding(key);
                (ResizeVerdict::Fits, true)
            }
            ResizeOutcome::NotOnNode => {
                self.queue.done_waiting(key, resize_plugins());
                return Some(CycleOutcome::Skipped(Arc::clone(key)));
            }
            ResizeOutcome::Preempt { message, candidate } if self.preemption.is_some() => {
                let verdict = self.preempt_for_resize(key, message, candidate);
                self.queue.done_unschedulable(key, resize_plugins());
                (verdict, true)
            }
            ResizeOutcome::Unschedulable { message } | ResizeOutcome::Preempt { message, .. } => {
                self.queue.done_unschedulable(key, resize_plugins());
                (ResizeVerdict::Unschedulable { message }, false)
            }
        };
        self.next_preempt_attempt += 1;
        let attempt_id = self.next_preempt_attempt;
        let mut cancel = None;
        if let Some(tracked) = self.resizes.get_mut(key).filter(|_| runs) {
            let (tx, rx) = watch::channel(());
            tracked.running = Some((attempt_id, tx));
            cancel = Some(rx);
        }
        Some(CycleOutcome::Resize(Box::new(ResizeCycle {
            key: Arc::clone(key),
            pod,
            attempt_id,
            cancel,
            verdict,
        })))
    }

    fn preempt_for_resize(
        &mut self,
        key: &Arc<str>,
        message: String,
        candidate: PreemptionCandidate,
    ) -> ResizeVerdict {
        let node = candidate.node_name;
        let clear_nominees = match self.snapshot.pod_info(key).cloned() {
            Some(info) => self.clear_lower_priority_nominees(key, &info, &node),
            None => Vec::new(),
        };
        ResizeVerdict::Preempt {
            message,
            node,
            victims: candidate.victims,
            clear_nominees,
        }
    }

    /// Applies what came of the API writes of evaluation `attempt_id`:
    /// `result` is [`PreemptionResult::Nominated`] when all of them were
    /// acknowledged. Results of a superseded evaluation are ignored.
    pub fn on_resize_done(&mut self, key: &str, attempt_id: u64, result: &PreemptionResult) {
        let Some(tracked) = self.resizes.get_mut(key) else {
            return;
        };
        if !matches!(&tracked.running, Some((id, _)) if *id == attempt_id) {
            return;
        }
        tracked.running = None;
        let woken = std::mem::take(&mut tracked.woken);
        let completing = self.queue.location(key) == Some(crate::queue::QueueLocation::Binding);
        match result {
            PreemptionResult::Nominated { ack_rv } if completing => {
                // Stays tracked, so that an update older than the condition
                // does not count as a new resize.
                tracked.completed_at = Some(ack_rv.unwrap_or(0));
                self.queue.delete(key);
            }
            PreemptionResult::Nominated { .. } => {
                // The victims are on their way out. If they left before this
                // was known, there is no further event to wait for.
                if woken {
                    self.queue.activate(key);
                }
            }
            PreemptionResult::Failed(_) | PreemptionResult::Cancelled => {
                self.queue.requeue_backoff(key);
            }
        }
    }
}

impl<C: RkClient + Clone + Send + Sync + 'static> Io<C> {
    /// Does the API writes of `cycle`: the `SchedulerEvaluationCompleted`
    /// condition, or the `FailedScheduling` Event and the evictions. Before
    /// every write the pod must still be the one that was evaluated
    /// ([`Preemptor::holds`]).
    pub(super) fn resize_report(
        &self,
        cycle: ResizeCycle,
    ) -> impl Future<Output = ReportDone> + Send + 'static {
        let client = self.client.clone();
        let ctx = self.ctx.clone();
        let component = self.component.clone();
        let lister = self.pods.clone();
        let events = self.events.clone();
        let attempts = self.patch_attempts;
        async move {
            let ResizeCycle {
                key,
                pod,
                attempt_id,
                cancel,
                verdict,
            } = cycle;
            let p: &Pod = &pod.0;
            let preemptor = Preemptor::Resize(p);
            let live = || {
                !ticket_is_retired(cancel.as_ref())
                    && lister
                        .get(&p.metadata.namespace, &p.metadata.name)
                        .is_some_and(|cur| preemptor.holds(&cur.0))
            };
            let mut done = ReportDone {
                key,
                kind: ReportKind::Resize,
                message: String::new(),
                patch: PatchResult::NotNeeded,
                nominated_node: String::new(),
                preempted_victims: Vec::new(),
                victims_evicted: 0,
                preemption: None,
            };
            let uid: Arc<str> = Arc::from(p.metadata.uid.as_str());
            if !live() {
                done.patch = PatchResult::Obsolete;
                done.preemption = Some((uid, attempt_id, PreemptionResult::Cancelled));
                return done;
            }
            let failed_event = |message: &str| {
                pod_event(
                    p,
                    &component,
                    EventType::Warning,
                    REASON_FAILED_SCHEDULING,
                    "Scheduling",
                    message,
                    event_suffix(),
                )
            };
            let result = match verdict {
                ResizeVerdict::Fits => {
                    let m = &p.metadata;
                    let body = resize_evaluated_patch(&m.uid, m.generation, SystemTime::now());
                    let (patch, ack_rv) = patch_status(&client, &ctx, p, body, attempts).await;
                    let result = patch.acknowledged(ack_rv);
                    done.patch = patch;
                    result
                }
                ResizeVerdict::Unschedulable { message } => {
                    events.record(failed_event(&message));
                    done.message = message;
                    PreemptionResult::Nominated { ack_rv: None }
                }
                ResizeVerdict::Preempt {
                    message,
                    node,
                    victims,
                    clear_nominees,
                } => {
                    events.record(failed_event(&message));
                    done.message = message;
                    let evictor = Evictor {
                        client: &client,
                        ctx: &ctx,
                        component: &component,
                        events: &events,
                    };
                    let Evictions { keys, stopped } =
                        evictor.evict_all(&victims, &node, preemptor, &live).await;
                    if stopped.is_none() {
                        evictor.clear_nominees(&clear_nominees).await;
                    }
                    done.victims_evicted = keys.len() as u64;
                    done.preempted_victims = keys;
                    done.nominated_node = node;
                    stopped.unwrap_or(PreemptionResult::Nominated { ack_rv: None })
                }
            };
            done.preemption = Some((uid, attempt_id, result));
            done
        }
    }
}

/// Counts and applies a finished [`Io::resize_report`].
pub(super) fn on_resize_report_done<C, K>(
    core: &mut SchedulerCore<K>,
    io: &Io<C>,
    stats: &mut RunStats,
    done: ReportDone,
) where
    C: RkClient + Clone + Send + Sync + 'static,
    K: Clock,
{
    if let Some((_, attempt_id, result)) = &done.preemption {
        core.on_resize_done(&done.key, *attempt_id, result);
    }
    if let Some(event) = resize_event(stats, done) {
        io.notify(event);
    }
}

/// Counts a finished report and tells what to notify the observer of.
fn resize_event(stats: &mut RunStats, done: ReportDone) -> Option<SchedulerEvent> {
    let (_, _, result) = done.preemption?;
    let pod = done.key.to_string();
    let preempted = !done.nominated_node.is_empty();
    let event = match (result, done.patch) {
        (PreemptionResult::Cancelled, _) if preempted => {
            stats.preemptions_cancelled += 1;
            SchedulerEvent::PreemptionCancelled { pod }
        }
        (PreemptionResult::Cancelled, _) => {
            stats.obsolete_reports += 1;
            SchedulerEvent::ReportObsolete { pod }
        }
        (PreemptionResult::Failed(message), _) if preempted => {
            stats.preemption_failures += 1;
            SchedulerEvent::PreemptionFailed { pod, message }
        }
        (PreemptionResult::Failed(message), _) => {
            stats.status_patch_failures += 1;
            SchedulerEvent::ReportFailed { pod, message }
        }
        (PreemptionResult::Nominated { .. }, PatchResult::Patched) => {
            stats.status_patches += 1;
            SchedulerEvent::ResizeEvaluated { pod }
        }
        (PreemptionResult::Nominated { .. }, _) if preempted => SchedulerEvent::Preempted {
            pod,
            nominated_node: done.nominated_node,
            victims: done.preempted_victims,
        },
        (PreemptionResult::Nominated { .. }, _) => SchedulerEvent::Unschedulable {
            pod,
            message: done.message,
        },
    };
    Some(event)
}
