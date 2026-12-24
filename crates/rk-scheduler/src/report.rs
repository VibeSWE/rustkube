//! API payloads the scheduler writes: the `pods/binding` body, `core/v1`
//! `Event`s (`Scheduled` / `FailedScheduling`), the strategic-merge
//! `pods/status` patch setting `PodScheduled=False` (`Unschedulable` /
//! `SchedulerError`) guarded by `metadata.uid` + `metadata.resourceVersion`
//! preconditions, and the pure decision helpers for ambiguous-bind
//! reconciliation and obsolete-report detection.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rk_api_core::core_v1::{Binding, Event, EventSource, ObjectReference, Pod};
use rk_api_meta::{ObjectMeta, Time, write_json_string};
use rk_client_api::{
    ClientError, ClientErrorKind, CreateOptions, NamespaceScope, PatchBody, PatchOptions,
    RequestContext, ResourceObject, RkClient,
};
use rk_event_record::{
    BoundedCache, CorrelatorOptions, EventCorrelator, MAX_EVENT_CORRELATOR_ENTRIES,
};
use tokio::sync::mpsc;

use crate::objects::{BindingObject, EventObject};

/// `PodScheduled` condition type.
pub const CONDITION_POD_SCHEDULED: &str = "PodScheduled";
/// `PodReasonUnschedulable`.
pub const REASON_UNSCHEDULABLE: &str = "Unschedulable";
/// `FailedScheduling` event reason.
pub const REASON_FAILED_SCHEDULING: &str = "FailedScheduling";
/// `Scheduled` event reason.
pub const REASON_SCHEDULED: &str = "Scheduled";
/// `Preempted` event reason (recorded on each evicted victim pod).
pub const REASON_PREEMPTED: &str = "Preempted";
/// `SchedulerError` condition reason (bind / internal failure).
pub const REASON_SCHEDULER_ERROR: &str = "SchedulerError";

/// `v1.Binding{ObjectMeta{ns, name, uid, resourceVersion}, Target{Kind: "Node", Name: node}}`.
#[must_use]
pub fn binding_for(pod: &Pod, node: &str) -> BindingObject {
    BindingObject(Binding {
        type_meta: BindingObject::type_meta(),
        metadata: ObjectMeta {
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            resource_version: pod.metadata.resource_version.clone(),
            ..ObjectMeta::default()
        },
        target: ObjectReference {
            kind: "Node".to_owned(),
            name: node.to_owned(),
            ..ObjectReference::default()
        },
    })
}

/// Event type (`Normal` / `Warning`).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum EventType {
    /// `Normal`.
    Normal,
    /// `Warning`.
    Warning,
}

impl EventType {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Warning => "Warning",
        }
    }
}

/// A `core/v1` `Event` about `pod` (`involvedObject` = the pod), named
/// `<pod>.<unique hex>` like `record.EventRecorder`.
#[must_use]
pub fn pod_event(
    pod: &Pod,
    component: &str,
    event_type: EventType,
    reason: &str,
    action: &str,
    message: &str,
    unique: u64,
) -> EventObject {
    let now = Time::from_system_time(SystemTime::now());
    EventObject(Event {
        type_meta: EventObject::type_meta(),
        metadata: ObjectMeta {
            namespace: pod.metadata.namespace.clone(),
            name: format!("{}.{unique:x}", pod.metadata.name),
            ..ObjectMeta::default()
        },
        involved_object: ObjectReference {
            kind: "Pod".to_owned(),
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            api_version: "v1".to_owned(),
            resource_version: pod.metadata.resource_version.clone(),
            ..ObjectReference::default()
        },
        reason: reason.to_owned(),
        message: message.to_owned(),
        source: EventSource {
            component: component.to_owned(),
            host: String::new(),
        },
        first_timestamp: now,
        last_timestamp: now,
        count: 1,
        type_: event_type.as_str().to_owned(),
        action: action.to_owned(),
        reporting_component: component.to_owned(),
        ..Event::default()
    })
}

/// `true` when `pod` already carries `PodScheduled=False/Unschedulable` with
/// `message` (upstream skips the redundant status patch).
#[must_use]
pub fn has_unschedulable_condition(pod: &Pod, message: &str) -> bool {
    has_pod_scheduled_false(pod, REASON_UNSCHEDULABLE, message)
}

/// `true` when `pod` already carries `PodScheduled=False` with `reason` and
/// `message`.
#[must_use]
pub fn has_pod_scheduled_false(pod: &Pod, reason: &str, message: &str) -> bool {
    pod.status.conditions.iter().any(|c| {
        c.type_ == CONDITION_POD_SCHEDULED
            && c.status == "False"
            && c.reason == reason
            && c.message == message
    })
}

/// Strategic-merge patch body for `pods/status` (conditions merge on
/// `type`): `PodScheduled=False`, `reason`, `message`, with optional
/// `status.nominatedNodeName` update (`Some(name)` to set, `Some("")` to clear,
/// `None` to leave untouched) and `metadata.uid` + `metadata.resourceVersion`
/// preconditions.
#[must_use]
pub fn pod_status_patch_with_nomination(
    uid: &str,
    resource_version: &str,
    generation: i64,
    reason: &str,
    message: &str,
    nominated_node: Option<&str>,
    now: SystemTime,
) -> Vec<u8> {
    let change = NotScheduled {
        reason,
        message,
        nominated_node,
        clear_extra_node_allocatable: false,
    };
    not_scheduled_patch((uid, resource_version, generation), &change, now)
}

/// What a scheduling failure changes in the pod status.
#[derive(Copy, Clone, Debug)]
pub(crate) struct NotScheduled<'a> {
    /// `PodScheduled=False` reason.
    pub(crate) reason: &'a str,
    /// `PodScheduled=False` message.
    pub(crate) message: &'a str,
    /// New `status.nominatedNodeName` (`Some("")` clears it).
    pub(crate) nominated_node: Option<&'a str>,
    /// Remove `status.extraNodeAllocatableResources`.
    pub(crate) clear_extra_node_allocatable: bool,
}

/// The [`NotScheduled`] patch of the pod `(uid, resourceVersion,
/// generation)`; the first two are preconditions.
pub(crate) fn not_scheduled_patch(
    (uid, resource_version, generation): (&str, &str, i64),
    change: &NotScheduled<'_>,
    now: SystemTime,
) -> Vec<u8> {
    let extra = change.nominated_node.map_or(0, |n| 32 + n.len());
    let mut out =
        Vec::with_capacity(288 + change.message.len() + uid.len() + resource_version.len() + extra);
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#","resourceVersion":"#);
    write_json_string(resource_version, &mut out);
    out.extend_from_slice(br#"},"status":{"#);
    if let Some(node) = change.nominated_node {
        out.extend_from_slice(br#""nominatedNodeName":"#);
        write_json_string(node, &mut out);
        out.push(b',');
    }
    if change.clear_extra_node_allocatable {
        // A map list without a patch strategy: a strategic merge replaces it.
        out.extend_from_slice(br#""extraNodeAllocatableResources":[],"#);
    }
    out.extend_from_slice(
        br#""conditions":[{"type":"PodScheduled","status":"False","observedGeneration":"#,
    );
    out.extend_from_slice(generation.to_string().as_bytes());
    out.extend_from_slice(br#","reason":"#);
    write_json_string(change.reason, &mut out);
    out.extend_from_slice(br#","message":"#);
    write_json_string(change.message, &mut out);
    out.extend_from_slice(br#","lastProbeTime":null,"lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(&mut out);
    out.extend_from_slice(br#""}]}}"#);
    out
}

/// `v1.SchedulerEvaluationCompleted` pod condition type: the scheduler is
/// done with a deferred resize of the pod.
pub const CONDITION_SCHEDULER_EVALUATION_COMPLETED: &str = "SchedulerEvaluationCompleted";
/// `v1.PodReasonDeferredPodResize`.
pub const REASON_DEFERRED_POD_RESIZE: &str = "DeferredPodResize";

/// Strategic-merge patch body for the `pods/status` of a deferred resize that
/// fits its node: `SchedulerEvaluationCompleted=True` for `generation`, with a
/// `metadata.uid` precondition. There is none on the resourceVersion: a
/// condition of an older generation counts for nothing.
#[must_use]
pub fn resize_evaluated_patch(uid: &str, generation: i64, now: SystemTime) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + uid.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(br#"},"status":{"conditions":[{"type":"#);
    write_json_string(CONDITION_SCHEDULER_EVALUATION_COMPLETED, &mut out);
    out.extend_from_slice(br#","status":"True","observedGeneration":"#);
    out.extend_from_slice(generation.to_string().as_bytes());
    out.extend_from_slice(br#","reason":"#);
    write_json_string(REASON_DEFERRED_POD_RESIZE, &mut out);
    out.extend_from_slice(br#","lastProbeTime":null,"lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(&mut out);
    out.extend_from_slice(br#""}]}}"#);
    out
}

/// Upstream `DisruptionTarget` condition reason set on scheduler-preempted
/// victims.
pub const REASON_PREEMPTION_BY_SCHEDULER: &str = "PreemptionByScheduler";

/// Strategic-merge patch body for a victim's `pods/status` adding
/// `DisruptionTarget=True` (reason `PreemptionByScheduler`) before its
/// deletion, with a `metadata.uid` precondition.
#[must_use]
pub fn disruption_target_patch(uid: &str, scheduler: &str, now: SystemTime) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + uid.len() + scheduler.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    out.extend_from_slice(
        br#"},"status":{"conditions":[{"type":"DisruptionTarget","status":"True","reason":"#,
    );
    write_json_string(REASON_PREEMPTION_BY_SCHEDULER, &mut out);
    out.extend_from_slice(br#","message":"#);
    write_json_string(
        &format!("{scheduler}: preempting to accommodate a higher priority pod"),
        &mut out,
    );
    out.extend_from_slice(br#","lastTransitionTime":""#);
    Time::from_system_time(now).write_rfc3339(&mut out);
    out.extend_from_slice(br#""}]}}"#);
    out
}

/// Strategic-merge patch body for `pods/status` clearing a stale
/// `status.nominatedNodeName` (e.g. once the pod has been bound).
#[must_use]
pub fn clear_nominated_node_patch(uid: &str, resource_version: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(96 + uid.len() + resource_version.len());
    out.extend_from_slice(br#"{"metadata":{"uid":"#);
    write_json_string(uid, &mut out);
    if !resource_version.is_empty() {
        out.extend_from_slice(br#","resourceVersion":"#);
        write_json_string(resource_version, &mut out);
    }
    out.extend_from_slice(br#"},"status":{"nominatedNodeName":""}}"#);
    out
}

/// Strategic-merge patch body for `pods/status` (conditions merge on
/// `type`): `PodScheduled=False`, `reason`, `message`, with
/// `metadata.uid` + `metadata.resourceVersion` preconditions so the
/// apiserver rejects (`409 Conflict`) a patch computed from a stale or
/// recreated pod.
#[must_use]
pub fn pod_scheduled_false_patch(
    uid: &str,
    resource_version: &str,
    generation: i64,
    reason: &str,
    message: &str,
    now: SystemTime,
) -> Vec<u8> {
    pod_status_patch_with_nomination(
        uid,
        resource_version,
        generation,
        reason,
        message,
        None,
        now,
    )
}

/// [`pod_scheduled_false_patch`] with reason `Unschedulable`.
#[must_use]
pub fn unschedulable_status_patch(pod: &Pod, message: &str, now: SystemTime) -> Vec<u8> {
    pod_scheduled_false_patch(
        &pod.metadata.uid,
        &pod.metadata.resource_version,
        pod.metadata.generation,
        REASON_UNSCHEDULABLE,
        message,
        now,
    )
}

/// `true` while a status report computed from `reported` still applies to
/// the cached `current` pod: same UID, same `resourceVersion`, still
/// unassigned. Otherwise the report is obsolete and must be dropped.
#[must_use]
pub fn report_is_current(current: Option<&Pod>, reported: &Pod) -> bool {
    current.is_some_and(|c| {
        c.metadata.uid == reported.metadata.uid
            && c.metadata.resource_version == reported.metadata.resource_version
            && c.spec.node_name.is_empty()
    })
}

/// `true` when a failed `pods/binding` call may still have been persisted,
/// so its outcome must be reconciled with a `GET` of the pod instead of
/// releasing the assumption immediately:
///
/// * transport, timeout, cancellation and stream-closure errors (the request
///   may have reached the apiserver);
/// * **response decode** errors ([`ClientErrorKind::Codec`]: the binding
///   was sent, only its `Status` reply could not be decoded);
/// * `429` and **every** `5xx` status (`500..=599`), including codes with an
///   unrecognized reason such as a proxy's `502 Bad Gateway`.
///
/// Only request-side argument errors and definite `4xx` rejections (e.g.
/// `409 Conflict`, `404`) are unambiguous failures.
#[must_use]
pub fn bind_error_is_ambiguous(e: &ClientError) -> bool {
    match e.kind() {
        ClientErrorKind::InvalidArgument => false,
        ClientErrorKind::Transport
        | ClientErrorKind::Codec
        | ClientErrorKind::Timeout
        | ClientErrorKind::Cancelled
        | ClientErrorKind::StreamClosed => true,
        ClientErrorKind::ApiStatus => {
            e.is_retryable() || e.status_code().is_some_and(|c| (500..=599).contains(&c))
        }
    }
}

/// Result of reconciling an ambiguous `pods/binding` error
/// ([`bind_error_is_ambiguous`]: the bind may or may not have been
/// persisted).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum BindVerdict {
    /// The pod (same UID) is bound to the chosen node: the bind landed.
    Bound,
    /// The pod (same UID) is bound to another node: a competing bind won, so
    /// this attempt's node assumption must be dropped while preserving the
    /// running pod's claim reservations.
    BoundElsewhere,
    /// Definitely not bound to any node and never will be by this request
    /// (gone, recreated, terminating / terminal): forget assumption and claims.
    NotBound,
    /// Could not observe the pod, or the same UID is still pending (the
    /// request may yet commit): keep the assumption until the TTL.
    Unknown,
}

/// Decides an ambiguous bind from a fresh `GET` of the pod (`None` = `404`).
///
/// If the same pod UID is already bound to another node, returns
/// [`BindVerdict::BoundElsewhere`] so the caller drops only its own node
/// assumption without rolling back the running pod's DRA claim reservations
/// (matching the expiry path).
///
/// If the same pod UID is still observed pending (`spec.nodeName` empty, not
/// deleting, not terminal), the in-flight `pods/binding` request may still
/// commit on the apiserver: classify as [`BindVerdict::Unknown`] so the bind
/// ticket keeps reconciling rather than prematurely rolling back DRA claims.
#[must_use]
pub fn bind_verdict(observed: Option<&Pod>, uid: &str, node: &str) -> BindVerdict {
    match observed {
        Some(p) if p.metadata.uid == uid && p.spec.node_name == node => BindVerdict::Bound,
        Some(p) if p.metadata.uid == uid && !p.spec.node_name.is_empty() => {
            BindVerdict::BoundElsewhere
        }
        Some(p)
            if p.metadata.uid == uid
                && p.spec.node_name.is_empty()
                && p.metadata.deletion_timestamp.is_none()
                && !matches!(p.status.phase.as_str(), "Succeeded" | "Failed") =>
        {
            BindVerdict::Unknown
        }
        _ => BindVerdict::NotBound,
    }
}

/// Default burst size for [`EventSourceObjectSpamFilter`] (upstream
/// `client-go/tools/record/events_cache.go:43` `defaultSpamBurst`).
pub const DEFAULT_EVENT_SPAM_BURST: u32 = 25;
/// Default refill rate for [`EventSourceObjectSpamFilter`]: 1 event per 300s
/// (upstream `client-go/tools/record/events_cache.go:44` `defaultSpamQPS`).
pub const DEFAULT_EVENT_SPAM_QPS: f64 = 1.0 / 300.0;
/// Bounded async queue capacity for decoupled scheduler Event recording.
pub(crate) const EVENT_RECORDER_QUEUE_CAPACITY: usize = 1024;
/// Graceful drain window for queued Events during scheduler shutdown.
pub(crate) const EVENT_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct SpamEventKey {
    component: String,
    host: String,
    kind: String,
    namespace: String,
    name: String,
    uid: String,
    api_version: String,
    event_type: String,
}

impl SpamEventKey {
    fn from_event(ev: &Event) -> Self {
        Self {
            component: ev.source.component.clone(),
            host: ev.source.host.clone(),
            kind: ev.involved_object.kind.clone(),
            namespace: ev.involved_object.namespace.clone(),
            name: ev.involved_object.name.clone(),
            uid: ev.involved_object.uid.clone(),
            api_version: ev.involved_object.api_version.clone(),
            event_type: ev.type_.clone(),
        }
    }
}

#[derive(Clone, Debug)]
struct SpamBucket {
    tokens: f64,
    last_refill: tokio::time::Instant,
}

/// Upstream `client-go/tools/record.EventSourceObjectSpamFilter`
/// (`client-go/tools/record/events_cache.go:43-152,514`): per-source+object
/// token bucket with burst 25 and refill rate 1 token per 300 seconds.
#[derive(Debug)]
pub struct EventSourceObjectSpamFilter {
    burst: f64,
    qps: f64,
    buckets: BoundedCache<SpamEventKey, SpamBucket>,
}

impl Default for EventSourceObjectSpamFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl EventSourceObjectSpamFilter {
    /// Creates an [`EventSourceObjectSpamFilter`] with upstream defaults
    /// (`maxLruCacheEntries = 4096`, `defaultSpamBurst = 25`,
    /// `defaultSpamQPS = 1/300`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            MAX_EVENT_CORRELATOR_ENTRIES,
            DEFAULT_EVENT_SPAM_BURST,
            DEFAULT_EVENT_SPAM_QPS,
        )
    }

    /// Creates a spam filter with explicit LRU capacity, burst and QPS.
    #[must_use]
    pub fn with_limits(max_entries: usize, burst: u32, qps: f64) -> Self {
        Self {
            burst: f64::from(burst),
            qps: qps.max(0.0),
            buckets: BoundedCache::new(max_entries),
        }
    }

    /// Returns `true` when `event` exceeds the per-(source, object, type)
    /// token bucket and MUST be suppressed (`events_cache.go:128-152`).
    pub fn filter(&mut self, event: &Event, now: tokio::time::Instant) -> bool {
        let key = SpamEventKey::from_event(event);
        let mut bucket = self.buckets.get(&key).cloned().unwrap_or(SpamBucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.qps).min(self.burst);
        bucket.last_refill = now;
        let filtered = if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            false
        } else {
            true
        };
        self.buckets.insert(key, bucket);
        filtered
    }
}

/// Bounded non-blocking handle used by the scheduler loop and report tasks to
/// enqueue `core/v1` [`Event`]s onto the asynchronous [`EventCorrelator`]
/// background recorder task. Never stalls scheduling or status patching.
#[derive(Clone, Debug)]
pub(crate) struct EventRecorder {
    tx: mpsc::Sender<EventObject>,
    failures: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
}

impl EventRecorder {
    /// Creates a bounded [`EventRecorder`] and its draining receiver.
    #[must_use]
    pub(crate) fn channel(capacity: usize) -> (Self, mpsc::Receiver<EventObject>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (
            Self {
                tx,
                failures: Arc::new(AtomicU64::new(0)),
                pending: Arc::new(AtomicU64::new(0)),
            },
            rx,
        )
    }

    /// Enqueues `event` without awaiting. Best-effort: drops and bumps the
    /// failure counter if the bounded channel is full or closed.
    pub(crate) fn record(&self, event: EventObject) {
        self.pending.fetch_add(1, Ordering::AcqRel);
        if self.tx.try_send(event).is_err() {
            self.pending.fetch_sub(1, Ordering::AcqRel);
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Shared failure counter updated by both enqueue drops and sink write
    /// failures.
    #[must_use]
    pub(crate) fn failures_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.failures)
    }

    /// Shared counter of accepted Events not yet completed or spam-suppressed
    /// by the background sink.
    #[must_use]
    pub(crate) fn pending_counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.pending)
    }

    /// Current failure count.
    #[must_use]
    pub(crate) fn failures(&self) -> u64 {
        self.failures.load(Ordering::Relaxed)
    }
}

/// Drains the bounded asynchronous Event queue into `client` until every
/// sender is dropped, deduplicating repeated identical events into a single
/// server-side `Event` via [`EventCorrelator`] (`client-go/tools/record`
/// `event.go:294-352`, `events_cache.go:327-387`) and enforcing per-object
/// burst limits via [`EventSourceObjectSpamFilter`].
pub(crate) async fn run_event_recorder<C: RkClient>(
    client: C,
    ctx: RequestContext,
    mut rx: mpsc::Receiver<EventObject>,
    failures: Arc<AtomicU64>,
    pending: Arc<AtomicU64>,
) {
    let create_opts = CreateOptions::default();
    let patch_opts = PatchOptions::default();
    let mut spam_filter = EventSourceObjectSpamFilter::new();
    let mut correlator = EventCorrelator::with_options(CorrelatorOptions {
        burst_size: u32::MAX,
        ..CorrelatorOptions::default()
    });
    while let Some(ev) = rx.recv().await {
        // Upstream `client-go/tools/record/events_cache.go:514-518`: aggregate
        // and observe/count BEFORE checking the spam filter so suppressed
        // observations still advance the cached count when tokens later refill.
        let Some(mut correlated) = correlator.correlate(ev.0) else {
            pending.fetch_sub(1, Ordering::AcqRel);
            continue;
        };
        if spam_filter.filter(&correlated.event, tokio::time::Instant::now()) {
            // Deliberate spam suppression is not a failure.
            pending.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let saved = if let Some(patch_bytes) = correlated.patch {
            let ns = NamespaceScope::namespaced(correlated.event.metadata.namespace.clone());
            let name = correlated.event.metadata.name.clone();
            let patch_res = client
                .patch_typed::<EventObject>(
                    &ctx,
                    ns,
                    &name,
                    PatchBody::merge_patch(patch_bytes),
                    &patch_opts,
                )
                .await;
            match patch_res {
                Ok(ev) => Ok(ev),
                // Upstream `event.go:343`: if the cached Event was deleted /
                // TTL-expired (or the initial create failed), clear RV and
                // re-create it.
                Err(e) if e.is_not_found() => {
                    correlated.event.type_meta = EventObject::type_meta();
                    correlated.event.metadata.resource_version.clear();
                    let obj = EventObject(correlated.event);
                    client.create_typed(&ctx, &obj, &create_opts).await
                }
                Err(e) => Err(e),
            }
        } else {
            correlated.event.type_meta = EventObject::type_meta();
            let obj = EventObject(correlated.event);
            client.create_typed(&ctx, &obj, &create_opts).await
        };
        match saved {
            Ok(ev) => correlator.update_state(correlated.key, &ev.0),
            Err(_) => {
                failures.fetch_add(1, Ordering::Relaxed);
            }
        }
        pending.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Waits up to `timeout` for the background Event recorder task to flush its
/// remaining queued Events after senders drop, then aborts it if the sink is
/// hung so scheduler shutdown stays bounded. Any accepted Events left
/// unfinished due to drain timeout or recorder failure are folded into
/// `failures` (deliberate spam suppression is already excluded).
pub(crate) async fn drain_event_recorder(
    mut task: tokio::task::JoinHandle<()>,
    timeout: Duration,
    failures: &AtomicU64,
    pending: &AtomicU64,
) {
    let unfinished = match tokio::time::timeout(timeout, &mut task).await {
        Ok(Ok(()) | Err(_)) => pending.swap(0, Ordering::AcqRel),
        Err(_) => {
            task.abort();
            drop(task.await);
            pending.swap(0, Ordering::AcqRel)
        }
    };
    if unfinished > 0 {
        failures.fetch_add(unfinished, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn spam_filter_enforces_burst_and_refills_over_time() {
        let mut filter = EventSourceObjectSpamFilter::with_limits(16, 3, 1.0 / 60.0);
        let mut pod = Pod::default();
        pod.metadata.namespace = "default".to_owned();
        pod.metadata.name = "p1".to_owned();
        pod.metadata.uid = "u1".to_owned();
        let ev = pod_event(
            &pod,
            "default-scheduler",
            EventType::Warning,
            REASON_FAILED_SCHEDULING,
            "Scheduling",
            "0/1 nodes are available",
            1,
        )
        .0;
        let t0 = tokio::time::Instant::now();
        assert!(!filter.filter(&ev, t0));
        assert!(!filter.filter(&ev, t0));
        assert!(!filter.filter(&ev, t0));
        assert!(
            filter.filter(&ev, t0),
            "4th event in same instant must be suppressed"
        );
        // Advancing 60s refills 1 token.
        let t1 = t0 + Duration::from_secs(60);
        assert!(!filter.filter(&ev, t1), "token refilled after 60s");
        assert!(filter.filter(&ev, t1), "bucket empty again");
    }
}
