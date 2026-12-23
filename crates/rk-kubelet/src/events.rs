//! `v1/Event` emission (`Pulling`, `Pulled`, `Created`, `Started`, `Killing`,
//! `Unhealthy`, `BackOff`, `FailedSync`, …), best-effort like upstream's
//! `EventRecorder`: an event write failure never fails a pod sync.
//!
//! Events are **legacy core/v1** events exactly like upstream's
//! `client-go/tools/record` (`firstTimestamp` / `lastTimestamp` / `count`,
//! zero `eventTime`, `reportingComponent` / `reportingInstance`), which every
//! stock API server accepts: `pkg/apis/core/validation/events.go` only
//! demands `action` (and friends) for *new-style* events with `eventTime`
//! set, and checks `involvedObject.namespace` against the event namespace —
//! see [`validate_legacy_event`].
//!
//! Repeats are folded like upstream's `EventCorrelator`, through the shared
//! [`rk_event_record::EventCorrelator`] (also used by the controller-manager): an
//! identical event PATCHes the already-sent event's `count` / `lastTimestamp`
//! instead of creating another (recreating it if it was deleted meanwhile), and many
//! similar messages for one object and reason fold into one
//! `(combined from similar events): …` event. Upstream's spam filter applies too:
//! one source may send 25 events about one object and type, then one per 5 minutes
//! of the kubelet clock; a skipped event is neither created nor patched, but still
//! counts toward the `count` of the next one that gets through.
//!
//! F-349: like upstream's recorder (`client-go/tools/record/event.go`
//! `generateEvent` / `ActionOrDrop` and the sink watcher's serial
//! `recordToSink`), [`EventRecorder::record`] never waits for delivery. The
//! event (its timestamps and the spam filter's clock reading) is captured
//! when it is recorded and queued in call order on a bounded FIFO
//! ([`MAX_QUEUED_EVENTS`]; a full queue drops and counts it, never blocking
//! the caller); one writer per recorder correlates, writes and updates the
//! correlator's cache serially, so a slow API delays no pod work and a
//! later write never overtakes an earlier one.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_client_api::{
    ClientError, CreateOptions, NamespaceScope, PatchBody, PatchOptions, PatchType, RequestContext,
    RkClient,
};
use rk_event_record::{CorrelatedEvent, CorrelatorOptions, EventCorrelator, PassiveClock};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::api::{Typed, system_time_ns, to_time};
use crate::clock::SharedClock;

/// Bounded capacity of the async event recording queue.
pub const EVENT_QUEUE_CAPACITY: usize = MAX_QUEUED_EVENTS;

/// Maximum time [`EventRecorder::shutdown`] waits for queued events to flush.
const SHUTDOWN_FLUSH_GRACE: Duration = Duration::from_secs(2);

/// Event reasons emitted by the kubelet.
pub mod reason {
    /// Image pull started.
    pub const PULLING: &str = "Pulling";
    /// Image pulled / already present.
    pub const PULLED: &str = "Pulled";
    /// Container created.
    pub const CREATED: &str = "Created";
    /// Container started.
    pub const STARTED: &str = "Started";
    /// Container being stopped.
    pub const KILLING: &str = "Killing";
    /// F-303: an adopted container is not (provably) confined by its
    /// requested `Localhost` `AppArmor` profile and is stopped.
    pub const APPARMOR_NOT_ENFORCED: &str = "AppArmorNotEnforced";
    /// F-301: a container start was refused because its `hostPath` device
    /// bind needs the device cgroup program, which the runtime could not
    /// attach (Warning; the container waits in `CreateContainerError`).
    pub const DEVICE_CGROUP_UNAVAILABLE: &str = "DeviceCgroupUnavailable";
    /// Probe failure.
    pub const UNHEALTHY: &str = "Unhealthy";
    /// Probe succeeded with a warning (upstream `ContainerProbeWarning`:
    /// an HTTP probe that stopped at a redirect to another host).
    pub const PROBE_WARNING: &str = "ProbeWarning";
    /// Back-off restarting / pulling.
    pub const BACKOFF: &str = "BackOff";
    /// Generic failure (`Failed`: image pull, create, start).
    pub const FAILED: &str = "Failed";
    /// Pod sync error.
    pub const FAILED_SYNC: &str = "FailedSync";
    /// Volume setup error.
    pub const FAILED_MOUNT: &str = "FailedMount";
    /// CSI node expansion (`NodeExpandVolume`) succeeded.
    pub const FILE_SYSTEM_RESIZE_SUCCESSFUL: &str = "FileSystemResizeSuccessful";
    /// CSI node expansion skipped (read-only publication).
    pub const FILE_SYSTEM_RESIZE_FAILED: &str = "FileSystemResizeFailed";
    /// CSI node expansion of a running pod's volume failed.
    pub const VOLUME_RESIZE_FAILED: &str = "VolumeResizeFailed";
    /// The pod network is not ready (no CNI `ADD` attempted).
    pub const NETWORK_NOT_READY: &str = "NetworkNotReady";
    /// F-208: NetworkPolicy enforcement was lost while this pod's network
    /// was already attached; its bridged traffic is not filtered until the
    /// pod is recreated (also recorded once on the node, naming the pods).
    pub const NETWORK_POLICY_NOT_ENFORCED: &str = "NetworkPolicyNotEnforced";
    /// Sandbox / network setup error.
    pub const FAILED_CREATE_SANDBOX: &str = "FailedCreatePodSandBox";
    /// A `ResourceClaim` of the pod could not be prepared.
    pub const FAILED_PREPARE_DYNAMIC_RESOURCES: &str = "FailedPrepareDynamicResources";
    /// `postStart` hook failed.
    pub const FAILED_POST_START_HOOK: &str = "FailedPostStartHook";
    /// `preStop` hook failed.
    pub const FAILED_PRE_STOP_HOOK: &str = "FailedPreStopHook";
    /// Sandbox stopped / vanished and is being recreated.
    pub const SANDBOX_CHANGED: &str = "SandboxChanged";
    /// Stopping / removing pod resources failed.
    pub const FAILED_KILL_POD: &str = "FailedKillPod";
    /// Node registered.
    pub const REGISTERED_NODE: &str = "RegisteredNode";
    /// Kubelet started.
    pub const STARTING: &str = "Starting";
    /// Pod admission rejected because `metadata.labels["kubernetes.io/os"]` does not match node OS
    /// (upstream `pkg/kubelet/lifecycle/predicate.go:44`).
    pub const POD_OS_SELECTOR_NODE_LABEL_DOES_NOT_MATCH: &str =
        "PodOSSelectorNodeLabelDoesNotMatch";
    /// Pod admission rejected because `spec.os.name` does not match node OS
    /// (upstream `pkg/kubelet/lifecycle/predicate.go:48`).
    pub const POD_OS_NOT_SUPPORTED: &str = "PodOSNotSupported";
    /// Pod rejected because the node's CSI volume attachment limit was
    /// exceeded (`VolumeAttachment.status.attachError.errorCode ==
    /// RESOURCE_EXHAUSTED`, upstream `MutableCSINodeAllocatableCount`).
    pub const VOLUME_ATTACHMENT_LIMIT_EXCEEDED: &str = "VolumeAttachmentLimitExceeded";
}

/// `Normal` / `Warning`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventType {
    /// Informational.
    Normal,
    /// Something went wrong.
    Warning,
}

impl EventType {
    /// API string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "Normal",
            Self::Warning => "Warning",
        }
    }
}

/// Object an event is about.
#[derive(Clone, Debug, Default)]
pub struct EventTarget {
    /// Kind (`Pod` / `Node`).
    pub kind: &'static str,
    /// Namespace (`default` for cluster-scoped objects, like upstream).
    pub namespace: String,
    /// Name.
    pub name: String,
    /// UID.
    pub uid: String,
    /// `spec.containers{name}` / `spec.initContainers{name}`.
    pub field_path: String,
}

impl EventTarget {
    /// A pod (optionally narrowed to one container).
    #[must_use]
    pub fn pod(pod: &v1::Pod, field_path: impl Into<String>) -> Self {
        Self {
            kind: "Pod",
            namespace: pod.metadata.namespace.clone(),
            name: pod.metadata.name.clone(),
            uid: pod.metadata.uid.clone(),
            field_path: field_path.into(),
        }
    }

    /// The node.
    #[must_use]
    pub fn node(name: &str, uid: &str) -> Self {
        Self {
            kind: "Node",
            namespace: "default".to_owned(),
            name: name.to_owned(),
            uid: uid.to_owned(),
            field_path: String::new(),
        }
    }
}

/// Most events queued for delivery (client-go `maxQueuedEvents`); more are
/// dropped and counted ([`EventRecorder::dropped`]).
pub const MAX_QUEUED_EVENTS: usize = 1000;

/// One entry of the delivery FIFO.
#[derive(Debug)]
enum Queued {
    /// An event built when recorded, with the spam filter's clock reading
    /// then (ns since the Unix epoch).
    Event { ev: Box<v1::Event>, at_ns: u64 },
    /// Answered once every earlier entry was processed.
    Flush(oneshot::Sender<()>),
    /// Drain buffered entries and stop the writer task.
    Shutdown,
}

/// The serial writer's state: correlation, writes and cache updates happen
/// only on the recorder's single writer task, in queue order.
#[derive(Debug)]
struct Sink<C> {
    client: Arc<C>,
    ctx: RequestContext,
    sent: AtomicU64,
    failed: AtomicU64,
    /// The spam filter's clock: the recording time of the event being
    /// correlated ([`SpamClock`]).
    spam_now: Arc<AtomicU64>,
    correlator: Mutex<EventCorrelator>,
}

/// Best-effort asynchronous, bounded-queue event recorder over [`RkClient`]
/// (module docs).
#[derive(Debug)]
pub struct EventRecorder<C> {
    sink: Arc<Sink<C>>,
    host: String,
    clock: SharedClock,
    seq: AtomicU64,
    dropped: AtomicU64,
    capacity: usize,
    closed: AtomicBool,
    /// The delivery FIFO, created with its writer task on first use (or [`Self::start`]).
    queue: OnceLock<mpsc::Sender<Queued>>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl<C: RkClient + 'static> EventRecorder<C> {
    /// New recorder reporting as `kubelet` on `host`.
    #[must_use]
    pub fn new(client: Arc<C>, ctx: RequestContext, host: &str, clock: SharedClock) -> Self {
        Self::with_capacity(client, ctx, host, clock, MAX_QUEUED_EVENTS)
    }

    /// New recorder with an explicit bounded channel capacity (exposed for tests).
    #[must_use]
    pub fn with_capacity(
        client: Arc<C>,
        ctx: RequestContext,
        host: &str,
        clock: SharedClock,
        capacity: usize,
    ) -> Self {
        let spam_now = Arc::new(AtomicU64::new(0));
        Self {
            sink: Arc::new(Sink {
                client,
                ctx,
                sent: AtomicU64::new(0),
                failed: AtomicU64::new(0),
                correlator: Mutex::new(EventCorrelator::with_options(CorrelatorOptions {
                    clock: Some(Arc::new(SpamClock(Arc::clone(&spam_now)))),
                    ..CorrelatorOptions::default()
                })),
                spam_now,
            }),
            host: host.to_owned(),
            clock,
            seq: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            capacity: capacity.max(1),
            closed: AtomicBool::new(false),
            queue: OnceLock::new(),
            task: Mutex::new(None),
        }
    }

    /// Starts the background sink task if it has not been started yet, has not
    /// been shut down, and a Tokio runtime is active (idempotent).
    pub fn start(&self) -> bool {
        self.queue().is_some()
    }

    /// `(sent, failed)` counters.
    #[must_use]
    pub fn counters(&self) -> (u64, u64) {
        (
            self.sink.sent.load(Ordering::Relaxed),
            self.sink.failed.load(Ordering::Relaxed),
        )
    }

    /// Events dropped because the delivery queue was full (or no runtime
    /// could run its writer).
    #[must_use]
    pub fn dropped(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    /// Builds the event object (exposed for tests).
    #[must_use]
    pub fn build(
        &self,
        target: &EventTarget,
        ty: EventType,
        reason: &str,
        message: &str,
    ) -> v1::Event {
        self.build_at(self.clock.now(), target, ty, reason, message)
    }

    fn build_at(
        &self,
        now: std::time::SystemTime,
        target: &EventTarget,
        ty: EventType,
        reason: &str,
        message: &str,
    ) -> v1::Event {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut ev = v1::Event::default();
        ev.metadata.name = format!("{}.{:x}{seq:x}", target.name, system_time_ns(now));
        ev.metadata.namespace.clone_from(&target.namespace);
        ev.involved_object = v1::ObjectReference {
            kind: target.kind.to_owned(),
            namespace: if target.kind == "Pod" {
                target.namespace.clone()
            } else {
                String::new()
            },
            name: target.name.clone(),
            uid: target.uid.clone(),
            api_version: "v1".to_owned(),
            field_path: target.field_path.clone(),
            ..v1::ObjectReference::default()
        };
        reason.clone_into(&mut ev.reason);
        // `action` is always set (bounded to the 128-byte API limit), so the
        // event validates even if a server or client stamps `eventTime`.
        event_action(reason).clone_into(&mut ev.action);
        message.clone_into(&mut ev.message);
        ev.source = v1::EventSource {
            component: "kubelet".to_owned(),
            host: self.host.clone(),
        };
        ev.first_timestamp = to_time(now);
        ev.last_timestamp = to_time(now);
        // Legacy event: `eventTime` stays zero (a set `eventTime` would make
        // the API server require `action` / `reportingController`).
        ev.count = 1;
        ty.as_str().clone_into(&mut ev.type_);
        "kubelet".clone_into(&mut ev.reporting_component);
        ev.reporting_instance.clone_from(&self.host);
        ev
    }

    /// Records an event without waiting for its delivery (module docs):
    /// built now, queued in call order, dropped (and counted) when the queue
    /// is full. A repeat of an event already sent updates that event, and one
    /// the spam filter skips is not sent at all, like upstream's
    /// `recordToSink` (`client-go/tools/record/event.go`).
    pub async fn record(&self, target: &EventTarget, ty: EventType, reason: &str, message: &str) {
        self.enqueue(target, ty, reason, message);
    }

    /// [`Self::record`] from synchronous code.
    pub fn enqueue(&self, target: &EventTarget, ty: EventType, reason: &str, message: &str) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        let now = self.clock.now();
        let ev = Box::new(self.build_at(now, target, ty, reason, message));
        let at_ns = system_time_ns(now);
        let sent = self
            .queue()
            .is_some_and(|q| q.try_send(Queued::Event { ev, at_ns }).is_ok());
        if !sent {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Waits until every event recorded before this call was processed
    /// (written, skipped or failed).
    pub async fn flush(&self) {
        let Some(q) = self.queue() else {
            return;
        };
        let (done, processed) = oneshot::channel();
        if q.send(Queued::Flush(done)).await.is_ok() {
            processed.await.unwrap_or_default();
        }
    }

    /// Gracefully flushes buffered events (bounded by [`SHUTDOWN_FLUSH_GRACE`])
    /// and stops the background sink task.
    pub async fn shutdown(&self) {
        let task = {
            let mut guard = self.task.lock().unwrap_or_else(PoisonError::into_inner);
            self.closed.store(true, Ordering::Release);
            guard.take()
        };
        let Some(mut task) = task else {
            return;
        };
        let now = tokio::time::Instant::now();
        let deadline = now + SHUTDOWN_FLUSH_GRACE;
        if let Some(q) = self.queue.get() {
            let send_deadline = deadline.min(now + Duration::from_millis(200));
            drop(tokio::time::timeout_at(send_deadline, q.send(Queued::Shutdown)).await);
        }
        if tokio::time::timeout_at(deadline, &mut task).await.is_err() {
            task.abort();
            drop(task.await);
        }
    }

    /// The delivery FIFO, starting its writer on the current Tokio runtime
    /// on first use (`None` outside a runtime or after [`Self::shutdown`]).
    fn queue(&self) -> Option<&mpsc::Sender<Queued>> {
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        if let Some(q) = self.queue.get() {
            return Some(q);
        }
        let rt = tokio::runtime::Handle::try_current().ok()?;
        let mut task_guard = self.task.lock().unwrap_or_else(PoisonError::into_inner);
        if self.closed.load(Ordering::Acquire) {
            return None;
        }
        Some(self.queue.get_or_init(|| {
            let (tx, rx) = mpsc::channel(self.capacity);
            *task_guard = Some(rt.spawn(Arc::clone(&self.sink).run(rx)));
            tx
        }))
    }
}

impl<C: RkClient + 'static> Sink<C> {
    /// The single writer: processes the FIFO in order until shutdown or the
    /// recorder is dropped.
    async fn run(self: Arc<Self>, mut rx: mpsc::Receiver<Queued>) {
        while let Some(q) = rx.recv().await {
            match q {
                Queued::Event { ev, at_ns } => Box::pin(self.write(*ev, at_ns)).await,
                Queued::Flush(done) => done.send(()).unwrap_or_default(),
                Queued::Shutdown => {
                    // Drain any events already buffered ahead of shutdown.
                    while let Ok(queued) = rx.try_recv() {
                        match queued {
                            Queued::Event { ev, at_ns } => Box::pin(self.write(*ev, at_ns)).await,
                            Queued::Flush(done) => done.send(()).unwrap_or_default(),
                            Queued::Shutdown => {}
                        }
                    }
                    break;
                }
            }
        }
    }

    fn correlator(&self) -> MutexGuard<'_, EventCorrelator> {
        self.correlator
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    async fn write(&self, ev: v1::Event, at_ns: u64) {
        self.spam_now.store(at_ns, Ordering::Relaxed);
        let Some(CorrelatedEvent {
            key,
            mut event,
            patch,
        }) = self.correlator().correlate(ev)
        else {
            return;
        };
        let saved = match patch {
            None => Box::pin(self.create(event)).await,
            Some(bytes) => {
                let ns = NamespaceScope::Namespaced(event.metadata.namespace.clone());
                let body = PatchBody::new(PatchType::MergePatch, bytes);
                // Boxed (like the creates): a repeat holds the event for the 404
                // fallback across this await, which would push the future past the
                // workspace's `large_futures` budget.
                match Box::pin(self.client.patch_typed::<Typed<v1::Event>>(
                    &self.ctx,
                    ns,
                    &event.metadata.name,
                    body,
                    &PatchOptions::default(),
                ))
                .await
                {
                    Ok(saved) => Ok(saved.0),
                    // Deleted (TTL, a user) since it was sent: recreate it, like upstream.
                    Err(e) if e.is_not_found() => {
                        event.metadata.resource_version.clear();
                        Box::pin(self.create(event)).await
                    }
                    Err(e) => Err(e),
                }
            }
        };
        match saved {
            Ok(saved) => {
                self.correlator().update_state(key, &saved);
                self.sent.fetch_add(1, Ordering::Relaxed)
            }
            Err(_) => self.failed.fetch_add(1, Ordering::Relaxed),
        };
    }

    async fn create(&self, ev: v1::Event) -> Result<v1::Event, ClientError> {
        self.client
            .create_typed(&self.ctx, &Typed(ev), &CreateOptions::default())
            .await
            .map(|saved| saved.0)
    }
}

/// The event correlator's spam-filter clock: the kubelet clock (virtual in
/// tests) read when the event being correlated was recorded, as time since
/// the Unix epoch.
struct SpamClock(Arc<AtomicU64>);

impl core::fmt::Debug for SpamClock {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SpamClock")
    }
}

impl PassiveClock for SpamClock {
    fn now(&self) -> Duration {
        Duration::from_nanos(self.0.load(Ordering::Relaxed))
    }
}

/// Max `action` length accepted by the API server.
pub const MAX_ACTION_LEN: usize = 128;

/// `action` of an event with `reason` (the reason itself, truncated to
/// [`MAX_ACTION_LEN`] on a char boundary; never empty).
#[must_use]
pub fn event_action(reason: &str) -> &str {
    if reason.is_empty() {
        return "Unknown";
    }
    let mut end = reason.len().min(MAX_ACTION_LEN);
    while !reason.is_char_boundary(end) {
        end -= 1;
    }
    reason.get(..end).unwrap_or("Unknown")
}

/// Mirrors upstream `ValidateEventCreate` (`pkg/apis/core/validation/events.go`)
/// for the fields the kubelet controls; returns the first violation.
///
/// # Errors
/// A human-readable description of the invalid field.
pub fn validate_legacy_event(ev: &v1::Event) -> Result<(), String> {
    if ev.reason.is_empty() {
        return Err("reason: Required value".to_owned());
    }
    if ev.event_time.is_zero() {
        let ns_ok = if ev.involved_object.namespace.is_empty() {
            ev.metadata.namespace.is_empty() || ev.metadata.namespace == "default"
        } else {
            ev.metadata.namespace == ev.involved_object.namespace
        };
        if !ns_ok {
            return Err("involvedObject.namespace: does not match event.namespace".to_owned());
        }
        return Ok(());
    }
    if ev.involved_object.namespace.is_empty()
        && ev.metadata.namespace != "default"
        && ev.metadata.namespace != "kube-system"
    {
        return Err("involvedObject.namespace: does not match event.namespace".to_owned());
    }
    if ev.reporting_component.is_empty() {
        return Err("reportingComponent: Required value".to_owned());
    }
    if ev.reporting_instance.is_empty() {
        return Err("reportingInstance: Required value".to_owned());
    }
    if ev.action.is_empty() {
        return Err("action: Required value".to_owned());
    }
    if ev.action.len() > 128 {
        return Err("action: Too long".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeApiServer;
    use rk_client_api::Identity;

    fn recorder() -> EventRecorder<FakeApiServer> {
        let clock: SharedClock = Arc::new(crate::clock::SystemClock);
        let api = FakeApiServer::new(Arc::clone(&clock));
        EventRecorder::new(
            Arc::new(api),
            RequestContext::new(Identity::node("n1").expect("id")),
            "n1",
            clock,
        )
    }

    #[test]
    fn emitted_events_pass_upstream_validation() {
        let r = recorder();
        let mut pod = v1::Pod::default();
        pod.metadata.name = "p".to_owned();
        pod.metadata.namespace = "team-a".to_owned();
        pod.metadata.uid = "u".to_owned();
        let pod_ev = r.build(
            &EventTarget::pod(&pod, "spec.containers{app}"),
            EventType::Warning,
            reason::FAILED_POST_START_HOOK,
            "PostStartHook failed",
        );
        assert!(pod_ev.event_time.is_zero(), "legacy event");
        assert_eq!(validate_legacy_event(&pod_ev), Ok(()));
        assert_eq!(
            pod_ev.action,
            reason::FAILED_POST_START_HOOK,
            "action assigned"
        );
        assert!(!pod_ev.first_timestamp.is_zero() && pod_ev.count == 1);
        let node_ev = r.build(
            &EventTarget::node("n1", "nu"),
            EventType::Normal,
            reason::STARTING,
            "Starting kubelet.",
        );
        assert_eq!(validate_legacy_event(&node_ev), Ok(()));

        // A new-style event (eventTime set) without `action` is what stock
        // API servers reject; built events always carry one.
        let mut stamped = pod_ev;
        stamped.event_time = crate::api::to_micro_time(std::time::SystemTime::now());
        assert_eq!(
            validate_legacy_event(&stamped),
            Ok(()),
            "action is non-empty"
        );
        let mut bad = stamped;
        bad.action.clear();
        assert_eq!(
            validate_legacy_event(&bad),
            Err("action: Required value".to_owned())
        );
    }

    use crate::clock::{Clock, ManualClock};
    use crate::fake::FakeVerb;
    use rk_event_record::DEFAULT_AGGREGATE_MAX_EVENTS;
    use std::time::{Duration, UNIX_EPOCH};

    struct Rig {
        api: FakeApiServer,
        clock: ManualClock,
        rec: EventRecorder<FakeApiServer>,
        pod: v1::Pod,
    }

    fn rig() -> Rig {
        let clock = ManualClock::new(UNIX_EPOCH + Duration::from_secs(1_765_000_000));
        let shared: SharedClock = Arc::new(clock.clone());
        let api = FakeApiServer::new(Arc::clone(&shared));
        let rec = EventRecorder::new(
            Arc::new(api.clone()),
            RequestContext::new(Identity::node("n1").expect("id")),
            "n1",
            shared,
        );
        let mut pod = v1::Pod::default();
        pod.metadata.name = "stuck".to_owned();
        pod.metadata.namespace = "team-a".to_owned();
        pod.metadata.uid = "u1".to_owned();
        Rig {
            api,
            clock,
            rec,
            pod,
        }
    }

    impl Rig {
        async fn back_off(&self, field_path: &str, message: &str) {
            self.rec
                .record(
                    &EventTarget::pod(&self.pod, field_path),
                    EventType::Warning,
                    reason::BACKOFF,
                    message,
                )
                .await;
            self.rec.flush().await;
        }

        fn events(&self) -> Vec<v1::Event> {
            self.api.list::<v1::Event>()
        }
    }

    const BACK_OFF: &str = "Back-off restarting failed container app in pod stuck_team-a(u1)";

    /// One crash-looping pod used to leave one `count: 1` Event per back-off.
    /// (Five minutes apart, so the spam filter's refill lets every one through.)
    #[tokio::test]
    async fn identical_repeats_update_one_event_instead_of_creating_more() {
        let r = rig();
        let first = r.clock.now();
        for _ in 0..63 {
            r.back_off("spec.containers{app}", BACK_OFF).await;
            r.clock.advance(Duration::from_secs(300));
        }
        r.rec.flush().await;
        let evs = r.events();
        assert_eq!(evs.len(), 1, "{evs:?}");
        let ev = &evs[0];
        assert_eq!(ev.count, 63);
        assert_eq!(ev.message, BACK_OFF);
        assert_eq!(ev.first_timestamp, to_time(first));
        assert_eq!(
            ev.last_timestamp,
            to_time(first + Duration::from_secs(62 * 300))
        );
        assert_eq!(validate_legacy_event(ev), Ok(()));
        assert_eq!(r.api.count(FakeVerb::Create, "events"), 1);
        assert_eq!(r.api.count(FakeVerb::Patch, "events"), 62);
        assert_eq!(r.rec.counters(), (63, 0));
    }

    /// Upstream's spam filter: 25 events per source, object and type, then one per
    /// 5 minutes; a skipped one is not sent but still counted.
    #[tokio::test]
    async fn past_a_burst_of_25_events_are_skipped_until_a_token_refills() {
        let r = rig();
        for _ in 0..30 {
            r.back_off("spec.containers{app}", BACK_OFF).await;
            r.clock.advance(Duration::from_secs(1));
        }
        assert_eq!(r.api.count(FakeVerb::Create, "events"), 1);
        assert_eq!(
            r.api.count(FakeVerb::Patch, "events"),
            24,
            "25 sent, 5 skipped"
        );
        assert_eq!(r.events()[0].count, 25);
        assert_eq!(r.rec.counters(), (25, 0));
        // Another reason or container of the same pod shares the Warning bucket...
        r.back_off("spec.containers{side}", "another message").await;
        assert_eq!(r.events().len(), 1);
        // ...but a Normal event has its own.
        r.rec
            .record(
                &EventTarget::pod(&r.pod, "spec.containers{app}"),
                EventType::Normal,
                reason::PULLED,
                "pulled",
            )
            .await;
        r.rec.flush().await;
        assert_eq!(r.events().len(), 2);
        // A refilled token sends the next repeat with every observation counted.
        r.clock.advance(Duration::from_secs(300));
        r.back_off("spec.containers{app}", BACK_OFF).await;
        let ev = r
            .events()
            .into_iter()
            .find(|e| e.message == BACK_OFF)
            .expect("back-off event");
        assert_eq!(ev.count, 31);
        assert_eq!(r.rec.counters(), (27, 0));
    }

    /// Audit F349-R5-1: the FIFO under backlog. The writer is held on its
    /// first create while 1,001 more events are recorded: the queue keeps
    /// 1,000 and drops exactly one. Every queued event keeps its recording
    /// time: the clock jumps 1,000 s before the writer is released, yet
    /// timestamps and spam decisions follow the times the events were
    /// recorded (25 of 30 repeats sent, the 31st after a 300 s token
    /// refill with every observation counted).
    #[tokio::test(start_paused = true)]
    async fn a_full_queue_drops_one_and_keeps_recording_times() {
        let r = rig();
        let other = |name: &str| {
            let mut p = r.pod.clone();
            p.metadata.name = name.to_owned();
            p.metadata.uid = format!("uid-{name}");
            EventTarget::pod(&p, "spec.containers{app}")
        };
        let (gate, filler) = (other("gate"), other("filler"));
        let backoff = EventTarget::pod(&r.pod, "spec.containers{app}");
        r.api
            .hold_event_create("release-gate", Duration::from_secs(3600));
        let gate_at = r.clock.now();
        r.rec
            .enqueue(&gate, EventType::Normal, reason::PULLED, "release-gate");
        // The writer takes the gate event and stalls on its create.
        for _ in 0..100 {
            if r.rec.queue.get().map(mpsc::Sender::capacity) == Some(MAX_QUEUED_EVENTS) {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(
            r.rec.queue.get().map(mpsc::Sender::capacity),
            Some(MAX_QUEUED_EVENTS),
            "writer holds the gate event"
        );
        let dropped = r.rec.dropped();
        let first_at = r.clock.now();
        for _ in 0..30 {
            r.rec
                .enqueue(&backoff, EventType::Warning, reason::BACKOFF, BACK_OFF);
            r.clock.advance(Duration::from_secs(1));
        }
        r.clock.advance(Duration::from_secs(300));
        let refill_at = r.clock.now();
        r.rec
            .enqueue(&backoff, EventType::Warning, reason::BACKOFF, BACK_OFF);
        // 31 + 969 fill the queue; the 970th filler is dropped.
        for _ in 0..970 {
            r.rec
                .enqueue(&filler, EventType::Warning, reason::BACKOFF, "filler");
        }
        assert_eq!(r.rec.dropped() - dropped, 1, "exactly one dropped");
        // Delivery happens 1,000 s after the last recording.
        r.clock.advance(Duration::from_secs(1000));
        r.rec.flush().await;

        let evs = r.events();
        let by_name = |name: &str| {
            evs.iter()
                .find(|e| e.involved_object.name == name)
                .expect("event")
        };
        let g = by_name("gate");
        assert_eq!(
            (g.count, &g.last_timestamp),
            (1, &to_time(gate_at)),
            "{g:?}"
        );
        let b = by_name("stuck");
        assert_eq!(b.count, 31, "every observation counted: {b:?}");
        assert_eq!(b.first_timestamp, to_time(first_at), "{b:?}");
        assert_eq!(
            b.last_timestamp,
            to_time(refill_at),
            "lastTimestamp is the recording time, not the delivery time: {b:?}"
        );
        // 25 of 969 queued fillers pass the spam filter (never refilled).
        assert_eq!(by_name("filler").count, 25);
        assert_eq!(evs.len(), 3, "{evs:?}");
        assert_eq!(r.api.count(FakeVerb::Create, "events"), 3);
        assert_eq!(
            r.api.count(FakeVerb::Patch, "events"),
            24 + 1 + 24,
            "back-off: 24 repeats + the refilled one; filler: 24 repeats"
        );
        assert_eq!(r.rec.counters(), (1 + 26 + 25, 0));
    }

    #[tokio::test]
    async fn different_container_or_message_is_a_separate_event() {
        let r = rig();
        r.back_off("spec.containers{app}", BACK_OFF).await;
        r.back_off("spec.containers{side}", BACK_OFF).await;
        r.back_off("spec.containers{app}", "another message").await;
        r.back_off("spec.containers{app}", BACK_OFF).await;
        r.rec.flush().await;
        let mut counts: Vec<i32> = r.events().iter().map(|e| e.count).collect();
        counts.sort_unstable();
        assert_eq!(counts, [1, 1, 2]);
    }

    #[tokio::test]
    async fn many_similar_messages_fold_into_one_combined_event() {
        let r = rig();
        for i in 0..12 {
            r.back_off("spec.containers{app}", &format!("attempt {i}"))
                .await;
        }
        r.rec.flush().await;
        let evs = r.events();
        assert_eq!(
            evs.len(),
            DEFAULT_AGGREGATE_MAX_EVENTS,
            "9 separate + 1 combined"
        );
        let combined: Vec<_> = evs
            .iter()
            .filter(|e| e.message.starts_with("(combined from similar events): "))
            .collect();
        assert_eq!(combined.len(), 1, "{evs:?}");
        assert_eq!(combined[0].count, 3);
        assert_eq!(
            combined[0].message,
            "(combined from similar events): attempt 11"
        );
        assert_eq!(validate_legacy_event(combined[0]), Ok(()));

        // Outside the 10-minute window the count starts over.
        r.clock.advance(Duration::from_secs(601));
        r.back_off("spec.containers{app}", "attempt 12").await;
        r.rec.flush().await;
        assert!(
            r.events()
                .iter()
                .any(|e| e.message == "attempt 12" && e.count == 1)
        );
    }

    #[tokio::test]
    async fn a_repeat_of_a_deleted_event_recreates_it() {
        let r = rig();
        r.back_off("spec.containers{app}", BACK_OFF).await;
        r.back_off("spec.containers{app}", BACK_OFF).await;
        r.rec.flush().await;
        let name = r.events()[0].metadata.name.clone();
        r.api
            .delete::<v1::Event>("team-a", &name, None)
            .expect("delete");
        r.back_off("spec.containers{app}", BACK_OFF).await;
        r.rec.flush().await;
        let evs = r.events();
        assert_eq!(evs.len(), 1);
        assert_eq!(
            (evs[0].metadata.name.as_str(), evs[0].count),
            (name.as_str(), 3)
        );
        assert_eq!(r.api.count(FakeVerb::Create, "events"), 2);
        assert_eq!(r.rec.counters(), (3, 0));
    }

    #[test]
    fn every_built_event_has_a_bounded_non_empty_action() {
        let r = recorder();
        let long = "R".repeat(300);
        for why in [
            reason::UNHEALTHY,
            reason::KILLING,
            "",
            long.as_str(),
            "Ünïcödé",
        ] {
            let ev = r.build(&EventTarget::node("n1", "u"), EventType::Normal, why, "m");
            assert!(!ev.action.is_empty(), "{why:?}");
            assert!(ev.action.len() <= MAX_ACTION_LEN, "{why:?}");
        }
        assert_eq!(event_action(&"é".repeat(100)).len(), 128);
    }

    #[tokio::test]
    async fn bounded_queue_drops_when_full_and_shutdown_flushes_buffered_events() {
        let clock = ManualClock::new(UNIX_EPOCH + Duration::from_secs(1_765_000_000));
        let shared: SharedClock = Arc::new(clock);
        let api = FakeApiServer::new(Arc::clone(&shared));
        // Capacity 2: enqueue 4 events before the background task gets polled.
        let rec = EventRecorder::with_capacity(
            Arc::new(api.clone()),
            RequestContext::new(Identity::node("n1").expect("id")),
            "n1",
            shared,
            2,
        );
        let target = EventTarget::node("n1", "u1");
        for i in 0..4 {
            rec.record(
                &target,
                EventType::Normal,
                reason::STARTING,
                &format!("msg-{i}"),
            )
            .await;
        }
        assert_eq!(rec.dropped(), 2, "excess events dropped non-blockingly");
        rec.shutdown().await;
        assert_eq!(
            rec.counters(),
            (2, 0),
            "buffered events flushed on shutdown"
        );
        assert_eq!(api.list::<v1::Event>().len(), 2);
    }
}
