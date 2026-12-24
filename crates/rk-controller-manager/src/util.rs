//! Shared controller helpers ported from upstream
//! `pkg/controller/controller_utils.go`, `pkg/api/v1/pod/util.go`,
//! `k8s.io/apimachinery/pkg/util/intstr`, and `k8s.io/apimachinery/pkg/util/rand`.

use core::cmp::Reverse;
use core::time::Duration;
use std::collections::BTreeMap;
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock};

use rk_api_core::{Event, EventSource, ObjectReference, Pod, PodTemplateSpec};
use rk_api_meta::{
    DeleteOptions, IntOrString, LabelSelector, ObjectMeta, OwnerReference, Preconditions, Time,
};
use rk_client_api::{ClientError, RequestContext, ResourceObject};
use rk_controller_runtime::{ControllerError, RuntimeClock, RuntimeInstant};
use rk_informer::{INDEX_BY_OWNER_UID, IndexDef, Lister, SharedIndexInformer};
use rk_meta_soa::{LabelSelector as SoaLabelSelector, Op as SoaOp, Requirement as SoaRequirement};
use tokio::sync::mpsc;

use crate::resource::{ApiKind, Kube};

/// Default bounded capacity of the asynchronous Event recorder channel.
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;
// The `client-go/tools/record` correlator (aggregation, dedup and the spam filter)
// lives in `rk-event-record`, shared with the kubelet.
pub use rk_event_record::{
    CorrelatedEvent, CorrelatorOptions, DEFAULT_AGGREGATE_INTERVAL_SECS,
    DEFAULT_AGGREGATE_MAX_EVENTS, DEFAULT_SPAM_BURST, DEFAULT_SPAM_QPS, EventCorrelationKey,
    EventCorrelator, EventSourceObjectSpamFilter, MAX_EVENT_CORRELATOR_ENTRIES,
};
use rk_event_record::{PassiveClock, next_event_unix_nano};

/// The event correlator's spam-filter clock over a [`RuntimeClock`]: its monotonic
/// time since this adapter was made, so a manual runtime clock drives the token
/// refill in tests.
#[derive(Debug)]
pub struct RuntimeSpamClock {
    clock: RuntimeClock,
    origin: RuntimeInstant,
}

impl RuntimeSpamClock {
    /// Reads `clock` from now on.
    #[must_use]
    pub fn new(clock: RuntimeClock) -> Self {
        let origin = clock.now_monotonic();
        Self { clock, origin }
    }
}

impl PassiveClock for RuntimeSpamClock {
    fn now(&self) -> Duration {
        self.clock
            .now_monotonic()
            .saturating_duration_since(self.origin)
    }
}

/// An upstream-default [`EventCorrelator`] whose spam filter reads `clock`.
#[must_use]
pub fn event_correlator(clock: &RuntimeClock) -> EventCorrelator {
    EventCorrelator::with_options(CorrelatorOptions {
        clock: Some(Arc::new(RuntimeSpamClock::new(clock.clone()))),
        ..CorrelatorOptions::default()
    })
}

/// Queued `core/v1` [`Event`] together with an optional per-controller
/// [`RequestContext`] so each controller's events are created under its own
/// identity.
#[derive(Clone, Debug)]
pub struct RecordedEvent {
    /// Emitting controller identity (`None` falls back to the manager default).
    pub request: Option<RequestContext>,
    /// Event object to persist.
    pub event: Kube<Event>,
}

/// Bounded non-blocking handle used by controllers to enqueue `core/v1`
/// [`Event`] objects for asynchronous persistence by a background recorder
/// task. When the queue is full (or closed), events are dropped best-effort so
/// reconciliation never stalls on slow or hanging Event writes.
#[derive(Clone, Debug)]
pub struct EventRecorder {
    tx: mpsc::Sender<RecordedEvent>,
}

impl EventRecorder {
    /// Creates a bounded [`EventRecorder`] and its draining receiver.
    #[must_use]
    pub fn channel(capacity: usize) -> (Self, mpsc::Receiver<RecordedEvent>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        (Self { tx }, rx)
    }

    /// Enqueues `event` without awaiting. Returns `true` if queued, or `false`
    /// if dropped because the bounded channel was full or closed.
    pub fn try_record(&self, event: Event) -> bool {
        self.tx
            .try_send(RecordedEvent {
                request: None,
                event: Kube::new(event),
            })
            .is_ok()
    }

    /// Enqueues `event` under an explicit emitting controller [`RequestContext`].
    pub fn try_record_with(&self, request: RequestContext, event: Event) -> bool {
        self.tx
            .try_send(RecordedEvent {
                request: Some(request),
                event: Kube::new(event),
            })
            .is_ok()
    }
}

/// Upstream `controller.kubernetes.io/pod-deletion-cost` annotation.
pub const POD_DELETION_COST_ANNOTATION: &str = "controller.kubernetes.io/pod-deletion-cost";

/// Shared handles every reconciler needs: a read client (live `GET`/`LIST`
/// quorum reads), a fenced/dry-run [`rk_controller_runtime::WriteSink`], the
/// caller [`RequestContext`], and an injectable wall/monotonic [`RuntimeClock`].
#[derive(Clone, Debug)]
pub struct ControllerContext<C, S> {
    /// Read client (also used for upstream-style live re-checks before adoption / GC).
    pub client: C,
    /// Write sink (live, fenced, or dry-run).
    pub sink: S,
    /// Request identity attached to every call.
    pub request: RequestContext,
    /// Wall + monotonic clock.
    pub clock: RuntimeClock,
    /// Optional bounded non-blocking Event recorder (attached by [`crate::ControllerManager`]).
    pub event_recorder: Option<EventRecorder>,
}

impl<C, S> ControllerContext<C, S> {
    /// Bundles the shared controller handles.
    #[must_use]
    pub const fn new(client: C, sink: S, request: RequestContext, clock: RuntimeClock) -> Self {
        Self {
            client,
            sink,
            request,
            clock,
            event_recorder: None,
        }
    }

    /// The same handles under another request identity (a controller that
    /// runs as its own principal, see
    /// [`crate::ControllerManagerConfig::controller_requests`]).
    #[must_use]
    pub fn with_request(mut self, request: RequestContext) -> Self {
        self.request = request;
        self
    }

    /// Attaches a bounded non-blocking [`EventRecorder`] to this context.
    #[must_use]
    pub fn with_event_recorder(mut self, recorder: EventRecorder) -> Self {
        self.event_recorder = Some(recorder);
        self
    }

    /// Current wall-clock time truncated to whole seconds (the `metav1.Time`
    /// wire precision), so round-tripped statuses compare equal.
    #[must_use]
    pub fn now(&self) -> Time {
        now_time(&self.clock)
    }
}

static EVENT_SEQ: AtomicU64 = AtomicU64::new(1);
static PROCESS_EVENT_SALT: OnceLock<u64> = OnceLock::new();

fn process_event_salt() -> u64 {
    *PROCESS_EVENT_SALT.get_or_init(|| {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        std::collections::hash_map::RandomState::new().hash_one((
            std::process::id(),
            nanos,
            0x9e37_79b9_7f4a_7c15_u64,
        ))
    })
}

fn event_entropy(seq: u64, salt: u64) -> u64 {
    std::collections::hash_map::RandomState::new().hash_one((std::process::id(), salt, seq))
}

/// RFC 1123 DNS subdomain check (`apimachinery/pkg/util/validation.IsDNS1123Subdomain`).
fn is_dns1123_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    let is_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    for label in s.split('.') {
        let b = label.as_bytes();
        let (Some(&first), Some(&last)) = (b.first(), b.last()) else {
            return false;
        };
        if !is_alnum(first) || !is_alnum(last) {
            return false;
        }
        if !b.iter().all(|&c| is_alnum(c) || c == b'-') {
            return false;
        }
    }
    true
}

fn event_uuid_fallback(seq: u64, salt: u64) -> String {
    let [h0, h1, h2, h3, h4, h5, h6, h7] = event_entropy(seq, salt).to_be_bytes();
    let [l0, l1, l2, l3, l4, l5, l6, l7] = event_entropy(
        seq.wrapping_add(0x9e37_79b9_7f4a_7c15),
        salt ^ 0x5555_5555_5555_5555,
    )
    .to_be_bytes();
    let a = u32::from_be_bytes([h0, h1, h2, h3]);
    let b = u16::from_be_bytes([h4, h5]);
    let c = (u16::from_be_bytes([h6, h7]) & 0x0fff) | 0x4000;
    let d = (u16::from_be_bytes([l0, l1]) & 0x3fff) | 0x8000;
    let e = u64::from_be_bytes([0, 0, l2, l3, l4, l5, l6, l7]);
    format!("{a:08x}-{b:04x}-{c:04x}-{d:04x}-{e:012x}")
}

/// Upstream `client-go/tools/record/util.GenerateEventName`
/// (`k8s.io/client-go/tools/record/util/util.go:50-57`):
/// `<refName>.<hex UnixNano>` when that forms a valid DNS-1123 subdomain,
/// otherwise a UUID v4 fallback.
#[must_use]
pub fn generate_event_name(ref_name: &str, unix_nano: i64) -> String {
    let candidate = format!("{ref_name}.{unix_nano:x}");
    if is_dns1123_subdomain(&candidate) {
        return candidate;
    }
    let seq = EVENT_SEQ.fetch_add(1, AtomicOrdering::Relaxed);
    event_uuid_fallback(seq, process_event_salt())
}

/// Builds an `ObjectReference` suitable for `Event.involvedObject`.
#[must_use]
pub fn object_ref<T: ApiKind>(obj: &T) -> ObjectReference {
    let meta = obj.meta();
    ObjectReference {
        kind: T::KIND.to_owned(),
        namespace: meta.namespace.clone(),
        name: meta.name.clone(),
        uid: meta.uid.clone(),
        api_version: T::API_VERSION.to_owned(),
        resource_version: meta.resource_version.clone(),
        field_path: String::new(),
    }
}

impl<C, S> ControllerContext<C, S> {
    /// Enqueues a best-effort legacy `core/v1` `Event` into the bounded
    /// non-blocking [`EventRecorder`] (matching upstream
    /// `client-go/tools/record`). Never awaits network I/O and drops
    /// best-effort if the queue is full or no recorder is attached so slow
    /// Event writes never stall reconciliation.
    pub fn emit_event(
        &self,
        component: &str,
        involved: ObjectReference,
        event_type: &str,
        reason: &str,
        message: String,
    ) {
        let Some(recorder) = &self.event_recorder else {
            return;
        };
        let now_micro = self.clock.now_wall_micro();
        let now = Time::from_unix_seconds(now_micro.unix_seconds());
        let ns = if involved.namespace.is_empty() {
            "default".to_owned()
        } else {
            involved.namespace.clone()
        };
        let base_nanos = now_micro
            .unix_seconds()
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(now_micro.nanos()));
        let unix_nano = next_event_unix_nano(base_nanos);
        let mut ev = Event::default();
        ev.metadata.name = generate_event_name(&involved.name, unix_nano);
        ev.metadata.namespace = ns;
        ev.involved_object = involved;
        reason.clone_into(&mut ev.reason);
        ev.message = message;
        ev.source = EventSource {
            component: component.to_owned(),
            host: String::new(),
        };
        ev.first_timestamp = now;
        ev.last_timestamp = now;
        ev.count = 1;
        event_type.clone_into(&mut ev.type_);
        component.clone_into(&mut ev.reporting_component);
        let _ = recorder.try_record_with(self.request.clone(), ev);
    }
}

/// Current wall-clock time from `clock`, truncated to whole seconds.
#[must_use]
pub fn now_time(clock: &RuntimeClock) -> Time {
    Time::from_unix_seconds(clock.now_wall_micro().unix_seconds())
}

/// `t + secs` (saturating).
#[must_use]
pub fn time_add_secs(t: Time, secs: i64) -> Time {
    Time::from_unix(t.unix_seconds().saturating_add(secs), i64::from(t.nanos()))
}

/// Maps a [`ClientError`] into a [`ControllerError`].
#[cold]
#[inline(never)]
pub fn client_err(err: ClientError) -> ControllerError {
    ControllerError::from(err)
}

/// Upstream `utilerrors.NewAggregate` of two errors: neither message is lost.
#[cold]
#[inline(never)]
#[must_use]
pub fn join_errors(first: &ControllerError, second: &ControllerError) -> ControllerError {
    ControllerError::reconcile(format!("[{first}, {second}]"))
}

/// `true` if a controller error wraps a client `NotFound`.
#[must_use]
pub fn is_not_found(err: &ControllerError) -> bool {
    err.client_error().is_some_and(ClientError::is_not_found)
}

/// `true` if a controller error wraps a client `AlreadyExists`.
#[must_use]
pub fn is_already_exists(err: &ControllerError) -> bool {
    err.client_error()
        .is_some_and(ClientError::is_already_exists)
}

/// `true` if a controller error wraps a client `Conflict`.
#[must_use]
pub fn is_conflict(err: &ControllerError) -> bool {
    err.client_error().is_some_and(ClientError::is_conflict)
}

/// `DeleteOptions` whose preconditions pin exactly the observed object:
/// its `metadata.uid` AND `metadata.resourceVersion` (each only when known).
///
/// A delete decided from a cached ownership check (labels,
/// `ownerReferences`, ...) then fails with `409 Conflict` as soon as the
/// object changed after it was observed — even when its UID is unchanged —
/// so the caller re-evaluates ownership against fresh state instead of
/// deleting an object that was relabeled, orphaned or reparented meanwhile.
#[must_use]
pub fn observed_delete_options(meta: &ObjectMeta) -> DeleteOptions {
    let known = |v: &str| (!v.is_empty()).then(|| v.to_owned());
    DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: known(&meta.uid),
            resource_version: known(&meta.resource_version),
        })),
        ..DeleteOptions::default()
    }
}

/// `true` if a controller error wraps a client `Forbidden` (any cause:
/// ResourceQuota, RBAC, admission, terminating namespace, ...).
///
/// Controllers must NOT treat this as a benign skip; use
/// [`is_namespace_terminating`] for the one terminal admission denial.
#[must_use]
pub fn is_forbidden(err: &ControllerError) -> bool {
    err.client_error().is_some_and(ClientError::is_forbidden)
}

/// Upstream `v1.NamespaceTerminatingCause` status cause type.
pub const NAMESPACE_TERMINATING_CAUSE: &str = "NamespaceTerminating";

/// Upstream `apierrors.HasStatusCause(err, v1.NamespaceTerminatingCause)`:
/// `true` only when the API server rejected a create because the target
/// namespace is terminating (namespace-lifecycle admission). Ordinary
/// `403 Forbidden` errors (ResourceQuota, RBAC, webhooks) return `false` so
/// they surface as failures and retry with backoff.
#[must_use]
pub fn is_namespace_terminating(err: &ControllerError) -> bool {
    err.client_error()
        .is_some_and(client_error_is_namespace_terminating)
}

/// [`is_namespace_terminating`] over a raw [`ClientError`].
#[must_use]
pub fn client_error_is_namespace_terminating(err: &ClientError) -> bool {
    err.status()
        .and_then(|s| s.details.as_deref())
        .is_some_and(|d| {
            d.causes
                .iter()
                .any(|c| c.reason == NAMESPACE_TERMINATING_CAUSE)
        })
}

/// Returns the controlling owner reference (`controller: true`), if any.
#[must_use]
pub fn controller_ref(meta: &ObjectMeta) -> Option<&OwnerReference> {
    meta.owner_references
        .iter()
        .find(|r| r.controller == Some(true))
}

/// Builds `metav1.NewControllerRef(owner, gvk)` (`controller` and
/// `blockOwnerDeletion` both `true`).
#[must_use]
pub fn new_controller_ref<T: ApiKind>(owner: &T) -> OwnerReference {
    let meta = owner.meta();
    OwnerReference {
        api_version: T::API_VERSION.to_owned(),
        kind: T::KIND.to_owned(),
        name: meta.name.clone(),
        uid: meta.uid.clone(),
        controller: Some(true),
        block_owner_deletion: Some(true),
    }
}

/// `LabelSelectorAsSelector(sel).Matches(labels)`; `None` or invalid selectors
/// match nothing.
#[must_use]
pub fn selector_matches(sel: Option<&LabelSelector>, labels: &BTreeMap<String, String>) -> bool {
    sel.is_some_and(|s| s.matches(labels).unwrap_or(false))
}

/// `true` when `subset` (an equality label set) is contained in `labels`.
#[must_use]
pub fn labels_contain(
    labels: &BTreeMap<String, String>,
    subset: &BTreeMap<String, String>,
) -> bool {
    subset.iter().all(|(k, v)| labels.get(k) == Some(v))
}

/// Converts a Kubernetes [`LabelSelector`] into an `rk-meta-soa` Bloom-accelerated
/// selector. Returns `None` for `None` or invalid selectors (matching nothing,
/// identical to [`selector_matches`]).
#[must_use]
pub(crate) fn meta_selector_to_soa(sel: Option<&LabelSelector>) -> Option<SoaLabelSelector> {
    let sel = sel?;
    // Enforce the same qualified-name & label-value validation as
    // `LabelSelector::matches` so invalid selectors never match via Bloom scan.
    sel.validate().ok()?;
    let mut reqs = Vec::with_capacity(
        sel.match_labels.as_ref().map_or(0, BTreeMap::len) + sel.match_expressions.len(),
    );
    for (k, v) in sel.match_labels.iter().flatten() {
        reqs.push(SoaRequirement::new(k.clone(), SoaOp::Eq, [v.clone()]));
    }
    for e in &sel.match_expressions {
        let op = match e.operator.as_str() {
            "In" => SoaOp::In,
            "NotIn" => SoaOp::NotIn,
            "Exists" => SoaOp::Exists,
            "DoesNotExist" => SoaOp::DoesNotExist,
            _ => return None,
        };
        let needs_values = matches!(op, SoaOp::In | SoaOp::NotIn);
        if needs_values == e.values.is_empty() {
            return None;
        }
        reqs.push(SoaRequirement::new(e.key.clone(), op, e.values.clone()));
    }
    Some(SoaLabelSelector::new(reqs))
}

/// Converts an equality label map (e.g. `Service.spec.selector`) into an
/// `rk-meta-soa` selector. Returns `None` when empty or absent (selects no pods).
#[must_use]
pub(crate) fn map_selector_to_soa(
    sel: Option<&BTreeMap<String, String>>,
) -> Option<SoaLabelSelector> {
    let map = sel.filter(|m| !m.is_empty())?;
    let reqs = map
        .iter()
        .map(|(k, v)| SoaRequirement::new(k.clone(), SoaOp::Eq, [v.clone()]))
        .collect();
    Some(SoaLabelSelector::new(reqs))
}

/// Registers the built-in [`INDEX_BY_OWNER_UID`] secondary index on `informer`
/// if not already present.
pub(crate) fn ensure_owner_uid_index<T: ApiKind>(informer: &SharedIndexInformer<Kube<T>>) {
    drop(informer.add_index(IndexDef::by_owner_uid()));
}

/// Registers the shared `POD_NODE_NAME_INDEX` (`spec.nodeName`) secondary index
/// on `pod_informer` if not already present.
pub(crate) fn ensure_pod_node_name_index(pod_informer: &SharedIndexInformer<Kube<Pod>>) {
    if let Ok(def) = IndexDef::new(
        crate::workloads::nodelifecycle::POD_NODE_NAME_INDEX,
        |p: &Kube<Pod>, out| {
            if !p.spec.node_name.is_empty() {
                out.push(p.spec.node_name.clone());
            }
        },
    ) {
        drop(pod_informer.add_index(def));
    }
}

/// Lists objects in `ns` matching `selector` using the `rk-meta-soa` Bloom
/// index (returns empty for `None` or invalid selectors).
#[must_use]
pub(crate) fn list_namespace_by_meta_selector<T: ApiKind>(
    lister: &Lister<Kube<T>>,
    ns: &str,
    selector: Option<&LabelSelector>,
) -> Vec<Arc<Kube<T>>> {
    let Some(soa) = meta_selector_to_soa(selector) else {
        return Vec::new();
    };
    lister.list_namespace_by_selector(ns, &soa)
}

/// Lists objects in `ns` with an `ownerReferences` entry matching `owner_uid`
/// via [`INDEX_BY_OWNER_UID`], falling back to a namespace scan if the index
/// is unavailable or `owner_uid` is empty.
#[must_use]
pub(crate) fn list_namespace_by_owner_uid<T: ApiKind>(
    lister: &Lister<Kube<T>>,
    ns: &str,
    owner_uid: &str,
) -> Vec<Arc<Kube<T>>> {
    if !owner_uid.is_empty() {
        if let Ok(by_uid) = lister.by_index(INDEX_BY_OWNER_UID, owner_uid) {
            return by_uid
                .into_iter()
                .filter(|obj| obj.metadata().namespace == ns)
                .collect();
        }
    }
    lister
        .list_namespace(ns)
        .into_iter()
        .filter(|obj| {
            obj.metadata()
                .owner_references
                .iter()
                .any(|r| r.uid == owner_uid)
        })
        .collect()
}

/// Returns the exact candidate objects in `ns` needed by controller claim
/// reconciliation (`ClaimObject`): the union of objects already owned by
/// `owner_uid` (so non-matching owned objects can be released) and objects
/// matching `selector` (so matching orphans can be adopted), deduplicated and
/// sorted by `metadata.name`.
#[must_use]
pub(crate) fn claim_candidates<T: ApiKind>(
    lister: &Lister<Kube<T>>,
    ns: &str,
    owner_uid: &str,
    selector: Option<&LabelSelector>,
) -> Vec<Arc<Kube<T>>> {
    if owner_uid.is_empty() {
        return lister.list_namespace(ns);
    }
    let snap = lister.snapshot();
    let snap_gen = snap.generation();
    let Ok(by_uid) = snap.by_index(INDEX_BY_OWNER_UID, owner_uid) else {
        return snap.list_namespace(ns);
    };
    let mut owned: Vec<Arc<Kube<T>>> = by_uid
        .into_iter()
        .filter(|obj| obj.metadata().namespace == ns)
        .collect();
    let matching = list_namespace_by_meta_selector(lister, ns, selector);
    // If the informer updated/relisted between the owner-UID snapshot and the
    // selector lookup, fall back to the single consistent snapshot so the union
    // never mixes two incompatible generations (e.g. an atomic pod replacement).
    if lister.snapshot().generation() != snap_gen {
        return snap.list_namespace(ns);
    }
    if owned.is_empty() {
        return matching;
    }
    if matching.is_empty() {
        return owned;
    }
    owned.extend(matching);
    owned.sort_unstable_by(|a, b| a.metadata().name.cmp(&b.metadata().name));
    owned.dedup_by(|a, b| a.metadata().name == b.metadata().name);
    owned
}

/// Upstream `BaseControllerRefManager.ClaimObject` decision for one child.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum ClaimDecision {
    /// Already owned by this controller and matching: keep.
    Owned,
    /// Orphan matching the selector: adopt (requires a live owner re-check).
    Adopt,
    /// Owned by this controller but no longer matching: release.
    Release,
    /// Not ours (owned by someone else, non-matching orphan, being deleted).
    Ignore,
}

/// Classifies `child` against controller `owner` exactly like upstream
/// `ClaimObject` (never adopting objects that already have a controllerRef).
#[must_use]
pub fn classify_claim(owner: &ObjectMeta, child: &ObjectMeta, matches: bool) -> ClaimDecision {
    if let Some(cref) = controller_ref(child) {
        if cref.uid != owner.uid {
            return ClaimDecision::Ignore;
        }
        if matches {
            return ClaimDecision::Owned;
        }
        if owner.deletion_timestamp.is_some() {
            return ClaimDecision::Ignore;
        }
        return ClaimDecision::Release;
    }
    if owner.deletion_timestamp.is_some() || !matches || child.deletion_timestamp.is_some() {
        return ClaimDecision::Ignore;
    }
    if !owner.namespace.is_empty() && owner.namespace != child.namespace {
        return ClaimDecision::Ignore;
    }
    ClaimDecision::Adopt
}

// ---------------------------------------------------------------------------
// Pod helpers (`pkg/api/v1/pod/util.go`, `controller_utils.go`)
// ---------------------------------------------------------------------------

/// Pod phase constants.
pub mod phase {
    /// `Pending`.
    pub const PENDING: &str = "Pending";
    /// `Running`.
    pub const RUNNING: &str = "Running";
    /// `Succeeded`.
    pub const SUCCEEDED: &str = "Succeeded";
    /// `Failed`.
    pub const FAILED: &str = "Failed";
    /// `Unknown`.
    pub const UNKNOWN: &str = "Unknown";
}

/// Returns the pod `Ready` condition's last transition time when `Ready=True`.
#[must_use]
pub fn pod_ready_time(pod: &Pod) -> Option<Time> {
    pod.status
        .conditions
        .iter()
        .find(|c| c.type_ == "Ready" && c.status == "True")
        .map(|c| c.last_transition_time)
}

/// `podutil.IsPodReady`.
#[must_use]
pub fn is_pod_ready(pod: &Pod) -> bool {
    pod.status
        .conditions
        .iter()
        .any(|c| c.type_ == "Ready" && c.status == "True")
}

/// `podutil.IsPodAvailable(pod, minReadySeconds, now)`.
///
/// `now` is truncated to whole seconds ([`now_time`]); upstream's
/// `lastTransitionTime + minReadySeconds < now` against a sub-second `now`
/// holds from the instant `t + minReadySeconds` on, i.e. at whole-second
/// precision `ready_at + minReadySeconds <= now`. A zero / unset
/// `lastTransitionTime` is never Available (when `minReadySeconds > 0`).
#[must_use]
pub fn is_pod_available(pod: &Pod, min_ready_seconds: i32, now: Time) -> bool {
    let Some(ready_at) = pod_ready_time(pod) else {
        return false;
    };
    if min_ready_seconds <= 0 {
        return true;
    }
    !ready_at.is_zero() && time_add_secs(ready_at, i64::from(min_ready_seconds)) <= now
}

/// `controller.IsPodActive`: not terminal and not being deleted.
#[must_use]
pub fn is_pod_active(pod: &Pod) -> bool {
    pod.status.phase != phase::SUCCEEDED
        && pod.status.phase != phase::FAILED
        && pod.metadata.deletion_timestamp.is_none()
}

/// `true` for `Succeeded` / `Failed` pods.
#[must_use]
pub fn is_pod_terminal(pod: &Pod) -> bool {
    pod.status.phase == phase::SUCCEEDED || pod.status.phase == phase::FAILED
}

/// `helper.GetDeletionCostFromPodAnnotations` (invalid values rank as `0`).
#[must_use]
pub fn pod_deletion_cost(pod: &Pod) -> i32 {
    pod.metadata
        .annotation(POD_DELETION_COST_ANNOTATION)
        .and_then(|v| v.parse::<i32>().ok())
        .unwrap_or(0)
}

fn max_container_restarts(pod: &Pod) -> i32 {
    pod.status
        .container_statuses
        .iter()
        .chain(pod.status.init_container_statuses.iter())
        .map(|c| c.restart_count)
        .max()
        .unwrap_or(0)
}

const fn phase_ordinal(phase: &str) -> u8 {
    match phase.as_bytes() {
        b"Unknown" => 1,
        b"Running" => 2,
        _ => 0,
    }
}

fn duration_nanos_since(now: Time, t: Time) -> i128 {
    let n = i128::from(now.unix_seconds()) * 1_000_000_000 + i128::from(now.nanos());
    let o = i128::from(t.unix_seconds()) * 1_000_000_000 + i128::from(t.nanos());
    n - o
}

/// Missing timestamps sort first. Without a reference clock use exact
/// timestamps (newest first), otherwise group ages by floor(log2(nanos)).
fn deletion_age(t: Time, now: Time) -> i128 {
    if t.is_zero() {
        return i128::MIN;
    }
    let age = duration_nanos_since(now, t);
    if now.is_zero() {
        return age;
    }
    if age <= 0 {
        return -1;
    }
    i128::from(age.ilog2())
}

/// Field order defines the scale-down priority. Resolve ties within a ready
/// age bucket using restarts, creation age, then UID. Comparing UIDs only
/// when timestamps differ can produce cycles when two timestamps coincide.
#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct DeletionRank<'a> {
    assigned: bool,
    phase: u8,
    ready: bool,
    cost: i32,
    colocated: Reverse<usize>,
    ready_age: i128,
    restarts: Reverse<i32>,
    creation_age: i128,
    uid: &'a str,
}

fn deletion_rank(pod: &Pod, colocated: usize, now: Time) -> DeletionRank<'_> {
    let ready = pod_ready_time(pod);
    DeletionRank {
        assigned: !pod.spec.node_name.is_empty(),
        phase: phase_ordinal(&pod.status.phase),
        ready: ready.is_some(),
        cost: pod_deletion_cost(pod),
        colocated: Reverse(colocated),
        ready_age: deletion_age(ready.unwrap_or_default(), now),
        restarts: Reverse(max_container_restarts(pod)),
        creation_age: deletion_age(pod.metadata.creation_timestamp, now),
        uid: if now.is_zero() { "" } else { &pod.metadata.uid },
    }
}

/// Whether `a` should be deleted before `b` under `ActivePodsWithRanks`.
/// Unassigned, earlier-phase, unready, lower-cost, and more densely
/// colocated pods go first, followed by the time and restart tie-breakers.
/// Guaranteed to be a strict weak order (derived total order on [`DeletionRank`]).
#[must_use]
pub fn pod_deletion_less(a: &Pod, rank_a: usize, b: &Pod, rank_b: usize, now: Time) -> bool {
    deletion_rank(a, rank_a, now) < deletion_rank(b, rank_b, now)
}

/// Upstream `getPodsToDelete`: ranks `candidates` by
/// `getPodsRankedByRelatedPodsOnSameNode(related)` and returns the first `diff`.
#[must_use]
pub fn pods_to_delete(
    candidates: &[Arc<Kube<Pod>>],
    related: &[Arc<Kube<Pod>>],
    diff: usize,
    now: Time,
) -> Vec<Arc<Kube<Pod>>> {
    if diff >= candidates.len() {
        return candidates.to_vec();
    }
    let mut on_node: BTreeMap<&str, usize> = BTreeMap::new();
    for p in related.iter().filter(|p| is_pod_active(p)) {
        *on_node.entry(p.spec.node_name.as_str()).or_insert(0) += 1;
    }
    let mut ranked: Vec<_> = candidates
        .iter()
        .map(|p| {
            let count = on_node.get(p.spec.node_name.as_str()).copied().unwrap_or(0);
            (deletion_rank(p, count, now), p)
        })
        .collect();
    ranked.sort_by(|(a, _), (b, _)| a.cmp(b));
    ranked
        .into_iter()
        .take(diff)
        .map(|(_, p)| Arc::clone(p))
        .collect()
}

/// `controller.GetPodFromTemplate`: builds a pod (with `generateName`) from a
/// controller's pod template, owned by `controller_ref`.
#[must_use]
pub fn pod_from_template(
    template: &PodTemplateSpec,
    namespace: &str,
    generate_name: String,
    controller_ref: OwnerReference,
) -> Kube<Pod> {
    let mut pod = Pod::default();
    namespace.clone_into(&mut pod.metadata.namespace);
    pod.metadata.generate_name = generate_name;
    pod.metadata.labels.clone_from(&template.metadata.labels);
    pod.metadata
        .annotations
        .clone_from(&template.metadata.annotations);
    pod.metadata
        .finalizers
        .clone_from(&template.metadata.finalizers);
    pod.metadata.owner_references = vec![controller_ref];
    pod.spec = template.spec.clone();
    Kube::new(pod)
}

// ---------------------------------------------------------------------------
// intstr / rand helpers
// ---------------------------------------------------------------------------

/// `intstr.GetScaledValueFromIntOrPercent(ValueOrDefault(v, 0), total, round_up)`.
pub fn scaled_value_from_int_or_percent(
    v: Option<&IntOrString>,
    total: i32,
    round_up: bool,
) -> Result<i32, String> {
    let Some(v) = v else {
        return Ok(0);
    };
    if !v.is_string() {
        return Ok(v.int_val());
    }
    let s = v.str_value();
    let Some(num) = s.strip_suffix('%') else {
        return Err(format!(
            "invalid value for IntOrString: invalid value {s:?}"
        ));
    };
    let pct: i64 = num
        .parse()
        .map_err(|_e| format!("invalid value for IntOrString: invalid value {s:?}"))?;
    let product = pct.saturating_mul(i64::from(total));
    let value = if round_up {
        product.div_euclid(100) + i64::from(product.rem_euclid(100) != 0)
    } else {
        product.div_euclid(100)
    };
    Ok(i32::try_from(value).unwrap_or(if value < 0 { i32::MIN } else { i32::MAX }))
}

/// `k8s.io/apimachinery/pkg/util/rand` alphabet (no vowels / confusables).
const SAFE_ALPHANUMS: &[u8; 27] = b"bcdfghjklmnpqrstvwxz2456789";

/// `rand.SafeEncodeString`.
#[must_use]
pub fn safe_encode_string(s: &str) -> String {
    s.chars()
        .map(|c| {
            let idx = (c as usize) % SAFE_ALPHANUMS.len();
            SAFE_ALPHANUMS.get(idx).map_or('b', |&b| char::from(b))
        })
        .collect()
}

/// Upstream `rand.SafeEncodeString(fmt.Sprint(v))` without an intermediate
/// decimal `String` or growth reallocations (exactly one output allocation).
#[must_use]
pub(crate) fn safe_encode_u32(mut v: u32) -> String {
    let mut digits = [0_u8; 10];
    let mut pos = digits.len();
    loop {
        pos -= 1;
        let d = u8::try_from(v % 10).unwrap_or(0);
        v /= 10;
        if let Some(slot) = digits.get_mut(pos) {
            *slot = b'0' + d;
        }
        if v == 0 {
            break;
        }
    }
    let slice = digits.get(pos..).unwrap_or_default();
    let mut out = String::with_capacity(slice.len());
    for &b in slice {
        let idx = usize::from(b) % SAFE_ALPHANUMS.len();
        out.push(SAFE_ALPHANUMS.get(idx).map_or('b', |&c| char::from(c)));
    }
    out
}

/// FNV-1a 32-bit (`hash/fnv.New32a`).
#[must_use]
pub fn fnv32a(chunks: &[&[u8]]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for chunk in chunks {
        for &b in *chunk {
            h ^= u32::from(b);
            h = h.wrapping_mul(0x0100_0193);
        }
    }
    h
}

/// Upstream `controller.ComputeHash(template, collisionCount)`
/// (`pkg/controller/controller_utils.go:1395-1407`): FNV-32a over go-spew's
/// `%#v` dump of the template, then `collisionCount` as 8 bytes
/// (`PutUint32` little-endian + 4 zero bytes), rendered in decimal and passed
/// through [`safe_encode_string`]. Byte-identical to upstream; see
/// [`crate::template_hash`].
#[must_use]
pub fn compute_hash(template: &PodTemplateSpec, collision_count: Option<i32>) -> String {
    crate::template_hash::compute_hash(template, collision_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fnv32a_matches_reference_vectors() {
        assert_eq!(fnv32a(&[b""]), 0x811c_9dc5);
        assert_eq!(fnv32a(&[b"a"]), 0xe40c_292c);
        assert_eq!(fnv32a(&[b"foobar"]), 0xbf9c_f968);
        assert_eq!(fnv32a(&[b"foo", b"bar"]), 0xbf9c_f968);
    }

    #[test]
    fn safe_encode_matches_upstream() {
        // '0' = 48 and 48 % 27 = 21 -> '4', ..., '6' = 54 and 54 % 27 = 0 -> 'b'.
        let enc = safe_encode_string("0123456789");
        assert_eq!(enc.len(), 10);
        assert_eq!(enc, "456789bcdf");
        assert!(enc.bytes().all(|b| SAFE_ALPHANUMS.contains(&b)));
    }

    #[test]
    fn compute_hash_is_deterministic_and_collision_sensitive() {
        let mut t = PodTemplateSpec::default();
        t.metadata.labels = Some([("app".to_owned(), "web".to_owned())].into());
        let h1 = compute_hash(&t, None);
        assert_eq!(h1, compute_hash(&t, None));
        assert_ne!(h1, compute_hash(&t, Some(1)));
        assert_ne!(compute_hash(&t, Some(1)), compute_hash(&t, Some(2)));
        t.metadata.labels = Some([("app".to_owned(), "api".to_owned())].into());
        assert_ne!(h1, compute_hash(&t, None));
    }

    #[test]
    fn scaled_percent_rounding() {
        let p = IntOrString::from("25%");
        assert_eq!(scaled_value_from_int_or_percent(Some(&p), 10, true), Ok(3));
        assert_eq!(scaled_value_from_int_or_percent(Some(&p), 10, false), Ok(2));
        assert_eq!(scaled_value_from_int_or_percent(Some(&p), 4, true), Ok(1));
        assert_eq!(scaled_value_from_int_or_percent(None, 4, true), Ok(0));
        let i = IntOrString::from(3);
        assert_eq!(scaled_value_from_int_or_percent(Some(&i), 4, true), Ok(3));
        let bad = IntOrString::from("x");
        assert!(scaled_value_from_int_or_percent(Some(&bad), 4, true).is_err());
    }

    fn pod(name: &str, node: &str, phase_: &str, ready: bool, created: i64) -> Arc<Kube<Pod>> {
        let mut p = Pod::default();
        p.metadata.name = name.to_owned();
        p.metadata.uid = format!("uid-{name}");
        p.metadata.creation_timestamp = Time::from_unix_seconds(created);
        p.spec.node_name = node.to_owned();
        p.status.phase = phase_.to_owned();
        if ready {
            p.status.conditions.push(rk_api_core::PodCondition {
                type_: "Ready".to_owned(),
                status: "True".to_owned(),
                last_transition_time: Time::from_unix_seconds(created + 1),
                ..Default::default()
            });
        }
        Arc::new(Kube(p))
    }

    #[test]
    fn deletion_ranking_matches_upstream_order() {
        let now = Time::from_unix_seconds(100_000);
        let unassigned = pod("unassigned", "", phase::PENDING, false, 10);
        let pending = pod("pending", "n1", phase::PENDING, false, 10);
        let running_not_ready = pod("rnr", "n1", phase::RUNNING, false, 10);
        let running_ready_old = pod("old", "n1", phase::RUNNING, true, 10);
        let running_ready_new = pod("new", "n1", phase::RUNNING, true, 90_000);
        let mut costly = pod("costly", "n1", phase::RUNNING, true, 90_000);
        Arc::make_mut(&mut costly)
            .metadata
            .annotations
            .get_or_insert_with(BTreeMap::new)
            .insert(POD_DELETION_COST_ANNOTATION.to_owned(), "100".to_owned());
        let all = vec![
            Arc::clone(&costly),
            Arc::clone(&running_ready_old),
            Arc::clone(&running_ready_new),
            Arc::clone(&running_not_ready),
            Arc::clone(&pending),
            Arc::clone(&unassigned),
        ];
        let order: Vec<String> = pods_to_delete(&all, &all, 5, now)
            .iter()
            .map(|p| p.metadata.name.clone())
            .collect();
        assert_eq!(order, ["unassigned", "pending", "rnr", "new", "old"]);
    }

    #[test]
    fn deletion_order_is_transitive_with_colliding_timestamps() {
        let now = Time::from_unix_seconds(100_000);
        // A and C share an exact timestamp. B is one second newer but in
        // the same logarithmic bucket. Using UID only for *different*
        // timestamps used to produce A < B < C < A when C had restarted.
        let a = pod("a", "n1", phase::RUNNING, true, 10);
        let b = pod("b", "n1", phase::RUNNING, true, 11);
        let mut c = pod("c", "n1", phase::RUNNING, true, 10);
        Arc::make_mut(&mut c)
            .status
            .container_statuses
            .push(rk_api_core::ContainerStatus {
                restart_count: 1,
                ..Default::default()
            });
        let all = [a, b, c];
        for x in &all {
            for y in &all {
                for z in &all {
                    if pod_deletion_less(x, 3, y, 3, now) && pod_deletion_less(y, 3, z, 3, now) {
                        assert!(pod_deletion_less(x, 3, z, 3, now));
                    }
                }
            }
        }
        let victims = pods_to_delete(&all, &all, 2, now);
        let names: Vec<_> = victims.iter().map(|p| p.metadata.name.as_str()).collect();
        assert_eq!(names, ["c", "a"]);
    }

    #[test]
    fn deletion_age_preserves_missing_times_and_exact_order_without_a_clock() {
        let now = Time::from_unix_seconds(100_000);
        let older = Time::from_unix_seconds(10);
        let newer = Time::from_unix_seconds(11);
        assert!(deletion_age(Time::ZERO, now) < deletion_age(now, now));
        assert!(deletion_age(now, now) < deletion_age(newer, now));
        assert_eq!(deletion_age(newer, now), deletion_age(older, now));
        assert!(deletion_age(newer, Time::ZERO) < deletion_age(older, Time::ZERO));
        assert!(deletion_age(Time::ZERO, Time::ZERO) < deletion_age(newer, Time::ZERO));
    }

    /// A Ready `Running` pod on `n1` with an explicit UID, ready time,
    /// container restarts and creation time.
    fn ready_pod(uid: &str, ready_at: i64, restarts: i32, created: i64) -> Arc<Kube<Pod>> {
        let mut p = Pod::default();
        p.metadata.name = uid.to_owned();
        p.metadata.uid = uid.to_owned();
        p.metadata.creation_timestamp = Time::from_unix_seconds(created);
        p.spec.node_name = "n1".to_owned();
        p.status.phase = phase::RUNNING.to_owned();
        p.status.conditions.push(rk_api_core::PodCondition {
            type_: "Ready".to_owned(),
            status: "True".to_owned(),
            last_transition_time: Time::from_unix_seconds(ready_at),
            ..Default::default()
        });
        p.status
            .container_statuses
            .push(rk_api_core::ContainerStatus {
                restart_count: restarts,
                ..Default::default()
            });
        Arc::new(Kube(p))
    }

    /// Every violation of a strict weak order by [`pod_deletion_less`] over
    /// `pods` (irreflexivity, asymmetry, transitivity of `<` and of
    /// incomparability), as `(a, b, c)` UIDs.
    fn order_violations(pods: &[Arc<Kube<Pod>>], now: Time) -> Vec<(String, String, String)> {
        let less = |a: &Kube<Pod>, b: &Kube<Pod>| pod_deletion_less(a, 0, b, 0, now);
        let eq = |a: &Kube<Pod>, b: &Kube<Pod>| !less(a, b) && !less(b, a);
        let uid = |p: &Kube<Pod>| p.metadata.uid.clone();
        let mut out = Vec::new();
        for a in pods {
            if less(a, a) {
                out.push((uid(a), uid(a), uid(a)));
            }
            for b in pods {
                if less(a, b) && less(b, a) {
                    out.push((uid(a), uid(b), uid(b)));
                }
                for c in pods {
                    let bad_lt = less(a, b) && less(b, c) && !less(a, c);
                    let bad_eq = eq(a, b) && eq(b, c) && !eq(a, c);
                    if bad_lt || bad_eq {
                        out.push((uid(a), uid(b), uid(c)));
                    }
                }
            }
        }
        out
    }

    #[test]
    fn deletion_order_is_a_strict_weak_order_with_equal_times() {
        let now = Time::from_unix_seconds(100_000);
        // A and B became Ready in the same second (exactly equal times), C one
        // second later (the same log2 bucket). Upstream's Less ranks A against B
        // by restarts but each against C by UID: uid-1 < uid-2 < uid-3 < uid-1.
        let a = ready_pod("uid-1", 99_000, 0, 98_000);
        let b = ready_pod("uid-3", 99_000, 1, 98_000);
        let c = ready_pod("uid-2", 99_001, 0, 98_000);
        // Non-ready pods: equal creation times fall through the same way.
        let mut d = (*ready_pod("uid-4", 0, 0, 98_000)).clone();
        d.status.conditions.clear();
        let mut e = (*ready_pod("uid-6", 0, 0, 98_000)).clone();
        e.status.conditions.clear();
        let mut f = (*ready_pod("uid-5", 0, 0, 98_001)).clone();
        f.status.conditions.clear();
        let zero = ready_pod("uid-0", 0, 0, 0);
        let pods = [a, b, c, Arc::new(d), Arc::new(e), Arc::new(f), zero];
        assert_eq!(order_violations(&pods, now), Vec::new());
        assert_eq!(order_violations(&pods, Time::default()), Vec::new());
    }

    #[test]
    fn scale_down_of_pods_ready_in_the_same_second_never_panics() {
        // The clusterloader2 load test shape: hundreds of replicas that became
        // Ready within a few seconds of each other, some with restarts. Before
        // the fix `sort_by` aborted the server here ("user-provided comparison
        // function does not correctly implement a total order").
        let now = Time::from_unix_seconds(100_000);
        let pods: Vec<_> = (0..300_i64)
            .map(|i| {
                let uid = format!("uid-{:03}", (i * 7919) % 300);
                ready_pod(&uid, 99_000 + i % 3, i32::from(i % 5 == 0), 98_000 + i % 2)
            })
            .collect();
        let victims = pods_to_delete(&pods, &pods, 150, now);
        assert_eq!(victims.len(), 150);
        // Same ready-age bucket: higher restarts go first, then UID order.
        let mut keys: Vec<_> = victims
            .iter()
            .map(|p| (Reverse(max_container_restarts(p)), p.metadata.uid.clone()))
            .collect();
        let sorted = {
            let mut s = keys.clone();
            s.sort();
            s
        };
        assert_eq!(keys, sorted);
        keys.dedup();
        assert_eq!(keys.len(), 150);
    }
    fn status_error(code: i32, causes: &[&str]) -> ControllerError {
        let details = (!causes.is_empty()).then(|| {
            Box::new(rk_api_meta::StatusDetails {
                causes: causes
                    .iter()
                    .map(|c| rk_api_meta::StatusCause {
                        reason: (*c).to_owned(),
                        ..rk_api_meta::StatusCause::default()
                    })
                    .collect(),
                ..rk_api_meta::StatusDetails::default()
            })
        });
        ControllerError::from(ClientError::from_status(rk_api_meta::Status {
            code,
            reason: "Forbidden".to_owned(),
            details,
            ..rk_api_meta::Status::default()
        }))
    }

    #[test]
    fn only_namespace_terminating_cause_is_terminal() {
        let quota = status_error(403, &[]);
        assert!(is_forbidden(&quota));
        assert!(!is_namespace_terminating(&quota));
        let other_cause = status_error(403, &["FieldValueForbidden"]);
        assert!(!is_namespace_terminating(&other_cause));
        let terminating = status_error(403, &[NAMESPACE_TERMINATING_CAUSE]);
        assert!(is_namespace_terminating(&terminating));
    }

    #[test]
    fn claim_never_adopts_foreign_controlled_objects() {
        let mut owner = ObjectMeta {
            uid: "rs-1".to_owned(),
            namespace: "ns".to_owned(),
            ..ObjectMeta::default()
        };
        let mut child = ObjectMeta {
            namespace: "ns".to_owned(),
            ..ObjectMeta::default()
        };
        assert_eq!(classify_claim(&owner, &child, true), ClaimDecision::Adopt);
        assert_eq!(classify_claim(&owner, &child, false), ClaimDecision::Ignore);
        child.owner_references.push(OwnerReference {
            uid: "other".to_owned(),
            controller: Some(true),
            ..OwnerReference::default()
        });
        assert_eq!(classify_claim(&owner, &child, true), ClaimDecision::Ignore);
        if let Some(r) = child.owner_references.first_mut() {
            r.uid = "rs-1".to_owned();
        }
        assert_eq!(classify_claim(&owner, &child, true), ClaimDecision::Owned);
        assert_eq!(
            classify_claim(&owner, &child, false),
            ClaimDecision::Release
        );
        owner.deletion_timestamp = Some(Time::from_unix_seconds(1));
        assert_eq!(classify_claim(&owner, &child, false), ClaimDecision::Ignore);
    }

    #[test]
    fn event_names_follow_upstream_hex_unix_nano_and_uuid_fallback() {
        let ts: i64 = 1_700_000_000_123_456_789;
        let name = generate_event_name("web-rs", ts);
        assert_eq!(name, format!("web-rs.{ts:x}"));
        assert!(is_dns1123_subdomain(&name));

        // Over-long or invalid object names fall back to a lowercase UUID v4
        // matching `client-go/tools/record/util/util.go:52-55`.
        let long = "a".repeat(250);
        let fallback_long = generate_event_name(&long, ts);
        assert_eq!(fallback_long.len(), 36, "{fallback_long}");
        assert!(is_dns1123_subdomain(&fallback_long));

        let invalid = generate_event_name("---.", ts);
        assert_eq!(invalid.len(), 36, "{invalid}");
        assert!(is_dns1123_subdomain(&invalid));
    }

    #[test]
    fn event_spam_filter_enforces_burst_25_and_300s_refill() {
        let clock = rk_controller_runtime::ManualRuntimeClock::with_offsets(Duration::ZERO, 1_000);
        let rt_clock = RuntimeClock::Manual(Arc::clone(&clock));
        let mut corr = event_correlator(&rt_clock);
        let ev = |i: u32| {
            let mut ev = Event::default();
            ev.source.component = "controllermanager".to_owned();
            ev.involved_object = ObjectReference {
                api_version: "policy/v1".to_owned(),
                kind: "PodDisruptionBudget".to_owned(),
                namespace: "ns".to_owned(),
                name: "pdb-1".to_owned(),
                uid: "uid-1".to_owned(),
                ..ObjectReference::default()
            };
            ev.type_ = "Warning".to_owned();
            ev.reason = "UnmanagedPods".to_owned();
            // Distinct messages: the spam bucket ignores reason and message.
            ev.message = format!("m{i}");
            ev
        };

        for i in 0..DEFAULT_SPAM_BURST {
            assert!(
                corr.correlate(ev(i)).is_some(),
                "event {i} within burst 25 must pass"
            );
        }
        assert!(
            corr.correlate(ev(25)).is_none(),
            "26th event within 5m must be suppressed"
        );
        // 299s is not enough for 1 token (rate = 1/300s).
        clock.advance(Duration::from_secs(299));
        assert!(corr.correlate(ev(26)).is_none());
        // At 300s, 1 token refills and passes, then the next is suppressed again.
        clock.advance(Duration::from_secs(1));
        assert!(corr.correlate(ev(27)).is_some());
        assert!(corr.correlate(ev(28)).is_none());
    }

    #[test]
    fn event_correlator_aggregate_omits_reporting_fields_and_uses_hex_unix_nano_name() {
        let mut corr = EventCorrelator::new();
        let mut last_agg = None;
        for i in 0..DEFAULT_AGGREGATE_MAX_EVENTS {
            let t = Time::from_unix_seconds(1_700_000_000 + i64::try_from(i).unwrap());
            let mut ev = Event::default();
            ev.metadata.name = format!("pdb-1.custom-{i}");
            ev.metadata.namespace = "ns".to_owned();
            ev.involved_object = ObjectReference {
                api_version: "policy/v1".to_owned(),
                kind: "PodDisruptionBudget".to_owned(),
                namespace: "ns".to_owned(),
                name: "pdb-1".to_owned(),
                uid: "uid-1".to_owned(),
                ..ObjectReference::default()
            };
            ev.source.component = "controllermanager".to_owned();
            ev.reporting_component = "controllermanager".to_owned();
            ev.reporting_instance = "inst-1".to_owned();
            ev.type_ = "Warning".to_owned();
            ev.reason = "UnmanagedPods".to_owned();
            ev.message = format!("distinct message {i}");
            ev.first_timestamp = t;
            ev.last_timestamp = t;
            ev.count = 1;
            let res = corr.correlate(ev).expect("within the spam burst");
            if i + 1 == DEFAULT_AGGREGATE_MAX_EVENTS {
                last_agg = Some(res.event);
            }
        }
        let agg = last_agg.expect("10th distinct message triggers aggregate");
        assert!(agg.message.starts_with("(combined from similar events): "));
        assert!(
            agg.reporting_component.is_empty() && agg.reporting_instance.is_empty(),
            "aggregate event must omit reporting fields: component={:?} instance={:?}",
            agg.reporting_component,
            agg.reporting_instance
        );
        let suffix = agg
            .metadata
            .name
            .strip_prefix("pdb-1.")
            .expect("aggregate event name must be <object>.<hex UnixNano>");
        assert!(
            !suffix.is_empty()
                && suffix
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()),
            "aggregate suffix must be lowercase hex UnixNano: {}",
            agg.metadata.name
        );
    }

    #[test]
    fn event_recorder_drops_non_blocking_when_full() {
        let (rec, mut rx) = EventRecorder::channel(2);
        assert!(rec.try_record(Event::default()));
        assert!(rec.try_record(Event::default()));
        // Third send must drop immediately without blocking.
        assert!(!rec.try_record(Event::default()));
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn event_correlator_dedups_identical_events_and_preserves_first_timestamp() {
        let mut corr = EventCorrelator::new();
        let make = |name: &str, ts: i64| {
            let t = Time::from_unix_seconds(ts);
            let mut ev = Event::default();
            ev.metadata.name = name.to_owned();
            ev.metadata.namespace = "ns".to_owned();
            ev.involved_object = ObjectReference {
                api_version: "policy/v1".to_owned(),
                kind: "PodDisruptionBudget".to_owned(),
                namespace: "ns".to_owned(),
                name: "pdb-1".to_owned(),
                uid: "uid-1".to_owned(),
                ..ObjectReference::default()
            };
            ev.source = EventSource {
                component: "controllermanager".to_owned(),
                host: String::new(),
            };
            ev.type_ = "Warning".to_owned();
            ev.reason = "UnmanagedPods".to_owned();
            ev.message = "unmanaged pod found".to_owned();
            ev.first_timestamp = t;
            ev.last_timestamp = t;
            ev.count = 1;
            ev
        };

        let first = corr.correlate(make("pdb-1.aaa", 100)).expect("first");
        assert!(first.patch.is_none());
        assert_eq!(first.event.count, 1);
        assert_eq!(first.event.metadata.name, "pdb-1.aaa");
        assert!(first.event.series.is_none());

        let mut saved = first.event.clone();
        saved.metadata.resource_version = "42".to_owned();
        corr.update_state(first.key, &saved);

        let second = corr.correlate(make("pdb-1.bbb", 105)).expect("second");
        let patch_bytes = second
            .patch
            .expect("duplicate event must produce merge patch");
        assert_eq!(second.event.metadata.name, "pdb-1.aaa");
        assert_eq!(second.event.metadata.resource_version, "42");
        assert_eq!(second.event.count, 2);
        assert_eq!(second.event.first_timestamp, Time::from_unix_seconds(100));
        assert_eq!(second.event.last_timestamp, Time::from_unix_seconds(105));
        assert!(second.event.series.is_none());
        let patch_val: serde_json::Value = serde_json::from_slice(&patch_bytes).unwrap();
        assert_eq!(patch_val["count"], 2);
        assert_eq!(patch_val["message"], "unmanaged pod found");
    }
}
