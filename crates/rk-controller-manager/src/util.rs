//! Shared controller helpers ported from upstream
//! `pkg/controller/controller_utils.go`, `pkg/api/v1/pod/util.go`,
//! `k8s.io/apimachinery/pkg/util/intstr`, and `k8s.io/apimachinery/pkg/util/rand`.

use core::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::hash::BuildHasher;
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock};

use rk_api_core::{Event, EventSource, ObjectReference, Pod, PodTemplateSpec};
use rk_api_meta::{
    DeleteOptions, IntOrString, LabelSelector, ObjectMeta, OwnerReference, Preconditions, Time,
};
use rk_client_api::{ClientError, RequestContext};
use rk_controller_runtime::{ControllerError, RuntimeClock, RuntimeInstant};
use tokio::sync::mpsc;

use crate::resource::{ApiKind, Kube};

/// Default bounded capacity of the asynchronous Event recorder channel.
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;
/// Maximum LRU entries kept by [`EventCorrelator`] (upstream
/// `client-go/tools/record/events_cache.go:36` `maxLruCacheEntries`).
pub const MAX_EVENT_CORRELATOR_ENTRIES: usize = 4096;
/// Distinct messages per `(source, involvedObject, type, reason, reporting*)`
/// within [`DEFAULT_AGGREGATE_INTERVAL_SECS`] before aggregation kicks in
/// (`client-go/tools/record/events_cache.go:40`).
pub const DEFAULT_AGGREGATE_MAX_EVENTS: usize = 10;
/// Rolling aggregation window in seconds
/// (`client-go/tools/record/events_cache.go:41`).
pub const DEFAULT_AGGREGATE_INTERVAL_SECS: i64 = 600;
/// Upstream `defaultSpamBurst` (`client-go/tools/record/events_cache.go:47`):
/// burst of 25 events allowed per `(source, involvedObject, type)`.
pub const DEFAULT_SPAM_BURST: u32 = 25;
/// Upstream `defaultSpamQPS` (`client-go/tools/record/events_cache.go:48`):
/// refill rate of 1 token per 300 seconds (5 minutes).
pub const DEFAULT_SPAM_QPS: f64 = 1.0 / 300.0;

/// Spam-filter key (`client-go/tools/record/events_cache.go:70-82` `getSpamKey`).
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
    last_refill: RuntimeInstant,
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
            DEFAULT_SPAM_BURST,
            DEFAULT_SPAM_QPS,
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
    pub fn filter(&mut self, event: &Event, now: RuntimeInstant) -> bool {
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

/// Exact-match correlation key (`client-go/tools/record/events_cache.go:52-67`
/// `getEventKey`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct ExactEventKey {
    component: String,
    host: String,
    kind: String,
    namespace: String,
    name: String,
    field_path: String,
    uid: String,
    api_version: String,
    event_type: String,
    reason: String,
    message: String,
}

impl ExactEventKey {
    fn from_event(ev: &Event) -> Self {
        Self {
            component: ev.source.component.clone(),
            host: ev.source.host.clone(),
            kind: ev.involved_object.kind.clone(),
            namespace: ev.involved_object.namespace.clone(),
            name: ev.involved_object.name.clone(),
            field_path: ev.involved_object.field_path.clone(),
            uid: ev.involved_object.uid.clone(),
            api_version: ev.involved_object.api_version.clone(),
            event_type: ev.type_.clone(),
            reason: ev.reason.clone(),
            message: ev.message.clone(),
        }
    }
}

/// Reason-level aggregation key (`client-go/tools/record/events_cache.go:163-178`
/// `EventAggregatorByReasonFunc`).
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct AggregateEventKey {
    component: String,
    host: String,
    kind: String,
    namespace: String,
    name: String,
    uid: String,
    api_version: String,
    event_type: String,
    reason: String,
    reporting_component: String,
    reporting_instance: String,
}

impl AggregateEventKey {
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
            reason: ev.reason.clone(),
            reporting_component: ev.reporting_component.clone(),
            reporting_instance: ev.reporting_instance.clone(),
        }
    }
}

/// Cache key identifying a correlated `core/v1` `Event` series in
/// [`EventCorrelator`].
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct EventCorrelationKey(CorrelatorKeyKind);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum CorrelatorKeyKind {
    Exact(ExactEventKey),
    Aggregate(AggregateEventKey),
}

#[derive(Clone, Debug)]
struct AggregateRecord {
    local_keys: HashSet<String>,
    last_timestamp: Time,
}

#[derive(Clone, Debug)]
struct EventLog {
    count: i32,
    first_timestamp: Time,
    name: String,
    resource_version: String,
}

/// Bounded LRU-evicting map (FIFO/touch order via generation stamps) so the
/// correlator never grows unboundedly.
#[derive(Debug)]
struct BoundedCache<K, V> {
    max_entries: usize,
    seq: u64,
    map: HashMap<K, (u64, V)>,
    order: VecDeque<(u64, K)>,
}

impl<K: Clone + Eq + core::hash::Hash, V> BoundedCache<K, V> {
    fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seq: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(_, v)| v)
    }

    fn insert(&mut self, key: K, val: V) {
        self.seq = self.seq.wrapping_add(1);
        let stamp = self.seq;
        self.map.insert(key.clone(), (stamp, val));
        self.order.push_back((stamp, key));
        while self.map.len() > self.max_entries {
            let Some((old_stamp, old_key)) = self.order.pop_front() else {
                break;
            };
            if self
                .map
                .get(&old_key)
                .is_some_and(|(cur_stamp, _)| *cur_stamp == old_stamp)
            {
                self.map.remove(&old_key);
            }
        }
        // Periodically compact superseded order entries.
        if self.order.len() > self.max_entries.saturating_mul(4) {
            self.order
                .retain(|(g, k)| self.map.get(k).is_some_and(|(cur_stamp, _)| cur_stamp == g));
        }
    }
}

/// Result of correlating an outgoing `core/v1` `Event` via [`EventCorrelator`].
#[derive(Clone, Debug)]
pub struct CorrelatedEvent {
    /// Correlation key to pass back to [`EventCorrelator::update_state`] once
    /// the server write commits.
    pub key: EventCorrelationKey,
    /// Event ready for create (when `patch` is `None`) or create-fallback on
    /// 404 (when `patch` is `Some`).
    pub event: Event,
    /// JSON merge patch (`count`, `lastTimestamp`, `message`) when updating an
    /// already-recorded Event (`event.count > 1`), or `None` on first
    /// occurrence.
    pub patch: Option<Vec<u8>>,
}

/// Upstream `client-go/tools/record.EventCorrelator`
/// (`k8s.io/client-go/tools/record/events_cache.go:242-526`): aggregates
/// repetitive similar messages and deduplicates identical `core/v1` `Event`s
/// into a single server-side object with incrementing `count` and updated
/// `lastTimestamp` (preserving `firstTimestamp` and leaving `series` unset).
#[derive(Debug)]
pub struct EventCorrelator {
    max_aggregate_events: usize,
    aggregate_interval_secs: i64,
    aggregates: BoundedCache<AggregateEventKey, AggregateRecord>,
    logs: BoundedCache<EventCorrelationKey, EventLog>,
}

impl Default for EventCorrelator {
    fn default() -> Self {
        Self::new()
    }
}

impl EventCorrelator {
    /// Creates an [`EventCorrelator`] with upstream defaults
    /// (`maxLruCacheEntries = 4096`, `defaultAggregateMaxEvents = 10`,
    /// `defaultAggregateIntervalInSeconds = 600`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(
            MAX_EVENT_CORRELATOR_ENTRIES,
            DEFAULT_AGGREGATE_MAX_EVENTS,
            DEFAULT_AGGREGATE_INTERVAL_SECS,
        )
    }

    /// Creates an [`EventCorrelator`] with explicit cache and aggregation
    /// limits (useful for unit tests).
    #[must_use]
    pub fn with_limits(
        max_entries: usize,
        max_aggregate_events: usize,
        aggregate_interval_secs: i64,
    ) -> Self {
        Self {
            max_aggregate_events: max_aggregate_events.max(1),
            aggregate_interval_secs: aggregate_interval_secs.max(1),
            aggregates: BoundedCache::new(max_entries),
            logs: BoundedCache::new(max_entries),
        }
    }

    /// Correlates `new_event` (`events_cache.go:510-520` `EventCorrelate`).
    ///
    /// First occurrence returns `patch: None` (`count == 1`). Subsequent
    /// occurrences of the same key reuse the existing object's `metadata.name`,
    /// `metadata.resourceVersion` and `firstTimestamp`, increment `count`,
    /// update `lastTimestamp`, and return a JSON merge patch matching upstream
    /// `eventLogger.eventObserve` (`events_cache.go:327-370`).
    pub fn correlate(&mut self, event: Event) -> CorrelatedEvent {
        let (mut event, key) = self.aggregate(event);
        let patch = if let Some(last) = self.logs.get(&key).cloned() {
            if last.count > 0 {
                event.metadata.name = last.name;
                event.metadata.resource_version = last.resource_version;
                event.first_timestamp = last.first_timestamp;
                event.count = last.count.saturating_add(1);
                event.series = None;
                let mut ts = Vec::with_capacity(24);
                event.last_timestamp.write_rfc3339(&mut ts);
                let ts_str = String::from_utf8(ts).unwrap_or_default();
                let mut patch_map = serde_json::Map::new();
                patch_map.insert("count".to_owned(), serde_json::Value::from(event.count));
                patch_map.insert(
                    "lastTimestamp".to_owned(),
                    serde_json::Value::String(ts_str),
                );
                patch_map.insert(
                    "message".to_owned(),
                    serde_json::Value::String(event.message.clone()),
                );
                serde_json::to_vec(&serde_json::Value::Object(patch_map)).ok()
            } else {
                None
            }
        } else {
            None
        };
        self.logs.insert(
            key.clone(),
            EventLog {
                count: event.count,
                first_timestamp: event.first_timestamp,
                name: event.metadata.name.clone(),
                resource_version: event.metadata.resource_version.clone(),
            },
        );
        CorrelatedEvent { key, event, patch }
    }

    /// Updates cached `name`, `resourceVersion`, `firstTimestamp`, and `count`
    /// from the Event returned by the server (`events_cache.go:373-387`
    /// `updateState`).
    pub fn update_state(&mut self, key: EventCorrelationKey, saved: &Event) {
        self.logs.insert(
            key,
            EventLog {
                count: saved.count,
                first_timestamp: saved.first_timestamp,
                name: saved.metadata.name.clone(),
                resource_version: saved.metadata.resource_version.clone(),
            },
        );
    }

    fn aggregate(&mut self, event: Event) -> (Event, EventCorrelationKey) {
        let exact_key =
            EventCorrelationKey(CorrelatorKeyKind::Exact(ExactEventKey::from_event(&event)));
        let agg_key = AggregateEventKey::from_event(&event);
        let now = event.last_timestamp;
        let mut record =
            self.aggregates
                .get(&agg_key)
                .cloned()
                .unwrap_or_else(|| AggregateRecord {
                    local_keys: HashSet::new(),
                    last_timestamp: Time::ZERO,
                });
        let elapsed = now
            .unix_seconds()
            .saturating_sub(record.last_timestamp.unix_seconds());
        if record.last_timestamp.is_zero() || elapsed > self.aggregate_interval_secs {
            record.local_keys.clear();
        }
        record.local_keys.insert(event.message.clone());
        record.last_timestamp = now;
        let should_aggregate = record.local_keys.len() >= self.max_aggregate_events;
        if should_aggregate {
            // Keep the local-key set bounded below max, matching `events_cache.go:278`.
            if let Some(victim) = record.local_keys.iter().next().cloned() {
                record.local_keys.remove(&victim);
            }
        }
        self.aggregates.insert(agg_key.clone(), record);
        if !should_aggregate {
            return (event, exact_key);
        }
        // Upstream `events_cache.go:282-296`: aggregate Event omits
        // `reportingComponent` / `reportingInstance` and uses `<object>.<hex UnixNano>`.
        let base_nanos = now
            .unix_seconds()
            .saturating_mul(1_000_000_000)
            .saturating_add(i64::from(now.nanos()));
        let agg_nanos = next_event_unix_nano(base_nanos);
        let mut combined = Event::default();
        combined.metadata.name = format!("{}.{:x}", event.involved_object.name, agg_nanos);
        combined.metadata.namespace = event.metadata.namespace;
        combined.count = 1;
        combined.first_timestamp = now;
        combined.last_timestamp = now;
        combined.involved_object = event.involved_object;
        combined.message = format!("(combined from similar events): {}", event.message);
        combined.type_ = event.type_;
        combined.reason = event.reason;
        combined.source = event.source;
        (
            combined,
            EventCorrelationKey(CorrelatorKeyKind::Aggregate(agg_key)),
        )
    }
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
static LAST_EVENT_UNIX_NANO: AtomicU64 = AtomicU64::new(0);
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

/// Returns `candidate_nanos` when strictly newer than the last event timestamp,
/// otherwise bumps by +1ns so two distinct events emitted in the same frozen
/// manual-clock instant still carry distinct `<object>.<hex UnixNano>` names.
fn next_event_unix_nano(candidate_nanos: i64) -> i64 {
    let cand = u64::try_from(candidate_nanos.max(0)).unwrap_or(0);
    let mut prev = LAST_EVENT_UNIX_NANO.load(AtomicOrdering::Relaxed);
    loop {
        let next = if cand > prev {
            cand
        } else {
            prev.saturating_add(1)
        };
        match LAST_EVENT_UNIX_NANO.compare_exchange_weak(
            prev,
            next,
            AtomicOrdering::Relaxed,
            AtomicOrdering::Relaxed,
        ) {
            Ok(_) => return i64::try_from(next).unwrap_or(i64::MAX),
            Err(actual) => prev = actual,
        }
    }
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
        if b.len() > 63 || !is_alnum(first) || !is_alnum(last) {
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
        ev.reason = reason.to_owned();
        ev.message = message;
        ev.source = EventSource {
            component: component.to_owned(),
            host: String::new(),
        };
        ev.first_timestamp = now;
        ev.last_timestamp = now;
        ev.count = 1;
        ev.type_ = event_type.to_owned();
        ev.reporting_component = component.to_owned();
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

/// Upstream `logarithmicRankDiff`: compares `floor(log2(now - t))` buckets.
fn log_rank_diff(t1: Time, t2: Time, now: Time) -> i64 {
    let rank = |t: Time| -> i64 {
        let d = duration_nanos_since(now, t);
        if d > 0 {
            i64::from(u128::try_from(d).map_or(0, u128::ilog2))
        } else {
            -1
        }
    };
    rank(t1) - rank(t2)
}

/// `afterOrZero(t1, t2)`: `t1` zero ranks first, otherwise newer first.
fn after_or_zero(t1: Time, t2: Time) -> bool {
    if t1.is_zero() || t2.is_zero() {
        return t1.is_zero();
    }
    t1 > t2
}

fn compare_times_for_deletion(
    a: Time,
    b: Time,
    now: Time,
    uid_a: &str,
    uid_b: &str,
) -> Option<bool> {
    if a == b {
        return None;
    }
    if now.is_zero() || a.is_zero() || b.is_zero() {
        return Some(after_or_zero(a, b));
    }
    let diff = log_rank_diff(a, b, now);
    if diff == 0 {
        return Some(uid_a < uid_b);
    }
    Some(diff < 0)
}

/// Upstream `ActivePodsWithRanks.Less(i, j)` with `PodDeletionCost` and
/// `LogarithmicScaleDown` enabled (both GA): returns `true` when `a` should
/// be deleted before `b`.
///
/// Order: unassigned < assigned; `Pending` < `Unknown` < `Running`; not-ready <
/// ready; lower `pod-deletion-cost` < higher; doubled-up (higher rank) <
/// not doubled-up; ready for less time < more; more restarts < fewer; newer <
/// older.
#[must_use]
pub fn pod_deletion_less(a: &Pod, rank_a: usize, b: &Pod, rank_b: usize, now: Time) -> bool {
    let (na, nb) = (&a.spec.node_name, &b.spec.node_name);
    if na != nb && (na.is_empty() || nb.is_empty()) {
        return na.is_empty();
    }
    let (pa, pb) = (
        phase_ordinal(&a.status.phase),
        phase_ordinal(&b.status.phase),
    );
    if pa != pb {
        return pa < pb;
    }
    let (ra, rb) = (is_pod_ready(a), is_pod_ready(b));
    if ra != rb {
        return !ra;
    }
    let (ca, cb) = (pod_deletion_cost(a), pod_deletion_cost(b));
    if ca != cb {
        return ca < cb;
    }
    if rank_a != rank_b {
        return rank_a > rank_b;
    }
    if ra && rb {
        let ta = pod_ready_time(a).unwrap_or_default();
        let tb = pod_ready_time(b).unwrap_or_default();
        if let Some(less) =
            compare_times_for_deletion(ta, tb, now, &a.metadata.uid, &b.metadata.uid)
        {
            return less;
        }
    }
    let (xa, xb) = (max_container_restarts(a), max_container_restarts(b));
    if xa != xb {
        return xa > xb;
    }
    compare_times_for_deletion(
        a.metadata.creation_timestamp,
        b.metadata.creation_timestamp,
        now,
        &a.metadata.uid,
        &b.metadata.uid,
    )
    .unwrap_or(false)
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
    let mut ranked: Vec<(usize, &Arc<Kube<Pod>>)> = candidates
        .iter()
        .map(|p| {
            (
                on_node.get(p.spec.node_name.as_str()).copied().unwrap_or(0),
                p,
            )
        })
        .collect();
    ranked.sort_by(|(ra, a), (rb, b)| {
        if pod_deletion_less(a, *ra, b, *rb, now) {
            Ordering::Less
        } else if pod_deletion_less(b, *rb, a, *ra, now) {
            Ordering::Greater
        } else {
            Ordering::Equal
        }
    });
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
    pod.metadata.namespace = namespace.to_owned();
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
        use core::time::Duration;
        let clock = rk_controller_runtime::ManualRuntimeClock::with_offsets(Duration::ZERO, 1_000);
        let rt_clock = RuntimeClock::Manual(Arc::clone(&clock));
        let mut filter = EventSourceObjectSpamFilter::new();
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

        for i in 0..DEFAULT_SPAM_BURST {
            assert!(
                !filter.filter(&ev, rt_clock.now_monotonic()),
                "event {i} within burst 25 must pass"
            );
        }
        assert!(
            filter.filter(&ev, rt_clock.now_monotonic()),
            "26th event within 5m must be suppressed"
        );
        // 299s is not enough for 1 token (rate = 1/300s).
        clock.advance(Duration::from_secs(299));
        assert!(filter.filter(&ev, rt_clock.now_monotonic()));
        // At 300s, 1 token refills and passes, then 27th is suppressed again.
        clock.advance(Duration::from_secs(1));
        assert!(!filter.filter(&ev, rt_clock.now_monotonic()));
        assert!(filter.filter(&ev, rt_clock.now_monotonic()));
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
            let res = corr.correlate(ev);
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

        let first = corr.correlate(make("pdb-1.aaa", 100));
        assert!(first.patch.is_none());
        assert_eq!(first.event.count, 1);
        assert_eq!(first.event.metadata.name, "pdb-1.aaa");
        assert!(first.event.series.is_none());

        let mut saved = first.event.clone();
        saved.metadata.resource_version = "42".to_owned();
        corr.update_state(first.key, &saved);

        let second = corr.correlate(make("pdb-1.bbb", 105));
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
