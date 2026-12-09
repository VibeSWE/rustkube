//! # `rk-event-record`: upstream's `client-go/tools/record` `EventCorrelator`
//!
//! One implementation of how repeated `core/v1` Events are folded, shared by every
//! RustKube component that records Events (the controller-manager and the kubelet),
//! ported from `k8s.io/client-go/tools/record/events_cache.go`:
//!
//! * **dedup** (`eventLogger`): an Event identical to one already recorded (same
//!   source, involved object incl. `fieldPath`, type, reason and message) becomes a
//!   merge patch of that Event's `count` / `lastTimestamp` / `message`
//!   ([`CorrelatedEvent::patch`]) instead of a new object;
//! * **aggregation** (`EventAggregator`): from the [`DEFAULT_AGGREGATE_MAX_EVENTS`]th
//!   distinct message for one source / object / type / reason within
//!   [`DEFAULT_AGGREGATE_INTERVAL_SECS`], messages fold into one
//!   `(combined from similar events): <message>` Event;
//! * **spam filter** (`EventSourceObjectSpamFilter`): after both, a token bucket per
//!   source / object / type ([`spam_key`]) lets [`DEFAULT_SPAM_BURST`] Events through,
//!   then one per 5 minutes ([`DEFAULT_SPAM_QPS`]); a tripped bucket makes
//!   [`EventCorrelator::correlate`] return `None` (upstream `Skip`): the Event is neither
//!   created nor patched, but the dedup count above still advanced, so the next Event
//!   that gets through carries every observation.
//!
//! Every cache is bounded ([`MAX_EVENT_CORRELATOR_ENTRIES`], [`BoundedCache`]). The
//! caller sends the result (create, or patch with a create fallback on 404) and feeds
//! the saved object back through [`EventCorrelator::update_state`]. Options and the
//! spam filter's clock are injectable ([`CorrelatorOptions`], [`PassiveClock`]). Pure
//! data: no I/O, no async runtime, no `serde_json`.

#![deny(clippy::indexing_slicing)]

use core::time::Duration;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use rk_api_core::Event;
use rk_api_meta::Time;
use rk_api_meta::wellknown::write_json_string;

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
/// Events one source may send about one object (and type) before the spam filter
/// throttles it (`client-go/tools/record/events_cache.go:47` `defaultSpamBurst`).
pub const DEFAULT_SPAM_BURST: u32 = 25;
/// Spam-filter refill rate, one token per 5 minutes
/// (`client-go/tools/record/events_cache.go:48` `defaultSpamQPS`). A Go `float32`
/// upstream and here, so one token takes 299.999_99 s, not exactly 300 s.
pub const DEFAULT_SPAM_QPS: f32 = 1.0 / 300.0;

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
pub struct BoundedCache<K, V> {
    max_entries: usize,
    seq: u64,
    map: HashMap<K, (u64, V)>,
    order: VecDeque<(u64, K)>,
}

impl<K: Clone + Eq + core::hash::Hash, V> BoundedCache<K, V> {
    /// An empty cache holding at most `max_entries` (at least 1) keys.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            seq: 0,
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    /// The value cached for `key` (does not refresh its recency).
    #[must_use]
    pub fn get(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(_, v)| v)
    }

    /// Inserts or replaces `key` as the most recent entry, evicting the least
    /// recently inserted keys beyond the capacity.
    pub fn insert(&mut self, key: K, val: V) {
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

/// Upstream `EventSpamKeyFunc`: appends the spam-filter key of an Event to `out`
/// (which the filter hands over empty). A custom one (`CorrelatorOptions::spam_key_fn`)
/// throttles by another grouping, e.g. per reason.
pub type EventSpamKeyFn = fn(&Event, &mut String);

/// Upstream `getSpamKey` (`client-go/tools/record/events_cache.go:69-82`): source
/// component and host, then the involved object's kind, namespace, name, UID and
/// apiVersion, then the Event type, joined with no separator exactly like upstream's
/// `strings.Join(…, "")`. `fieldPath`, `reason` and `message` are not part of it, so
/// every container, reason and message of one object shares one bucket per type.
pub fn spam_key(event: &Event, out: &mut String) {
    let o = &event.involved_object;
    let parts = [
        event.source.component.as_str(),
        event.source.host.as_str(),
        o.kind.as_str(),
        o.namespace.as_str(),
        o.name.as_str(),
        o.uid.as_str(),
        o.api_version.as_str(),
        event.type_.as_str(),
    ];
    out.reserve(parts.iter().map(|p| p.len()).sum());
    for part in parts {
        out.push_str(part);
    }
}

/// Upstream `clock.PassiveClock` as the spam filter reads it: now, as an offset from
/// a fixed origin of the clock's choosing. Production clocks should be monotonic (Go's
/// `time.Now()` carries a monotonic reading that `Time.Sub` prefers); a step backwards
/// counts as no time passing, like `rate.Limiter.advance`. Tests inject a manual clock.
pub trait PassiveClock: Send + Sync + core::fmt::Debug {
    /// The current time since this clock's origin.
    fn now(&self) -> Duration;
}

/// Shared [`PassiveClock`] handle.
pub type SharedPassiveClock = Arc<dyn PassiveClock>;

/// The default [`PassiveClock`] (upstream `clock.RealClock`): process-wide monotonic
/// time ([`Instant`]), immune to wall-clock steps.
#[derive(Clone, Copy, Debug, Default)]
pub struct MonotonicClock;

impl PassiveClock for MonotonicClock {
    fn now(&self) -> Duration {
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        ORIGIN.get_or_init(Instant::now).elapsed()
    }
}

/// One spam-filter bucket: `golang.org/x/time/rate.Limiter` (v0.15.0, the version
/// client-go v1.37.3 pins) as `flowcontrol.tokenBucketPassiveRateLimiter.TryAccept`
/// drives it (`AllowN(now, 1)`), in the same `float64` arithmetic.
#[derive(Clone, Copy, Debug)]
struct TokenBucket {
    tokens: f64,
    /// `Limiter.last` in nanoseconds; `None` is Go's zero `time.Time`.
    last: Option<i64>,
}

const NANOS_PER_SEC: i64 = 1_000_000_000;

impl TokenBucket {
    /// `rate.NewLimiter(limit, burst)`: starts full.
    fn full(burst: u32) -> Self {
        Self {
            tokens: f64::from(burst),
            last: None,
        }
    }

    /// `Limiter.reserveN(now, 1, 0).ok`: the state only moves when it accepts.
    fn try_accept(&mut self, now: i64, limit: f64, burst: u32) -> bool {
        if limit.is_infinite() && limit > 0.0 {
            return true;
        }
        // `advance`: a `now` before `last` counts as no time passing; from the zero
        // time `Time.Sub` saturates at the largest Duration.
        let elapsed = self
            .last
            .map_or(i64::MAX, |last| now.saturating_sub(last.min(now)));
        let mut tokens = self.tokens + tokens_from_duration(limit, elapsed);
        let cap = f64::from(burst);
        if tokens > cap {
            tokens = cap;
        }
        tokens -= 1.0;
        let wait = if tokens < 0.0 {
            duration_from_tokens(limit, -tokens)
        } else {
            0
        };
        let ok = burst >= 1 && wait <= 0;
        if ok {
            self.last = Some(now);
            self.tokens = tokens;
        }
        ok
    }
}

/// `Limit.tokensFromDuration` over Go's `Duration.Seconds`.
fn tokens_from_duration(limit: f64, nanos: i64) -> f64 {
    if limit <= 0.0 {
        return 0.0;
    }
    // Go's `float64(sec) + float64(nsec)/1e9`.
    let secs = (nanos / NANOS_PER_SEC) as f64 + (nanos % NANOS_PER_SEC) as f64 / 1e9;
    secs * limit
}

/// `Limit.durationFromTokens` in nanoseconds (Go truncates the float toward zero;
/// `InfDuration` is `i64::MAX`).
fn duration_from_tokens(limit: f64, tokens: f64) -> i64 {
    if limit <= 0.0 {
        return i64::MAX;
    }
    let nanos = (tokens / limit) * 1e9;
    if nanos > i64::MAX as f64 {
        i64::MAX
    } else {
        nanos as i64
    }
}

/// Upstream `client-go/tools/record.EventSourceObjectSpamFilter`
/// (`events_cache.go:90-152`): an LRU of token buckets keyed by
/// [`EventSpamKeyFn`] (default [`spam_key`]); each Event takes a token from its
/// bucket and is filtered when none is left. A rejected Event leaves the bucket as it
/// was but still refreshes its LRU recency (upstream always `cache.Add`s).
#[derive(Debug)]
pub struct EventSourceObjectSpamFilter {
    cache: BoundedCache<String, TokenBucket>,
    burst: u32,
    qps: f32,
    clock: SharedPassiveClock,
    spam_key_fn: EventSpamKeyFn,
    /// Reused key buffer (the cache keeps its own copies).
    key: String,
}

impl EventSourceObjectSpamFilter {
    /// Upstream `NewEventSourceObjectSpamFilter(lruCacheSize, burst, qps, clock,
    /// spamKeyFunc)`. A `burst` of 0 filters everything, as upstream's would.
    #[must_use]
    pub fn new(
        lru_cache_size: usize,
        burst: u32,
        qps: f32,
        clock: SharedPassiveClock,
        spam_key_fn: EventSpamKeyFn,
    ) -> Self {
        Self {
            cache: BoundedCache::new(lru_cache_size),
            burst,
            qps,
            clock,
            spam_key_fn,
            key: String::new(),
        }
    }

    /// Upstream `Filter`: `true` when `event`'s bucket is empty and the Event must be
    /// skipped (neither created nor patched).
    pub fn filter(&mut self, event: &Event) -> bool {
        self.key.clear();
        (self.spam_key_fn)(event, &mut self.key);
        let now = i64::try_from(self.clock.now().as_nanos()).unwrap_or(i64::MAX);
        let mut bucket = self
            .cache
            .get(&self.key)
            .copied()
            .unwrap_or_else(|| TokenBucket::full(self.burst));
        let accepted = bucket.try_accept(now, f64::from(self.qps), self.burst);
        self.cache.insert(self.key.clone(), bucket);
        !accepted
    }
}

/// Upstream `record.CorrelatorOptions` (`client-go/tools/record/event.go:55-90`):
/// a zero field takes the upstream default (`populateDefaults`). Upstream's
/// aggregation `KeyFunc` / `MessageFunc` are not configurable here: RustKube only uses
/// the by-reason defaults.
#[derive(Clone, Debug, Default)]
pub struct CorrelatorOptions {
    /// Entries of each LRU cache (aggregation, dedup, spam); 0 →
    /// [`MAX_EVENT_CORRELATOR_ENTRIES`].
    pub lru_cache_size: usize,
    /// Spam-filter burst; 0 → [`DEFAULT_SPAM_BURST`].
    pub burst_size: u32,
    /// Spam-filter refill in tokens per second; 0 → [`DEFAULT_SPAM_QPS`].
    pub qps: f32,
    /// Distinct messages before aggregation; 0 → [`DEFAULT_AGGREGATE_MAX_EVENTS`].
    pub max_events: usize,
    /// Aggregation window; 0 → [`DEFAULT_AGGREGATE_INTERVAL_SECS`].
    pub max_interval_in_seconds: i64,
    /// Spam-filter clock; `None` → [`MonotonicClock`].
    pub clock: Option<SharedPassiveClock>,
    /// Spam-filter key; `None` → [`spam_key`].
    pub spam_key_fn: Option<EventSpamKeyFn>,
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
/// (`k8s.io/client-go/tools/record/events_cache.go:400-526`): aggregates
/// repetitive similar messages, deduplicates identical `core/v1` `Event`s
/// into a single server-side object with incrementing `count` and updated
/// `lastTimestamp` (preserving `firstTimestamp` and leaving `series` unset), then
/// rate-limits each source / object / type with [`EventSourceObjectSpamFilter`].
#[derive(Debug)]
pub struct EventCorrelator {
    max_aggregate_events: usize,
    aggregate_interval_secs: i64,
    aggregates: BoundedCache<AggregateEventKey, AggregateRecord>,
    logs: BoundedCache<EventCorrelationKey, EventLog>,
    spam_filter: EventSourceObjectSpamFilter,
}

impl Default for EventCorrelator {
    fn default() -> Self {
        Self::new()
    }
}

impl EventCorrelator {
    /// Creates an [`EventCorrelator`] with upstream defaults (`NewEventCorrelator`:
    /// `maxLruCacheEntries = 4096`, `defaultAggregateMaxEvents = 10`,
    /// `defaultAggregateIntervalInSeconds = 600`, `defaultSpamBurst = 25`,
    /// `defaultSpamQPS = 1/300`, a monotonic clock).
    #[must_use]
    pub fn new() -> Self {
        Self::with_options(CorrelatorOptions::default())
    }

    /// Upstream `NewEventCorrelatorWithOptions`: zero options take the defaults.
    #[must_use]
    pub fn with_options(options: CorrelatorOptions) -> Self {
        let CorrelatorOptions {
            lru_cache_size,
            burst_size,
            qps,
            max_events,
            max_interval_in_seconds,
            clock,
            spam_key_fn,
        } = options;
        let lru = nonzero_or(lru_cache_size, MAX_EVENT_CORRELATOR_ENTRIES);
        Self {
            max_aggregate_events: nonzero_or(max_events, DEFAULT_AGGREGATE_MAX_EVENTS),
            aggregate_interval_secs: if max_interval_in_seconds == 0 {
                DEFAULT_AGGREGATE_INTERVAL_SECS
            } else {
                max_interval_in_seconds
            },
            aggregates: BoundedCache::new(lru),
            logs: BoundedCache::new(lru),
            spam_filter: EventSourceObjectSpamFilter::new(
                lru,
                if burst_size == 0 {
                    DEFAULT_SPAM_BURST
                } else {
                    burst_size
                },
                if qps == 0.0 { DEFAULT_SPAM_QPS } else { qps },
                clock.unwrap_or_else(|| Arc::new(MonotonicClock)),
                spam_key_fn.unwrap_or(spam_key),
            ),
        }
    }

    /// Creates an [`EventCorrelator`] with explicit cache and aggregation
    /// limits (useful for unit tests) and the default spam filter.
    #[must_use]
    pub fn with_limits(
        max_entries: usize,
        max_aggregate_events: usize,
        aggregate_interval_secs: i64,
    ) -> Self {
        Self::with_options(CorrelatorOptions {
            lru_cache_size: max_entries.max(1),
            max_events: max_aggregate_events.max(1),
            max_interval_in_seconds: aggregate_interval_secs.max(1),
            ..CorrelatorOptions::default()
        })
    }

    /// Correlates `new_event` (`events_cache.go:509-520` `EventCorrelate`):
    /// aggregate, then dedup, then the spam filter, in upstream's order.
    ///
    /// First occurrence returns `patch: None` (`count == 1`). Subsequent
    /// occurrences of the same key reuse the existing object's `metadata.name`,
    /// `metadata.resourceVersion` and `firstTimestamp`, increment `count`,
    /// update `lastTimestamp`, and return a JSON merge patch matching upstream
    /// `eventLogger.eventObserve` (`events_cache.go:327-370`).
    ///
    /// `None` is upstream's `Skip`: the spam filter tripped, so the caller must
    /// neither create nor patch anything. The observation still counted, so the next
    /// Event of that series that gets through patches in the full `count`.
    #[must_use]
    pub fn correlate(&mut self, event: Event) -> Option<CorrelatedEvent> {
        let (mut event, key) = self.aggregate(event);
        let patch = if let Some(last) = self.logs.get(&key).cloned() {
            if last.count > 0 {
                event.metadata.name = last.name;
                event.metadata.resource_version = last.resource_version;
                event.first_timestamp = last.first_timestamp;
                event.count = last.count.saturating_add(1);
                event.series = None;
                Some(merge_patch(&event))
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
        if self.spam_filter.filter(&event) {
            return None;
        }
        Some(CorrelatedEvent { key, event, patch })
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

const fn nonzero_or(value: usize, default: usize) -> usize {
    if value == 0 { default } else { value }
}

static LAST_EVENT_UNIX_NANO: AtomicU64 = AtomicU64::new(0);

/// Returns `candidate_nanos` when strictly newer than the last event timestamp,
/// otherwise bumps by +1ns so two distinct events emitted in the same frozen
/// manual-clock instant still carry distinct `<object>.<hex UnixNano>` names.
pub fn next_event_unix_nano(candidate_nanos: i64) -> i64 {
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

/// The merge patch upstream's two-way diff yields for a repeat
/// (`events_cache.go:350-366`): `{"count":N,"lastTimestamp":"…","message":"…"}`.
fn merge_patch(event: &Event) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + event.message.len());
    out.extend_from_slice(b"{\"count\":");
    out.extend_from_slice(event.count.to_string().as_bytes());
    out.extend_from_slice(b",\"lastTimestamp\":\"");
    event.last_timestamp.write_rfc3339(&mut out);
    out.extend_from_slice(b"\",\"message\":");
    write_json_string(&event.message, &mut out);
    out.push(b'}');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rk_api_core::ObjectReference;
    use std::sync::{Mutex, PoisonError};

    /// A correlation the spam filter let through.
    fn pass(c: &mut EventCorrelator, ev: Event) -> CorrelatedEvent {
        c.correlate(ev).expect("within the spam burst")
    }

    /// Upstream `testclocks.SimpleIntervalClock` (each read moves `step` forward
    /// first); `step == 0` is a manual clock moved by [`FakeClock::advance`].
    #[derive(Debug, Default)]
    struct FakeClock {
        now: Mutex<Duration>,
        step: Duration,
    }

    impl FakeClock {
        fn interval(step: Duration) -> Arc<Self> {
            Arc::new(Self {
                now: Mutex::new(Duration::from_secs(1_765_000_000)),
                step,
            })
        }

        fn advance(&self, by: Duration) {
            *self.now.lock().unwrap_or_else(PoisonError::into_inner) += by;
        }
    }

    impl PassiveClock for FakeClock {
        fn now(&self) -> Duration {
            let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
            *now += self.step;
            *now
        }
    }

    fn manual() -> Arc<FakeClock> {
        FakeClock::interval(Duration::ZERO)
    }

    fn correlator(clock: &Arc<FakeClock>, options: &CorrelatorOptions) -> EventCorrelator {
        let shared: SharedPassiveClock = Arc::clone(clock) as SharedPassiveClock;
        EventCorrelator::with_options(CorrelatorOptions {
            clock: Some(shared),
            ..options.clone()
        })
    }

    fn event(message: &str, at: i64) -> Event {
        let t = Time::from_unix_seconds(at);
        let mut ev = Event::default();
        ev.metadata.name = format!("p.{at:x}");
        ev.metadata.namespace = "ns".to_owned();
        ev.involved_object = ObjectReference {
            api_version: "v1".to_owned(),
            kind: "Pod".to_owned(),
            namespace: "ns".to_owned(),
            name: "p".to_owned(),
            uid: "u".to_owned(),
            field_path: "spec.containers{app}".to_owned(),
            ..ObjectReference::default()
        };
        ev.source.component = "kubelet".to_owned();
        ev.source.host = "n1".to_owned();
        ev.reporting_component = "kubelet".to_owned();
        ev.reporting_instance = "n1".to_owned();
        ev.type_ = "Warning".to_owned();
        ev.reason = "BackOff".to_owned();
        ev.message = message.to_owned();
        ev.first_timestamp = t;
        ev.last_timestamp = t;
        ev.count = 1;
        ev
    }

    #[test]
    fn merge_patch_is_upstreams_two_way_diff_with_go_escaping() {
        let mut ev = event("say \"hi\" <now> & then", 1_765_000_000);
        ev.count = 7;
        assert_eq!(
            String::from_utf8(merge_patch(&ev)).unwrap(),
            r#"{"count":7,"lastTimestamp":"2025-12-06T05:46:40Z","message":"say \"hi\" \u003cnow\u003e \u0026 then"}"#
        );
    }

    #[test]
    fn identical_events_dedup_into_count_patches_keeping_name_rv_and_first_timestamp() {
        let mut c = EventCorrelator::new();
        let first = pass(&mut c, event("m", 100));
        assert!(first.patch.is_none());
        let mut saved = first.event.clone();
        saved.metadata.resource_version = "42".to_owned();
        c.update_state(first.key, &saved);
        for (i, at) in (101..=103).enumerate() {
            let next = pass(&mut c, event("m", at));
            assert_eq!(next.event.metadata.name, "p.64");
            assert_eq!(next.event.metadata.resource_version, "42");
            assert_eq!(next.event.first_timestamp, Time::from_unix_seconds(100));
            assert_eq!(next.event.last_timestamp, Time::from_unix_seconds(at));
            let count = i32::try_from(i).unwrap() + 2;
            assert_eq!(next.event.count, count);
            let patch = String::from_utf8(next.patch.expect("repeat")).unwrap();
            assert!(
                patch.starts_with(&format!("{{\"count\":{count},")),
                "{patch}"
            );
        }
        // Another container of the same pod is another series.
        let mut other = event("m", 104);
        other.involved_object.field_path = "spec.containers{side}".to_owned();
        assert!(pass(&mut c, other).patch.is_none());
    }

    #[test]
    fn tenth_distinct_message_starts_one_combined_event() {
        let mut c = EventCorrelator::new();
        let mut combined = Vec::new();
        for i in 0..12 {
            let r = pass(&mut c, event(&format!("attempt {i}"), 1_000 + i));
            if r.event
                .message
                .starts_with("(combined from similar events): ")
            {
                combined.push(r);
            } else {
                assert!(r.patch.is_none(), "message {i} is its own event");
            }
        }
        assert_eq!(combined.len(), 3, "messages 10..=12 fold");
        assert!(
            combined[0].patch.is_none(),
            "the combined event is created once"
        );
        assert!(combined[0].event.reporting_component.is_empty());
        let name = combined[0].event.metadata.name.clone();
        assert!(name.starts_with("p."), "{name}");
        for (n, r) in combined.iter().enumerate().skip(1) {
            assert_eq!(r.event.metadata.name, name);
            assert_eq!(r.event.count, i32::try_from(n).unwrap() + 1);
            assert!(r.patch.is_some());
        }
        // A new window starts over.
        let late = pass(
            &mut c,
            event("attempt 99", 1_011 + DEFAULT_AGGREGATE_INTERVAL_SECS + 1),
        );
        assert_eq!(late.event.message, "attempt 99");
    }

    #[test]
    fn bounded_cache_evicts_the_oldest_insertions() {
        let mut cache = BoundedCache::new(3);
        for k in 0..5_u32 {
            cache.insert(k, k * 10);
        }
        assert_eq!((cache.get(&0), cache.get(&1)), (None, None));
        assert_eq!(cache.get(&4), Some(&40));
        cache.insert(2, 21);
        cache.insert(5, 50);
        assert_eq!(cache.get(&2), Some(&21), "a re-insert refreshes the key");
        assert_eq!(cache.get(&3), None);
    }

    #[test]
    fn unix_nano_stamps_strictly_increase() {
        let a = next_event_unix_nano(5);
        let b = next_event_unix_nano(5);
        let c = next_event_unix_nano(0);
        assert!(a < b && b < c, "{a} {b} {c}");
    }

    /// One event per call with its own reason: no dedup and no aggregation, but all
    /// in one spam bucket (same source, object and type).
    fn reasoned(i: u32) -> Event {
        let mut ev = event("m", 100);
        ev.reason = format!("R{i}");
        ev
    }

    #[test]
    fn spam_key_is_upstreams_unseparated_join() {
        let mut key = String::new();
        spam_key(&event("m", 100), &mut key);
        assert_eq!(key, "kubeletn1Podnspuv1Warning");
    }

    #[test]
    fn a_burst_of_25_then_one_token_per_float32_five_minutes() {
        let clock = manual();
        let mut c = correlator(&clock, &CorrelatorOptions::default());
        for i in 0..DEFAULT_SPAM_BURST {
            assert!(
                c.correlate(reasoned(i)).is_some(),
                "event {i} is in the burst"
            );
        }
        assert!(c.correlate(reasoned(25)).is_none(), "the 26th is skipped");
        clock.advance(Duration::from_nanos(299_999_992_000));
        assert!(
            c.correlate(reasoned(26)).is_none(),
            "0.999_999_997 of a token is not one"
        );
        clock.advance(Duration::from_nanos(1_000));
        assert!(
            c.correlate(reasoned(27)).is_some(),
            "float32 1/300 refills a token at 299.999_993 s (float64 would not yet)"
        );
        assert!(c.correlate(reasoned(28)).is_none(), "and only one");
    }

    #[test]
    fn options_set_the_burst_and_the_refill_rate() {
        let clock = manual();
        let mut c = correlator(
            &clock,
            &CorrelatorOptions {
                burst_size: 2,
                qps: 1.0,
                ..CorrelatorOptions::default()
            },
        );
        assert!(c.correlate(reasoned(0)).is_some());
        assert!(c.correlate(reasoned(1)).is_some());
        assert!(c.correlate(reasoned(2)).is_none());
        clock.advance(Duration::from_secs(1));
        assert!(c.correlate(reasoned(3)).is_some());
        assert!(c.correlate(reasoned(4)).is_none());
    }

    #[test]
    fn the_bucket_is_per_source_object_and_type_only() {
        let clock = manual();
        let mut c = correlator(
            &clock,
            &CorrelatorOptions {
                burst_size: 1,
                ..CorrelatorOptions::default()
            },
        );
        assert!(c.correlate(event("m", 100)).is_some());
        // Another container, reason or message of the same object and type shares it.
        let mut container = event("m", 100);
        container.involved_object.field_path = "spec.containers{side}".to_owned();
        let mut reason = event("m", 100);
        reason.reason = "Failed".to_owned();
        for ev in [container, reason, event("another message", 100)] {
            assert!(c.correlate(ev).is_none());
        }
        // The type is part of the key.
        let mut normal = event("m", 100);
        normal.type_ = "Normal".to_owned();
        assert!(c.correlate(normal).is_some(), "Normal has its own bucket");
        // So are the object (name, UID) and the source (host).
        let mut pod = event("m", 100);
        pod.involved_object.name = "q".to_owned();
        let mut uid = event("m", 100);
        uid.involved_object.uid = "u2".to_owned();
        let mut host = event("m", 100);
        host.source.host = "n2".to_owned();
        for ev in [pod, uid, host] {
            assert!(c.correlate(ev).is_some());
        }
    }

    #[test]
    fn spam_buckets_live_in_an_lru_of_the_cache_size() {
        let clock = manual();
        let mut c = correlator(
            &clock,
            &CorrelatorOptions {
                lru_cache_size: 2,
                burst_size: 1,
                ..CorrelatorOptions::default()
            },
        );
        let on = |name: &str| {
            let mut ev = event("m", 100);
            ev.involved_object.name = name.to_owned();
            ev
        };
        assert!(c.correlate(on("a")).is_some());
        assert!(c.correlate(on("b")).is_some());
        assert!(c.correlate(on("a")).is_none(), "a's bucket is empty");
        // The rejected `a` still refreshed its entry, so `c` evicts `b`.
        assert!(c.correlate(on("c")).is_some());
        assert!(
            c.correlate(on("a")).is_none(),
            "a is still cached, still empty"
        );
        assert!(
            c.correlate(on("b")).is_some(),
            "b was evicted: a full bucket again"
        );
    }

    #[test]
    fn a_skipped_repeat_still_counts_so_the_next_patch_carries_it() {
        let clock = manual();
        let mut c = correlator(
            &clock,
            &CorrelatorOptions {
                burst_size: 2,
                ..CorrelatorOptions::default()
            },
        );
        let first = pass(&mut c, event("m", 100));
        c.update_state(first.key, &first.event);
        let second = pass(&mut c, event("m", 101));
        assert_eq!(second.event.count, 2);
        c.update_state(second.key, &second.event);
        assert!(c.correlate(event("m", 102)).is_none(), "skipped, not sent");
        clock.advance(Duration::from_secs(300));
        let fourth = pass(&mut c, event("m", 400));
        assert_eq!(fourth.event.count, 4, "the skipped observation is counted");
        let patch = String::from_utf8(fourth.patch.expect("a repeat")).unwrap();
        assert!(patch.starts_with("{\"count\":4,"), "{patch}");
    }

    #[test]
    fn aggregation_runs_first_and_combined_events_share_the_bucket() {
        let clock = manual();
        let mut c = correlator(&clock, &CorrelatorOptions::default());
        let attempt = |i: i64| event(&format!("attempt {i}"), 1_000 + i);
        // 9 separate Events, then 16 combined ones: 25 through.
        for i in 0..25 {
            assert!(c.correlate(attempt(i)).is_some(), "{i}");
        }
        for i in 25..30 {
            assert!(c.correlate(attempt(i)).is_none(), "{i}");
        }
        clock.advance(Duration::from_secs(300));
        let combined = pass(&mut c, attempt(30));
        assert_eq!(
            combined.event.message,
            "(combined from similar events): attempt 30"
        );
        assert_eq!(
            combined.event.count, 22,
            "messages 10..=31, skipped ones too"
        );
    }

    /// Upstream `makeObjectReference` + `makeEvent` (`events_cache_test.go:32-59`).
    fn upstream_event(reason: &str, message: &str, name: &str, namespace: &str) -> Event {
        let at = Time::from_unix_seconds(1_765_000_000);
        let mut ev = Event {
            reason: reason.to_owned(),
            message: message.to_owned(),
            involved_object: ObjectReference {
                kind: "Pod".to_owned(),
                name: name.to_owned(),
                namespace: namespace.to_owned(),
                uid: "C934D34AFB20242".to_owned(),
                api_version: "version".to_owned(),
                field_path: "spec.containers{mycontainer}".to_owned(),
                ..ObjectReference::default()
            },
            count: 1,
            type_: "Normal".to_owned(),
            first_timestamp: at,
            last_timestamp: at,
            ..Event::default()
        };
        ev.source.component = "kubelet".to_owned();
        ev.source.host = "kublet.node1".to_owned();
        ev
    }

    /// Upstream sets both timestamps from the test clock before correlating.
    fn stamp(ev: &mut Event, clock: &FakeClock) {
        let now = Time::from_unix_seconds(i64::try_from(clock.now().as_secs()).unwrap());
        ev.first_timestamp = now;
        ev.last_timestamp = now;
    }

    /// The spam-filter rows of upstream's `TestEventCorrelator`
    /// (`events_cache_test.go:166-283`), played back the same way.
    #[test]
    fn upstream_event_correlator_spam_rows() {
        struct Row {
            name: &'static str,
            previous: Vec<Event>,
            new: Event,
            interval_secs: u64,
            skip: bool,
            count: i32,
        }
        let duplicate = upstream_event("duplicate", "me again", "my-pod", "my-ns");
        let unique = upstream_event("unique", "snowflake", "my-pod", "my-ns");
        let unique_events = (0..30)
            .map(|i| {
                upstream_event(
                    &format!("reason-{i}"),
                    &format!("message-{i}"),
                    &format!("pod-{i}"),
                    &format!("ns-{i}"),
                )
            })
            .collect();
        let rows = [
            Row {
                name: "the-same-event-should-just-count-even-if-more-than-aggregate",
                previous: vec![duplicate.clone(); DEFAULT_AGGREGATE_MAX_EVENTS],
                new: duplicate.clone(),
                interval_secs: 30,
                skip: false,
                count: 11,
            },
            Row {
                name: "the-same-event-is-spam-if-happens-too-frequently",
                previous: vec![duplicate.clone(); 26],
                new: duplicate,
                interval_secs: 1,
                skip: true,
                count: 0,
            },
            Row {
                name: "create-many-unique-events",
                previous: unique_events,
                new: unique,
                interval_secs: 5,
                skip: false,
                count: 1,
            },
        ];
        for row in rows {
            let clock = FakeClock::interval(Duration::from_secs(row.interval_secs));
            let mut c = correlator(&clock, &CorrelatorOptions::default());
            for mut ev in row.previous {
                stamp(&mut ev, &clock);
                if let Some(r) = c.correlate(ev) {
                    c.update_state(r.key, &r.event);
                }
            }
            let mut ev = row.new;
            stamp(&mut ev, &clock);
            let got = c.correlate(ev);
            assert_eq!(got.is_none(), row.skip, "{}", row.name);
            if let Some(r) = got {
                assert_eq!(r.event.count, row.count, "{}", row.name);
            }
        }
    }

    /// The custom key of upstream's `TestEventSpamFilter`: object and reason.
    fn by_object_and_reason(ev: &Event, out: &mut String) {
        let o = &ev.involved_object;
        for part in [
            &ev.source.component,
            &ev.source.host,
            &o.kind,
            &o.namespace,
            &o.name,
            &o.uid,
            &o.api_version,
            &ev.reason,
        ] {
            out.push_str(part);
        }
    }

    /// Upstream `TestEventSpamFilter` (`events_cache_test.go:285-366`): burst 1, a
    /// 1 s interval clock, default and custom spam keys.
    #[test]
    fn upstream_event_spam_filter_table() {
        let original = upstream_event("original", "i am first", "my-pod", "my-ns");
        let different_reason = upstream_event("duplicate", "me again", "my-pod", "my-ns");
        let spam = upstream_event("original", "me again", "my-pod", "my-ns");
        let custom: EventSpamKeyFn = by_object_and_reason;
        let rows: [(&str, &Event, bool, Option<EventSpamKeyFn>); 3] = [
            (
                "event should be reported as spam if object reference is the same for default spam filter",
                &different_reason,
                true,
                None,
            ),
            (
                "event should not be reported as spam if object reference is the same, but reason is different for custom spam filter",
                &different_reason,
                false,
                Some(custom),
            ),
            (
                "event should  be reported as spam if object reference and reason is the same, but message is different for custom spam filter",
                &spam,
                true,
                Some(custom),
            ),
        ];
        for (name, new, skip, spam_key_fn) in rows {
            let clock = FakeClock::interval(Duration::from_secs(1));
            let mut c = correlator(
                &clock,
                &CorrelatorOptions {
                    spam_key_fn,
                    burst_size: 1,
                    ..CorrelatorOptions::default()
                },
            );
            let first = c.correlate(original.clone()).expect(name);
            c.update_state(first.key, &first.event);
            let got = c.correlate(new.clone());
            assert_eq!(got.is_none(), skip, "{name}");
            if let Some(r) = got {
                assert_eq!(
                    (
                        r.event.reason.as_str(),
                        r.event.message.as_str(),
                        r.event.count
                    ),
                    (new.reason.as_str(), new.message.as_str(), 1),
                    "{name}"
                );
            }
        }
    }
}
