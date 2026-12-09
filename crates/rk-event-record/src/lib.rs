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
//!   `(combined from similar events): <message>` Event.
//!
//! Both caches are bounded ([`MAX_EVENT_CORRELATOR_ENTRIES`], [`BoundedCache`]). The
//! caller sends the result (create, or patch with a create fallback on 404) and feeds
//! the saved object back through [`EventCorrelator::update_state`]. Pure data: no I/O,
//! no async runtime, no `serde_json`.

#![deny(clippy::indexing_slicing)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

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
        let first = c.correlate(event("m", 100));
        assert!(first.patch.is_none());
        let mut saved = first.event.clone();
        saved.metadata.resource_version = "42".to_owned();
        c.update_state(first.key, &saved);
        for (i, at) in (101..=103).enumerate() {
            let next = c.correlate(event("m", at));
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
        assert!(c.correlate(other).patch.is_none());
    }

    #[test]
    fn tenth_distinct_message_starts_one_combined_event() {
        let mut c = EventCorrelator::new();
        let mut combined = Vec::new();
        for i in 0..12 {
            let r = c.correlate(event(&format!("attempt {i}"), 1_000 + i));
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
        let late = c.correlate(event(
            "attempt 99",
            1_011 + DEFAULT_AGGREGATE_INTERVAL_SECS + 1,
        ));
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
}
