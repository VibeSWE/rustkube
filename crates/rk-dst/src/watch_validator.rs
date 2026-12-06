//! Kubernetes / etcd `WatchValidator`: verifies watch stream ordering,
//! monotonic `resourceVersion`s, no missed/duplicated/out-of-order events,
//! KEP-3157 WatchList & progress `BOOKMARK` invariants, cross-watch agreement,
//! final-state convergence at a scoped drain fence, and linearizability against
//! the HTTP CRUD history.
//!
//! # Positive coverage
//! When a [`WatchFence`] (a unique drain-sentinel write) is supplied, every
//! stream must positively deliver that sentinel event. A stream that EOFs,
//! errors, or times out before the fence is reported in
//! [`WatchAnalysis::incomplete_streams`] (never a zero-coverage pass), and a
//! stream that advances past the fence without delivering it is a
//! [`WatchViolationKind::MissedEvent`].
//!
//! # 1-to-1 origin matching
//! Every live `ADDED` / `MODIFIED` / `DELETED` event is matched to exactly one
//! recorded mutation (by kind, key, payload, predecessor state, revision, and
//! invocation-before-receipt causality) with a bipartite matching shared by all
//! streams. The matches are exported as [`ObservedCommit`] evidence so the
//! linearizability checker can prove ambiguous writes committed and tighten
//! commit deadlines to the watch receipt time.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::kv_model::{KvInput, KvOutput, LiveEntry};
use crate::porcupine::Operation;

/// Kind of event observed on a Kubernetes watch stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum WatchEventKind {
    /// `ADDED`
    Added,
    /// `MODIFIED`
    Modified,
    /// `DELETED`
    Deleted,
    /// `BOOKMARK`
    Bookmark,
    /// `ERROR` (e.g. `410 Gone`)
    Error,
}

impl fmt::Display for WatchEventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Added => "ADDED",
            Self::Modified => "MODIFIED",
            Self::Deleted => "DELETED",
            Self::Bookmark => "BOOKMARK",
            Self::Error => "ERROR",
        };
        f.write_str(s)
    }
}

/// One decoded watch event captured from a live or simulated watch stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecordedWatchEvent {
    /// Event kind (`ADDED`, `MODIFIED`, `DELETED`, `BOOKMARK`, `ERROR`).
    pub kind: WatchEventKind,
    /// Object name (`None` for `BOOKMARK` and `ERROR`).
    pub key: Option<String>,
    /// Object payload value (`None` for `BOOKMARK` and `ERROR`).
    pub value: Option<String>,
    /// Event `resourceVersion` (`0` for `ERROR`).
    pub rv: u64,
    /// `true` for the KEP-3157 `k8s.io/initial-events-end: "true"` bookmark.
    pub initial_events_end: bool,
    /// Monotonic receipt timestamp in nanoseconds (same clock as HTTP CRUD ops);
    /// `0` means "no timestamp" (simulations) and disables time-based checks.
    pub recv_ns: u64,
}

/// Complete trace of one Kubernetes watch stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchStreamRecord {
    /// Logical identifier for this watch stream.
    pub watch_id: usize,
    /// Human-readable label (e.g. `"json-watch"`, `"protobuf-watchlist"`).
    pub label: String,
    /// Starting `resourceVersion` of a standard watch; for a WatchList stream,
    /// the verified revision floor its `initial-events-end` bookmark must reach.
    pub start_rv: u64,
    /// Whether `sendInitialEvents=true` (KEP-3157 WatchList) was requested.
    pub send_initial_events: bool,
    /// Whether `allowWatchBookmarks=true` was requested.
    pub allow_bookmarks: bool,
    /// Wire format negotiated (e.g. `"json"` or `"protobuf"`).
    pub wire_format: String,
    /// Verified live map at `start_rv` (standard watch: the starting state;
    /// WatchList: the pre-worker baseline its initial `ADDED` map must equal,
    /// the caller guaranteeing no in-scope write between `start_rv` and the
    /// stream's `initial-events-end` bookmark).
    pub initial_state: Option<BTreeMap<String, LiveEntry>>,
    /// Ordered events observed on this watch stream.
    pub events: Vec<RecordedWatchEvent>,
    /// Whether the watch ended cleanly without a terminal `410 Gone` / stream error.
    pub completed_cleanly: bool,
}

/// Machine-readable classification of a [`WatchViolation`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum WatchViolationKind {
    /// Event RV was `<= start_rv` on a standard (non-WatchList) watch.
    EventAtOrBeforeStartRv,
    /// WatchList initial phase contained a non-`ADDED` event or duplicate key.
    InvalidWatchListInitialEvent,
    /// WatchList was missing or duplicated its `k8s.io/initial-events-end` bookmark,
    /// or the bookmark RV did not cover the initial snapshot / baseline floor.
    InvalidInitialEventsEndBookmark,
    /// WatchList initial `ADDED` map disagreed with the verified baseline or
    /// with another watcher's state at the same revision.
    InitialSnapshotMismatch,
    /// Unexpected `BOOKMARK` when `allowWatchBookmarks=false`.
    UnexpectedBookmark,
    /// Event `rv` went backwards or failed monotonicity (`<= last_rv` / `<= last_key_rv`).
    NonMonotonicRv,
    /// Progress bookmark RV regressed (`< last_rv`).
    RegressingBookmark,
    /// Data event arrived with `rv <= last_bookmark_rv` (violating bookmark progress guarantee).
    EventAtOrBeforeBookmark,
    /// Duplicate `(key, rv)` event on the same stream.
    DuplicateEvent,
    /// Illegal per-key state transition (`ADDED` when present, `MODIFIED`/`DELETED`
    /// when absent, or `DELETED` payload mismatch).
    IllegalStateTransition,
    /// A committed write inside the stream's covered revision range (or the
    /// drain fence itself) was missing from the watch stream.
    MissedEvent,
    /// A watch event matched no recorded mutation by kind, payload,
    /// predecessor state, and revision.
    PhantomEvent,
    /// Payload-compatible origins exist, but no 1-to-1 assignment of events to
    /// mutations covers every event (an extra event reusing an origin).
    UnmatchedEvent,
    /// Two overlapping watches disagreed on the sequence of data events in their
    /// shared `(start_rv, end_rv]` revision range.
    CrossWatchDivergence,
    /// Watch event was observed strictly before every compatible HTTP CRUD
    /// write was invoked (impossible real-time causality).
    CausalityViolation,
    /// Reconstructed watch state at the fence/final RV did not equal the verified List.
    FinalStateMismatch,
}

impl fmt::Display for WatchViolationKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// Concrete violation reported by [`WatchValidator`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchViolation {
    /// Violation classification.
    pub kind: WatchViolationKind,
    /// Watch stream identifier where the violation occurred.
    pub watch_id: usize,
    /// Index into [`WatchStreamRecord::events`], if tied to a specific event.
    pub event_index: Option<usize>,
    /// Key involved, if any.
    pub key: Option<String>,
    /// Revision involved, if any.
    pub rv: Option<u64>,
    /// Detailed human-readable counterexample description.
    pub message: String,
}

impl fmt::Display for WatchViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "[{}] watch#{} (idx={:?}, key={:?}, rv={:?}): {}",
            self.kind, self.watch_id, self.event_index, self.key, self.rv, self.message
        )
    }
}

/// Configuration for [`WatchValidator`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WatchValidatorConfig {
    /// Require strictly increasing RVs across consecutive live data events
    /// (true for single-key CRUD workloads; set false for multi-key batch txns).
    pub strict_monotonic_data_rv: bool,
    /// Require every fully-covering watch to match the fence/final List.
    pub check_final_convergence: bool,
    /// Require real-time causality (`write.call <= watch_event.recv_ns`).
    pub check_realtime_causality: bool,
}

impl Default for WatchValidatorConfig {
    fn default() -> Self {
        Self {
            strict_monotonic_data_rv: true,
            check_final_convergence: true,
            check_realtime_causality: true,
        }
    }
}

/// Unique drain sentinel written after the workload: every watch must deliver
/// its `ADDED` event, and the scoped state at exactly `rv` is `live`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchFence {
    /// Sentinel object name.
    pub key: String,
    /// Sentinel creation revision (the scoped fence revision).
    pub rv: u64,
    /// Verified scoped state at exactly `rv` (e.g. an `Exact(rv)` List).
    pub live: BTreeMap<String, LiveEntry>,
}

/// Inputs describing what the streams are checked against.
#[derive(Clone, Copy, Debug)]
pub struct WatchCheckSpec<'a> {
    /// Scoped state at the watches' common starting baseline.
    pub initial_live: &'a BTreeMap<String, LiveEntry>,
    /// Drain fence; `None` falls back to legacy `final_rv` coverage.
    pub fence: Option<&'a WatchFence>,
    /// Final quorum List revision (legacy convergence when `fence` is `None`).
    pub final_rv: u64,
    /// Final quorum List items (legacy convergence when `fence` is `None`).
    pub final_live: &'a BTreeMap<String, LiveEntry>,
}

/// A recorded mutation proven committed by watch evidence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObservedCommit {
    /// Index of the originating operation in the checked history slice.
    pub op_index: usize,
    /// Event kind that proved the commit.
    pub kind: WatchEventKind,
    /// Commit revision.
    pub rv: u64,
    /// Earliest receipt time of the event across all streams (`0` = unknown):
    /// the write committed no later than this instant.
    pub first_recv_ns: u64,
    /// Predecessor state of the key just before the commit, if known.
    pub pred: Option<LiveEntry>,
}

/// Summary report returned when [`WatchValidator::validate`] succeeds.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchReport {
    /// Number of watch streams validated.
    pub streams_checked: usize,
    /// Total events validated across all streams.
    pub total_events: usize,
    /// Number of progress bookmarks observed.
    pub bookmarks_observed: usize,
    /// Number of KEP-3157 WatchList `initial-events-end` bookmarks observed.
    pub initial_events_end_observed: usize,
    /// Number of committed CRUD mutations cross-checked against watch streams.
    pub crud_mutations_verified: usize,
    /// Number of distinct live events matched 1-to-1 to an originating mutation.
    pub events_matched: usize,
    /// Number of streams that positively delivered the drain fence sentinel.
    pub fence_covered_streams: usize,
}

/// Full output of [`WatchValidator::analyze`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchAnalysis {
    /// `Ok(report)` or every proven violation.
    pub result: Result<WatchReport, Vec<WatchViolation>>,
    /// Mutations proven committed by watch evidence (1-to-1 matched).
    pub commits: Vec<ObservedCommit>,
    /// Streams that ended (EOF, error, timeout) before covering the fence: the
    /// run is inconclusive for them, never a clean pass.
    pub incomplete_streams: Vec<usize>,
}

/// Predecessor knowledge: `None` = unknown, `Some(None)` = key absent.
type Pred = Option<Option<LiveEntry>>;

#[derive(Clone, Debug)]
struct LiveEv {
    idx: usize,
    kind: WatchEventKind,
    key: String,
    value: String,
    rv: u64,
    recv_ns: u64,
    pred: Pred,
}

/// Per-stream extracted state used for cross-watch and CRUD correlation.
struct StreamSummary {
    watch_id: usize,
    effective_start_rv: u64,
    max_rv: u64,
    /// State at `effective_start_rv` (baseline / WatchList initial map).
    start_state: Option<BTreeMap<String, LiveEntry>>,
    live: Option<BTreeMap<String, LiveEntry>>,
    live_events: Vec<LiveEv>,
    completed_cleanly: bool,
    initial_end_rv: Option<u64>,
    fence_seen: bool,
}

impl StreamSummary {
    /// Reconstructed scoped state at revision `t`, when this stream knows it.
    fn state_at(&self, t: u64) -> Option<BTreeMap<String, LiveEntry>> {
        if t < self.effective_start_rv || t > self.max_rv {
            return None;
        }
        let mut m = self.start_state.clone()?;
        for e in self.live_events.iter().filter(|e| e.rv <= t) {
            match e.kind {
                WatchEventKind::Added | WatchEventKind::Modified => {
                    m.insert(
                        e.key.clone(),
                        LiveEntry {
                            value: e.value.clone(),
                            rv: e.rv,
                        },
                    );
                }
                WatchEventKind::Deleted => {
                    m.remove(&e.key);
                }
                WatchEventKind::Bookmark | WatchEventKind::Error => {}
            }
        }
        Some(m)
    }

    fn coverage_hi(&self, spec: &WatchCheckSpec<'_>) -> u64 {
        match spec.fence {
            Some(f) if self.fence_seen => f.rv,
            Some(f) => self.max_rv.min(f.rv),
            None if self.completed_cleanly && spec.final_rv > 0 => self.max_rv.max(spec.final_rv),
            None => self.max_rv,
        }
    }

    fn fully_covered(&self, spec: &WatchCheckSpec<'_>) -> bool {
        match spec.fence {
            Some(_) => self.fence_seen,
            None => self.completed_cleanly && self.coverage_hi(spec) >= spec.final_rv,
        }
    }
}

fn violation(
    kind: WatchViolationKind,
    watch_id: usize,
    event_index: Option<usize>,
    key: Option<&str>,
    rv: Option<u64>,
    message: String,
) -> WatchViolation {
    WatchViolation {
        kind,
        watch_id,
        event_index,
        key: key.map(str::to_owned),
        rv,
        message,
    }
}

/// Validates Kubernetes watch streams for ordering, RV monotonicity, bookmark
/// invariants, state-machine transitions, cross-watch agreement, and
/// linearizability against the HTTP CRUD history.
#[derive(Clone, Debug, Default)]
pub struct WatchValidator {
    config: WatchValidatorConfig,
}

impl WatchValidator {
    /// Creates a [`WatchValidator`] with the given configuration.
    #[must_use]
    pub const fn new(config: WatchValidatorConfig) -> Self {
        Self { config }
    }

    /// Legacy entry point without a drain fence: validates all streams against
    /// each other and against the recorded HTTP CRUD history, with final-state
    /// convergence at `final_rv`.
    pub fn validate(
        &self,
        streams: &[WatchStreamRecord],
        ops: &[Operation<KvInput, KvOutput>],
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
    ) -> Result<WatchReport, Vec<WatchViolation>> {
        self.analyze(
            streams,
            ops,
            &WatchCheckSpec {
                initial_live,
                fence: None,
                final_rv,
                final_live,
            },
        )
        .result
    }

    /// Full analysis: violations, 1-to-1 commit evidence, and incomplete streams.
    pub fn analyze(
        &self,
        streams: &[WatchStreamRecord],
        ops: &[Operation<KvInput, KvOutput>],
        spec: &WatchCheckSpec<'_>,
    ) -> WatchAnalysis {
        let mut violations = Vec::new();
        let mut summaries = Vec::with_capacity(streams.len());
        let mut report = WatchReport {
            streams_checked: streams.len(),
            ..WatchReport::default()
        };

        for stream in streams {
            report.total_events += stream.events.len();
            let (summary, bm, iee) =
                self.validate_single_stream(stream, spec.fence, &mut violations);
            report.bookmarks_observed += bm;
            report.initial_events_end_observed += iee;
            summaries.push(summary);
        }

        let incomplete_streams: Vec<usize> = summaries
            .iter()
            .filter(|s| match spec.fence {
                Some(_) => !s.fence_seen,
                None => !s.completed_cleanly,
            })
            .map(|s| s.watch_id)
            .collect();
        report.fence_covered_streams = summaries.iter().filter(|s| s.fence_seen).count();

        let commits = self.match_events(&summaries, ops, &mut violations);
        report.events_matched = commits.len();
        report.crud_mutations_verified =
            Self::validate_coverage(&summaries, ops, spec, &mut violations);
        self.validate_convergence(&summaries, spec, &mut violations);
        Self::validate_initial_snapshots(&summaries, spec, &mut violations);
        Self::validate_cross_watch(&summaries, &mut violations);

        WatchAnalysis {
            result: if violations.is_empty() {
                Ok(report)
            } else {
                Err(violations)
            },
            commits,
            incomplete_streams,
        }
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn validate_single_stream(
        &self,
        stream: &WatchStreamRecord,
        fence: Option<&WatchFence>,
        violations: &mut Vec<WatchViolation>,
    ) -> (StreamSummary, usize, usize) {
        let wid = stream.watch_id;
        let mut in_initial = stream.send_initial_events;
        let mut saw_initial_end = false;
        let mut max_initial_rv = 0u64;
        let mut initial_keys: BTreeSet<String> = BTreeSet::new();

        let mut live: Option<BTreeMap<String, LiveEntry>> = if stream.send_initial_events {
            Some(BTreeMap::new())
        } else {
            stream.initial_state.clone()
        };
        let mut start_state = if stream.send_initial_events {
            None
        } else {
            stream.initial_state.clone()
        };

        let mut effective_start_rv = stream.start_rv;
        let mut last_rv = stream.start_rv;
        let mut last_bookmark_rv: Option<u64> = None;
        let mut per_key_last_rv: HashMap<String, u64> = HashMap::new();
        let mut per_key_last_kind: HashMap<String, WatchEventKind> = HashMap::new();
        let mut seen_key_rv: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut live_events = Vec::new();
        let mut bookmarks = 0usize;
        let mut initial_ends = 0usize;
        let mut initial_end_rv = None;
        let mut fence_seen = false;

        for (idx, ev) in stream.events.iter().enumerate() {
            if ev.kind == WatchEventKind::Error {
                continue;
            }

            if ev.kind == WatchEventKind::Bookmark {
                if !stream.allow_bookmarks {
                    violations.push(violation(
                        WatchViolationKind::UnexpectedBookmark,
                        wid,
                        Some(idx),
                        None,
                        Some(ev.rv),
                        "received BOOKMARK when allowWatchBookmarks=false".to_owned(),
                    ));
                }
                if ev.initial_events_end {
                    initial_ends += 1;
                    if !stream.send_initial_events || saw_initial_end {
                        violations.push(violation(
                            WatchViolationKind::InvalidInitialEventsEndBookmark,
                            wid,
                            Some(idx),
                            None,
                            Some(ev.rv),
                            format!(
                                "unexpected/duplicate initial-events-end bookmark at rv={}",
                                ev.rv
                            ),
                        ));
                    }
                    if ev.rv < max_initial_rv || ev.rv < stream.start_rv {
                        violations.push(violation(
                            WatchViolationKind::InvalidInitialEventsEndBookmark,
                            wid,
                            Some(idx),
                            None,
                            Some(ev.rv),
                            format!(
                                "initial-events-end bookmark rv={} < max(max_initial_rv={max_initial_rv}, baseline floor={})",
                                ev.rv, stream.start_rv
                            ),
                        ));
                    }
                    if in_initial {
                        if let (Some(expected), Some(got)) = (&stream.initial_state, &live) {
                            if expected != got {
                                violations.push(violation(
                                    WatchViolationKind::InitialSnapshotMismatch,
                                    wid,
                                    Some(idx),
                                    None,
                                    Some(ev.rv),
                                    format!(
                                        "WatchList initial snapshot {got:?} != verified pre-worker baseline {expected:?}"
                                    ),
                                ));
                            }
                        }
                        start_state.clone_from(&live);
                    }
                    in_initial = false;
                    saw_initial_end = true;
                    initial_end_rv = Some(ev.rv);
                    effective_start_rv = ev.rv;
                    last_rv = ev.rv;
                    last_bookmark_rv = Some(ev.rv);
                } else {
                    bookmarks += 1;
                    if ev.rv < last_rv || last_bookmark_rv.is_some_and(|b| ev.rv < b) {
                        violations.push(violation(
                            WatchViolationKind::RegressingBookmark,
                            wid,
                            Some(idx),
                            None,
                            Some(ev.rv),
                            format!(
                                "progress bookmark rv={} regressed below last_rv={last_rv} / previous bookmark {last_bookmark_rv:?}",
                                ev.rv
                            ),
                        ));
                    }
                    if let Some(f) = fence {
                        if !fence_seen && ev.rv >= f.rv && !in_initial {
                            violations.push(violation(
                                WatchViolationKind::MissedEvent,
                                wid,
                                Some(idx),
                                Some(&f.key),
                                Some(f.rv),
                                format!(
                                    "bookmark rv={} passed the drain fence rv={} without delivering sentinel {:?}",
                                    ev.rv, f.rv, f.key
                                ),
                            ));
                        }
                    }
                    last_rv = last_rv.max(ev.rv);
                    last_bookmark_rv = Some(last_bookmark_rv.map_or(ev.rv, |b| b.max(ev.rv)));
                }
                continue;
            }

            let key = ev.key.clone().unwrap_or_default();
            let value = ev.value.clone().unwrap_or_default();

            if in_initial {
                if ev.kind != WatchEventKind::Added {
                    violations.push(violation(
                        WatchViolationKind::InvalidWatchListInitialEvent,
                        wid,
                        Some(idx),
                        Some(&key),
                        Some(ev.rv),
                        format!(
                            "WatchList initial phase received {} instead of ADDED",
                            ev.kind
                        ),
                    ));
                }
                if !initial_keys.insert(key.clone()) {
                    violations.push(violation(
                        WatchViolationKind::InvalidWatchListInitialEvent,
                        wid,
                        Some(idx),
                        Some(&key),
                        Some(ev.rv),
                        format!("duplicate key {key:?} in WatchList initial snapshot"),
                    ));
                }
                max_initial_rv = max_initial_rv.max(ev.rv);
                if let Some(map) = live.as_mut() {
                    map.insert(key.clone(), LiveEntry { value, rv: ev.rv });
                }
                per_key_last_rv.insert(key.clone(), ev.rv);
                per_key_last_kind.insert(key, ev.kind);
                continue;
            }

            if ev.rv <= effective_start_rv {
                violations.push(violation(
                    WatchViolationKind::EventAtOrBeforeStartRv,
                    wid,
                    Some(idx),
                    Some(&key),
                    Some(ev.rv),
                    format!(
                        "{} for {key:?} at rv={} <= start_rv={effective_start_rv}",
                        ev.kind, ev.rv
                    ),
                ));
            }
            if let Some(bm_rv) = last_bookmark_rv {
                if ev.rv <= bm_rv {
                    violations.push(violation(
                        WatchViolationKind::EventAtOrBeforeBookmark,
                        wid,
                        Some(idx),
                        Some(&key),
                        Some(ev.rv),
                        format!(
                            "{} for {key:?} at rv={} arrived after bookmark rv={bm_rv}",
                            ev.kind, ev.rv
                        ),
                    ));
                }
            }
            if !seen_key_rv.insert((key.clone(), ev.rv)) {
                violations.push(violation(
                    WatchViolationKind::DuplicateEvent,
                    wid,
                    Some(idx),
                    Some(&key),
                    Some(ev.rv),
                    format!("duplicate watch event for {key:?} at rv={}", ev.rv),
                ));
            }
            let mono_ok = if self.config.strict_monotonic_data_rv {
                ev.rv > last_rv
            } else {
                ev.rv >= last_rv
            };
            if !mono_ok || per_key_last_rv.get(&key).is_some_and(|&p| ev.rv <= p) {
                violations.push(violation(
                    WatchViolationKind::NonMonotonicRv,
                    wid,
                    Some(idx),
                    Some(&key),
                    Some(ev.rv),
                    format!(
                        "{} for {key:?} has out-of-order rv={} (last_rv={last_rv}, last_key_rv={:?})",
                        ev.kind,
                        ev.rv,
                        per_key_last_rv.get(&key)
                    ),
                ));
            }
            if let Some(f) = fence {
                if !fence_seen && ev.rv > f.rv {
                    violations.push(violation(
                        WatchViolationKind::MissedEvent,
                        wid,
                        Some(idx),
                        Some(&f.key),
                        Some(f.rv),
                        format!(
                            "event rv={} passed the drain fence rv={} without delivering sentinel {:?}",
                            ev.rv, f.rv, f.key
                        ),
                    ));
                }
                if ev.kind == WatchEventKind::Added && key == f.key && ev.rv == f.rv {
                    fence_seen = true;
                }
            }

            let pred: Pred = live.as_ref().map(|m| m.get(&key).cloned());
            Self::check_transition(
                wid,
                idx,
                ev.kind,
                &key,
                &value,
                ev.rv,
                live.as_mut(),
                &per_key_last_kind,
                violations,
            );

            last_rv = last_rv.max(ev.rv);
            per_key_last_rv.insert(key.clone(), ev.rv);
            per_key_last_kind.insert(key.clone(), ev.kind);
            live_events.push(LiveEv {
                idx,
                kind: ev.kind,
                key,
                value,
                rv: ev.rv,
                recv_ns: ev.recv_ns,
                pred,
            });
        }

        if stream.send_initial_events && stream.completed_cleanly && !saw_initial_end {
            violations.push(violation(
                WatchViolationKind::InvalidInitialEventsEndBookmark,
                wid,
                None,
                None,
                None,
                "WatchList stream completed without k8s.io/initial-events-end bookmark".to_owned(),
            ));
        }

        (
            StreamSummary {
                watch_id: wid,
                effective_start_rv,
                max_rv: last_rv,
                start_state,
                live,
                live_events,
                completed_cleanly: stream.completed_cleanly,
                initial_end_rv,
                fence_seen,
            },
            bookmarks,
            initial_ends,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn check_transition(
        watch_id: usize,
        idx: usize,
        kind: WatchEventKind,
        key: &str,
        value: &str,
        rv: u64,
        live: Option<&mut BTreeMap<String, LiveEntry>>,
        per_key_last_kind: &HashMap<String, WatchEventKind>,
        violations: &mut Vec<WatchViolation>,
    ) {
        let illegal = |msg: String| {
            violation(
                WatchViolationKind::IllegalStateTransition,
                watch_id,
                Some(idx),
                Some(key),
                Some(rv),
                msg,
            )
        };
        if let Some(map) = live {
            let entry = LiveEntry {
                value: value.to_owned(),
                rv,
            };
            match kind {
                WatchEventKind::Added => {
                    if let Some(existing) = map.get(key) {
                        violations.push(illegal(format!(
                            "ADDED for already-live key {key:?} (cached rv={}, val={:?})",
                            existing.rv, existing.value
                        )));
                    }
                    map.insert(key.to_owned(), entry);
                }
                WatchEventKind::Modified => {
                    if !map.contains_key(key) {
                        violations.push(illegal(format!(
                            "MODIFIED for absent key {key:?} at rv={rv}"
                        )));
                    }
                    map.insert(key.to_owned(), entry);
                }
                WatchEventKind::Deleted => match map.remove(key) {
                    None => {
                        violations.push(illegal(format!(
                            "DELETED for absent key {key:?} at rv={rv}"
                        )));
                    }
                    Some(prev) => {
                        if !value.is_empty() && prev.value != value {
                            violations.push(illegal(format!(
                                "DELETED for {key:?} carried value={value:?}, expected cached value={:?}",
                                prev.value
                            )));
                        }
                    }
                },
                WatchEventKind::Bookmark | WatchEventKind::Error => {}
            }
            return;
        }

        if let Some(&prev_kind) = per_key_last_kind.get(key) {
            let bad = matches!(
                (prev_kind, kind),
                (
                    WatchEventKind::Added | WatchEventKind::Modified,
                    WatchEventKind::Added
                ) | (
                    WatchEventKind::Deleted,
                    WatchEventKind::Modified | WatchEventKind::Deleted
                )
            );
            if bad {
                violations.push(illegal(format!(
                    "illegal transition {prev_kind} -> {kind} for key {key:?}"
                )));
            }
        }
    }

    /// Whether `op` could have produced event `ev` (ignoring real-time order).
    fn payload_compatible(ev: &LiveEv, op: &Operation<KvInput, KvOutput>) -> bool {
        let pred_rv = ev.pred.as_ref().map(|p| p.as_ref().map(|e| e.rv));
        match (ev.kind, &op.input, &op.output) {
            (WatchEventKind::Added, KvInput::Create { key, value }, out) => {
                key == &ev.key
                    && value == &ev.value
                    && pred_rv.is_none_or(|p| p.is_none())
                    && match out {
                        KvOutput::Created { rv } => *rv == ev.rv,
                        KvOutput::Unknown { .. } => true,
                        _ => false,
                    }
            }
            (
                WatchEventKind::Modified,
                KvInput::Update {
                    key,
                    value,
                    expected_rv,
                },
                out,
            ) => {
                key == &ev.key
                    && value == &ev.value
                    && pred_rv.is_none_or(|p| p == Some(*expected_rv))
                    && match out {
                        KvOutput::Updated { rv } => *rv == ev.rv,
                        KvOutput::Unknown { .. } => true,
                        _ => false,
                    }
            }
            (
                WatchEventKind::Deleted,
                KvInput::Delete {
                    key,
                    precondition_rv,
                },
                out,
            ) => {
                if key != &ev.key {
                    return false;
                }
                let pred = ev.pred.as_ref().and_then(Option::as_ref);
                if ev.pred.as_ref().is_some_and(Option::is_none) {
                    return false;
                }
                let pre_ok = match (precondition_rv, pred) {
                    (Some(p), Some(e)) => *p == e.rv,
                    _ => true,
                };
                pre_ok
                    && match out {
                        KvOutput::Deleted {
                            prev_rv,
                            prev_value,
                        } => {
                            pred.is_none_or(|e| {
                                prev_rv.is_none_or(|r| r == e.rv)
                                    && prev_value.as_ref().is_none_or(|v| *v == e.value)
                            }) && prev_rv.is_none_or(|r| r < ev.rv)
                        }
                        KvOutput::Unknown { .. } => true,
                        _ => false,
                    }
            }
            _ => false,
        }
    }

    /// Matches every distinct live event 1-to-1 to an originating mutation.
    #[allow(clippy::too_many_lines)]
    fn match_events(
        &self,
        summaries: &[StreamSummary],
        ops: &[Operation<KvInput, KvOutput>],
        violations: &mut Vec<WatchViolation>,
    ) -> Vec<ObservedCommit> {
        // Distinct events across streams, keyed by (kind, key, rv).
        let mut uniq: BTreeMap<(WatchEventKind, String, u64), (LiveEv, usize)> = BTreeMap::new();
        for s in summaries {
            for e in &s.live_events {
                let k = (e.kind, e.key.clone(), e.rv);
                match uniq.get_mut(&k) {
                    None => {
                        uniq.insert(k, (e.clone(), s.watch_id));
                    }
                    Some((u, first_wid)) => {
                        let pred_conflict =
                            matches!((&u.pred, &e.pred), (Some(a), Some(b)) if a != b);
                        if u.value != e.value || pred_conflict {
                            violations.push(violation(
                                WatchViolationKind::CrossWatchDivergence,
                                s.watch_id,
                                Some(e.idx),
                                Some(&e.key),
                                Some(e.rv),
                                format!(
                                    "{} {:?}@{} carried value={:?}/pred={:?} but watch#{first_wid} saw value={:?}/pred={:?}",
                                    e.kind, e.key, e.rv, e.value, e.pred, u.value, u.pred
                                ),
                            ));
                        }
                        if u.pred.is_none() {
                            u.pred.clone_from(&e.pred);
                        }
                        if e.recv_ns > 0 && (u.recv_ns == 0 || e.recv_ns < u.recv_ns) {
                            u.recv_ns = e.recv_ns;
                        }
                    }
                }
            }
        }

        let events: Vec<(LiveEv, usize)> = uniq.into_values().collect();
        let mut adj: Vec<Vec<usize>> = Vec::with_capacity(events.len());
        for (ev, wid) in &events {
            let payload: Vec<usize> = ops
                .iter()
                .enumerate()
                .filter(|(_, op)| Self::payload_compatible(ev, op))
                .map(|(i, _)| i)
                .collect();
            let causal: Vec<usize> = payload
                .iter()
                .copied()
                .filter(|&i| {
                    !self.config.check_realtime_causality
                        || ev.recv_ns == 0
                        || ops.get(i).is_some_and(|op| op.call <= ev.recv_ns)
                })
                .collect();
            if payload.is_empty() {
                violations.push(violation(
                    WatchViolationKind::PhantomEvent,
                    *wid,
                    Some(ev.idx),
                    Some(&ev.key),
                    Some(ev.rv),
                    format!(
                        "watch#{wid} observed {} ({:?}={:?}, pred={:?}) at rv={} with no originating mutation in the CRUD history",
                        ev.kind, ev.key, ev.value, ev.pred, ev.rv
                    ),
                ));
            } else if causal.is_empty() {
                violations.push(violation(
                    WatchViolationKind::CausalityViolation,
                    *wid,
                    Some(ev.idx),
                    Some(&ev.key),
                    Some(ev.rv),
                    format!(
                        "watch#{wid} received {} ({:?}={:?}, rv={}) at {}ns before any compatible mutation was invoked (candidates {payload:?})",
                        ev.kind, ev.key, ev.value, ev.rv, ev.recv_ns
                    ),
                ));
            }
            adj.push(causal);
        }

        // Kuhn's augmenting-path bipartite matching (events -> ops), in two
        // phases: definite mutations first (a definite commit MUST own one of
        // its compatible events), then ambiguous ones for the remaining events.
        // An op matched in phase 1 stays matched in phase 2 (augmenting paths
        // only reassign it), so an `Unknown` write never displaces a definite one.
        let definite: Vec<Vec<usize>> = adj
            .iter()
            .map(|cands| {
                cands
                    .iter()
                    .copied()
                    .filter(|&i| {
                        ops.get(i)
                            .is_some_and(|op| !matches!(op.output, KvOutput::Unknown { .. }))
                    })
                    .collect()
            })
            .collect();
        let mut op_owner: BTreeMap<usize, usize> = BTreeMap::new();
        for e in 0..events.len() {
            if definite.get(e).is_some_and(|c| !c.is_empty()) {
                augment(e, &definite, &mut op_owner, &mut BTreeSet::new());
            }
        }
        let mut owned: BTreeSet<usize> = op_owner.values().copied().collect();
        for e in 0..events.len() {
            if owned.contains(&e) || adj.get(e).is_none_or(Vec::is_empty) {
                continue;
            }
            if augment(e, &adj, &mut op_owner, &mut BTreeSet::new()) {
                owned = op_owner.values().copied().collect();
            } else if let Some((ev, wid)) = events.get(e) {
                violations.push(violation(
                    WatchViolationKind::UnmatchedEvent,
                    *wid,
                    Some(ev.idx),
                    Some(&ev.key),
                    Some(ev.rv),
                    format!(
                        "{} ({:?}={:?}) at rv={} has no unused originating mutation: candidates {:?} are all claimed by other events",
                        ev.kind, ev.key, ev.value, ev.rv, adj.get(e)
                    ),
                ));
            }
        }

        let mut commits: Vec<ObservedCommit> = op_owner
            .into_iter()
            .filter_map(|(op_index, e)| {
                events.get(e).map(|(ev, _)| ObservedCommit {
                    op_index,
                    kind: ev.kind,
                    rv: ev.rv,
                    first_recv_ns: ev.recv_ns,
                    pred: ev.pred.clone().flatten(),
                })
            })
            .collect();
        commits.sort_by_key(|c| (c.rv, c.op_index));
        commits
    }

    /// Positive coverage: every committed revision inside a stream's covered
    /// range must appear on it. Returns the number of mutations cross-checked.
    #[allow(clippy::too_many_lines)]
    fn validate_coverage(
        summaries: &[StreamSummary],
        ops: &[Operation<KvInput, KvOutput>],
        spec: &WatchCheckSpec<'_>,
        violations: &mut Vec<WatchViolation>,
    ) -> usize {
        // (key, value, rv) proven to exist by a definite write or any read.
        let mut observed: BTreeSet<(String, String, u64)> = BTreeSet::new();
        let mut definite_deletes: Vec<(String, u64)> = Vec::new();
        let mut checked = 0usize;
        for op in ops {
            match (&op.input, &op.output) {
                (KvInput::Create { key, value }, KvOutput::Created { rv })
                | (KvInput::Update { key, value, .. }, KvOutput::Updated { rv })
                | (KvInput::Get { key, .. }, KvOutput::Found { value, rv })
                | (
                    KvInput::Delete { key, .. },
                    KvOutput::Deleted {
                        prev_rv: Some(rv),
                        prev_value: Some(value),
                    },
                ) => {
                    observed.insert((key.clone(), value.clone(), *rv));
                }
                (KvInput::List { .. }, KvOutput::ListOk { items, .. }) => {
                    for (k, e) in items {
                        observed.insert((k.clone(), e.value.clone(), e.rv));
                    }
                }
                _ => {}
            }
            if let (
                KvInput::Delete { key, .. },
                KvOutput::Deleted {
                    prev_rv: Some(p), ..
                },
            ) = (&op.input, &op.output)
            {
                definite_deletes.push((key.clone(), *p));
            }
            if matches!(
                op.output,
                KvOutput::Created { .. } | KvOutput::Updated { .. } | KvOutput::Deleted { .. }
            ) {
                checked += 1;
            }
        }
        if let Some(f) = spec.fence {
            for (k, e) in &f.live {
                observed.insert((k.clone(), e.value.clone(), e.rv));
            }
        }

        for s in summaries {
            let hi = s.coverage_hi(spec);
            for (key, value, rv) in &observed {
                if *rv <= s.effective_start_rv || *rv > hi {
                    continue;
                }
                let found = s.live_events.iter().any(|e| {
                    matches!(e.kind, WatchEventKind::Added | WatchEventKind::Modified)
                        && &e.key == key
                        && &e.value == value
                        && e.rv == *rv
                });
                if !found {
                    violations.push(violation(
                        WatchViolationKind::MissedEvent,
                        s.watch_id,
                        None,
                        Some(key),
                        Some(*rv),
                        format!(
                            "committed write ({key:?}={value:?}) at rv={rv} missing from watch#{} covering ({}, {hi}]",
                            s.watch_id, s.effective_start_rv
                        ),
                    ));
                }
            }

            if !s.fully_covered(spec) {
                continue;
            }
            for (key, prev_rv) in &definite_deletes {
                let version_seen = s
                    .start_state
                    .as_ref()
                    .is_some_and(|m| m.get(key).is_some_and(|e| e.rv == *prev_rv))
                    || s.live_events.iter().any(|e| {
                        matches!(e.kind, WatchEventKind::Added | WatchEventKind::Modified)
                            && &e.key == key
                            && e.rv == *prev_rv
                    });
                if !version_seen {
                    continue;
                }
                let found = s.live_events.iter().any(|e| {
                    e.kind == WatchEventKind::Deleted
                        && &e.key == key
                        && e.rv > *prev_rv
                        && e.pred
                            .as_ref()
                            .is_none_or(|p| p.as_ref().is_some_and(|x| x.rv == *prev_rv))
                });
                if !found {
                    violations.push(violation(
                        WatchViolationKind::MissedEvent,
                        s.watch_id,
                        None,
                        Some(key),
                        Some(*prev_rv),
                        format!(
                            "committed DELETE of {key:?}@{prev_rv} missing from fully-covering watch#{}",
                            s.watch_id
                        ),
                    ));
                }
            }
        }
        checked
    }

    fn validate_convergence(
        &self,
        summaries: &[StreamSummary],
        spec: &WatchCheckSpec<'_>,
        violations: &mut Vec<WatchViolation>,
    ) {
        if !self.config.check_final_convergence {
            return;
        }
        for s in summaries {
            let (at, expected, got) = match spec.fence {
                Some(f) if s.fence_seen => (f.rv, &f.live, s.state_at(f.rv)),
                Some(_) => continue,
                None => {
                    if !(s.completed_cleanly && s.max_rv >= spec.final_rv && spec.final_rv > 0) {
                        continue;
                    }
                    (spec.final_rv, spec.final_live, s.live.clone())
                }
            };
            if let Some(reconstructed) = got {
                if reconstructed != *expected {
                    violations.push(violation(
                        WatchViolationKind::FinalStateMismatch,
                        s.watch_id,
                        None,
                        None,
                        Some(at),
                        format!(
                            "watch#{} reconstructed state at rv={at} ({reconstructed:?}) != verified scoped List ({expected:?})",
                            s.watch_id
                        ),
                    ));
                }
            }
        }
    }

    /// Cross-checks every WatchList initial snapshot against every other
    /// watcher's reconstructed state at the same `initial-events-end` revision.
    fn validate_initial_snapshots(
        summaries: &[StreamSummary],
        spec: &WatchCheckSpec<'_>,
        violations: &mut Vec<WatchViolation>,
    ) {
        for l in summaries {
            let (Some(b), Some(m)) = (l.initial_end_rv, l.start_state.as_ref()) else {
                continue;
            };
            for s in summaries {
                if s.watch_id == l.watch_id || s.coverage_hi(spec) < b {
                    continue;
                }
                if let Some(other) = s.state_at(b) {
                    if other != *m {
                        violations.push(violation(
                            WatchViolationKind::InitialSnapshotMismatch,
                            l.watch_id,
                            None,
                            None,
                            Some(b),
                            format!(
                                "WatchList watch#{} initial snapshot at rv={b} ({m:?}) != watch#{} state at rv={b} ({other:?})",
                                l.watch_id, s.watch_id
                            ),
                        ));
                    }
                }
            }
        }
    }

    fn validate_cross_watch(summaries: &[StreamSummary], violations: &mut Vec<WatchViolation>) {
        for (i, a) in summaries.iter().enumerate() {
            for b in summaries.iter().skip(i + 1) {
                let lo = a.effective_start_rv.max(b.effective_start_rv);
                let hi = a.max_rv.min(b.max_rv);
                if lo >= hi {
                    continue;
                }
                let seq = |s: &StreamSummary| -> Vec<(WatchEventKind, String, String, u64)> {
                    s.live_events
                        .iter()
                        .filter(|e| e.rv > lo && e.rv <= hi)
                        .map(|e| (e.kind, e.key.clone(), e.value.clone(), e.rv))
                        .collect()
                };
                let (seq_a, seq_b) = (seq(a), seq(b));
                if seq_a != seq_b {
                    violations.push(violation(
                        WatchViolationKind::CrossWatchDivergence,
                        a.watch_id,
                        None,
                        None,
                        Some(lo),
                        format!(
                            "watch#{} and watch#{} diverged on ({lo}, {hi}]: {seq_a:?} vs {seq_b:?}",
                            a.watch_id, b.watch_id
                        ),
                    ));
                }
            }
        }
    }
}

fn augment(
    e: usize,
    adj: &[Vec<usize>],
    op_owner: &mut BTreeMap<usize, usize>,
    visited: &mut BTreeSet<usize>,
) -> bool {
    let Some(cands) = adj.get(e) else {
        return false;
    };
    for &op in cands {
        if !visited.insert(op) {
            continue;
        }
        let free = match op_owner.get(&op) {
            None => true,
            Some(&other) => augment(other, adj, op_owner, visited),
        };
        if free {
            op_owner.insert(op, e);
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(
        kind: WatchEventKind,
        key: &str,
        value: &str,
        rv: u64,
        recv_ns: u64,
    ) -> RecordedWatchEvent {
        RecordedWatchEvent {
            kind,
            key: Some(key.to_owned()),
            value: Some(value.to_owned()),
            rv,
            initial_events_end: false,
            recv_ns,
        }
    }

    fn bookmark(rv: u64, initial_events_end: bool, recv_ns: u64) -> RecordedWatchEvent {
        RecordedWatchEvent {
            kind: WatchEventKind::Bookmark,
            key: None,
            value: None,
            rv,
            initial_events_end,
            recv_ns,
        }
    }

    fn stream(
        watch_id: usize,
        start_rv: u64,
        watchlist: bool,
        initial: Option<BTreeMap<String, LiveEntry>>,
        events: Vec<RecordedWatchEvent>,
    ) -> WatchStreamRecord {
        WatchStreamRecord {
            watch_id,
            label: format!("w{watch_id}"),
            start_rv,
            send_initial_events: watchlist,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: initial,
            events,
            completed_cleanly: true,
        }
    }

    fn op(
        id: usize,
        input: KvInput,
        call: u64,
        output: KvOutput,
        ret: u64,
    ) -> Operation<KvInput, KvOutput> {
        Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_: ret,
        }
    }

    fn entry(v: &str, rv: u64) -> LiveEntry {
        LiveEntry {
            value: v.to_owned(),
            rv,
        }
    }

    fn sample_crud_ops() -> (
        Vec<Operation<KvInput, KvOutput>>,
        BTreeMap<String, LiveEntry>,
    ) {
        let ops = vec![
            op(
                0,
                KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                10,
                KvOutput::Created { rv: 2 },
                20,
            ),
            op(
                1,
                KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                30,
                KvOutput::Updated { rv: 3 },
                40,
            ),
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert("k1".to_owned(), entry("v2", 3));
        (ops, final_live)
    }

    fn kinds(errs: &[WatchViolation]) -> Vec<WatchViolationKind> {
        errs.iter().map(|e| e.kind).collect()
    }

    #[test]
    fn watch_validator_passes_valid_stream_and_watchlist_with_bookmarks() {
        let (ops, final_live) = sample_crud_ops();
        let w0 = stream(
            0,
            1,
            false,
            Some(BTreeMap::new()),
            vec![
                ev(WatchEventKind::Added, "k1", "v1", 2, 15),
                bookmark(2, false, 22),
                ev(WatchEventKind::Modified, "k1", "v2", 3, 35),
            ],
        );
        let w1 = stream(
            1,
            0,
            true,
            None,
            vec![
                ev(WatchEventKind::Added, "k1", "v1", 2, 21),
                bookmark(2, true, 22),
                ev(WatchEventKind::Modified, "k1", "v2", 3, 36),
            ],
        );
        let rep = WatchValidator::default()
            .validate(&[w0, w1], &ops, &BTreeMap::new(), 3, &final_live)
            .expect("valid watches must pass");
        assert_eq!(rep.streams_checked, 2);
        assert_eq!(rep.bookmarks_observed, 1);
        assert_eq!(rep.initial_events_end_observed, 1);
        assert_eq!(rep.events_matched, 2, "ADDED@2 (w0) and MODIFIED@3 (both)");
    }

    #[test]
    fn watch_validator_catches_dropped_out_of_order_duplicate_and_bookmark_bugs() {
        let (ops, final_live) = sample_crud_ops();
        let dropped = stream(
            0,
            1,
            false,
            Some(BTreeMap::new()),
            vec![ev(WatchEventKind::Modified, "k1", "v2", 3, 35)],
        );
        let errs = WatchValidator::default()
            .validate(&[dropped], &ops, &BTreeMap::new(), 3, &final_live)
            .unwrap_err();
        assert!(kinds(&errs).contains(&WatchViolationKind::MissedEvent));

        let out_of_order = stream(
            1,
            1,
            false,
            Some(BTreeMap::new()),
            vec![
                bookmark(3, false, 32),
                ev(WatchEventKind::Added, "k1", "v1", 2, 33),
            ],
        );
        let errs = WatchValidator::default()
            .validate(&[out_of_order], &ops, &BTreeMap::new(), 3, &final_live)
            .unwrap_err();
        assert!(kinds(&errs).contains(&WatchViolationKind::EventAtOrBeforeBookmark));
        assert!(kinds(&errs).contains(&WatchViolationKind::NonMonotonicRv));
    }

    /// Astra R1 P1-4(a): with `Create(k,v)@2` and `Update(k,w)@4`, a fabricated
    /// extra `MODIFIED(k,v)@3` (masked by the later `@4`) must be rejected.
    #[test]
    fn astra_p1_4a_fabricated_modified_event_is_rejected() {
        let ops = vec![
            op(
                0,
                KvInput::Create {
                    key: "k".to_owned(),
                    value: "v".to_owned(),
                },
                10,
                KvOutput::Created { rv: 2 },
                20,
            ),
            op(
                1,
                KvInput::Update {
                    key: "k".to_owned(),
                    expected_rv: 2,
                    value: "w".to_owned(),
                },
                30,
                KvOutput::Updated { rv: 4 },
                40,
            ),
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert("k".to_owned(), entry("w", 4));
        let s = stream(
            0,
            1,
            false,
            Some(BTreeMap::new()),
            vec![
                ev(WatchEventKind::Added, "k", "v", 2, 15),
                ev(WatchEventKind::Modified, "k", "v", 3, 25),
                ev(WatchEventKind::Modified, "k", "w", 4, 35),
            ],
        );
        let errs = WatchValidator::default()
            .validate(&[s], &ops, &BTreeMap::new(), 4, &final_live)
            .unwrap_err();
        assert!(
            kinds(&errs).contains(&WatchViolationKind::PhantomEvent),
            "{errs:?}"
        );
    }

    /// Astra R1 P1-4(b): a `DELETED` observed before its DELETE was even
    /// invoked (or with no DELETE at all) must be rejected.
    #[test]
    fn astra_p1_4b_premature_and_unoriginated_deleted_is_rejected() {
        let create = op(
            0,
            KvInput::Create {
                key: "k".to_owned(),
                value: "v".to_owned(),
            },
            10,
            KvOutput::Created { rv: 2 },
            20,
        );
        let delete = op(
            1,
            KvInput::Delete {
                key: "k".to_owned(),
                precondition_rv: None,
            },
            50,
            KvOutput::Deleted {
                prev_rv: Some(2),
                prev_value: Some("v".to_owned()),
            },
            60,
        );
        let s = stream(
            0,
            1,
            false,
            Some(BTreeMap::new()),
            vec![
                ev(WatchEventKind::Added, "k", "v", 2, 15),
                ev(WatchEventKind::Deleted, "k", "v", 3, 30),
            ],
        );
        let errs = WatchValidator::default()
            .validate(
                std::slice::from_ref(&s),
                &[create.clone(), delete],
                &BTreeMap::new(),
                3,
                &BTreeMap::new(),
            )
            .unwrap_err();
        assert!(
            kinds(&errs).contains(&WatchViolationKind::CausalityViolation),
            "{errs:?}"
        );

        let errs = WatchValidator::default()
            .validate(&[s], &[create], &BTreeMap::new(), 3, &BTreeMap::new())
            .unwrap_err();
        assert!(
            kinds(&errs).contains(&WatchViolationKind::PhantomEvent),
            "{errs:?}"
        );
    }

    /// A `DELETED` event compatible with both an ambiguous earlier DELETE and a
    /// definite later one must be attributed to the definite one.
    #[test]
    fn definite_mutation_wins_event_over_ambiguous_one() {
        let ops = vec![
            op(
                0,
                KvInput::Delete {
                    key: "k".to_owned(),
                    precondition_rv: None,
                },
                5,
                KvOutput::Unknown {
                    detail: "503".to_owned(),
                },
                8,
            ),
            op(
                1,
                KvInput::Create {
                    key: "k".to_owned(),
                    value: "v".to_owned(),
                },
                10,
                KvOutput::Created { rv: 4 },
                20,
            ),
            op(
                2,
                KvInput::Delete {
                    key: "k".to_owned(),
                    precondition_rv: Some(4),
                },
                30,
                KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                40,
            ),
        ];
        let s = stream(
            0,
            1,
            false,
            Some(BTreeMap::new()),
            vec![
                ev(WatchEventKind::Added, "k", "v", 4, 15),
                ev(WatchEventKind::Deleted, "k", "v", 6, 35),
            ],
        );
        let a = WatchValidator::default().analyze(
            &[s],
            &ops,
            &WatchCheckSpec {
                initial_live: &BTreeMap::new(),
                fence: None,
                final_rv: 6,
                final_live: &BTreeMap::new(),
            },
        );
        assert!(a.result.is_ok(), "{:?}", a.result);
        let del = a.commits.iter().find(|c| c.rv == 6).map(|c| c.op_index);
        assert_eq!(del, Some(2));
    }

    /// Astra R1 P1-5: a WatchList synthetic initial `ADDED` with a wrong
    /// value/RV, followed by a legitimate update, must be rejected.
    #[test]
    fn astra_p1_5_corrupted_watchlist_initial_added_is_rejected() {
        let mut baseline = BTreeMap::new();
        baseline.insert("k".to_owned(), entry("v", 5));
        let ops = vec![op(
            0,
            KvInput::Update {
                key: "k".to_owned(),
                expected_rv: 5,
                value: "w".to_owned(),
            },
            30,
            KvOutput::Updated { rv: 8 },
            40,
        )];
        let mut final_live = BTreeMap::new();
        final_live.insert("k".to_owned(), entry("w", 8));
        for (bad_value, bad_rv) in [("corrupt", 5), ("v", 4)] {
            let wl = stream(
                0,
                6,
                true,
                Some(baseline.clone()),
                vec![
                    ev(WatchEventKind::Added, "k", bad_value, bad_rv, 10),
                    bookmark(6, true, 11),
                    ev(WatchEventKind::Modified, "k", "w", 8, 35),
                ],
            );
            let errs = WatchValidator::default()
                .validate(&[wl], &ops, &baseline, 8, &final_live)
                .unwrap_err();
            assert!(
                kinds(&errs).contains(&WatchViolationKind::InitialSnapshotMismatch),
                "{errs:?}"
            );
        }

        // Cross-watcher check: without a baseline, a standard watcher that knows
        // the state at rv=6 still refutes the corrupted initial snapshot.
        let wl = stream(
            1,
            0,
            true,
            None,
            vec![
                ev(WatchEventKind::Added, "k", "corrupt", 5, 10),
                bookmark(6, true, 11),
                ev(WatchEventKind::Modified, "k", "w", 8, 35),
            ],
        );
        let std_watch = stream(
            0,
            6,
            false,
            Some(baseline.clone()),
            vec![ev(WatchEventKind::Modified, "k", "w", 8, 36)],
        );
        let errs = WatchValidator::default()
            .validate(&[std_watch, wl], &ops, &baseline, 8, &final_live)
            .unwrap_err();
        assert!(
            kinds(&errs).contains(&WatchViolationKind::InitialSnapshotMismatch),
            "{errs:?}"
        );
    }

    /// Astra R1 P1-2: a watch that returns 200 and then EOFs (zero events)
    /// is incomplete, never a clean pass; a bookmark past the fence without the
    /// sentinel event is a proven `MissedEvent`; the fence-covering stream passes.
    #[test]
    fn astra_p1_2_fence_requires_positive_sentinel_coverage() {
        let ops = vec![op(
            0,
            KvInput::Create {
                key: "drain".to_owned(),
                value: "d".to_owned(),
            },
            10,
            KvOutput::Created { rv: 7 },
            20,
        )];
        let mut fence_live = BTreeMap::new();
        fence_live.insert("drain".to_owned(), entry("d", 7));
        let fence = WatchFence {
            key: "drain".to_owned(),
            rv: 7,
            live: fence_live.clone(),
        };
        let spec = WatchCheckSpec {
            initial_live: &BTreeMap::new(),
            fence: Some(&fence),
            final_rv: 0,
            final_live: &fence_live,
        };
        let empty = BTreeMap::new();
        let mut eof = stream(0, 5, false, Some(empty.clone()), Vec::new());
        eof.completed_cleanly = false;
        let a = WatchValidator::default().analyze(&[eof], &ops, &spec);
        assert!(a.result.is_ok());
        assert_eq!(a.incomplete_streams, vec![0]);

        let skipped = stream(
            0,
            5,
            false,
            Some(empty.clone()),
            vec![bookmark(9, false, 30)],
        );
        let a = WatchValidator::default().analyze(&[skipped], &ops, &spec);
        assert!(kinds(&a.result.unwrap_err()).contains(&WatchViolationKind::MissedEvent));

        let good = stream(
            0,
            5,
            false,
            Some(empty),
            vec![ev(WatchEventKind::Added, "drain", "d", 7, 15)],
        );
        let a = WatchValidator::default().analyze(&[good], &ops, &spec);
        let rep = a.result.expect("fence-covering stream passes");
        assert_eq!(rep.fence_covered_streams, 1);
        assert!(a.incomplete_streams.is_empty());
        assert_eq!(a.commits.len(), 1);
        assert_eq!(a.commits[0].first_recv_ns, 15);
    }
}
