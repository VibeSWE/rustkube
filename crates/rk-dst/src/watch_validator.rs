//! Kubernetes / etcd `WatchValidator`: verifies watch stream ordering,
//! monotonic `resourceVersion`s, no missed/duplicated/out-of-order events,
//! KEP-3157 WatchList initial snapshot & progress `BOOKMARK` invariants,
//! strict 1-to-1 live event matching against CRUD mutations (including
//! `DELETED` and ambiguous `Unknown` writes), positive sentinel fence
//! coverage, cross-watch agreement, final-state convergence, and real-time
//! causality.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::kv_model::{KvInput, KvOutput, LiveEntry};
use crate::porcupine::Operation;

/// Kind of event observed on a Kubernetes watch stream.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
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
    /// Monotonic receipt timestamp in nanoseconds (same clock as HTTP CRUD ops).
    pub recv_ns: u64,
}

/// Complete trace of one Kubernetes watch stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchStreamRecord {
    /// Logical identifier for this watch stream.
    pub watch_id: usize,
    /// Human-readable label (e.g. `"json-watch"`, `"protobuf-watchlist"`).
    pub label: String,
    /// Starting `resourceVersion` passed to the watch request (`0` if unset;
    /// for pre-worker WatchList streams, the pre-worker baseline floor RV).
    pub start_rv: u64,
    /// Whether `sendInitialEvents=true` (KEP-3157 WatchList) was requested.
    pub send_initial_events: bool,
    /// Whether `allowWatchBookmarks=true` was requested.
    pub allow_bookmarks: bool,
    /// Wire format negotiated (e.g. `"json"` or `"protobuf"`).
    pub wire_format: String,
    /// Optional exact live map at `start_rv` (for standard watches) or expected
    /// pre-worker baseline snapshot (for pre-worker WatchList streams).
    pub initial_state: Option<BTreeMap<String, LiveEntry>>,
    /// Ordered events observed on this watch stream.
    pub events: Vec<RecordedWatchEvent>,
    /// Whether the watch ended cleanly without EOF, timeout, or stream error.
    pub completed_cleanly: bool,
    /// Optional scoped drain sentinel RV that this stream MUST positively cover
    /// (`max_rv >= required_fence_rv`) to pass validation.
    #[serde(default)]
    pub required_fence_rv: Option<u64>,
}

/// Machine-readable classification of a [`WatchViolation`].
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum WatchViolationKind {
    /// Event RV was `<= start_rv` on a standard (non-WatchList) watch.
    EventAtOrBeforeStartRv,
    /// WatchList initial phase contained a non-`ADDED` event, duplicate key, or
    /// mismatched the expected baseline/snapshot state.
    InvalidWatchListInitialEvent,
    /// WatchList was missing or duplicated its `k8s.io/initial-events-end` bookmark,
    /// or the bookmark RV did not cover the initial snapshot / baseline floor.
    InvalidInitialEventsEndBookmark,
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
    /// A committed HTTP CRUD write inside `(watch_start_rv, watch_max_rv]` was
    /// missing from the watch stream.
    MissedEvent,
    /// A watch event (`ADDED`/`MODIFIED`/`DELETED`) could not be matched 1-to-1
    /// to any permissible originating CRUD mutation by kind, predecessor, value, and RV.
    PhantomEvent,
    /// Two overlapping watches disagreed on the sequence of data events in their
    /// shared `(start_rv, end_rv]` revision range.
    CrossWatchDivergence,
    /// Watch event was observed strictly before its corresponding HTTP CRUD write
    /// was invoked (impossible real-time causality).
    CausalityViolation,
    /// Reconstructed watch cache state at the scoped fence RV did not equal the
    /// final quorum List.
    FinalStateMismatch,
    /// Watch stream terminated early (EOF/error/timeout) or failed to positively
    /// cover the required drain sentinel fence RV.
    IncompleteCoverage,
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
    /// Raw index into [`WatchStreamRecord::events`], if tied to a specific event.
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
    /// Require every cleanly-completed watch reaching the fence RV to match `final_live`.
    pub check_final_convergence: bool,
    /// Require real-time causality (`write.call <= watch_event.recv_ns`).
    pub check_realtime_causality: bool,
    /// Require every watch stream to complete cleanly (no EOF/error/drain timeout)
    /// and positively cover its `required_fence_rv` when set.
    pub require_clean_completion: bool,
}

impl Default for WatchValidatorConfig {
    fn default() -> Self {
        Self {
            strict_monotonic_data_rv: true,
            check_final_convergence: true,
            check_realtime_causality: true,
            require_clean_completion: true,
        }
    }
}

/// Summary report returned when [`WatchValidator::validate`] succeeds.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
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
}

/// One live-phase (post-WatchList-snapshot) data event retaining its raw index
/// in [`WatchStreamRecord::events`] and its observed predecessor entry.
#[derive(Clone, Debug)]
struct LiveWatchEvent {
    raw_index: usize,
    kind: WatchEventKind,
    key: String,
    value: String,
    rv: u64,
    recv_ns: u64,
    prev_entry: Option<LiveEntry>,
}

/// Per-stream extracted state used for cross-watch and CRUD correlation.
struct StreamSummary {
    watch_id: usize,
    send_initial_events: bool,
    start_rv: u64,
    effective_start_rv: u64,
    max_rv: u64,
    live: Option<BTreeMap<String, LiveEntry>>,
    expected_baseline: Option<BTreeMap<String, LiveEntry>>,
    watchlist_initial_map: Option<BTreeMap<String, LiveEntry>>,
    watchlist_end_rv: Option<u64>,
    watchlist_end_recv_ns: Option<u64>,
    watchlist_end_raw_index: Option<usize>,
    live_events: Vec<LiveWatchEvent>,
    completed_cleanly: bool,
    required_fence_rv: Option<u64>,
}

/// Candidate originating CRUD mutation from the recorded operation history.
#[derive(Clone, Debug)]
struct CrudMutation {
    kind: WatchEventKind,
    key: String,
    value: Option<String>,
    exact_rv: Option<u64>,
    expected_prev_rv: Option<u64>,
    call_ns: u64,
    definite: bool,
}

impl CrudMutation {
    /// Checks structural compatibility (kind, key, value, RV, predecessor)
    /// ignoring receipt timing.
    fn matches_event_structure(&self, ev: &LiveWatchEvent) -> bool {
        if self.kind != ev.kind || self.key != ev.key {
            return false;
        }
        match self.kind {
            WatchEventKind::Added | WatchEventKind::Modified => {
                if self.value.as_deref() != Some(ev.value.as_str()) {
                    return false;
                }
            }
            WatchEventKind::Deleted => {
                if let Some(pv) = self.value.as_deref() {
                    if !ev.value.is_empty() && pv != ev.value {
                        return false;
                    }
                }
            }
            WatchEventKind::Bookmark | WatchEventKind::Error => return false,
        }
        if let Some(m_rv) = self.exact_rv {
            if m_rv != ev.rv {
                return false;
            }
        }
        if let Some(pr) = self.expected_prev_rv {
            if ev.rv <= pr {
                return false;
            }
        }
        if let Some(prev) = &ev.prev_entry {
            match self.kind {
                WatchEventKind::Modified => {
                    if self.expected_prev_rv != Some(prev.rv) {
                        return false;
                    }
                }
                WatchEventKind::Deleted => {
                    if self.expected_prev_rv.is_some_and(|pr| pr != prev.rv) || ev.rv <= prev.rv {
                        return false;
                    }
                }
                WatchEventKind::Added | WatchEventKind::Bookmark | WatchEventKind::Error => {
                    return false;
                }
            }
        }
        true
    }

    fn matches_causality(&self, ev: &LiveWatchEvent, check_realtime_causality: bool) -> bool {
        if !check_realtime_causality || ev.recv_ns == 0 {
            return true;
        }
        self.call_ns <= ev.recv_ns
    }
}

/// Validates Kubernetes watch streams for ordering, RV monotonicity, bookmark
/// invariants, state-machine transitions, WatchList baseline verification,
/// strict 1-to-1 CRUD correlation, positive fence coverage, and cross-watch
/// agreement.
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

    /// Validates all recorded watch streams against each other and against the
    /// recorded HTTP CRUD operation history, inferring the baseline floor RV
    /// from `initial_live`.
    pub fn validate(
        &self,
        streams: &[WatchStreamRecord],
        ops: &[Operation<KvInput, KvOutput>],
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
    ) -> Result<WatchReport, Vec<WatchViolation>> {
        let inferred_initial_rv = initial_live.values().map(|e| e.rv).max().unwrap_or(0);
        self.validate_with_baseline(
            streams,
            ops,
            inferred_initial_rv,
            initial_live,
            final_rv,
            final_live,
        )
    }

    /// Validates all recorded watch streams with an explicit pre-worker
    /// `initial_rv` baseline floor (e.g. from the driver's baseline quorum List).
    pub fn validate_with_baseline(
        &self,
        streams: &[WatchStreamRecord],
        ops: &[Operation<KvInput, KvOutput>],
        initial_rv: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
    ) -> Result<WatchReport, Vec<WatchViolation>> {
        let mut violations = Vec::new();
        let mut summaries = Vec::with_capacity(streams.len());
        let mut total_events = 0usize;
        let mut bookmarks_observed = 0usize;
        let mut initial_events_end_observed = 0usize;

        for stream in streams {
            total_events += stream.events.len();
            let (summary, bm, iee) =
                self.validate_single_stream(stream, initial_rv, &mut violations);
            bookmarks_observed += bm;
            initial_events_end_observed += iee;
            summaries.push(summary);
        }

        let crud_mutations_verified = self.validate_against_crud(
            &summaries,
            ops,
            initial_rv,
            initial_live,
            final_rv,
            final_live,
            &mut violations,
        );

        Self::validate_cross_watch(&summaries, &mut violations);

        if violations.is_empty() {
            Ok(WatchReport {
                streams_checked: streams.len(),
                total_events,
                bookmarks_observed,
                initial_events_end_observed,
                crud_mutations_verified,
            })
        } else {
            Err(violations)
        }
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn validate_single_stream(
        &self,
        stream: &WatchStreamRecord,
        baseline_rv: u64,
        violations: &mut Vec<WatchViolation>,
    ) -> (StreamSummary, usize, usize) {
        let mut in_initial = stream.send_initial_events;
        let mut saw_initial_end = false;
        let mut max_initial_rv = 0u64;
        let mut initial_keys: BTreeSet<String> = BTreeSet::new();
        let mut watchlist_initial_map: Option<BTreeMap<String, LiveEntry>> = None;
        let mut watchlist_end_rv: Option<u64> = None;
        let mut watchlist_end_recv_ns: Option<u64> = None;
        let mut watchlist_end_raw_index: Option<usize> = None;

        // For WatchList, `live` starts empty and is populated by initial ADDED events;
        // `stream.initial_state` holds the expected pre-worker baseline for verification.
        let mut live: Option<BTreeMap<String, LiveEntry>> = if stream.send_initial_events {
            Some(BTreeMap::new())
        } else {
            stream.initial_state.clone()
        };

        let mut effective_start_rv = if stream.send_initial_events {
            0
        } else {
            stream.start_rv
        };
        let mut last_rv = effective_start_rv;
        let mut last_bookmark_rv: Option<u64> = None;
        let mut per_key_last_rv: HashMap<String, u64> = HashMap::new();
        if !stream.send_initial_events {
            if let Some(init) = &stream.initial_state {
                for (k, e) in init {
                    per_key_last_rv.insert(k.clone(), e.rv);
                }
            }
        }
        let mut per_key_last_kind: HashMap<String, WatchEventKind> = HashMap::new();
        let mut seen_key_rv: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut live_events = Vec::new();
        let mut bookmarks = 0usize;
        let mut initial_ends = 0usize;

        for (idx, ev) in stream.events.iter().enumerate() {
            if ev.kind == WatchEventKind::Error {
                continue;
            }

            if ev.kind == WatchEventKind::Bookmark {
                if !stream.allow_bookmarks {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::UnexpectedBookmark,
                        watch_id: stream.watch_id,
                        event_index: Some(idx),
                        key: None,
                        rv: Some(ev.rv),
                        message: "received BOOKMARK when allowWatchBookmarks=false".to_owned(),
                    });
                }
                if ev.initial_events_end {
                    initial_ends += 1;
                    if !stream.send_initial_events || saw_initial_end {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::InvalidInitialEventsEndBookmark,
                            watch_id: stream.watch_id,
                            event_index: Some(idx),
                            key: None,
                            rv: Some(ev.rv),
                            message: format!(
                                "unexpected/duplicate initial-events-end bookmark at rv={}",
                                ev.rv
                            ),
                        });
                    }
                    let floor_rv = max_initial_rv.max(stream.start_rv).max(baseline_rv);
                    if ev.rv < floor_rv {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::InvalidInitialEventsEndBookmark,
                            watch_id: stream.watch_id,
                            event_index: Some(idx),
                            key: None,
                            rv: Some(ev.rv),
                            message: format!(
                                "initial-events-end bookmark rv={} < required floor max(max_initial_rv={max_initial_rv}, start_rv={}, baseline_rv={baseline_rv})",
                                ev.rv, stream.start_rv
                            ),
                        });
                    }
                    in_initial = false;
                    saw_initial_end = true;
                    effective_start_rv = ev.rv;
                    last_rv = ev.rv;
                    last_bookmark_rv = Some(ev.rv);
                    watchlist_initial_map.clone_from(&live);
                    watchlist_end_rv = Some(ev.rv);
                    watchlist_end_recv_ns = Some(ev.recv_ns);
                    watchlist_end_raw_index = Some(idx);
                } else {
                    bookmarks += 1;
                    if ev.rv < last_rv {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::RegressingBookmark,
                            watch_id: stream.watch_id,
                            event_index: Some(idx),
                            key: None,
                            rv: Some(ev.rv),
                            message: format!(
                                "progress bookmark rv={} regressed below last_rv={last_rv}",
                                ev.rv
                            ),
                        });
                    }
                    if let Some(prev_bm) = last_bookmark_rv {
                        if ev.rv < prev_bm {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::RegressingBookmark,
                                watch_id: stream.watch_id,
                                event_index: Some(idx),
                                key: None,
                                rv: Some(ev.rv),
                                message: format!(
                                    "progress bookmark rv={} regressed below previous bookmark rv={prev_bm}",
                                    ev.rv
                                ),
                            });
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
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::InvalidWatchListInitialEvent,
                        watch_id: stream.watch_id,
                        event_index: Some(idx),
                        key: Some(key.clone()),
                        rv: Some(ev.rv),
                        message: format!(
                            "WatchList initial phase received {} instead of ADDED",
                            ev.kind
                        ),
                    });
                }
                if !initial_keys.insert(key.clone()) {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::InvalidWatchListInitialEvent,
                        watch_id: stream.watch_id,
                        event_index: Some(idx),
                        key: Some(key.clone()),
                        rv: Some(ev.rv),
                        message: format!("duplicate key {key:?} in WatchList initial snapshot"),
                    });
                }
                max_initial_rv = max_initial_rv.max(ev.rv);
                if let Some(map) = live.as_mut() {
                    map.insert(
                        key.clone(),
                        LiveEntry {
                            value: value.clone(),
                            rv: ev.rv,
                        },
                    );
                }
                per_key_last_rv.insert(key.clone(), ev.rv);
                per_key_last_kind.insert(key, ev.kind);
                continue;
            }

            // Live stream phase.
            if ev.rv <= effective_start_rv {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::EventAtOrBeforeStartRv,
                    watch_id: stream.watch_id,
                    event_index: Some(idx),
                    key: Some(key.clone()),
                    rv: Some(ev.rv),
                    message: format!(
                        "{} for {key:?} at rv={} <= start_rv={effective_start_rv}",
                        ev.kind, ev.rv
                    ),
                });
            }

            if let Some(bm_rv) = last_bookmark_rv {
                if ev.rv <= bm_rv {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::EventAtOrBeforeBookmark,
                        watch_id: stream.watch_id,
                        event_index: Some(idx),
                        key: Some(key.clone()),
                        rv: Some(ev.rv),
                        message: format!(
                            "{} for {key:?} at rv={} arrived after bookmark rv={bm_rv}",
                            ev.kind, ev.rv
                        ),
                    });
                }
            }

            if !seen_key_rv.insert((key.clone(), ev.rv)) {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::DuplicateEvent,
                    watch_id: stream.watch_id,
                    event_index: Some(idx),
                    key: Some(key.clone()),
                    rv: Some(ev.rv),
                    message: format!("duplicate watch event for {key:?} at rv={}", ev.rv),
                });
            }

            let mono_ok = if self.config.strict_monotonic_data_rv {
                ev.rv > last_rv
            } else {
                ev.rv >= last_rv
            };
            if !mono_ok {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::NonMonotonicRv,
                    watch_id: stream.watch_id,
                    event_index: Some(idx),
                    key: Some(key.clone()),
                    rv: Some(ev.rv),
                    message: format!(
                        "{} for {key:?} has out-of-order rv={} (last_rv={last_rv})",
                        ev.kind, ev.rv
                    ),
                });
            }
            if let Some(&prev_k_rv) = per_key_last_rv.get(&key) {
                if ev.rv <= prev_k_rv {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::NonMonotonicRv,
                        watch_id: stream.watch_id,
                        event_index: Some(idx),
                        key: Some(key.clone()),
                        rv: Some(ev.rv),
                        message: format!(
                            "{} for {key:?} has per-key rv={} <= prev_key_rv={prev_k_rv}",
                            ev.kind, ev.rv
                        ),
                    });
                }
            }

            // Capture predecessor entry before applying transition.
            let prev_entry = live.as_ref().and_then(|m| m.get(&key).cloned());

            // State-machine transition check.
            Self::check_transition(
                stream.watch_id,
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
            live_events.push(LiveWatchEvent {
                raw_index: idx,
                kind: ev.kind,
                key,
                value,
                rv: ev.rv,
                recv_ns: ev.recv_ns,
                prev_entry,
            });
        }

        if stream.send_initial_events && !saw_initial_end {
            violations.push(WatchViolation {
                kind: WatchViolationKind::InvalidInitialEventsEndBookmark,
                watch_id: stream.watch_id,
                event_index: None,
                key: None,
                rv: None,
                message: "WatchList stream ended without k8s.io/initial-events-end bookmark"
                    .to_owned(),
            });
        }

        (
            StreamSummary {
                watch_id: stream.watch_id,
                send_initial_events: stream.send_initial_events,
                start_rv: stream.start_rv,
                effective_start_rv,
                max_rv: last_rv,
                live,
                expected_baseline: if stream.send_initial_events {
                    stream.initial_state.clone()
                } else {
                    None
                },
                watchlist_initial_map,
                watchlist_end_rv,
                watchlist_end_recv_ns,
                watchlist_end_raw_index,
                live_events,
                completed_cleanly: stream.completed_cleanly,
                required_fence_rv: stream.required_fence_rv,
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
        if let Some(map) = live {
            match kind {
                WatchEventKind::Added => {
                    if let Some(existing) = map.get(key) {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IllegalStateTransition,
                            watch_id,
                            event_index: Some(idx),
                            key: Some(key.to_owned()),
                            rv: Some(rv),
                            message: format!(
                                "ADDED for already-live key {key:?} (cached rv={}, val={:?})",
                                existing.rv, existing.value
                            ),
                        });
                    }
                    map.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.to_owned(),
                            rv,
                        },
                    );
                }
                WatchEventKind::Modified => {
                    if !map.contains_key(key) {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IllegalStateTransition,
                            watch_id,
                            event_index: Some(idx),
                            key: Some(key.to_owned()),
                            rv: Some(rv),
                            message: format!("MODIFIED for absent key {key:?} at rv={rv}"),
                        });
                    }
                    map.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.to_owned(),
                            rv,
                        },
                    );
                }
                WatchEventKind::Deleted => match map.remove(key) {
                    None => {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IllegalStateTransition,
                            watch_id,
                            event_index: Some(idx),
                            key: Some(key.to_owned()),
                            rv: Some(rv),
                            message: format!("DELETED for absent key {key:?} at rv={rv}"),
                        });
                    }
                    Some(prev) => {
                        if !value.is_empty() && prev.value != value {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::IllegalStateTransition,
                                watch_id,
                                event_index: Some(idx),
                                key: Some(key.to_owned()),
                                rv: Some(rv),
                                message: format!(
                                    "DELETED for {key:?} carried value={value:?}, expected cached value={:?}",
                                    prev.value
                                ),
                            });
                        }
                    }
                },
                WatchEventKind::Bookmark | WatchEventKind::Error => {}
            }
            return;
        }

        // Without a known initial state, still enforce observable per-key transitions.
        if let Some(&prev_kind) = per_key_last_kind.get(key) {
            let illegal = matches!(
                (prev_kind, kind),
                (
                    WatchEventKind::Added | WatchEventKind::Modified,
                    WatchEventKind::Added
                ) | (
                    WatchEventKind::Deleted,
                    WatchEventKind::Modified | WatchEventKind::Deleted
                )
            );
            if illegal {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::IllegalStateTransition,
                    watch_id,
                    event_index: Some(idx),
                    key: Some(key.to_owned()),
                    rv: Some(rv),
                    message: format!("illegal transition {prev_kind} -> {kind} for key {key:?}"),
                });
            }
        }
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn validate_against_crud(
        &self,
        summaries: &[StreamSummary],
        ops: &[Operation<KvInput, KvOutput>],
        initial_rv: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
        violations: &mut Vec<WatchViolation>,
    ) -> usize {
        // Harvest `(key, value) -> rv` confirmed by Reads/Lists so committed
        // Unknown writes confirmed by reads are also required on watches.
        let mut read_confirmed_rvs: HashMap<(String, String), u64> = HashMap::new();
        for op in ops {
            match (&op.input, &op.output) {
                (KvInput::Get { key, .. }, KvOutput::Found { value, rv })
                | (
                    KvInput::Delete { key, .. },
                    KvOutput::Deleted {
                        prev_rv: Some(rv),
                        prev_value: Some(value),
                    },
                ) => {
                    read_confirmed_rvs
                        .entry((key.clone(), value.clone()))
                        .or_insert(*rv);
                }
                (KvInput::List { .. }, KvOutput::ListOk { items, .. }) => {
                    for (k, e) in items {
                        read_confirmed_rvs
                            .entry((k.clone(), e.value.clone()))
                            .or_insert(e.rv);
                    }
                }
                _ => {}
            }
        }

        // Index all committed Create/Update mutations, committed Deletes, and
        // the complete 1-to-1 candidate mutation pool (including Unknown writes).
        let mut committed_writes: Vec<(WatchEventKind, String, String, u64, u64)> = Vec::new();
        let mut committed_deletes: Vec<(String, Option<u64>, Option<String>, u64)> = Vec::new();
        let mut mutations: Vec<CrudMutation> = Vec::new();

        for op in ops {
            match (&op.input, &op.output) {
                (KvInput::Create { key, value }, KvOutput::Created { rv }) => {
                    committed_writes.push((
                        WatchEventKind::Added,
                        key.clone(),
                        value.clone(),
                        *rv,
                        op.call,
                    ));
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Added,
                        key: key.clone(),
                        value: Some(value.clone()),
                        exact_rv: Some(*rv),
                        expected_prev_rv: None,
                        call_ns: op.call,
                        definite: true,
                    });
                }
                (
                    KvInput::Update {
                        key,
                        expected_rv,
                        value,
                    },
                    KvOutput::Updated { rv },
                ) => {
                    committed_writes.push((
                        WatchEventKind::Modified,
                        key.clone(),
                        value.clone(),
                        *rv,
                        op.call,
                    ));
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Modified,
                        key: key.clone(),
                        value: Some(value.clone()),
                        exact_rv: Some(*rv),
                        expected_prev_rv: Some(*expected_rv),
                        call_ns: op.call,
                        definite: true,
                    });
                }
                (KvInput::Create { key, value }, KvOutput::Unknown { .. }) => {
                    let confirmed_rv = read_confirmed_rvs
                        .get(&(key.clone(), value.clone()))
                        .copied();
                    if let Some(rv) = confirmed_rv {
                        committed_writes.push((
                            WatchEventKind::Added,
                            key.clone(),
                            value.clone(),
                            rv,
                            op.call,
                        ));
                    }
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Added,
                        key: key.clone(),
                        value: Some(value.clone()),
                        exact_rv: confirmed_rv,
                        expected_prev_rv: None,
                        call_ns: op.call,
                        definite: false,
                    });
                }
                (
                    KvInput::Update {
                        key,
                        expected_rv,
                        value,
                    },
                    KvOutput::Unknown { .. },
                ) => {
                    let confirmed_rv = read_confirmed_rvs
                        .get(&(key.clone(), value.clone()))
                        .copied();
                    if let Some(rv) = confirmed_rv {
                        committed_writes.push((
                            WatchEventKind::Modified,
                            key.clone(),
                            value.clone(),
                            rv,
                            op.call,
                        ));
                    }
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Modified,
                        key: key.clone(),
                        value: Some(value.clone()),
                        exact_rv: confirmed_rv,
                        expected_prev_rv: Some(*expected_rv),
                        call_ns: op.call,
                        definite: false,
                    });
                }
                (
                    KvInput::Delete {
                        key,
                        precondition_rv,
                    },
                    KvOutput::Deleted {
                        prev_rv,
                        prev_value,
                    },
                ) => {
                    committed_deletes.push((key.clone(), *prev_rv, prev_value.clone(), op.call));
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Deleted,
                        key: key.clone(),
                        value: prev_value.clone(),
                        exact_rv: None,
                        expected_prev_rv: prev_rv.or(*precondition_rv),
                        call_ns: op.call,
                        definite: true,
                    });
                }
                (
                    KvInput::Delete {
                        key,
                        precondition_rv,
                    },
                    KvOutput::Unknown { .. },
                ) => {
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Deleted,
                        key: key.clone(),
                        value: None,
                        exact_rv: None,
                        expected_prev_rv: *precondition_rv,
                        call_ns: op.call,
                        definite: false,
                    });
                }
                _ => {}
            }
        }

        for s in summaries {
            // 0. Positive sentinel fence coverage & clean completion check (P1-3).
            if self.config.require_clean_completion && !s.completed_cleanly {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::IncompleteCoverage,
                    watch_id: s.watch_id,
                    event_index: None,
                    key: None,
                    rv: s.required_fence_rv,
                    message: format!(
                        "watch#{} did not complete cleanly (max_rv={}, required_fence_rv={:?})",
                        s.watch_id, s.max_rv, s.required_fence_rv
                    ),
                });
            }
            if let Some(fence_rv) = s.required_fence_rv {
                if s.max_rv < fence_rv {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::IncompleteCoverage,
                        watch_id: s.watch_id,
                        event_index: None,
                        key: None,
                        rv: Some(fence_rv),
                        message: format!(
                            "watch#{} never reached required sentinel fence rv={fence_rv} (max_rv={})",
                            s.watch_id, s.max_rv
                        ),
                    });
                }
            }

            // 1. Verify KEP-3157 WatchList initial snapshot map against pre-worker
            //    baseline or verified snapshot at `initial-events-end` RV (P1-6).
            if s.send_initial_events {
                if let (Some(init_map), Some(end_rv)) =
                    (&s.watchlist_initial_map, s.watchlist_end_rv)
                {
                    Self::validate_watchlist_initial_snapshot(
                        s,
                        init_map,
                        end_rv,
                        initial_rv,
                        initial_live,
                        &mutations,
                        violations,
                    );
                }
            }

            // 2. Every committed Create/Update in (effective_start_rv, coverage_hi] MUST be present.
            let fence_or_final = s.required_fence_rv.unwrap_or(final_rv);
            let coverage_hi = if s.completed_cleanly && fence_or_final > 0 {
                s.max_rv.max(fence_or_final)
            } else {
                s.max_rv
            };
            for (kind, key, value, rv, _call_ns) in &committed_writes {
                if *rv > s.effective_start_rv && *rv <= coverage_hi {
                    let found = s.live_events.iter().any(|ev| {
                        ev.kind == *kind && ev.key == *key && ev.value == *value && ev.rv == *rv
                    });
                    if !found {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::MissedEvent,
                            watch_id: s.watch_id,
                            event_index: None,
                            key: Some(key.clone()),
                            rv: Some(*rv),
                            message: format!(
                                "committed {kind} ({key:?}={value:?}) at rv={rv} missing from watch#{} covering ({}, {coverage_hi}]",
                                s.watch_id, s.effective_start_rv
                            ),
                        });
                    }
                }
            }

            // 3. Every committed Delete whose predecessor existed before watch end (if cleanly
            //    drained past the fence/final RV) MUST have a matching DELETED event on the stream.
            if s.completed_cleanly && coverage_hi >= fence_or_final {
                for (key, prev_rv, prev_value, _call_ns) in &committed_deletes {
                    let after_start = prev_rv.is_none_or(|pr| pr >= s.effective_start_rv);
                    if after_start {
                        let min_del_rv =
                            prev_rv.map_or(s.effective_start_rv, |pr| pr.max(s.effective_start_rv));
                        let found = s.live_events.iter().any(|ev| {
                            ev.kind == WatchEventKind::Deleted
                                && ev.key == *key
                                && ev.rv > min_del_rv
                                && prev_value
                                    .as_ref()
                                    .is_none_or(|pv| ev.value.is_empty() || ev.value == *pv)
                        });
                        let relevant = prev_rv.is_some_and(|pr| pr > s.effective_start_rv)
                            || initial_live.contains_key(key);
                        if relevant && !found {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::MissedEvent,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: Some(key.clone()),
                                rv: *prev_rv,
                                message: format!(
                                    "committed DELETE for {key:?} (prev_rv={prev_rv:?}) missing from watch#{}",
                                    s.watch_id
                                ),
                            });
                        }
                    }
                }
            }

            // 4. Strict 1-to-1 live event matching (ADDED, MODIFIED, AND DELETED)
            //    to originating CRUD mutations with causality check (P1-5 + P2-5).
            self.validate_stream_live_event_matching(s, &mutations, violations);

            // 5. Final-state convergence at the scoped fence RV (P1-3).
            if self.config.check_final_convergence
                && s.completed_cleanly
                && fence_or_final > 0
                && s.max_rv >= fence_or_final
            {
                if let Some(reconstructed) = &s.live {
                    if reconstructed != final_live {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::FinalStateMismatch,
                            watch_id: s.watch_id,
                            event_index: None,
                            key: None,
                            rv: Some(fence_or_final),
                            message: format!(
                                "watch#{} reconstructed state at fence rv>={fence_or_final} ({reconstructed:?}) != final quorum List ({final_live:?})",
                                s.watch_id
                            ),
                        });
                    }
                }
            }
        }

        committed_writes.len() + committed_deletes.len()
    }

    #[allow(clippy::too_many_arguments)]
    fn validate_watchlist_initial_snapshot(
        s: &StreamSummary,
        init_map: &BTreeMap<String, LiveEntry>,
        end_rv: u64,
        initial_rv: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        mutations: &[CrudMutation],
        violations: &mut Vec<WatchViolation>,
    ) {
        let floor_rv = initial_rv.max(s.start_rv);
        if end_rv < floor_rv {
            violations.push(WatchViolation {
                kind: WatchViolationKind::InvalidInitialEventsEndBookmark,
                watch_id: s.watch_id,
                event_index: s.watchlist_end_raw_index,
                key: None,
                rv: Some(end_rv),
                message: format!(
                    "WatchList initial-events-end bookmark rv={end_rv} < baseline floor rv={floor_rv}"
                ),
            });
        }

        // Every initial entry MUST have rv <= end_rv and come from initial_live or
        // a valid CRUD Create/Update mutation.
        for (k, entry) in init_map {
            if entry.rv > end_rv {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::InvalidWatchListInitialEvent,
                    watch_id: s.watch_id,
                    event_index: s.watchlist_end_raw_index,
                    key: Some(k.clone()),
                    rv: Some(entry.rv),
                    message: format!(
                        "WatchList initial entry {k:?}={:?}@{} exceeds initial-events-end bookmark rv={end_rv}",
                        entry.value, entry.rv
                    ),
                });
                continue;
            }
            let in_baseline = initial_live.get(k) == Some(entry);
            let from_mutation = mutations.iter().any(|m| {
                matches!(m.kind, WatchEventKind::Added | WatchEventKind::Modified)
                    && m.key == *k
                    && m.value.as_deref() == Some(entry.value.as_str())
                    && m.exact_rv.is_none_or(|r| r == entry.rv)
            });
            if !in_baseline && !from_mutation {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::InvalidWatchListInitialEvent,
                    watch_id: s.watch_id,
                    event_index: s.watchlist_end_raw_index,
                    key: Some(k.clone()),
                    rv: Some(entry.rv),
                    message: format!(
                        "WatchList initial entry {k:?}={:?}@{} does not match baseline or any recorded CRUD mutation",
                        entry.value, entry.rv
                    ),
                });
            }
        }

        // Check whether any CRUD mutation could have committed at <= end_rv.
        let end_recv = s.watchlist_end_recv_ns.unwrap_or(0);
        let earliest_op_call = mutations.iter().map(|m| m.call_ns).min();
        let strictly_pre_worker = end_recv > 0 && earliest_op_call.is_some_and(|c| end_recv < c);
        let any_mut_at_or_before_end = mutations.iter().any(|m| {
            if let Some(rv) = m.exact_rv {
                rv <= end_rv
            } else {
                // Unknown write or Delete: could only have committed <= end_rv if
                // invoked before the WatchList finished its initial phase.
                !strictly_pre_worker && (end_recv == 0 || m.call_ns <= end_recv)
            }
        });

        let expected_base = s.expected_baseline.as_ref().unwrap_or(initial_live);
        if strictly_pre_worker || !any_mut_at_or_before_end {
            if init_map != expected_base {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::InvalidWatchListInitialEvent,
                    watch_id: s.watch_id,
                    event_index: s.watchlist_end_raw_index,
                    key: None,
                    rv: Some(end_rv),
                    message: format!(
                        "WatchList initial snapshot at rv={end_rv} ({init_map:?}) != pre-worker baseline ({expected_base:?})"
                    ),
                });
            }
            return;
        }

        // If all mutations that could fall <= end_rv are definite Create/Update
        // with exact RVs, deterministically reconstruct the exact snapshot at `end_rv`.
        let has_ambiguous_before_end = mutations.iter().any(|m| {
            let could_precede = end_recv == 0 || m.call_ns <= end_recv;
            could_precede && (!m.definite || m.exact_rv.is_none())
        });
        if !has_ambiguous_before_end {
            let mut expected = expected_base.clone();
            let mut ordered: Vec<&CrudMutation> = mutations
                .iter()
                .filter(|m| m.exact_rv.is_some_and(|rv| rv <= end_rv))
                .collect();
            ordered.sort_by_key(|m| m.exact_rv.unwrap_or(0));
            for m in ordered {
                if let (Some(val), Some(rv)) = (&m.value, m.exact_rv) {
                    expected.insert(
                        m.key.clone(),
                        LiveEntry {
                            value: val.clone(),
                            rv,
                        },
                    );
                }
            }
            if *init_map != expected {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::InvalidWatchListInitialEvent,
                    watch_id: s.watch_id,
                    event_index: s.watchlist_end_raw_index,
                    key: None,
                    rv: Some(end_rv),
                    message: format!(
                        "WatchList initial snapshot at rv={end_rv} ({init_map:?}) != verified snapshot at rv={end_rv} ({expected:?})"
                    ),
                });
            }
        }
    }

    fn validate_stream_live_event_matching(
        &self,
        s: &StreamSummary,
        mutations: &[CrudMutation],
        violations: &mut Vec<WatchViolation>,
    ) {
        let mut adj: Vec<(usize, Vec<usize>)> = Vec::with_capacity(s.live_events.len());
        for (ev_pos, ev) in s.live_events.iter().enumerate() {
            let mut structural_hits = Vec::new();
            let mut causal_hits = Vec::new();
            for (m_idx, m) in mutations.iter().enumerate() {
                if m.matches_event_structure(ev) {
                    structural_hits.push(m_idx);
                    if m.matches_causality(ev, self.config.check_realtime_causality) {
                        causal_hits.push(m_idx);
                    }
                }
            }
            if structural_hits.is_empty() {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::PhantomEvent,
                    watch_id: s.watch_id,
                    event_index: Some(ev.raw_index),
                    key: Some(ev.key.clone()),
                    rv: Some(ev.rv),
                    message: format!(
                        "watch#{} observed {} ({:?}={:?}) at rv={} with no permissible originating CRUD mutation",
                        s.watch_id, ev.kind, ev.key, ev.value, ev.rv
                    ),
                });
            } else if causal_hits.is_empty() {
                let earliest_call = structural_hits
                    .iter()
                    .map(|&m_idx| mutations[m_idx].call_ns)
                    .min()
                    .unwrap_or(0);
                violations.push(WatchViolation {
                    kind: WatchViolationKind::CausalityViolation,
                    watch_id: s.watch_id,
                    event_index: Some(ev.raw_index),
                    key: Some(ev.key.clone()),
                    rv: Some(ev.rv),
                    message: format!(
                        "watch#{} received {} ({:?}={:?}, rv={}) at {}ns strictly before earliest matching CRUD call at {earliest_call}ns",
                        s.watch_id, ev.kind, ev.key, ev.value, ev.rv, ev.recv_ns
                    ),
                });
            } else {
                adj.push((ev_pos, causal_hits));
            }
        }

        // Strict 1-to-1 matching via Kuhn's augmenting-path bipartite matching:
        // every live watch event on this stream must claim a distinct mutation.
        let mut matched_by_mut: Vec<Option<usize>> = vec![None; mutations.len()];
        for (adj_idx, &(ev_pos, _)) in adj.iter().enumerate() {
            let mut seen = vec![false; mutations.len()];
            if !augment_match(adj_idx, &adj, &mut matched_by_mut, &mut seen) {
                let ev = &s.live_events[ev_pos];
                violations.push(WatchViolation {
                    kind: WatchViolationKind::PhantomEvent,
                    watch_id: s.watch_id,
                    event_index: Some(ev.raw_index),
                    key: Some(ev.key.clone()),
                    rv: Some(ev.rv),
                    message: format!(
                        "watch#{} observed extra/unmatched {} ({:?}={:?}) at rv={} with no remaining distinct CRUD mutation",
                        s.watch_id, ev.kind, ev.key, ev.value, ev.rv
                    ),
                });
            }
        }
    }

    fn validate_cross_watch(summaries: &[StreamSummary], violations: &mut Vec<WatchViolation>) {
        for i in 0..summaries.len() {
            for j in (i + 1)..summaries.len() {
                let a = &summaries[i];
                let b = &summaries[j];
                let lo = a.effective_start_rv.max(b.effective_start_rv);
                let hi = a.max_rv.min(b.max_rv);
                if lo >= hi {
                    continue;
                }
                let seq_a: Vec<(WatchEventKind, &str, &str, u64)> = a
                    .live_events
                    .iter()
                    .filter(|ev| ev.rv > lo && ev.rv <= hi)
                    .map(|ev| (ev.kind, ev.key.as_str(), ev.value.as_str(), ev.rv))
                    .collect();
                let seq_b: Vec<(WatchEventKind, &str, &str, u64)> = b
                    .live_events
                    .iter()
                    .filter(|ev| ev.rv > lo && ev.rv <= hi)
                    .map(|ev| (ev.kind, ev.key.as_str(), ev.value.as_str(), ev.rv))
                    .collect();
                if seq_a != seq_b {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::CrossWatchDivergence,
                        watch_id: a.watch_id,
                        event_index: None,
                        key: None,
                        rv: Some(lo),
                        message: format!(
                            "watch#{} and watch#{} diverged on ({lo}, {hi}]: {:?} vs {:?}",
                            a.watch_id, b.watch_id, seq_a, seq_b
                        ),
                    });
                }
            }
        }
    }
}

fn augment_match(
    u: usize,
    adj: &[(usize, Vec<usize>)],
    matched_by_mut: &mut [Option<usize>],
    seen: &mut [bool],
) -> bool {
    for &m in &adj[u].1 {
        if seen[m] {
            continue;
        }
        seen[m] = true;
        match matched_by_mut[m] {
            None => {
                matched_by_mut[m] = Some(u);
                return true;
            }
            Some(prev_u) => {
                if augment_match(prev_u, adj, matched_by_mut, seen) {
                    matched_by_mut[m] = Some(u);
                    return true;
                }
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_crud_ops() -> (
        Vec<Operation<KvInput, KvOutput>>,
        BTreeMap<String, LiveEntry>,
    ) {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 2 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 30,
                output: KvOutput::Updated { rv: 3 },
                return_: 40,
            },
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v2".to_owned(),
                rv: 3,
            },
        );
        (ops, final_live)
    }

    #[test]
    fn watch_validator_passes_valid_stream_and_watchlist_with_bookmarks() {
        let (ops, final_live) = sample_crud_ops();
        let w0 = WatchStreamRecord {
            watch_id: 0,
            label: "json-watch".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 22,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
        };
        let w1 = WatchStreamRecord {
            watch_id: 1,
            label: "proto-watchlist".to_owned(),
            start_rv: 0,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "protobuf".to_owned(),
            initial_state: None,
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 21,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 2,
                    initial_events_end: true,
                    recv_ns: 22,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 36,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
        };

        let rep = WatchValidator::default()
            .validate(&[w0, w1], &ops, &BTreeMap::new(), 3, &final_live)
            .expect("valid watches must pass");
        assert_eq!(rep.streams_checked, 2);
        assert_eq!(rep.bookmarks_observed, 1);
        assert_eq!(rep.initial_events_end_observed, 1);
    }

    #[test]
    fn watch_validator_catches_dropped_out_of_order_duplicate_and_bookmark_bugs() {
        let (ops, final_live) = sample_crud_ops();

        // 1. Dropped event (rv=2 missing, jumps straight to rv=3).
        let dropped = WatchStreamRecord {
            watch_id: 0,
            label: "dropped".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Modified,
                key: Some("k1".to_owned()),
                value: Some("v2".to_owned()),
                rv: 3,
                initial_events_end: false,
                recv_ns: 35,
            }],
            completed_cleanly: true,
            required_fence_rv: None,
        };
        let errs = WatchValidator::default()
            .validate(&[dropped], &ops, &BTreeMap::new(), 3, &final_live)
            .unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::MissedEvent)
        );

        // 2. Out-of-order RV (rv=3 before rv=2) + event after bookmark.
        let out_of_order = WatchStreamRecord {
            watch_id: 1,
            label: "out-of-order".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "protobuf".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 32,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 33,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: None,
        };
        let errs = WatchValidator::default()
            .validate(&[out_of_order], &ops, &BTreeMap::new(), 3, &final_live)
            .unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::EventAtOrBeforeBookmark)
        );
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::NonMonotonicRv)
        );
    }

    // P1-3 reproducer: HTTP 200 watch that EOFs with zero events or fails to cover sentinel RV MUST FAIL!
    #[test]
    fn p1_3_eof_or_uncovered_sentinel_watch_never_passes_clean() {
        let (ops, final_live) = sample_crud_ops();
        let empty_eof = WatchStreamRecord {
            watch_id: 0,
            label: "eof-zero".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: Vec::new(),
            completed_cleanly: false,
            required_fence_rv: Some(3),
        };
        let errs = WatchValidator::default()
            .validate(&[empty_eof], &ops, &BTreeMap::new(), 3, &final_live)
            .expect_err("zero-coverage EOF watch MUST fail");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::IncompleteCoverage),
            "{errs:?}"
        );
    }

    // P1-5 reproducers: fabricated MODIFIED(k,v)@3 between Create@2 & Update@4, and premature DELETED!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn p1_5_catches_fabricated_modified_and_premature_deleted_with_raw_indices() {
        // 1. Fabricated MODIFIED(k1, v1)@3 between Create(k1, v1)@2 and Update(k1, v2)@4.
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 2 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Update {
                    key: "k1".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 30,
                output: KvOutput::Updated { rv: 4 },
                return_: 40,
            },
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v2".to_owned(),
                rv: 4,
            },
        );
        // Include a leading bookmark so raw stream index != live_events index (P2-5).
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "fabricated".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 1,
                    initial_events_end: false,
                    recv_ns: 5,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 25,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 4,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(4),
        };
        let errs = WatchValidator::default()
            .validate(&[stream], &ops, &BTreeMap::new(), 4, &final_live)
            .expect_err("fabricated MODIFIED(k,v)@3 MUST be caught");
        let phantom = errs
            .iter()
            .find(|e| e.kind == WatchViolationKind::PhantomEvent && e.rv == Some(3))
            .expect("expected PhantomEvent at rv=3");
        // Raw stream index is 2 (bookmark=0, ADDED@2=1, fabricated MODIFIED@3=2).
        assert_eq!(phantom.event_index, Some(2));

        // 2. Premature DELETED arriving strictly before Delete request call_ns.
        let del_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "k1".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 2 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Delete {
                    key: "k1".to_owned(),
                    precondition_rv: None,
                },
                call: 50,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 60,
            },
        ];
        let del_stream = WatchStreamRecord {
            watch_id: 1,
            label: "premature-delete".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 30, // Strictly before Delete call at 50ns!
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
        };
        let errs = WatchValidator::default()
            .validate(
                &[del_stream],
                &del_ops,
                &BTreeMap::new(),
                3,
                &BTreeMap::new(),
            )
            .expect_err("premature DELETED MUST be caught");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::CausalityViolation
                    && e.event_index == Some(1)),
            "{errs:?}"
        );
    }

    // P1-6 reproducer: corrupted initial ADDED in WatchList followed by legitimate update MUST fail!
    #[test]
    fn p1_6_catches_corrupted_watchlist_initial_added_and_stale_bookmark_floor() {
        let mut initial_live = BTreeMap::new();
        initial_live.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let ops = vec![Operation {
            id: 0,
            client_id: 0,
            input: KvInput::Update {
                key: "k1".to_owned(),
                expected_rv: 2,
                value: "v2".to_owned(),
            },
            call: 30,
            output: KvOutput::Updated { rv: 11 },
            return_: 40,
        }];
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "k1".to_owned(),
            LiveEntry {
                value: "v2".to_owned(),
                rv: 11,
            },
        );

        let corrupted = WatchStreamRecord {
            watch_id: 0,
            label: "corrupted-watchlist".to_owned(),
            start_rv: 10,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "protobuf".to_owned(),
            initial_state: Some(initial_live.clone()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("CORRUPTED".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 5,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 10,
                    initial_events_end: true,
                    recv_ns: 6,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 11,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(11),
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(&[corrupted], &ops, 10, &initial_live, 11, &final_live)
            .expect_err("corrupted WatchList initial ADDED MUST be caught");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::InvalidWatchListInitialEvent),
            "{errs:?}"
        );

        // Stale initial-events-end bookmark RV < baseline_rv (10) MUST also fail!
        let stale_bm = WatchStreamRecord {
            watch_id: 1,
            label: "stale-bm-watchlist".to_owned(),
            start_rv: 10,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "protobuf".to_owned(),
            initial_state: Some(initial_live.clone()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 5,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 5, // Below baseline floor 10!
                    initial_events_end: true,
                    recv_ns: 6,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 11,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(11),
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(&[stale_bm], &ops, 10, &initial_live, 11, &final_live)
            .expect_err("stale initial-events-end bookmark MUST be caught");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::InvalidInitialEventsEndBookmark),
            "{errs:?}"
        );
    }
}
