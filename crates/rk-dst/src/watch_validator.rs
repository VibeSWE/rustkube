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
    value: Option<String>,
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
    base_live: Option<BTreeMap<String, LiveEntry>>,
    live: Option<BTreeMap<String, LiveEntry>>,
    expected_baseline: Option<BTreeMap<String, LiveEntry>>,
    watchlist_initial_map: Option<BTreeMap<String, LiveEntry>>,
    watchlist_end_rv: Option<u64>,
    watchlist_end_recv_ns: Option<u64>,
    watchlist_end_raw_index: Option<usize>,
    bookmark_floors: Vec<(u64, u64)>,
    live_events: Vec<LiveWatchEvent>,
    completed_cleanly: bool,
    required_fence_rv: Option<u64>,
}

impl StreamSummary {
    /// Reconstructs the exact watch cache state at `target_rv` (`effective_start_rv..=max_rv`)
    /// by replaying all live events with `ev.rv <= target_rv` onto `base_live`.
    fn state_at_rv(&self, target_rv: u64) -> Option<BTreeMap<String, LiveEntry>> {
        let mut map = self.base_live.clone()?;
        for ev in &self.live_events {
            if ev.rv > target_rv {
                break;
            }
            match ev.kind {
                WatchEventKind::Added | WatchEventKind::Modified => {
                    map.insert(
                        ev.key.clone(),
                        LiveEntry {
                            value: ev.value.clone().unwrap_or_default(),
                            rv: ev.rv,
                        },
                    );
                }
                WatchEventKind::Deleted => {
                    map.remove(&ev.key);
                }
                WatchEventKind::Bookmark | WatchEventKind::Error => {}
            }
        }
        Some(map)
    }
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
                if self.value.is_none() || self.value.as_deref() != ev.value.as_deref() {
                    return false;
                }
            }
            WatchEventKind::Deleted => {
                if let Some(pv) = self.value.as_deref() {
                    if ev.value.as_deref() != Some(pv) {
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
                    if self.expected_prev_rv.is_some_and(|pr| pr != prev.rv)
                        || ev.rv <= prev.rv
                        || ev.value.as_deref() != Some(prev.value.as_str())
                    {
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

struct CommittedDelete {
    key: String,
    prev_rv: Option<u64>,
    prev_value: Option<String>,
    precondition_rv: Option<u64>,
    call_ns: u64,
    return_ns: u64,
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
        let mut bookmark_floors = Vec::new();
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
                if ev.recv_ns > 0 && ev.rv > 0 {
                    bookmark_floors.push((ev.recv_ns, ev.rv));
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
            let value = ev.value.clone();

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
                if value.is_none() {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::InvalidWatchListInitialEvent,
                        watch_id: stream.watch_id,
                        event_index: Some(idx),
                        key: Some(key.clone()),
                        rv: Some(ev.rv),
                        message: format!(
                            "WatchList initial ADDED for {key:?} missing payload field `data.v`"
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
                            value: value.clone().unwrap_or_default(),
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
                value.as_deref(),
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

        let base_live = if stream.send_initial_events {
            watchlist_initial_map.clone()
        } else {
            stream.initial_state.clone()
        };

        (
            StreamSummary {
                watch_id: stream.watch_id,
                send_initial_events: stream.send_initial_events,
                start_rv: stream.start_rv,
                effective_start_rv,
                max_rv: last_rv,
                base_live,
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
                bookmark_floors,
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
        value: Option<&str>,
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
                    if value.is_none() {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IllegalStateTransition,
                            watch_id,
                            event_index: Some(idx),
                            key: Some(key.to_owned()),
                            rv: Some(rv),
                            message: format!(
                                "ADDED for {key:?} at rv={rv} missing payload field `data.v`"
                            ),
                        });
                    }
                    map.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.unwrap_or_default().to_owned(),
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
                    if value.is_none() {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IllegalStateTransition,
                            watch_id,
                            event_index: Some(idx),
                            key: Some(key.to_owned()),
                            rv: Some(rv),
                            message: format!(
                                "MODIFIED for {key:?} at rv={rv} missing payload field `data.v`"
                            ),
                        });
                    }
                    map.insert(
                        key.to_owned(),
                        LiveEntry {
                            value: value.unwrap_or_default().to_owned(),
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
                        if value != Some(prev.value.as_str()) {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::IllegalStateTransition,
                                watch_id,
                                event_index: Some(idx),
                                key: Some(key.to_owned()),
                                rv: Some(rv),
                                message: format!(
                                    "DELETED for {key:?} carried value={value:?}, expected cached value={:?}",
                                    Some(prev.value.as_str())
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

    #[allow(
        clippy::too_many_arguments,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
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
        // Build global prefix-max bookmark RV floor across all streams (P1-5):
        // any mutation invoked strictly after a bookmark receipt at RV B MUST
        // commit at RV > B.
        let mut raw_bm_floors: Vec<(u64, u64)> = Vec::new();
        for s in summaries {
            raw_bm_floors.extend_from_slice(&s.bookmark_floors);
        }
        raw_bm_floors.sort_by_key(|&(t, rv)| (t, rv));
        let mut global_bm_floor: Vec<(u64, u64)> = Vec::new();
        let mut running_bm_max = 0u64;
        for (t, rv) in raw_bm_floors {
            if rv > running_bm_max {
                running_bm_max = rv;
                if let Some(last) = global_bm_floor.last_mut() {
                    if last.0 == t {
                        last.1 = running_bm_max;
                        continue;
                    }
                }
                global_bm_floor.push((t, running_bm_max));
            }
        }

        // Harvest `(key, value) -> rv` confirmed by Reads/Lists AND collect
        // exact verified snapshots by RV (e.g. Exact(sentinel_rv) for P1-4).
        let mut read_confirmed_rvs: HashMap<(String, String), u64> = HashMap::new();
        let mut exact_list_snaps: BTreeMap<u64, &BTreeMap<String, LiveEntry>> = BTreeMap::new();
        if final_rv > 0 {
            exact_list_snaps.insert(final_rv, final_live);
        }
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
                (KvInput::List { .. }, KvOutput::ListOk { list_rv, items }) => {
                    if *list_rv > 0 {
                        exact_list_snaps.entry(*list_rv).or_insert(items);
                    }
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
        let mut committed_deletes: Vec<CommittedDelete> = Vec::new();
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
                    committed_deletes.push(CommittedDelete {
                        key: key.clone(),
                        prev_rv: *prev_rv,
                        prev_value: prev_value.clone(),
                        precondition_rv: *precondition_rv,
                        call_ns: op.call,
                        return_ns: op.return_,
                    });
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

        // Global bookmark RV floor check for committed Create/Update mutations (P1-5).
        if !global_bm_floor.is_empty() {
            let bm_watch_id = summaries
                .iter()
                .find(|s| !s.bookmark_floors.is_empty())
                .map_or(0, |s| s.watch_id);
            for (kind, key, value, rv, call_ns) in &committed_writes {
                let floor = bm_floor_before(&global_bm_floor, *call_ns);
                if floor > 0 && *rv <= floor {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::EventAtOrBeforeBookmark,
                        watch_id: bm_watch_id,
                        event_index: None,
                        key: Some(key.clone()),
                        rv: Some(*rv),
                        message: format!(
                            "committed {kind} ({key:?}={value:?}) invoked at {call_ns}ns got rv={rv} <= prior bookmark floor rv={floor}"
                        ),
                    });
                }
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
                        ev.kind == *kind
                            && ev.key == *key
                            && ev.value.as_deref() == Some(value.as_str())
                            && ev.rv == *rv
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

            // 3. Every successful in-window Delete (including Status-only deletes of
            //    initially absent keys!) MUST have a distinct matching DELETED event
            //    (and matching preceding ADDED event when absent at baseline) (P1-2).
            if s.completed_cleanly && coverage_hi >= fence_or_final {
                let fence_call_ns = s.required_fence_rv.and_then(|frv| {
                    committed_writes
                        .iter()
                        .find(|(_, _, _, rv, _)| *rv == frv)
                        .map(|(_, _, _, _, call)| *call)
                });
                let mut in_window_deletes: Vec<&CommittedDelete> = Vec::new();
                for d in &committed_deletes {
                    let after_start = s.effective_start_rv <= initial_rv
                        || d.prev_rv.is_some_and(|pr| pr >= s.effective_start_rv)
                        || d.precondition_rv
                            .is_some_and(|pr| pr >= s.effective_start_rv)
                        || s.watchlist_end_recv_ns
                            .is_some_and(|t| t > 0 && d.call_ns > t);
                    let before_end = coverage_hi >= final_rv
                        || fence_call_ns.is_some_and(|fc| d.return_ns > 0 && d.return_ns < fc);
                    if after_start && before_end {
                        in_window_deletes.push(d);
                    }
                }

                if !in_window_deletes.is_empty() {
                    let mut del_adj: Vec<(usize, Vec<usize>)> =
                        Vec::with_capacity(in_window_deletes.len());
                    for (d_idx, d) in in_window_deletes.iter().enumerate() {
                        let min_del_rv = d
                            .prev_rv
                            .or(d.precondition_rv)
                            .map_or(s.effective_start_rv, |pr| pr.max(s.effective_start_rv));
                        let mut matches = Vec::new();
                        for (ev_pos, ev) in s.live_events.iter().enumerate() {
                            if ev.kind != WatchEventKind::Deleted || ev.key != d.key {
                                continue;
                            }
                            if ev.rv <= min_del_rv || ev.rv > coverage_hi {
                                continue;
                            }
                            if let Some(pr) = d.prev_rv {
                                if ev.prev_entry.as_ref().is_some_and(|pe| pe.rv != pr) {
                                    continue;
                                }
                            }
                            if let Some(pre) = d.precondition_rv {
                                if ev.prev_entry.as_ref().is_some_and(|pe| pe.rv != pre) {
                                    continue;
                                }
                            }
                            if let Some(pv) = d.prev_value.as_deref() {
                                if ev.value.as_deref() != Some(pv) {
                                    continue;
                                }
                            }
                            if self.config.check_realtime_causality
                                && ev.recv_ns > 0
                                && d.call_ns > ev.recv_ns
                            {
                                continue;
                            }
                            // When `s.live` was not seeded, still verify a preceding ADDED
                            // exists for any key absent from `initial_live`.
                            if s.live.is_none()
                                && s.effective_start_rv <= initial_rv
                                && !initial_live.contains_key(&d.key)
                            {
                                let last_prior = s.live_events[..ev_pos]
                                    .iter()
                                    .rev()
                                    .find(|pe| pe.key == d.key)
                                    .map(|pe| pe.kind);
                                if !matches!(
                                    last_prior,
                                    Some(WatchEventKind::Added | WatchEventKind::Modified)
                                ) {
                                    continue;
                                }
                            }
                            matches.push(ev_pos);
                        }
                        del_adj.push((d_idx, matches));
                    }

                    let mut matched_by_ev: Vec<Option<usize>> = vec![None; s.live_events.len()];
                    for (adj_idx, &(d_idx, _)) in del_adj.iter().enumerate() {
                        let mut seen = vec![false; s.live_events.len()];
                        if !augment_match(adj_idx, &del_adj, &mut matched_by_ev, &mut seen) {
                            let d = in_window_deletes[d_idx];
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::MissedEvent,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: Some(d.key.clone()),
                                rv: d.prev_rv.or(d.precondition_rv),
                                message: format!(
                                    "committed DELETE for {:?} (prev_rv={:?}, call={}ns) missing distinct DELETED event on watch#{}",
                                    d.key, d.prev_rv, d.call_ns, s.watch_id
                                ),
                            });
                        }
                    }
                }
            }

            // 4. Strict 1-to-1 live event matching (ADDED, MODIFIED, AND DELETED)
            //    to originating CRUD mutations with causality + global bookmark RV floor check.
            self.validate_stream_live_event_matching(s, &mutations, &global_bm_floor, violations);

            // 5. Final-state convergence at the scoped fence RV (`Exact(sentinel_rv)`)
            //    and/or `final_rv` without false failures when a late-committing write
            //    commits strictly after `sentinel_rv` (P1-4).
            if self.config.check_final_convergence
                && s.completed_cleanly
                && fence_or_final > 0
                && s.max_rv >= fence_or_final
            {
                let mut checked_exact = false;
                if let Some(fence_rv) = s.required_fence_rv {
                    if let Some(expected_at_fence) = exact_list_snaps.get(&fence_rv) {
                        checked_exact = true;
                        if let Some(reconstructed) = s.state_at_rv(fence_rv) {
                            if reconstructed != **expected_at_fence {
                                violations.push(WatchViolation {
                                    kind: WatchViolationKind::FinalStateMismatch,
                                    watch_id: s.watch_id,
                                    event_index: None,
                                    key: None,
                                    rv: Some(fence_rv),
                                    message: format!(
                                        "watch#{} reconstructed state at sentinel rv={fence_rv} ({reconstructed:?}) != Exact({fence_rv}) snapshot ({expected_at_fence:?})",
                                        s.watch_id
                                    ),
                                });
                            }
                        }
                    }
                }
                if final_rv > 0 && s.max_rv >= final_rv {
                    checked_exact = true;
                    if let Some(reconstructed) = s.state_at_rv(final_rv) {
                        if reconstructed != *final_live {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::FinalStateMismatch,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: None,
                                rv: Some(final_rv),
                                message: format!(
                                    "watch#{} reconstructed state at final rv={final_rv} ({reconstructed:?}) != final quorum List ({final_live:?})",
                                    s.watch_id
                                ),
                            });
                        }
                    }
                }
                if !checked_exact {
                    // Watch stopped at `s.max_rv` (`>= sentinel_rv`, `< final_rv`) and no
                    // `Exact(sentinel_rv)` snapshot was included in `ops`: verify exact
                    // agreement for every key untouched after `s.max_rv`.
                    if let Some(reconstructed) = s.state_at_rv(s.max_rv) {
                        let mut mismatch = false;
                        for (k, fin_entry) in final_live {
                            if fin_entry.rv <= s.max_rv && reconstructed.get(k) != Some(fin_entry) {
                                mismatch = true;
                                break;
                            }
                        }
                        if !mismatch {
                            for k in reconstructed.keys() {
                                if !final_live.contains_key(k) {
                                    // Only an ambiguous (`Unknown`) Delete can still
                                    // commit after the fence; a definite Delete had
                                    // returned by then, so its DELETED is in the prefix.
                                    let has_possible_late_delete = mutations.iter().any(|m| {
                                        m.kind == WatchEventKind::Deleted
                                            && m.key == *k
                                            && !m.definite
                                    });
                                    if !has_possible_late_delete {
                                        mismatch = true;
                                        break;
                                    }
                                }
                            }
                        }
                        if mismatch {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::FinalStateMismatch,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: None,
                                rv: Some(fence_or_final),
                                message: format!(
                                    "watch#{} reconstructed state at rv={} ({reconstructed:?}) incompatible with final quorum List at rv={final_rv} ({final_live:?})",
                                    s.watch_id, s.max_rv
                                ),
                            });
                        }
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
        global_bm_floor: &[(u64, u64)],
        violations: &mut Vec<WatchViolation>,
    ) {
        let mut adj: Vec<(usize, Vec<usize>)> = Vec::with_capacity(s.live_events.len());
        for (ev_pos, ev) in s.live_events.iter().enumerate() {
            let mut structural_hits = Vec::new();
            let mut causal_hits = Vec::new();
            let mut bm_valid_hits = Vec::new();
            for (m_idx, m) in mutations.iter().enumerate() {
                if m.matches_event_structure(ev) {
                    structural_hits.push(m_idx);
                    if m.matches_causality(ev, self.config.check_realtime_causality) {
                        causal_hits.push(m_idx);
                        let bm_floor = bm_floor_before(global_bm_floor, m.call_ns);
                        if bm_floor == 0 || ev.rv > bm_floor {
                            bm_valid_hits.push(m_idx);
                        }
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
            } else if bm_valid_hits.is_empty() {
                let floor = causal_hits
                    .iter()
                    .map(|&m_idx| bm_floor_before(global_bm_floor, mutations[m_idx].call_ns))
                    .min()
                    .unwrap_or(0);
                violations.push(WatchViolation {
                    kind: WatchViolationKind::EventAtOrBeforeBookmark,
                    watch_id: s.watch_id,
                    event_index: Some(ev.raw_index),
                    key: Some(ev.key.clone()),
                    rv: Some(ev.rv),
                    message: format!(
                        "watch#{} observed {} ({:?}={:?}) at rv={} <= global bookmark floor rv={floor} for all matching mutations",
                        s.watch_id, ev.kind, ev.key, ev.value, ev.rv
                    ),
                });
            } else {
                adj.push((ev_pos, bm_valid_hits));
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
                let seq_a: Vec<(WatchEventKind, &str, Option<&str>, u64)> = a
                    .live_events
                    .iter()
                    .filter(|ev| ev.rv > lo && ev.rv <= hi)
                    .map(|ev| (ev.kind, ev.key.as_str(), ev.value.as_deref(), ev.rv))
                    .collect();
                let seq_b: Vec<(WatchEventKind, &str, Option<&str>, u64)> = b
                    .live_events
                    .iter()
                    .filter(|ev| ev.rv > lo && ev.rv <= hi)
                    .map(|ev| (ev.kind, ev.key.as_str(), ev.value.as_deref(), ev.rv))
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

fn bm_floor_before(global_bm_floor: &[(u64, u64)], call_ns: u64) -> u64 {
    if global_bm_floor.is_empty() || call_ns == 0 {
        return 0;
    }
    let pos = global_bm_floor.partition_point(|&(t, _)| t < call_ns);
    if pos == 0 {
        0
    } else {
        global_bm_floor[pos - 1].1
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

    // R3 P1-2 reproducer: for an initially absent key, timed-out Create +
    // Create -> AlreadyExists + Delete -> Status Success proves the key existed
    // and was deleted; a sentinel-only watch MUST be rejected by BOTH
    // WatchValidator and WGL!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p1_2_complete_watch_cannot_omit_required_create_delete_pair() {
        use crate::kv_model::KvModel;
        use crate::porcupine::{CheckConfig, check_operations};

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "a".to_owned(),
                },
                call: 1,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 2,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "b".to_owned(),
                },
                call: 3,
                output: KvOutput::AlreadyExists,
                return_: 4,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 5,
                output: KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                return_: 6,
            },
            Operation {
                id: 3,
                client_id: 3,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 7,
                output: KvOutput::Created { rv: 4 },
                return_: 8,
            },
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 4,
            },
        );
        let sentinel_only_watch = WatchStreamRecord {
            watch_id: 0,
            label: "sentinel-only".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 4,
                initial_events_end: false,
                recv_ns: 8,
            }],
            completed_cleanly: true,
            required_fence_rv: Some(4),
        };

        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&sentinel_only_watch),
                &ops,
                1,
                &BTreeMap::new(),
                4,
                &final_live,
            )
            .expect_err(
                "WatchValidator MUST reject sentinel-only watch omitting required create/delete pair",
            );
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::MissedEvent),
            "expected MissedEvent, got {errs:?}"
        );

        let model = KvModel::with_initial(1, BTreeMap::new())
            .with_history_hints(&ops, std::slice::from_ref(&sentinel_only_watch));
        let wgl_res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            wgl_res.is_illegal(),
            "WGL MUST reject committed create/delete pair omitted from covered watch, got {wgl_res:?}"
        );

        // Control: the same operations with a watch that DOES carry the
        // ADDED/DELETED pair are accepted by both checkers.
        let mut full_watch = sentinel_only_watch;
        full_watch.events = vec![
            RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("x".to_owned()),
                value: Some("a".to_owned()),
                rv: 2,
                initial_events_end: false,
                recv_ns: 2,
            },
            RecordedWatchEvent {
                kind: WatchEventKind::Deleted,
                key: Some("x".to_owned()),
                value: Some("a".to_owned()),
                rv: 3,
                initial_events_end: false,
                recv_ns: 6,
            },
            RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 4,
                initial_events_end: false,
                recv_ns: 8,
            },
        ];
        let ok = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&full_watch),
            &ops,
            1,
            &BTreeMap::new(),
            4,
            &final_live,
        );
        assert!(ok.is_ok(), "complete watch must pass: {ok:?}");
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[full_watch]);
        let wgl_ok = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            wgl_ok.is_linearizable(),
            "complete watch must pass WGL: {wgl_ok:?}"
        );
    }

    // R3 P1-4 reproducer: sentinel@2, late-committing Create@3, watch drained
    // through RV 2, final quorum List @ RV 3 -> BOTH WatchValidator and WGL PASS!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p1_4_late_committing_create_after_sentinel_passes_watch_and_wgl() {
        use crate::kv_model::{KvModel, ListRvMode};
        use crate::porcupine::{CheckConfig, check_operations};

        let mut snap_at_2 = BTreeMap::new();
        snap_at_2.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 2,
            },
        );
        let mut final_live = snap_at_2.clone();
        final_live.insert(
            "x".to_owned(),
            LiveEntry {
                value: "a".to_owned(),
                rv: 3,
            },
        );

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "a".to_owned(),
                },
                call: 1,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 2,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 3,
                output: KvOutput::Created { rv: 2 },
                return_: 4,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 5,
                output: KvOutput::ListOk {
                    list_rv: 3,
                    items: final_live.clone(),
                },
                return_: 6,
            },
            Operation {
                id: 3,
                client_id: 1,
                input: KvInput::List {
                    mode: ListRvMode::Exact(2),
                },
                call: 7,
                output: KvOutput::ListOk {
                    list_rv: 2,
                    items: snap_at_2,
                },
                return_: 8,
            },
        ];

        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "drained-at-sentinel".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 2,
                initial_events_end: false,
                recv_ns: 4,
            }],
            completed_cleanly: true,
            required_fence_rv: Some(2),
        };

        let watch_res = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&watch),
            &ops,
            1,
            &BTreeMap::new(),
            3,
            &final_live,
        );
        assert!(
            watch_res.is_ok(),
            "WatchValidator MUST PASS when watch drained through sentinel@2 and Create committed late at RV 3: {watch_res:?}"
        );

        let model = KvModel::with_initial(1, BTreeMap::new())
            .with_history_hints(&ops, std::slice::from_ref(&watch));
        let wgl_res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            wgl_res.is_linearizable(),
            "WGL MUST PASS when timed-out Create commits at RV 3 after sentinel@2: {wgl_res:?}"
        );

        // Control: a watch prefix that DISAGREES with the Exact(sentinel_rv)
        // snapshot is still a FinalStateMismatch at the sentinel RV. Here the
        // Exact(2) snapshot also holds `x`, which the drained watch never saw.
        let mut bad_ops = ops.clone();
        bad_ops[3].output = KvOutput::ListOk {
            list_rv: 2,
            items: final_live.clone(),
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&watch),
                &bad_ops,
                1,
                &BTreeMap::new(),
                3,
                &final_live,
            )
            .expect_err("watch prefix != Exact(sentinel_rv) snapshot MUST be rejected");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch && e.rv == Some(2)),
            "expected FinalStateMismatch at sentinel rv=2, got {errs:?}"
        );
    }

    // R3 P1-4 (no Exact(sentinel_rv) snapshot available, e.g. it was compacted):
    // a key the drained watch still holds may be missing from the later final
    // List only if an AMBIGUOUS Delete could still have committed after the
    // sentinel. A definite Delete that returned before the sentinel cannot
    // explain it.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p1_4_without_exact_snapshot_only_an_ambiguous_delete_excuses_a_vanished_key() {
        let history = |with_ambiguous_delete: bool| {
            let mut ops = vec![
                Operation {
                    id: 0,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "k".to_owned(),
                        value: "v1".to_owned(),
                    },
                    call: 10,
                    output: KvOutput::Created { rv: 2 },
                    return_: 11,
                },
                Operation {
                    id: 1,
                    client_id: 0,
                    input: KvInput::Delete {
                        key: "k".to_owned(),
                        precondition_rv: None,
                    },
                    call: 12,
                    output: KvOutput::Deleted {
                        prev_rv: Some(2),
                        prev_value: Some("v1".to_owned()),
                    },
                    return_: 13,
                },
                Operation {
                    id: 2,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "k".to_owned(),
                        value: "v2".to_owned(),
                    },
                    call: 14,
                    output: KvOutput::Created { rv: 4 },
                    return_: 15,
                },
                Operation {
                    id: 3,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "drain".to_owned(),
                        value: "d".to_owned(),
                    },
                    call: 18,
                    output: KvOutput::Created { rv: 5 },
                    return_: 19,
                },
            ];
            if with_ambiguous_delete {
                ops.push(Operation {
                    id: 4,
                    client_id: 1,
                    input: KvInput::Delete {
                        key: "k".to_owned(),
                        precondition_rv: None,
                    },
                    call: 16,
                    output: KvOutput::Unknown {
                        detail: "timeout".to_owned(),
                    },
                    return_: 17,
                });
            }
            ops
        };
        let data_event = |kind, key: &str, value: &str, rv, recv_ns| RecordedWatchEvent {
            kind,
            key: Some(key.to_owned()),
            value: Some(value.to_owned()),
            rv,
            initial_events_end: false,
            recv_ns,
        };
        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "drained-at-sentinel".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                data_event(WatchEventKind::Added, "k", "v1", 2, 11),
                data_event(WatchEventKind::Deleted, "k", "v1", 3, 13),
                data_event(WatchEventKind::Added, "k", "v2", 4, 15),
                data_event(WatchEventKind::Added, "drain", "d", 5, 19),
            ],
            completed_cleanly: true,
            required_fence_rv: Some(5),
        };
        // Final quorum List at RV 6 no longer holds `k`.
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );

        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&watch),
                &history(false),
                1,
                &BTreeMap::new(),
                6,
                &final_live,
            )
            .expect_err("a vanished key with no ambiguous Delete MUST be rejected");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        let ok = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&watch),
            &history(true),
            1,
            &BTreeMap::new(),
            6,
            &final_live,
        );
        assert!(
            ok.is_ok(),
            "a timed-out Delete may commit after the sentinel: {ok:?}"
        );
    }

    // R3 P1-5 reproducer: pre-worker WatchList announces initial bookmark RV 3
    // BEFORE workers start; subsequent Create@2 and Delete@3 appear only on the
    // standard watch -> BOTH WatchValidator and WGL MUST REJECT!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p1_5_pre_worker_watchlist_bookmark_sets_global_rv_floor() {
        use crate::kv_model::KvModel;
        use crate::porcupine::{CheckConfig, check_operations};

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "v".to_owned(),
                },
                call: 20,
                output: KvOutput::Created { rv: 2 },
                return_: 26,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 30,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v".to_owned()),
                },
                return_: 36,
            },
        ];

        let std_watch = WatchStreamRecord {
            watch_id: 0,
            label: "std-watch".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("x".to_owned()),
                    value: Some("v".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 25,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: Some("v".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
        };
        let watchlist = WatchStreamRecord {
            watch_id: 1,
            label: "pre-worker-watchlist".to_owned(),
            start_rv: 1,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "protobuf".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                rv: 3,
                initial_events_end: true,
                recv_ns: 10, // Strictly BEFORE Create@20 and Delete@30!
            }],
            completed_cleanly: true,
            required_fence_rv: Some(3),
        };
        let streams = [std_watch, watchlist];

        let watch_res = WatchValidator::default().validate_with_baseline(
            &streams,
            &ops,
            1,
            &BTreeMap::new(),
            3,
            &BTreeMap::new(),
        );
        let errs = watch_res.expect_err(
            "WatchValidator MUST reject mutations at RV <= pre-worker WatchList bookmark RV 3",
        );
        assert!(
            errs.iter().any(|e| {
                e.kind == WatchViolationKind::EventAtOrBeforeBookmark
                    && e.key.as_deref() == Some("x")
                    && e.rv == Some(2)
            }),
            "expected EventAtOrBeforeBookmark for Create(x)@2, got {errs:?}"
        );
        assert!(
            errs.iter().any(|e| {
                e.kind == WatchViolationKind::EventAtOrBeforeBookmark && e.rv == Some(3)
            }),
            "expected EventAtOrBeforeBookmark for DELETED(x)@3, got {errs:?}"
        );

        // Control: the same history is accepted once the bookmark is received
        // AFTER both mutations were invoked (no floor applies to them).
        let mut late_bookmark = streams.clone();
        late_bookmark[1].events[0].recv_ns = 40;
        let ok = WatchValidator::default().validate_with_baseline(
            &late_bookmark,
            &ops,
            1,
            &BTreeMap::new(),
            3,
            &BTreeMap::new(),
        );
        assert!(ok.is_ok(), "late bookmark must not set a floor: {ok:?}");
        let model =
            KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &late_bookmark);
        assert!(check_operations(&model, &ops, &CheckConfig::default()).is_linearizable());

        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &streams);
        let wgl_res = check_operations(&model, &ops, &CheckConfig::default());
        assert!(
            wgl_res.is_illegal(),
            "WGL MUST reject mutations at RV <= pre-worker WatchList bookmark RV 3, got {wgl_res:?}"
        );
    }

    // R3 P1-6 reproducer: DELETED(x, Some("")) AND DELETED(x, None) MUST be
    // rejected when cached predecessor was x="a"!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r3_p1_6_deleted_empty_or_missing_payload_rejected_when_predecessor_nonempty() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "a".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 2 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 30,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("a".to_owned()),
                },
                return_: 40,
            },
        ];

        let make_stream = |del_val: Option<String>| WatchStreamRecord {
            watch_id: 0,
            label: format!("del-{del_val:?}"),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("x".to_owned()),
                    value: Some("a".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: del_val,
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
        };

        // A wrong non-empty payload was already rejected before R3; the empty
        // and missing payloads are the two that used to match as wildcards.
        for bad_val in [Some(String::new()), None, Some("b".to_owned())] {
            let stream = make_stream(bad_val.clone());
            let errs = WatchValidator::default()
                .validate_with_baseline(
                    std::slice::from_ref(&stream),
                    &ops,
                    1,
                    &BTreeMap::new(),
                    3,
                    &BTreeMap::new(),
                )
                .expect_err(
                    "empty or missing DELETED payload MUST be rejected when predecessor was \"a\"",
                );
            assert!(
                errs.iter()
                    .any(|e| e.kind == WatchViolationKind::IllegalStateTransition
                        && e.event_index == Some(1)),
                "expected IllegalStateTransition for bad_val={bad_val:?}, got {errs:?}"
            );
            // The joint WGL check must not treat that DELETED as corroborating
            // the Delete of `x="a"` either.
            let model = crate::kv_model::KvModel::with_initial(1, BTreeMap::new())
                .with_history_hints(&ops, std::slice::from_ref(&stream));
            let res = crate::porcupine::check_operations(
                &model,
                &ops,
                &crate::porcupine::CheckConfig::default(),
            );
            assert!(
                res.is_illegal(),
                "WGL must not accept a covered DELETED with payload {bad_val:?}: {res:?}"
            );
        }

        // Control: the exact predecessor payload is accepted by both checkers.
        let good = make_stream(Some("a".to_owned()));
        let ok = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&good),
            &ops,
            1,
            &BTreeMap::new(),
            3,
            &BTreeMap::new(),
        );
        assert!(ok.is_ok(), "exact DELETED payload must pass: {ok:?}");
        let model = crate::kv_model::KvModel::with_initial(1, BTreeMap::new())
            .with_history_hints(&ops, &[good]);
        let res = crate::porcupine::check_operations(
            &model,
            &ops,
            &crate::porcupine::CheckConfig::default(),
        );
        assert!(res.is_linearizable(), "{res:?}");
    }
}
