//! Kubernetes / etcd `WatchValidator`: verifies watch stream ordering,
//! monotonic `resourceVersion`s, no missed/duplicated/out-of-order events,
//! KEP-3157 WatchList & progress `BOOKMARK` invariants, cross-watch agreement,
//! final-state convergence, and linearizability against the HTTP CRUD history.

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
    /// Starting `resourceVersion` passed to the watch request (`0` if unset).
    pub start_rv: u64,
    /// Whether `sendInitialEvents=true` (KEP-3157 WatchList) was requested.
    pub send_initial_events: bool,
    /// Whether `allowWatchBookmarks=true` was requested.
    pub allow_bookmarks: bool,
    /// Wire format negotiated (e.g. `"json"` or `"protobuf"`).
    pub wire_format: String,
    /// Optional exact live map at `start_rv` (when started from a known List RV).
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
    /// or the bookmark RV did not cover the initial snapshot.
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
    /// A watch event carried a `(key, value, rv)` never produced by initial state
    /// or any recorded HTTP CRUD mutation.
    PhantomEvent,
    /// Two overlapping watches disagreed on the sequence of data events in their
    /// shared `(start_rv, end_rv]` revision range.
    CrossWatchDivergence,
    /// Watch event was observed strictly before its corresponding HTTP CRUD write
    /// was invoked (impossible real-time causality).
    CausalityViolation,
    /// Reconstructed watch cache state at `final_rv` did not equal the final quorum List.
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
    /// Require every cleanly-completed watch reaching `final_rv` to match `final_live`.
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

/// Per-stream extracted state used for cross-watch and CRUD correlation.
struct StreamSummary {
    watch_id: usize,
    effective_start_rv: u64,
    max_rv: u64,
    live: Option<BTreeMap<String, LiveEntry>>,
    /// Live-phase (post-WatchList-snapshot) data events `(kind, key, value, rv, recv_ns)`.
    live_events: Vec<(WatchEventKind, String, String, u64, u64)>,
    completed_cleanly: bool,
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

    /// Validates all recorded watch streams against each other and against the
    /// recorded HTTP CRUD operation history.
    pub fn validate(
        &self,
        streams: &[WatchStreamRecord],
        ops: &[Operation<KvInput, KvOutput>],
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
            let (summary, bm, iee) = self.validate_single_stream(stream, &mut violations);
            bookmarks_observed += bm;
            initial_events_end_observed += iee;
            summaries.push(summary);
        }

        let crud_mutations_verified = self.validate_against_crud(
            &summaries,
            ops,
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

    #[allow(clippy::too_many_lines)]
    fn validate_single_stream(
        &self,
        stream: &WatchStreamRecord,
        violations: &mut Vec<WatchViolation>,
    ) -> (StreamSummary, usize, usize) {
        let mut in_initial = stream.send_initial_events;
        let mut saw_initial_end = false;
        let mut max_initial_rv = 0u64;
        let mut initial_keys: BTreeSet<String> = BTreeSet::new();

        let mut live: Option<BTreeMap<String, LiveEntry>> = if stream.send_initial_events {
            Some(BTreeMap::new())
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
                    if ev.rv < max_initial_rv || ev.rv < stream.start_rv {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::InvalidInitialEventsEndBookmark,
                            watch_id: stream.watch_id,
                            event_index: Some(idx),
                            key: None,
                            rv: Some(ev.rv),
                            message: format!(
                                "initial-events-end bookmark rv={} < max(max_initial_rv={max_initial_rv}, start_rv={})",
                                ev.rv, stream.start_rv
                            ),
                        });
                    }
                    in_initial = false;
                    saw_initial_end = true;
                    effective_start_rv = ev.rv;
                    last_rv = ev.rv;
                    last_bookmark_rv = Some(ev.rv);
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
            live_events.push((ev.kind, key, value, ev.rv, ev.recv_ns));
        }

        if stream.send_initial_events && stream.completed_cleanly && !saw_initial_end {
            violations.push(WatchViolation {
                kind: WatchViolationKind::InvalidInitialEventsEndBookmark,
                watch_id: stream.watch_id,
                event_index: None,
                key: None,
                rv: None,
                message: "WatchList stream completed without k8s.io/initial-events-end bookmark"
                    .to_owned(),
            });
        }

        (
            StreamSummary {
                watch_id: stream.watch_id,
                effective_start_rv,
                max_rv: last_rv,
                live,
                live_events,
                completed_cleanly: stream.completed_cleanly,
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

    #[allow(clippy::too_many_lines)]
    fn validate_against_crud(
        &self,
        summaries: &[StreamSummary],
        ops: &[Operation<KvInput, KvOutput>],
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
        violations: &mut Vec<WatchViolation>,
    ) -> usize {
        // Index all committed Create/Update mutations and all admissible values (including Unknown writes).
        let mut committed_writes: Vec<(WatchEventKind, String, String, u64, u64)> = Vec::new();
        let mut committed_deletes: Vec<(String, Option<u64>, Option<String>, u64)> = Vec::new();
        let mut admissible_values: HashMap<(String, String), u64> = HashMap::new();

        for (k, entry) in initial_live {
            admissible_values.insert((k.clone(), entry.value.clone()), 0);
        }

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
                    admissible_values
                        .entry((key.clone(), value.clone()))
                        .and_modify(|t| *t = (*t).min(op.call))
                        .or_insert(op.call);
                }
                (KvInput::Update { key, value, .. }, KvOutput::Updated { rv }) => {
                    committed_writes.push((
                        WatchEventKind::Modified,
                        key.clone(),
                        value.clone(),
                        *rv,
                        op.call,
                    ));
                    admissible_values
                        .entry((key.clone(), value.clone()))
                        .and_modify(|t| *t = (*t).min(op.call))
                        .or_insert(op.call);
                }
                (
                    KvInput::Create { key, value } | KvInput::Update { key, value, .. },
                    KvOutput::Unknown { .. },
                ) => {
                    admissible_values
                        .entry((key.clone(), value.clone()))
                        .and_modify(|t| *t = (*t).min(op.call))
                        .or_insert(op.call);
                }
                (
                    KvInput::Delete { key, .. },
                    KvOutput::Deleted {
                        prev_rv,
                        prev_value,
                    },
                ) => {
                    committed_deletes.push((key.clone(), *prev_rv, prev_value.clone(), op.call));
                }
                _ => {}
            }
        }

        for s in summaries {
            // 1. Every committed Create/Update in (effective_start_rv, coverage_hi] MUST be present.
            let coverage_hi = if s.completed_cleanly && final_rv > 0 {
                s.max_rv.max(final_rv)
            } else {
                s.max_rv
            };
            for (kind, key, value, rv, _call_ns) in &committed_writes {
                if *rv > s.effective_start_rv && *rv <= coverage_hi {
                    let found = s.live_events.iter().any(|(ek, ek_key, ek_val, ek_rv, _)| {
                        ek == kind && ek_key == key && ek_val == value && ek_rv == rv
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

            // 2. Every committed Delete whose predecessor existed before watch end (if cleanly
            //    drained past final_rv) MUST have a matching DELETED event on the stream.
            if s.completed_cleanly && coverage_hi >= final_rv {
                for (key, prev_rv, prev_value, _call_ns) in &committed_deletes {
                    let after_start = prev_rv.is_none_or(|pr| pr >= s.effective_start_rv);
                    if after_start {
                        let min_del_rv =
                            prev_rv.map_or(s.effective_start_rv, |pr| pr.max(s.effective_start_rv));
                        let found = s.live_events.iter().any(|(ek, ek_key, ek_val, ek_rv, _)| {
                            *ek == WatchEventKind::Deleted
                                && ek_key == key
                                && *ek_rv > min_del_rv
                                && prev_value
                                    .as_ref()
                                    .is_none_or(|pv| ek_val.is_empty() || ek_val == pv)
                        });
                        // Only flag if the key was either created after start or present in initial_live.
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

            // 3. No phantom events and real-time causality check (`write.call <= recv_ns`).
            for (idx, (kind, key, value, rv, recv_ns)) in s.live_events.iter().enumerate() {
                if matches!(kind, WatchEventKind::Added | WatchEventKind::Modified) {
                    match admissible_values.get(&(key.clone(), value.clone())) {
                        None => {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::PhantomEvent,
                                watch_id: s.watch_id,
                                event_index: Some(idx),
                                key: Some(key.clone()),
                                rv: Some(*rv),
                                message: format!(
                                    "watch#{} observed {kind} ({key:?}={value:?}) at rv={rv} not present in CRUD history",
                                    s.watch_id
                                ),
                            });
                        }
                        Some(&earliest_call_ns) => {
                            if self.config.check_realtime_causality
                                && *recv_ns > 0
                                && earliest_call_ns > *recv_ns
                            {
                                violations.push(WatchViolation {
                                    kind: WatchViolationKind::CausalityViolation,
                                    watch_id: s.watch_id,
                                    event_index: Some(idx),
                                    key: Some(key.clone()),
                                    rv: Some(*rv),
                                    message: format!(
                                        "watch#{} received {kind} ({key:?}={value:?}, rv={rv}) at {recv_ns}ns before CRUD call at {earliest_call_ns}ns",
                                        s.watch_id
                                    ),
                                });
                            }
                        }
                    }
                }
            }

            // 4. Final-state convergence when drained to `final_rv`.
            if self.config.check_final_convergence
                && s.completed_cleanly
                && s.max_rv >= final_rv
                && final_rv > 0
            {
                if let Some(reconstructed) = &s.live {
                    if reconstructed != final_live {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::FinalStateMismatch,
                            watch_id: s.watch_id,
                            event_index: None,
                            key: None,
                            rv: Some(final_rv),
                            message: format!(
                                "watch#{} reconstructed state at rv>={final_rv} ({reconstructed:?}) != final quorum List ({final_live:?})",
                                s.watch_id
                            ),
                        });
                    }
                }
            }
        }

        committed_writes.len() + committed_deletes.len()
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
                    .filter(|(_, _, _, rv, _)| *rv > lo && *rv <= hi)
                    .map(|(k, key, val, rv, _)| (*k, key.as_str(), val.as_str(), *rv))
                    .collect();
                let seq_b: Vec<(WatchEventKind, &str, &str, u64)> = b
                    .live_events
                    .iter()
                    .filter(|(_, _, _, rv, _)| *rv > lo && *rv <= hi)
                    .map(|(k, key, val, rv, _)| (*k, key.as_str(), val.as_str(), *rv))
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
}
