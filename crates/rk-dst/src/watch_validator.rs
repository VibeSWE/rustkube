//! Kubernetes / etcd `WatchValidator`: verifies watch stream ordering,
//! monotonic `resourceVersion`s, no missed/duplicated/out-of-order events,
//! KEP-3157 WatchList initial snapshot & progress `BOOKMARK` invariants,
//! strict 1-to-1 live event matching against CRUD mutations (including
//! `DELETED` and ambiguous `Unknown` writes), positive sentinel fence
//! coverage, cross-watch agreement, final-state convergence, and real-time
//! causality.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::kv_model::{KvInput, KvOutput, KvWitness, ListRvMode, LiveEntry};
use crate::porcupine::Operation;

/// Kind of event observed on a Kubernetes watch stream.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum WatchEventKind {
    /// `ADDED`
    #[default]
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
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecordedWatchEvent {
    /// Event kind (`ADDED`, `MODIFIED`, `DELETED`, `BOOKMARK`, `ERROR`).
    pub kind: WatchEventKind,
    /// Object name (`None` for `BOOKMARK` and `ERROR`).
    pub key: Option<String>,
    /// Object payload value (`None` for `BOOKMARK` and `ERROR`).
    pub value: Option<String>,
    /// Object `metadata.uid` (`None` for `BOOKMARK`, `ERROR`, or legacy synthetic records).
    #[serde(default)]
    pub uid: Option<String>,
    /// Event `resourceVersion` (`0` for `ERROR`).
    pub rv: u64,
    /// `true` for the KEP-3157 `k8s.io/initial-events-end: "true"` bookmark.
    pub initial_events_end: bool,
    /// Monotonic receipt timestamp in nanoseconds (same clock as HTTP CRUD ops).
    pub recv_ns: u64,
}

/// Why a recorded watch stream stopped.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum WatchTermination {
    /// Stream reached its fence or ended cleanly (default for synthetic records).
    #[default]
    Clean,
    /// Driver stopped waiting (WatchList initial snapshot deadline or drain deadline).
    DriverDeadline,
    /// Server rejected watch or resume with `410 Gone` / `ResourceExpired`
    /// (compacted history, permitted by stock Kubernetes).
    HistoryCompacted,
    /// Server closed the stream or transport failed and it could not be resumed.
    ServerClosed,
    /// Server sent a non-410 in-band `ERROR` watch event.
    ServerError,
    /// Server sent a malformed wire frame or undecodable object payload.
    ProtocolError,
    /// Run was abandoned before the drain sentinel was announced.
    Aborted,
}

/// Protocol or selector violation captured while decoding a watch stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchProtocolIssue {
    /// Violation kind ([`WatchViolationKind::ProtocolViolation`] or [`WatchViolationKind::SelectorMismatch`]).
    pub kind: WatchViolationKind,
    /// Position in [`WatchStreamRecord::events`] where the issue occurred, if any.
    pub event_index: Option<usize>,
    /// Object name involved, if decodable.
    pub key: Option<String>,
    /// Object `resourceVersion` involved, if decodable.
    pub rv: Option<u64>,
    /// Human-readable diagnostic detail.
    pub message: String,
}

/// Complete trace of one Kubernetes watch stream.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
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
    /// Wire format negotiated on the first connection (e.g. `"json"` or `"protobuf"`).
    pub wire_format: String,
    /// Ordered list of wire formats negotiated across ALL connections/resumes
    /// of this watch stream (one entry per segment; R8 P1-14).
    #[serde(default)]
    pub wire_formats: Vec<String>,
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
    /// Termination reason recorded by the driver (used to distinguish
    /// client-cut-short / compacted-history coverage loss from server faults).
    #[serde(default)]
    pub termination: WatchTermination,
    /// Wire codec, object decode, payload, or selector violations captured
    /// while reading this stream (never excused by reconnects or deadlines).
    #[serde(default)]
    pub protocol_issues: Vec<WatchProtocolIssue>,
    /// Optional `key -> metadata.uid` map matching `initial_state` so the
    /// validator can enforce UID continuity from the very first event.
    #[serde(default)]
    pub initial_uids: BTreeMap<String, String>,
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
    /// Watch wire framing, object decode, or object payload violated protocol.
    ProtocolViolation,
    /// Watch delivered an object outside its requested label selector or namespace.
    SelectorMismatch,
    /// Standalone late-commit convergence search exhausted its node budget
    /// without finding a witness or proving contradiction (inconclusive, never
    /// a server violation and never a pass).
    SearchBudgetExhausted,
}

impl WatchViolationKind {
    /// Returns `true` for diagnostic kinds that represent checker
    /// inconclusiveness rather than a proved server violation.
    #[must_use]
    pub const fn is_always_inconclusive(self) -> bool {
        matches!(self, Self::SearchBudgetExhausted)
    }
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
    /// Node budget for the standalone fallback late-commit convergence search.
    pub late_chain_node_budget: usize,
}

impl Default for WatchValidatorConfig {
    fn default() -> Self {
        Self {
            strict_monotonic_data_rv: true,
            check_final_convergence: true,
            check_realtime_causality: true,
            require_clean_completion: true,
            late_chain_node_budget: LATE_CHAIN_NODE_BUDGET,
        }
    }
}

/// Optional shared context passed by the driver so [`WatchValidator`] validates
/// against the accepted [`KvWitness`] (upstream structure) and compares
/// delivered object UIDs against the recorded HTTP mutation responses.
#[derive(Clone, Copy, Debug, Default)]
pub struct WatchValidationContext<'a> {
    /// Accepted KV linearization witness from Porcupine, when available.
    pub witness: Option<&'a KvWitness>,
    /// `op.id -> metadata.uid` captured from HTTP Create/Update/Delete responses.
    pub op_uids: Option<&'a BTreeMap<usize, String>>,
    /// `key -> metadata.uid` captured from the final quorum List.
    pub final_uids: Option<&'a BTreeMap<String, String>>,
    /// Optional absolute wall-clock deadline covering watch validation (R7 P1-14).
    /// Expiry produces `WatchViolationKind::SearchBudgetExhausted` (inconclusive)
    /// while preserving any violations already proved.
    pub deadline: Option<Instant>,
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
    uid: Option<String>,
    rv: u64,
    recv_ns: u64,
    prev_entry: Option<LiveEntry>,
}

/// Per-stream extracted state used for cross-watch and CRUD correlation.
struct StreamSummary {
    watch_id: usize,
    send_initial_events: bool,
    saw_initial_end: bool,
    start_rv: u64,
    effective_start_rv: u64,
    max_rv: u64,
    /// Largest RV certified by the WatchList `initial-events-end` bookmark
    /// or anything delivered after it (every delivery for a plain watch);
    /// only this may prove sentinel fence coverage (R9 P1-3).
    fence_certified_rv: u64,
    /// Earliest positive `recv_ns` of an event or bookmark on this stream
    /// carrying `rv >= max_rv`, when available (R8 P1-2).
    max_rv_recv_ns: Option<u64>,
    base_live: Option<BTreeMap<String, LiveEntry>>,
    base_uids: BTreeMap<String, String>,
    live: Option<BTreeMap<String, LiveEntry>>,
    expected_baseline: Option<BTreeMap<String, LiveEntry>>,
    expected_baseline_uids: BTreeMap<String, String>,
    watchlist_initial_map: Option<BTreeMap<String, LiveEntry>>,
    watchlist_initial_uids: BTreeMap<String, String>,
    /// Every WatchList initial ADDED entry delivered so far `(raw_index, key, entry, uid, recv_ns)`,
    /// populated immediately as events arrive even if the stream stops before
    /// `k8s.io/initial-events-end` (R7 P0-8).
    watchlist_delivered_initial: Vec<(usize, String, LiveEntry, Option<String>, u64)>,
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

    /// Reconstructs the live `key -> uid` map at `target_rv` from `base_uids`
    /// and live events with `ev.rv <= target_rv`.
    fn uids_at_rv(&self, target_rv: u64) -> BTreeMap<String, String> {
        let mut map = self.base_uids.clone();
        for ev in &self.live_events {
            if ev.rv > target_rv {
                break;
            }
            match ev.kind {
                WatchEventKind::Added | WatchEventKind::Modified => {
                    if let Some(uid) = &ev.uid {
                        map.insert(ev.key.clone(), uid.clone());
                    } else {
                        map.remove(&ev.key);
                    }
                }
                WatchEventKind::Deleted => {
                    map.remove(&ev.key);
                }
                WatchEventKind::Bookmark | WatchEventKind::Error => {}
            }
        }
        map
    }
}

/// Candidate originating CRUD mutation from the recorded operation history.
#[derive(Clone, Debug)]
struct CrudMutation {
    kind: WatchEventKind,
    key: String,
    value: Option<String>,
    /// Permitted commit RVs for this mutation (`None`: unconstrained RV, e.g.
    /// Deletes or unread `Unknown` writes; `Some(set)`: must be in `set`).
    /// Shared across every ambiguous writer of one `(key, value)` (R9 P1-4).
    allowed_rvs: Option<Arc<BTreeSet<u64>>>,
    expected_prev_rv: Option<u64>,
    /// Recorded object `metadata.uid` from the HTTP response, when known.
    uid: Option<String>,
    call_ns: u64,
    return_ns: u64,
    definite: bool,
}

impl CrudMutation {
    /// Returns the single exact RV if `allowed_rvs` is a singleton.
    fn singleton_rv(&self) -> Option<u64> {
        self.allowed_rvs
            .as_ref()
            .filter(|s| s.len() == 1)
            .and_then(|s| s.iter().next().copied())
    }

    /// Checks structural compatibility (kind, key, value, UID, RV, predecessor)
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
        if let (Some(m_uid), Some(ev_uid)) = (self.uid.as_deref(), ev.uid.as_deref()) {
            if m_uid != ev_uid {
                return false;
            }
        }
        if let Some(rvs) = &self.allowed_rvs {
            if !rvs.contains(&ev.rv) {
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
    op_id: usize,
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

/// Result of matching a stream's live events to distinct mutations: the
/// adjacency list (`(event position, candidate mutations)`) and the matching
/// (`mutation -> adjacency index`).
type EventMatching = (Vec<(usize, Vec<usize>)>, Vec<Option<usize>>);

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
        self.validate_with_context(
            streams,
            ops,
            initial_rv,
            initial_live,
            final_rv,
            final_live,
            WatchValidationContext::default(),
        )
    }

    /// Validates all recorded watch streams with an explicit baseline floor and
    /// optional shared [`KvWitness`] / HTTP response UID context.
    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    pub fn validate_with_context(
        &self,
        streams: &[WatchStreamRecord],
        ops: &[Operation<KvInput, KvOutput>],
        initial_rv: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
        ctx: WatchValidationContext<'_>,
    ) -> Result<WatchReport, Vec<WatchViolation>> {
        let mut violations = Vec::new();
        let mut summaries = Vec::with_capacity(streams.len());
        let mut total_events = 0usize;
        let mut bookmarks_observed = 0usize;
        let mut initial_events_end_observed = 0usize;

        // Always preserve every wire/selector protocol violation AND every
        // recorded terminal stream error (`ServerError`, `ServerClosed`,
        // `ProtocolError`) already captured while reading streams, even if the
        // checker deadline has already expired (R7 P1-14, R8 P1-6).
        let mut terminal_incomplete_reported: BTreeSet<usize> = BTreeSet::new();
        for stream in streams {
            let mut saw_incomplete_issue = false;
            for issue in &stream.protocol_issues {
                if issue.kind == WatchViolationKind::IncompleteCoverage {
                    saw_incomplete_issue = true;
                }
                violations.push(WatchViolation {
                    kind: issue.kind,
                    watch_id: stream.watch_id,
                    event_index: issue.event_index,
                    key: issue.key.clone(),
                    rv: issue.rv,
                    message: issue.message.clone(),
                });
            }
            if saw_incomplete_issue {
                terminal_incomplete_reported.insert(stream.watch_id);
            }
            match stream.termination {
                WatchTermination::ServerError | WatchTermination::ServerClosed => {
                    if !saw_incomplete_issue {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IncompleteCoverage,
                            watch_id: stream.watch_id,
                            event_index: None,
                            key: None,
                            rv: stream.required_fence_rv,
                            message: format!(
                                "watch#{} terminated with {:?} (required_fence_rv={:?})",
                                stream.watch_id, stream.termination, stream.required_fence_rv
                            ),
                        });
                        terminal_incomplete_reported.insert(stream.watch_id);
                    }
                }
                WatchTermination::ProtocolError => {
                    if stream.protocol_issues.is_empty() {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::ProtocolViolation,
                            watch_id: stream.watch_id,
                            event_index: None,
                            key: None,
                            rv: stream.required_fence_rv,
                            message: format!(
                                "watch#{} terminated with ProtocolError",
                                stream.watch_id
                            ),
                        });
                    }
                }
                WatchTermination::Clean
                | WatchTermination::DriverDeadline
                | WatchTermination::HistoryCompacted
                | WatchTermination::Aborted => {}
            }
        }

        let mut timed_out = false;
        for stream in streams {
            if ctx.deadline.is_some_and(|d| Instant::now() >= d) {
                timed_out = true;
                violations.push(WatchViolation {
                    kind: WatchViolationKind::SearchBudgetExhausted,
                    watch_id: stream.watch_id,
                    event_index: None,
                    key: None,
                    rv: None,
                    message: "watch validation exceeded checker timeout".to_owned(),
                });
                break;
            }
            total_events += stream.events.len();
            let Some((summary, bm, iee)) =
                self.validate_single_stream(stream, initial_rv, ctx.deadline, &mut violations)
            else {
                timed_out = true;
                violations.push(WatchViolation {
                    kind: WatchViolationKind::SearchBudgetExhausted,
                    watch_id: stream.watch_id,
                    event_index: None,
                    key: None,
                    rv: None,
                    message: "watch validation exceeded checker timeout".to_owned(),
                });
                break;
            };
            bookmarks_observed += bm;
            initial_events_end_observed += iee;
            summaries.push(summary);
        }

        if !timed_out && deadline_expired(ctx.deadline) {
            timed_out = true;
            push_search_timeout(
                &mut violations,
                summaries.first().map_or(0, |s| s.watch_id),
                None,
            );
        }

        let crud_mutations_verified = if timed_out {
            0
        } else {
            self.validate_against_crud(
                &summaries,
                ops,
                initial_rv,
                initial_live,
                final_rv,
                final_live,
                ctx,
                &terminal_incomplete_reported,
                &mut violations,
            )
        };

        if !timed_out {
            if ctx.deadline.is_some_and(|d| Instant::now() >= d) {
                if !violations
                    .iter()
                    .any(|v| v.kind == WatchViolationKind::SearchBudgetExhausted)
                {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::SearchBudgetExhausted,
                        watch_id: summaries.first().map_or(0, |s| s.watch_id),
                        event_index: None,
                        key: None,
                        rv: None,
                        message: "watch validation exceeded checker timeout".to_owned(),
                    });
                }
            } else {
                let completed_cross =
                    Self::validate_cross_watch(&summaries, ctx.deadline, &mut violations);
                if (!completed_cross || ctx.deadline.is_some_and(|d| Instant::now() >= d))
                    && !violations
                        .iter()
                        .any(|v| v.kind == WatchViolationKind::SearchBudgetExhausted)
                {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::SearchBudgetExhausted,
                        watch_id: summaries.first().map_or(0, |s| s.watch_id),
                        event_index: None,
                        key: None,
                        rv: None,
                        message: "watch validation exceeded checker timeout".to_owned(),
                    });
                }
            }
        }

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
        deadline: Option<Instant>,
        violations: &mut Vec<WatchViolation>,
    ) -> Option<(StreamSummary, usize, usize)> {
        let mut in_initial = stream.send_initial_events;
        let mut saw_initial_end = false;
        let mut max_initial_rv = 0u64;
        let mut initial_keys: BTreeSet<String> = BTreeSet::new();
        let mut watchlist_initial_map: Option<BTreeMap<String, LiveEntry>> = None;
        let mut watchlist_initial_uids: BTreeMap<String, String> = BTreeMap::new();
        let mut watchlist_delivered_initial: Vec<(usize, String, LiveEntry, Option<String>, u64)> =
            Vec::new();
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
        // Progress bookmarks delivered before WatchList's `initial-events-end`
        // never certify fence coverage on their own (R9 P1-3).
        let mut fence_certified_rv = last_rv;
        let mut max_rv_recv_ns: Option<u64> = None;
        let mut last_bookmark_rv: Option<u64> = None;
        let mut per_key_last_rv: HashMap<String, u64> = HashMap::new();
        let mut per_key_uid: HashMap<String, String> = HashMap::new();
        if !stream.send_initial_events {
            if let Some(init) = &stream.initial_state {
                for (k, e) in init {
                    per_key_last_rv.insert(k.clone(), e.rv);
                }
            }
            for (k, uid) in &stream.initial_uids {
                per_key_uid.insert(k.clone(), uid.clone());
            }
        }
        let mut per_key_last_kind: HashMap<String, WatchEventKind> = HashMap::new();
        // Without a seeded initial state the stream is still its own witness:
        // the value and RV it last reported for a key are what a later
        // MODIFIED/DELETED of that key must build on.
        let mut observed: BTreeMap<String, LiveEntry> = BTreeMap::new();
        let mut seen_key_rv: BTreeSet<(String, u64)> = BTreeSet::new();
        let mut live_events = Vec::new();
        let mut bookmark_floors = Vec::new();
        let mut bookmarks = 0usize;
        let mut initial_ends = 0usize;

        for (idx, ev) in stream.events.iter().enumerate() {
            if (idx & 63) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                return None;
            }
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
                    // R9 P1-3: the end bookmark may not regress below ANY RV the
                    // stream already delivered (a prior progress bookmark or
                    // event), or it would certify coverage it never reached.
                    let delivered_rv = last_rv.max(last_bookmark_rv.unwrap_or(0));
                    if ev.rv < delivered_rv {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::RegressingBookmark,
                            watch_id: stream.watch_id,
                            event_index: Some(idx),
                            key: None,
                            rv: Some(ev.rv),
                            message: format!(
                                "initial-events-end bookmark rv={} regressed below previously delivered rv={delivered_rv}",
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
                    fence_certified_rv = fence_certified_rv.max(ev.rv);
                    if ev.rv > last_rv {
                        last_rv = ev.rv;
                        max_rv_recv_ns = (ev.recv_ns > 0).then_some(ev.recv_ns);
                    } else if ev.rv == last_rv && ev.recv_ns > 0 {
                        max_rv_recv_ns =
                            Some(max_rv_recv_ns.map_or(ev.recv_ns, |t| t.min(ev.recv_ns)));
                    }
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
                    if ev.rv > last_rv {
                        last_rv = ev.rv;
                        max_rv_recv_ns = (ev.recv_ns > 0).then_some(ev.recv_ns);
                    } else if ev.rv == last_rv && ev.recv_ns > 0 {
                        max_rv_recv_ns =
                            Some(max_rv_recv_ns.map_or(ev.recv_ns, |t| t.min(ev.recv_ns)));
                    }
                    last_bookmark_rv = Some(last_bookmark_rv.map_or(ev.rv, |b| b.max(ev.rv)));
                    if !in_initial {
                        fence_certified_rv = fence_certified_rv.max(ev.rv);
                    }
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
                let init_entry = LiveEntry {
                    value: value.clone().unwrap_or_default(),
                    rv: ev.rv,
                };
                if let Some(map) = live.as_mut() {
                    map.insert(key.clone(), init_entry.clone());
                }
                if ev.kind == WatchEventKind::Added && value.is_some() {
                    watchlist_delivered_initial.push((
                        idx,
                        key.clone(),
                        init_entry,
                        ev.uid.clone(),
                        ev.recv_ns,
                    ));
                }
                if let Some(uid) = &ev.uid {
                    if uid.is_empty() {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::ProtocolViolation,
                            watch_id: stream.watch_id,
                            event_index: Some(idx),
                            key: Some(key.clone()),
                            rv: Some(ev.rv),
                            message: format!(
                                "WatchList initial ADDED for {key:?} at rv={} carried empty UID",
                                ev.rv
                            ),
                        });
                    } else {
                        watchlist_initial_uids.insert(key.clone(), uid.clone());
                        per_key_uid.insert(key.clone(), uid.clone());
                    }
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
            let prev_entry = live
                .as_ref()
                .map_or_else(|| observed.get(&key), |m| m.get(&key))
                .cloned();

            // State-machine transition check.
            Self::check_transition(
                stream.watch_id,
                idx,
                ev.kind,
                &key,
                value.as_deref(),
                ev.rv,
                live.as_mut(),
                &mut observed,
                &per_key_last_kind,
                violations,
            );

            // Object identity (UID) continuity check (R6 finding 9): MODIFIED
            // and DELETED must carry the same UID as the currently live object,
            // never a substituted foreign UID.
            match ev.kind {
                WatchEventKind::Added => {
                    if let Some(uid) = &ev.uid {
                        if uid.is_empty() {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::ProtocolViolation,
                                watch_id: stream.watch_id,
                                event_index: Some(idx),
                                key: Some(key.clone()),
                                rv: Some(ev.rv),
                                message: format!(
                                    "ADDED for {key:?} at rv={} carried empty metadata.uid",
                                    ev.rv
                                ),
                            });
                        } else {
                            per_key_uid.insert(key.clone(), uid.clone());
                        }
                    } else {
                        per_key_uid.remove(&key);
                    }
                }
                WatchEventKind::Modified => {
                    if let Some(uid) = &ev.uid {
                        if uid.is_empty() {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::ProtocolViolation,
                                watch_id: stream.watch_id,
                                event_index: Some(idx),
                                key: Some(key.clone()),
                                rv: Some(ev.rv),
                                message: format!(
                                    "MODIFIED for {key:?} at rv={} carried empty metadata.uid",
                                    ev.rv
                                ),
                            });
                        } else if let Some(prev_uid) = per_key_uid.get(&key) {
                            if prev_uid != uid {
                                violations.push(WatchViolation {
                                    kind: WatchViolationKind::IllegalStateTransition,
                                    watch_id: stream.watch_id,
                                    event_index: Some(idx),
                                    key: Some(key.clone()),
                                    rv: Some(ev.rv),
                                    message: format!(
                                        "MODIFIED for {key:?} at rv={} substituted UID {uid:?} (expected live UID {prev_uid:?})",
                                        ev.rv
                                    ),
                                });
                            }
                        } else {
                            per_key_uid.insert(key.clone(), uid.clone());
                        }
                    }
                }
                WatchEventKind::Deleted => {
                    let prev_uid = per_key_uid.remove(&key);
                    if let Some(uid) = &ev.uid {
                        if uid.is_empty() {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::ProtocolViolation,
                                watch_id: stream.watch_id,
                                event_index: Some(idx),
                                key: Some(key.clone()),
                                rv: Some(ev.rv),
                                message: format!(
                                    "DELETED for {key:?} at rv={} carried empty metadata.uid",
                                    ev.rv
                                ),
                            });
                        } else if let Some(prev_uid) = prev_uid {
                            if prev_uid != *uid {
                                violations.push(WatchViolation {
                                    kind: WatchViolationKind::IllegalStateTransition,
                                    watch_id: stream.watch_id,
                                    event_index: Some(idx),
                                    key: Some(key.clone()),
                                    rv: Some(ev.rv),
                                    message: format!(
                                        "DELETED for {key:?} at rv={} substituted UID {uid:?} (expected live UID {prev_uid:?})",
                                        ev.rv
                                    ),
                                });
                            }
                        }
                    }
                }
                WatchEventKind::Bookmark | WatchEventKind::Error => {}
            }

            if ev.rv > last_rv {
                last_rv = ev.rv;
                max_rv_recv_ns = (ev.recv_ns > 0).then_some(ev.recv_ns);
            } else if ev.rv == last_rv && ev.recv_ns > 0 {
                max_rv_recv_ns = Some(max_rv_recv_ns.map_or(ev.recv_ns, |t| t.min(ev.recv_ns)));
            }
            fence_certified_rv = fence_certified_rv.max(ev.rv);
            per_key_last_rv.insert(key.clone(), ev.rv);
            per_key_last_kind.insert(key.clone(), ev.kind);
            live_events.push(LiveWatchEvent {
                raw_index: idx,
                kind: ev.kind,
                key,
                value,
                uid: ev.uid.clone(),
                rv: ev.rv,
                recv_ns: ev.recv_ns,
                prev_entry,
            });
        }

        // Downgrade-path condition (R6 finding 6): a WatchList stream that
        // ended before `k8s.io/initial-events-end` arrived is classified as
        // `IncompleteCoverage` (inconclusive) ONLY when the client cut it short
        // (`DriverDeadline`) or the server legally reported compacted history
        // (`HistoryCompacted`). When the server itself ended the stream without
        // the bookmark (`Clean`, `ServerClosed`, `ServerError`, `ProtocolError`),
        // or when a malformed bookmark actually arrived (checked inside the loop
        // above), it remains `InvalidInitialEventsEndBookmark` (a proved violation).
        if stream.send_initial_events && !saw_initial_end {
            if matches!(
                stream.termination,
                WatchTermination::DriverDeadline | WatchTermination::HistoryCompacted
            ) {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::IncompleteCoverage,
                    watch_id: stream.watch_id,
                    event_index: None,
                    key: None,
                    rv: None,
                    message: format!(
                        "WatchList initial phase ended before k8s.io/initial-events-end bookmark due to {:?}",
                        stream.termination
                    ),
                });
            } else {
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
        }

        let base_live = if stream.send_initial_events {
            watchlist_initial_map.clone()
        } else {
            stream.initial_state.clone()
        };
        let base_uids = if stream.send_initial_events {
            watchlist_initial_uids.clone()
        } else {
            stream.initial_uids.clone()
        };

        Some((
            StreamSummary {
                watch_id: stream.watch_id,
                send_initial_events: stream.send_initial_events,
                saw_initial_end: !stream.send_initial_events || saw_initial_end,
                start_rv: stream.start_rv,
                effective_start_rv,
                max_rv: last_rv,
                fence_certified_rv,
                max_rv_recv_ns,
                base_live,
                base_uids,
                live,
                expected_baseline: if stream.send_initial_events {
                    stream.initial_state.clone()
                } else {
                    None
                },
                expected_baseline_uids: if stream.send_initial_events {
                    stream.initial_uids.clone()
                } else {
                    BTreeMap::new()
                },
                watchlist_initial_map,
                watchlist_initial_uids,
                watchlist_delivered_initial,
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
        ))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    fn check_transition(
        watch_id: usize,
        idx: usize,
        kind: WatchEventKind,
        key: &str,
        value: Option<&str>,
        rv: u64,
        live: Option<&mut BTreeMap<String, LiveEntry>>,
        observed: &mut BTreeMap<String, LiveEntry>,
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
        // The stream's own earlier events fix the value a DELETED must carry,
        // exactly as a seeded cache entry would.
        match kind {
            WatchEventKind::Added | WatchEventKind::Modified => {
                if value.is_none() {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::IllegalStateTransition,
                        watch_id,
                        event_index: Some(idx),
                        key: Some(key.to_owned()),
                        rv: Some(rv),
                        message: format!(
                            "{kind} for {key:?} at rv={rv} missing payload field `data.v`"
                        ),
                    });
                }
                observed.insert(
                    key.to_owned(),
                    LiveEntry {
                        value: value.unwrap_or_default().to_owned(),
                        rv,
                    },
                );
            }
            WatchEventKind::Deleted => {
                if let Some(prev) = observed.remove(key) {
                    if value != Some(prev.value.as_str()) {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::IllegalStateTransition,
                            watch_id,
                            event_index: Some(idx),
                            key: Some(key.to_owned()),
                            rv: Some(rv),
                            message: format!(
                                "DELETED for {key:?} carried value={value:?}, expected value={:?} last reported by this stream at rv={}",
                                Some(prev.value.as_str()),
                                prev.rv
                            ),
                        });
                    }
                }
            }
            WatchEventKind::Bookmark | WatchEventKind::Error => {}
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
        ctx: WatchValidationContext<'_>,
        terminal_incomplete_reported: &BTreeSet<usize>,
        violations: &mut Vec<WatchViolation>,
    ) -> usize {
        let default_wid = summaries.first().map_or(0, |s| s.watch_id);
        if deadline_expired(ctx.deadline) {
            push_search_timeout(violations, default_wid, None);
            return 0;
        }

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
        for (bm_idx, (t, rv)) in raw_bm_floors.into_iter().enumerate() {
            if (bm_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                push_search_timeout(violations, default_wid, None);
                return 0;
            }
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

        // Harvest ALL `(key, value) -> BTreeSet<rv>` confirmed by Reads/Lists
        // (R6 finding 10: never discard subsequent RVs when the same value is
        // written more than once) AND collect exact verified snapshots by RV.
        let mut read_confirmed_rvs: HashMap<(String, String), BTreeSet<u64>> = HashMap::new();
        let mut exact_list_snaps: BTreeMap<u64, &BTreeMap<String, LiveEntry>> = BTreeMap::new();
        // Quorum List observations `(list_rv, call_ns)` for prefix Delete bounds (R6 finding 7).
        let mut quorum_list_calls: Vec<(u64, u64)> = Vec::new();
        if final_rv > 0 {
            exact_list_snaps.insert(final_rv, final_live);
        }
        // Earliest completion (and latest invocation) of a List that returned
        // the final observation: a request invoked after `final_list_return_ns`
        // cannot have shaped it, and a definite op completing strictly before
        // `final_list_call_ns` must have committed by `final_rv`.
        let mut final_list_return_ns: Option<u64> = None;
        let mut final_list_call_ns: Option<u64> = None;
        for (op_idx, op) in ops.iter().enumerate() {
            if (op_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                push_search_timeout(violations, default_wid, None);
                return 0;
            }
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
                        .or_default()
                        .insert(*rv);
                }
                (KvInput::List { mode }, KvOutput::ListOk { list_rv, items }) => {
                    if *list_rv > 0 {
                        exact_list_snaps.entry(*list_rv).or_insert(items);
                        if matches!(mode, ListRvMode::Quorum) && op.call > 0 {
                            quorum_list_calls.push((*list_rv, op.call));
                        }
                    }
                    if final_rv > 0 && *list_rv == final_rv && items == final_live {
                        final_list_return_ns =
                            Some(final_list_return_ns.map_or(op.return_, |t| t.min(op.return_)));
                        if matches!(mode, ListRvMode::Quorum) && op.call > 0 {
                            final_list_call_ns =
                                Some(final_list_call_ns.map_or(op.call, |t| t.max(op.call)));
                        }
                    }
                    for (item_idx, (k, e)) in items.iter().enumerate() {
                        if (item_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                            push_search_timeout(violations, default_wid, None);
                            return 0;
                        }
                        read_confirmed_rvs
                            .entry((k.clone(), e.value.clone()))
                            .or_default()
                            .insert(e.rv);
                    }
                }
                _ => {}
            }
        }

        // Pre-pass: track RVs already claimed by `initial_live` or definite
        // `Created`/`Updated` ops, plus how many `Unknown` Create/Update ops
        // carry each `(key, value)` (R6 finding 10).
        let mut claimed_definite_rvs: HashMap<(String, String), BTreeSet<u64>> = HashMap::new();
        for (init_idx, (k, e)) in initial_live.iter().enumerate() {
            if (init_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                push_search_timeout(violations, default_wid, None);
                return 0;
            }
            claimed_definite_rvs
                .entry((k.clone(), e.value.clone()))
                .or_default()
                .insert(e.rv);
        }
        let mut unknown_create_counts: HashMap<(String, String), usize> = HashMap::new();
        let mut unknown_update_counts: HashMap<(String, String), usize> = HashMap::new();
        // Earliest invocation of any ambiguous writer of each `(key, value)`.
        let mut unknown_earliest_call: HashMap<(String, String), u64> = HashMap::new();
        for (op_idx, op) in ops.iter().enumerate() {
            if (op_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                push_search_timeout(violations, default_wid, None);
                return 0;
            }
            if let (
                KvInput::Create { key, value } | KvInput::Update { key, value, .. },
                KvOutput::Unknown { .. },
            ) = (&op.input, &op.output)
            {
                let call = unknown_earliest_call
                    .entry((key.clone(), value.clone()))
                    .or_insert(op.call);
                *call = (*call).min(op.call);
            }
            match (&op.input, &op.output) {
                (KvInput::Create { key, value }, KvOutput::Created { rv })
                | (KvInput::Update { key, value, .. }, KvOutput::Updated { rv }) => {
                    claimed_definite_rvs
                        .entry((key.clone(), value.clone()))
                        .or_default()
                        .insert(*rv);
                }
                (KvInput::Create { key, value }, KvOutput::Unknown { .. }) => {
                    *unknown_create_counts
                        .entry((key.clone(), value.clone()))
                        .or_insert(0) += 1;
                }
                (KvInput::Update { key, value, .. }, KvOutput::Unknown { .. }) => {
                    *unknown_update_counts
                        .entry((key.clone(), value.clone()))
                        .or_insert(0) += 1;
                }
                _ => {}
            }
        }

        // Index all committed Create/Update mutations, committed Deletes, and
        // the complete 1-to-1 candidate mutation pool (including Unknown writes).
        // Tuple: `(expected_kind_filter, key, value, uid, rv, call_ns)` where
        // `expected_kind_filter == None` means either `Added` or `Modified`
        // (when both Unknown Create and Unknown Update share `(key, value)`).
        type CommittedWrite = (
            Option<WatchEventKind>,
            String,
            String,
            Option<String>,
            u64,
            u64,
        );
        let mut committed_writes: Vec<CommittedWrite> = Vec::new();
        let mut committed_deletes: Vec<CommittedDelete> = Vec::new();
        let mut mutations: Vec<CrudMutation> = Vec::new();

        // R9 P1-4 / R10 P1-3: index the unclaimed read-confirmed RVs of every
        // ambiguously written `(key, value)` ONCE (O(R)) and share the set
        // across all of its writers, with periodic deadline checks inside both
        // the pair and per-pair RV loops.
        let mut unclaimed_by_pair: HashMap<(String, String), Option<Arc<BTreeSet<u64>>>> =
            HashMap::new();
        for (pair_idx, (pair, all)) in read_confirmed_rvs.iter().enumerate() {
            if (pair_idx & 63) == 0 && deadline_expired(ctx.deadline) {
                push_search_timeout(violations, default_wid, None);
                return 0;
            }
            let total_unk = unknown_create_counts.get(pair).copied().unwrap_or(0)
                + unknown_update_counts.get(pair).copied().unwrap_or(0);
            if total_unk == 0 {
                continue;
            }
            let claimed = claimed_definite_rvs.get(pair);
            let mut unclaimed = BTreeSet::new();
            for (rv_idx, &rv) in all.iter().enumerate() {
                if (rv_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                    push_search_timeout(violations, default_wid, None);
                    return 0;
                }
                if claimed.is_none_or(|c| !c.contains(&rv)) {
                    unclaimed.insert(rv);
                }
            }
            let allowed = (!unclaimed.is_empty() && unclaimed.len() >= total_unk)
                .then(|| Arc::new(unclaimed));
            unclaimed_by_pair.insert(pair.clone(), allowed);
        }

        for (op_idx, op) in ops.iter().enumerate() {
            if (op_idx & 255) == 0 && ctx.deadline.is_some_and(|d| Instant::now() >= d) {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::SearchBudgetExhausted,
                    watch_id: summaries.first().map_or(0, |s| s.watch_id),
                    event_index: None,
                    key: None,
                    rv: None,
                    message: "watch validation exceeded checker timeout".to_owned(),
                });
                return committed_writes.len() + committed_deletes.len();
            }
            let op_uid = ctx.op_uids.and_then(|m| m.get(&op.id)).cloned();
            match (&op.input, &op.output) {
                (KvInput::Create { key, value }, KvOutput::Created { rv }) => {
                    committed_writes.push((
                        Some(WatchEventKind::Added),
                        key.clone(),
                        value.clone(),
                        op_uid.clone(),
                        *rv,
                        op.call,
                    ));
                    let rvs = Arc::new(BTreeSet::from([*rv]));
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Added,
                        key: key.clone(),
                        value: Some(value.clone()),
                        allowed_rvs: Some(rvs),
                        expected_prev_rv: None,
                        uid: op_uid,
                        call_ns: op.call,
                        return_ns: op.return_,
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
                        Some(WatchEventKind::Modified),
                        key.clone(),
                        value.clone(),
                        op_uid.clone(),
                        *rv,
                        op.call,
                    ));
                    let rvs = Arc::new(BTreeSet::from([*rv]));
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Modified,
                        key: key.clone(),
                        value: Some(value.clone()),
                        allowed_rvs: Some(rvs),
                        expected_prev_rv: Some(*expected_rv),
                        uid: op_uid,
                        call_ns: op.call,
                        return_ns: op.return_,
                        definite: true,
                    });
                }
                (KvInput::Create { key, value }, KvOutput::Unknown { .. }) => {
                    let allowed_rvs = unclaimed_by_pair
                        .get(&(key.clone(), value.clone()))
                        .cloned()
                        .flatten();
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Added,
                        key: key.clone(),
                        value: Some(value.clone()),
                        allowed_rvs,
                        expected_prev_rv: None,
                        uid: op_uid,
                        call_ns: op.call,
                        return_ns: op.return_,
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
                    let allowed_rvs = unclaimed_by_pair
                        .get(&(key.clone(), value.clone()))
                        .cloned()
                        .flatten();
                    mutations.push(CrudMutation {
                        kind: WatchEventKind::Modified,
                        key: key.clone(),
                        value: Some(value.clone()),
                        allowed_rvs,
                        expected_prev_rv: Some(*expected_rv),
                        uid: op_uid,
                        call_ns: op.call,
                        return_ns: op.return_,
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
                        op_id: op.id,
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
                        allowed_rvs: None,
                        expected_prev_rv: prev_rv.or(*precondition_rv),
                        uid: op_uid,
                        call_ns: op.call,
                        return_ns: op.return_,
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
                        allowed_rvs: None,
                        expected_prev_rv: *precondition_rv,
                        uid: op_uid,
                        call_ns: op.call,
                        return_ns: op.return_,
                        definite: false,
                    });
                }
                _ => {}
            }
        }

        // Cross-check object UID consistency per `(key, rv)` across HTTP CRUD/GET
        // responses, final List, and watch streams so a GET (or any op) returning
        // a substituted foreign UID at an observed `(key, rv)` is never ignored
        // (R8 P1-10).
        if let Some(op_uids) = ctx.op_uids {
            let mut version_uids: HashMap<(String, u64), (String, &'static str)> = HashMap::new();
            let mut record_uid = |key: &str, rv: u64, uid: &str, src: &'static str, wid: usize| {
                if uid.is_empty() || rv == 0 {
                    return;
                }
                let map_key = (key.to_owned(), rv);
                match version_uids.get(&map_key) {
                    Some((prev_uid, prev_src)) if prev_uid != uid => {
                        violations.push(WatchViolation {
                                kind: WatchViolationKind::ProtocolViolation,
                                watch_id: wid,
                                event_index: None,
                                key: Some(key.to_owned()),
                                rv: Some(rv),
                                message: format!(
                                    "UID mismatch for {key:?}@rv={rv}: {src} observed {uid:?}, conflicting with {prev_src} UID {prev_uid:?}"
                                ),
                            });
                    }
                    None => {
                        version_uids.insert(map_key, (uid.to_owned(), src));
                    }
                    _ => {}
                }
            };
            if let Some(final_uids) = ctx.final_uids {
                for (fin_idx, (k, entry)) in final_live.iter().enumerate() {
                    if (fin_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                        push_search_timeout(violations, default_wid, None);
                        return committed_writes.len() + committed_deletes.len();
                    }
                    if let Some(uid) = final_uids.get(k) {
                        record_uid(k, entry.rv, uid, "final List", default_wid);
                    }
                }
            }
            for (op_idx, op) in ops.iter().enumerate() {
                if (op_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                    push_search_timeout(violations, default_wid, None);
                    return committed_writes.len() + committed_deletes.len();
                }
                let Some(uid) = op_uids.get(&op.id) else {
                    continue;
                };
                match (&op.input, &op.output) {
                    (KvInput::Create { key, .. }, KvOutput::Created { rv }) => {
                        record_uid(key, *rv, uid, "CREATE", default_wid);
                    }
                    (KvInput::Update { key, .. }, KvOutput::Updated { rv }) => {
                        record_uid(key, *rv, uid, "UPDATE", default_wid);
                    }
                    (
                        KvInput::Delete { key, .. },
                        KvOutput::Deleted {
                            prev_rv: Some(rv), ..
                        },
                    ) => {
                        record_uid(key, *rv, uid, "DELETE", default_wid);
                    }
                    (KvInput::Get { key, .. }, KvOutput::Found { rv, .. }) => {
                        record_uid(key, *rv, uid, "GET", default_wid);
                    }
                    _ => {}
                }
            }
            for s in summaries {
                if deadline_expired(ctx.deadline) {
                    push_search_timeout(violations, s.watch_id, None);
                    return committed_writes.len() + committed_deletes.len();
                }
                if !s.send_initial_events {
                    for (k, entry) in initial_live {
                        if let Some(uid) = s.base_uids.get(k) {
                            record_uid(k, entry.rv, uid, "baseline", s.watch_id);
                        }
                    }
                }
                for (ev_idx, ev) in s.live_events.iter().enumerate() {
                    if (ev_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                        push_search_timeout(violations, s.watch_id, None);
                        return committed_writes.len() + committed_deletes.len();
                    }
                    if matches!(ev.kind, WatchEventKind::Added | WatchEventKind::Modified) {
                        if let Some(uid) = ev.uid.as_deref() {
                            record_uid(&ev.key, ev.rv, uid, "watch event", s.watch_id);
                        }
                    }
                }
            }
        }

        // Build sorted prefix-max `(time, rv)` evidence once when definite
        // Deletes exist, shared by `check_post_fence_deletes_reflected`,
        // in-window Delete bounds, and standalone late-commit search (R9 P1-2,
        // R10 P1-2).
        let pre_call_evidence = if committed_deletes.is_empty() {
            Vec::new()
        } else {
            let Some(ev) = build_pre_call_rv_evidence(
                ops,
                summaries,
                self.config.check_realtime_causality,
                ctx.deadline,
            ) else {
                push_search_timeout(violations, default_wid, (final_rv > 0).then_some(final_rv));
                return committed_writes.len() + committed_deletes.len();
            };
            ev
        };

        // R9 P1-2 / R10 P1-2: every definite Delete acknowledged before the
        // final quorum List was invoked committed strictly above its pre-call
        // floor (and baseline/predecessor) and at or before `final_rv`. A
        // final-List entry whose unbroken incarnation (tracing CAS Updates back
        // to its birth) started at or below `floor + 1` leaves no revision for
        // that Delete and is a violation regardless of later bookmarks.
        if final_rv > 0 {
            if let Some(final_call) = final_list_call_ns {
                if !self.check_post_fence_deletes_reflected(
                    summaries,
                    &committed_deletes,
                    &mutations,
                    initial_rv,
                    initial_live,
                    final_rv,
                    final_live,
                    final_call,
                    final_list_return_ns,
                    &pre_call_evidence,
                    ctx.deadline,
                    violations,
                ) {
                    return committed_writes.len() + committed_deletes.len();
                }
            }
        }

        // Every read-confirmed RV not already claimed by `initial_live` or a
        // definite write proves that one of the `Unknown` writes of `(key, value)`
        // committed at THAT RV, so watches covering it must deliver it (R6 finding 10).
        for (pair_idx, (pair, all_rvs)) in read_confirmed_rvs.iter().enumerate() {
            if (pair_idx & 63) == 0 && deadline_expired(ctx.deadline) {
                push_search_timeout(violations, default_wid, None);
                return committed_writes.len() + committed_deletes.len();
            }
            let claimed = claimed_definite_rvs.get(pair);
            let has_unk_create = unknown_create_counts.get(pair).copied().unwrap_or(0) > 0;
            let has_unk_update = unknown_update_counts.get(pair).copied().unwrap_or(0) > 0;
            if !has_unk_create && !has_unk_update {
                continue;
            }
            let kind_filter = match (has_unk_create, has_unk_update) {
                (true, false) => Some(WatchEventKind::Added),
                (false, true) => Some(WatchEventKind::Modified),
                _ => None,
            };
            let earliest_call = unknown_earliest_call.get(pair).copied().unwrap_or(0);
            for (rv_idx, &rv) in all_rvs.iter().enumerate() {
                if (rv_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                    push_search_timeout(violations, default_wid, None);
                    return committed_writes.len() + committed_deletes.len();
                }
                if claimed.is_none_or(|c| !c.contains(&rv)) {
                    committed_writes.push((
                        kind_filter,
                        pair.0.clone(),
                        pair.1.clone(),
                        None,
                        rv,
                        earliest_call,
                    ));
                }
            }
        }

        // Global bookmark RV floor check for committed Create/Update mutations (P1-5).
        if !global_bm_floor.is_empty() {
            let bm_watch_id = summaries
                .iter()
                .find(|s| !s.bookmark_floors.is_empty())
                .map_or(0, |s| s.watch_id);
            for (cw_idx, (kind_opt, key, value, _uid, rv, call_ns)) in
                committed_writes.iter().enumerate()
            {
                if (cw_idx & 255) == 0 && deadline_expired(ctx.deadline) {
                    push_search_timeout(violations, bm_watch_id, None);
                    return committed_writes.len() + committed_deletes.len();
                }
                let floor = bm_floor_before(&global_bm_floor, *call_ns);
                if floor > 0 && *rv <= floor {
                    let kind_label = kind_opt.map_or("WRITE", |k| match k {
                        WatchEventKind::Added => "ADDED",
                        WatchEventKind::Modified => "MODIFIED",
                        _ => "WRITE",
                    });
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::EventAtOrBeforeBookmark,
                        watch_id: bm_watch_id,
                        event_index: None,
                        key: Some(key.clone()),
                        rv: Some(*rv),
                        message: format!(
                            "committed {kind_label} ({key:?}={value:?}) invoked at {call_ns}ns got rv={rv} <= prior bookmark floor rv={floor}"
                        ),
                    });
                }
            }
        }

        for s in summaries {
            if ctx.deadline.is_some_and(|d| Instant::now() >= d) {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::SearchBudgetExhausted,
                    watch_id: s.watch_id,
                    event_index: None,
                    key: None,
                    rv: s.required_fence_rv,
                    message: "watch validation exceeded checker timeout".to_owned(),
                });
                break;
            }
            // 0. Positive sentinel fence coverage & clean completion check (P1-3).
            if self.config.require_clean_completion
                && !s.completed_cleanly
                && !terminal_incomplete_reported.contains(&s.watch_id)
            {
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
                if s.max_rv < fence_rv || s.fence_certified_rv < fence_rv {
                    violations.push(WatchViolation {
                        kind: WatchViolationKind::IncompleteCoverage,
                        watch_id: s.watch_id,
                        event_index: None,
                        key: None,
                        rv: Some(fence_rv),
                        message: format!(
                            "watch#{} never reached required sentinel fence rv={fence_rv} (max_rv={}, certified_rv={})",
                            s.watch_id, s.max_rv, s.fence_certified_rv
                        ),
                    });
                }
            }

            // 1. Verify KEP-3157 WatchList initial snapshot map against pre-worker
            //    baseline or verified snapshot at `initial-events-end` RV (P1-6),
            //    AND validate every delivered pre-worker initial entry immediately
            //    even if the stream stopped before the initial-end bookmark (R7 P0-8).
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
                } else if !s.watchlist_delivered_initial.is_empty() {
                    Self::validate_partial_watchlist_initial_entries(
                        s,
                        initial_rv,
                        initial_live,
                        &mutations,
                        self.config.check_realtime_causality,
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
            if s.saw_initial_end && coverage_hi > s.effective_start_rv {
                for (cw_idx, (kind_opt, key, value, w_uid, rv, _call_ns)) in
                    committed_writes.iter().enumerate()
                {
                    if (cw_idx & 63) == 0 && ctx.deadline.is_some_and(|d| Instant::now() >= d) {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::SearchBudgetExhausted,
                            watch_id: s.watch_id,
                            event_index: None,
                            key: None,
                            rv: s.required_fence_rv,
                            message: "watch validation exceeded checker timeout".to_owned(),
                        });
                        return committed_writes.len() + committed_deletes.len();
                    }
                    if *rv > s.effective_start_rv && *rv <= coverage_hi {
                        let found = s.live_events.iter().any(|ev| {
                            let kind_ok = match kind_opt {
                                Some(k) => ev.kind == *k,
                                None => {
                                    matches!(
                                        ev.kind,
                                        WatchEventKind::Added | WatchEventKind::Modified
                                    )
                                }
                            };
                            let uid_ok = match (w_uid.as_deref(), ev.uid.as_deref()) {
                                (Some(a), Some(b)) => a == b,
                                _ => true,
                            };
                            kind_ok
                                && uid_ok
                                && ev.key == *key
                                && ev.value.as_deref() == Some(value.as_str())
                                && ev.rv == *rv
                        });
                        if !found {
                            let kind_label = kind_opt.map_or("WRITE", |k| match k {
                                WatchEventKind::Added => "ADDED",
                                WatchEventKind::Modified => "MODIFIED",
                                _ => "WRITE",
                            });
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::MissedEvent,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: Some(key.clone()),
                                rv: Some(*rv),
                                message: format!(
                                    "committed {kind_label} ({key:?}={value:?}) at rv={rv} missing from watch#{} covering ({}, {coverage_hi}]",
                                    s.watch_id, s.effective_start_rv
                                ),
                            });
                        }
                    }
                }
            }

            // 3. Every successful in-window Delete MUST have a distinct matching
            //    DELETED event in the stream's delivered prefix `(effective_start_rv, coverage_hi]`,
            //    EVEN WHEN the stream later timed out or failed to reach the fence
            //    (R6 finding 7): any later committed write or quorum List at
            //    `rv <= coverage_hi` whose call strictly followed `d.return_ns`
            //    proves `d` committed strictly before `coverage_hi`.
            if s.saw_initial_end && coverage_hi > s.effective_start_rv {
                let fence_call_ns = s.required_fence_rv.and_then(|frv| {
                    committed_writes
                        .iter()
                        .find(|(_, _, _, _, rv, _)| *rv == frv)
                        .map(|(_, _, _, _, _, call)| *call)
                });
                // Latest invocation time of any definite committed write or quorum
                // List whose RV is proven `<= coverage_hi`.
                let max_later_call_at_or_below_cov = committed_writes
                    .iter()
                    .filter(|(kind_opt, _, _, _, rv, call)| {
                        kind_opt.is_some() && *rv <= coverage_hi && *call > 0
                    })
                    .map(|(_, _, _, _, _, call)| *call)
                    .chain(
                        quorum_list_calls
                            .iter()
                            .filter(|&&(rv, _)| rv <= coverage_hi)
                            .map(|&(_, call)| call),
                    )
                    .max();
                // Also inspect the shared KV witness if available: any committed
                // Delete with `rev_hi <= coverage_hi` is proven inside the prefix.
                let witness_delete_in_prefix = |d: &CommittedDelete| -> bool {
                    ctx.witness.is_some_and(|w| {
                        w.commits.iter().any(|c| {
                            c.op_id == d.op_id
                                && c.kind == WatchEventKind::Deleted
                                && c.rev_lo > s.effective_start_rv
                                && c.rev_hi <= coverage_hi
                        })
                    })
                };
                let mut in_window_deletes: Vec<&CommittedDelete> = Vec::new();
                for d in &committed_deletes {
                    let after_start = s.effective_start_rv <= initial_rv
                        || d.prev_rv.is_some_and(|pr| pr >= s.effective_start_rv)
                        || d.precondition_rv
                            .is_some_and(|pr| pr >= s.effective_start_rv)
                        || rv_reached_before(&pre_call_evidence, d.call_ns) >= s.effective_start_rv
                        || s.watchlist_end_recv_ns
                            .is_some_and(|t| t > 0 && d.call_ns > t);
                    let before_end = (s.completed_cleanly
                        && final_rv > 0
                        && coverage_hi >= final_rv)
                        || (s.completed_cleanly
                            && s.required_fence_rv.is_some_and(|frv| coverage_hi >= frv)
                            && fence_call_ns.is_some_and(|fc| d.return_ns > 0 && d.return_ns < fc))
                        || max_later_call_at_or_below_cov
                            .is_some_and(|later_call| d.return_ns > 0 && d.return_ns < later_call)
                        || witness_delete_in_prefix(d);
                    if after_start && before_end {
                        in_window_deletes.push(d);
                    }
                }

                if !in_window_deletes.is_empty() {
                    let mut del_adj: Vec<(usize, Vec<usize>)> =
                        Vec::with_capacity(in_window_deletes.len());
                    for (d_idx, d) in in_window_deletes.iter().enumerate() {
                        if (d_idx & 63) == 0 && ctx.deadline.is_some_and(|d| Instant::now() >= d) {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::SearchBudgetExhausted,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: None,
                                rv: s.required_fence_rv,
                                message: "watch validation exceeded checker timeout".to_owned(),
                            });
                            return committed_writes.len() + committed_deletes.len();
                        }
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
                        if (adj_idx & 15) == 0 && ctx.deadline.is_some_and(|d| Instant::now() >= d)
                        {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::SearchBudgetExhausted,
                                watch_id: s.watch_id,
                                event_index: None,
                                key: None,
                                rv: s.required_fence_rv,
                                message: "watch validation exceeded checker timeout".to_owned(),
                            });
                            return committed_writes.len() + committed_deletes.len();
                        }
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
                                    "committed DELETE for {:?} (prev_rv={:?}, call={}ns) missing distinct DELETED event in watch#{} delivered prefix ({}, {coverage_hi}]",
                                    d.key, d.prev_rv, d.call_ns, s.watch_id, s.effective_start_rv
                                ),
                            });
                        }
                    }
                }
            }

            // 4. Strict 1-to-1 live event matching (ADDED, MODIFIED, AND DELETED)
            //    to originating CRUD mutations with causality + global bookmark RV floor check.
            let Some((mut event_adj, mut matched_by_mut)) = self
                .validate_stream_live_event_matching(
                    s,
                    &mutations,
                    &global_bm_floor,
                    ctx.deadline,
                    violations,
                )
            else {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::SearchBudgetExhausted,
                    watch_id: s.watch_id,
                    event_index: None,
                    key: None,
                    rv: s.required_fence_rv,
                    message: "watch validation exceeded checker timeout".to_owned(),
                });
                return committed_writes.len() + committed_deletes.len();
            };

            // 5. Final-state convergence at BOTH the scoped fence RV (`Exact(sentinel_rv)`)
            //    AND `final_rv` against the same history (P1-4, R6 findings 4 & 5,
            //    R7 P1-5, P1-6, P1-7, P1-12, P1-14).
            if self.config.check_final_convergence
                && s.completed_cleanly
                && fence_or_final > 0
                && s.max_rv >= fence_or_final
            {
                // 5a. If an `Exact(fence_rv)` snapshot was observed, always check
                //     the stream's state at `fence_rv` against it — WITHOUT
                //     skipping final List convergence below (R7 P1-5).
                if let Some(fence_rv) = s.required_fence_rv {
                    if let Some(expected_at_fence) = exact_list_snaps.get(&fence_rv) {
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
                // 5b. Independently validate the final List observation `(final_rv, final_live)`
                //     and compare known UIDs for unchanged object versions (R7 P1-5 & P1-12).
                if final_rv > 0 && s.max_rv >= final_rv {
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
                        } else if let Some(final_uids) = ctx.final_uids {
                            let watch_uids = s.uids_at_rv(final_rv);
                            for (k, exp_uid) in final_uids {
                                if let Some(got_uid) = watch_uids.get(k) {
                                    if got_uid != exp_uid {
                                        violations.push(WatchViolation {
                                            kind: WatchViolationKind::FinalStateMismatch,
                                            watch_id: s.watch_id,
                                            event_index: None,
                                            key: Some(k.clone()),
                                            rv: Some(final_rv),
                                            message: format!(
                                                "watch#{} live UID for {k:?} at final rv={final_rv} ({got_uid:?}) != final quorum List UID ({exp_uid:?})",
                                                s.watch_id
                                            ),
                                        });
                                    }
                                }
                            }
                        }
                    }
                } else if final_rv > 0 {
                    if let Some(reconstructed) = s.state_at_rv(s.max_rv) {
                        // R7 P1-12: even when `final_rv > s.max_rv` (e.g. unrelated
                        // activity advanced cluster RV), every object whose RV in
                        // `final_live` is `<= s.max_rv` is an UNCHANGED version, so
                        // its UID MUST match the watch's known UID at `s.max_rv`.
                        if let Some(final_uids) = ctx.final_uids {
                            let watch_uids = s.uids_at_rv(s.max_rv);
                            for (k, fin_entry) in final_live {
                                if fin_entry.rv <= s.max_rv {
                                    if let (Some(exp_uid), Some(got_uid)) =
                                        (final_uids.get(k), watch_uids.get(k))
                                    {
                                        if got_uid != exp_uid {
                                            violations.push(WatchViolation {
                                                kind: WatchViolationKind::FinalStateMismatch,
                                                watch_id: s.watch_id,
                                                event_index: None,
                                                key: Some(k.clone()),
                                                rv: Some(final_rv),
                                                message: format!(
                                                    "watch#{} live UID for unchanged {k:?}@rv={} ({got_uid:?}) != final quorum List UID ({exp_uid:?}) at final_rv={final_rv}",
                                                    s.watch_id, fin_entry.rv
                                                ),
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        // Upstream structure: when the KV checker produced an
                        // accepted witness, validate BOTH `s.max_rv` AND `final_rv`
                        // against that same witness's snapshot chain (R7 P1-5).
                        if let Some(witness) = ctx.witness {
                            let matches_witness = witness_snapshots_match_pair(
                                &witness.snapshots,
                                s.max_rv,
                                &reconstructed,
                                final_rv,
                                final_live,
                            );
                            if !matches_witness {
                                violations.push(WatchViolation {
                                    kind: WatchViolationKind::FinalStateMismatch,
                                    watch_id: s.watch_id,
                                    event_index: None,
                                    key: None,
                                    rv: Some(fence_or_final),
                                    message: format!(
                                        "watch#{} reconstructed state at rv={} ({reconstructed:?}) and final List at rv={final_rv} ({final_live:?}) are incompatible with accepted KV witness",
                                        s.watch_id, s.max_rv
                                    ),
                                });
                            }
                        } else {
                            // Standalone fallback (no KV witness supplied, or
                            // Porcupine returned Illegal/Unknown): search
                            // jointly across all changed keys AND mandatory
                            // late commits with shared revision constraints
                            // (R6 findings 4 & 5, R7 P1-6, P1-7, P1-14).
                            // Earliest positive timestamp proving cluster RV had
                            // already reached `>= s.max_rv` (R8 P1-2).
                            let min_time_at_or_above_max_rv = s
                                .max_rv_recv_ns
                                .into_iter()
                                .chain(
                                    global_bm_floor
                                        .iter()
                                        .filter(|&&(t, bm_rv)| t > 0 && bm_rv >= s.max_rv)
                                        .map(|&(t, _)| t),
                                )
                                .chain(ops.iter().filter_map(|op| {
                                    if op.return_ == 0 {
                                        return None;
                                    }
                                    let obs_rv = match &op.output {
                                        KvOutput::Created { rv }
                                        | KvOutput::Updated { rv }
                                        | KvOutput::Found { rv, .. } => *rv,
                                        KvOutput::ListOk { list_rv, .. } => *list_rv,
                                        _ => return None,
                                    };
                                    (obs_rv >= s.max_rv).then_some(op.return_)
                                }))
                                .min();
                            match self.late_commits_explain_final_state(
                                s.effective_start_rv,
                                initial_rv,
                                s.watchlist_end_recv_ns,
                                &s.live_events,
                                &pre_call_evidence,
                                s.max_rv,
                                final_rv,
                                &reconstructed,
                                final_live,
                                min_time_at_or_above_max_rv,
                                final_list_call_ns,
                                final_list_return_ns,
                                &committed_writes,
                                &quorum_list_calls,
                                &mutations,
                                ctx.deadline,
                                &mut event_adj,
                                &mut matched_by_mut,
                            ) {
                                LateChainOutcome::Found => {}
                                LateChainOutcome::Contradiction => {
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
                                LateChainOutcome::BudgetExhausted => {
                                    violations.push(WatchViolation {
                                        kind: WatchViolationKind::SearchBudgetExhausted,
                                        watch_id: s.watch_id,
                                        event_index: None,
                                        key: None,
                                        rv: Some(fence_or_final),
                                        message: format!(
                                            "watch#{} standalone late-commit convergence search exhausted its {} node/timeout budget at rv={}..={final_rv} (inconclusive)",
                                            s.watch_id,
                                            self.config.late_chain_node_budget,
                                            s.max_rv
                                        ),
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }

        committed_writes.len() + committed_deletes.len()
    }

    /// R9 P1-2 / R10 P1-2: rejects a final quorum List that still holds a
    /// version whose unbroken incarnation cannot coexist with a definite Delete
    /// acknowledged before that List. Returns `false` if `deadline` expired
    /// (after recording [`WatchViolationKind::SearchBudgetExhausted`]).
    #[allow(clippy::too_many_arguments)]
    fn check_post_fence_deletes_reflected(
        &self,
        summaries: &[StreamSummary],
        committed_deletes: &[CommittedDelete],
        mutations: &[CrudMutation],
        initial_rv: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        final_rv: u64,
        final_live: &BTreeMap<String, LiveEntry>,
        final_list_call_ns: u64,
        final_list_return_ns: Option<u64>,
        pre_call_evidence: &[(u64, u64)],
        deadline: Option<Instant>,
        violations: &mut Vec<WatchViolation>,
    ) -> bool {
        let wid = summaries.first().map_or(0, |s| s.watch_id);
        if deadline_expired(deadline) {
            push_search_timeout(violations, wid, Some(final_rv));
            return false;
        }
        let relevant: Vec<&CommittedDelete> = committed_deletes
            .iter()
            .filter(|d| {
                d.return_ns > 0
                    && d.return_ns < final_list_call_ns
                    && final_live.contains_key(&d.key)
            })
            .collect();
        if relevant.is_empty() {
            return true;
        }
        let relevant_keys: BTreeSet<&str> = relevant.iter().map(|d| d.key.as_str()).collect();
        let mut writers_by_key: HashMap<&str, Vec<&CrudMutation>> = HashMap::new();
        for (m_idx, m) in mutations.iter().enumerate() {
            if (m_idx & 255) == 0 && deadline_expired(deadline) {
                push_search_timeout(violations, wid, Some(final_rv));
                return false;
            }
            if matches!(m.kind, WatchEventKind::Added | WatchEventKind::Modified)
                && relevant_keys.contains(m.key.as_str())
            {
                writers_by_key.entry(m.key.as_str()).or_default().push(m);
            }
        }
        let mut birth_memos: HashMap<&str, BTreeMap<u64, u64>> = HashMap::new();
        for (d_idx, d) in relevant.into_iter().enumerate() {
            if (d_idx & 63) == 0 && deadline_expired(deadline) {
                push_search_timeout(violations, wid, Some(final_rv));
                return false;
            }
            let Some(fin) = final_live.get(&d.key) else {
                continue;
            };
            let reached = rv_reached_before(pre_call_evidence, d.call_ns);
            let floor = reached
                .max(initial_rv)
                .max(d.prev_rv.unwrap_or(0))
                .max(d.precondition_rv.unwrap_or(0));
            let writers = writers_by_key
                .get(d.key.as_str())
                .map_or(&[][..], Vec::as_slice);
            let memo = birth_memos.entry(d.key.as_str()).or_default();
            let birth_rv = incarnation_birth_rv(
                &d.key,
                fin.rv,
                Some(fin.value.as_str()),
                initial_live,
                writers,
                final_list_return_ns,
                memo,
            );
            if birth_rv <= floor.saturating_add(1) {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::FinalStateMismatch,
                    watch_id: wid,
                    event_index: None,
                    key: Some(d.key.clone()),
                    rv: Some(final_rv),
                    message: format!(
                        "definite DELETE of {:?} (call={}ns, return={}ns) committed above rv={floor} and by final List call {final_list_call_ns}ns, yet final quorum List at rv={final_rv} still holds {:?}@{} (continuously live since rv={birth_rv})",
                        d.key, d.call_ns, d.return_ns, fin.value, fin.rv
                    ),
                });
            }
        }
        true
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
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
            let got_uid = s.watchlist_initial_uids.get(k).map(String::as_str);
            if in_baseline {
                if let (Some(exp_uid), Some(actual_uid)) =
                    (s.expected_baseline_uids.get(k).map(String::as_str), got_uid)
                {
                    if actual_uid != exp_uid {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::InvalidWatchListInitialEvent,
                            watch_id: s.watch_id,
                            event_index: s.watchlist_end_raw_index,
                            key: Some(k.clone()),
                            rv: Some(entry.rv),
                            message: format!(
                                "WatchList initial entry {k:?} at rv={} carried UID {actual_uid:?} != baseline UID {exp_uid:?}",
                                entry.rv
                            ),
                        });
                    }
                }
            }
            let from_mutation = mutations.iter().any(|m| {
                matches!(m.kind, WatchEventKind::Added | WatchEventKind::Modified)
                    && m.key == *k
                    && m.value.as_deref() == Some(entry.value.as_str())
                    && m.allowed_rvs
                        .as_ref()
                        .is_none_or(|rvs| rvs.contains(&entry.rv))
                    && match (m.uid.as_deref(), got_uid) {
                        (Some(a), Some(b)) => a == b,
                        _ => true,
                    }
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
            if let Some(rvs) = &m.allowed_rvs {
                rvs.iter().any(|&rv| rv <= end_rv)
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
            } else if !s.expected_baseline_uids.is_empty() {
                for (k, exp_uid) in &s.expected_baseline_uids {
                    if let Some(got_uid) = s.watchlist_initial_uids.get(k) {
                        if got_uid != exp_uid {
                            violations.push(WatchViolation {
                                kind: WatchViolationKind::InvalidWatchListInitialEvent,
                                watch_id: s.watch_id,
                                event_index: s.watchlist_end_raw_index,
                                key: Some(k.clone()),
                                rv: Some(end_rv),
                                message: format!(
                                    "WatchList initial entry {k:?} carried UID {got_uid:?} != baseline UID {exp_uid:?}"
                                ),
                            });
                        }
                    }
                }
            }
            return;
        }

        // If all mutations that could fall <= end_rv are definite Create/Update
        // with exact RVs, deterministically reconstruct the exact snapshot at `end_rv`.
        let has_ambiguous_before_end = mutations.iter().any(|m| {
            let could_precede = end_recv == 0 || m.call_ns <= end_recv;
            could_precede && (!m.definite || m.singleton_rv().is_none())
        });
        if !has_ambiguous_before_end {
            let mut expected = expected_base.clone();
            let mut ordered: Vec<&CrudMutation> = mutations
                .iter()
                .filter(|m| m.singleton_rv().is_some_and(|rv| rv <= end_rv))
                .collect();
            ordered.sort_by_key(|m| m.singleton_rv().unwrap_or(0));
            for m in ordered {
                if let (Some(val), Some(rv)) = (&m.value, m.singleton_rv()) {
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

    /// Immediately validates every WatchList initial `ADDED` entry that arrived
    /// before the stream ended (even when `k8s.io/initial-events-end` never
    /// arrived due to a driver deadline or compaction; R7 P0-8).
    ///
    /// Only missing entries or the missing bookmark require waiting for
    /// completion; a corrupt value, wrong UID, or phantom initial object is
    /// proved immediately and can never be downgraded to `Inconclusive`.
    fn validate_partial_watchlist_initial_entries(
        s: &StreamSummary,
        initial_rv: u64,
        initial_live: &BTreeMap<String, LiveEntry>,
        mutations: &[CrudMutation],
        check_realtime_causality: bool,
        violations: &mut Vec<WatchViolation>,
    ) {
        let expected_base = s.expected_baseline.as_ref().unwrap_or(initial_live);
        let earliest_op_call = mutations.iter().map(|m| m.call_ns).min();
        for (raw_idx, k, entry, uid_opt, recv_ns) in &s.watchlist_delivered_initial {
            let in_baseline = expected_base.get(k) == Some(entry);
            if in_baseline {
                if let (Some(exp_uid), Some(got_uid)) = (
                    s.expected_baseline_uids.get(k).map(String::as_str),
                    uid_opt.as_deref(),
                ) {
                    if got_uid != exp_uid {
                        violations.push(WatchViolation {
                            kind: WatchViolationKind::InvalidWatchListInitialEvent,
                            watch_id: s.watch_id,
                            event_index: Some(*raw_idx),
                            key: Some(k.clone()),
                            rv: Some(entry.rv),
                            message: format!(
                                "WatchList initial entry {k:?} at rv={} carried UID {got_uid:?} != baseline UID {exp_uid:?}",
                                entry.rv
                            ),
                        });
                    }
                }
                continue;
            }
            let strictly_pre_worker = entry.rv <= initial_rv
                || (*recv_ns > 0 && earliest_op_call.is_some_and(|c| *recv_ns < c));
            let from_mutation = !strictly_pre_worker
                && mutations.iter().any(|m| {
                    matches!(m.kind, WatchEventKind::Added | WatchEventKind::Modified)
                        && m.key == *k
                        && m.value.as_deref() == Some(entry.value.as_str())
                        && m.allowed_rvs
                            .as_ref()
                            .is_none_or(|rvs| rvs.contains(&entry.rv))
                        && match (m.uid.as_deref(), uid_opt.as_deref()) {
                            (Some(a), Some(b)) => a == b,
                            _ => true,
                        }
                        && (!check_realtime_causality || *recv_ns == 0 || m.call_ns <= *recv_ns)
                });
            if !from_mutation {
                violations.push(WatchViolation {
                    kind: WatchViolationKind::InvalidWatchListInitialEvent,
                    watch_id: s.watch_id,
                    event_index: Some(*raw_idx),
                    key: Some(k.clone()),
                    rv: Some(entry.rv),
                    message: format!(
                        "WatchList initial entry {k:?}={:?}@{} does not match baseline ({:?}) or any permissible recorded CRUD mutation",
                        entry.value,
                        entry.rv,
                        expected_base.get(k)
                    ),
                });
            }
        }
    }

    /// Standalone fallback final-state check for a stream that drained cleanly
    /// at `max_rv` below `final_rv` when no shared [`KvWitness`] is available.
    ///
    /// # Acceptance-path condition (R6 findings 4 & 5, R7 P1-6, P1-7, P1-14)
    ///
    /// Returns [`LateChainOutcome::Found`] **iff**:
    /// 1. Every key present in `final_live` with `entry.rv <= max_rv` matches
    ///    `reconstructed` identically; AND
    /// 2. There exists a **joint** family of per-key chains of distinct recorded
    ///    mutations (invoked before `final_list_return_ns`, none reused by any
    ///    delivered event on this stream or by another key's chain) transforming
    ///    every changed key (and every key with a mandatory commit in
    ///    `(max_rv, final_rv]`) from its `reconstructed` version to its
    ///    `final_live` version, INCLUDING every mandatory commit and its
    ///    occupied revision, admitting definite Deletes whose timing places them
    ///    after the fence, and respecting every link's precondition and
    ///    `allowed_rvs`, such that all links **across all keys simultaneously**
    ///    admit pairwise-distinct commit revisions in `(max_rv, final_rv]`
    ///    (checked exactly via Earliest-Deadline-First interval assignment).
    #[allow(
        clippy::too_many_arguments,
        clippy::type_complexity,
        clippy::too_many_lines,
        clippy::cognitive_complexity
    )]
    fn late_commits_explain_final_state(
        &self,
        effective_start_rv: u64,
        initial_rv: u64,
        watchlist_end_recv_ns: Option<u64>,
        live_events: &[LiveWatchEvent],
        pre_call_evidence: &[(u64, u64)],
        max_rv: u64,
        final_rv: u64,
        reconstructed: &BTreeMap<String, LiveEntry>,
        final_live: &BTreeMap<String, LiveEntry>,
        min_time_at_or_above_max_rv: Option<u64>,
        final_list_call_ns: Option<u64>,
        final_list_return_ns: Option<u64>,
        committed_writes: &[(
            Option<WatchEventKind>,
            String,
            String,
            Option<String>,
            u64,
            u64,
        )],
        quorum_list_calls: &[(u64, u64)],
        mutations: &[CrudMutation],
        deadline: Option<Instant>,
        event_adj: &mut Vec<(usize, Vec<usize>)>,
        matched_by_mut: &mut [Option<usize>],
    ) -> LateChainOutcome {
        if deadline_expired(deadline) {
            return LateChainOutcome::BudgetExhausted;
        }
        for (k, fin_entry) in final_live {
            if fin_entry.rv <= max_rv && reconstructed.get(k) != Some(fin_entry) {
                return LateChainOutcome::Contradiction;
            }
        }
        let rv_cap = if final_rv > 0 { final_rv } else { u64::MAX };
        let invoked_in_time =
            |m: &CrudMutation| final_list_return_ns.is_none_or(|t| m.call_ns <= t);

        // Latest invocation time of any definite committed write or quorum List
        // proven to have committed at `<= max_rv`. A definite op that returned
        // strictly before this invocation could not have committed after `max_rv`.
        let max_call_at_or_below_max_rv = committed_writes
            .iter()
            .filter(|(kind_opt, _, _, _, rv, call)| {
                kind_opt.is_some() && *rv <= max_rv && *call > 0
            })
            .map(|(_, _, _, _, _, call)| *call)
            .chain(
                quorum_list_calls
                    .iter()
                    .filter(|&&(rv, _)| rv <= max_rv)
                    .map(|&(_, call)| call),
            )
            .max()
            .unwrap_or(0);

        // Identify mandatory commits in `(max_rv, rv_cap]` and their occupied
        // revisions (R7 P1-6, R8 P1-2, R8 P1-3, R10 P1-2):
        //  - Every definite Create/Update with singleton RV in `(max_rv, rv_cap]`
        //  - Every read-confirmed Unknown write RV in `(max_rv, rv_cap]` (matched
        //    per `(key, value)` so a definite write on another key never masks a
        //    conflicting duplicate RV assignment!)
        //  - Every definite Delete acknowledged before the final List whose
        //    timing/predecessor places it after `max_rv`, OR whose timing places
        //    it after `effective_start_rv` with no compatible `DELETED` event in
        //    `live_events` (or more such Deletes than distinct compatible events).
        let mut mandatory_muts_by_key: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        let mut stream_or_late_deletes_by_key: BTreeMap<&str, Vec<(usize, Vec<usize>)>> =
            BTreeMap::new();
        let mut mandatory_read_confirmed_by_key: BTreeMap<&str, Vec<(String, u64)>> =
            BTreeMap::new();
        let mut definite_mandatory_rvs: BTreeMap<u64, (&str, Option<&str>)> = BTreeMap::new();
        for (m_idx, m) in mutations.iter().enumerate() {
            if m.definite {
                if let Some(rv) = m.singleton_rv() {
                    if rv > max_rv && rv <= rv_cap {
                        if definite_mandatory_rvs
                            .insert(rv, (m.key.as_str(), m.value.as_deref()))
                            .is_some()
                        {
                            return LateChainOutcome::Contradiction;
                        }
                        mandatory_muts_by_key
                            .entry(m.key.as_str())
                            .or_default()
                            .push(m_idx);
                    }
                } else if m.kind == WatchEventKind::Deleted {
                    let before_final =
                        final_list_call_ns.is_some_and(|fc| m.return_ns > 0 && m.return_ns < fc);
                    if !before_final {
                        continue;
                    }
                    let del_floor = rv_reached_before(pre_call_evidence, m.call_ns)
                        .max(initial_rv)
                        .max(m.expected_prev_rv.unwrap_or(0));
                    let after_fence = m.expected_prev_rv.is_some_and(|pr| pr > max_rv)
                        || m.expected_prev_rv.is_some_and(|pr| {
                            reconstructed.get(&m.key).is_some_and(|e| e.rv == pr)
                        })
                        || del_floor >= max_rv
                        || (self.config.check_realtime_causality
                            && m.call_ns > 0
                            && min_time_at_or_above_max_rv.is_some_and(|t| m.call_ns > t));
                    if after_fence {
                        mandatory_muts_by_key
                            .entry(m.key.as_str())
                            .or_default()
                            .push(m_idx);
                    } else {
                        let after_stream_start = effective_start_rv <= initial_rv
                            || del_floor >= effective_start_rv
                            || watchlist_end_recv_ns.is_some_and(|t| t > 0 && m.call_ns > t);
                        if after_stream_start {
                            let compat_events: Vec<usize> = event_adj
                                .iter()
                                .filter_map(|(ev_pos, cands)| {
                                    if !cands.contains(&m_idx) {
                                        return None;
                                    }
                                    let ev = live_events.get(*ev_pos)?;
                                    (ev.kind == WatchEventKind::Deleted && ev.rv > del_floor)
                                        .then_some(*ev_pos)
                                })
                                .collect();
                            if compat_events.is_empty() {
                                mandatory_muts_by_key
                                    .entry(m.key.as_str())
                                    .or_default()
                                    .push(m_idx);
                            } else {
                                stream_or_late_deletes_by_key
                                    .entry(m.key.as_str())
                                    .or_default()
                                    .push((m_idx, compat_events));
                            }
                        }
                    }
                }
            }
        }
        let mut all_mandatory_rvs = definite_mandatory_rvs.clone();
        for (_, key, value, _, rv, _) in committed_writes {
            if *rv > max_rv && *rv <= rv_cap {
                if let Some(&(owner_k, owner_v)) = definite_mandatory_rvs.get(rv) {
                    if owner_k == key.as_str() && owner_v == Some(value.as_str()) {
                        continue;
                    }
                    // Conflicting duplicate RV claimed by a distinct write on a
                    // different key or value (R8 P1-3).
                    return LateChainOutcome::Contradiction;
                }
                if let Some(&(owner_k, owner_v)) = all_mandatory_rvs.get(rv) {
                    if owner_k != key.as_str() || owner_v != Some(value.as_str()) {
                        return LateChainOutcome::Contradiction;
                    }
                    continue;
                }
                all_mandatory_rvs.insert(*rv, (key.as_str(), Some(value.as_str())));
                mandatory_read_confirmed_by_key
                    .entry(key.as_str())
                    .or_default()
                    .push((value.clone(), *rv));
            }
        }

        let mut stream_delete_deficits: BTreeMap<&str, usize> = BTreeMap::new();
        for (&key, dels) in &stream_or_late_deletes_by_key {
            let matched = max_bipartite_match_count(dels, live_events.len());
            let deficit = dels.len().saturating_sub(matched);
            if deficit > 0 {
                stream_delete_deficits.insert(key, deficit);
            }
        }

        let search_keys: BTreeSet<&str> = reconstructed
            .keys()
            .filter(|k| !final_live.contains_key(*k))
            .map(String::as_str)
            .chain(
                final_live
                    .iter()
                    .filter(|(_, e)| e.rv > max_rv)
                    .map(|(k, _)| k.as_str()),
            )
            .chain(mandatory_muts_by_key.keys().copied())
            .chain(mandatory_read_confirmed_by_key.keys().copied())
            .chain(stream_delete_deficits.keys().copied())
            .collect();
        if search_keys.is_empty() {
            return LateChainOutcome::Found;
        }

        let mut specs = Vec::with_capacity(search_keys.len());
        let mut total_min_links = 0usize;
        for key in search_keys {
            // Admit ALL late-eligible mutations on `key`, INCLUDING definite
            // Deletes whose timing does not force them at or before `max_rv`
            // (R7 P1-6); `claim()` enforces non-overlap with stream events.
            let candidates: Vec<usize> = mutations
                .iter()
                .enumerate()
                .filter(|(_, m)| {
                    if m.key != key || !invoked_in_time(m) {
                        return false;
                    }
                    match m.kind {
                        WatchEventKind::Added | WatchEventKind::Modified => true,
                        WatchEventKind::Deleted => {
                            if !m.definite {
                                true
                            } else {
                                !(self.config.check_realtime_causality
                                    && m.return_ns > 0
                                    && max_call_at_or_below_max_rv > m.return_ns)
                            }
                        }
                        WatchEventKind::Bookmark | WatchEventKind::Error => false,
                    }
                })
                .map(|(m_idx, _)| m_idx)
                .collect();
            let mandatory_muts = mandatory_muts_by_key.remove(key).unwrap_or_default();
            let mandatory_read_confirmed = mandatory_read_confirmed_by_key
                .remove(key)
                .unwrap_or_default();
            let stream_or_late_deletes = stream_or_late_deletes_by_key
                .remove(key)
                .unwrap_or_default();
            let delete_deficit = stream_delete_deficits.get(key).copied().unwrap_or(0);
            if mandatory_muts
                .iter()
                .any(|m_idx| !candidates.contains(m_idx))
            {
                return LateChainOutcome::Contradiction;
            }
            if candidates.is_empty() {
                return LateChainOutcome::Contradiction;
            }
            let survivor = reconstructed.get(key).map(|e| ChainHead {
                value: e.value.as_str(),
                rv: e.rv,
                exact: true,
            });
            let target = final_live.get(key);
            let state_changed = reconstructed.get(key) != target;
            let min_links = usize::from(state_changed)
                .max(mandatory_muts.len() + mandatory_read_confirmed.len() + delete_deficit)
                .max(1);
            total_min_links += min_links;
            specs.push(KeySearchSpec {
                survivor,
                target,
                candidates,
                mandatory_muts,
                mandatory_read_confirmed,
                stream_or_late_deletes,
                min_links,
            });
        }

        // Every mandatory/changed link needs a distinct revision in `(max_rv, rv_cap]`.
        if rv_cap.saturating_sub(max_rv) < u64::try_from(total_min_links).unwrap_or(u64::MAX) {
            return LateChainOutcome::Contradiction;
        }

        let mut search = JointLateSearch {
            mutations,
            specs,
            used_mut: vec![false; mutations.len()],
            chosen_intervals: Vec::new(),
            max_rv,
            rv_cap,
            nodes_left: self.config.late_chain_node_budget,
            deadline,
            budget_exhausted: false,
            event_adj,
            matched_by_mut,
            num_live_events: live_events.len(),
        };
        let first_survivor = search.specs[0].survivor;
        let mut links = Vec::new();
        search.search_key(0, first_survivor, max_rv, &mut links)
    }

    /// Matches every live event of `s` to a distinct originating mutation and
    /// returns the adjacency list (`(event position, candidate mutations)`)
    /// together with the matching (`mutation -> adjacency index`) so later
    /// checks can claim further mutations without reusing a matched one.
    ///
    /// Returns `None` if `deadline` expires before matching completes (R8 P1-7).
    fn validate_stream_live_event_matching(
        &self,
        s: &StreamSummary,
        mutations: &[CrudMutation],
        global_bm_floor: &[(u64, u64)],
        deadline: Option<Instant>,
        violations: &mut Vec<WatchViolation>,
    ) -> Option<EventMatching> {
        let mut adj: Vec<(usize, Vec<usize>)> = Vec::with_capacity(s.live_events.len());
        let mut scan_iters = 0usize;
        for (ev_pos, ev) in s.live_events.iter().enumerate() {
            if deadline.is_some_and(|d| Instant::now() >= d) {
                return None;
            }
            let mut structural_hits = Vec::new();
            let mut causal_hits = Vec::new();
            let mut bm_valid_hits = Vec::new();
            for (m_idx, m) in mutations.iter().enumerate() {
                scan_iters = scan_iters.wrapping_add(1);
                if (scan_iters & 63) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                    return None;
                }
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
            if (adj_idx & 15) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                return None;
            }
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
        Some((adj, matched_by_mut))
    }

    /// Compares overlapping event ranges across all watch stream pairs.
    /// Returns `false` if `deadline` expires before the scan completes (R8 P1-7).
    fn validate_cross_watch(
        summaries: &[StreamSummary],
        deadline: Option<Instant>,
        violations: &mut Vec<WatchViolation>,
    ) -> bool {
        let mut scan_iters = 0usize;
        for i in 0..summaries.len() {
            for j in (i + 1)..summaries.len() {
                if deadline.is_some_and(|d| Instant::now() >= d) {
                    return false;
                }
                let a = &summaries[i];
                let b = &summaries[j];
                let lo = a.effective_start_rv.max(b.effective_start_rv);
                let hi = a.max_rv.min(b.max_rv);
                if lo >= hi {
                    continue;
                }
                type CrossWatchEntry<'a> = (
                    WatchEventKind,
                    &'a str,
                    Option<&'a str>,
                    Option<&'a str>,
                    u64,
                );
                let mut seq_a: Vec<CrossWatchEntry<'_>> = Vec::new();
                for ev in &a.live_events {
                    scan_iters = scan_iters.wrapping_add(1);
                    if (scan_iters & 63) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                        return false;
                    }
                    if ev.rv > lo && ev.rv <= hi {
                        seq_a.push((
                            ev.kind,
                            ev.key.as_str(),
                            ev.value.as_deref(),
                            ev.uid.as_deref(),
                            ev.rv,
                        ));
                    }
                }
                let mut seq_b: Vec<CrossWatchEntry<'_>> = Vec::new();
                for ev in &b.live_events {
                    scan_iters = scan_iters.wrapping_add(1);
                    if (scan_iters & 63) == 0 && deadline.is_some_and(|d| Instant::now() >= d) {
                        return false;
                    }
                    if ev.rv > lo && ev.rv <= hi {
                        seq_b.push((
                            ev.kind,
                            ev.key.as_str(),
                            ev.value.as_deref(),
                            ev.uid.as_deref(),
                            ev.rv,
                        ));
                    }
                }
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
        true
    }
}

fn deadline_expired(deadline: Option<Instant>) -> bool {
    deadline.is_some_and(|d| Instant::now() >= d)
}

fn push_search_timeout(violations: &mut Vec<WatchViolation>, watch_id: usize, rv: Option<u64>) {
    violations.push(WatchViolation {
        kind: WatchViolationKind::SearchBudgetExhausted,
        watch_id,
        event_index: None,
        key: None,
        rv,
        message: "watch validation exceeded checker timeout".to_owned(),
    });
}

fn build_pre_call_rv_evidence(
    ops: &[Operation<KvInput, KvOutput>],
    summaries: &[StreamSummary],
    check_realtime_causality: bool,
    deadline: Option<Instant>,
) -> Option<Vec<(u64, u64)>> {
    let mut evidence: Vec<(u64, u64)> = Vec::new();
    if !check_realtime_causality {
        return Some(evidence);
    }
    for (op_idx, op) in ops.iter().enumerate() {
        if (op_idx & 255) == 0 && deadline_expired(deadline) {
            return None;
        }
        if op.return_ == 0 {
            continue;
        }
        let rv = match &op.output {
            KvOutput::Created { rv }
            | KvOutput::Updated { rv }
            | KvOutput::Found { rv, .. }
            | KvOutput::Deleted {
                prev_rv: Some(rv), ..
            } => *rv,
            KvOutput::ListOk { list_rv, .. } => *list_rv,
            _ => continue,
        };
        if rv > 0 {
            evidence.push((op.return_, rv));
        }
    }
    for s in summaries {
        if deadline_expired(deadline) {
            return None;
        }
        for (ev_idx, ev) in s.live_events.iter().enumerate() {
            if (ev_idx & 255) == 0 && deadline_expired(deadline) {
                return None;
            }
            if ev.recv_ns > 0 && ev.rv > 0 {
                evidence.push((ev.recv_ns, ev.rv));
            }
        }
        evidence.extend(s.bookmark_floors.iter().copied());
        if let (Some(t), Some(rv)) = (s.watchlist_end_recv_ns, s.watchlist_end_rv) {
            if t > 0 {
                evidence.push((t, rv));
            }
        }
    }
    evidence.sort_unstable();
    let mut running = 0u64;
    for entry in &mut evidence {
        running = running.max(entry.1);
        entry.1 = running;
    }
    Some(evidence)
}

fn rv_reached_before(evidence: &[(u64, u64)], call_ns: u64) -> u64 {
    if evidence.is_empty() || call_ns == 0 {
        return 0;
    }
    let pos = evidence.partition_point(|&(t, _)| t < call_ns);
    pos.checked_sub(1)
        .and_then(|p| evidence.get(p))
        .map_or(0, |&(_, rv)| rv)
}

/// Latest possible revision at which the incarnation carrying `key` at
/// `target_rv` could have been born (by a `Create` or at baseline).
///
/// Walks backward through `Modified` (CAS `Update`) preconditions whenever
/// every admissible mutation that could have produced `(key, target_rv)` is a
/// `Modified` update with a known `expected_prev_rv < target_rv`.
fn incarnation_birth_rv(
    key: &str,
    target_rv: u64,
    target_val: Option<&str>,
    initial_live: &BTreeMap<String, LiveEntry>,
    writers: &[&CrudMutation],
    final_list_return_ns: Option<u64>,
    memo: &mut BTreeMap<u64, u64>,
) -> u64 {
    if target_val.is_none() {
        if let Some(&cached) = memo.get(&target_rv) {
            return cached;
        }
    }
    if initial_live
        .get(key)
        .is_some_and(|e| e.rv == target_rv && target_val.is_none_or(|v| e.value == v))
    {
        if target_val.is_none() {
            memo.insert(target_rv, target_rv);
        }
        return target_rv;
    }
    // A definite mutation with singleton `target_rv` uniquely owns that RV.
    let definite_owner = writers
        .iter()
        .copied()
        .find(|m| m.definite && m.singleton_rv() == Some(target_rv));
    let mut prev_rvs: Vec<u64> = Vec::new();
    let mut saw_any = false;
    let mut could_be_born_here = false;
    let mut inspect = |m: &CrudMutation| {
        if !final_list_return_ns.is_none_or(|t| m.call_ns <= t) {
            return;
        }
        if let Some(val) = target_val {
            if m.value.as_deref() != Some(val) {
                return;
            }
        }
        if m.allowed_rvs
            .as_ref()
            .is_some_and(|rvs| !rvs.contains(&target_rv))
        {
            return;
        }
        saw_any = true;
        match m.kind {
            WatchEventKind::Added => {
                could_be_born_here = true;
            }
            WatchEventKind::Modified => {
                if let Some(pr) = m.expected_prev_rv.filter(|&pr| pr < target_rv) {
                    if !prev_rvs.contains(&pr) {
                        prev_rvs.push(pr);
                    }
                } else {
                    could_be_born_here = true;
                }
            }
            _ => {}
        }
    };
    if let Some(owner) = definite_owner {
        inspect(owner);
    } else {
        for &m in writers {
            inspect(m);
        }
    }
    let result = if !saw_any || could_be_born_here || prev_rvs.is_empty() {
        target_rv
    } else {
        let mut latest_birth = 0u64;
        for pr in prev_rvs {
            let b = incarnation_birth_rv(
                key,
                pr,
                None,
                initial_live,
                writers,
                final_list_return_ns,
                memo,
            );
            latest_birth = latest_birth.max(b);
        }
        latest_birth
    };
    if target_val.is_none() {
        memo.insert(target_rv, result);
    }
    result
}

fn max_bipartite_match_count(adj: &[(usize, Vec<usize>)], num_targets: usize) -> usize {
    let mut matched_by_target: Vec<Option<usize>> = vec![None; num_targets];
    let mut count = 0usize;
    for idx in 0..adj.len() {
        let mut seen = vec![false; num_targets];
        if augment_match(idx, adj, &mut matched_by_target, &mut seen) {
            count += 1;
        }
    }
    count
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

/// Checks whether an accepted [`KvWitness`] snapshot chain can simultaneously
/// realize `(first_rv, first_live)` AND `(second_rv, second_live)` (with
/// `first_rv <= second_rv`) in the SAME history (R7 P1-5).
fn witness_snapshots_match_pair(
    chain: &[crate::kv_model::SnapshotEntry],
    first_rv: u64,
    first_live: &BTreeMap<String, LiveEntry>,
    second_rv: u64,
    second_live: &BTreeMap<String, LiveEntry>,
) -> bool {
    if first_rv > second_rv {
        return false;
    }
    for (i, snap_i) in chain.iter().enumerate() {
        if *snap_i.live != *first_live || snap_i.rev_lo > first_rv {
            continue;
        }
        if let Some(next_i) = chain.get(i + 1) {
            if next_i.rev_hi <= first_rv {
                continue;
            }
        }
        for (j, snap_j) in chain.iter().enumerate().skip(i) {
            if *snap_j.live != *second_live || snap_j.rev_lo > second_rv {
                continue;
            }
            if let Some(next_j) = chain.get(j + 1) {
                if next_j.rev_hi <= second_rv {
                    continue;
                }
            }
            // Verify joint satisfiability of tightening `[rev_lo, rev_hi]` at BOTH `i` and `j`.
            let mut bounds: Vec<(u64, u64)> = chain.iter().map(|s| (s.rev_lo, s.rev_hi)).collect();
            bounds[i].1 = bounds[i].1.min(first_rv);
            if let Some(next_b) = bounds.get_mut(i + 1) {
                next_b.0 = next_b.0.max(first_rv.saturating_add(1));
            }
            bounds[j].1 = bounds[j].1.min(second_rv);
            if let Some(next_b) = bounds.get_mut(j + 1) {
                next_b.0 = next_b.0.max(second_rv.saturating_add(1));
            }
            let mut ok = true;
            for k in 1..bounds.len() {
                let min_lo = bounds[k - 1].0.saturating_add(1);
                bounds[k].0 = bounds[k].0.max(min_lo);
                if bounds[k].0 > bounds[k].1 {
                    ok = false;
                    break;
                }
            }
            if ok {
                for k in (0..bounds.len().saturating_sub(1)).rev() {
                    if bounds[k + 1].1 == 0 {
                        ok = false;
                        break;
                    }
                    bounds[k].1 = bounds[k].1.min(bounds[k + 1].1 - 1);
                    if bounds[k].0 > bounds[k].1 {
                        ok = false;
                        break;
                    }
                }
            }
            if ok && bounds.first().is_none_or(|&(lo, hi)| lo <= hi) {
                return true;
            }
        }
    }
    false
}

/// Default search nodes [`JointLateSearch`] may expand. Preconditions and
/// revision bounds are checked BEFORE charging a node; if the budget is
/// exhausted without proving contradiction, the search returns
/// [`LateChainOutcome::BudgetExhausted`] (propagated as inconclusive, never as
/// a server violation or a pass).
const LATE_CHAIN_NODE_BUDGET: usize = 1 << 16;

/// Three-way outcome of [`JointLateSearch`]: witness found, exhaustive
/// contradiction, or budget exhausted (inconclusive).
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum LateChainOutcome {
    Found,
    Contradiction,
    BudgetExhausted,
}

/// Version of a key at the head of a candidate chain.
#[derive(Clone, Copy)]
struct ChainHead<'a> {
    value: &'a str,
    /// Its RV when `exact`, otherwise the smallest RV it can have.
    rv: u64,
    exact: bool,
}

struct KeySearchSpec<'a> {
    survivor: Option<ChainHead<'a>>,
    target: Option<&'a LiveEntry>,
    candidates: Vec<usize>,
    mandatory_muts: Vec<usize>,
    mandatory_read_confirmed: Vec<(String, u64)>,
    stream_or_late_deletes: Vec<(usize, Vec<usize>)>,
    min_links: usize,
}

/// Exact `O(n log n)` check for whether `n` closed integer intervals `[lo, hi]`
/// admit `n` pairwise-distinct integers `r_i ∈ [lo_i, hi_i]` (Earliest-Deadline-First).
fn intervals_have_distinct_assignment(intervals: &[(u64, u64)]) -> bool {
    if intervals.len() <= 1 {
        return intervals.iter().all(|&(lo, hi)| lo <= hi);
    }
    let mut sorted = intervals.to_vec();
    for &(lo, hi) in &sorted {
        if lo > hi {
            return false;
        }
    }
    sorted.sort_unstable_by_key(|&(lo, hi)| (lo, hi));
    let mut heap: BinaryHeap<Reverse<u64>> = BinaryHeap::new();
    let mut idx = 0usize;
    let mut cur_t = 0u64;
    while idx < sorted.len() || !heap.is_empty() {
        if heap.is_empty() {
            cur_t = sorted[idx].0;
        }
        while idx < sorted.len() && sorted[idx].0 <= cur_t {
            heap.push(Reverse(sorted[idx].1));
            idx += 1;
        }
        let Some(Reverse(hi)) = heap.pop() else {
            return false;
        };
        if hi < cur_t {
            return false;
        }
        match cur_t.checked_add(1) {
            Some(next_t) => cur_t = next_t,
            None => return idx == sorted.len() && heap.is_empty(),
        }
    }
    true
}

/// Propagates strict monotonic revision bounds (`lo_{i+1} > lo_i`, `hi_i < hi_{i+1}`)
/// along a single key's chain links, pinning the last link to `target.rv` if live.
fn propagate_key_link_intervals(
    links: &[(usize, u64, u64)],
    target: Option<&LiveEntry>,
) -> Option<Vec<(u64, u64)>> {
    let mut ivs: Vec<(u64, u64)> = links.iter().map(|&(_, lo, hi)| (lo, hi)).collect();
    if let (Some(fin), Some(last)) = (target, ivs.last_mut()) {
        last.0 = last.0.max(fin.rv);
        last.1 = last.1.min(fin.rv);
        if last.0 > last.1 {
            return None;
        }
    }
    for i in 1..ivs.len() {
        let min_lo = ivs[i - 1].0.checked_add(1)?;
        ivs[i].0 = ivs[i].0.max(min_lo);
        if ivs[i].0 > ivs[i].1 {
            return None;
        }
    }
    for i in (0..ivs.len().saturating_sub(1)).rev() {
        let max_hi = ivs[i + 1].1.checked_sub(1)?;
        ivs[i].1 = ivs[i].1.min(max_hi);
        if ivs[i].0 > ivs[i].1 {
            return None;
        }
    }
    if ivs.first().is_some_and(|&(lo, hi)| lo > hi) {
        return None;
    }
    Some(ivs)
}

/// Joint multi-key depth-first search for feasible chains of late commits
/// across ALL changed keys simultaneously, enforcing shared global revision
/// uniqueness in `(max_rv, rv_cap]` and returning a 3-way [`LateChainOutcome`].
struct JointLateSearch<'a> {
    mutations: &'a [CrudMutation],
    specs: Vec<KeySearchSpec<'a>>,
    used_mut: Vec<bool>,
    chosen_intervals: Vec<(u64, u64)>,
    max_rv: u64,
    rv_cap: u64,
    nodes_left: usize,
    deadline: Option<Instant>,
    budget_exhausted: bool,
    event_adj: &'a mut Vec<(usize, Vec<usize>)>,
    matched_by_mut: &'a mut [Option<usize>],
    num_live_events: usize,
}

impl<'a> JointLateSearch<'a> {
    fn reaches_target(target: Option<&LiveEntry>, head: Option<ChainHead<'_>>) -> bool {
        match (target, head) {
            (None, None) => true,
            (Some(fin), Some(h)) => {
                h.value == fin.value
                    && if h.exact {
                        h.rv == fin.rv
                    } else {
                        h.rv <= fin.rv
                    }
            }
            _ => false,
        }
    }

    /// Reserves every link of `links` in the stream's event matching; returns
    /// saved rollback state on success, or `None` if a link cannot be freed.
    fn claim(&mut self, links: &[(usize, u64, u64)]) -> Option<(Vec<Option<usize>>, usize)> {
        let saved = self.matched_by_mut.to_vec();
        let adj_len = self.event_adj.len();
        for &(m_idx, _, _) in links {
            self.event_adj.push((usize::MAX, vec![m_idx]));
            let mut seen = vec![false; self.matched_by_mut.len()];
            if !augment_match(
                self.event_adj.len() - 1,
                self.event_adj,
                self.matched_by_mut,
                &mut seen,
            ) {
                self.event_adj.truncate(adj_len);
                self.matched_by_mut.copy_from_slice(&saved);
                return None;
            }
        }
        Some((saved, adj_len))
    }

    #[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
    fn search_key(
        &mut self,
        key_idx: usize,
        head: Option<ChainHead<'a>>,
        last_rv: u64,
        key_links: &mut Vec<(usize, u64, u64)>,
    ) -> LateChainOutcome {
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            self.budget_exhausted = true;
            return LateChainOutcome::BudgetExhausted;
        }
        let target = self.specs[key_idx].target;
        let stream_deletes_ok = if self.specs[key_idx].stream_or_late_deletes.is_empty() {
            true
        } else {
            let remaining: Vec<(usize, Vec<usize>)> = self.specs[key_idx]
                .stream_or_late_deletes
                .iter()
                .filter(|(m_idx, _)| !self.used_mut[*m_idx])
                .cloned()
                .collect();
            remaining.is_empty()
                || max_bipartite_match_count(&remaining, self.num_live_events) == remaining.len()
        };
        let mandatory_ok = key_links.len() >= self.specs[key_idx].min_links
            && stream_deletes_ok
            && self.specs[key_idx]
                .mandatory_muts
                .iter()
                .all(|&m_idx| self.used_mut[m_idx])
            && self.specs[key_idx]
                .mandatory_read_confirmed
                .iter()
                .all(|(val, rv)| {
                    key_links.iter().any(|&(m_idx, lo, hi)| {
                        lo == *rv
                            && hi == *rv
                            && self.mutations[m_idx].value.as_deref() == Some(val.as_str())
                    })
                });
        if mandatory_ok && Self::reaches_target(target, head) {
            if let Some(prop_ivs) = propagate_key_link_intervals(key_links, target) {
                let prev_chosen_len = self.chosen_intervals.len();
                self.chosen_intervals.extend_from_slice(&prop_ivs);
                if intervals_have_distinct_assignment(&self.chosen_intervals) {
                    if let Some((saved_match, saved_adj_len)) = self.claim(key_links) {
                        if key_idx + 1 == self.specs.len() {
                            return LateChainOutcome::Found;
                        }
                        let next_survivor = self.specs[key_idx + 1].survivor;
                        let mut next_links = Vec::new();
                        let sub = self.search_key(
                            key_idx + 1,
                            next_survivor,
                            self.max_rv,
                            &mut next_links,
                        );
                        if sub == LateChainOutcome::Found {
                            return LateChainOutcome::Found;
                        }
                        self.event_adj.truncate(saved_adj_len);
                        self.matched_by_mut.copy_from_slice(&saved_match);
                        if sub == LateChainOutcome::BudgetExhausted {
                            self.chosen_intervals.truncate(prev_chosen_len);
                            return LateChainOutcome::BudgetExhausted;
                        }
                    }
                }
                self.chosen_intervals.truncate(prev_chosen_len);
            }
        }

        // Fast revision-slot bound: every link added here plus the minimum
        // links needed for remaining keys must fit in `(max_rv, rv_cap]`.
        let remaining_min: usize = self.specs[key_idx + 1..]
            .iter()
            .map(|sp| sp.min_links)
            .sum();
        let min_links_needed = self.chosen_intervals.len() + key_links.len() + 1 + remaining_min;
        let total_slots =
            usize::try_from(self.rv_cap.saturating_sub(self.max_rv)).unwrap_or(usize::MAX);
        if min_links_needed > total_slots {
            return if self.budget_exhausted {
                LateChainOutcome::BudgetExhausted
            } else {
                LateChainOutcome::Contradiction
            };
        }

        let cand_len = self.specs[key_idx].candidates.len();
        for slot in 0..cand_len {
            let m_idx = self.specs[key_idx].candidates[slot];
            if self.used_mut[m_idx] {
                continue;
            }
            let m = &self.mutations[m_idx];

            // Check ALL preconditions and RV bounds BEFORE charging `nodes_left`
            // (R6 finding 5).
            let mut floor = last_rv;
            let mut pin_prev: Option<u64> = None;
            match (m.kind, head) {
                (WatchEventKind::Added, None) => {}
                (WatchEventKind::Modified | WatchEventKind::Deleted, Some(h)) => {
                    if m.kind == WatchEventKind::Deleted
                        && m.value.as_deref().is_some_and(|v| v != h.value)
                    {
                        continue;
                    }
                    if let Some(expected) = m.expected_prev_rv {
                        if h.exact {
                            if h.rv != expected {
                                continue;
                            }
                        } else if expected < h.rv || expected > self.rv_cap {
                            continue;
                        } else {
                            if let Some(&(_, prev_lo, prev_hi)) = key_links.last() {
                                if expected < prev_lo || expected > prev_hi {
                                    continue;
                                }
                            }
                            floor = floor.max(expected);
                            pin_prev = Some(expected);
                        }
                    }
                }
                _ => continue,
            }

            // Determine admissible `(rv_lo, rv_hi, exact)` choices for this link.
            // When `m` is an unconstrained Unknown write that could satisfy a
            // mandatory read-confirmed RV on this key, include those exact RVs
            // first so `mandatory_ok` can match them directly.
            let mut choices: Vec<(u64, u64, bool)> = Vec::new();
            match &m.allowed_rvs {
                Some(rvs) => {
                    for &r in rvs.as_ref() {
                        if r > floor && r <= self.rv_cap {
                            choices.push((r, r, true));
                        }
                    }
                }
                None => {
                    if !m.definite {
                        if let Some(val) = m.value.as_deref() {
                            for (req_val, req_rv) in &self.specs[key_idx].mandatory_read_confirmed {
                                if req_val == val && *req_rv > floor && *req_rv <= self.rv_cap {
                                    choices.push((*req_rv, *req_rv, true));
                                }
                            }
                        }
                    }
                    if let Some(lowest) = floor.checked_add(1) {
                        if lowest <= self.rv_cap {
                            choices.push((lowest, self.rv_cap, false));
                        }
                    }
                }
            }
            if choices.is_empty() {
                continue;
            }
            let next_val = if m.kind == WatchEventKind::Deleted {
                None
            } else {
                let Some(value) = m.value.as_deref() else {
                    continue;
                };
                Some(value)
            };

            for (rv_lo, rv_hi, exact) in choices {
                // Only charge the search budget once a candidate has passed
                // every precondition and revision-bound check (R6 finding 5),
                // and report exhaustion ONLY when another admissible node
                // actually needs expansion (R7 P1-7) or the deadline expired
                // (R7 P1-14).
                if self.nodes_left == 0 || self.deadline.is_some_and(|d| Instant::now() >= d) {
                    self.budget_exhausted = true;
                    return LateChainOutcome::BudgetExhausted;
                }
                self.nodes_left -= 1;

                let saved_prev =
                    if let (Some(pinned), Some(last)) = (pin_prev, key_links.last_mut()) {
                        let old = (last.1, last.2);
                        last.1 = last.1.max(pinned);
                        last.2 = last.2.min(pinned);
                        Some(old)
                    } else {
                        None
                    };

                let next_head = next_val.map(|value| ChainHead {
                    value,
                    rv: rv_lo,
                    exact,
                });
                self.used_mut[m_idx] = true;
                key_links.push((m_idx, rv_lo, rv_hi));
                let res = self.search_key(key_idx, next_head, rv_lo, key_links);
                if res == LateChainOutcome::Found {
                    return LateChainOutcome::Found;
                }
                key_links.pop();
                self.used_mut[m_idx] = false;
                if let (Some((old_lo, old_hi)), Some(last)) = (saved_prev, key_links.last_mut()) {
                    last.1 = old_lo;
                    last.2 = old_hi;
                }
                if res == LateChainOutcome::BudgetExhausted {
                    return LateChainOutcome::BudgetExhausted;
                }
            }
        }

        if self.budget_exhausted {
            LateChainOutcome::BudgetExhausted
        } else {
            LateChainOutcome::Contradiction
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
    use crate::kv_model::ListRvMode;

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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 22,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 2,
                    initial_events_end: true,
                    recv_ns: 22,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 36,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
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

                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: None,
            ..Default::default()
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 33,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: None,
            ..Default::default()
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

            ..Default::default()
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 25,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 4,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(4),
            ..Default::default()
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("k1".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 30, // Strictly before Delete call at 50ns!,
                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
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
    #[allow(clippy::too_many_lines)]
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 10,
                    initial_events_end: true,
                    recv_ns: 6,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 11,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(11),
            ..Default::default()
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    key: None,
                    value: None,
                    rv: 5, // Below baseline floor 10!
                    initial_events_end: true,
                    recv_ns: 6,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    rv: 11,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(11),
            ..Default::default()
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

                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(4),
            ..Default::default()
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

                ..Default::default()
            },
            RecordedWatchEvent {
                kind: WatchEventKind::Deleted,
                key: Some("x".to_owned()),
                value: Some("a".to_owned()),
                rv: 3,
                initial_events_end: false,
                recv_ns: 6,

                ..Default::default()
            },
            RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 4,
                initial_events_end: false,
                recv_ns: 8,

                ..Default::default()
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
        use crate::kv_model::KvModel;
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

                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(2),
            ..Default::default()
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
        // `ambiguous_delete`: `None` = no timed-out Delete at all, `Some(p)` =
        // a timed-out Delete of `k` carrying resourceVersion precondition `p`.
        // Final quorum List at RV 6 no longer holds `k`.
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        let final_live = final_live;
        let history = |ambiguous_delete: Option<Option<u64>>| {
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
            if let Some(precondition_rv) = ambiguous_delete {
                ops.push(Operation {
                    id: 4,
                    client_id: 1,
                    input: KvInput::Delete {
                        key: "k".to_owned(),
                        precondition_rv,
                    },
                    call: 16,
                    output: KvOutput::Unknown {
                        detail: "timeout".to_owned(),
                    },
                    return_: 17,
                });
            }
            // The final List is part of the history, so the validator knows
            // when the final observation was taken.
            ops.push(Operation {
                id: 5,
                client_id: 2,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 6,
                    items: final_live.clone(),
                },
                return_: 31,
            });
            ops
        };
        let data_event = |kind, key: &str, value: &str, rv, recv_ns| RecordedWatchEvent {
            kind,
            key: Some(key.to_owned()),
            value: Some(value.to_owned()),
            rv,
            initial_events_end: false,
            recv_ns,

            ..Default::default()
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

            ..Default::default()
        };

        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&watch),
                &history(None),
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

        // An unconditional timed-out Delete, or one preconditioned on the
        // surviving incarnation `k@4`, may still commit after the sentinel.
        for precondition_rv in [None, Some(4)] {
            let ok = WatchValidator::default().validate_with_baseline(
                std::slice::from_ref(&watch),
                &history(Some(precondition_rv)),
                1,
                &BTreeMap::new(),
                6,
                &final_live,
            );
            assert!(
                ok.is_ok(),
                "a timed-out Delete (precondition {precondition_rv:?}) may commit after the sentinel: {ok:?}"
            );
        }

        // R4 finding 5: a timed-out Delete preconditioned on RV 2 can only
        // remove the first incarnation, which the watch already saw deleted
        // at RV 3; it cannot remove the surviving `k@4`.
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&watch),
                &history(Some(Some(2))),
                1,
                &BTreeMap::new(),
                6,
                &final_live,
            )
            .expect_err("a Delete preconditioned on k@2 cannot excuse the vanished k@4");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        // The excusing Delete must have been invoked before the final List
        // returned: a request sent afterwards cannot have shaped it.
        let mut too_late = history(Some(None));
        for op in &mut too_late {
            if op.id == 4 {
                op.call = 40;
                op.return_ = 41;
            }
        }
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&watch),
                &too_late,
                1,
                &BTreeMap::new(),
                6,
                &final_live,
            )
            .expect_err("a Delete invoked after the final List cannot excuse the vanished k@4");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        // The excusing Delete must also be unused: when the watch's own
        // DELETED(k)@3 can only have come from the timed-out Delete, that
        // request is spent and cannot remove `k@4` as well.
        let mut only_ambiguous = history(Some(None));
        only_ambiguous.retain(|op| op.id != 1);
        for op in &mut only_ambiguous {
            if op.id == 4 {
                op.call = 12;
                op.return_ = 13;
            }
        }
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&watch),
                &only_ambiguous,
                1,
                &BTreeMap::new(),
                6,
                &final_live,
            )
            .expect_err("one timed-out Delete cannot remove both k@2 and k@4");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );
    }

    // R4 finding 5 (other direction of the same rule): a key that differs in
    // the later final List needs an unused write that can have produced it.
    #[test]
    fn r4_p0_5_fallback_requires_an_unused_writer_for_a_key_changed_after_the_fence() {
        let op = |id, input, call, output, return_| Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_,
        };
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 2,
            },
        );
        final_live.insert(
            "k".to_owned(),
            LiveEntry {
                value: "late".to_owned(),
                rv: 3,
            },
        );
        let final_live = final_live;
        // `late`: value and invocation time of a timed-out Create of `k`.
        let history = |late: Option<(&str, u64)>| {
            let mut ops = vec![op(
                0,
                KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                10,
                KvOutput::Created { rv: 2 },
                11,
            )];
            if let Some((value, call)) = late {
                ops.push(op(
                    1,
                    KvInput::Create {
                        key: "k".to_owned(),
                        value: value.to_owned(),
                    },
                    call,
                    KvOutput::Unknown {
                        detail: "timeout".to_owned(),
                    },
                    call + 1,
                ));
            }
            // The final List (returned at 21ns) is part of the history.
            ops.push(op(
                2,
                KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                20,
                KvOutput::ListOk {
                    list_rv: 4,
                    items: final_live.clone(),
                },
                21,
            ));
            ops
        };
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
                recv_ns: 11,

                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(2),
            ..Default::default()
        };
        let run = |ops: &[Operation<KvInput, KvOutput>]| {
            WatchValidator::default().validate_with_baseline(
                std::slice::from_ref(&watch),
                ops,
                1,
                &BTreeMap::new(),
                4,
                &final_live,
            )
        };

        let ok = run(&history(Some(("late", 5))));
        assert!(
            ok.is_ok(),
            "a timed-out Create may commit after the sentinel: {ok:?}"
        );
        // No writer, a writer of another value, or the right writer invoked
        // only after the final List had already returned.
        for ops in [
            history(None),
            history(Some(("other", 5))),
            history(Some(("late", 30))),
        ] {
            let errs = run(&ops).expect_err("k=late@3 has no possible writer");
            assert!(
                errs.iter()
                    .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
                "expected FinalStateMismatch, got {errs:?}"
            );
        }
    }

    // R5 finding 4: without an Exact snapshot at the fence, a key that
    // differs in the later final List needs a feasible CHAIN of late commits
    // from the version the stream ended on to the final version, inside the
    // final List's RV.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r5_p0_4_fallback_needs_a_feasible_chain_within_the_final_rv() {
        let op = |id, input, call, output, return_| Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_,
        };
        let unknown = || KvOutput::Unknown {
            detail: "timeout".to_owned(),
        };
        let update = |expected_rv: u64, value: &str| KvInput::Update {
            key: "k".to_owned(),
            expected_rv,
            value: value.to_owned(),
        };
        let delete = |precondition_rv: Option<u64>| KvInput::Delete {
            key: "k".to_owned(),
            precondition_rv,
        };
        let create = |value: &str| KvInput::Create {
            key: "k".to_owned(),
            value: value.to_owned(),
        };
        // The stream ends on the survivor `k=v@4` and the fence `drain@5`.
        let watch = WatchStreamRecord {
            watch_id: 0,
            label: "drained-at-sentinel".to_owned(),
            start_rv: 3,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("k".to_owned()),
                    value: Some("v".to_owned()),
                    rv: 4,
                    initial_events_end: false,
                    recv_ns: 15,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("drain".to_owned()),
                    value: Some("d".to_owned()),
                    rv: 5,
                    initial_events_end: false,
                    recv_ns: 19,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        // `late`: timed-out requests on `k` (invoked at 16ns unless stated);
        // `final_k`: what the final List at `final_rv` holds for `k`.
        let verdict = |late: Vec<(KvInput, u64)>, final_rv: u64, final_k: Option<(&str, u64)>| {
            let mut final_live = BTreeMap::new();
            final_live.insert(
                "drain".to_owned(),
                LiveEntry {
                    value: "d".to_owned(),
                    rv: 5,
                },
            );
            if let Some((value, rv)) = final_k {
                final_live.insert(
                    "k".to_owned(),
                    LiveEntry {
                        value: value.to_owned(),
                        rv,
                    },
                );
            }
            let mut ops = vec![
                op(0, create("v"), 14, KvOutput::Created { rv: 4 }, 15),
                op(
                    1,
                    KvInput::Create {
                        key: "drain".to_owned(),
                        value: "d".to_owned(),
                    },
                    18,
                    KvOutput::Created { rv: 5 },
                    19,
                ),
            ];
            for (i, (input, call)) in late.into_iter().enumerate() {
                ops.push(op(2 + i, input, call, unknown(), call + 1));
            }
            ops.push(op(
                100,
                KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                30,
                KvOutput::ListOk {
                    list_rv: final_rv,
                    items: final_live.clone(),
                },
                31,
            ));
            WatchValidator::default().validate_with_baseline(
                std::slice::from_ref(&watch),
                &ops,
                3,
                &BTreeMap::new(),
                final_rv,
                &final_live,
            )
        };
        let assert_mismatch = |res: Result<WatchReport, Vec<WatchViolation>>, why: &str| {
            let errs = res.expect_err(why);
            assert!(
                errs.iter()
                    .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
                "{why}: expected FinalStateMismatch, got {errs:?}"
            );
        };

        // Reviewer history: survivor k@4, fence 5, final List at 6 without k,
        // and only an ambiguous Delete(k, expected = 7). Nobody can have
        // written k@7 at or below the final RV 6.
        assert_mismatch(
            verdict(vec![(delete(Some(7)), 16)], 6, None),
            "Delete(expected 7) cannot remove k@4 by a List at rv 6",
        );
        // ... not even with a later final List: no writer produced k@7.
        assert_mismatch(
            verdict(vec![(delete(Some(7)), 16)], 9, None),
            "nobody wrote k@7",
        );
        assert_mismatch(
            verdict(vec![(delete(Some(6)), 16)], 9, None),
            "nobody wrote k@6",
        );

        // A real intervening update followed by its conditional Delete:
        // Update(expected 4) commits at 6, Delete(expected 6) at 7.
        let chain = || vec![(update(4, "w"), 16), (delete(Some(6)), 17)];
        let ok = verdict(chain(), 7, None);
        assert!(ok.is_ok(), "update@6 then delete@7 explains it: {ok:?}");
        // The same chain needs two RVs above the fence; a final List at 6
        // leaves room for one.
        assert_mismatch(
            verdict(chain(), 6, None),
            "two late commits do not fit in (5, 6]",
        );
        // The Delete may also name a later RV the Update can have taken.
        let ok = verdict(vec![(update(4, "w"), 16), (delete(Some(7)), 17)], 8, None);
        assert!(ok.is_ok(), "update@7 then delete@8: {ok:?}");
        assert_mismatch(
            verdict(vec![(update(4, "w"), 16), (delete(Some(7)), 17)], 7, None),
            "update@7 leaves no RV for the delete at or below 7",
        );
        // The Update itself must build on the survivor.
        assert_mismatch(
            verdict(vec![(update(3, "w"), 16), (delete(Some(6)), 17)], 7, None),
            "Update(expected 3) cannot apply to k@4",
        );
        // Every link must have been invoked before the final List returned.
        assert_mismatch(
            verdict(vec![(update(4, "w"), 16), (delete(Some(6)), 40)], 7, None),
            "the Delete was sent after the final List",
        );

        // A key that changed instead of vanishing follows the same rule.
        let ok = verdict(vec![(update(4, "w"), 16)], 6, Some(("w", 6)));
        assert!(ok.is_ok(), "{ok:?}");
        assert_mismatch(
            verdict(vec![(create("n"), 16)], 6, Some(("n", 6))),
            "a Create cannot replace the live k@4 without a Delete",
        );
        let ok = verdict(
            vec![(delete(None), 16), (create("n"), 17)],
            7,
            Some(("n", 7)),
        );
        assert!(ok.is_ok(), "delete@6 then create@7: {ok:?}");
        assert_mismatch(
            verdict(
                vec![(delete(None), 16), (create("n"), 17)],
                7,
                Some(("n", 6)),
            ),
            "the re-Create cannot sit at 6 when the Delete needs an RV first",
        );
    }

    // R4 finding 6: a stream without a seeded initial state still knows the
    // value and RV of every key it has itself reported; a DELETED must carry
    // exactly that value.
    #[test]
    fn r4_p0_6_unseeded_stream_checks_deleted_payload_against_its_own_events() {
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
            // Status-only delete: the response carries no previous object.
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 30,
                output: KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                return_: 40,
            },
        ];
        let make_stream = |del_val: Option<&str>| WatchStreamRecord {
            watch_id: 0,
            label: format!("unseeded-del-{del_val:?}"),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: None,
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("x".to_owned()),
                    value: Some("a".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: del_val.map(str::to_owned),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
        };
        let run = |stream: &WatchStreamRecord| {
            WatchValidator::default().validate_with_baseline(
                std::slice::from_ref(stream),
                &ops,
                1,
                &BTreeMap::new(),
                3,
                &BTreeMap::new(),
            )
        };

        for bad_val in [None, Some(""), Some("b")] {
            let errs = run(&make_stream(bad_val))
                .expect_err("DELETED must carry the value the stream itself last reported");
            assert!(
                errs.iter()
                    .any(|e| e.kind == WatchViolationKind::IllegalStateTransition
                        && e.event_index == Some(1)),
                "expected IllegalStateTransition for {bad_val:?}, got {errs:?}"
            );
        }
        let ok = run(&make_stream(Some("a")));
        assert!(ok.is_ok(), "exact DELETED payload must pass: {ok:?}");

        // A DELETED for a key the unseeded stream never reported has nothing
        // to be compared against and stays accepted.
        let mut first_event_is_delete = make_stream(Some("a"));
        first_event_is_delete.events.remove(0);
        first_event_is_delete.start_rv = 2;
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "a".to_owned(),
                rv: 2,
            },
        );
        let ok = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&first_event_is_delete),
            &ops[1..],
            2,
            &initial,
            3,
            &BTreeMap::new(),
        );
        assert!(ok.is_ok(), "{ok:?}");
    }

    // R4 finding 10: two successful status-only Deletes of successive
    // incarnations need two distinct DELETED events, even when a single event
    // arrives late enough to be causally compatible with both requests.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r4_p1_10_two_status_only_deletes_cannot_share_one_deleted_event() {
        let op = |id, input, call, output, return_| Operation {
            id,
            client_id: id,
            input,
            call,
            output,
            return_,
        };
        let create = |value: &str| KvInput::Create {
            key: "x".to_owned(),
            value: value.to_owned(),
        };
        let unknown = || KvOutput::Unknown {
            detail: "timeout".to_owned(),
        };
        let delete = || KvInput::Delete {
            key: "x".to_owned(),
            precondition_rv: None,
        };
        let status_only = || KvOutput::Deleted {
            prev_rv: None,
            prev_value: None,
        };
        let ops = vec![
            op(0, create("a"), 1, unknown(), 2),
            op(1, create("dup"), 3, KvOutput::AlreadyExists, 4),
            op(2, delete(), 5, status_only(), 6),
            op(3, create("b"), 7, unknown(), 8),
            op(4, create("dup"), 9, KvOutput::AlreadyExists, 10),
            op(5, delete(), 11, status_only(), 12),
            op(
                6,
                KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                20,
                KvOutput::Created { rv: 6 },
                21,
            ),
        ];
        let event = |kind, key: &str, value: &str, rv, recv_ns| RecordedWatchEvent {
            kind,
            key: Some(key.to_owned()),
            value: Some(value.to_owned()),
            rv,
            initial_events_end: false,
            recv_ns,

            ..Default::default()
        };
        let stream = |events: Vec<RecordedWatchEvent>| WatchStreamRecord {
            watch_id: 0,
            label: "status-only-deletes".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events,
            completed_cleanly: true,
            required_fence_rv: Some(6),

            ..Default::default()
        };
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 6,
            },
        );
        let run = |s: &WatchStreamRecord| {
            WatchValidator::default().validate_with_baseline(
                std::slice::from_ref(s),
                &ops,
                1,
                &BTreeMap::new(),
                6,
                &final_live,
            )
        };

        // One DELETED, received after BOTH Delete calls were invoked.
        let one_event = stream(vec![
            event(WatchEventKind::Added, "x", "a", 2, 13),
            event(WatchEventKind::Deleted, "x", "a", 3, 14),
            event(WatchEventKind::Added, "drain", "d", 6, 21),
        ]);
        let errs = run(&one_event).expect_err("two committed Deletes need two DELETED events");
        assert_eq!(
            errs.iter()
                .filter(|e| e.kind == WatchViolationKind::MissedEvent)
                .count(),
            1,
            "exactly one Delete is left without a DELETED event: {errs:?}"
        );

        // Control: both incarnations' events delivered (equally late).
        let two_events = stream(vec![
            event(WatchEventKind::Added, "x", "a", 2, 13),
            event(WatchEventKind::Deleted, "x", "a", 3, 14),
            event(WatchEventKind::Added, "x", "b", 4, 15),
            event(WatchEventKind::Deleted, "x", "b", 5, 16),
            event(WatchEventKind::Added, "drain", "d", 6, 21),
        ]);
        let ok = run(&two_events);
        assert!(ok.is_ok(), "two DELETED events must pass: {ok:?}");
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: Some("v".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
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
                recv_ns: 10, // Strictly BEFORE Create@20 and Delete@30!,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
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

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: del_val,
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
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

    // R6 finding 4: two keys' late single-object Deletes cannot both spend the
    // single remaining revision RV 6 between watch max_rv=5 and final_rv=6.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r6_p0_4_standalone_fallback_cannot_spend_same_revision_twice_across_keys() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "a".to_owned(),
            LiveEntry {
                value: "va".to_owned(),
                rv: 2,
            },
        );
        initial.insert(
            "b".to_owned(),
            LiveEntry {
                value: "vb".to_owned(),
                rv: 3,
            },
        );
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Delete {
                    key: "a".to_owned(),
                    precondition_rv: None,
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Delete {
                    key: "b".to_owned(),
                    precondition_rv: None,
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
        ];
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                rv: 5,
                initial_events_end: false,
                recv_ns: 15,

                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        // Only one revision (6) exists in (5, 6]: impossible to delete both a and b!
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream),
                &ops,
                4,
                &initial,
                6,
                &BTreeMap::new(),
            )
            .expect_err("two single-key Deletes cannot both commit at RV 6");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        // Nearest legal case: with final_rv=7 there ARE two distinct revisions
        // (6 and 7) in (5, 7], so both late Deletes succeed both standalone and
        // with the shared KV witness.
        let ok = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&stream),
            &ops,
            4,
            &initial,
            7,
            &BTreeMap::new(),
        );
        assert!(
            ok.is_ok(),
            "two revisions (6, 7) must allow both late Deletes: {ok:?}"
        );

        // Include the final quorum List at RV 7 so Porcupine produces a witness
        // realizing BOTH RV 5 (watch) and RV 7 (final List) (R7 P1-5).
        let mut ops_with_final = ops.clone();
        ops_with_final.push(Operation {
            id: 2,
            client_id: 2,
            input: KvInput::List {
                mode: ListRvMode::Quorum,
            },
            call: 30,
            output: KvOutput::ListOk {
                list_rv: 7,
                items: BTreeMap::new(),
            },
            return_: 35,
        });
        let model = crate::kv_model::KvModel::with_initial(4, initial.clone())
            .with_history_hints(&ops_with_final, std::slice::from_ref(&stream));
        let (res, witness_steps) = crate::porcupine::check_operations_with_witness(
            &model,
            &ops_with_final,
            &crate::porcupine::CheckConfig::default(),
        );
        assert!(res.is_linearizable(), "{res:?}");
        let witness = model.extract_witness(&ops_with_final, &witness_steps.unwrap());
        let ctx = WatchValidationContext {
            witness: Some(&witness),
            ..Default::default()
        };
        let ok_witness = WatchValidator::default().validate_with_context(
            &[stream],
            &ops_with_final,
            4,
            &initial,
            7,
            &BTreeMap::new(),
            ctx,
        );
        assert!(
            ok_witness.is_ok(),
            "shared KV witness must agree with standalone on two-revision late Deletes: {ok_witness:?}"
        );
    }

    // R6 finding 5: 65,536 inapplicable ambiguous CAS Updates ahead of the one
    // applicable late Delete must not exhaust the search budget before visiting
    // the Delete; and genuine budget exhaustion must report SearchBudgetExhausted
    // (inconclusive), never FinalStateMismatch or Ok.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r6_p0_5_inapplicable_candidates_do_not_exhaust_late_chain_budget() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 2,
            },
        );
        let mut ops = Vec::with_capacity(LATE_CHAIN_NODE_BUDGET + 2);
        for id in 0..LATE_CHAIN_NODE_BUDGET {
            ops.push(Operation {
                id,
                client_id: 0,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 1, // stale, cannot apply to x@2
                    value: format!("u-{id}"),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            });
        }
        ops.push(Operation {
            id: LATE_CHAIN_NODE_BUDGET,
            client_id: 1,
            input: KvInput::Delete {
                key: "x".to_owned(),
                precondition_rv: Some(2),
            },
            call: 10,
            output: KvOutput::Unknown {
                detail: "timeout".to_owned(),
            },
            return_: 20,
        });
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                rv: 5,
                initial_events_end: false,
                recv_ns: 15,

                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let res = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&stream),
            &ops,
            4,
            &initial,
            6,
            &BTreeMap::new(),
        );
        assert!(
            res.is_ok(),
            "inapplicable Updates ahead of the valid late Delete must not cause FinalStateMismatch: {res:?}"
        );

        // Nearest budget-exhaustion case: 4 valid ambiguous Updates (all matching
        // x@2) with a tiny node budget (1) ahead of the final Delete -> must
        // report SearchBudgetExhausted (inconclusive), NEVER FinalStateMismatch!
        let small_ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 2,
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: Some(2),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
        ];
        let tiny_budget = WatchValidator::new(WatchValidatorConfig {
            late_chain_node_budget: 1,
            ..WatchValidatorConfig::default()
        });
        let errs = tiny_budget
            .validate_with_baseline(&[stream], &small_ops, 4, &initial, 7, &BTreeMap::new())
            .expect_err("exhausted search budget must not pass");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
            "expected SearchBudgetExhausted, got {errs:?}"
        );
        assert!(
            !errs
                .iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "budget exhaustion must not report FinalStateMismatch: {errs:?}"
        );
        assert!(WatchViolationKind::SearchBudgetExhausted.is_always_inconclusive());
    }

    // R6 finding 6 (WatchValidator half): WatchList initial phase cut short by
    // DriverDeadline or HistoryCompacted is IncompleteCoverage (inconclusive),
    // NOT InvalidInitialEventsEndBookmark; a real malformed bookmark remains a
    // violation.
    #[test]
    fn r6_p0_6_watchlist_cut_short_by_deadline_or_compaction_is_inconclusive_not_violation() {
        let initial = BTreeMap::new();
        let make_stream =
            |termination: WatchTermination, events: Vec<RecordedWatchEvent>| WatchStreamRecord {
                watch_id: 0,
                label: "wl".to_owned(),
                start_rv: 0,
                send_initial_events: true,
                allow_bookmarks: true,
                wire_format: "json".to_owned(),
                initial_state: None,
                events,
                completed_cleanly: false,
                required_fence_rv: Some(3),
                termination,
                ..Default::default()
            };

        for term in [
            WatchTermination::DriverDeadline,
            WatchTermination::HistoryCompacted,
        ] {
            let s = make_stream(term, Vec::new());
            let errs = WatchValidator::default()
                .validate_with_baseline(&[s], &[], 1, &initial, 3, &initial)
                .expect_err("incomplete WatchList must not pass");
            assert!(
                errs.iter()
                    .all(|e| e.kind == WatchViolationKind::IncompleteCoverage),
                "termination={term:?} must yield only IncompleteCoverage, got {errs:?}"
            );
        }

        // Nearest violation case: server closed the WatchList cleanly without
        // ever sending the required initial-events-end bookmark.
        let s_closed = make_stream(WatchTermination::ServerClosed, Vec::new());
        let errs_closed = WatchValidator::default()
            .validate_with_baseline(&[s_closed], &[], 1, &initial, 3, &initial)
            .expect_err("server-closed WatchList without end bookmark must fail");
        assert!(
            errs_closed
                .iter()
                .any(|e| e.kind == WatchViolationKind::InvalidInitialEventsEndBookmark),
            "expected InvalidInitialEventsEndBookmark for server-closed WatchList, got {errs_closed:?}"
        );
    }

    // R6 finding 7 (WatchValidator half): a missing DELETED x before a later
    // delivered ADDED y@5 must be reported as MissedEvent even when the watch
    // subsequently times out waiting for the sentinel.
    #[test]
    fn r6_p0_7_watch_validator_catches_missing_delete_in_incomplete_stream_prefix() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "vx".to_owned(),
                rv: 1,
            },
        );
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 10,
                output: KvOutput::Deleted {
                    prev_rv: Some(1),
                    prev_value: Some("vx".to_owned()),
                },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Create {
                    key: "y".to_owned(),
                    value: "vy".to_owned(),
                },
                call: 30,
                output: KvOutput::Created { rv: 5 },
                return_: 40,
            },
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "y".to_owned(),
            LiveEntry {
                value: "vy".to_owned(),
                rv: 5,
            },
        );
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "timed-out-watch".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("y".to_owned()),
                value: Some("vy".to_owned()),
                rv: 5,
                initial_events_end: false,
                recv_ns: 35,

                ..Default::default()
            }],
            completed_cleanly: false,
            required_fence_rv: Some(6),
            termination: WatchTermination::DriverDeadline,
            ..Default::default()
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream),
                &ops,
                1,
                &initial,
                6,
                &final_live,
            )
            .expect_err("incomplete stream missing DELETED x before ADDED y@5 must fail");
        assert!(
            errs.iter().any(|e| e.kind == WatchViolationKind::MissedEvent
                && e.key.as_deref() == Some("x")),
            "expected proved MissedEvent for x, got {errs:?}"
        );

        // Nearest inconclusive-only case: Delete(x) overlaps Create(y)@5, so
        // it may legally commit at RV 6 after the stream timed out at RV 5.
        let mut ops_overlap = ops;
        ops_overlap[0].return_ = 50;
        let errs_overlap = WatchValidator::default()
            .validate_with_baseline(&[stream], &ops_overlap, 1, &initial, 6, &final_live)
            .expect_err("incomplete stream must still report IncompleteCoverage");
        assert!(
            errs_overlap
                .iter()
                .all(|e| e.kind == WatchViolationKind::IncompleteCoverage),
            "overlapping Delete after timed-out watch prefix must not be flagged as MissedEvent: {errs_overlap:?}"
        );
    }

    // R6 finding 9 (WatchValidator half): UID continuity on MODIFIED/DELETED,
    // cross-watch UID agreement, op_uids and final_uids matching.
    #[test]
    fn r6_p0_9_uid_continuity_catches_wrong_uid_modified_and_accepts_matching_uids() {
        let (ops, final_live) = sample_crud_ops();
        let make_stream = |mod_uid: &str| WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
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
                    uid: Some("uid-a".to_owned()),
                    rv: 2,
                    initial_events_end: false,
                    recv_ns: 15,
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("k1".to_owned()),
                    value: Some("v2".to_owned()),
                    uid: Some(mod_uid.to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 35,
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(3),
            ..Default::default()
        };
        let mut op_uids = BTreeMap::new();
        op_uids.insert(0, "uid-a".to_owned());
        op_uids.insert(1, "uid-a".to_owned());
        let mut final_uids = BTreeMap::new();
        final_uids.insert("k1".to_owned(), "uid-a".to_owned());
        let ctx = WatchValidationContext {
            witness: None,
            op_uids: Some(&op_uids),
            final_uids: Some(&final_uids),
            ..Default::default()
        };

        // Wrong UID on MODIFIED is caught!
        let bad = make_stream("uid-foreign");
        let errs = WatchValidator::default()
            .validate_with_context(&[bad], &ops, 1, &BTreeMap::new(), 3, &final_live, ctx)
            .expect_err("wrong UID on MODIFIED must fail");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::IllegalStateTransition),
            "expected IllegalStateTransition for UID change on MODIFIED, got {errs:?}"
        );

        // Matching UID passes cleanly.
        let good = make_stream("uid-a");
        let ok = WatchValidator::default().validate_with_context(
            &[good],
            &ops,
            1,
            &BTreeMap::new(),
            3,
            &final_live,
            ctx,
        );
        assert!(ok.is_ok(), "matching UIDs must pass: {ok:?}");
    }

    // R6 finding 10: two ambiguous Creates producing x=v@2 and (after Delete@3)
    // x=v@4 observed by both Gets and a complete watch must pass WatchValidator,
    // both standalone and with a shared KV witness; omitting the second ADDED
    // must fail with MissedEvent.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r6_p0_10_repeated_value_ambiguous_creates_pass_with_complete_watch() {
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "v".to_owned(),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Get {
                    key: "x".to_owned(),
                    mode: crate::kv_model::GetRvMode::Quorum,
                },
                call: 25,
                output: KvOutput::Found {
                    value: "v".to_owned(),
                    rv: 2,
                },
                return_: 30,
            },
            Operation {
                id: 2,
                client_id: 0,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 35,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v".to_owned()),
                },
                return_: 40,
            },
            Operation {
                id: 3,
                client_id: 0,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "v".to_owned(),
                },
                call: 45,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 55,
            },
            Operation {
                id: 4,
                client_id: 1,
                input: KvInput::Get {
                    key: "x".to_owned(),
                    mode: crate::kv_model::GetRvMode::Quorum,
                },
                call: 60,
                output: KvOutput::Found {
                    value: "v".to_owned(),
                    rv: 4,
                },
                return_: 65,
            },
        ];
        let mut final_live = BTreeMap::new();
        final_live.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v".to_owned(),
                rv: 4,
            },
        );
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "complete-watch".to_owned(),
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
                    recv_ns: 22,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: Some("v".to_owned()),
                    rv: 3,
                    initial_events_end: false,
                    recv_ns: 38,

                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("x".to_owned()),
                    value: Some("v".to_owned()),
                    rv: 4,
                    initial_events_end: false,
                    recv_ns: 52,

                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(4),
            ..Default::default()
        };
        let res = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&stream),
            &ops,
            1,
            &BTreeMap::new(),
            4,
            &final_live,
        );
        assert!(
            res.is_ok(),
            "repeated-value ambiguous Creates with complete watch must pass: {res:?}"
        );

        // With shared KV witness as well:
        let model = crate::kv_model::KvModel::with_initial(1, BTreeMap::new())
            .with_history_hints(&ops, std::slice::from_ref(&stream));
        let (kv_res, steps) = crate::porcupine::check_operations_with_witness(
            &model,
            &ops,
            &crate::porcupine::CheckConfig::default(),
        );
        assert!(kv_res.is_linearizable(), "{kv_res:?}");
        let witness = model.extract_witness(&ops, &steps.unwrap());
        let ctx = WatchValidationContext {
            witness: Some(&witness),
            ..Default::default()
        };
        let res_w = WatchValidator::default().validate_with_context(
            std::slice::from_ref(&stream),
            &ops,
            1,
            &BTreeMap::new(),
            4,
            &final_live,
            ctx,
        );
        assert!(res_w.is_ok(), "shared witness must pass too: {res_w:?}");

        // Nearest invalid case: omitting the second ADDED x=v@4 while
        // claiming a bookmark at RV 4 must be caught as MissedEvent.
        let mut missing_second = stream;
        missing_second.events.pop();
        missing_second.events.push(RecordedWatchEvent {
            kind: WatchEventKind::Bookmark,
            rv: 4,
            recv_ns: 58,
            ..Default::default()
        });
        let errs = WatchValidator::default()
            .validate_with_baseline(&[missing_second], &ops, 1, &BTreeMap::new(), 4, &final_live)
            .expect_err("omitting second ADDED x=v@4 must fail");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::MissedEvent),
            "expected MissedEvent for omitted second ADDED@4, got {errs:?}"
        );
    }

    // R7 P1-5: Public watch validation must validate BOTH Exact(fence) AND the
    // final List observation against the same history (never skipping final
    // List convergence when Exact(5) matched or a witness was supplied).
    #[test]
    fn r7_p1_5_public_watch_validation_checks_both_exact_fence_and_final_list() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let mut snap5 = initial.clone();
        snap5.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        // No Delete at all, yet final List at RV 6 omits `x`!
        let mut final_missing_x = BTreeMap::new();
        final_missing_x.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        let ops_with_exact = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Exact(5),
                },
                call: 20,
                output: KvOutput::ListOk {
                    list_rv: 5,
                    items: snap5.clone(),
                },
                return_: 25,
            },
        ];
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 5,
                recv_ns: 12,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };

        // (a) With matching Exact(5), missing x in final List at RV 6 (no Delete)
        //     must still fail with FinalStateMismatch!
        let errs_exact = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream),
                &ops_with_exact,
                4,
                &initial,
                6,
                &final_missing_x,
            )
            .expect_err("matching Exact(5) must NOT skip final List convergence at RV 6");
        assert!(
            errs_exact
                .iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs_exact:?}"
        );

        // (b) Without Exact(5), supplying a KV witness that only matches RV 5
        //     (and still has `x` at RV 6) must ALSO reject final List lacking `x`!
        let ops_no_exact = vec![ops_with_exact[0].clone()];
        let model = crate::kv_model::KvModel::with_initial(4, initial.clone())
            .with_history_hints(&ops_no_exact, std::slice::from_ref(&stream));
        let (res, steps) = crate::porcupine::check_operations_with_witness(
            &model,
            &ops_no_exact,
            &crate::porcupine::CheckConfig::default(),
        );
        assert!(res.is_linearizable(), "{res:?}");
        let witness = model.extract_witness(&ops_no_exact, &steps.unwrap());
        let errs_witness = WatchValidator::default()
            .validate_with_context(
                &[stream],
                &ops_no_exact,
                4,
                &initial,
                6,
                &final_missing_x,
                WatchValidationContext {
                    witness: Some(&witness),
                    ..Default::default()
                },
            )
            .expect_err("witness matching RV 5 must still reject final List lacking x at RV 6");
        assert!(
            errs_witness
                .iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch with witness, got {errs_witness:?}"
        );
    }

    // R7 P1-6: Standalone late-commit search must include mandatory late commits
    // and their occupied revisions, AND admit definite Deletes after the fence.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r7_p1_6_standalone_search_respects_mandatory_commits_and_post_fence_definite_deletes() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 5,
                recv_ns: 12,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let mut final_only_drain = BTreeMap::new();
        final_only_drain.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );

        // (a) Mandatory Update(x) at RV 6 + ambiguous Delete(x) cannot leave x
        //     absent at final_rv=6 (Update occupies RV 6, leaving no RV for Delete).
        let ops_mandatory = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 16,
                output: KvOutput::Updated { rv: 6 },
                return_: 20,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 16,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 25,
            },
        ];
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream),
                &ops_mandatory,
                4,
                &initial,
                6,
                &final_only_drain,
            )
            .expect_err(
                "mandatory Update at RV 6 prevents ambiguous Delete from removing x at RV 6",
            );
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        // With final_rv=7, Update at 6 followed by ambiguous Delete at 7 IS legal.
        let ok_7 = WatchValidator::default().validate_with_baseline(
            std::slice::from_ref(&stream),
            &ops_mandatory,
            4,
            &initial,
            7,
            &final_only_drain,
        );
        assert!(
            ok_7.is_ok(),
            "Update@6 + ambiguous Delete@7 must be legal at final_rv=7: {ok_7:?}"
        );

        // (b) Definite acknowledged Delete invoked AFTER fence 5 can legally
        //     remove x at RV 6.
        let ops_def_del = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: Some(2),
                },
                call: 20,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 25,
            },
        ];
        let ok_def = WatchValidator::default().validate_with_baseline(
            &[stream],
            &ops_def_del,
            4,
            &initial,
            6,
            &final_only_drain,
        );
        assert!(
            ok_def.is_ok(),
            "definite Delete invoked after fence 5 must legally remove x at RV 6: {ok_def:?}"
        );
    }

    // R7 P1-7: Spending the very last search node on an exhaustive contradiction
    // must return FinalStateMismatch, NOT SearchBudgetExhausted.
    #[test]
    fn r7_p1_7_last_search_node_exhaustive_contradiction_not_budget_exhausted() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 2,
                    value: "v2".to_owned(),
                },
                call: 16,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            },
        ];
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 5,
                recv_ns: 12,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let mut final_only_drain = BTreeMap::new();
        final_only_drain.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        let validator = WatchValidator::new(WatchValidatorConfig {
            late_chain_node_budget: 1,
            ..WatchValidatorConfig::default()
        });
        let errs = validator
            .validate_with_baseline(&[stream], &ops, 4, &initial, 6, &final_only_drain)
            .expect_err("single Update cannot explain missing x");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );
        assert!(
            !errs
                .iter()
                .any(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
            "exhaustive contradiction on last node must NOT downgrade to SearchBudgetExhausted: {errs:?}"
        );
    }

    // R7 P0-8: Corrupt WatchList initial event (wrong value or wrong UID)
    // followed by DriverDeadline before initial-events-end bookmark must emit
    // InvalidWatchListInitialEvent (Violation), NOT only IncompleteCoverage.
    #[test]
    fn r7_p0_8_corrupt_watchlist_initial_event_not_downgraded_on_deadline() {
        let mut baseline = BTreeMap::new();
        baseline.insert(
            "seed".to_owned(),
            LiveEntry {
                value: "seed-ok".to_owned(),
                rv: 2,
            },
        );
        let mut baseline_uids = BTreeMap::new();
        baseline_uids.insert("seed".to_owned(), "uid-seed-real".to_owned());

        // (a) Corrupt value on pre-worker WatchList initial ADDED before DriverDeadline.
        let bad_val_stream = WatchStreamRecord {
            watch_id: 1,
            label: "w1-watchlist".to_owned(),
            start_rv: 2,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(baseline.clone()),
            initial_uids: baseline_uids.clone(),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("seed".to_owned()),
                value: Some("seed-CORRUPT".to_owned()),
                uid: Some("uid-seed-real".to_owned()),
                rv: 2,
                recv_ns: 5,
                ..Default::default()
            }],
            completed_cleanly: false,
            required_fence_rv: Some(3),
            termination: WatchTermination::DriverDeadline,
            ..Default::default()
        };
        let errs_val = WatchValidator::default()
            .validate_with_baseline(&[bad_val_stream], &[], 2, &baseline, 2, &baseline)
            .expect_err("corrupt initial value must fail");
        assert!(
            errs_val
                .iter()
                .any(|e| e.kind == WatchViolationKind::InvalidWatchListInitialEvent),
            "corrupt WatchList initial value before DriverDeadline must emit InvalidWatchListInitialEvent: {errs_val:?}"
        );

        // (b) Substituted UID on pre-worker WatchList initial ADDED before DriverDeadline.
        let bad_uid_stream = WatchStreamRecord {
            watch_id: 1,
            label: "w1-watchlist".to_owned(),
            start_rv: 2,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(baseline.clone()),
            initial_uids: baseline_uids,
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("seed".to_owned()),
                value: Some("seed-ok".to_owned()),
                uid: Some("uid-seed-FAKE".to_owned()),
                rv: 2,
                recv_ns: 5,
                ..Default::default()
            }],
            completed_cleanly: false,
            required_fence_rv: Some(3),
            termination: WatchTermination::DriverDeadline,
            ..Default::default()
        };
        let errs_uid = WatchValidator::default()
            .validate_with_baseline(&[bad_uid_stream], &[], 2, &baseline, 2, &baseline)
            .expect_err("corrupt initial UID must fail");
        assert!(
            errs_uid
                .iter()
                .any(|e| e.kind == WatchViolationKind::InvalidWatchListInitialEvent),
            "corrupt WatchList initial UID before DriverDeadline must emit InvalidWatchListInitialEvent: {errs_uid:?}"
        );
    }

    // R7 P1-12: Unchanged object UID in final List must be compared against
    // watch's known UID even when unrelated activity advances final_rv > fence_rv.
    #[test]
    fn r7_p1_12_unchanged_object_uid_compared_when_final_rv_exceeds_fence_rv() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "seed".to_owned(),
            LiveEntry {
                value: "seed-v".to_owned(),
                rv: 2,
            },
        );
        let mut initial_uids = BTreeMap::new();
        initial_uids.insert("seed".to_owned(), "uid-seed-real".to_owned());

        let ops = vec![Operation {
            id: 0,
            client_id: 0,
            input: KvInput::Create {
                key: "drain".to_owned(),
                value: "d".to_owned(),
            },
            call: 10,
            output: KvOutput::Created { rv: 5 },
            return_: 15,
        }];
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 2,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            initial_uids,
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                uid: Some("uid-drain".to_owned()),
                rv: 5,
                recv_ns: 12,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let mut final_live = initial.clone();
        final_live.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        let mut final_uids = BTreeMap::new();
        final_uids.insert("seed".to_owned(), "uid-seed-SUBSTITUTED".to_owned());
        final_uids.insert("drain".to_owned(), "uid-drain".to_owned());

        let errs = WatchValidator::default()
            .validate_with_context(
                &[stream],
                &ops,
                2,
                &initial,
                6, // final_rv > fence_rv (5) due to unrelated activity
                &final_live,
                WatchValidationContext {
                    final_uids: Some(&final_uids),
                    ..Default::default()
                },
            )
            .expect_err(
                "UID substitution on unchanged seed@2 must fail even when final_rv > fence_rv",
            );
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch for substituted UID at final_rv > fence_rv, got {errs:?}"
        );
    }

    // R7 P1-14: An expired WatchValidationContext::deadline must return
    // SearchBudgetExhausted (never Ok) while preserving already-proved violations.
    #[test]
    fn r7_p1_14_watch_validation_deadline_returns_inconclusive_and_preserves_violations() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let expired = Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(Instant::now);

        let ok_stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 2,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: Vec::new(),
            completed_cleanly: true,
            required_fence_rv: Some(2),
            ..Default::default()
        };
        let errs = WatchValidator::default()
            .validate_with_context(
                std::slice::from_ref(&ok_stream),
                &[],
                2,
                &initial,
                2,
                &initial,
                WatchValidationContext {
                    deadline: Some(expired),
                    ..Default::default()
                },
            )
            .expect_err("expired deadline must NOT return Ok");
        assert!(
            errs.iter()
                .all(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
            "expected only SearchBudgetExhausted on expired clean stream, got {errs:?}"
        );

        let mut bad_stream = ok_stream;
        bad_stream.protocol_issues.push(WatchProtocolIssue {
            kind: WatchViolationKind::ProtocolViolation,
            event_index: Some(0),
            key: None,
            rv: None,
            message: "malformed frame".to_owned(),
        });
        let errs_bad = WatchValidator::default()
            .validate_with_context(
                &[bad_stream],
                &[],
                2,
                &initial,
                2,
                &initial,
                WatchValidationContext {
                    deadline: Some(expired),
                    ..Default::default()
                },
            )
            .expect_err("expired deadline must preserve already-proved violation");
        assert!(
            errs_bad
                .iter()
                .any(|e| e.kind == WatchViolationKind::ProtocolViolation),
            "already-proved ProtocolViolation must survive expired deadline: {errs_bad:?}"
        );
    }

    // R8 P1-2: A definite Delete called after fence 5 and acknowledged before
    // final List MUST be reflected in final List (unless superseded by a later
    // Create), regardless of whether its predecessor `x@2` was pre-fence!
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r8_p1_2_standalone_post_fence_definite_delete_must_be_reflected_in_final_list() {
        let mut initial = BTreeMap::new();
        initial.insert(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        );
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 5,
                recv_ns: 12,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let mut stale_final_with_x = initial.clone();
        stale_final_with_x.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );

        // Both preconditioned (prev_rv=Some(2)) AND unpreconditioned (prev_rv=None)
        // definite Deletes acknowledged before final List must reject stale `x@2`.
        for (precond, prev_rv, prev_val) in [
            (Some(2), Some(2), Some("v1".to_owned())),
            (None, None, None),
        ] {
            let ops = vec![
                Operation {
                    id: 0,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "drain".to_owned(),
                        value: "d".to_owned(),
                    },
                    call: 10,
                    output: KvOutput::Created { rv: 5 },
                    return_: 15,
                },
                Operation {
                    id: 1,
                    client_id: 1,
                    input: KvInput::Delete {
                        key: "x".to_owned(),
                        precondition_rv: precond,
                    },
                    call: 20,
                    output: KvOutput::Deleted {
                        prev_rv,
                        prev_value: prev_val,
                    },
                    return_: 25,
                },
                Operation {
                    id: 2,
                    client_id: 0,
                    input: KvInput::List {
                        mode: ListRvMode::Quorum,
                    },
                    call: 30,
                    output: KvOutput::ListOk {
                        list_rv: 6,
                        items: stale_final_with_x.clone(),
                    },
                    return_: 35,
                },
            ];
            let errs = WatchValidator::default()
                .validate_with_baseline(
                    std::slice::from_ref(&stream),
                    &ops,
                    4,
                    &initial,
                    6,
                    &stale_final_with_x,
                )
                .expect_err("acknowledged post-fence Delete cannot leave x@2 in final List");
            assert!(
                errs.iter()
                    .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
                "precond={precond:?}: expected FinalStateMismatch, got {errs:?}"
            );
        }

        // Nearest valid control: final List reflects the Delete (only `drain@5` remains).
        let mut clean_final = BTreeMap::new();
        clean_final.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        let ops_ok = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: Some(2),
                },
                call: 20,
                output: KvOutput::Deleted {
                    prev_rv: Some(2),
                    prev_value: Some("v1".to_owned()),
                },
                return_: 25,
            },
            Operation {
                id: 2,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 6,
                    items: clean_final.clone(),
                },
                return_: 35,
            },
        ];
        assert!(
            WatchValidator::default()
                .validate_with_baseline(&[stream], &ops_ok, 4, &initial, 6, &clean_final)
                .is_ok(),
            "post-fence Delete reflected in final List must pass"
        );
    }

    // R8 P1-3: Standalone must NOT skip a read-confirmed RV on key `b` when a
    // definite write on a DIFFERENT key `a` claims the same RV number.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r8_p1_3_standalone_detects_cross_key_duplicate_rv_on_read_confirmed_write() {
        let initial = BTreeMap::new();
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some("drain".to_owned()),
                value: Some("d".to_owned()),
                rv: 5,
                recv_ns: 12,
                ..Default::default()
            }],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let mut final_only_a = BTreeMap::new();
        final_only_a.insert(
            "drain".to_owned(),
            LiveEntry {
                value: "d".to_owned(),
                rv: 5,
            },
        );
        final_only_a.insert(
            "a".to_owned(),
            LiveEntry {
                value: "va".to_owned(),
                rv: 6,
            },
        );

        let ops_dup = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Create {
                    key: "a".to_owned(),
                    value: "va".to_owned(),
                },
                call: 16,
                output: KvOutput::Created { rv: 6 },
                return_: 20,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Create {
                    key: "b".to_owned(),
                    value: "vb".to_owned(),
                },
                call: 16,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 22,
            },
            Operation {
                id: 3,
                client_id: 3,
                input: KvInput::Get {
                    key: "b".to_owned(),
                    mode: crate::kv_model::GetRvMode::Quorum,
                },
                call: 23,
                output: KvOutput::Found {
                    value: "vb".to_owned(),
                    rv: 6,
                },
                return_: 25,
            },
            Operation {
                id: 4,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 6,
                    items: final_only_a.clone(),
                },
                return_: 35,
            },
        ];
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream),
                &ops_dup,
                4,
                &initial,
                6,
                &final_only_a,
            )
            .expect_err("Create(a)@6 + Get(b)@6 after ambiguous Create(b) must fail");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch for conflicting RV 6 on keys a and b, got {errs:?}"
        );

        // Nearest valid control: b committed at distinct RV 7 and appears in final List@7.
        let mut final_ab = final_only_a;
        final_ab.insert(
            "b".to_owned(),
            LiveEntry {
                value: "vb".to_owned(),
                rv: 7,
            },
        );
        let mut ops_ok = ops_dup;
        ops_ok[3].output = KvOutput::Found {
            value: "vb".to_owned(),
            rv: 7,
        };
        ops_ok[4].output = KvOutput::ListOk {
            list_rv: 7,
            items: final_ab.clone(),
        };
        assert!(
            WatchValidator::default()
                .validate_with_baseline(&[stream], &ops_ok, 4, &initial, 7, &final_ab)
                .is_ok(),
            "distinct RVs a@6 and b@7 must pass"
        );
    }

    // R8 P1-6: Expired validation MUST preserve recorded terminal stream errors
    // (`WatchTermination::ServerError`, 403/500 resume failures) alongside
    // `protocol_issues` rather than downgrading them to mere `SearchBudgetExhausted`.
    #[test]
    fn r8_p1_6_expired_validation_preserves_terminal_server_error() {
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: Vec::new(),
            completed_cleanly: false,
            required_fence_rv: Some(5),
            termination: WatchTermination::ServerError,
            protocol_issues: Vec::new(),
            ..Default::default()
        };
        let expired = Instant::now().checked_sub(std::time::Duration::from_millis(1));
        let errs = WatchValidator::default()
            .validate_with_context(
                &[stream],
                &[],
                1,
                &BTreeMap::new(),
                5,
                &BTreeMap::new(),
                WatchValidationContext {
                    deadline: expired,
                    ..WatchValidationContext::default()
                },
            )
            .expect_err("expired ServerError stream must fail");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::IncompleteCoverage),
            "terminal ServerError must remain IncompleteCoverage (proved violation for ServerError) even when deadline expired: {errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
            "expired deadline should also report SearchBudgetExhausted: {errs:?}"
        );
    }

    // R8 P1-7: Event-matching and cross-watch scan loops must check the deadline
    // periodically so a 1,500-op history bounds its latency cleanly under a tight deadline.
    #[test]
    fn r8_p1_7_large_history_respects_tight_deadline_in_event_matching_and_cross_watch() {
        let n = 1500usize;
        let mut ops = Vec::with_capacity(n);
        let mut events = Vec::with_capacity(n);
        let mut final_live = BTreeMap::new();
        for i in 0..n {
            let key = format!("k{i}");
            let value = format!("v{i}");
            let rv = (i as u64) + 2;
            ops.push(Operation {
                id: i,
                client_id: 0,
                input: KvInput::Create {
                    key: key.clone(),
                    value: value.clone(),
                },
                call: (i as u64) * 10 + 1,
                output: KvOutput::Created { rv },
                return_: (i as u64) * 10 + 5,
            });
            events.push(RecordedWatchEvent {
                kind: WatchEventKind::Added,
                key: Some(key.clone()),
                value: Some(value.clone()),
                uid: Some(format!("uid-{i}")),
                rv,
                initial_events_end: false,
                recv_ns: (i as u64) * 10 + 3,
            });
            final_live.insert(key, LiveEntry { value, rv });
        }
        let final_rv = (n as u64) + 1;
        let s0 = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: events.clone(),
            completed_cleanly: true,
            required_fence_rv: Some(final_rv),
            ..Default::default()
        };
        let s1 = WatchStreamRecord {
            watch_id: 1,
            label: "w1".to_owned(),
            events,
            ..s0.clone()
        };
        let budget = std::time::Duration::from_millis(20);
        let started = Instant::now();
        let errs = WatchValidator::default()
            .validate_with_context(
                &[s0, s1],
                &ops,
                1,
                &BTreeMap::new(),
                final_rv,
                &final_live,
                WatchValidationContext {
                    deadline: Some(started + budget),
                    ..WatchValidationContext::default()
                },
            )
            .expect_err("1,500-op history under 20ms deadline must hit SearchBudgetExhausted");
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(45),
            "1,500-op validation with 20ms deadline overshot badly: elapsed={elapsed:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
            "expected SearchBudgetExhausted on tight deadline, got {errs:?}"
        );
    }

    fn r9_get(
        id: usize,
        key: &str,
        value: &str,
        rv: u64,
        call: u64,
    ) -> Operation<KvInput, KvOutput> {
        Operation {
            id,
            client_id: id,
            input: KvInput::Get {
                key: key.to_owned(),
                mode: crate::kv_model::GetRvMode::Quorum,
            },
            call,
            output: KvOutput::Found {
                value: value.to_owned(),
                rv,
            },
            return_: call + 1,
        }
    }

    // R9 P1-2: a definite status-only Delete acknowledged after fence 5 and
    // before the final quorum List must be reflected in that List even when
    // the stream received a later bookmark (rv=8) after the Delete returned.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r9_p1_2_definite_post_fence_delete_with_intervening_bookmark_rejected_if_live_in_final_list()
    {
        let initial: BTreeMap<String, LiveEntry> = BTreeMap::from([(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        )]);
        let drain = LiveEntry {
            value: "d".to_owned(),
            rv: 5,
        };
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("drain".to_owned()),
                    value: Some("d".to_owned()),
                    rv: 5,
                    recv_ns: 12,
                    ..Default::default()
                },
                // Progress bookmark received AFTER the Delete returned.
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    rv: 8,
                    recv_ns: 27,
                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let ops_for = |final_items: &BTreeMap<String, LiveEntry>| {
            vec![
                Operation {
                    id: 0,
                    client_id: 0,
                    input: KvInput::Create {
                        key: "drain".to_owned(),
                        value: "d".to_owned(),
                    },
                    call: 10,
                    output: KvOutput::Created { rv: 5 },
                    return_: 15,
                },
                // Status-only success: no predecessor RV or value.
                Operation {
                    id: 1,
                    client_id: 1,
                    input: KvInput::Delete {
                        key: "x".to_owned(),
                        precondition_rv: None,
                    },
                    call: 20,
                    output: KvOutput::Deleted {
                        prev_rv: None,
                        prev_value: None,
                    },
                    return_: 25,
                },
                Operation {
                    id: 2,
                    client_id: 0,
                    input: KvInput::List {
                        mode: ListRvMode::Quorum,
                    },
                    call: 30,
                    output: KvOutput::ListOk {
                        list_rv: 9,
                        items: final_items.clone(),
                    },
                    return_: 35,
                },
            ]
        };

        let mut stale_final = initial.clone();
        stale_final.insert("drain".to_owned(), drain.clone());
        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream),
                &ops_for(&stale_final),
                4,
                &initial,
                9,
                &stale_final,
            )
            .expect_err("acknowledged post-fence Delete cannot leave x@2 in final List at rv=9");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        // Nearest valid control: the final List reflects the Delete.
        let clean_final = BTreeMap::from([("drain".to_owned(), drain)]);
        let res = WatchValidator::default().validate_with_baseline(
            &[stream],
            &ops_for(&clean_final),
            4,
            &initial,
            9,
            &clean_final,
        );
        assert!(
            res.is_ok(),
            "Delete reflected in final List must pass: {res:?}"
        );
    }

    // R9 P1-3: a WatchList `initial-events-end` bookmark at rv=5 after a
    // progress bookmark at rv=10 regresses; it must not certify fence 10.
    #[test]
    fn r9_p1_3_regressing_initial_events_end_bookmark_rejected() {
        let initial: BTreeMap<String, LiveEntry> = BTreeMap::from([(
            "x".to_owned(),
            LiveEntry {
                value: "v1".to_owned(),
                rv: 2,
            },
        )]);
        let initial_added = RecordedWatchEvent {
            kind: WatchEventKind::Added,
            key: Some("x".to_owned()),
            value: Some("v1".to_owned()),
            rv: 2,
            recv_ns: 5,
            ..Default::default()
        };
        let progress = RecordedWatchEvent {
            kind: WatchEventKind::Bookmark,
            rv: 10,
            recv_ns: 6,
            ..Default::default()
        };
        let end = RecordedWatchEvent {
            kind: WatchEventKind::Bookmark,
            rv: 5,
            initial_events_end: true,
            recv_ns: 7,
            ..Default::default()
        };
        let stream_with = |events: Vec<RecordedWatchEvent>| WatchStreamRecord {
            watch_id: 0,
            label: "watchlist".to_owned(),
            start_rv: 4,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events,
            completed_cleanly: true,
            required_fence_rv: Some(10),
            ..Default::default()
        };

        let bad = stream_with(vec![initial_added.clone(), progress.clone(), end.clone()]);
        let errs = WatchValidator::default()
            .validate_with_baseline(&[bad], &[], 4, &initial, 10, &initial)
            .expect_err("initial-events-end rv=5 after progress bookmark rv=10 must fail");
        assert!(
            errs.iter().any(|e| matches!(
                e.kind,
                WatchViolationKind::RegressingBookmark | WatchViolationKind::IncompleteCoverage
            )),
            "expected RegressingBookmark/IncompleteCoverage, got {errs:?}"
        );

        // Nearest valid control: end bookmark at 5, then the progress bookmark at 10.
        let progress_after = RecordedWatchEvent {
            recv_ns: 8,
            ..progress
        };
        let ok = stream_with(vec![initial_added, end, progress_after]);
        let res =
            WatchValidator::default().validate_with_baseline(&[ok], &[], 4, &initial, 10, &initial);
        assert!(
            res.is_ok(),
            "non-regressing WatchList bookmarks must pass: {res:?}"
        );
    }

    // R9 P1-4: 2,500 ambiguous Updates of one `(key, value)` plus 2,500 reads
    // confirming distinct RVs of it must not rebuild the read-confirmed set per
    // Update (O(U * R)); a 5 ms budget is honoured promptly.
    #[test]
    fn r9_p1_4_crud_reconciliation_2500_ambiguous_updates_respects_deadline() {
        let n = 2500usize;
        let initial: BTreeMap<String, LiveEntry> = BTreeMap::from([(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 1,
            },
        )]);
        let mut ops = Vec::with_capacity(2 * n);
        for i in 0..n {
            ops.push(Operation {
                id: i,
                client_id: i,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 1,
                    value: "v".to_owned(),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            });
        }
        for i in 0..n {
            ops.push(r9_get(n + i, "x", "v", (i as u64) + 2, 30 + (i as u64) * 2));
        }
        let stream = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 1,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: Vec::new(),
            completed_cleanly: true,
            required_fence_rv: None,
            ..Default::default()
        };
        let budget = std::time::Duration::from_millis(5);
        let started = Instant::now();
        let res = WatchValidator::default().validate_with_context(
            &[stream],
            &ops,
            1,
            &initial,
            0,
            &BTreeMap::new(),
            WatchValidationContext {
                deadline: Some(started + budget),
                ..WatchValidationContext::default()
            },
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(30),
            "2,500 ambiguous Updates + 2,500 reads overshot a 5ms budget: elapsed={elapsed:?}"
        );
        if let Err(errs) = &res {
            assert!(
                errs.iter()
                    .all(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
                "only a budget timeout may fail this valid history: {errs:?}"
            );
        }
    }

    // R10 P1-2: a successful CAS Update `x@2 -> x@6` overlapping a status-only
    // Delete of `x` (after fence RV 5), followed by watch delivery of the
    // update + bookmark 8 and a final quorum List at RV 9 still containing
    // `x@6`, has no valid ordering without an intervening Create and MUST be
    // rejected; a valid delete-then-recreate control MUST pass.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r10_p1_2_standalone_watch_rejects_dropped_overlapping_status_delete_and_allows_recreate() {
        let initial: BTreeMap<String, LiveEntry> = BTreeMap::from([(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 2,
            },
        )]);
        let drain = LiveEntry {
            value: "d".to_owned(),
            rv: 5,
        };
        let stream_bad = WatchStreamRecord {
            watch_id: 0,
            label: "w0".to_owned(),
            start_rv: 4,
            send_initial_events: false,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(initial.clone()),
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("drain".to_owned()),
                    value: Some("d".to_owned()),
                    rv: 5,
                    recv_ns: 12,
                    ..Default::default()
                },
                // Watch delivers the CAS update AFTER the status-only Delete returned.
                RecordedWatchEvent {
                    kind: WatchEventKind::Modified,
                    key: Some("x".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 6,
                    recv_ns: 26,
                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    rv: 8,
                    recv_ns: 27,
                    ..Default::default()
                },
            ],
            completed_cleanly: true,
            required_fence_rv: Some(5),
            ..Default::default()
        };
        let final_bad = BTreeMap::from([
            ("drain".to_owned(), drain.clone()),
            (
                "x".to_owned(),
                LiveEntry {
                    value: "v1".to_owned(),
                    rv: 6,
                },
            ),
        ]);
        let ops_bad = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "drain".to_owned(),
                    value: "d".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: 5 },
                return_: 15,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 2,
                    value: "v1".to_owned(),
                },
                call: 18,
                output: KvOutput::Updated { rv: 6 },
                return_: 28,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Delete {
                    key: "x".to_owned(),
                    precondition_rv: None,
                },
                call: 20,
                output: KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
                return_: 25,
            },
            Operation {
                id: 3,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 9,
                    items: final_bad.clone(),
                },
                return_: 35,
            },
        ];

        let errs = WatchValidator::default()
            .validate_with_baseline(
                std::slice::from_ref(&stream_bad),
                &ops_bad,
                4,
                &initial,
                9,
                &final_bad,
            )
            .expect_err("overlapping status-only Delete + CAS x@2->x@6 cannot leave x@6 in final List at rv=9");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch, got {errs:?}"
        );

        // Even with zero watch streams, the unbroken CAS lineage x@2 -> x@6
        // leaves no revision for the post-fence Delete.
        let errs_no_watch = WatchValidator::default()
            .validate_with_baseline(&[], &ops_bad, 4, &initial, 9, &final_bad)
            .expect_err("zero-stream validation must also reject dropped post-fence Delete");
        assert!(
            errs_no_watch
                .iter()
                .any(|e| e.kind == WatchViolationKind::FinalStateMismatch),
            "expected FinalStateMismatch with zero streams, got {errs_no_watch:?}"
        );

        // Valid control 1: Delete at rv=6, then Create x=v1@7 (both seen by watch
        // before bookmark 8), final quorum List at rv=9 holds x=v1@7.
        let stream_recreate_in_watch = WatchStreamRecord {
            events: vec![
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("drain".to_owned()),
                    value: Some("d".to_owned()),
                    rv: 5,
                    recv_ns: 12,
                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Deleted,
                    key: Some("x".to_owned()),
                    value: Some("v0".to_owned()),
                    rv: 6,
                    recv_ns: 24,
                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Added,
                    key: Some("x".to_owned()),
                    value: Some("v1".to_owned()),
                    rv: 7,
                    recv_ns: 26,
                    ..Default::default()
                },
                RecordedWatchEvent {
                    kind: WatchEventKind::Bookmark,
                    rv: 8,
                    recv_ns: 27,
                    ..Default::default()
                },
            ],
            ..stream_bad.clone()
        };
        let final_recreate_in_watch = BTreeMap::from([
            ("drain".to_owned(), drain.clone()),
            (
                "x".to_owned(),
                LiveEntry {
                    value: "v1".to_owned(),
                    rv: 7,
                },
            ),
        ]);
        let ops_recreate_in_watch = vec![
            ops_bad[0].clone(),
            ops_bad[2].clone(),
            Operation {
                id: 4,
                client_id: 1,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 21,
                output: KvOutput::Created { rv: 7 },
                return_: 28,
            },
            Operation {
                id: 5,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 9,
                    items: final_recreate_in_watch.clone(),
                },
                return_: 35,
            },
        ];
        let res_in_watch = WatchValidator::default().validate_with_baseline(
            &[stream_recreate_in_watch],
            &ops_recreate_in_watch,
            4,
            &initial,
            9,
            &final_recreate_in_watch,
        );
        assert!(
            res_in_watch.is_ok(),
            "valid delete-then-recreate in watch window must pass: {res_in_watch:?}"
        );

        // Valid control 2: CAS Update x@2->x@6 + bookmark 8 in watch, then
        // overlapping status-only Delete commits at rv=9 and Create x=v2@10
        // commits before final quorum List at rv=10.
        let final_recreate_late = BTreeMap::from([
            ("drain".to_owned(), drain),
            (
                "x".to_owned(),
                LiveEntry {
                    value: "v2".to_owned(),
                    rv: 10,
                },
            ),
        ]);
        let ops_recreate_late = vec![
            ops_bad[0].clone(),
            ops_bad[1].clone(),
            ops_bad[2].clone(),
            Operation {
                id: 4,
                client_id: 3,
                input: KvInput::Create {
                    key: "x".to_owned(),
                    value: "v2".to_owned(),
                },
                call: 26,
                output: KvOutput::Created { rv: 10 },
                return_: 29,
            },
            Operation {
                id: 5,
                client_id: 0,
                input: KvInput::List {
                    mode: ListRvMode::Quorum,
                },
                call: 30,
                output: KvOutput::ListOk {
                    list_rv: 10,
                    items: final_recreate_late.clone(),
                },
                return_: 35,
            },
        ];
        let res_late = WatchValidator::default().validate_with_baseline(
            &[stream_bad],
            &ops_recreate_late,
            4,
            &initial,
            10,
            &final_recreate_late,
        );
        assert!(
            res_late.is_ok(),
            "valid post-bookmark delete-then-recreate must pass: {res_late:?}"
        );
    }

    // R10 P1-3: with zero streams and an already-expired deadline, a large
    // single-pair history (plus a large List) must report SearchBudgetExhausted
    // immediately instead of building both CRUD indexes; and an active tight
    // budget inside the per-pair RV loop must also terminate promptly.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r10_p1_3_crud_indexing_large_single_pair_respects_expired_budget() {
        let n = 10_000usize;
        let initial: BTreeMap<String, LiveEntry> = BTreeMap::from([(
            "x".to_owned(),
            LiveEntry {
                value: "v0".to_owned(),
                rv: 1,
            },
        )]);
        let mut ops = Vec::with_capacity(2 * n + 1);
        for i in 0..n {
            ops.push(Operation {
                id: i,
                client_id: 0,
                input: KvInput::Update {
                    key: "x".to_owned(),
                    expected_rv: 1,
                    value: "v".to_owned(),
                },
                call: 10,
                output: KvOutput::Unknown {
                    detail: "timeout".to_owned(),
                },
                return_: 20,
            });
        }
        for i in 0..n {
            ops.push(r9_get(n + i, "x", "v", (i as u64) + 2, 30 + (i as u64)));
        }
        let mut big_items = BTreeMap::new();
        for i in 0..n {
            big_items.insert(
                format!("k{i}"),
                LiveEntry {
                    value: "v".to_owned(),
                    rv: (i as u64) + 2,
                },
            );
        }
        ops.push(Operation {
            id: 2 * n,
            client_id: 0,
            input: KvInput::List {
                mode: ListRvMode::Any,
            },
            call: 50,
            output: KvOutput::ListOk {
                list_rv: (n as u64) + 2,
                items: big_items,
            },
            return_: 60,
        });

        // 1. Zero streams + already-expired deadline: must return immediately
        //    with SearchBudgetExhausted without building CRUD indexes.
        let expired = Instant::now()
            .checked_sub(std::time::Duration::from_secs(1))
            .unwrap_or_else(Instant::now);
        let started = Instant::now();
        let errs = WatchValidator::default()
            .validate_with_context(
                &[],
                &ops,
                1,
                &initial,
                0,
                &BTreeMap::new(),
                WatchValidationContext {
                    deadline: Some(expired),
                    ..WatchValidationContext::default()
                },
            )
            .expect_err("expired deadline with zero streams must report SearchBudgetExhausted");
        let elapsed = started.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(20),
            "already-expired deadline overran indexing: elapsed={elapsed:?}"
        );
        assert!(
            errs.iter()
                .all(|e| e.kind == WatchViolationKind::SearchBudgetExhausted)
                && !errs.is_empty(),
            "expected only SearchBudgetExhausted, got {errs:?}"
        );

        // 2. Direct validate_against_crud entry with already-expired deadline
        //    also exits immediately before indexing any op or RV.
        let started_direct = Instant::now();
        let mut direct_violations = Vec::new();
        let verified = WatchValidator::default().validate_against_crud(
            &[],
            &ops,
            1,
            &initial,
            0,
            &BTreeMap::new(),
            WatchValidationContext {
                deadline: Some(expired),
                ..WatchValidationContext::default()
            },
            &BTreeSet::new(),
            &mut direct_violations,
        );
        let elapsed_direct = started_direct.elapsed();
        assert_eq!(verified, 0);
        assert!(
            elapsed_direct < std::time::Duration::from_millis(20),
            "validate_against_crud overran already-expired deadline: elapsed={elapsed_direct:?}"
        );
        assert!(
            direct_violations
                .iter()
                .any(|e| e.kind == WatchViolationKind::SearchBudgetExhausted),
            "expected SearchBudgetExhausted from validate_against_crud, got {direct_violations:?}"
        );
    }
}
