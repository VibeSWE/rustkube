//! Live HTTP / `application/vnd.kubernetes.protobuf` Kubernetes API server
//! linearizability & watch-validator driver.
//!
//! Drives any live Kubernetes API server — either an in-process `rk-apiserver`
//! bound on loopback (backed by `MvccCacher`, fault-injected stores, or a real
//! 3-voter `rk-raft-store` HA cluster) or an external Kubernetes API server
//! (such as stock `kube-apiserver` v1.37 via `--kubeconfig` or `--url`) — using
//! [`rk_client_remote::RemoteClient`] over HTTP/1.1 + HTTP/2 in both
//! `application/json` and `application/vnd.kubernetes.protobuf`.
//!
//! # Workload coverage
//! * Independently allocated per-run unique nonce in object names AND selector
//!   labels (independent of workload PRNG `seed`), pre-flight collision checks,
//!   and UID-guarded cleanup (`preconditions.uid`) that runs even on error paths.
//! * Ownership before mutation: a worker only mutates, and cleanup only
//!   deletes, an object this attempt is proven to have created (the single
//!   rule is documented on [`Ownership`]). Every `Update` and every
//!   resourceVersion-preconditioned `Delete` names a resourceVersion taken
//!   from an observation of such an object (resourceVersions are unique per
//!   write, so the request cannot apply to any other object), and every
//!   `Delete` without a resourceVersion precondition carries the owned
//!   object's UID as `preconditions.uid`, so it cannot remove a same-named
//!   replacement created by someone else.
//! * Concurrent `Create`, `Get` (quorum + `resourceVersion=0`), `List` (quorum,
//!   `resourceVersion=0`, `NotOlderThan`, and `Exact`), `Update` (optimistic
//!   concurrency CAS on `resourceVersion`), and `Delete` (with and without
//!   `preconditions.resourceVersion`).
//! * Concurrent `Watch` streams (standard watch with `allowWatchBookmarks=true`
//!   and KEP-3157 WatchList with `sendInitialEvents=true`) in JSON and Protobuf.
//! * Required seed creation and required unique drain sentinel write so every
//!   watch stream positively proves coverage of the scoped sentinel fence RV.
//! * Full verification via [`crate::porcupine::check_operations`] with joint
//!   watch-causality [`crate::kv_model::KvModel`] and [`crate::watch_validator::WatchValidator`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rk_api_core::ConfigMap;
use rk_api_meta::{ObjectMeta, Preconditions, TypeMeta};
use rk_client_api::{
    ClientError, ClientErrorKind, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteOptions, DeleteResult, GetOptions, GroupVersionResource, ListOptions, ObjectRef,
    RequestContext, ResourceVersionMatch, RkClient, UpdateOptions, WatchOptions, WatchStream,
};
use rk_client_remote::{
    RemoteClient, RemoteClientConfig, RemoteWatch, WirePreference, decode_kube_message,
    encode_kube_message,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch as tokio_watch;
use tokio::task::JoinHandle;

use crate::kv_model::{
    DEFAULT_DELETE_RETRY_BUDGET, GetRvMode, KvInput, KvModel, KvOutput, ListRvMode, LiveEntry,
};
use crate::porcupine::{CheckConfig, CheckResult, Operation, check_operations_with_witness};
use crate::rng::DstRng;
use crate::watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchProtocolIssue, WatchReport, WatchStreamRecord,
    WatchTermination, WatchValidationContext, WatchValidator, WatchValidatorConfig, WatchViolation,
    WatchViolationKind,
};

const DATA_FIELD: &str = "v";
const RUN_LABEL_KEY: &str = "rk-lincheck-run";
const ATTEMPT_ANNOTATION_KEY: &str = "rk-lincheck-attempt";
/// Annotation carrying the unpredictable nonce of the one `Create` request
/// that wrote the manifest (see [`Ownership`]).
const CREATE_NONCE_ANNOTATION_KEY: &str = "rk-lincheck-create";

static RUN_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);
static CREATE_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Allocates the nonce of one `Create` request: 128 bits nobody outside this
/// process can predict (two SipHash outputs under the standard library's
/// OS-seeded random keys), so an object can only carry it if it was written
/// by that request or copied from the object that request created.
fn allocate_create_nonce() -> String {
    use std::hash::{BuildHasher, Hasher};
    let seq = CREATE_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let word = |salt: u64| {
        let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
        hasher.write_u64(seq);
        hasher.write_u64(salt);
        hasher.finish()
    };
    format!("{:016x}{:016x}", word(1), word(2))
}

/// Allocates a globally unique lowercase hex nonce per driver invocation,
/// completely independent of [`DriverConfig::seed`].
fn allocate_run_nonce() -> String {
    let seq = RUN_NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u64, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    // SplitMix64 mixing so concurrent/rapid runs produce collision-free 12-hex-char nonces.
    let mut z = nanos
        .wrapping_add(pid.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(seq.wrapping_mul(0xBF58_476D_1CE4_E5B9));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    // Include low 16 bits of monotonic `seq` explicitly to guarantee distinctness
    // within the same process even on coarse clocks.
    let mixed = ((z & 0xFFFF_FFFF_0000) | (seq & 0xFFFF)) & 0xFFFF_FFFF_FFFF;
    format!("{mixed:012x}")
}

/// Target Kubernetes API server connection specification.
#[derive(Clone, Debug)]
pub enum TargetConfig {
    /// Direct HTTP or HTTPS API server URL (e.g. `http://127.0.0.1:6443` or
    /// `https://127.0.0.1:6443`).
    Url {
        /// Base server URL.
        url: String,
        /// Optional bearer token.
        bearer_token: Option<String>,
        /// Skip TLS server certificate verification (for self-signed control clusters).
        insecure_skip_tls_verify: bool,
    },
    /// Path to a standard Kubernetes kubeconfig YAML file (e.g. for stock
    /// `kube-apiserver` v1.37 control runs).
    KubeconfigFile(PathBuf),
    /// Inline kubeconfig YAML document.
    KubeconfigYaml(String),
}

impl TargetConfig {
    /// Convenience constructor for an unauthenticated loopback / plain-HTTP URL.
    #[must_use]
    pub fn plain_url(url: impl Into<String>) -> Self {
        Self::Url {
            url: url.into(),
            bearer_token: None,
            insecure_skip_tls_verify: false,
        }
    }

    /// Builds a [`RemoteClient`] speaking the requested [`WirePreference`].
    pub fn build_client(&self, wire: WirePreference) -> Result<RemoteClient, ClientError> {
        let mut cfg = match self {
            Self::Url {
                url,
                bearer_token,
                insecure_skip_tls_verify,
            } => {
                let mut c = RemoteClientConfig::new(url)?;
                if *insecure_skip_tls_verify {
                    c = c.with_insecure_skip_tls_verify(true);
                }
                if let Some(tok) = bearer_token {
                    c = c.with_bearer_token(tok.clone());
                }
                c
            }
            Self::KubeconfigFile(path) => load_kubeconfig_file(path)?,
            Self::KubeconfigYaml(yaml) => {
                if yaml.trim_start().starts_with('{') {
                    let converted = json_kubeconfig_to_yaml(yaml)?;
                    RemoteClientConfig::from_kubeconfig_yaml(&converted)?
                } else {
                    RemoteClientConfig::from_kubeconfig_yaml(yaml)?
                }
            }
        };
        cfg = cfg.with_wire_format(wire);
        RemoteClient::from_config(cfg)
    }
}

/// Loads a kubeconfig file in either block YAML or JSON form.
///
/// A JSON kubeconfig is converted to block YAML first; relative
/// `certificate-authority` / `client-certificate` / `client-key` paths in it
/// still resolve against the kubeconfig's own directory, exactly as they do
/// for a YAML kubeconfig.
fn load_kubeconfig_file(path: &Path) -> Result<RemoteClientConfig, ClientError> {
    let raw = std::fs::read_to_string(path).map_err(|e| {
        ClientError::invalid_argument(format!("failed to read kubeconfig {}: {e}", path.display()))
    })?;
    if raw.trim_start().starts_with('{') {
        let yaml = json_kubeconfig_to_yaml(&raw)?;
        RemoteClientConfig::from_kubeconfig_yaml_with_options(&yaml, path.parent(), None)
    } else {
        RemoteClientConfig::from_kubeconfig_file(path)
    }
}

/// Wire encoding strategy for the HTTP linearizability workload.
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum WireMode {
    /// Strictly `application/json`.
    Json,
    /// Prefer `application/vnd.kubernetes.protobuf`.
    Protobuf,
    /// Exercise BOTH `application/json` and `application/vnd.kubernetes.protobuf`
    /// concurrently across workers and watches.
    #[default]
    Mixed,
}

impl WireMode {
    /// Wire preference for a worker/watch index.
    #[must_use]
    pub const fn preference_for(self, index: usize) -> WirePreference {
        match self {
            Self::Json => WirePreference::JsonOnly,
            Self::Protobuf => WirePreference::ProtobufPreferred,
            Self::Mixed => {
                if index.is_multiple_of(2) {
                    WirePreference::JsonOnly
                } else {
                    WirePreference::ProtobufPreferred
                }
            }
        }
    }
}

/// Configuration for [`run_http_linearizability`].
#[derive(Clone, Debug)]
pub struct DriverConfig {
    /// Primary API server target (used for all writes, watches, and default reads).
    pub target: TargetConfig,
    /// Optional secondary API server targets (e.g. Raft followers serving
    /// linearizable `ReadIndex` quorum reads).
    pub secondary_read_targets: Vec<TargetConfig>,
    /// Kubernetes namespace for test `ConfigMap`s.
    pub namespace: String,
    /// Base object name prefix; combined with an independently allocated
    /// per-run nonce (`<key_prefix><nonce>-`) to isolate every run.
    pub key_prefix: String,
    /// Optional explicit run nonce override (primarily for deterministic
    /// collision-detection tests). Leave `None` in normal runs to auto-allocate
    /// a fresh unique nonce per invocation.
    pub run_nonce_override: Option<String>,
    /// Deterministic PRNG seed controlling workload generation.
    pub seed: u64,
    /// Number of concurrent CRUD/List worker tasks.
    pub workers: usize,
    /// Number of operations each worker executes.
    pub ops_per_worker: usize,
    /// Number of distinct hot keys in the keyspace.
    pub key_count: usize,
    /// Number of concurrent watch streams (0 = none, 1 = standard watch, 2+ adds
    /// KEP-3157 WatchList streams).
    pub watches: usize,
    /// Wire format mode (`Json`, `Protobuf`, or `Mixed`).
    pub wire_mode: WireMode,
    /// Whether to delete created ConfigMaps (guarded by `preconditions.uid`)
    /// after verification completes or on error.
    pub cleanup: bool,
    /// Maximum duration a watch may take to deliver the drain sentinel,
    /// measured from the moment the sentinel's resourceVersion is announced
    /// (never earlier: before that a silent stream is simply a quiet one). A
    /// stream that misses this deadline is recorded as
    /// [`WatchEnd::DriverDeadline`], which makes the run inconclusive rather
    /// than a violation.
    pub watch_drain_timeout: Duration,
    /// Server-side `timeoutSeconds` requested for every watch. When the
    /// server ends a stream (normally, at this timeout, or abnormally), the
    /// driver re-establishes it from the last resourceVersion it delivered.
    pub watch_timeout_seconds: i64,
    /// Idle time between the last worker operation and the drain sentinel
    /// (default zero). Lets a run prove that quiet watches survive.
    pub quiet_before_drain: Duration,
    /// How long cleanup waits for a `Create` whose outcome is unknown to show
    /// up on a watch before reporting it as unresolved (see [`Ownership`]).
    pub ambiguous_create_wait: Duration,
    /// Consecutive lost read-then-CAS rounds after which the server under
    /// test answers `409 Conflict` to a `Delete` whose preconditions hold
    /// (see [`KvModel::with_delete_retry_budget`]). Zero for both RustKube
    /// and stock `kube-apiserver`, where a timeout is not a conflict.
    pub delete_retry_budget: usize,
    /// Porcupine checker budget configuration. Its timeout covers watch
    /// validation and history-hint construction as well as the search.
    pub check_config: CheckConfig,
    /// Watch validator configuration.
    pub watch_validator_config: WatchValidatorConfig,
}

impl DriverConfig {
    /// Creates a sensible default configuration targeting `target`.
    #[must_use]
    pub fn new(target: TargetConfig) -> Self {
        Self {
            target,
            secondary_read_targets: Vec::new(),
            namespace: "default".to_owned(),
            key_prefix: "lincheck-".to_owned(),
            run_nonce_override: None,
            seed: 1,
            workers: 4,
            ops_per_worker: 20,
            key_count: 4,
            watches: 2,
            wire_mode: WireMode::Mixed,
            cleanup: true,
            watch_drain_timeout: Duration::from_secs(5),
            watch_timeout_seconds: 60,
            quiet_before_drain: Duration::ZERO,
            ambiguous_create_wait: Duration::from_secs(5),
            delete_retry_budget: DEFAULT_DELETE_RETRY_BUDGET,
            check_config: CheckConfig::default(),
            watch_validator_config: WatchValidatorConfig::default(),
        }
    }
}

/// Counts of negotiated wire formats observed across HTTP responses and watches.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct WireFormatCounts {
    /// Number of `application/json` responses/watch streams observed.
    pub json: usize,
    /// Number of `application/vnd.kubernetes.protobuf` responses/watch streams observed.
    pub protobuf: usize,
}

/// Operation breakdown counters recorded during a driver run.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpCounts {
    /// Total operations recorded in the linearizability history.
    pub total: usize,
    /// `Create` operations issued.
    pub create: usize,
    /// `Get` quorum (`rv=""`) operations issued.
    pub get_quorum: usize,
    /// `Get` cached (`rv="0"`) operations issued.
    pub get_any: usize,
    /// `List` quorum (`rv=""`) operations issued.
    pub list_quorum: usize,
    /// `List` cached (`rv="0"`) operations issued.
    pub list_any: usize,
    /// `List` `NotOlderThan` operations issued.
    pub list_not_older_than: usize,
    /// `List` `Exact` operations issued.
    pub list_exact: usize,
    /// `Update` CAS operations issued.
    pub update: usize,
    /// `Delete` operations issued.
    pub delete: usize,
    /// `409 Conflict` / `AlreadyExists` responses observed.
    pub conflicts: usize,
    /// `Unknown` / ambiguous write responses observed.
    pub unknown_writes: usize,
    /// Transient read errors observed.
    pub read_errors: usize,
    /// Successful linearizable quorum reads explicitly served by a secondary
    /// read target (e.g. a Raft follower via `ReadIndex`).
    pub secondary_quorum_reads_succeeded: usize,
}

/// Complete output of [`run_http_linearizability`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinearizabilityRunReport {
    /// Independently allocated unique run nonce isolating names and labels.
    pub run_nonce: String,
    /// Initial baseline revision observed prior to concurrent traffic.
    pub initial_rv: u64,
    /// Scoped drain sentinel revision covered by all watch streams.
    pub sentinel_rv: u64,
    /// Final revision observed after draining traffic.
    pub final_rv: u64,
    /// Operation counts executed.
    pub op_counts: OpCounts,
    /// Negotiated wire formats actually received from the server.
    pub wire_formats: WireFormatCounts,
    /// Porcupine linearizability check result.
    pub porcupine: CheckResult<KvInput, KvOutput>,
    /// Watch validator outcome (`Ok(WatchReport)` or `Err(Vec<WatchViolation>)`).
    pub watch_validation: Result<WatchReport, Vec<WatchViolation>>,
    /// All recorded CRUD/List operations.
    pub operations: Vec<Operation<KvInput, KvOutput>>,
    /// All recorded watch streams.
    pub watches: Vec<WatchStreamRecord>,
    /// `op.id -> guard_rv` for every recorded `Delete` that carried a UID
    /// precondition: the resourceVersion at which this attempt had observed
    /// the object whose UID it sent (see
    /// [`KvModel::with_incarnation_guards`]). Needed to re-check
    /// `operations` offline.
    #[serde(default)]
    pub incarnation_guards: BTreeMap<usize, u64>,
    /// `op.id -> rv` for every recorded `Update` whose expected
    /// resourceVersion was taken from an observation at `rv` (see
    /// [`KvModel::with_observation_floors`]). Needed to re-check
    /// `operations` offline.
    #[serde(default)]
    pub observation_floors: BTreeMap<usize, u64>,
    /// `op.id -> metadata.uid` observed on HTTP Create/Update/Delete responses
    /// (used to verify watch object identity against recorded mutations).
    #[serde(default)]
    pub op_uids: BTreeMap<usize, String>,
    /// The delete retry budget the history was checked with (see
    /// [`DriverConfig::delete_retry_budget`]).
    #[serde(default)]
    pub delete_retry_budget: usize,
    /// How each watch stream ran and why it ended, in `watches` order.
    #[serde(default)]
    pub watch_runs: Vec<WatchRunInfo>,
    /// Set when post-run cleanup failed. The checker verdicts above were
    /// computed before cleanup ran and are unaffected by it.
    #[serde(default)]
    pub cleanup_error: Option<String>,
    /// Set when cleanup could not establish that nothing of this attempt is
    /// left (or will still appear) on the server. The checker verdicts above
    /// are unaffected by it.
    #[serde(default)]
    pub cleanup_unconfirmed: Option<CleanupUnconfirmed>,
}

/// Why a watch stream of a driver run stopped.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WatchEnd {
    /// The stream delivered the drain sentinel's resourceVersion.
    ReachedFence,
    /// The driver stopped waiting: the stream was open and had not
    /// misbehaved, but did not deliver what the driver was waiting for (the
    /// drain sentinel, or the end of a WatchList initial snapshot) within
    /// [`DriverConfig::watch_drain_timeout`]. Nothing is proved about the
    /// server either way.
    DriverDeadline,
    /// The server legally rejected a watch or resume with `410 Gone` /
    /// `ResourceExpired` because the requested `resourceVersion` had been
    /// compacted out of history (inconclusive coverage loss, not a violation).
    HistoryCompacted,
    /// The server closed or failed the stream and it could not be
    /// re-established from its last resourceVersion.
    ServerClosed,
    /// The server sent a non-410 `ERROR` watch event or non-recoverable status.
    ServerError,
    /// The server sent a malformed wire frame or undecodable watch object
    /// payload (proved protocol violation; never resumed past).
    ProtocolError,
    /// The run was abandoned before the drain sentinel was announced.
    Aborted,
}

impl WatchEnd {
    const fn to_termination(self) -> WatchTermination {
        match self {
            Self::ReachedFence => WatchTermination::Clean,
            Self::DriverDeadline => WatchTermination::DriverDeadline,
            Self::HistoryCompacted => WatchTermination::HistoryCompacted,
            Self::ServerClosed => WatchTermination::ServerClosed,
            Self::ServerError => WatchTermination::ServerError,
            Self::ProtocolError => WatchTermination::ProtocolError,
            Self::Aborted => WatchTermination::Aborted,
        }
    }
}

/// How one watch stream of a driver run was carried.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WatchRunInfo {
    /// [`WatchStreamRecord::watch_id`] of the stream.
    pub watch_id: usize,
    /// Number of watch requests the stream consists of: one, plus one for
    /// every time the server ended it and the driver resumed it from the last
    /// delivered resourceVersion. The recorded events are the concatenation,
    /// so a server that honours the resume contract yields one gap-free
    /// stream and one that does not is caught by the validator.
    pub segments: usize,
    /// Why the stream stopped.
    pub end: WatchEnd,
    /// Optional human-readable reason (e.g. `410 Expired` or codec error detail).
    #[serde(default)]
    pub detail: Option<String>,
}

/// One `Create` request whose HTTP response did not prove a UID, so cleanup
/// cannot delete any object on its behalf and cannot guarantee it will not
/// commit later (R6 findings 1 & 11).
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct UnresolvedCreate {
    /// Object name requested by this `Create`.
    pub key: String,
    /// Unpredictable 128-bit `rk-lincheck-create` nonce sent on this exact request.
    pub create_nonce: String,
    /// Operation ID in [`LinearizabilityRunReport::operations`], when recorded.
    #[serde(default)]
    pub op_id: Option<usize>,
    /// Error detail from the ambiguous HTTP response, if any.
    #[serde(default)]
    pub detail: Option<String>,
}

/// What cleanup could not establish (see [`Ownership`]).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupUnconfirmed {
    /// Every `Create` request whose outcome was unknown (one entry per request,
    /// carrying its exact create nonce and operation ID — never deduplicated by
    /// object name).
    pub unresolved_creates: Vec<UnresolvedCreate>,
    /// Objects found in this run's label scope that this attempt cannot prove
    /// it created, and therefore left alone.
    pub unowned_objects: Vec<UnownedObject>,
}

impl std::fmt::Display for CleanupUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "creates with unknown outcome that may still commit: {:?}; objects in scope not proven to be this attempt's (left untouched): {:?}",
            self.unresolved_creates
                .iter()
                .map(|c| format!("{} (nonce={}, op_id={:?})", c.key, c.create_nonce, c.op_id))
                .collect::<Vec<_>>(),
            self.unowned_objects
                .iter()
                .map(|o| format!("{} (uid={}, nonce={:?})", o.name, o.uid, o.create_nonce))
                .collect::<Vec<_>>()
        )
    }
}

/// An object in the run's label scope that cleanup did not delete because
/// nothing proves this attempt created it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnownedObject {
    /// Object name.
    pub name: String,
    /// Its `metadata.uid`.
    pub uid: String,
    /// Whether it carries this attempt's annotation (as an object written by
    /// this attempt does, and as a copy of such an object's manifest does).
    pub carries_attempt_marker: bool,
    /// The `rk-lincheck-create` annotation carried by this object, if any.
    #[serde(default)]
    pub create_nonce: Option<String>,
}

/// The checker's overall answer for a completed run.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RunVerdict {
    /// Linearizable, and every watch stream validated over the whole run.
    Passed,
    /// A violation was proved: the history is not linearizable, or a watch
    /// stream broke an invariant.
    Violation,
    /// Nothing was proved wrong, but the run cannot vouch for the server:
    /// the linearizability or watch convergence search ran out of budget, or
    /// a watch stream's coverage was lost to a driver deadline or compacted
    /// history (`410 ResourceExpired`).
    Inconclusive,
}

impl LinearizabilityRunReport {
    /// Downgrade-path condition (R6 findings 5 & 6): returns `true` **iff**
    /// `violation` represents checker inconclusiveness rather than a proved
    /// server fault:
    ///
    /// 1. [`WatchViolationKind::SearchBudgetExhausted`] (the standalone
    ///    late-commit search hit its node budget without finding a witness or
    ///    proving contradiction); OR
    /// 2. [`WatchViolationKind::IncompleteCoverage`] on a stream whose
    ///    [`WatchRunInfo::end`] is [`WatchEnd::DriverDeadline`] (the client
    ///    stopped waiting before the server finished) or
    ///    [`WatchEnd::HistoryCompacted`] (the server legally answered
    ///    `410 Gone` / `ResourceExpired` on watch/resume).
    ///
    /// Every other [`WatchViolationKind`] (including `MissedEvent`,
    /// `PhantomEvent`, `ProtocolViolation`, `SelectorMismatch`,
    /// `InvalidInitialEventsEndBookmark`, `NonMonotonicRv`,
    /// `IllegalStateTransition`, `FinalStateMismatch`) and every
    /// `IncompleteCoverage` on a stream ended by `ServerClosed`, `ServerError`,
    /// or `ProtocolError` returns `false` and remains a proved `Violation`.
    fn is_inconclusive_watch_violation(&self, violation: &WatchViolation) -> bool {
        if violation.kind.is_always_inconclusive() {
            return true;
        }
        violation.kind == WatchViolationKind::IncompleteCoverage
            && self.watch_runs.iter().any(|r| {
                r.watch_id == violation.watch_id
                    && matches!(r.end, WatchEnd::DriverDeadline | WatchEnd::HistoryCompacted)
            })
    }

    /// Watch violations that are proved against the server: everything the
    /// validator reported except inconclusive coverage loss (`DriverDeadline` /
    /// `HistoryCompacted`) and checker search budget exhaustion.
    #[must_use]
    pub fn proved_watch_violations(&self) -> Vec<&WatchViolation> {
        match &self.watch_validation {
            Ok(_) => Vec::new(),
            Err(violations) => violations
                .iter()
                .filter(|v| !self.is_inconclusive_watch_violation(v))
                .collect(),
        }
    }

    /// `true` iff a watch stream lost coverage to a driver deadline or
    /// compacted history (`410 ResourceExpired`).
    #[must_use]
    pub fn coverage_lost_to_driver_deadline(&self) -> bool {
        match &self.watch_validation {
            Ok(_) => false,
            Err(violations) => violations.iter().any(|v| {
                v.kind == WatchViolationKind::IncompleteCoverage
                    && self
                        .watch_runs
                        .iter()
                        .any(|r| r.watch_id == v.watch_id && r.end == WatchEnd::DriverDeadline)
            }),
        }
    }

    /// `true` iff any watch violation represents an inconclusive outcome
    /// (driver deadline, compacted history, or standalone search budget).
    #[must_use]
    pub fn has_inconclusive_watch_outcome(&self) -> bool {
        match &self.watch_validation {
            Ok(_) => false,
            Err(violations) => violations
                .iter()
                .any(|v| self.is_inconclusive_watch_violation(v)),
        }
    }

    /// `true` iff either Porcupine or the standalone watch convergence search
    /// ran out of budget/time.
    #[must_use]
    pub fn checker_budget_exhausted(&self) -> bool {
        matches!(self.porcupine, CheckResult::Unknown { .. })
            || self.watch_validation.as_ref().is_err_and(|vs| {
                vs.iter()
                    .any(|v| v.kind == WatchViolationKind::SearchBudgetExhausted)
            })
    }

    /// `true` iff any recorded CRUD/List operation captured an unconditional
    /// API protocol violation (`KvOutput::ProtocolError`), e.g. a malformed
    /// successful response body or mismatched Create manifest (R7 P0-1, P1-13).
    #[must_use]
    pub fn has_crud_protocol_error(&self) -> bool {
        self.operations
            .iter()
            .any(|op| matches!(op.output, KvOutput::ProtocolError { .. }))
    }

    /// The checker verdict, independent of cleanup.
    #[must_use]
    pub fn verdict(&self) -> RunVerdict {
        if self.porcupine.is_illegal()
            || self.has_crud_protocol_error()
            || !self.proved_watch_violations().is_empty()
        {
            RunVerdict::Violation
        } else if self.porcupine.is_linearizable() && self.watch_validation.is_ok() {
            RunVerdict::Passed
        } else {
            RunVerdict::Inconclusive
        }
    }

    /// Returns `true` iff BOTH Porcupine linearizability AND `WatchValidator`
    /// passed (the checker verdict, independent of cleanup).
    #[must_use]
    pub fn verdict_passed(&self) -> bool {
        self.verdict() == RunVerdict::Passed
    }

    /// Returns `true` iff the checker verdict passed AND cleanup confirmed
    /// that it left nothing behind.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.verdict_passed() && self.cleanup_error.is_none() && self.cleanup_unconfirmed.is_none()
    }
}

/// The step at which a driver run stopped without a checker verdict.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd, Serialize, Deserialize)]
pub enum DriverErrorKind {
    /// A client for the configured target could not be built.
    Setup,
    /// The pre-flight collision List request failed.
    PreflightRead,
    /// Pre-existing objects collide with this run's names or label.
    Collision,
    /// The seed create did not commit cleanly.
    SeedWrite,
    /// The baseline quorum List request failed.
    BaselineRead,
    /// The baseline List succeeded but contradicts the seed just written.
    BaselineMismatch,
    /// A setup or final List response was malformed (e.g. it carried the
    /// same object twice).
    ProtocolViolation,
    /// A watch stream could not be started.
    WatchStart,
    /// A worker stopped on a definite client, auth or validation rejection
    /// (or failed to encode a request locally).
    WorkerRejected,
    /// A worker or watch task panicked or was cancelled, or driver state was
    /// poisoned.
    Internal,
    /// The drain sentinel create did not commit cleanly.
    SentinelWrite,
    /// The final quorum List request failed (or the `Exact` List at the
    /// sentinel was rejected outright).
    FinalRead,
}

/// A driver run that stopped before producing a checker verdict.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DriverError {
    /// The step that failed.
    pub kind: DriverErrorKind,
    /// What failed.
    pub message: String,
    /// Set when post-run cleanup failed as well.
    pub cleanup_error: Option<String>,
    /// Set when cleanup could not establish that nothing of this attempt is
    /// left (or will still appear) on the server.
    #[serde(default)]
    pub cleanup_unconfirmed: Option<CleanupUnconfirmed>,
}

impl DriverError {
    fn new(kind: DriverErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            cleanup_error: None,
            cleanup_unconfirmed: None,
        }
    }
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)?;
        if let Some(cleanup) = &self.cleanup_error {
            write!(f, "; cleanup failed: {cleanup}")?;
        }
        if let Some(unconfirmed) = &self.cleanup_unconfirmed {
            write!(f, "; cleanup unconfirmed: {unconfirmed}")?;
        }
        Ok(())
    }
}

impl std::error::Error for DriverError {}

/// The latest version of a key's object this attempt is known to own.
#[derive(Clone, Debug, Eq, PartialEq)]
struct OwnedObject {
    /// resourceVersion of the owned version that was observed.
    rv: u64,
    /// UID of the object (one incarnation of the key).
    uid: String,
}

/// What the driver knows about one `Create` request it sent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CreateOutcome {
    /// Sent; no response processed yet.
    InFlight,
    /// The server answered with the created object.
    Created,
    /// The server definitely refused it (`AlreadyExists`, or a client error).
    Rejected,
    /// No usable response: the request may have committed, or may yet.
    Ambiguous,
}

#[derive(Clone, Debug)]
struct CreateRecord {
    /// Object name the request asked for.
    key: String,
    outcome: CreateOutcome,
    /// UID returned by a successful HTTP Create response (the ONLY proof that
    /// authorises destructive deletion or worker preconditions; R6 finding 1).
    uid: Option<String>,
    /// Operation ID in `SharedState::ops`, once recorded.
    op_id: Option<usize>,
    /// Error detail on ambiguous failure, if any.
    detail: Option<String>,
    /// Informational flag set when a watch observes an `ADDED` event carrying
    /// this create nonce. NEVER enrols a UID in `Ownership::proven`.
    watch_observed: bool,
}

/// # Cleanup ownership rule (delete-authorising path — R6 finding 1)
///
/// An object is authorised for destructive cleanup (and for supplying worker
/// mutation preconditions) **iff** this attempt received a **successful HTTP
/// `Create` response** naming `(key, uid)` (routed exclusively through
/// [`SharedState::finish_create`] with `outcome == CreateOutcome::Created` and
/// non-empty `response_uid`).
///
/// A watch connection to the server/cacher under test CANNOT prove that the
/// cacher delivered every event: if an ambiguous `Create` commits UID A, the
/// cacher drops A's `ADDED`, and another client deletes A and recreates the
/// same manifest as UID B, then the first `ADDED` carrying the create nonce
/// names foreign UID B. Therefore:
///
/// * watch events NEVER enrol a UID in [`Ownership::proven`];
/// * Lists and Gets NEVER enrol a UID in [`Ownership::proven`];
/// * workers take preconditions only from observations of a proven UID;
/// * cleanup issues a UID-guarded Delete for EVERY proven `(name, uid)` and
///   verifies survivors by object name (independent of labels; R6 finding 2);
/// * every `Create` whose outcome was ambiguous or in-flight without a
///   Create-response UID stays in [`CleanupUnconfirmed::unresolved_creates`]
///   (carrying its exact `create_nonce`, `op_id`, and `detail` — never
///   deduplicated by name; R6 finding 11);
/// * any object observed on a watch or in the run's label scope without a
///   proven UID (including a watch-only candidate from an ambiguous Create or
///   a foreign replacement) is left untouched and reported in
///   [`CleanupUnconfirmed::unowned_objects`].
#[derive(Debug, Default)]
struct Ownership {
    /// Every `Create` request sent, by nonce.
    creates: BTreeMap<String, CreateRecord>,
    /// `object name -> UIDs proven to be this attempt's creations` (strictly
    /// populated from successful Create responses only).
    proven: BTreeMap<String, BTreeSet<String>>,
}

impl Ownership {
    /// `true` iff `uid` is proven to be this attempt's creation of `key`.
    fn is_proven(&self, key: &str, uid: &str) -> bool {
        self.proven.get(key).is_some_and(|uids| uids.contains(uid))
    }

    /// `true` iff any `Create` request for `key` is still in flight or ended
    /// ambiguously without a Create-response UID (R8 P1-10).
    fn has_unresolved_create_for_key(&self, key: &str) -> bool {
        self.creates.values().any(|rec| {
            rec.key == key
                && rec.uid.is_none()
                && matches!(
                    rec.outcome,
                    CreateOutcome::InFlight | CreateOutcome::Ambiguous
                )
        })
    }

    /// Enrols `(key, uid)` as proven. Called ONLY from
    /// [`SharedState::finish_create`] upon a successful HTTP Create response.
    fn enrol(&mut self, key: &str, uid: &str) {
        self.proven
            .entry(key.to_owned())
            .or_default()
            .insert(uid.to_owned());
    }
}

struct SharedState {
    epoch: Instant,
    /// Non-overridable per-attempt marker stamped on every ConfigMap created or
    /// updated by THIS run. It scopes diagnostics only: it is copied along
    /// with the manifest, so it never proves ownership (see [`Ownership`]).
    attempt_token: String,
    /// Set when seed CREATE hits definite `AlreadyExists` so cleanup is skipped
    /// completely and never touches another run's seed (P1-1).
    skip_cleanup: AtomicBool,
    min_epoch_rv: AtomicU64,
    next_op_id: AtomicUsize,
    ops: Mutex<Vec<Operation<KvInput, KvOutput>>>,
    known_rvs: Mutex<Vec<u64>>,
    /// Latest observed version, per key, of an object proven to be this
    /// attempt's: the ONLY source of resourceVersion and UID preconditions
    /// for worker mutations.
    owned: Mutex<BTreeMap<String, OwnedObject>>,
    /// Which UIDs this attempt created (see [`Ownership`]).
    ownership: Mutex<Ownership>,
    /// resourceVersion of the pre-flight List, observed before any `Create`.
    preflight_rv: AtomicU64,
    /// Highest resourceVersion up to which a run watch stream has delivered
    /// (and this attempt has processed) every change in the run's scope.
    watch_high_water: AtomicU64,
    /// resourceVersion of this attempt's own seed write. No other object
    /// version can carry it, so a CAS naming it on any other key can never
    /// apply; used when a key has no owned observation yet.
    seed_rv: AtomicU64,
    /// `op.id -> guard_rv` for every recorded UID-guarded `Delete`.
    incarnation_guards: Mutex<BTreeMap<usize, u64>>,
    /// `op.id -> rv` for every recorded `Update` built on an owned observation.
    observation_floors: Mutex<BTreeMap<usize, u64>>,
    /// `op.id -> metadata.uid` captured from HTTP Create/Update/Delete/Get responses.
    op_uids: Mutex<BTreeMap<usize, String>>,
    /// `(key, rv) -> metadata.uid` observed across CRUD/Get/List/Watch responses
    /// to catch foreign/substituted UIDs at the same `(key, rv)` (R8 P1-10).
    version_uids: Mutex<BTreeMap<(String, u64), String>>,
    /// Every contradiction found by [`SharedState::record_version_uid`]: a
    /// second, different UID for an already-recorded `(key, rv)`. Never
    /// silently discarded; surfaced as a protocol violation (R9 P1-6).
    version_uid_conflicts: Mutex<Vec<String>>,
    wire_json: AtomicUsize,
    wire_proto: AtomicUsize,
    secondary_quorum_reads_succeeded: AtomicUsize,
}

impl SharedState {
    fn now_ns(&self) -> u64 {
        let nanos = self.epoch.elapsed().as_nanos();
        u64::try_from(nanos).unwrap_or(u64::MAX)
    }

    fn matches_attempt(&self, cm: &ConfigMap) -> bool {
        cm.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(ATTEMPT_ANNOTATION_KEY))
            .map(String::as_str)
            == Some(self.attempt_token.as_str())
    }

    fn record_format(&self, fmt: ContentFormat) {
        match fmt {
            ContentFormat::Json => {
                self.wire_json.fetch_add(1, Ordering::Relaxed);
            }
            ContentFormat::Protobuf => {
                self.wire_proto.fetch_add(1, Ordering::Relaxed);
            }
            ContentFormat::Cbor => {}
        }
    }

    fn set_min_epoch_rv(&self, rv: u64) {
        self.min_epoch_rv.store(rv, Ordering::SeqCst);
    }

    /// Registers a `Create` of `key` that is about to be sent and returns
    /// the nonce its manifest must carry.
    fn begin_create(&self, key: &str) -> String {
        let nonce = allocate_create_nonce();
        if let Ok(mut o) = self.ownership.lock() {
            o.creates.insert(
                nonce.clone(),
                CreateRecord {
                    key: key.to_owned(),
                    outcome: CreateOutcome::InFlight,
                    uid: None,
                    op_id: None,
                    detail: None,
                    watch_observed: false,
                },
            );
        }
        nonce
    }

    /// Records the HTTP response to the `Create` carrying `nonce`.
    ///
    /// **Delete-authorising path (R6 finding 1):** `response_uid` is enrolled
    /// into [`Ownership::proven`] **iff** `outcome == CreateOutcome::Created`
    /// and `response_uid` is non-empty. No other path enrols a UID.
    fn finish_create(
        &self,
        nonce: &str,
        outcome: CreateOutcome,
        response_uid: Option<&str>,
        detail: Option<String>,
    ) {
        let Ok(mut o) = self.ownership.lock() else {
            return;
        };
        let Some(rec) = o.creates.get_mut(nonce) else {
            return;
        };
        rec.outcome = outcome;
        if detail.is_some() {
            rec.detail = detail;
        }
        let key = rec.key.clone();
        if outcome == CreateOutcome::Created {
            if let Some(uid) = response_uid.filter(|u| !u.is_empty()) {
                rec.uid = Some(uid.to_owned());
                o.enrol(&key, uid);
            }
        }
    }

    /// Attaches the recorded `op.id` in `SharedState::ops` to the Create
    /// request carrying `nonce`.
    fn attach_create_op_id(&self, nonce: &str, op_id: usize) {
        if let Ok(mut o) = self.ownership.lock() {
            if let Some(rec) = o.creates.get_mut(nonce) {
                rec.op_id = Some(op_id);
            }
        }
    }

    /// Records the server-returned `metadata.uid` for an HTTP mutation or GET op.
    fn record_op_uid(&self, op_id: usize, uid: Option<&str>) {
        if let Some(u) = uid.filter(|u| !u.is_empty()) {
            if let Ok(mut map) = self.op_uids.lock() {
                map.insert(op_id, u.to_owned());
            }
        }
    }

    /// Records `(key, rv) -> uid`. A different UID already recorded for the
    /// same `(key, rv)` (e.g. by an earlier `GET`) is a server protocol
    /// violation: the contradiction is kept in
    /// [`SharedState::version_uid_conflicts`], never silently dropped (R9 P1-6).
    fn record_version_uid(&self, key: &str, rv: u64, uid: &str) {
        drop(self.observe_version_uid(key, rv, uid));
    }

    /// Every `(key, rv)` UID contradiction recorded so far (R9 P1-6).
    fn version_uid_conflicts(&self) -> Vec<String> {
        self.version_uid_conflicts
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Records `(key, rv) -> uid`, keeping any contradiction in
    /// [`SharedState::version_uid_conflicts`] and returning `Err` if a
    /// different non-empty UID was already observed for the exact same
    /// `(key, rv)` (R8 P1-10, R9 P1-6, R10 P1-4/P1-5).
    fn observe_version_uid(&self, key: &str, rv: u64, uid: &str) -> Result<(), String> {
        if rv == 0 || uid.is_empty() {
            return Ok(());
        }
        let conflict = if let Ok(mut map) = self.version_uids.lock() {
            let k = (key.to_owned(), rv);
            if let Some(prev) = map.get(&k) {
                if prev != uid {
                    Some(format!(
                        "UID {uid:?} at {key:?}@rv={rv} conflicts with previously observed UID {prev:?}"
                    ))
                } else {
                    None
                }
            } else {
                map.insert(k, uid.to_owned());
                None
            }
        } else {
            None
        };
        if let Some(detail) = conflict {
            if let Ok(mut conflicts) = self.version_uid_conflicts.lock() {
                conflicts.push(detail.clone());
            }
            return Err(detail);
        }
        Ok(())
    }

    /// `true` iff an observed `(key, uid)` is admissible: `uid` is proven to
    /// be this attempt's creation of `key`, OR some `Create` of `key` is still
    /// in flight or ended ambiguously without a Create-response UID.
    ///
    /// Both facts are read from ONE ownership snapshot (a single lock
    /// acquisition), so a Create completing concurrently is seen either as
    /// still unresolved or as proven, never as neither (R9 P1-5).
    fn is_proven_or_unresolved_create(&self, key: &str, uid: &str) -> bool {
        self.ownership
            .lock()
            .is_ok_and(|o| o.is_proven(key, uid) || o.has_unresolved_create_for_key(key))
    }

    /// Notes that a watch delivered an `ADDED` event carrying `nonce` for
    /// `name`. Purely informational: marks `watch_observed` so cleanup's
    /// bounded wait can finish early once a late commit surfaces, but NEVER
    /// enrols `uid` into [`Ownership::proven`] (R6 finding 1).
    fn witness_added(&self, nonce: &str, name: &str, uid: &str) {
        if uid.is_empty() {
            return;
        }
        let Ok(mut o) = self.ownership.lock() else {
            return;
        };
        if let Some(rec) = o.creates.get_mut(nonce) {
            if rec.key == name {
                rec.watch_observed = true;
            }
        }
    }

    /// `true` iff `uid` is proven (by a successful HTTP Create response) to be
    /// an object this attempt created under `key` (see [`Ownership`]).
    fn is_proven(&self, key: &str, uid: &str) -> bool {
        self.ownership.lock().is_ok_and(|o| o.is_proven(key, uid))
    }

    /// Every proven `(object name, UID)` pair.
    fn proven_uids(&self) -> Vec<(String, String)> {
        self.ownership
            .lock()
            .map(|o| {
                o.proven
                    .iter()
                    .flat_map(|(k, uids)| uids.iter().map(move |u| (k.clone(), u.clone())))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every `Create` request whose outcome is unknown (or still in flight)
    /// without a Create-response UID, one entry per request (never deduplicated
    /// by object name; R6 findings 1 & 11).
    fn unresolved_creates(&self) -> Vec<UnresolvedCreate> {
        let mut out: Vec<UnresolvedCreate> = self
            .ownership
            .lock()
            .map(|o| {
                o.creates
                    .iter()
                    .filter(|(_, rec)| {
                        rec.uid.is_none()
                            && matches!(
                                rec.outcome,
                                CreateOutcome::InFlight | CreateOutcome::Ambiguous
                            )
                    })
                    .map(|(nonce, rec)| UnresolvedCreate {
                        key: rec.key.clone(),
                        create_nonce: nonce.clone(),
                        op_id: rec.op_id,
                        detail: rec.detail.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.sort();
        out
    }

    /// `true` iff any unresolved Create has not yet been observed on a watch
    /// (used to end `settle_ambiguous_creates` early once late commits surface).
    fn has_unobserved_unresolved_creates(&self) -> bool {
        self.ownership.lock().is_ok_and(|o| {
            o.creates.values().any(|rec| {
                rec.uid.is_none()
                    && !rec.watch_observed
                    && matches!(
                        rec.outcome,
                        CreateOutcome::InFlight | CreateOutcome::Ambiguous
                    )
            })
        })
    }

    /// Records that a run watch stream has delivered every change up to `rv`.
    fn advance_watch_high_water(&self, rv: u64) {
        self.watch_high_water.fetch_max(rv, Ordering::SeqCst);
    }

    /// Records an observation of `key`'s object `uid` at `rv` as the newest
    /// owned version, provided `uid` is proven to be this attempt's creation
    /// (see [`Ownership`]); any other observation is ignored.
    fn record_owned(&self, key: &str, uid: &str, rv: u64) {
        if uid.is_empty() || rv == 0 || !self.is_proven(key, uid) {
            return;
        }
        if let Ok(mut m) = self.owned.lock() {
            let newer = m.get(key).is_none_or(|cur| rv >= cur.rv);
            if newer {
                m.insert(
                    key.to_owned(),
                    OwnedObject {
                        rv,
                        uid: uid.to_owned(),
                    },
                );
            }
        }
    }

    fn owned_object(&self, key: &str) -> Option<OwnedObject> {
        self.owned.lock().ok()?.get(key).cloned()
    }

    /// A resourceVersion that belongs to this attempt but to no version of
    /// any worker key.
    fn unmatchable_rv(&self) -> u64 {
        self.seed_rv.load(Ordering::SeqCst).max(1)
    }

    fn record_rv(&self, rv: u64) {
        if rv == 0 {
            return;
        }
        let min_epoch = self.min_epoch_rv.load(Ordering::SeqCst);
        // Restrict generated Exact / NotOlderThan list targets to the modeled
        // epoch (`>= initial_rv`) so we don't accidentally query pre-epoch RVs.
        if rv >= min_epoch {
            if let Ok(mut g) = self.known_rvs.lock() {
                if !g.contains(&rv) {
                    g.push(rv);
                    if g.len() > 64 {
                        let drop_n = g.len() - 64;
                        g.drain(..drop_n);
                    }
                }
            }
        }
    }

    fn push_op(
        &self,
        client_id: usize,
        input: KvInput,
        call: u64,
        output: KvOutput,
        return_: u64,
    ) -> usize {
        let id = self.next_op_id.fetch_add(1, Ordering::Relaxed);
        if let Ok(mut ops) = self.ops.lock() {
            ops.push(Operation {
                id,
                client_id,
                input,
                call,
                output,
                return_,
            });
        }
        id
    }
}

enum ListScopedError {
    DuplicateItem { name: String, list_rv: u64 },
    SelectorMismatch { name: String, detail: String },
    ProtocolViolation { name: String, detail: String },
    Client(ClientError),
}

impl std::fmt::Display for ListScopedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DuplicateItem { name, list_rv } => {
                write!(
                    f,
                    "duplicate ConfigMap {name:?} in List response at rv={list_rv}"
                )
            }
            Self::SelectorMismatch { name, detail } => {
                write!(
                    f,
                    "ConfigMap {name:?} in List response violated selector: {detail}"
                )
            }
            Self::ProtocolViolation { name, detail } => {
                write!(
                    f,
                    "ConfigMap {name:?} in List response violated protocol: {detail}"
                )
            }
            Self::Client(e) => write!(f, "{e}"),
        }
    }
}

/// A List that came back malformed is a protocol violation by the server; one
/// that failed in transit is the read failure `read_kind`.
fn list_error_kind(e: &ListScopedError, read_kind: DriverErrorKind) -> DriverErrorKind {
    match e {
        ListScopedError::DuplicateItem { .. }
        | ListScopedError::SelectorMismatch { .. }
        | ListScopedError::ProtocolViolation { .. } => DriverErrorKind::ProtocolViolation,
        ListScopedError::Client(ce) if ce.kind() == ClientErrorKind::Codec => {
            DriverErrorKind::ProtocolViolation
        }
        ListScopedError::Client(_) => read_kind,
    }
}

/// Returns `true` for definite client/auth/validation rejections that NEVER
/// commit a mutation on the server (so they must NOT become `KvOutput::Unknown`).
fn is_hard_client_error(e: &ClientError) -> bool {
    e.is_unauthorized()
        || e.is_forbidden()
        || e.is_bad_request()
        || e.is_invalid()
        || e.is_method_not_allowed()
        || matches!(
            e.status_code(),
            Some(400 | 401 | 403 | 405 | 406 | 411 | 413 | 415 | 422)
        )
}

/// Runs a full concurrent HTTP/Protobuf CRUD + CAS + List + Watch workload
/// against the configured Kubernetes API server and validates linearizability
/// (Porcupine `KvModel`) and watch invariants (`WatchValidator`).
pub async fn run_http_linearizability(
    config: &DriverConfig,
) -> Result<LinearizabilityRunReport, DriverError> {
    let run_nonce = config
        .run_nonce_override
        .clone()
        .unwrap_or_else(allocate_run_nonce);
    let run_label = format!("r-{run_nonce}");
    let label_selector = format!("{RUN_LABEL_KEY}={run_label}");
    let scoped_prefix = format!("{}{run_nonce}-", config.key_prefix);
    let collection = CollectionRef::namespaced(
        GroupVersionResource::core_v1("configmaps"),
        config.namespace.clone(),
    );

    let admin_client = config
        .target
        .build_client(config.wire_mode.preference_for(0))
        .map_err(|e| {
            DriverError::new(
                DriverErrorKind::Setup,
                format!("failed to build primary client: {e}"),
            )
        })?;

    let attempt_token = format!("a-{}", allocate_run_nonce());
    let shared = Arc::new(SharedState {
        epoch: Instant::now(),
        attempt_token,
        skip_cleanup: AtomicBool::new(false),
        min_epoch_rv: AtomicU64::new(0),
        next_op_id: AtomicUsize::new(0),
        ops: Mutex::new(Vec::new()),
        known_rvs: Mutex::new(Vec::new()),
        owned: Mutex::new(BTreeMap::new()),
        ownership: Mutex::new(Ownership::default()),
        preflight_rv: AtomicU64::new(0),
        watch_high_water: AtomicU64::new(0),
        seed_rv: AtomicU64::new(0),
        incarnation_guards: Mutex::new(BTreeMap::new()),
        observation_floors: Mutex::new(BTreeMap::new()),
        op_uids: Mutex::new(BTreeMap::new()),
        version_uids: Mutex::new(BTreeMap::new()),
        version_uid_conflicts: Mutex::new(Vec::new()),
        wire_json: AtomicUsize::new(0),
        wire_proto: AtomicUsize::new(0),
        secondary_quorum_reads_succeeded: AtomicUsize::new(0),
    });

    // 0. Pre-flight collision check BEFORE creating any object or starting
    //    workers: reject pre-existing ownership or name collisions (P1-1).
    check_no_preflight_collisions(
        &admin_client,
        &collection,
        &scoped_prefix,
        &run_label,
        &shared,
    )
    .await?;

    let mut res = Box::pin(run_http_linearizability_inner(
        config,
        &admin_client,
        &collection,
        &run_nonce,
        &run_label,
        &label_selector,
        &scoped_prefix,
        &shared,
    ))
    .await;

    // Cleanup runs whenever enabled unless the seed CREATE hit definite
    // `AlreadyExists` (never adopt or delete another run's seed!), deletes
    // only UIDs this attempt is proven to have created (see [`Ownership`]),
    // each guarded by `preconditions.uid`, and retries transient cleanup
    // errors with the same UID guard. A persistent cleanup
    // failure is reported NEXT TO the run's outcome, never instead of it: a
    // completed checker verdict (or the original run error) is kept intact
    // (P1-1 + P2-1).
    if config.cleanup && !shared.skip_cleanup.load(Ordering::SeqCst) {
        let outcome = Box::pin(cleanup_owned_objects(
            &admin_client,
            &collection,
            &config.namespace,
            &scoped_prefix,
            &run_label,
            &label_selector,
            &shared,
            config.ambiguous_create_wait,
        ))
        .await;
        match &mut res {
            Ok(report) => {
                report.cleanup_error = outcome.error;
                report.cleanup_unconfirmed = outcome.unconfirmed;
            }
            Err(run_err) => {
                run_err.cleanup_error = outcome.error;
                run_err.cleanup_unconfirmed = outcome.unconfirmed;
            }
        }
    }

    resolve_recorded_uid_conflicts(&mut res, &shared);
    res
}

/// Resolves any `(key, rv)` UID contradiction recorded during the run or
/// cleanup on the common return path (R9 P1-6, R10 P1-4, R10 P1-5).
///
/// A proved UID contradiction MUST surface as a protocol violation (CLI exit 1)
/// instead of being hidden behind a passing/inconclusive report or a later
/// transport/driver error such as `FinalRead` (CLI exit 2). Any prior driver
/// error is retained as secondary detail and cleanup results are preserved.
fn resolve_recorded_uid_conflicts(
    res: &mut Result<LinearizabilityRunReport, DriverError>,
    shared: &SharedState,
) {
    let uid_conflicts = shared.version_uid_conflicts();
    if uid_conflicts.is_empty() {
        return;
    }
    let conflict_msg = format!(
        "contradicting metadata.uid for the same (key, resourceVersion): {}",
        uid_conflicts.join("; ")
    );
    match res {
        Ok(report) if report.verdict() == RunVerdict::Violation => {}
        Ok(report) => {
            let cleanup_error = report.cleanup_error.take();
            let cleanup_unconfirmed = report.cleanup_unconfirmed.take();
            *res = Err(DriverError {
                kind: DriverErrorKind::ProtocolViolation,
                message: conflict_msg,
                cleanup_error,
                cleanup_unconfirmed,
            });
        }
        Err(err)
            if matches!(
                err.kind,
                DriverErrorKind::ProtocolViolation | DriverErrorKind::BaselineMismatch
            ) => {}
        Err(err) => {
            let prev_kind = err.kind;
            let prev_msg = std::mem::take(&mut err.message);
            err.kind = DriverErrorKind::ProtocolViolation;
            err.message =
                format!("{conflict_msg}; secondary driver error ({prev_kind:?}): {prev_msg}");
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::cognitive_complexity
)]
async fn run_http_linearizability_inner(
    config: &DriverConfig,
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    run_nonce: &str,
    run_label: &str,
    label_selector: &str,
    scoped_prefix: &str,
    shared: &Arc<SharedState>,
) -> Result<LinearizabilityRunReport, DriverError> {
    let fail = |kind: DriverErrorKind, message: String| DriverError::new(kind, message);
    let mut worker_clients = Vec::with_capacity(config.workers.max(1));
    for w in 0..config.workers.max(1) {
        let c = config
            .target
            .build_client(config.wire_mode.preference_for(w))
            .map_err(|e| {
                fail(
                    DriverErrorKind::Setup,
                    format!("failed to build worker {w} client: {e}"),
                )
            })?;
        worker_clients.push(c);
    }

    let mut secondary_clients = Vec::with_capacity(config.secondary_read_targets.len());
    for (i, t) in config.secondary_read_targets.iter().enumerate() {
        let c = t
            .build_client(config.wire_mode.preference_for(i + 1))
            .map_err(|e| {
                fail(
                    DriverErrorKind::Setup,
                    format!("failed to build secondary read client {i}: {e}"),
                )
            })?;
        secondary_clients.push(c);
    }

    // 1. Seed one initial key BEFORE taking the baseline snapshot so KEP-3157
    //    WatchList streams always receive at least one real initial ADDED event
    //    followed by the `k8s.io/initial-events-end` BOOKMARK.
    //    Seed creation MUST succeed (P1-10).
    let seed_key = format!("{scoped_prefix}seed");
    let seed_val = format!("seed-{run_label}");
    let (seed_out, _seed_nonce, _seed_uid) = create_configmap(
        admin_client,
        collection,
        &config.namespace,
        &seed_key,
        &seed_val,
        run_label,
        shared,
    )
    .await
    .map_err(|e| {
        fail(
            DriverErrorKind::SeedWrite,
            format!("seed ConfigMap creation failed: {e}"),
        )
    })?;
    let seed_rv = match seed_out {
        KvOutput::Created { rv } if rv > 0 => rv,
        KvOutput::ProtocolError { detail } => {
            return Err(fail(
                DriverErrorKind::ProtocolViolation,
                format!("seed ConfigMap {seed_key:?} violated protocol: {detail}"),
            ));
        }
        KvOutput::AlreadyExists => {
            // Definite seed collision with another run: skip cleanup completely
            // so we NEVER list, adopt, or delete the winner's seed (P1-1).
            shared.skip_cleanup.store(true, Ordering::SeqCst);
            return Err(fail(
                DriverErrorKind::SeedWrite,
                format!("seed ConfigMap {seed_key:?} did not commit cleanly: AlreadyExists"),
            ));
        }
        other => {
            return Err(fail(
                DriverErrorKind::SeedWrite,
                format!("seed ConfigMap {seed_key:?} did not commit cleanly: {other:?}"),
            ));
        }
    };
    shared.seed_rv.store(seed_rv, Ordering::SeqCst);

    // 2. Initial baseline quorum List.
    let ScopedList {
        list_rv: initial_rv,
        items: initial_live,
        uids: initial_uids,
        ..
    } = list_scoped(
        admin_client,
        collection,
        &config.namespace,
        scoped_prefix,
        run_label,
        label_selector,
        ListRvMode::Quorum,
        shared,
    )
    .await
    .map_err(|e| {
        fail(
            list_error_kind(&e, DriverErrorKind::BaselineRead),
            format!("initial baseline list failed: {e}"),
        )
    })?;
    // Verify BOTH `initial_rv >= seed_rv` AND exact scoped baseline map
    // `{ seed_key: (seed_rv, seed_val) }` (P1-7).
    if initial_rv < seed_rv {
        return Err(fail(
            DriverErrorKind::BaselineMismatch,
            format!(
                "initial baseline list returned stale resourceVersion={initial_rv} < seed_rv={seed_rv}"
            ),
        ));
    }
    let mut expected_baseline = BTreeMap::new();
    expected_baseline.insert(
        seed_key.clone(),
        LiveEntry {
            value: seed_val.clone(),
            rv: seed_rv,
        },
    );
    if initial_live != expected_baseline {
        return Err(fail(
            DriverErrorKind::BaselineMismatch,
            format!(
                "initial baseline list map mismatch for seed {seed_key:?}@rv={seed_rv}: expected {expected_baseline:?}, got {initial_live:?}"
            ),
        ));
    }

    shared.set_min_epoch_rv(initial_rv);
    shared.record_rv(initial_rv);
    for (k, entry) in &initial_live {
        shared.record_rv(entry.rv);
        if let Some(uid) = initial_uids.get(k) {
            shared.record_version_uid(k, entry.rv, uid);
        }
    }

    // Seed exact pre-baseline snapshot for `seed_rv` if cluster RV advanced
    // between seed creation and baseline List (P1-9).
    let mut pre_baseline_snapshots = Vec::new();
    if seed_rv < initial_rv {
        let mut seed_snap = BTreeMap::new();
        seed_snap.insert(
            seed_key.clone(),
            LiveEntry {
                value: seed_val,
                rv: seed_rv,
            },
        );
        pre_baseline_snapshots.push((seed_rv, seed_snap));
    }

    // 3. Start concurrent Watch streams (standard watch + KEP-3157 WatchList).
    let (drain_tx, drain_rx) = tokio_watch::channel::<Option<u64>>(None);
    let mut watch_handles: Vec<JoinHandle<(WatchStreamRecord, WatchRunInfo)>> = Vec::new();
    for w_idx in 0..config.watches {
        let wire_pref = config.wire_mode.preference_for(w_idx);
        let client = config.target.build_client(wire_pref).map_err(|e| {
            fail(
                DriverErrorKind::Setup,
                format!("failed to build watch client {w_idx}: {e}"),
            )
        })?;
        let use_watchlist = w_idx % 2 == 1;
        let opts = if use_watchlist {
            WatchOptions::watch_list()
                .with_label_selector(label_selector.to_owned())
                .with_timeout_seconds(config.watch_timeout_seconds)
        } else {
            WatchOptions::from_resource_version(initial_rv.to_string())
                .with_label_selector(label_selector.to_owned())
                .with_timeout_seconds(config.watch_timeout_seconds)
        };
        let label = format!(
            "w{w_idx}-{}-{}",
            if wire_pref == WirePreference::JsonOnly {
                "json"
            } else {
                "proto"
            },
            if use_watchlist { "watchlist" } else { "watch" }
        );
        let handle = spawn_watch_task(WatchTaskParams {
            watch_id: w_idx,
            label,
            client,
            collection: collection.clone(),
            opts,
            // Pass baseline `initial_rv` & `initial_live` for BOTH standard
            // watch AND pre-worker WatchList so WatchValidator checks the
            // WatchList initial map and bookmark RV floor against baseline (P1-6).
            start_rv: initial_rv,
            send_initial_events: use_watchlist,
            namespace: config.namespace.clone(),
            key_prefix: scoped_prefix.to_owned(),
            run_label: run_label.to_owned(),
            initial_state: Some(initial_live.clone()),
            initial_uids: initial_uids.clone(),
            shared: Arc::clone(shared),
            drain_rx: drain_rx.clone(),
            drain_timeout: config.watch_drain_timeout,
            label_selector: label_selector.to_owned(),
            timeout_seconds: config.watch_timeout_seconds,
        })
        .await
        .map_err(|e| fail(DriverErrorKind::WatchStart, e))?;
        watch_handles.push(handle);
    }

    // 4. Run concurrent CRUD / CAS / List workers.
    let mut worker_handles = Vec::with_capacity(config.workers);
    for worker_id in 0..config.workers {
        let client = worker_clients[worker_id % worker_clients.len()].clone();
        let secondary = if secondary_clients.is_empty() {
            None
        } else {
            Some(secondary_clients[worker_id % secondary_clients.len()].clone())
        };
        let collection = collection.clone();
        let namespace = config.namespace.clone();
        let key_prefix = scoped_prefix.to_owned();
        let label_selector = label_selector.to_owned();
        let run_label = run_label.to_owned();
        let key_count = config.key_count.max(1);
        let ops_per_worker = config.ops_per_worker;
        let seed = config
            .seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::try_from(worker_id).unwrap_or(0) + 1);
        let shared = Arc::clone(shared);
        // PERF-ALLOW(spawn-in-loop): bounded to config.workers concurrent test clients.
        worker_handles.push(tokio::spawn(async move {
            Box::pin(run_worker(WorkerParams {
                worker_id,
                client,
                secondary,
                collection,
                namespace,
                key_prefix,
                label_selector,
                run_label,
                key_count,
                ops_per_worker,
                seed,
                shared,
            }))
            .await
        }));
    }

    let mut worker_err: Option<DriverError> = None;
    for h in worker_handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                if worker_err.is_none() {
                    worker_err = Some(fail(DriverErrorKind::WorkerRejected, e));
                }
            }
            Err(e) => {
                if worker_err.is_none() {
                    worker_err = Some(fail(
                        DriverErrorKind::Internal,
                        format!("worker task panicked or cancelled: {e}"),
                    ));
                }
            }
        }
    }
    if let Some(err) = worker_err {
        drop(drain_tx);
        for h in watch_handles {
            h.abort();
        }
        return Err(err);
    }

    // An optional idle stretch with every watch open and nothing to deliver:
    // a quiet stream must still be there when the sentinel arrives.
    if !config.quiet_before_drain.is_zero() {
        tokio::time::sleep(config.quiet_before_drain).await;
    }

    // 5. Write a REQUIRED unique drain sentinel so every active watch stream
    //    deterministically receives a matching scoped event at `sentinel_rv`
    //    (P1-3 + P1-10), then perform a final quorum List.
    let sentinel_key = format!("{scoped_prefix}drain");
    let sentinel_val = format!("drain-{run_label}");
    let sentinel_call = shared.now_ns();
    let (sentinel_out, sentinel_nonce, sentinel_uid) = create_configmap(
        admin_client,
        collection,
        &config.namespace,
        &sentinel_key,
        &sentinel_val,
        run_label,
        shared,
    )
    .await
    .map_err(|e| {
        fail(
            DriverErrorKind::SentinelWrite,
            format!("drain sentinel ConfigMap creation failed: {e}"),
        )
    })?;
    let sentinel_ret = shared.now_ns();
    let sentinel_rv = match &sentinel_out {
        KvOutput::Created { rv } if *rv > 0 => *rv,
        KvOutput::ProtocolError { detail } => {
            drop(drain_tx);
            for h in watch_handles {
                h.abort();
            }
            return Err(fail(
                DriverErrorKind::ProtocolViolation,
                format!("drain sentinel ConfigMap {sentinel_key:?} violated protocol: {detail}"),
            ));
        }
        other => {
            drop(drain_tx);
            for h in watch_handles {
                h.abort();
            }
            return Err(fail(
                DriverErrorKind::SentinelWrite,
                format!(
                    "drain sentinel ConfigMap {sentinel_key:?} did not commit cleanly: {other:?}"
                ),
            ));
        }
    };
    // Announce the drain fence the moment it is known. The scoped fence is
    // `sentinel_rv` (it matches the watch label selector even on busy
    // external clusters where unrelated controllers advance `final_rv`). Each
    // stream's drain deadline starts here, and a stream that has reached the
    // fence stops, however long the final Lists below take.
    let _sent = drain_tx.send(Some(sentinel_rv));
    let sentinel_op_id = shared.push_op(
        config.workers,
        KvInput::Create {
            key: sentinel_key,
            value: sentinel_val,
        },
        sentinel_call,
        sentinel_out,
        sentinel_ret,
    );
    shared.attach_create_op_id(&sentinel_nonce, sentinel_op_id);
    shared.record_op_uid(sentinel_op_id, sentinel_uid.as_deref());

    // A transient failure of the final List says nothing about the server's
    // consistency and would throw the whole recorded history away: retry it
    // a bounded number of times. Only the attempt that answered is recorded.
    let mut final_attempt = 0usize;
    let (final_call, final_list, final_ret) = loop {
        final_attempt += 1;
        let call = shared.now_ns();
        match list_scoped(
            admin_client,
            collection,
            &config.namespace,
            scoped_prefix,
            run_label,
            label_selector,
            ListRvMode::Quorum,
            shared,
        )
        .await
        {
            Ok(listed) => break (call, listed, shared.now_ns()),
            Err(ListScopedError::Client(e))
                if !is_hard_client_error(&e)
                    && e.kind() != ClientErrorKind::Codec
                    && final_attempt < FINAL_LIST_MAX_ATTEMPTS =>
            {
                tokio::time::sleep(Duration::from_millis(50 * final_attempt as u64)).await;
            }
            Err(e) => {
                for h in &watch_handles {
                    h.abort();
                }
                return Err(fail(
                    list_error_kind(&e, DriverErrorKind::FinalRead),
                    format!("final quorum list failed: {e}"),
                ));
            }
        }
    };
    let ScopedList {
        list_rv: final_rv,
        items: final_live,
        uids: final_uids,
        ..
    } = final_list;
    shared.push_op(
        config.workers,
        KvInput::List {
            mode: ListRvMode::Quorum,
        },
        final_call,
        KvOutput::ListOk {
            list_rv: final_rv,
            items: final_live.clone(),
        },
        final_ret,
    );

    // If cluster RV advanced past `sentinel_rv` (e.g. a late-committing timed-out
    // write or external cluster activity), also fetch an `Exact(sentinel_rv)`
    // snapshot so WatchValidator compares every watch prefix at `sentinel_rv`
    // against the exact `sentinel_rv` snapshot while keeping the final quorum
    // List as a separate WGL observation (P1-4).
    if final_rv > sentinel_rv {
        let exact_call = shared.now_ns();
        let exact_out = match list_scoped(
            admin_client,
            collection,
            &config.namespace,
            scoped_prefix,
            run_label,
            label_selector,
            ListRvMode::Exact(sentinel_rv),
            shared,
        )
        .await
        {
            Ok(snap) => KvOutput::ListOk {
                list_rv: snap.list_rv,
                items: snap.items,
            },
            Err(ListScopedError::DuplicateItem { name, list_rv }) => KvOutput::ProtocolError {
                detail: format!(
                    "duplicate ConfigMap {name:?} in Exact({sentinel_rv}) List response at rv={list_rv}"
                ),
            },
            Err(ListScopedError::SelectorMismatch { name, detail }) => KvOutput::ProtocolError {
                detail: format!(
                    "ConfigMap {name:?} in Exact({sentinel_rv}) List violated selector: {detail}"
                ),
            },
            Err(ListScopedError::ProtocolViolation { name, detail }) => KvOutput::ProtocolError {
                detail: format!(
                    "ConfigMap {name:?} in Exact({sentinel_rv}) List violated protocol: {detail}"
                ),
            },
            Err(ListScopedError::Client(e)) if e.kind() == ClientErrorKind::Codec => {
                KvOutput::ProtocolError {
                    detail: format!("malformed Exact({sentinel_rv}) List wire response: {e}"),
                }
            }
            Err(ListScopedError::Client(e)) if e.is_gone() => KvOutput::Expired,
            Err(ListScopedError::Client(e)) if is_too_large_error(&e) => KvOutput::TooLarge,
            Err(ListScopedError::Client(e)) if is_hard_client_error(&e) => {
                for h in &watch_handles {
                    h.abort();
                }
                return Err(fail(
                    DriverErrorKind::FinalRead,
                    format!("hard read rejection on Exact({sentinel_rv}) list: {e}"),
                ));
            }
            Err(ListScopedError::Client(e)) => KvOutput::ReadError {
                detail: e.to_string(),
            },
        };
        let exact_ret = shared.now_ns();
        shared.push_op(
            config.workers,
            KvInput::List {
                mode: ListRvMode::Exact(sentinel_rv),
            },
            exact_call,
            exact_out,
            exact_ret,
        );
    }

    let mut watches = Vec::with_capacity(watch_handles.len());
    let mut watch_runs = Vec::with_capacity(watch_handles.len());
    for h in watch_handles {
        let (mut rec, run_info) = h.await.map_err(|e| {
            fail(
                DriverErrorKind::Internal,
                format!("watch task panicked or cancelled: {e}"),
            )
        })?;
        // Always stamp the known `sentinel_rv` onto EVERY joined watch stream
        // even if it exited early before drain announcement, so the independent
        // coverage check always runs (P2-5).
        rec.required_fence_rv = Some(sentinel_rv);
        watches.push(rec);
        watch_runs.push(run_info);
    }

    // 6. Run WatchValidator and joint Porcupine linearizability checker.
    let mut operations = shared
        .ops
        .lock()
        .map_err(|_poisoned| {
            fail(
                DriverErrorKind::Internal,
                "operations mutex poisoned".to_owned(),
            )
        })?
        .clone();
    let incarnation_guards = shared
        .incarnation_guards
        .lock()
        .map_err(|_poisoned| {
            fail(
                DriverErrorKind::Internal,
                "incarnation guard mutex poisoned".to_owned(),
            )
        })?
        .clone();
    let observation_floors = shared
        .observation_floors
        .lock()
        .map_err(|_poisoned| {
            fail(
                DriverErrorKind::Internal,
                "observation floor mutex poisoned".to_owned(),
            )
        })?
        .clone();
    let op_uids = shared
        .op_uids
        .lock()
        .map_err(|_poisoned| {
            fail(
                DriverErrorKind::Internal,
                "op_uids mutex poisoned".to_owned(),
            )
        })?
        .clone();

    // Post-workload GET UID consistency check (R8 P1-10): catch any GET that
    // raced ahead of Create/Update/Watch/List responses and returned a foreign
    // or conflicting UID for `(key, rv)` (even when `watches == 0`).
    {
        let mut authoritative_uids: BTreeMap<(String, u64), String> = BTreeMap::new();
        for (k, entry) in &initial_live {
            if let Some(uid) = initial_uids.get(k).filter(|u| !u.is_empty()) {
                authoritative_uids.insert((k.clone(), entry.rv), uid.clone());
            }
        }
        for (k, entry) in &final_live {
            if let Some(uid) = final_uids.get(k).filter(|u| !u.is_empty()) {
                authoritative_uids
                    .entry((k.clone(), entry.rv))
                    .or_insert_with(|| uid.clone());
            }
        }
        for op in &operations {
            let Some(uid) = op_uids.get(&op.id).filter(|u| !u.is_empty()) else {
                continue;
            };
            match (&op.input, &op.output) {
                (KvInput::Create { key, .. }, KvOutput::Created { rv })
                | (KvInput::Update { key, .. }, KvOutput::Updated { rv })
                | (
                    KvInput::Delete { key, .. },
                    KvOutput::Deleted {
                        prev_rv: Some(rv), ..
                    },
                ) => {
                    authoritative_uids
                        .entry((key.clone(), *rv))
                        .or_insert_with(|| uid.clone());
                }
                _ => {}
            }
        }
        for stream in &watches {
            for ev in &stream.events {
                if matches!(ev.kind, WatchEventKind::Added | WatchEventKind::Modified) {
                    if let (Some(k), Some(uid)) = (
                        ev.key.as_deref(),
                        ev.uid.as_deref().filter(|u| !u.is_empty()),
                    ) {
                        authoritative_uids
                            .entry((k.to_owned(), ev.rv))
                            .or_insert_with(|| uid.to_owned());
                    }
                }
            }
        }
        for op in &mut operations {
            if let (KvInput::Get { key, .. }, KvOutput::Found { rv, .. }) = (&op.input, &op.output)
            {
                if let Some(got_uid) = op_uids.get(&op.id).filter(|u| !u.is_empty()) {
                    if let Some(exp_uid) = authoritative_uids.get(&(key.clone(), *rv)) {
                        if exp_uid != got_uid {
                            op.output = KvOutput::ProtocolError {
                                detail: format!(
                                    "GET {key:?}@rv={rv} returned UID {got_uid:?} conflicting with observed UID {exp_uid:?}"
                                ),
                            };
                            continue;
                        }
                    }
                    if !shared.is_proven_or_unresolved_create(key, got_uid) {
                        op.output = KvOutput::ProtocolError {
                            detail: format!(
                                "GET {key:?}@rv={rv} returned unowned foreign UID {got_uid:?}"
                            ),
                        };
                    }
                }
            }
        }
    }

    let mut op_counts = summarize_ops(&operations);
    op_counts.secondary_quorum_reads_succeeded = shared
        .secondary_quorum_reads_succeeded
        .load(Ordering::Relaxed);
    let wire_formats = WireFormatCounts {
        json: shared.wire_json.load(Ordering::Relaxed),
        protobuf: shared.wire_proto.load(Ordering::Relaxed),
    };

    // Upstream structure: run Porcupine KV linearizability FIRST so WatchValidator
    // consumes the accepted KV witness (when Linearizable), sharing one global
    // commit timeline across all keys. The checker budget is one absolute
    // wall-clock deadline covering hint construction, Porcupine search, and
    // watch validation together (R7 P1-14).
    let check_deadline = config
        .check_config
        .timeout
        .map(|budget| Instant::now() + budget);
    let model = KvModel::with_initial(initial_rv, initial_live.clone())
        .with_pre_baseline_snapshots(pre_baseline_snapshots)
        .with_incarnation_guards(incarnation_guards.clone())
        .with_observation_floors(observation_floors.clone())
        .with_delete_retry_budget(config.delete_retry_budget)
        .with_history_hints(&operations, &watches);
    let mut check_config = config.check_config.clone();
    if let Some(deadline) = check_deadline {
        check_config.timeout = Some(deadline.saturating_duration_since(Instant::now()));
    }
    let (porcupine, witness_steps) =
        check_operations_with_witness(&model, &operations, &check_config);
    let kv_witness = witness_steps
        .as_deref()
        .map(|steps| model.extract_witness(&operations, steps));

    let watch_validator = WatchValidator::new(config.watch_validator_config.clone());
    let watch_validation = watch_validator.validate_with_context(
        &watches,
        &operations,
        initial_rv,
        &initial_live,
        final_rv,
        &final_live,
        WatchValidationContext {
            witness: kv_witness.as_ref(),
            op_uids: Some(&op_uids),
            final_uids: Some(&final_uids),
            deadline: check_deadline,
        },
    );

    let report = LinearizabilityRunReport {
        run_nonce: run_nonce.to_owned(),
        initial_rv,
        sentinel_rv,
        final_rv,
        op_counts,
        wire_formats,
        porcupine,
        watch_validation,
        operations,
        watches,
        incarnation_guards,
        observation_floors,
        op_uids,
        delete_retry_budget: config.delete_retry_budget,
        watch_runs,
        cleanup_error: None,
        cleanup_unconfirmed: None,
    };

    Ok(report)
}

async fn check_no_preflight_collisions(
    client: &RemoteClient,
    collection: &CollectionRef,
    scoped_prefix: &str,
    run_label: &str,
    shared: &SharedState,
) -> Result<(), DriverError> {
    let ctx = RequestContext::default();
    let list = client
        .list(&ctx, collection, &ListOptions::default())
        .await
        .map_err(|e| {
            DriverError::new(
                DriverErrorKind::PreflightRead,
                format!("pre-flight collision check list failed: {e}"),
            )
        })?;
    // Observed before this attempt sends any `Create`: a watch from here
    // replays every object this attempt can have created (see [`Ownership`]).
    shared.preflight_rv.store(
        list.metadata.resource_version.parse::<u64>().unwrap_or(0),
        Ordering::SeqCst,
    );
    let mut collisions = Vec::new();
    for raw in list.items {
        shared.record_format(raw.body.format);
        let cm: ConfigMap = decode_kube_message(&raw.body).map_err(|e| {
            DriverError::new(
                DriverErrorKind::PreflightRead,
                format!("pre-flight decode ConfigMap failed: {e}"),
            )
        })?;
        let name_hit = cm.metadata.name.starts_with(scoped_prefix);
        let label_hit = cm
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(RUN_LABEL_KEY))
            .is_some_and(|v| v == run_label);
        if name_hit || label_hit {
            collisions.push(cm.metadata.name);
        }
    }
    if !collisions.is_empty() {
        return Err(DriverError::new(
            DriverErrorKind::Collision,
            format!(
                "pre-existing object collision for prefix {scoped_prefix:?} / label {RUN_LABEL_KEY}={run_label}: {collisions:?}"
            ),
        ));
    }
    Ok(())
}

const CLEANUP_MAX_ATTEMPTS: usize = 5;
const FINAL_LIST_MAX_ATTEMPTS: usize = 3;

/// What post-run cleanup achieved.
#[derive(Debug, Default)]
struct CleanupOutcome {
    /// A proven object could not be removed, or cleanup could not look.
    error: Option<String>,
    /// Cleanup worked but cannot vouch that nothing is (or will be) left.
    unconfirmed: Option<CleanupUnconfirmed>,
}

/// Removes every object this attempt is proven (by Create response) to have
/// created, verifies survivors by object name, and reports what it could not
/// account for.
///
/// # Delete-authorising and verification rules (R6 findings 1 & 2)
///
/// 1. Destructive `DELETE` is issued ONLY for `(name, UID)` pairs enrolled in
///    [`Ownership::proven`] from a successful HTTP `Create` response, always
///    guarded by `preconditions.uid`.
/// 2. Every proven `(name, UID)` is deleted directly — NEVER gated on whether
///    a label-selected List returned it, so stripping the run label cannot hide
///    a proven object from deletion.
/// 3. Post-delete survivor verification checks EVERY proven object **by name**
///    (quorum `GET` with bounded transient retries), failing cleanup if any
///    proven UID is still live even without the run label.
/// 4. The label-selected List runs only to find and report additional objects
///    in the run's label scope (unowned objects are reported, never deleted).
#[allow(clippy::too_many_arguments)]
async fn cleanup_owned_objects(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    scoped_prefix: &str,
    run_label: &str,
    label_selector: &str,
    shared: &SharedState,
    ambiguous_create_wait: Duration,
) -> CleanupOutcome {
    let mut errors: Vec<String> = Vec::new();
    let ctx = RequestContext::default();
    let mut failed_uids: BTreeSet<String> = BTreeSet::new();

    // 1. Delete EVERY proven `(name, UID)` directly with `preconditions.uid`,
    //    independent of whether the object still carries `rk-lincheck-run`
    //    (R6 finding 2). Already-deleted UIDs return 404 or 409 (foreign/absent)
    //    and succeed harmlessly.
    let proven = shared.proven_uids();
    for (key, uid) in &proven {
        if let Err(err) =
            delete_proven_object(admin_client, &ctx, namespace, key, uid, shared).await
        {
            errors.push(err);
            failed_uids.insert(uid.clone());
        }
    }

    // 2. If any `Create` had an unknown outcome and has not yet been seen on a
    //    watch, wait up to `ambiguous_create_wait` so a late commit can surface
    //    before the final unowned-object report (watch-only candidates are NEVER
    //    enrolled in `proven` and NEVER deleted; R6 finding 1).
    if shared.has_unobserved_unresolved_creates() && !ambiguous_create_wait.is_zero() {
        settle_ambiguous_creates(
            admin_client,
            collection,
            namespace,
            scoped_prefix,
            run_label,
            label_selector,
            shared,
            ambiguous_create_wait,
        )
        .await;
    }

    // 3. Verify every proven object name by direct quorum GET so a label-stripped
    //    proven survivor cannot go unnoticed (R6 finding 2).
    let proven_names: BTreeSet<&str> = proven.iter().map(|(k, _)| k.as_str()).collect();
    let mut reported_survivor_uids: BTreeSet<String> = BTreeSet::new();
    for name in proven_names {
        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            namespace.to_owned(),
            name.to_owned(),
        );
        match cleanup_get_live_uid(admin_client, &ctx, &target).await {
            Ok(Some((live_uid, live_rv))) => {
                // R10 P1-5: validate `(name, live_rv) -> live_uid` against the
                // shared UID map before accepting a different UID as a
                // replacement object.
                if let Err(detail) = shared.observe_version_uid(name, live_rv, &live_uid) {
                    errors.push(format!("post-cleanup verification of {name:?}: {detail}"));
                } else if shared.is_proven(name, &live_uid) && !failed_uids.contains(&live_uid) {
                    reported_survivor_uids.insert(live_uid.clone());
                    errors.push(format!(
                        "{name:?} (uid={live_uid}) is still present after its delete was acknowledged"
                    ));
                }
            }
            Ok(None) => {}
            Err(err) => {
                errors.push(format!("post-cleanup verification of {name:?}: {err}"));
            }
        }
    }

    // 4. Label-scoped List to find and report any additional objects left in
    //    this run's label scope (unowned objects are reported, never deleted).
    //    Account for EVERY listed item even if identity decoding failed or UID
    //    is empty (R7 P1-2).
    let mut unowned_objects = Vec::new();
    match cleanup_list(
        admin_client,
        collection,
        namespace,
        scoped_prefix,
        run_label,
        label_selector,
        shared,
    )
    .await
    {
        Ok(listed) => {
            for name in listed.items.keys() {
                let Some(uid) = listed.uids.get(name).filter(|u| !u.is_empty()) else {
                    errors.push(format!(
                        "post-cleanup verification: listed object {name:?} carried empty or missing UID"
                    ));
                    continue;
                };
                if shared.is_proven(name, uid) {
                    if !failed_uids.contains(uid) && !reported_survivor_uids.contains(uid) {
                        errors.push(format!(
                            "{name:?} (uid={uid}) is still present after its delete was acknowledged"
                        ));
                    }
                } else {
                    let create_nonce = listed.create_nonces.get(name).cloned();
                    unowned_objects.push(UnownedObject {
                        carries_attempt_marker: listed.attempt_marked.contains(name),
                        name: name.clone(),
                        uid: uid.clone(),
                        create_nonce,
                    });
                }
            }
        }
        Err(err) => errors.push(format!("post-cleanup verification: {err}")),
    }

    let unresolved_creates = shared.unresolved_creates();

    CleanupOutcome {
        error: if errors.is_empty() {
            None
        } else {
            Some(errors.join("; "))
        },
        unconfirmed: if unresolved_creates.is_empty() && unowned_objects.is_empty() {
            None
        } else {
            Some(CleanupUnconfirmed {
                unresolved_creates,
                unowned_objects,
            })
        },
    }
}

/// Quorum GET by object name with bounded retries of transient errors for
/// post-cleanup survivor verification (R6 finding 2, R10 P1-5).
async fn cleanup_get_live_uid(
    admin_client: &RemoteClient,
    ctx: &RequestContext,
    target: &ObjectRef,
) -> Result<Option<(String, u64)>, String> {
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        match live_object_uid(admin_client, ctx, target).await {
            Ok(identity) => return Ok(identity),
            Err(e)
                if !is_hard_client_error(&e)
                    && e.kind() != ClientErrorKind::Codec
                    && attempt < CLEANUP_MAX_ATTEMPTS =>
            {
                tokio::time::sleep(Duration::from_millis(20 * attempt as u64)).await;
            }
            Err(e) => return Err(format!("cleanup get failed: {e}")),
        }
    }
}

/// Quorum List of the run's scope with bounded retries of transient errors.
async fn cleanup_list(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    scoped_prefix: &str,
    run_label: &str,
    label_selector: &str,
    shared: &SharedState,
) -> Result<ScopedList, String> {
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        match list_scoped(
            admin_client,
            collection,
            namespace,
            scoped_prefix,
            run_label,
            label_selector,
            ListRvMode::Quorum,
            shared,
        )
        .await
        {
            Ok(listed) => return Ok(listed),
            Err(ListScopedError::Client(e))
                if !is_hard_client_error(&e)
                    && e.kind() != ClientErrorKind::Codec
                    && attempt < CLEANUP_MAX_ATTEMPTS =>
            {
                tokio::time::sleep(Duration::from_millis(20 * attempt as u64)).await;
            }
            Err(e) => return Err(format!("cleanup list failed: {e}")),
        }
    }
}

/// Bounded observation wait for `Create` requests with an unknown outcome:
/// watches the run's scope so that if a late Create commits during `wait`,
/// cleanup stops waiting immediately and the final List surfaces it in
/// [`CleanupUnconfirmed::unowned_objects`] (never enrolling its UID for
/// deletion; R6 finding 1).
#[allow(clippy::too_many_arguments)]
async fn settle_ambiguous_creates(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    scoped_prefix: &str,
    run_label: &str,
    label_selector: &str,
    shared: &SharedState,
    wait: Duration,
) {
    if !shared.has_unobserved_unresolved_creates() {
        return;
    }
    let from_rv = shared
        .watch_high_water
        .load(Ordering::SeqCst)
        .max(shared.preflight_rv.load(Ordering::SeqCst));
    if from_rv == 0 {
        return;
    }
    let deadline = tokio::time::Instant::now() + wait;
    let timeout_seconds = i64::try_from(wait.as_secs())
        .unwrap_or(i64::MAX)
        .saturating_add(1);
    let opts = WatchOptions::from_resource_version(from_rv.to_string())
        .with_label_selector(label_selector.to_owned())
        .with_timeout_seconds(timeout_seconds);
    let ctx = RequestContext::default();
    let Ok(Ok(mut stream)) =
        tokio::time::timeout_at(deadline, admin_client.watch(&ctx, collection, &opts)).await
    else {
        return;
    };
    while shared.has_unobserved_unresolved_creates() {
        match tokio::time::timeout_at(deadline, stream.next_event()).await {
            Ok(Some(Ok(ClientWatchEvent::Error(_)) | Err(_)) | None) | Err(_) => return,
            Ok(Some(Ok(ev))) => {
                // Informational observation only (marks `watch_observed`, never enrols UIDs).
                let _decoded = decode_watch_event(
                    ev,
                    namespace,
                    scoped_prefix,
                    run_label,
                    shared.now_ns(),
                    shared,
                    true,
                );
            }
        }
    }
}

/// Deletes the object `key` / `uid`, which this attempt is proven to have
/// created, guarded by `preconditions.uid` on every attempt so the request
/// can never remove any other object holding the name.
async fn delete_proven_object(
    admin_client: &RemoteClient,
    ctx: &RequestContext,
    namespace: &str,
    key: &str,
    uid: &str,
    shared: &SharedState,
) -> Result<(), String> {
    let target = ObjectRef::namespaced(
        GroupVersionResource::core_v1("configmaps"),
        namespace.to_owned(),
        key.to_owned(),
    );
    let opts = DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: Some(uid.to_owned()),
            ..Preconditions::default()
        })),
        ..DeleteOptions::default()
    };
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        let (msg, retryable) = match admin_client.delete(ctx, &target, &opts).await {
            Ok(DeleteResult::Status(st)) if st.status != "Success" => (
                format!(
                    "HTTP 200 cleanup DELETE {key:?} (uid={uid}) returned non-Success Status (status={:?}, reason={:?}, message={:?})",
                    st.status, st.reason, st.message
                ),
                false,
            ),
            Ok(_) => return Ok(()),
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) if e.is_conflict() || e.status_code() == Some(504) => {
                // A timeout leaves the outcome unknown. A conflict can mean
                // a replacement UID or a legacy server exhausting retries.
                // Verify ownership before retrying or declaring success.
                let status = if e.is_conflict() {
                    "409 Conflict"
                } else {
                    "504 Timeout"
                };
                match live_object_uid(admin_client, ctx, &target).await {
                    Ok(None) => return Ok(()),
                    Ok(Some((cur_uid, cur_rv))) => {
                        if let Err(detail) = shared.observe_version_uid(key, cur_rv, &cur_uid) {
                            (
                                format!(
                                    "delete {key:?} (uid={uid}) answered {status} and follow-up read contradicted UID: {detail}"
                                ),
                                false,
                            )
                        } else if cur_uid != uid {
                            return Ok(());
                        } else {
                            (
                                format!(
                                    "delete {key:?} (uid={uid}) answered {status} while that UID is still live: {e}"
                                ),
                                true,
                            )
                        }
                    }
                    Err(read_err) => (
                        format!(
                            "delete {key:?} (uid={uid}) answered {status} and the follow-up read failed: {read_err}"
                        ),
                        !is_hard_client_error(&read_err)
                            && read_err.kind() != ClientErrorKind::Codec,
                    ),
                }
            }
            Err(e) => (
                format!("delete {key:?} (uid={uid}) failed: {e}"),
                !is_hard_client_error(&e),
            ),
        };
        if !retryable {
            return Err(msg);
        }
        if attempt >= CLEANUP_MAX_ATTEMPTS {
            return Err(format!(
                "{msg} (gave up after {CLEANUP_MAX_ATTEMPTS} attempts)"
            ));
        }
        // Retry with the SAME UID guard.
        tokio::time::sleep(Duration::from_millis(20 * attempt as u64)).await;
    }
}

/// `(uid, rv)` of the object currently stored at `target` (`None` when absent).
///
/// Requires the returned ConfigMap to identify the exact requested `(name, namespace)`
/// with a non-empty `metadata.uid` and a valid positive `metadata.resourceVersion`;
/// any mismatch, empty UID, or invalid RV fails with a codec error so cleanup can
/// never certify a surviving object as gone or skip UID consistency checks
/// (R7 P1-2, R10 P1-5).
async fn live_object_uid(
    client: &RemoteClient,
    ctx: &RequestContext,
    target: &ObjectRef,
) -> Result<Option<(String, u64)>, ClientError> {
    match client.get(ctx, target, &GetOptions::default()).await {
        Ok(raw) => {
            let cm: ConfigMap = decode_kube_message(&raw.body)?;
            if cm.type_meta.api_version != "v1" || cm.type_meta.kind != "ConfigMap" {
                return Err(ClientError::codec(format!(
                    "cleanup GET {:?} returned unexpected TypeMeta ({:?}, {:?})",
                    target.name, cm.type_meta.api_version, cm.type_meta.kind
                )));
            }
            if cm.metadata.name != target.name {
                return Err(ClientError::codec(format!(
                    "cleanup GET {:?} returned mismatched name {:?}",
                    target.name, cm.metadata.name
                )));
            }
            if let Some(expected_ns) = target.namespace.as_deref() {
                if cm.metadata.namespace != expected_ns {
                    return Err(ClientError::codec(format!(
                        "cleanup GET {:?} returned mismatched namespace {:?} (expected {expected_ns:?})",
                        target.name, cm.metadata.namespace
                    )));
                }
            }
            if cm.metadata.uid.is_empty() {
                return Err(ClientError::codec(format!(
                    "cleanup GET {:?} returned empty metadata.uid",
                    target.name
                )));
            }
            let rv = cm
                .metadata
                .resource_version
                .parse::<u64>()
                .ok()
                .filter(|&r| r > 0)
                .ok_or_else(|| {
                    ClientError::codec(format!(
                        "cleanup GET {:?} returned invalid metadata.resourceVersion {:?}",
                        target.name, cm.metadata.resource_version
                    ))
                })?;
            Ok(Some((cm.metadata.uid, rv)))
        }
        Err(e) if e.is_not_found() => Ok(None),
        Err(e) => Err(e),
    }
}

struct WatchTaskParams {
    watch_id: usize,
    label: String,
    client: RemoteClient,
    collection: CollectionRef,
    /// Options of the first watch request.
    opts: WatchOptions,
    start_rv: u64,
    send_initial_events: bool,
    namespace: String,
    key_prefix: String,
    run_label: String,
    initial_state: Option<BTreeMap<String, LiveEntry>>,
    initial_uids: BTreeMap<String, String>,
    shared: Arc<SharedState>,
    drain_rx: tokio_watch::Receiver<Option<u64>>,
    drain_timeout: Duration,
    /// Label selector and server-side timeout of resumed watch requests.
    label_selector: String,
    timeout_seconds: i64,
}

/// Returns `true` iff a watch stream error is a recoverable transport
/// interruption (stream closed / TCP reset / idle timeout) that may be resumed
/// from the last delivered `resourceVersion`.
///
/// **Resume-path condition (R6 finding 8):** codec errors
/// ([`ClientErrorKind::Codec`]) and API status errors are NEVER resumable: a
/// malformed wire frame or invalid watch envelope is a proved protocol
/// violation, and `410 Gone` / `ResourceExpired` is preserved as
/// [`WatchEnd::HistoryCompacted`].
fn is_recoverable_watch_transport_error(err: &ClientError) -> bool {
    matches!(
        err.kind(),
        ClientErrorKind::StreamClosed | ClientErrorKind::Transport | ClientErrorKind::Timeout
    )
}

/// Returns `true` iff an in-band Kubernetes `Status` watch `ERROR` event is
/// `410 Gone` / `ResourceExpired`.
fn is_watch_status_gone(status: &rk_api_meta::Status) -> bool {
    ClientError::from_status(status.clone()).is_gone()
}

/// A watch request that ends this quickly without delivering anything did
/// not really serve the stream (the shortest legitimate server-side timeout
/// is one second).
const WATCH_QUICK_FAILURE: Duration = Duration::from_millis(250);
/// Consecutive such failures (or failed resume requests) after which the
/// stream is given up as closed by the server.
const WATCH_RESUME_MAX_QUICK_FAILURES: usize = 3;

/// Opens the next segment of a watch stream: everything strictly after
/// `from_rv`, the last resourceVersion the stream delivered.
async fn resume_watch(p: &WatchTaskParams, from_rv: u64) -> Result<RemoteWatch, ClientError> {
    let opts = WatchOptions::from_resource_version(from_rv.to_string())
        .with_label_selector(p.label_selector.clone())
        .with_timeout_seconds(p.timeout_seconds);
    p.client
        .watch(&RequestContext::default(), &p.collection, &opts)
        .await
}

const fn content_format_label(fmt: ContentFormat) -> &'static str {
    match fmt {
        ContentFormat::Json => "json",
        ContentFormat::Protobuf => "protobuf",
        ContentFormat::Cbor => "cbor",
    }
}

/// Returns `true` iff every partial WatchList initial event received so far is
/// consistent with the pre-worker baseline (no corrupt value, wrong UID,
/// duplicate key, non-ADDED event, or unexpected/regressing progress bookmark).
/// Used before retrying an interrupted initial snapshot so a corrupt initial
/// event or regressing bookmark is NEVER discarded (R7 P0-8 & P1-9, R8 P1-4).
fn partial_watchlist_events_match_baseline(
    events: &[RecordedWatchEvent],
    baseline: Option<&BTreeMap<String, LiveEntry>>,
    baseline_uids: &BTreeMap<String, String>,
    allow_bookmarks: bool,
) -> bool {
    let mut seen_keys = BTreeSet::new();
    let mut last_bm_rv: Option<u64> = None;
    for ev in events {
        if ev.kind == WatchEventKind::Bookmark && !ev.initial_events_end {
            if !allow_bookmarks || ev.rv == 0 {
                return false;
            }
            if last_bm_rv.is_some_and(|prev| ev.rv < prev) {
                return false;
            }
            last_bm_rv = Some(last_bm_rv.map_or(ev.rv, |prev| prev.max(ev.rv)));
            continue;
        }
        if ev.kind != WatchEventKind::Added {
            return false;
        }
        let Some(key) = ev.key.as_deref() else {
            return false;
        };
        if !seen_keys.insert(key) {
            return false;
        }
        let Some(val) = ev.value.as_deref() else {
            return false;
        };
        if let Some(uid) = ev.uid.as_deref() {
            if uid.is_empty() {
                return false;
            }
            if let Some(exp_uid) = baseline_uids.get(key) {
                if uid != exp_uid {
                    return false;
                }
            }
        }
        if let Some(base) = baseline {
            let Some(exp) = base.get(key) else {
                return false;
            };
            if exp.value != val || exp.rv != ev.rv {
                return false;
            }
        }
    }
    true
}

/// Builds a completed watch handle when the very first watch open returned a
/// terminal error that must be preserved in the report (e.g. HTTP 410 Gone ->
/// `WatchEnd::HistoryCompacted`, or wire `Codec` -> `WatchEnd::ProtocolError`;
/// R7 P1-9).
fn spawn_terminal_watch_handle(
    params: WatchTaskParams,
    end: WatchEnd,
    detail: String,
    protocol_issues: Vec<WatchProtocolIssue>,
) -> JoinHandle<(WatchStreamRecord, WatchRunInfo)> {
    let wire_format = content_format_label(params.client.preferred_format()).to_owned();
    let wire_formats = vec![wire_format.clone()];
    tokio::spawn(async move {
        let run_info = WatchRunInfo {
            watch_id: params.watch_id,
            segments: 1,
            end,
            detail: Some(detail),
        };
        let record = WatchStreamRecord {
            watch_id: params.watch_id,
            label: params.label,
            start_rv: params.start_rv,
            send_initial_events: params.send_initial_events,
            allow_bookmarks: params.opts.allow_watch_bookmarks,
            wire_format,
            wire_formats,
            initial_state: params.initial_state,
            events: Vec::new(),
            completed_cleanly: false,
            required_fence_rv: None,
            termination: end.to_termination(),
            protocol_issues,
            initial_uids: params.initial_uids,
        };
        (record, run_info)
    })
}

/// Starts one watch stream and the task that carries it to the drain fence.
///
/// The stream stays available for as long as the workload runs: silence is
/// never a failure, and when the server ends a watch request (at its
/// `timeoutSeconds`, or on a recoverable transport interruption) the task opens
/// the next one from the last resourceVersion it was given and appends its
/// events to the same record. Wire codec and object-decode errors are NEVER
/// resumed past; they are recorded as protocol violations (R6 finding 8). A
/// `410 Gone` / `ResourceExpired` error (including on first open; R7 P1-9) is
/// preserved as [`WatchEnd::HistoryCompacted`] (R6 finding 6).
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn spawn_watch_task(
    params: WatchTaskParams,
) -> Result<JoinHandle<(WatchStreamRecord, WatchRunInfo)>, String> {
    let ctx = RequestContext::default();
    // Start timing BEFORE sending the HTTP watch request / awaiting headers so
    // delayed headers near `timeoutSeconds` count toward total watch duration
    // (R8 P1-5).
    let mut attempt_started = tokio::time::Instant::now();
    let mut stream = match params
        .client
        .watch(&ctx, &params.collection, &params.opts)
        .await
    {
        Ok(s) => s,
        Err(e) if e.is_gone() => {
            // Preserve first-open HTTP 410 Gone as HistoryCompacted (inconclusive)
            // rather than failing the whole run through WatchStart (R7 P1-9).
            let detail = format!(
                "watch {} initial open rejected with 410 expired: {e}",
                params.label
            );
            return Ok(spawn_terminal_watch_handle(
                params,
                WatchEnd::HistoryCompacted,
                detail,
                Vec::new(),
            ));
        }
        Err(e) if e.kind() == ClientErrorKind::Codec => {
            let detail = format!("watch {} initial open wire codec error: {e}", params.label);
            let issues = vec![WatchProtocolIssue {
                kind: WatchViolationKind::ProtocolViolation,
                event_index: Some(0),
                key: None,
                rv: None,
                message: detail.clone(),
            }];
            return Ok(spawn_terminal_watch_handle(
                params,
                WatchEnd::ProtocolError,
                detail,
                issues,
            ));
        }
        Err(e) => return Err(format!("failed to start watch {}: {e}", params.label)),
    };
    let negotiated = stream.format();
    params.shared.record_format(negotiated);
    let wire_format = content_format_label(negotiated).to_owned();
    let mut wire_formats = vec![wire_format.clone()];

    // For KEP-3157 WatchList, wait for the initial snapshot + `initial-events-end`
    // bookmark to arrive before starting writers so the initial phase is cleanly
    // established. If the server legally ends the stream on `timeoutSeconds`
    // before sending the bookmark (stock kube-apiserver watch.go:436), retry
    // opening the initial snapshot before writers start (or end with
    // DriverDeadline -> Inconclusive if the deadline expires; R7 P1-9), while
    // NEVER discarding any corrupt initial event or protocol violation (R7 P0-8).
    let mut events = Vec::new();
    let mut protocol_issues: Vec<WatchProtocolIssue> = Vec::new();
    let mut max_rv = if params.send_initial_events {
        0
    } else {
        params.start_rv
    };
    let mut end: Option<WatchEnd> = None;
    let mut end_detail: Option<String> = None;
    let mut init_segments = 1usize;

    if params.send_initial_events {
        let init_deadline = tokio::time::Instant::now() + params.drain_timeout;
        let min_server_timeout =
            Duration::from_secs(u64::try_from(params.timeout_seconds.max(1)).unwrap_or(1))
                .saturating_sub(Duration::from_millis(200));
        let mut init_quick_failures = 0usize;
        loop {
            match tokio::time::timeout_at(init_deadline, stream.next_event()).await {
                Ok(Some(Ok(ev))) => {
                    let gone_status = match &ev {
                        ClientWatchEvent::Error(st) if is_watch_status_gone(st) => {
                            Some(format!("watch initial 410 expired: {}", st.message))
                        }
                        _ => None,
                    };
                    let other_err = match &ev {
                        ClientWatchEvent::Error(st) if gone_status.is_none() => {
                            Some(format!("watch initial ERROR event: {}", st.message))
                        }
                        _ => None,
                    };
                    match decode_watch_event(
                        ev,
                        &params.namespace,
                        &params.key_prefix,
                        &params.run_label,
                        params.shared.now_ns(),
                        &params.shared,
                        false,
                    ) {
                        DecodedWatchEvent::Event(rec) => {
                            let is_end = rec.initial_events_end;
                            if rec.kind != WatchEventKind::Error {
                                max_rv = max_rv.max(rec.rv);
                            }
                            events.push(rec);
                            if is_end {
                                break;
                            }
                        }
                        DecodedWatchEvent::ProtocolIssue(mut issue) => {
                            let is_protocol_err =
                                issue.kind == WatchViolationKind::ProtocolViolation;
                            let msg = issue.message.clone();
                            issue.event_index = Some(events.len());
                            protocol_issues.push(issue);
                            if is_protocol_err {
                                end = Some(WatchEnd::ProtocolError);
                                end_detail = Some(msg);
                                break;
                            }
                        }
                        DecodedWatchEvent::Ignored => {}
                    }
                    if let Some(detail) = gone_status {
                        // Drop the in-band 410 ERROR record so it is classified
                        // as `IncompleteCoverage` (HistoryCompacted), not
                        // `ServerWatchError` (R6 finding 6).
                        if events
                            .last()
                            .is_some_and(|e| e.kind == WatchEventKind::Error)
                        {
                            events.pop();
                        }
                        end = Some(WatchEnd::HistoryCompacted);
                        end_detail = Some(detail);
                        break;
                    }
                    if let Some(detail) = other_err {
                        protocol_issues.push(WatchProtocolIssue {
                            kind: WatchViolationKind::IncompleteCoverage,
                            event_index: Some(events.len()),
                            key: None,
                            rv: Some(max_rv),
                            message: detail.clone(),
                        });
                        end = Some(WatchEnd::ServerError);
                        end_detail = Some(detail);
                        break;
                    }
                }
                Ok(Some(Err(err))) if err.kind() == ClientErrorKind::Codec => {
                    let detail = format!("watch initial wire codec error: {err}");
                    protocol_issues.push(WatchProtocolIssue {
                        kind: WatchViolationKind::ProtocolViolation,
                        event_index: Some(events.len()),
                        key: None,
                        rv: None,
                        message: detail.clone(),
                    });
                    end = Some(WatchEnd::ProtocolError);
                    end_detail = Some(detail);
                    break;
                }
                Ok(Some(Err(err))) if err.is_gone() => {
                    end = Some(WatchEnd::HistoryCompacted);
                    end_detail = Some(format!("watch initial 410 expired: {err}"));
                    break;
                }
                Ok(Some(Err(err))) if !is_recoverable_watch_transport_error(&err) => {
                    let detail = format!(
                        "watch initial non-recoverable error ({}): {err}",
                        err.kind()
                    );
                    protocol_issues.push(WatchProtocolIssue {
                        kind: WatchViolationKind::IncompleteCoverage,
                        event_index: Some(events.len()),
                        key: None,
                        rv: Some(max_rv),
                        message: detail.clone(),
                    });
                    end = Some(WatchEnd::ServerError);
                    end_detail = Some(detail);
                    break;
                }
                Ok(Some(Err(_)) | None) => {
                    // Never discard an interrupted initial attempt that already
                    // delivered a corrupt initial event, regressing bookmark,
                    // or protocol violation (R7 P0-8, R8 P1-4).
                    if !protocol_issues.is_empty()
                        || !partial_watchlist_events_match_baseline(
                            &events,
                            params.initial_state.as_ref(),
                            &params.initial_uids,
                            params.opts.allow_watch_bookmarks,
                        )
                    {
                        end = Some(WatchEnd::ServerClosed);
                        end_detail = Some(
                            "watch closed during initial phase after invalid event".to_owned(),
                        );
                        break;
                    }
                    let legal_server_timeout = attempt_started.elapsed() >= min_server_timeout;
                    if legal_server_timeout {
                        init_quick_failures = 0;
                    } else {
                        init_quick_failures += 1;
                    }
                    if init_quick_failures >= WATCH_RESUME_MAX_QUICK_FAILURES {
                        end = Some(WatchEnd::ServerClosed);
                        end_detail = Some(
                            "watch repeatedly closed during initial phase without initial-events-end"
                                .to_owned(),
                        );
                        break;
                    }
                    if tokio::time::Instant::now() >= init_deadline {
                        end = Some(if legal_server_timeout {
                            WatchEnd::DriverDeadline
                        } else {
                            WatchEnd::ServerClosed
                        });
                        end_detail = Some(if legal_server_timeout {
                            "driver deadline expired after server timeoutSeconds during WatchList initial phase"
                                .to_owned()
                        } else {
                            "watch closed during initial phase".to_owned()
                        });
                        break;
                    }
                    if init_quick_failures > 0 {
                        let backoff = Duration::from_millis(50 * init_quick_failures as u64);
                        let _slept =
                            tokio::time::timeout_at(init_deadline, tokio::time::sleep(backoff))
                                .await;
                    }
                    // Start timing BEFORE sending the retry watch request (R8 P1-5).
                    let next_attempt_started = tokio::time::Instant::now();
                    match tokio::time::timeout_at(
                        init_deadline,
                        params.client.watch(&ctx, &params.collection, &params.opts),
                    )
                    .await
                    {
                        Err(_) => {
                            end = Some(WatchEnd::DriverDeadline);
                            end_detail = Some(
                                "driver deadline expired retrying WatchList initial phase"
                                    .to_owned(),
                            );
                            break;
                        }
                        Ok(Ok(next_stream)) => {
                            let next_fmt = next_stream.format();
                            params.shared.record_format(next_fmt);
                            wire_formats.push(content_format_label(next_fmt).to_owned());
                            stream = next_stream;
                            init_segments += 1;
                            events.clear();
                            max_rv = 0;
                            attempt_started = next_attempt_started;
                        }
                        Ok(Err(err)) if err.is_gone() => {
                            end = Some(WatchEnd::HistoryCompacted);
                            end_detail = Some(format!("watch initial retry 410 expired: {err}"));
                            break;
                        }
                        Ok(Err(err)) if err.kind() == ClientErrorKind::Codec => {
                            let detail = format!("watch initial retry wire codec error: {err}");
                            protocol_issues.push(WatchProtocolIssue {
                                kind: WatchViolationKind::ProtocolViolation,
                                event_index: Some(events.len()),
                                key: None,
                                rv: None,
                                message: detail.clone(),
                            });
                            end = Some(WatchEnd::ProtocolError);
                            end_detail = Some(detail);
                            break;
                        }
                        Ok(Err(err)) if !is_recoverable_watch_transport_error(&err) => {
                            let detail = format!(
                                "watch initial retry non-recoverable error ({}): {err}",
                                err.kind()
                            );
                            protocol_issues.push(WatchProtocolIssue {
                                kind: WatchViolationKind::IncompleteCoverage,
                                event_index: Some(events.len()),
                                key: None,
                                rv: Some(max_rv),
                                message: detail.clone(),
                            });
                            end = Some(WatchEnd::ServerError);
                            end_detail = Some(detail);
                            break;
                        }
                        Ok(Err(err)) => {
                            init_quick_failures += 1;
                            if init_quick_failures >= WATCH_RESUME_MAX_QUICK_FAILURES {
                                end = Some(WatchEnd::ServerClosed);
                                end_detail = Some(format!("watch initial retry failed: {err}"));
                                break;
                            }
                        }
                    }
                }
                Err(_) => {
                    end = Some(WatchEnd::DriverDeadline);
                    end_detail =
                        Some("driver deadline expired during WatchList initial phase".to_owned());
                    break;
                }
            }
        }
    }
    if end.is_none() {
        params.shared.advance_watch_high_water(max_rv);
    }

    let mut drain_rx = params.drain_rx.clone();
    let handle = tokio::spawn(async move {
        let mut drain_target: Option<u64> = *drain_rx.borrow();
        let mut drain_deadline: Option<tokio::time::Instant> =
            drain_target.map(|_| tokio::time::Instant::now() + params.drain_timeout);
        let mut segments = init_segments;
        let mut quick_failures = 0usize;
        let mut segment_started = attempt_started;
        let mut segment_progress = false;

        while end.is_none() {
            if drain_target.is_some_and(|target| max_rv >= target) {
                end = Some(WatchEnd::ReachedFence);
                break;
            }
            // `None`: the drain deadline passed. Before the fence is
            // announced there is no deadline at all.
            let next = async {
                match drain_deadline {
                    Some(deadline) => tokio::time::timeout_at(deadline, stream.next_event())
                        .await
                        .ok(),
                    None => Some(stream.next_event().await),
                }
            };
            tokio::select! {
                ev_res = next => {
                    match ev_res {
                        None => {
                            end = Some(WatchEnd::DriverDeadline);
                            end_detail = Some("driver drain deadline expired".to_owned());
                        }
                        Some(Some(Ok(ev))) => {
                            let gone_status = match &ev {
                                ClientWatchEvent::Error(st) if is_watch_status_gone(st) => {
                                    Some(format!("in-band 410 expired: {}", st.message))
                                }
                                _ => None,
                            };
                            let other_err = match &ev {
                                ClientWatchEvent::Error(st) if gone_status.is_none() => {
                                    Some(format!("in-band watch ERROR: {}", st.message))
                                }
                                _ => None,
                            };
                            match decode_watch_event(
                                ev,
                                &params.namespace,
                                &params.key_prefix,
                                &params.run_label,
                                params.shared.now_ns(),
                                &params.shared,
                                true,
                            ) {
                                DecodedWatchEvent::Event(rec) => {
                                    if rec.kind != WatchEventKind::Error {
                                        max_rv = max_rv.max(rec.rv);
                                        params.shared.advance_watch_high_water(max_rv);
                                        segment_progress = true;
                                    }
                                    events.push(rec);
                                }
                                DecodedWatchEvent::ProtocolIssue(mut issue) => {
                                    let is_protocol_err =
                                        issue.kind == WatchViolationKind::ProtocolViolation;
                                    let msg = issue.message.clone();
                                    issue.event_index = Some(events.len());
                                    protocol_issues.push(issue);
                                    if is_protocol_err {
                                        // Corrupt object payload / unexpected fields:
                                        // stop immediately, never resume (R6 finding 8).
                                        end = Some(WatchEnd::ProtocolError);
                                        end_detail = Some(msg);
                                    }
                                }
                                DecodedWatchEvent::Ignored => {}
                            }
                            if let Some(detail) = gone_status {
                                // Drop the in-band 410 ERROR record so legal
                                // compaction is classified as `IncompleteCoverage`,
                                // not `ServerWatchError` (R6 finding 6).
                                if events
                                    .last()
                                    .is_some_and(|e| e.kind == WatchEventKind::Error)
                                {
                                    events.pop();
                                }
                                end = Some(WatchEnd::HistoryCompacted);
                                end_detail = Some(detail);
                            } else if let Some(detail) = other_err {
                                protocol_issues.push(WatchProtocolIssue {
                                    kind: WatchViolationKind::IncompleteCoverage,
                                    event_index: Some(events.len()),
                                    key: None,
                                    rv: Some(max_rv),
                                    message: detail.clone(),
                                });
                                end = Some(WatchEnd::ServerError);
                                end_detail = Some(detail);
                            }
                        }
                        Some(Some(Err(err))) if err.kind() == ClientErrorKind::Codec => {
                            // Never resume past a wire codec error (R6 finding 8).
                            let detail = format!("watch wire codec error after rv={max_rv}: {err}");
                            protocol_issues.push(WatchProtocolIssue {
                                kind: WatchViolationKind::ProtocolViolation,
                                event_index: Some(events.len()),
                                key: None,
                                rv: Some(max_rv),
                                message: detail.clone(),
                            });
                            end = Some(WatchEnd::ProtocolError);
                            end_detail = Some(detail);
                        }
                        Some(Some(Err(err))) if err.is_gone() => {
                            // Legal compacted history (R6 finding 6).
                            end = Some(WatchEnd::HistoryCompacted);
                            end_detail = Some(format!("watch 410 expired after rv={max_rv}: {err}"));
                        }
                        Some(Some(Err(err))) if !is_recoverable_watch_transport_error(&err) => {
                            let detail = format!("non-recoverable watch error ({}): {err}", err.kind());
                            protocol_issues.push(WatchProtocolIssue {
                                kind: WatchViolationKind::IncompleteCoverage,
                                event_index: Some(events.len()),
                                key: None,
                                rv: Some(max_rv),
                                message: detail.clone(),
                            });
                            end = Some(WatchEnd::ServerError);
                            end_detail = Some(detail);
                        }
                        Some(Some(Err(_)) | None) => {
                            // Clean EOF (e.g. server `timeoutSeconds`) or
                            // recoverable transport interruption: resume from
                            // the last delivered resourceVersion.
                            if segment_progress || segment_started.elapsed() >= WATCH_QUICK_FAILURE {
                                quick_failures = 0;
                            } else {
                                quick_failures += 1;
                            }
                            let mut resumed: Option<(RemoteWatch, tokio::time::Instant)> = None;
                            while quick_failures < WATCH_RESUME_MAX_QUICK_FAILURES {
                                if quick_failures > 0 {
                                    tokio::time::sleep(Duration::from_millis(
                                        50 * quick_failures as u64,
                                    ))
                                    .await;
                                }
                                // Start timing BEFORE sending the resumed HTTP watch request (R8 P1-5).
                                let next_segment_started = tokio::time::Instant::now();
                                let attempt = resume_watch(&params, max_rv);
                                let opened = match drain_deadline {
                                    Some(deadline) => {
                                        match tokio::time::timeout_at(deadline, attempt).await {
                                            Ok(opened) => opened,
                                            Err(_) => {
                                                end = Some(WatchEnd::DriverDeadline);
                                                end_detail = Some("driver drain deadline expired during watch resume".to_owned());
                                                break;
                                            }
                                        }
                                    }
                                    None => attempt.await,
                                };
                                match opened {
                                    Ok(next_stream) => {
                                        resumed = Some((next_stream, next_segment_started));
                                        break;
                                    }
                                    Err(err) if err.is_gone() => {
                                        // Preserve legal 410 ResourceExpired on
                                        // resume instead of discarding it as
                                        // ServerClosed (R6 finding 6).
                                        end = Some(WatchEnd::HistoryCompacted);
                                        end_detail = Some(format!(
                                            "resume from rv={max_rv} rejected with 410 expired: {err}"
                                        ));
                                        break;
                                    }
                                    Err(err) if err.kind() == ClientErrorKind::Codec => {
                                        let detail = format!(
                                            "resume from rv={max_rv} hit codec error: {err}"
                                        );
                                        protocol_issues.push(WatchProtocolIssue {
                                            kind: WatchViolationKind::ProtocolViolation,
                                            event_index: Some(events.len()),
                                            key: None,
                                            rv: Some(max_rv),
                                            message: detail.clone(),
                                        });
                                        end = Some(WatchEnd::ProtocolError);
                                        end_detail = Some(detail);
                                        break;
                                    }
                                    Err(err) if !is_recoverable_watch_transport_error(&err) => {
                                        // Apply transport-only retry predicate to
                                        // opening a resumed watch stream and retain
                                        // the first terminal API error (403/500) so
                                        // a subsequent resume, 410, or checker timeout
                                        // cannot erase or downgrade it (R7 P1-11, R8 P1-6).
                                        let detail = format!(
                                            "resume from rv={max_rv} rejected with non-recoverable error ({}): {err}",
                                            err.kind()
                                        );
                                        protocol_issues.push(WatchProtocolIssue {
                                            kind: WatchViolationKind::IncompleteCoverage,
                                            event_index: Some(events.len()),
                                            key: None,
                                            rv: Some(max_rv),
                                            message: detail.clone(),
                                        });
                                        end = Some(WatchEnd::ServerError);
                                        end_detail = Some(detail);
                                        break;
                                    }
                                    Err(err) => {
                                        end_detail = Some(format!("resume from rv={max_rv} failed: {err}"));
                                        quick_failures += 1;
                                    }
                                }
                            }
                            match resumed {
                                Some((next_stream, started_at)) => {
                                    // Record EVERY resumed connection's negotiated
                                    // wire format so a protobuf watch that falls back
                                    // to JSON on resume never slips past pure-protobuf
                                    // checks (R8 P1-14).
                                    let next_fmt = next_stream.format();
                                    params.shared.record_format(next_fmt);
                                    wire_formats.push(content_format_label(next_fmt).to_owned());
                                    stream = next_stream;
                                    segments += 1;
                                    segment_started = started_at;
                                    segment_progress = false;
                                }
                                None => {
                                    if end.is_none() {
                                        end = Some(WatchEnd::ServerClosed);
                                    }
                                }
                            }
                        }
                    }
                }
                changed = drain_rx.changed() => {
                    if changed.is_ok() {
                        drain_target = *drain_rx.borrow();
                        if drain_target.is_some() && drain_deadline.is_none() {
                            drain_deadline = Some(tokio::time::Instant::now() + params.drain_timeout);
                        }
                    } else {
                        end = Some(WatchEnd::Aborted);
                    }
                }
            }
        }

        // A stream is only cleanly complete when it positively reached the
        // announced drain fence (P1-3).
        let end = end.unwrap_or(WatchEnd::Aborted);
        let run_info = WatchRunInfo {
            watch_id: params.watch_id,
            segments,
            end,
            detail: end_detail,
        };
        let record = WatchStreamRecord {
            watch_id: params.watch_id,
            label: params.label,
            start_rv: params.start_rv,
            send_initial_events: params.send_initial_events,
            allow_bookmarks: params.opts.allow_watch_bookmarks,
            wire_format,
            wire_formats,
            initial_state: params.initial_state,
            events,
            completed_cleanly: end == WatchEnd::ReachedFence,
            required_fence_rv: drain_target,
            termination: end.to_termination(),
            protocol_issues,
            initial_uids: params.initial_uids,
        };
        (record, run_info)
    });

    Ok(handle)
}

/// Outcome of decoding one framed watch event.
enum DecodedWatchEvent {
    Event(RecordedWatchEvent),
    ProtocolIssue(WatchProtocolIssue),
    Ignored,
}

/// Decodes one watch event, validating the label selector and ConfigMap payload
/// BEFORE projecting into [`RecordedWatchEvent`] (R6 findings 8 & 9).
fn decode_watch_event(
    ev: ClientWatchEvent<rk_client_api::RawObject>,
    expected_namespace: &str,
    key_prefix: &str,
    expected_run_label: &str,
    recv_ns: u64,
    shared: &SharedState,
    witness: bool,
) -> DecodedWatchEvent {
    match ev {
        ClientWatchEvent::Bookmark {
            resource_version,
            initial_events_end,
        } => {
            let rv = resource_version.parse::<u64>().unwrap_or(0);
            DecodedWatchEvent::Event(RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                uid: None,
                rv,
                initial_events_end,
                recv_ns,
            })
        }
        ClientWatchEvent::Error(_) => DecodedWatchEvent::Event(RecordedWatchEvent {
            kind: WatchEventKind::Error,
            key: None,
            value: None,
            uid: None,
            rv: 0,
            initial_events_end: false,
            recv_ns,
        }),
        ClientWatchEvent::Added(raw) => decode_data_watch_event(
            WatchEventKind::Added,
            &raw,
            expected_namespace,
            key_prefix,
            expected_run_label,
            recv_ns,
            shared,
            witness,
        ),
        ClientWatchEvent::Modified(raw) => decode_data_watch_event(
            WatchEventKind::Modified,
            &raw,
            expected_namespace,
            key_prefix,
            expected_run_label,
            recv_ns,
            shared,
            false,
        ),
        ClientWatchEvent::Deleted(raw) => decode_data_watch_event(
            WatchEventKind::Deleted,
            &raw,
            expected_namespace,
            key_prefix,
            expected_run_label,
            recv_ns,
            shared,
            false,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_data_watch_event(
    kind: WatchEventKind,
    raw: &rk_client_api::RawObject,
    expected_namespace: &str,
    key_prefix: &str,
    expected_run_label: &str,
    recv_ns: u64,
    shared: &SharedState,
    witness_creation: bool,
) -> DecodedWatchEvent {
    shared.record_format(raw.body.format);
    // Finding 8: an undecodable object payload inside a framed watch event is
    // a proved protocol violation, never silently dropped via `.ok()?`.
    let cm: ConfigMap = match decode_kube_message(&raw.body) {
        Ok(cm) => cm,
        Err(e) => {
            return DecodedWatchEvent::ProtocolIssue(WatchProtocolIssue {
                kind: WatchViolationKind::ProtocolViolation,
                event_index: None,
                key: None,
                rv: None,
                message: format!("failed to decode ConfigMap payload in {kind} watch event: {e}"),
            });
        }
    };
    let name = cm.metadata.name;
    let rv = cm.metadata.resource_version.parse::<u64>().unwrap_or(0);
    if cm.type_meta.api_version != "v1" || cm.type_meta.kind != "ConfigMap" {
        return DecodedWatchEvent::ProtocolIssue(WatchProtocolIssue {
            kind: WatchViolationKind::ProtocolViolation,
            event_index: None,
            key: (!name.is_empty()).then_some(name),
            rv: (rv > 0).then_some(rv),
            message: format!(
                "{kind} watch event carried unexpected TypeMeta (apiVersion={:?}, kind={:?})",
                cm.type_meta.api_version, cm.type_meta.kind
            ),
        });
    }
    // Finding 9 & R7 P1-12: validate non-empty expected namespace AND label
    // selector BEFORE projecting by name prefix so objects outside the
    // requested selector (or missing namespace) are caught as `SelectorMismatch`.
    if cm.metadata.namespace != expected_namespace {
        return DecodedWatchEvent::ProtocolIssue(WatchProtocolIssue {
            kind: WatchViolationKind::SelectorMismatch,
            event_index: None,
            key: Some(name),
            rv: Some(rv),
            message: format!(
                "{kind} event delivered ConfigMap in namespace {:?} (expected {expected_namespace:?})",
                cm.metadata.namespace
            ),
        });
    }
    let got_run_label = cm
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(RUN_LABEL_KEY))
        .map(String::as_str);
    if got_run_label != Some(expected_run_label) {
        return DecodedWatchEvent::ProtocolIssue(WatchProtocolIssue {
            kind: WatchViolationKind::SelectorMismatch,
            event_index: None,
            key: Some(name),
            rv: Some(rv),
            message: format!(
                "{kind} event delivered ConfigMap with {RUN_LABEL_KEY}={got_run_label:?} outside label selector {RUN_LABEL_KEY}={expected_run_label:?}"
            ),
        });
    }
    // Finding 9 (payload integrity): every ConfigMap written by this driver
    // carries only `data["v"]` and no `binaryData`; unexpected payload fields
    // indicate object substitution or corruption.
    if cm
        .data
        .as_ref()
        .is_some_and(|d| d.keys().any(|k| k != DATA_FIELD))
        || cm.binary_data.as_ref().is_some_and(|b| !b.is_empty())
    {
        return DecodedWatchEvent::ProtocolIssue(WatchProtocolIssue {
            kind: WatchViolationKind::ProtocolViolation,
            event_index: None,
            key: Some(name),
            rv: Some(rv),
            message: format!(
                "{kind} event for ConfigMap carried unexpected payload fields outside data.{DATA_FIELD}"
            ),
        });
    }
    if !name.starts_with(key_prefix) {
        return DecodedWatchEvent::Ignored;
    }
    if witness_creation {
        if let Some(nonce) = cm
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(CREATE_NONCE_ANNOTATION_KEY))
        {
            shared.witness_added(nonce, &name, &cm.metadata.uid);
        }
    }
    // Preserve `Option<String>` explicitly (missing `data.v` -> `None`,
    // empty `""` -> `Some("")`) so WatchValidator never treats missing/empty
    // DELETED payloads as wildcards (P1-6), AND preserve `metadata.uid`
    // (R6 finding 9).
    if matches!(kind, WatchEventKind::Added | WatchEventKind::Modified) {
        shared.record_version_uid(&name, rv, &cm.metadata.uid);
    }
    let value = cm.data.as_ref().and_then(|d| d.get(DATA_FIELD)).cloned();
    DecodedWatchEvent::Event(RecordedWatchEvent {
        kind,
        key: Some(name),
        value,
        uid: Some(cm.metadata.uid),
        rv,
        initial_events_end: false,
        recv_ns,
    })
}

struct WorkerParams {
    worker_id: usize,
    client: RemoteClient,
    secondary: Option<RemoteClient>,
    collection: CollectionRef,
    namespace: String,
    key_prefix: String,
    label_selector: String,
    run_label: String,
    key_count: usize,
    ops_per_worker: usize,
    seed: u64,
    shared: Arc<SharedState>,
}

#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn run_worker(p: WorkerParams) -> Result<(), String> {
    let mut rng = DstRng::new(p.seed);
    let ctx = RequestContext::default();

    for seq in 0..p.ops_per_worker {
        let key_idx = rng.gen_index(p.key_count);
        let key = format!("{}k{key_idx}", p.key_prefix);
        let roll = rng.gen_range(0..100);

        match roll {
            0..=21 => {
                // Create
                let value = format!("w{}-s{seq}-c", p.worker_id);
                let call = p.shared.now_ns();
                let (out, nonce, created_uid) = create_configmap(
                    &p.client,
                    &p.collection,
                    &p.namespace,
                    &key,
                    &value,
                    &p.run_label,
                    &p.shared,
                )
                .await?;
                let ret = p.shared.now_ns();
                if let KvOutput::Created { rv } = &out {
                    p.shared.record_rv(*rv);
                }
                let op_id =
                    p.shared
                        .push_op(p.worker_id, KvInput::Create { key, value }, call, out, ret);
                p.shared.attach_create_op_id(&nonce, op_id);
                p.shared.record_op_uid(op_id, created_uid.as_deref());
            }
            22..=45 => {
                // Optimistic CAS Update on a resourceVersion this attempt owns
                // (so it can only ever apply to this attempt's own object).
                let owned = p.shared.owned_object(&key);
                let expected_rv = pick_expected_rv(&p.shared, owned.as_ref(), &mut rng);
                let value = format!("w{}-s{seq}-u", p.worker_id);
                let call = p.shared.now_ns();
                let (out, updated_uid) = update_configmap(
                    &p.client,
                    &p.namespace,
                    &key,
                    expected_rv,
                    owned.as_ref(),
                    &value,
                    &p.run_label,
                    &p.shared,
                )
                .await?;
                let ret = p.shared.now_ns();
                if let KvOutput::Updated { rv } = &out {
                    p.shared.record_rv(*rv);
                }
                let op_id = p.shared.push_op(
                    p.worker_id,
                    KvInput::Update {
                        key,
                        expected_rv,
                        value,
                    },
                    call,
                    out,
                    ret,
                );
                p.shared.record_op_uid(op_id, updated_uid.as_deref());
                // The expected RV was derived from an observation at
                // `owned.rv`, made before this request was sent.
                if let Some(owned) = owned {
                    if let Ok(mut floors) = p.shared.observation_floors.lock() {
                        floors.insert(op_id, owned.rv);
                    }
                }
            }
            46..=58 => {
                // Delete (half with preconditions.resourceVersion, half
                // without). Every Delete of a key this attempt has owned
                // carries that object's UID, so it can never remove a
                // same-named replacement. A key never seen as owned gets no
                // UID to name, so its Delete always carries a resourceVersion
                // precondition that no foreign object can satisfy.
                let owned = p.shared.owned_object(&key);
                let want_rv_precondition = rng.gen_bool();
                let precondition_rv = if want_rv_precondition || owned.is_none() {
                    Some(pick_expected_rv(&p.shared, owned.as_ref(), &mut rng))
                } else {
                    None
                };
                let call = p.shared.now_ns();
                let (out, deleted_uid) = delete_configmap(
                    &p.client,
                    &p.namespace,
                    &key,
                    precondition_rv,
                    owned.as_ref().map(|o| o.uid.as_str()),
                    &p.shared,
                )
                .await?;
                let ret = p.shared.now_ns();
                let op_id = p.shared.push_op(
                    p.worker_id,
                    KvInput::Delete {
                        key,
                        precondition_rv,
                    },
                    call,
                    out,
                    ret,
                );
                p.shared.record_op_uid(op_id, deleted_uid.as_deref());
                if let Some(owned) = owned {
                    if let Ok(mut guards) = p.shared.incarnation_guards.lock() {
                        guards.insert(op_id, owned.rv);
                    }
                }
            }
            59..=78 => {
                // Get (mostly Quorum, some rv=0)
                let mode = if rng.chance(3, 4) {
                    GetRvMode::Quorum
                } else {
                    GetRvMode::Any
                };
                let (read_client, used_secondary) = match (&p.secondary, mode) {
                    (Some(sec), GetRvMode::Quorum) if rng.gen_bool() => (sec, true),
                    _ => (&p.client, false),
                };
                let target = ObjectRef::namespaced(
                    GroupVersionResource::core_v1("configmaps"),
                    p.namespace.clone(),
                    key.clone(),
                );
                let opts = match mode {
                    GetRvMode::Quorum => GetOptions::default(),
                    GetRvMode::Any => GetOptions {
                        resource_version: "0".to_owned(),
                        ..GetOptions::default()
                    },
                };
                let call = p.shared.now_ns();
                let mut got_uid: Option<String> = None;
                let out = match read_client.get(&ctx, &target, &opts).await {
                    Ok(raw) => {
                        p.shared.record_format(raw.body.format);
                        match decode_kube_message::<ConfigMap>(&raw.body) {
                            Ok(cm) => match validate_scoped_cm_payload(
                                &cm,
                                &p.namespace,
                                Some(&key),
                                None,
                                true,
                            ) {
                                Ok((rv, value)) => {
                                    // Verify UID consistency against previously
                                    // observed `(key, rv)` UIDs and proven
                                    // ownership instead of silently ignoring a
                                    // foreign non-empty UID (R8 P1-10).
                                    if let Err(detail) =
                                        p.shared.observe_version_uid(&key, rv, &cm.metadata.uid)
                                    {
                                        KvOutput::ProtocolError {
                                            detail: format!("GET {key:?}: {detail}"),
                                        }
                                    } else if !p
                                        .shared
                                        .is_proven_or_unresolved_create(&key, &cm.metadata.uid)
                                    {
                                        KvOutput::ProtocolError {
                                            detail: format!(
                                                "GET {key:?}@rv={rv} returned unowned foreign UID {:?}",
                                                cm.metadata.uid
                                            ),
                                        }
                                    } else {
                                        // Feeds later preconditions only when the UID
                                        // is proven to be this attempt's creation.
                                        p.shared.record_owned(&key, &cm.metadata.uid, rv);
                                        p.shared.record_rv(rv);
                                        got_uid = Some(cm.metadata.uid);
                                        if used_secondary {
                                            p.shared
                                                .secondary_quorum_reads_succeeded
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                        KvOutput::Found { value, rv }
                                    }
                                }
                                Err(detail) => KvOutput::ProtocolError {
                                    detail: format!("GET {key:?}: {detail}"),
                                },
                            },
                            Err(e) => KvOutput::ProtocolError {
                                detail: format!("malformed GET {key:?} response body: {e}"),
                            },
                        }
                    }
                    Err(e) if e.is_not_found() => {
                        if used_secondary {
                            p.shared
                                .secondary_quorum_reads_succeeded
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        KvOutput::NotFound
                    }
                    Err(e) if e.is_gone() => KvOutput::Expired,
                    Err(e) if e.kind() == ClientErrorKind::Codec => KvOutput::ProtocolError {
                        detail: format!("malformed GET {key:?} wire response: {e}"),
                    },
                    Err(e) if is_hard_client_error(&e) => {
                        return Err(format!("hard read rejection on GET {key:?}: {e}"));
                    }
                    Err(e) => KvOutput::ReadError {
                        detail: e.to_string(),
                    },
                };
                let ret = p.shared.now_ns();
                let op_id =
                    p.shared
                        .push_op(p.worker_id, KvInput::Get { key, mode }, call, out, ret);
                p.shared.record_op_uid(op_id, got_uid.as_deref());
            }
            _ => {
                // List: Quorum, Any (rv=0), NotOlderThan(known_rv), Exact(known_rv)
                let mode = match rng.gen_range(0..4) {
                    0 => ListRvMode::Quorum,
                    1 => ListRvMode::Any,
                    2 => pick_known_rv(&p.shared, &mut rng)
                        .map_or(ListRvMode::Quorum, ListRvMode::NotOlderThan),
                    _ => pick_known_rv(&p.shared, &mut rng)
                        .map_or(ListRvMode::Quorum, ListRvMode::Exact),
                };
                let (read_client, used_secondary) = match (&p.secondary, mode) {
                    (Some(sec), ListRvMode::Quorum) if rng.gen_bool() => (sec, true),
                    _ => (&p.client, false),
                };
                let call = p.shared.now_ns();
                let out = match list_scoped(
                    read_client,
                    &p.collection,
                    &p.namespace,
                    &p.key_prefix,
                    &p.run_label,
                    &p.label_selector,
                    mode,
                    &p.shared,
                )
                .await
                {
                    Ok(ScopedList {
                        list_rv,
                        items,
                        uids,
                        ..
                    }) => {
                        p.shared.record_rv(list_rv);
                        for (k, entry) in &items {
                            p.shared.record_rv(entry.rv);
                            // `record_owned` ignores UIDs that are not proven
                            // to be this attempt's. A historical (`Exact` /
                            // `rv=0`) List may be older than what is already
                            // recorded; it keeps the newest version.
                            if let Some(uid) = uids.get(k) {
                                p.shared.record_owned(k, uid, entry.rv);
                            }
                        }
                        if used_secondary {
                            p.shared
                                .secondary_quorum_reads_succeeded
                                .fetch_add(1, Ordering::Relaxed);
                        }
                        KvOutput::ListOk { list_rv, items }
                    }
                    Err(ListScopedError::DuplicateItem { name, list_rv }) => {
                        KvOutput::ProtocolError {
                            detail: format!(
                                "duplicate ConfigMap {name:?} in List response at rv={list_rv}"
                            ),
                        }
                    }
                    Err(ListScopedError::SelectorMismatch { name, detail }) => {
                        KvOutput::ProtocolError {
                            detail: format!(
                                "ConfigMap {name:?} in List response violated selector: {detail}"
                            ),
                        }
                    }
                    Err(ListScopedError::ProtocolViolation { name, detail }) => {
                        KvOutput::ProtocolError {
                            detail: format!(
                                "ConfigMap {name:?} in List response violated protocol: {detail}"
                            ),
                        }
                    }
                    Err(ListScopedError::Client(e)) if e.kind() == ClientErrorKind::Codec => {
                        KvOutput::ProtocolError {
                            detail: format!("malformed List wire response: {e}"),
                        }
                    }
                    Err(ListScopedError::Client(e)) if e.is_gone() => KvOutput::Expired,
                    Err(ListScopedError::Client(e)) if is_too_large_error(&e) => KvOutput::TooLarge,
                    Err(ListScopedError::Client(e)) if is_hard_client_error(&e) => {
                        return Err(format!("hard read rejection on LIST ({mode:?}): {e}"));
                    }
                    Err(ListScopedError::Client(e)) => KvOutput::ReadError {
                        detail: e.to_string(),
                    },
                };
                let ret = p.shared.now_ns();
                p.shared
                    .push_op(p.worker_id, KvInput::List { mode }, call, out, ret);
            }
        }
    }
    Ok(())
}

fn is_too_large_error(e: &ClientError) -> bool {
    e.status_code() == Some(504)
        || e.message().contains("too large")
        || e.message().contains("future")
}

fn pick_known_rv(shared: &SharedState, rng: &mut DstRng) -> Option<u64> {
    let g = shared.known_rvs.lock().ok()?;
    if g.is_empty() {
        None
    } else {
        Some(g[rng.gen_index(g.len())])
    }
}

/// Picks the resourceVersion precondition for a worker mutation of a key.
///
/// With an owned observation it is that version's RV (occasionally one lower,
/// to exercise 409 Conflict paths; no object other than the owned one can sit
/// at either). Without one it is this attempt's seed RV, which no version of a
/// worker key can ever carry, so the request exercises the NotFound/Conflict
/// paths without being able to apply to an object this attempt does not own.
fn pick_expected_rv(shared: &SharedState, owned: Option<&OwnedObject>, rng: &mut DstRng) -> u64 {
    match owned {
        Some(obj) => {
            if rng.chance(1, 5) && obj.rv > 1 {
                obj.rv - 1
            } else {
                obj.rv
            }
        }
        None => shared.unmatchable_rv(),
    }
}

fn build_configmap(
    namespace: &str,
    name: &str,
    value: &str,
    run_label: &str,
    attempt_token: &str,
    create_nonce: Option<&str>,
    rv: Option<u64>,
) -> ConfigMap {
    let mut labels = BTreeMap::new();
    labels.insert(RUN_LABEL_KEY.to_owned(), run_label.to_owned());
    let mut annotations = BTreeMap::new();
    annotations.insert(ATTEMPT_ANNOTATION_KEY.to_owned(), attempt_token.to_owned());
    if let Some(nonce) = create_nonce {
        annotations.insert(CREATE_NONCE_ANNOTATION_KEY.to_owned(), nonce.to_owned());
    }
    let mut data = BTreeMap::new();
    data.insert(DATA_FIELD.to_owned(), value.to_owned());
    ConfigMap {
        type_meta: TypeMeta::new("v1", "ConfigMap"),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: namespace.to_owned(),
            resource_version: rv.map_or_else(String::new, |r| r.to_string()),
            labels: Some(labels),
            annotations: Some(annotations),
            ..ObjectMeta::default()
        },
        data: Some(data),
        ..ConfigMap::default()
    }
}

/// Validates a decoded ConfigMap's TypeMeta, identity, and payload integrity
/// BEFORE projecting into `LiveEntry` or accepting a CRUD response (R7 P0-1,
/// P1-2, P1-12, P1-13, R8 P1-8).
///
/// When `require_type_meta` is `true` (all single-object CRUD responses),
/// `apiVersion` MUST be `"v1"` and `kind` MUST be `"ConfigMap"`. When `false`
/// (items inside a JSON `ConfigMapList`, where Kubernetes legitimately omits
/// per-item TypeMeta), any non-empty `apiVersion`/`kind` MUST still match
/// `"v1"` / `"ConfigMap"`.
fn validate_scoped_cm_payload(
    cm: &ConfigMap,
    expected_namespace: &str,
    expected_name: Option<&str>,
    expected_value: Option<&str>,
    require_type_meta: bool,
) -> Result<(u64, String), String> {
    if require_type_meta {
        if cm.type_meta.api_version != "v1" {
            return Err(format!(
                "response apiVersion {:?} != expected \"v1\"",
                cm.type_meta.api_version
            ));
        }
        if cm.type_meta.kind != "ConfigMap" {
            return Err(format!(
                "response kind {:?} != expected \"ConfigMap\"",
                cm.type_meta.kind
            ));
        }
    } else {
        if !cm.type_meta.api_version.is_empty() && cm.type_meta.api_version != "v1" {
            return Err(format!(
                "list item apiVersion {:?} != expected \"v1\"",
                cm.type_meta.api_version
            ));
        }
        if !cm.type_meta.kind.is_empty() && cm.type_meta.kind != "ConfigMap" {
            return Err(format!(
                "list item kind {:?} != expected \"ConfigMap\"",
                cm.type_meta.kind
            ));
        }
    }
    if let Some(exp_name) = expected_name {
        if cm.metadata.name != exp_name {
            return Err(format!(
                "response name {:?} != expected {exp_name:?}",
                cm.metadata.name
            ));
        }
    } else if cm.metadata.name.is_empty() {
        return Err("response carried empty metadata.name".to_owned());
    }
    if cm.metadata.namespace != expected_namespace {
        return Err(format!(
            "response namespace {:?} != expected {expected_namespace:?}",
            cm.metadata.namespace
        ));
    }
    if cm.metadata.uid.is_empty() {
        return Err("response carried empty metadata.uid".to_owned());
    }
    let rv = cm
        .metadata
        .resource_version
        .parse::<u64>()
        .ok()
        .filter(|&r| r > 0)
        .ok_or_else(|| {
            format!(
                "response carried invalid resourceVersion {:?}",
                cm.metadata.resource_version
            )
        })?;
    if cm.binary_data.as_ref().is_some_and(|b| !b.is_empty()) {
        return Err("response carried unexpected non-empty binaryData".to_owned());
    }
    let Some(data) = cm.data.as_ref() else {
        return Err(format!("response missing data.{DATA_FIELD}"));
    };
    if data.keys().any(|k| k != DATA_FIELD) {
        return Err(format!(
            "response carried unexpected data keys outside {DATA_FIELD}: {:?}",
            data.keys().collect::<Vec<_>>()
        ));
    }
    let Some(val) = data.get(DATA_FIELD) else {
        return Err(format!("response missing data.{DATA_FIELD}"));
    };
    if let Some(exp_val) = expected_value {
        if val != exp_val {
            return Err(format!(
                "response data.{DATA_FIELD}={val:?} != submitted {exp_val:?}"
            ));
        }
    }
    Ok((rv, val.clone()))
}

/// Validates an HTTP `Create` response against the exact manifest submitted by
/// this request BEFORE enrolling its UID in [`Ownership::proven`] (R7 P0-1).
#[allow(clippy::too_many_arguments)]
fn validate_create_response(
    created: &ConfigMap,
    expected_namespace: &str,
    expected_key: &str,
    expected_value: &str,
    expected_run_label: &str,
    expected_attempt_token: &str,
    expected_nonce: &str,
) -> Result<(u64, String), String> {
    let (rv, _) = validate_scoped_cm_payload(
        created,
        expected_namespace,
        Some(expected_key),
        Some(expected_value),
        true,
    )?;
    let got_run = created
        .metadata
        .labels
        .as_ref()
        .and_then(|l| l.get(RUN_LABEL_KEY))
        .map(String::as_str);
    if got_run != Some(expected_run_label) {
        return Err(format!(
            "create response label {RUN_LABEL_KEY}={got_run:?} != expected {expected_run_label:?}"
        ));
    }
    let got_attempt = created
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(ATTEMPT_ANNOTATION_KEY))
        .map(String::as_str);
    if got_attempt != Some(expected_attempt_token) {
        return Err(format!(
            "create response annotation {ATTEMPT_ANNOTATION_KEY}={got_attempt:?} != expected {expected_attempt_token:?}"
        ));
    }
    let got_nonce = created
        .metadata
        .annotations
        .as_ref()
        .and_then(|a| a.get(CREATE_NONCE_ANNOTATION_KEY))
        .map(String::as_str);
    if got_nonce != Some(expected_nonce) {
        return Err(format!(
            "create response annotation {CREATE_NONCE_ANNOTATION_KEY}={got_nonce:?} != expected {expected_nonce:?}"
        ));
    }
    Ok((rv, created.metadata.uid.clone()))
}

async fn create_configmap(
    client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    key: &str,
    value: &str,
    run_label: &str,
    shared: &SharedState,
) -> Result<(KvOutput, String, Option<String>), String> {
    // Registered before the request leaves so every ambiguous Create is
    // tracked individually by its unique 128-bit nonce (R6 findings 1 & 11).
    let nonce = shared.begin_create(key);
    let cm = build_configmap(
        namespace,
        key,
        value,
        run_label,
        &shared.attempt_token,
        Some(&nonce),
        None,
    );
    let body = match encode_kube_message(&cm, client.wire_preference().preferred_content_format()) {
        Ok(body) => body,
        Err(e) => {
            shared.finish_create(&nonce, CreateOutcome::Rejected, None, None);
            return Err(format!("local encode error on CREATE {key:?}: {e}"));
        }
    };
    let ctx = RequestContext::default();
    match client
        .create(&ctx, collection, body, &CreateOptions::default())
        .await
    {
        Ok(raw) => {
            shared.record_format(raw.body.format);
            match decode_kube_message::<ConfigMap>(&raw.body) {
                Ok(created) => match validate_create_response(
                    &created,
                    namespace,
                    key,
                    value,
                    run_label,
                    &shared.attempt_token,
                    &nonce,
                ) {
                    Ok((rv, uid)) => {
                        // A manifest-validated HTTP Create response with non-empty
                        // UID is the ONLY proof that enrols `(key, uid)` for
                        // deletion (R6 finding 1, R7 P0-1).
                        shared.finish_create(&nonce, CreateOutcome::Created, Some(&uid), None);
                        shared.record_version_uid(key, rv, &uid);
                        shared.record_owned(key, &uid, rv);
                        Ok((KvOutput::Created { rv }, nonce, Some(uid)))
                    }
                    Err(reason) => {
                        let detail = format!("CREATE {key:?} response mismatch: {reason}");
                        // Never enroll a mismatched or UID-less Create response;
                        // retain the request as unresolved and report a protocol
                        // violation (R7 P0-1 & P1-13).
                        shared.finish_create(
                            &nonce,
                            CreateOutcome::Ambiguous,
                            None,
                            Some(detail.clone()),
                        );
                        Ok((KvOutput::ProtocolError { detail }, nonce, None))
                    }
                },
                Err(e) => {
                    let detail = format!("malformed CREATE {key:?} response body: {e}");
                    shared.finish_create(
                        &nonce,
                        CreateOutcome::Ambiguous,
                        None,
                        Some(detail.clone()),
                    );
                    Ok((KvOutput::ProtocolError { detail }, nonce, None))
                }
            }
        }
        Err(e) if e.is_already_exists() => {
            shared.finish_create(&nonce, CreateOutcome::Rejected, None, None);
            Ok((KvOutput::AlreadyExists, nonce, None))
        }
        Err(e) if e.kind() == ClientErrorKind::Codec => {
            let detail = format!("malformed CREATE {key:?} wire response: {e}");
            shared.finish_create(&nonce, CreateOutcome::Ambiguous, None, Some(detail.clone()));
            Ok((KvOutput::ProtocolError { detail }, nonce, None))
        }
        Err(e) if is_hard_client_error(&e) => {
            shared.finish_create(&nonce, CreateOutcome::Rejected, None, None);
            Err(format!("hard write rejection on CREATE {key:?}: {e}"))
        }
        Err(e) => {
            let detail = e.to_string();
            shared.finish_create(&nonce, CreateOutcome::Ambiguous, None, Some(detail.clone()));
            Ok((KvOutput::Unknown { detail }, nonce, None))
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn update_configmap(
    client: &RemoteClient,
    namespace: &str,
    key: &str,
    expected_rv: u64,
    owned: Option<&OwnedObject>,
    value: &str,
    run_label: &str,
    shared: &SharedState,
) -> Result<(KvOutput, Option<String>), String> {
    let cm = build_configmap(
        namespace,
        key,
        value,
        run_label,
        &shared.attempt_token,
        None,
        Some(expected_rv),
    );
    let body = encode_kube_message(&cm, client.wire_preference().preferred_content_format())
        .map_err(|e| format!("local encode error on UPDATE {key:?}: {e}"))?;
    let target = ObjectRef::namespaced(
        GroupVersionResource::core_v1("configmaps"),
        namespace.to_owned(),
        key.to_owned(),
    );
    let ctx = RequestContext::default();
    match client
        .update(&ctx, &target, body, &UpdateOptions::default())
        .await
    {
        Ok(raw) => {
            shared.record_format(raw.body.format);
            match decode_kube_message::<ConfigMap>(&raw.body) {
                Ok(updated) => {
                    match validate_scoped_cm_payload(
                        &updated,
                        namespace,
                        Some(key),
                        Some(value),
                        true,
                    ) {
                        Ok((rv, _)) => {
                            let uid = updated.metadata.uid;
                            shared.record_version_uid(key, rv, &uid);
                            // An UPDATE response never establishes ownership by
                            // itself: it only refreshes the owned version when it
                            // names the (proven) UID this CAS was built on.
                            if owned.is_some_and(|o| o.uid == uid) {
                                shared.record_owned(key, &uid, rv);
                            }
                            Ok((KvOutput::Updated { rv }, Some(uid)))
                        }
                        Err(reason) => Ok((
                            KvOutput::ProtocolError {
                                detail: format!("UPDATE {key:?} response invalid: {reason}"),
                            },
                            None,
                        )),
                    }
                }
                Err(e) => Ok((
                    KvOutput::ProtocolError {
                        detail: format!("malformed UPDATE {key:?} response body: {e}"),
                    },
                    None,
                )),
            }
        }
        Err(e) if e.is_conflict() => Ok((KvOutput::Conflict, None)),
        Err(e) if e.is_not_found() => Ok((KvOutput::NotFound, None)),
        Err(e) if e.kind() == ClientErrorKind::Codec => Ok((
            KvOutput::ProtocolError {
                detail: format!("malformed UPDATE {key:?} wire response: {e}"),
            },
            None,
        )),
        Err(e) if is_hard_client_error(&e) => {
            Err(format!("hard write rejection on UPDATE {key:?}: {e}"))
        }
        Err(e) => Ok((
            KvOutput::Unknown {
                detail: e.to_string(),
            },
            None,
        )),
    }
}

/// `DeleteOptions` for a worker Delete. At least one precondition is always
/// present: a worker never sends a Delete that could apply to an arbitrary
/// object holding the name.
fn worker_delete_options(
    precondition_rv: Option<u64>,
    precondition_uid: Option<&str>,
) -> DeleteOptions {
    debug_assert!(
        precondition_rv.is_some() || precondition_uid.is_some(),
        "worker Delete without any precondition"
    );
    DeleteOptions {
        preconditions: Some(Box::new(Preconditions {
            uid: precondition_uid.map(str::to_owned),
            resource_version: precondition_rv.map(|rv| rv.to_string()),
        })),
        ..DeleteOptions::default()
    }
}

async fn delete_configmap(
    client: &RemoteClient,
    namespace: &str,
    key: &str,
    precondition_rv: Option<u64>,
    precondition_uid: Option<&str>,
    shared: &SharedState,
) -> Result<(KvOutput, Option<String>), String> {
    let target = ObjectRef::namespaced(
        GroupVersionResource::core_v1("configmaps"),
        namespace.to_owned(),
        key.to_owned(),
    );
    let opts = worker_delete_options(precondition_rv, precondition_uid);
    let ctx = RequestContext::default();
    match client.delete(&ctx, &target, &opts).await {
        Ok(DeleteResult::Object(raw)) => {
            shared.record_format(raw.body.format);
            match decode_kube_message::<ConfigMap>(&raw.body) {
                Ok(cm) => match validate_scoped_cm_payload(&cm, namespace, Some(key), None, true) {
                    Ok((prev_rv, prev_value)) => {
                        shared.record_version_uid(key, prev_rv, &cm.metadata.uid);
                        Ok((
                            KvOutput::Deleted {
                                prev_rv: Some(prev_rv),
                                prev_value: Some(prev_value),
                            },
                            Some(cm.metadata.uid),
                        ))
                    }
                    Err(reason) => Ok((
                        KvOutput::ProtocolError {
                            detail: format!("DELETE {key:?} response object invalid: {reason}"),
                        },
                        None,
                    )),
                },
                Err(e) => Ok((
                    KvOutput::ProtocolError {
                        detail: format!("malformed DELETE {key:?} response body: {e}"),
                    },
                    None,
                )),
            }
        }
        Ok(DeleteResult::Status(status)) => {
            if status.status != "Success" {
                Ok((
                    KvOutput::ProtocolError {
                        detail: format!(
                            "HTTP 200 DELETE {key:?} returned Status with status={:?} (reason={:?}, code={}, message={:?})",
                            status.status, status.reason, status.code, status.message
                        ),
                    },
                    None,
                ))
            } else {
                Ok((
                    KvOutput::Deleted {
                        prev_rv: None,
                        prev_value: None,
                    },
                    precondition_uid.map(str::to_owned),
                ))
            }
        }
        Err(e) if e.is_not_found() => Ok((KvOutput::NotFound, None)),
        Err(e) if e.is_conflict() => Ok((KvOutput::Conflict, None)),
        Err(e) if e.kind() == ClientErrorKind::Codec => Ok((
            KvOutput::ProtocolError {
                detail: format!("malformed DELETE {key:?} wire response: {e}"),
            },
            None,
        )),
        Err(e) if is_hard_client_error(&e) => {
            Err(format!("hard write rejection on DELETE {key:?}: {e}"))
        }
        Err(e) => Ok((
            KvOutput::Unknown {
                detail: e.to_string(),
            },
            None,
        )),
    }
}

/// One List of the run's scope.
struct ScopedList {
    list_rv: u64,
    items: BTreeMap<String, LiveEntry>,
    /// `name -> metadata.uid` of every listed object. Informational until
    /// checked against [`SharedState::is_proven`].
    uids: BTreeMap<String, String>,
    /// Names of the listed objects that carry this attempt's annotation.
    attempt_marked: BTreeSet<String>,
    /// `name -> rk-lincheck-create` annotation carried by each listed object.
    create_nonces: BTreeMap<String, String>,
}

#[allow(clippy::too_many_arguments)]
async fn list_scoped(
    client: &RemoteClient,
    collection: &CollectionRef,
    expected_namespace: &str,
    key_prefix: &str,
    expected_run_label: &str,
    label_selector: &str,
    mode: ListRvMode,
    shared: &SharedState,
) -> Result<ScopedList, ListScopedError> {
    let (resource_version, resource_version_match) = match mode {
        ListRvMode::Quorum => (String::new(), String::new()),
        ListRvMode::Any => ("0".to_owned(), String::new()),
        ListRvMode::NotOlderThan(rv) => (
            rv.to_string(),
            ResourceVersionMatch::NotOlderThan.as_str().to_owned(),
        ),
        ListRvMode::Exact(rv) => (
            rv.to_string(),
            ResourceVersionMatch::Exact.as_str().to_owned(),
        ),
    };
    let opts = ListOptions {
        label_selector: label_selector.to_owned(),
        resource_version,
        resource_version_match,
        ..ListOptions::default()
    };
    let ctx = RequestContext::default();
    let list = client
        .list(&ctx, collection, &opts)
        .await
        .map_err(ListScopedError::Client)?;
    let list_rv = list.metadata.resource_version.parse::<u64>().unwrap_or(0);
    let mut items = BTreeMap::new();
    let mut uids = BTreeMap::new();
    let mut attempt_marked = BTreeSet::new();
    let mut create_nonces = BTreeMap::new();
    for raw in list.items {
        shared.record_format(raw.body.format);
        let cm: ConfigMap = decode_kube_message(&raw.body).map_err(ListScopedError::Client)?;
        // Validate non-empty expected namespace + label selector + full identity
        // and payload integrity BEFORE projecting by name prefix (R6 finding 9,
        // R7 P1-2, R7 P1-12).
        if cm.metadata.namespace != expected_namespace {
            return Err(ListScopedError::SelectorMismatch {
                name: cm.metadata.name,
                detail: format!(
                    "namespace {:?} != expected {expected_namespace:?}",
                    cm.metadata.namespace
                ),
            });
        }
        let got_label = cm
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get(RUN_LABEL_KEY))
            .map(String::as_str);
        if got_label != Some(expected_run_label) {
            return Err(ListScopedError::SelectorMismatch {
                name: cm.metadata.name,
                detail: format!("{RUN_LABEL_KEY}={got_label:?} != expected {expected_run_label:?}"),
            });
        }
        let (rv, value) = validate_scoped_cm_payload(&cm, expected_namespace, None, None, false)
            .map_err(|detail| ListScopedError::ProtocolViolation {
                name: cm.metadata.name.clone(),
                detail,
            })?;
        if !cm.metadata.name.starts_with(key_prefix) {
            continue;
        }
        let is_own_attempt = shared.matches_attempt(&cm);
        let create_nonce = cm
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get(CREATE_NONCE_ANNOTATION_KEY))
            .cloned();
        let name = cm.metadata.name;
        let uid = cm.metadata.uid;
        if items
            .insert(name.clone(), LiveEntry { value, rv })
            .is_some()
        {
            return Err(ListScopedError::DuplicateItem { name, list_rv });
        }
        if is_own_attempt {
            attempt_marked.insert(name.clone());
        }
        if let Some(nonce) = create_nonce {
            create_nonces.insert(name.clone(), nonce);
        }
        // A List item contradicting a UID already observed (e.g. by a GET)
        // at the same `(key, rv)` is a protocol violation of THIS List (R9 P1-6).
        if let Err(detail) = shared.observe_version_uid(&name, rv, &uid) {
            return Err(ListScopedError::ProtocolViolation { name, detail });
        }
        uids.insert(name, uid);
    }
    Ok(ScopedList {
        list_rv,
        items,
        uids,
        attempt_marked,
        create_nonces,
    })
}

fn summarize_ops(ops: &[Operation<KvInput, KvOutput>]) -> OpCounts {
    let mut c = OpCounts {
        total: ops.len(),
        ..OpCounts::default()
    };
    for op in ops {
        match &op.input {
            KvInput::Create { .. } => c.create += 1,
            KvInput::Get {
                mode: GetRvMode::Quorum,
                ..
            } => c.get_quorum += 1,
            KvInput::Get {
                mode: GetRvMode::Any,
                ..
            } => c.get_any += 1,
            KvInput::List {
                mode: ListRvMode::Quorum,
            } => c.list_quorum += 1,
            KvInput::List {
                mode: ListRvMode::Any,
            } => c.list_any += 1,
            KvInput::List {
                mode: ListRvMode::NotOlderThan(_),
            } => c.list_not_older_than += 1,
            KvInput::List {
                mode: ListRvMode::Exact(_),
            } => c.list_exact += 1,
            KvInput::Update { .. } => c.update += 1,
            KvInput::Delete { .. } => c.delete += 1,
        }
        match &op.output {
            KvOutput::Conflict | KvOutput::AlreadyExists => c.conflicts += 1,
            KvOutput::Unknown { .. } => c.unknown_writes += 1,
            KvOutput::ReadError { .. } => c.read_errors += 1,
            _ => {}
        }
    }
    c
}

/// Converts a JSON-encoded Kubernetes kubeconfig (valid YAML 1.2, as emitted by
/// `kubectl config view -o json` or `controlplane.py`) into clean block YAML
/// accepted by [`RemoteClientConfig::from_kubeconfig_yaml`].
fn json_kubeconfig_to_yaml(json_str: &str) -> Result<String, ClientError> {
    let val: serde_json::Value = serde_json::from_str(json_str)
        .map_err(|e| ClientError::invalid_argument(format!("invalid JSON kubeconfig: {e}")))?;
    let mut out = String::with_capacity(json_str.len());
    write_yaml_value(&val, 0, &mut out);
    Ok(out)
}

fn write_yaml_value(val: &serde_json::Value, indent: usize, out: &mut String) {
    use std::fmt::Write as _;
    let pad = " ".repeat(indent);
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                match v {
                    serde_json::Value::Object(sub) if sub.is_empty() => {
                        let _written = writeln!(out, "{pad}{k}:");
                    }
                    serde_json::Value::Array(arr) if arr.is_empty() => {
                        let _written = writeln!(out, "{pad}{k}:");
                    }
                    serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                        let _written = writeln!(out, "{pad}{k}:");
                        write_yaml_value(v, indent + 2, out);
                    }
                    _ => {
                        let _written = writeln!(out, "{pad}{k}: {}", format_yaml_scalar(v));
                    }
                }
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                match item {
                    serde_json::Value::Object(map) if !map.is_empty() => {
                        let mut first = true;
                        for (k, v) in map {
                            let prefix = if first {
                                first = false;
                                format!("{pad}- ")
                            } else {
                                format!("{pad}  ")
                            };
                            match v {
                                serde_json::Value::Object(sub) if sub.is_empty() => {
                                    let _written = writeln!(out, "{prefix}{k}:");
                                }
                                serde_json::Value::Array(sub) if sub.is_empty() => {
                                    let _written = writeln!(out, "{prefix}{k}:");
                                }
                                serde_json::Value::Object(_) | serde_json::Value::Array(_) => {
                                    let _written = writeln!(out, "{prefix}{k}:");
                                    write_yaml_value(v, indent + 4, out);
                                }
                                _ => {
                                    let _written =
                                        writeln!(out, "{prefix}{k}: {}", format_yaml_scalar(v));
                                }
                            }
                        }
                    }
                    _ => {
                        let _written = writeln!(out, "{pad}- {}", format_yaml_scalar(item));
                    }
                }
            }
        }
        _ => {
            let _written = writeln!(out, "{pad}{}", format_yaml_scalar(val));
        }
    }
}

fn format_yaml_scalar(val: &serde_json::Value) -> String {
    match val {
        serde_json::Value::String(s) => serde_json::to_string(s).unwrap_or_else(|_| s.clone()),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Null => String::new(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_run_nonce_is_unique_across_calls() {
        let a = allocate_run_nonce();
        let b = allocate_run_nonce();
        assert_ne!(a, b);
        assert_eq!(a.len(), 12);
        assert!(
            a.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn json_kubeconfig_converts_to_valid_block_yaml() {
        let json = r#"{
          "apiVersion": "v1",
          "kind": "Config",
          "current-context": "ctrl",
          "clusters": [{"name": "ctrl", "cluster": {"server": "http://127.0.0.1:6443"}}],
          "users": [{"name": "admin", "user": {}}],
          "contexts": [{"name": "ctrl", "context": {"cluster": "ctrl", "user": "admin"}}]
        }"#;
        let yaml = json_kubeconfig_to_yaml(json).expect("convert json kubeconfig");
        let cfg = RemoteClientConfig::from_kubeconfig_yaml(&yaml)
            .expect("RemoteClientConfig must parse converted YAML");
        assert_eq!(cfg.server_url, "http://127.0.0.1:6443");
    }

    // R3 P2-7: a JSON kubeconfig loaded from a file resolves a relative
    // `certificate-authority` path against the kubeconfig's directory (the old
    // loader resolved it against the process working directory).
    #[test]
    fn r3_p2_7_json_kubeconfig_resolves_relative_ca_path_against_parent_dir() {
        let dir = std::env::temp_dir().join(format!("rk-dst-json-kc-rel-{}", allocate_run_nonce()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let ca_file = dir.join("ca.crt");
        std::fs::write(
            &ca_file,
            "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n",
        )
        .expect("write ca.crt");
        let kc_file = dir.join("kubeconfig.json");
        let json = r#"{
          "apiVersion": "v1",
          "kind": "Config",
          "current-context": "ctrl",
          "clusters": [{"name": "ctrl", "cluster": {"server": "https://127.0.0.1:6443", "certificate-authority": "ca.crt"}}],
          "users": [{"name": "admin", "user": {}}],
          "contexts": [{"name": "ctrl", "context": {"cluster": "ctrl", "user": "admin"}}]
        }"#;
        std::fs::write(&kc_file, json).expect("write kubeconfig.json");

        let cfg = load_kubeconfig_file(&kc_file);
        drop(std::fs::remove_dir_all(&dir));
        let cfg = cfg.expect("JSON kubeconfig with a relative CA path must load");
        assert_eq!(cfg.server_url, "https://127.0.0.1:6443");
        assert!(
            matches!(&cfg.ca_trust, rk_client_remote::CaTrust::File(p) if p == &ca_file),
            "relative certificate-authority must resolve to {}, got {:?}",
            ca_file.display(),
            cfg.ca_trust
        );
    }

    fn test_shared_state() -> SharedState {
        SharedState {
            epoch: Instant::now(),
            attempt_token: "a-test".to_owned(),
            skip_cleanup: AtomicBool::new(false),
            min_epoch_rv: AtomicU64::new(0),
            next_op_id: AtomicUsize::new(0),
            ops: Mutex::new(Vec::new()),
            known_rvs: Mutex::new(Vec::new()),
            owned: Mutex::new(BTreeMap::new()),
            ownership: Mutex::new(Ownership::default()),
            preflight_rv: AtomicU64::new(0),
            watch_high_water: AtomicU64::new(0),
            seed_rv: AtomicU64::new(0),
            incarnation_guards: Mutex::new(BTreeMap::new()),
            observation_floors: Mutex::new(BTreeMap::new()),
            op_uids: Mutex::new(BTreeMap::new()),
            version_uids: Mutex::new(BTreeMap::new()),
            version_uid_conflicts: Mutex::new(Vec::new()),
            wire_json: AtomicUsize::new(0),
            wire_proto: AtomicUsize::new(0),
            secondary_quorum_reads_succeeded: AtomicUsize::new(0),
        }
    }

    // R3 P1-6 (decode half): a watch object without `data.v` decodes to
    // `value: None`, distinct from an explicitly empty `data.v` (`Some("")`).
    // The old decoder collapsed both to `Some("")`, which the validator then
    // treated as a wildcard `DELETED` payload.
    #[test]
    fn r3_p1_6_watch_decode_keeps_missing_payload_distinct_from_empty() {
        let shared = test_shared_state();
        let mut missing =
            build_configmap("default", "p-k0", "unused", "r-x", "a-test", None, Some(7));
        missing.data = None;
        let empty = build_configmap("default", "p-k0", "", "r-x", "a-test", None, Some(7));
        let present = build_configmap("default", "p-k0", "a", "r-x", "a-test", None, Some(7));

        for fmt in [ContentFormat::Json, ContentFormat::Protobuf] {
            for (cm, want) in [
                (&missing, None),
                (&empty, Some(String::new())),
                (&present, Some("a".to_owned())),
            ] {
                let body = encode_kube_message(cm, fmt).expect("encode ConfigMap");
                let raw = rk_client_api::RawObject::new(body.format, body.bytes);
                let DecodedWatchEvent::Event(ev) = decode_data_watch_event(
                    WatchEventKind::Deleted,
                    &raw,
                    "default",
                    "p-",
                    "r-x",
                    9,
                    &shared,
                    false,
                ) else {
                    panic!("scoped event must decode");
                };
                assert_eq!(ev.value, want, "format {fmt:?}");
                assert_eq!(ev.rv, 7);
                assert_eq!(ev.key.as_deref(), Some("p-k0"));
            }
        }
    }

    // R3 P1-1 (marker half): the attempt marker tells this attempt's
    // manifests from another run's. (It is diagnostic only: R5 finding 1
    // removed it as a proof of ownership, see the `r5_p0_1_*` tests.)
    #[test]
    fn r3_p1_1_attempt_marker_distinguishes_own_objects_from_foreign_ones() {
        let shared = test_shared_state();
        let own = build_configmap("default", "p-seed", "v", "r-x", "a-test", None, None);
        let foreign = build_configmap("default", "p-seed", "v", "r-x", "a-other", None, None);
        let mut unmarked = own.clone();
        unmarked.metadata.annotations = None;
        assert!(shared.matches_attempt(&own));
        assert!(!shared.matches_attempt(&foreign));
        assert!(!shared.matches_attempt(&unmarked));
    }

    // R4 finding 1: preconditions for worker mutations come only from owned
    // observations, and a Delete always names the owned UID or a
    // resourceVersion no foreign object can hold.
    #[test]
    fn r4_p0_1_worker_preconditions_come_only_from_owned_observations() {
        let shared = test_shared_state();
        shared.seed_rv.store(5, Ordering::SeqCst);
        let mut rng = DstRng::new(7);

        // No owned observation: the seed RV, whatever other RVs were seen.
        shared.record_rv(41);
        shared.record_rv(57);
        assert_eq!(shared.owned_object("p-k0"), None);
        for _ in 0..64 {
            assert_eq!(pick_expected_rv(&shared, None, &mut rng), 5);
        }

        // An owned observation: its RV, or one below it.
        let nonce = shared.begin_create("p-k0");
        shared.finish_create(&nonce, CreateOutcome::Created, Some("uid-own"), None);
        shared.record_owned("p-k0", "uid-own", 20);
        let owned = shared.owned_object("p-k0").expect("owned");
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            seen.insert(pick_expected_rv(&shared, Some(&owned), &mut rng));
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![19, 20]);

        // An older historical observation never replaces a newer one, and an
        // observation without a UID or RV is not an ownership record.
        shared.record_owned("p-k0", "uid-own", 9);
        shared.record_owned("p-k1", "", 30);
        let nonce = shared.begin_create("p-k2");
        shared.finish_create(&nonce, CreateOutcome::Created, Some("uid-x"), None);
        shared.record_owned("p-k2", "uid-x", 0);
        assert_eq!(
            shared.owned_object("p-k0"),
            Some(OwnedObject {
                rv: 20,
                uid: "uid-own".to_owned()
            })
        );
        assert_eq!(shared.owned_object("p-k1"), None);
        assert_eq!(shared.owned_object("p-k2"), None);

        // Delete options always carry what the caller chose, never nothing.
        let guarded = worker_delete_options(None, Some("uid-own"));
        let pre = guarded.preconditions.expect("preconditions");
        assert_eq!(pre.uid.as_deref(), Some("uid-own"));
        assert_eq!(pre.resource_version, None);
        let both = worker_delete_options(Some(20), Some("uid-own"));
        let pre = both.preconditions.expect("preconditions");
        assert_eq!(pre.uid.as_deref(), Some("uid-own"));
        assert_eq!(pre.resource_version.as_deref(), Some("20"));
        let unowned = worker_delete_options(Some(5), None);
        let pre = unowned.preconditions.expect("preconditions");
        assert_eq!(pre.uid, None);
        assert_eq!(pre.resource_version.as_deref(), Some("5"));
    }

    // R6 finding 1 (tightened from R5): ONLY a successful HTTP Create response
    // enrols a UID as proven for destructive cleanup and worker preconditions.
    // Neither reads, Lists, nor watch-witnessed nonces ever enrol a UID.
    #[test]
    fn r5_p0_1_only_a_create_response_or_the_first_witnessed_nonce_enrols_a_uid() {
        let shared = test_shared_state();

        // Proof: the successful Create response.
        let nonce_a = shared.begin_create("p-k0");
        assert!(!shared.is_proven("p-k0", "uid-a"));
        shared.finish_create(&nonce_a, CreateOutcome::Created, Some("uid-a"), None);
        assert!(shared.is_proven("p-k0", "uid-a"));
        assert!(shared.unresolved_creates().is_empty());

        // Another client re-creates the object from its manifest (same name,
        // run label, attempt annotation AND create nonce) with UID B.
        shared.record_owned("p-k0", "uid-b", 31);
        assert_eq!(shared.owned_object("p-k0"), None);
        shared.witness_added(&nonce_a, "p-k0", "uid-b");
        assert!(!shared.is_proven("p-k0", "uid-b"));
        assert_eq!(
            shared.proven_uids(),
            vec![("p-k0".to_owned(), "uid-a".to_owned())]
        );
        // The original still is proven, and only its observations feed preconditions.
        shared.record_owned("p-k0", "uid-a", 30);
        assert_eq!(
            shared.owned_object("p-k0"),
            Some(OwnedObject {
                rv: 30,
                uid: "uid-a".to_owned()
            })
        );

        // An ambiguous Create stays unresolved even after a watch delivers an
        // ADDED carrying its nonce (the cacher under test could have dropped
        // the original ADDED and delivered a foreign copy).
        let nonce_c = shared.begin_create("p-k1");
        shared.finish_create(
            &nonce_c,
            CreateOutcome::Ambiguous,
            None,
            Some("timeout".to_owned()),
        );
        assert_eq!(shared.unresolved_creates().len(), 1);
        assert_eq!(shared.unresolved_creates()[0].key, "p-k1");
        assert_eq!(shared.unresolved_creates()[0].create_nonce, nonce_c);
        assert!(shared.has_unobserved_unresolved_creates());
        shared.witness_added(&nonce_c, "p-k1", "uid-c");
        assert!(
            !shared.is_proven("p-k1", "uid-c"),
            "watch-only candidate must NEVER be enrolled as proven"
        );
        assert!(!shared.has_unobserved_unresolved_creates());
        assert_eq!(shared.unresolved_creates().len(), 1);

        // Two ambiguous Creates of the SAME key are NOT deduplicated (R6 finding 11).
        let nonce_c2 = shared.begin_create("p-k1");
        shared.finish_create(
            &nonce_c2,
            CreateOutcome::Ambiguous,
            None,
            Some("other error".to_owned()),
        );
        assert_eq!(shared.unresolved_creates().len(), 2);

        // A definite rejection leaves nothing unresolved; an in-flight request does.
        let nonce_e = shared.begin_create("p-k2");
        assert_eq!(shared.unresolved_creates().len(), 3);
        shared.finish_create(&nonce_e, CreateOutcome::Rejected, None, None);
        assert_eq!(shared.unresolved_creates().len(), 2);

        // Nonces are unpredictable 128-bit values, fresh per request.
        assert_ne!(nonce_a, nonce_c);
        assert_eq!(nonce_a.len(), 32);
        assert!(nonce_a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // R6 finding 1 (decode half): watch events never enrol a UID in
    // `Ownership::proven`; live ADDED only sets the informational
    // `watch_observed` flag so cleanup wait can finish early.
    #[test]
    fn r5_p1_9_only_a_live_added_event_witnesses_an_ambiguous_create() {
        let event = |shared: &SharedState, kind, nonce: &str, uid: &str, witness: bool| {
            let mut cm = build_configmap(
                "default",
                "p-k0",
                "v",
                "r-x",
                "a-test",
                Some(nonce),
                Some(7),
            );
            cm.metadata.uid = uid.to_owned();
            let body = encode_kube_message(&cm, ContentFormat::Json).expect("encode ConfigMap");
            let raw = rk_client_api::RawObject::new(body.format, body.bytes);
            let DecodedWatchEvent::Event(ev) =
                decode_data_watch_event(kind, &raw, "default", "p-", "r-x", 9, shared, witness)
            else {
                panic!("scoped event must decode");
            };
            assert_eq!(ev.uid.as_deref(), Some(uid));
        };
        let ambiguous = |shared: &SharedState| {
            let nonce = shared.begin_create("p-k0");
            shared.finish_create(&nonce, CreateOutcome::Ambiguous, None, None);
            nonce
        };

        let shared = test_shared_state();
        let nonce = ambiguous(&shared);
        event(&shared, WatchEventKind::Added, &nonce, "uid-snap", false);
        assert!(!shared.is_proven("p-k0", "uid-snap"));
        assert!(shared.has_unobserved_unresolved_creates());
        event(&shared, WatchEventKind::Added, &nonce, "uid-orig", true);
        assert!(
            !shared.is_proven("p-k0", "uid-orig"),
            "watch ADDED must never authorise deletion"
        );
        assert!(!shared.has_unobserved_unresolved_creates());
        assert_eq!(shared.unresolved_creates().len(), 1);
    }

    fn r5_report(
        porcupine: CheckResult<KvInput, KvOutput>,
        violations: Vec<(WatchViolationKind, usize)>,
        ends: &[WatchEnd],
    ) -> LinearizabilityRunReport {
        LinearizabilityRunReport {
            run_nonce: "n".to_owned(),
            initial_rv: 1,
            sentinel_rv: 2,
            final_rv: 2,
            op_counts: OpCounts::default(),
            wire_formats: WireFormatCounts::default(),
            porcupine,
            watch_validation: if violations.is_empty() {
                Ok(WatchReport {
                    streams_checked: ends.len(),
                    total_events: 0,
                    bookmarks_observed: 0,
                    initial_events_end_observed: 0,
                    crud_mutations_verified: 0,
                })
            } else {
                Err(violations
                    .into_iter()
                    .map(|(kind, watch_id)| WatchViolation {
                        kind,
                        watch_id,
                        event_index: None,
                        key: None,
                        rv: None,
                        message: String::new(),
                    })
                    .collect())
            },
            operations: Vec::new(),
            watches: Vec::new(),
            incarnation_guards: BTreeMap::new(),
            observation_floors: BTreeMap::new(),
            op_uids: BTreeMap::new(),
            delete_retry_budget: DEFAULT_DELETE_RETRY_BUDGET,
            watch_runs: ends
                .iter()
                .enumerate()
                .map(|(watch_id, &end)| WatchRunInfo {
                    watch_id,
                    segments: 1,
                    end,
                    detail: None,
                })
                .collect(),
            cleanup_error: None,
            cleanup_unconfirmed: None,
        }
    }

    // R5/R6 finding 6: coverage a stream lost only to a driver deadline or
    // compacted history (`410 ResourceExpired`) is inconclusive; everything else
    // the validator reports, and every coverage loss the server caused, stays a
    // proved violation.
    #[test]
    fn r5_p1_6_only_a_driver_deadline_makes_lost_coverage_inconclusive() {
        let linearizable = || CheckResult::Linearizable {
            linearization: Vec::new(),
            steps: 0,
            cache_hits: 0,
        };
        let incomplete = WatchViolationKind::IncompleteCoverage;

        let clean = r5_report(linearizable(), Vec::new(), &[WatchEnd::ReachedFence]);
        assert_eq!(clean.verdict(), RunVerdict::Passed);
        assert!(clean.passed());

        // watch#1 was still open when the drain deadline expired.
        let deadline = r5_report(
            linearizable(),
            vec![(incomplete, 1), (incomplete, 1)],
            &[WatchEnd::ReachedFence, WatchEnd::DriverDeadline],
        );
        assert_eq!(deadline.verdict(), RunVerdict::Inconclusive);
        assert!(deadline.coverage_lost_to_driver_deadline());
        assert!(deadline.proved_watch_violations().is_empty());
        assert!(!deadline.verdict_passed() && !deadline.passed());

        // watch#1 legally hit 410 ResourceExpired on resume (HistoryCompacted).
        let compacted = r5_report(
            linearizable(),
            vec![(incomplete, 1)],
            &[WatchEnd::ReachedFence, WatchEnd::HistoryCompacted],
        );
        assert_eq!(compacted.verdict(), RunVerdict::Inconclusive);
        assert!(compacted.proved_watch_violations().is_empty());
        assert!(!compacted.verdict_passed() && !compacted.passed());

        // Standalone search budget exhaustion is Inconclusive, not Violation or Passed.
        let exhausted = r5_report(
            linearizable(),
            vec![(WatchViolationKind::SearchBudgetExhausted, 0)],
            &[WatchEnd::ReachedFence],
        );
        assert_eq!(exhausted.verdict(), RunVerdict::Inconclusive);
        assert!(exhausted.checker_budget_exhausted());
        assert!(exhausted.proved_watch_violations().is_empty());

        // The same violation on a stream the SERVER ended or broke is proved.
        for end in [
            WatchEnd::ServerClosed,
            WatchEnd::ServerError,
            WatchEnd::ProtocolError,
        ] {
            let closed = r5_report(linearizable(), vec![(incomplete, 0)], &[end]);
            assert_eq!(closed.verdict(), RunVerdict::Violation, "{end:?}");
            assert!(!closed.coverage_lost_to_driver_deadline());
        }
        // An independently proved violation is not excused by a deadline or compaction.
        for end in [WatchEnd::DriverDeadline, WatchEnd::HistoryCompacted] {
            let both = r5_report(
                linearizable(),
                vec![(incomplete, 0), (WatchViolationKind::MissedEvent, 0)],
                &[end],
            );
            assert_eq!(both.verdict(), RunVerdict::Violation);
            assert_eq!(both.proved_watch_violations().len(), 1);
        }
        let other_stream = r5_report(
            linearizable(),
            vec![(incomplete, 0), (incomplete, 1)],
            &[WatchEnd::DriverDeadline, WatchEnd::ServerClosed],
        );
        assert_eq!(other_stream.verdict(), RunVerdict::Violation);

        // A search that ran out of budget is inconclusive as before.
        let unknown = r5_report(
            CheckResult::Unknown {
                reason: crate::porcupine::UnknownReason::Timeout,
                steps: 0,
                cache_hits: 0,
            },
            Vec::new(),
            &[WatchEnd::ReachedFence],
        );
        assert_eq!(unknown.verdict(), RunVerdict::Inconclusive);

        // Cleanup that cannot vouch for a clean server is not a clean pass,
        // and leaves the verdict alone.
        let mut unconfirmed = r5_report(linearizable(), Vec::new(), &[WatchEnd::ReachedFence]);
        unconfirmed.cleanup_unconfirmed = Some(CleanupUnconfirmed {
            unresolved_creates: vec![UnresolvedCreate {
                key: "p-k0".to_owned(),
                create_nonce: "0123456789abcdef0123456789abcdef".to_owned(),
                op_id: Some(0),
                detail: Some("timeout".to_owned()),
            }],
            unowned_objects: Vec::new(),
        });
        assert!(unconfirmed.verdict_passed());
        assert!(!unconfirmed.passed());
    }

    // R6 finding 1: a watch-witnessed nonce MUST NOT enrol a UID for deletion
    // (if the cacher drops the original ADDED of UID A and another client
    // copies the manifest as UID B, B is the first ADDED received and would be
    // deleted). Only a successful Create response authorises deletion.
    #[test]
    fn r6_p0_1_watch_witnessed_nonce_never_enrols_foreign_uid() {
        let shared = test_shared_state();
        let nonce = shared.begin_create("p-k0");
        shared.finish_create(&nonce, CreateOutcome::Ambiguous, None, None);
        // Cacher drops original UID A's ADDED; foreign client copies manifest as UID B.
        shared.witness_added(&nonce, "p-k0", "uid-foreign-copy-b");
        assert!(
            !shared.is_proven("p-k0", "uid-foreign-copy-b"),
            "watch-only nonce sighting must never enrol a UID as proven for deletion"
        );
        assert!(
            !shared.unresolved_creates().is_empty(),
            "ambiguous Create without Create-response UID must stay unresolved"
        );
    }

    // R6 finding 6 (unit half): a WatchList whose initial phase is cut short by
    // the driver deadline must be Inconclusive, NOT a proved Violation; nearest
    // violation histories (server closed without bookmark, OR malformed bookmark
    // arrived before deadline) stay Violation.
    #[test]
    fn r6_p0_6_watchlist_initial_deadline_is_inconclusive_not_violation() {
        let linearizable = || CheckResult::Linearizable {
            linearization: Vec::new(),
            steps: 0,
            cache_hits: 0,
        };
        // 1. Cut short by driver deadline -> Inconclusive.
        let cut_short = WatchStreamRecord {
            watch_id: 0,
            label: "w0-watchlist".to_owned(),
            start_rv: 1,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: Vec::new(),
            completed_cleanly: false,
            required_fence_rv: Some(2),
            termination: WatchTermination::DriverDeadline,
            ..Default::default()
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(&[cut_short], &[], 1, &BTreeMap::new(), 2, &BTreeMap::new())
            .expect_err("incomplete WatchList cannot pass");
        assert!(
            errs.iter()
                .all(|v| v.kind == WatchViolationKind::IncompleteCoverage),
            "expected only IncompleteCoverage, got {errs:?}"
        );
        let report = r5_report(
            linearizable(),
            errs.iter().map(|v| (v.kind, v.watch_id)).collect(),
            &[WatchEnd::DriverDeadline],
        );
        assert_eq!(report.verdict(), RunVerdict::Inconclusive);

        // 2. Nearest history that MUST stay Violation: server closed without bookmark.
        let server_closed = WatchStreamRecord {
            watch_id: 0,
            label: "w0-watchlist".to_owned(),
            start_rv: 1,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: Vec::new(),
            completed_cleanly: false,
            required_fence_rv: Some(2),
            termination: WatchTermination::ServerClosed,
            ..Default::default()
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(
                &[server_closed],
                &[],
                1,
                &BTreeMap::new(),
                2,
                &BTreeMap::new(),
            )
            .expect_err("server-closed WatchList without bookmark must fail");
        assert!(
            errs.iter()
                .any(|v| v.kind == WatchViolationKind::InvalidInitialEventsEndBookmark),
            "expected InvalidInitialEventsEndBookmark, got {errs:?}"
        );
        let report = r5_report(
            linearizable(),
            errs.iter().map(|v| (v.kind, v.watch_id)).collect(),
            &[WatchEnd::ServerClosed],
        );
        assert_eq!(report.verdict(), RunVerdict::Violation);

        // 3. Nearest history that MUST stay Violation: malformed bookmark actually
        //    arrived (rv=0 < baseline_rv=5) before the stream later hit DriverDeadline.
        let malformed_bm = WatchStreamRecord {
            watch_id: 0,
            label: "w0-watchlist".to_owned(),
            start_rv: 5,
            send_initial_events: true,
            allow_bookmarks: true,
            wire_format: "json".to_owned(),
            initial_state: Some(BTreeMap::new()),
            events: vec![RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                uid: None,
                rv: 2,
                initial_events_end: true,
                recv_ns: 10,
            }],
            completed_cleanly: false,
            required_fence_rv: Some(6),
            termination: WatchTermination::DriverDeadline,
            ..Default::default()
        };
        let errs = WatchValidator::default()
            .validate_with_baseline(
                &[malformed_bm],
                &[],
                5,
                &BTreeMap::new(),
                6,
                &BTreeMap::new(),
            )
            .expect_err("malformed bookmark must fail");
        assert!(
            errs.iter()
                .any(|v| v.kind == WatchViolationKind::InvalidInitialEventsEndBookmark),
            "malformed bookmark must stay InvalidInitialEventsEndBookmark: {errs:?}"
        );
        let report = r5_report(
            linearizable(),
            errs.iter().map(|v| (v.kind, v.watch_id)).collect(),
            &[WatchEnd::DriverDeadline],
        );
        assert_eq!(report.verdict(), RunVerdict::Violation);
    }

    // R6 findings 8 & 9 (decode unit tests): malformed object payload produces
    // ProtocolViolation (never silently dropped); unrelated ConfigMap outside
    // the label selector produces SelectorMismatch BEFORE name-prefix filtering;
    // extra unexpected ConfigMap data keys produce ProtocolViolation.
    #[test]
    fn r6_p0_8_and_9_decode_reports_malformed_object_and_selector_mismatch() {
        let shared = test_shared_state();
        // 1. Corrupt object bytes inside a framed watch event -> ProtocolViolation.
        let bad_raw = rk_client_api::RawObject::new(
            ContentFormat::Json,
            bytes::Bytes::from_static(b"{not valid json"),
        );
        match decode_data_watch_event(
            WatchEventKind::Added,
            &bad_raw,
            "default",
            "p-",
            "r-x",
            10,
            &shared,
            false,
        ) {
            DecodedWatchEvent::ProtocolIssue(issue) => {
                assert_eq!(issue.kind, WatchViolationKind::ProtocolViolation);
            }
            _ => panic!("corrupt object payload must produce ProtocolViolation"),
        }

        // 2. Unrelated ConfigMap (different name AND missing run label) -> SelectorMismatch!
        let mut unrelated = build_configmap(
            "default",
            "kube-root-ca.crt",
            "v",
            "r-other",
            "a-other",
            None,
            Some(5),
        );
        unrelated.metadata.labels = None;
        let body = encode_kube_message(&unrelated, ContentFormat::Json).expect("encode");
        let raw = rk_client_api::RawObject::new(body.format, body.bytes);
        match decode_data_watch_event(
            WatchEventKind::Added,
            &raw,
            "default",
            "p-",
            "r-x",
            10,
            &shared,
            false,
        ) {
            DecodedWatchEvent::ProtocolIssue(issue) => {
                assert_eq!(issue.kind, WatchViolationKind::SelectorMismatch);
                assert_eq!(issue.key.as_deref(), Some("kube-root-ca.crt"));
            }
            _ => panic!("object outside label selector must produce SelectorMismatch"),
        }

        // 3. Unexpected extra payload field in ConfigMap.data -> ProtocolViolation.
        let mut tampered = build_configmap("default", "p-k0", "v", "r-x", "a-test", None, Some(6));
        tampered
            .data
            .as_mut()
            .expect("data")
            .insert("extra".to_owned(), "bad".to_owned());
        let body = encode_kube_message(&tampered, ContentFormat::Json).expect("encode");
        let raw = rk_client_api::RawObject::new(body.format, body.bytes);
        match decode_data_watch_event(
            WatchEventKind::Modified,
            &raw,
            "default",
            "p-",
            "r-x",
            10,
            &shared,
            false,
        ) {
            DecodedWatchEvent::ProtocolIssue(issue) => {
                assert_eq!(issue.kind, WatchViolationKind::ProtocolViolation);
            }
            _ => panic!("tampered ConfigMap payload must produce ProtocolViolation"),
        }

        // 4. Nearest valid object (right namespace, right run label, only data.v) -> Event with UID.
        let mut valid = build_configmap("default", "p-k0", "v", "r-x", "a-test", None, Some(7));
        valid.metadata.uid = "uid-123".to_owned();
        let body = encode_kube_message(&valid, ContentFormat::Json).expect("encode");
        let raw = rk_client_api::RawObject::new(body.format, body.bytes);
        match decode_data_watch_event(
            WatchEventKind::Added,
            &raw,
            "default",
            "p-",
            "r-x",
            10,
            &shared,
            false,
        ) {
            DecodedWatchEvent::Event(ev) => {
                assert_eq!(ev.uid.as_deref(), Some("uid-123"));
                assert_eq!(ev.value.as_deref(), Some("v"));
            }
            _ => panic!("valid scoped object must decode cleanly"),
        }
    }

    // R7 P1-12: Watch events carrying an empty namespace must be rejected as SelectorMismatch.
    #[test]
    fn r7_p1_12_watch_event_rejects_empty_namespace() {
        let shared = test_shared_state();
        let mut empty_ns = build_configmap("", "p-k0", "v", "r-x", "a-test", None, Some(8));
        empty_ns.metadata.uid = "uid-empty-ns".to_owned();
        let body = encode_kube_message(&empty_ns, ContentFormat::Json).expect("encode");
        let raw = rk_client_api::RawObject::new(body.format, body.bytes);
        match decode_data_watch_event(
            WatchEventKind::Added,
            &raw,
            "default",
            "p-",
            "r-x",
            10,
            &shared,
            false,
        ) {
            DecodedWatchEvent::ProtocolIssue(issue) => {
                assert_eq!(issue.kind, WatchViolationKind::SelectorMismatch);
            }
            _ => panic!("watch event with empty namespace must produce SelectorMismatch"),
        }
    }

    // R8 P1-4 (unit half): WatchList partial-segment checker must NOT skip
    // regressing progress bookmarks (e.g., 9 -> 8) before clearing & retrying.
    #[test]
    fn r8_p1_4_partial_watchlist_rejects_regressing_bookmarks() {
        let mut baseline = BTreeMap::new();
        baseline.insert(
            "p-seed".to_owned(),
            LiveEntry {
                value: "v".to_owned(),
                rv: 2,
            },
        );
        let mut baseline_uids = BTreeMap::new();
        baseline_uids.insert("p-seed".to_owned(), "uid-seed".to_owned());

        let regressing = vec![
            RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                rv: 9,
                initial_events_end: false,
                recv_ns: 10,
                ..Default::default()
            },
            RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                rv: 8,
                initial_events_end: false,
                recv_ns: 12,
                ..Default::default()
            },
        ];
        assert!(
            !partial_watchlist_events_match_baseline(
                &regressing,
                Some(&baseline),
                &baseline_uids,
                true,
            ),
            "regressing progress bookmarks 9 -> 8 must NOT be cleared on retry"
        );

        // Monotonic progress bookmarks 8 -> 9 are legal when allow_bookmarks=true.
        let monotonic = vec![regressing[1].clone(), regressing[0].clone()];
        assert!(
            partial_watchlist_events_match_baseline(
                &monotonic,
                Some(&baseline),
                &baseline_uids,
                true,
            ),
            "monotonic progress bookmarks 8 -> 9 must remain retryable"
        );
        // Any bookmark when allow_bookmarks=false must NOT be cleared.
        assert!(
            !partial_watchlist_events_match_baseline(
                &monotonic,
                Some(&baseline),
                &baseline_uids,
                false,
            ),
            "unexpected bookmark when allow_bookmarks=false must NOT be cleared"
        );
    }

    // R8 P1-8 (unit half): JSON ConfigMap validation must verify apiVersion=="v1"
    // and kind=="ConfigMap" on CRUD responses and watch events.
    #[test]
    fn r8_p1_8_json_configmap_validation_requires_v1_configmap_typemeta() {
        let mut cm = build_configmap("default", "p-k0", "v", "r-x", "a-test", None, Some(5));
        cm.metadata.uid = "uid-1".to_owned();
        assert!(validate_scoped_cm_payload(&cm, "default", Some("p-k0"), Some("v"), true).is_ok());

        for (bad_api, bad_kind) in [
            ("v1", "Secret"),
            ("v1", "NoSuchKind"),
            ("v1", ""),
            ("apps/v1", "ConfigMap"),
            ("", "ConfigMap"),
        ] {
            let mut wrong = cm.clone();
            wrong.type_meta = TypeMeta::new(bad_api, bad_kind);
            assert!(
                validate_scoped_cm_payload(&wrong, "default", Some("p-k0"), Some("v"), true)
                    .is_err(),
                "CRUD payload with apiVersion={bad_api:?}, kind={bad_kind:?} must fail validation"
            );
            let shared = test_shared_state();
            let body = encode_kube_message(&wrong, ContentFormat::Json).expect("encode");
            let raw = rk_client_api::RawObject::new(body.format, body.bytes);
            match decode_data_watch_event(
                WatchEventKind::Added,
                &raw,
                "default",
                "p-",
                "r-x",
                10,
                &shared,
                false,
            ) {
                DecodedWatchEvent::ProtocolIssue(issue) => {
                    assert_eq!(issue.kind, WatchViolationKind::ProtocolViolation);
                }
                _ => panic!(
                    "watch event with apiVersion={bad_api:?}, kind={bad_kind:?} must produce ProtocolViolation"
                ),
            }
        }

        // List items may legally omit TypeMeta (empty strings), but explicit wrong kind fails!
        let mut list_omitted = cm.clone();
        list_omitted.type_meta = TypeMeta::new("", "");
        assert!(validate_scoped_cm_payload(&list_omitted, "default", None, None, false).is_ok());
        let mut list_wrong = cm;
        list_wrong.type_meta = TypeMeta::new("v1", "Secret");
        assert!(validate_scoped_cm_payload(&list_wrong, "default", None, None, false).is_err());
    }

    // R9 P1-5: a GET racing a Create that completes concurrently must see the
    // Create either as still unresolved or as proven, never as neither. The
    // combined check reads both facts from ONE ownership snapshot.
    #[test]
    fn r9_p1_5_concurrent_get_and_create_completion_uses_single_ownership_snapshot() {
        // Deterministic halves of the race.
        let shared = test_shared_state();
        let nonce = shared.begin_create("p-k0");
        assert!(
            shared.is_proven_or_unresolved_create("p-k0", "uid-a"),
            "in-flight Create admits the not-yet-acknowledged UID"
        );
        shared.finish_create(&nonce, CreateOutcome::Created, Some("uid-a"), None);
        assert!(shared.is_proven_or_unresolved_create("p-k0", "uid-a"));
        assert!(
            !shared.is_proven_or_unresolved_create("p-k0", "uid-foreign"),
            "after the Create resolved, a different UID is foreign"
        );

        // Concurrent stress: checkers spin on the combined check while the
        // Create for each key completes; every observation must admit the UID.
        // Bounded by rounds AND wall-clock (each check scans every recorded
        // Create, so the cost per round grows with the round count).
        let shared = Arc::new(test_shared_state());
        let rounds = 1500usize;
        let budget = Duration::from_secs(3);
        let started = Instant::now();
        let current = Arc::new(AtomicUsize::new(usize::MAX));
        let checks = Arc::new(AtomicUsize::new(0));
        let failures = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicBool::new(false));
        std::thread::scope(|scope| {
            for _ in 0..3 {
                let (shared, current, checks, failures, done) = (
                    Arc::clone(&shared),
                    Arc::clone(&current),
                    Arc::clone(&checks),
                    Arc::clone(&failures),
                    Arc::clone(&done),
                );
                scope.spawn(move || {
                    while !done.load(Ordering::Acquire) {
                        let i = current.load(Ordering::Acquire);
                        if i == usize::MAX {
                            std::hint::spin_loop();
                            continue;
                        }
                        let key = format!("p-k{i}");
                        let uid = format!("uid-{i}");
                        if !shared.is_proven_or_unresolved_create(&key, &uid) {
                            failures.fetch_add(1, Ordering::Relaxed);
                        }
                        checks.fetch_add(1, Ordering::Release);
                    }
                });
            }
            for i in 0..rounds {
                if i > 0 && started.elapsed() > budget {
                    break;
                }
                let key = format!("p-k{i}");
                let nonce = shared.begin_create(&key);
                current.store(i, Ordering::Release);
                let seen = checks.load(Ordering::Acquire);
                while checks.load(Ordering::Acquire) < seen + 2 {
                    std::thread::yield_now();
                }
                let uid = format!("uid-{i}");
                shared.finish_create(&nonce, CreateOutcome::Created, Some(uid.as_str()), None);
                let seen = checks.load(Ordering::Acquire);
                while checks.load(Ordering::Acquire) < seen + 2 {
                    std::thread::yield_now();
                }
            }
            done.store(true, Ordering::Release);
        });
        assert_eq!(
            failures.load(Ordering::Relaxed),
            0,
            "a concurrently completing Create was observed as neither unresolved nor proven"
        );
    }

    /// Serves `body` (JSON) to every HTTP request on a loopback listener.
    async fn r9_serve_json(body: String) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(buf.get(..n).unwrap_or_default()),
                        }
                    }
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    drop(sock.write_all(resp.as_bytes()).await);
                    drop(sock.shutdown().await);
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    // R9 P1-6: a worker List returning UID B for the same `(key, rv)` a GET
    // already observed as UID A is a protocol violation of that List, and any
    // other contradicting observation is recorded, never silently discarded.
    #[test]
    fn r9_p1_6_worker_list_contradicting_get_uid_for_same_key_rv_recorded_as_violation() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let mut cm = build_configmap("default", "p-k0", "a", "r-x", "a-test", None, Some(7));
            cm.metadata.uid = "uid-b".to_owned();
            let encoded = encode_kube_message(&cm, ContentFormat::Json).expect("encode item");
            let item: serde_json::Value =
                serde_json::from_slice(&encoded.bytes).expect("item JSON");
            let body = serde_json::json!({
                "kind": "ConfigMapList",
                "apiVersion": "v1",
                "metadata": {"resourceVersion": "9"},
                "items": [item],
            })
            .to_string();
            let (url, server) = r9_serve_json(body).await;
            let client = TargetConfig::plain_url(url)
                .build_client(WirePreference::JsonOnly)
                .expect("client");
            let collection = CollectionRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                "default".to_owned(),
            );
            let selector = format!("{RUN_LABEL_KEY}=r-x");

            // GET first recorded UID A for p-k0@7.
            let shared = test_shared_state();
            shared
                .observe_version_uid("p-k0", 7, "uid-a")
                .expect("first observation");
            let res = list_scoped(
                &client,
                &collection,
                "default",
                "p-",
                "r-x",
                &selector,
                ListRvMode::Quorum,
                &shared,
            )
            .await;
            match res {
                Err(ListScopedError::ProtocolViolation { name, detail }) => {
                    assert_eq!(name, "p-k0");
                    assert!(
                        detail.contains("uid-b") && detail.contains("uid-a"),
                        "{detail}"
                    );
                }
                Err(other) => {
                    panic!("contradicting List UID must be a ProtocolViolation, got {other}")
                }
                Ok(_) => panic!("contradicting List UID must not be accepted"),
            }

            // Nearest valid control: the List agrees with the GET's UID.
            let shared_ok = test_shared_state();
            shared_ok
                .observe_version_uid("p-k0", 7, "uid-b")
                .expect("first observation");
            let Ok(ok) = list_scoped(
                &client,
                &collection,
                "default",
                "p-",
                "r-x",
                &selector,
                ListRvMode::Quorum,
                &shared_ok,
            )
            .await
            else {
                panic!("consistent List must pass");
            };
            assert_eq!(ok.uids.get("p-k0").map(String::as_str), Some("uid-b"));
            server.abort();
        });

        // Every other recording path keeps the contradiction.
        let shared = test_shared_state();
        shared.record_version_uid("p-k1", 3, "uid-a");
        shared.record_version_uid("p-k1", 3, "uid-a");
        assert!(shared.version_uid_conflicts().is_empty());
        shared.record_version_uid("p-k1", 3, "uid-b");
        let conflicts = shared.version_uid_conflicts();
        assert_eq!(conflicts.len(), 1, "{conflicts:?}");
        assert!(
            conflicts
                .iter()
                .all(|c| c.contains("uid-b") && c.contains("uid-a"))
        );
    }

    // R10 P1-4: a recorded `(key, rv)` UID contradiction must override a later
    // `FinalRead` transport error on the common return path (so CLI exits 1),
    // retaining the transport error as secondary detail and preserving cleanup
    // results.
    #[test]
    fn r10_p1_4_recorded_uid_conflict_overrides_final_read_and_retains_secondary_detail() {
        let shared = test_shared_state();
        shared.record_version_uid("p-k0", 7, "uid-a");
        shared.record_version_uid("p-k0", 7, "uid-b");

        let mut res: Result<LinearizabilityRunReport, DriverError> = Err(DriverError {
            kind: DriverErrorKind::FinalRead,
            message: "final quorum list failed: transport reset".to_owned(),
            cleanup_error: None,
            cleanup_unconfirmed: None,
        });
        resolve_recorded_uid_conflicts(&mut res, &shared);
        let resolved = res.expect_err("UID conflict must fail");
        assert_eq!(
            resolved.kind,
            DriverErrorKind::ProtocolViolation,
            "recorded UID conflict must promote FinalRead to ProtocolViolation: {resolved}"
        );
        assert!(
            resolved.message.contains("uid-a")
                && resolved.message.contains("uid-b")
                && resolved.message.contains("rv=7"),
            "primary UID conflict details missing: {}",
            resolved.message
        );
        assert!(
            resolved.message.contains("FinalRead")
                && resolved
                    .message
                    .contains("final quorum list failed: transport reset"),
            "secondary transport error details missing: {}",
            resolved.message
        );
        assert!(resolved.cleanup_error.is_none());
        assert!(resolved.cleanup_unconfirmed.is_none());

        // Control: without any recorded UID conflict, FinalRead is preserved.
        let clean_shared = test_shared_state();
        clean_shared.record_version_uid("p-k0", 7, "uid-a");
        let mut clean_res: Result<LinearizabilityRunReport, DriverError> = Err(DriverError::new(
            DriverErrorKind::FinalRead,
            "final quorum list failed: timeout",
        ));
        resolve_recorded_uid_conflicts(&mut clean_res, &clean_shared);
        let preserved = clean_res.expect_err("FinalRead must remain Err");
        assert_eq!(preserved.kind, DriverErrorKind::FinalRead);
    }

    /// Minimal HTTP/1.1 mock server for cleanup verification tests: answers
    /// DELETE with 200 Status Success, single-object GET with `get_body`, and
    /// collection List with `list_body`.
    async fn r10_serve_cleanup_mock(
        get_body: String,
        list_body: String,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                let get_body = get_body.clone();
                let list_body = list_body.clone();
                tokio::spawn(async move {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    let hdr_end = loop {
                        if let Some(pos) = req.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(buf.get(..n).unwrap_or_default()),
                        }
                    };
                    let hdr_str = String::from_utf8_lossy(req.get(..hdr_end).unwrap_or_default());
                    let content_len: usize = hdr_str
                        .lines()
                        .find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    let first_line = hdr_str.lines().next().unwrap_or("").to_owned();
                    while req.len() < hdr_end.saturating_add(content_len) {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => req.extend_from_slice(buf.get(..n).unwrap_or_default()),
                        }
                    }
                    let body = if first_line.starts_with("DELETE ") {
                        r#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","code":200}"#
                            .to_owned()
                    } else if first_line.contains("/configmaps/") {
                        get_body
                    } else {
                        list_body
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    drop(sock.write_all(resp.as_bytes()).await);
                    drop(sock.shutdown().await);
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    // R10 P1-5: cleanup verification GET must check `(name, rv) -> uid` against
    // the shared UID map before accepting a different UID as a replacement.
    // A contradicting UID at RV 7 fails cleanup and records a protocol conflict;
    // a legitimate replacement at a later RV (12) passes cleanly.
    #[test]
    #[allow(clippy::too_many_lines)]
    fn r10_p1_5_cleanup_verification_get_rejects_same_rv_uid_contradiction_and_allows_later_rv() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(async {
            let collection = CollectionRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                "default".to_owned(),
            );
            let selector = format!("{RUN_LABEL_KEY}=r-x");
            let empty_list = serde_json::json!({
                "kind": "ConfigMapList",
                "apiVersion": "v1",
                "metadata": {"resourceVersion": "12"},
                "items": [],
            })
            .to_string();

            // 1. Contradiction at RV 7: run proved p-k0@7 had uid-a, but
            //    verification GET after DELETE returns p-k0@7 with uid-b.
            let mut bad_cm =
                build_configmap("default", "p-k0", "v", "r-x", "a-test", None, Some(7));
            bad_cm.metadata.uid = "uid-b".to_owned();
            let bad_body = String::from_utf8(
                encode_kube_message(&bad_cm, ContentFormat::Json)
                    .expect("encode")
                    .bytes
                    .to_vec(),
            )
            .expect("utf8");
            let (bad_url, bad_server) = r10_serve_cleanup_mock(bad_body, empty_list.clone()).await;
            let bad_client = TargetConfig::plain_url(bad_url)
                .build_client(WirePreference::JsonOnly)
                .expect("client");

            let shared_bad = test_shared_state();
            let nonce = shared_bad.begin_create("p-k0");
            shared_bad.finish_create(&nonce, CreateOutcome::Created, Some("uid-a"), None);
            shared_bad.record_version_uid("p-k0", 7, "uid-a");

            let bad_outcome = cleanup_owned_objects(
                &bad_client,
                &collection,
                "default",
                "p-",
                "r-x",
                &selector,
                &shared_bad,
                Duration::ZERO,
            )
            .await;
            let err_msg = bad_outcome
                .error
                .as_deref()
                .expect("contradictory verification GET at rv=7 must fail cleanup");
            assert!(
                err_msg.contains("uid-b") && err_msg.contains("uid-a") && err_msg.contains("rv=7"),
                "cleanup error must report UID contradiction at rv=7, got: {err_msg}"
            );
            assert!(
                !shared_bad.version_uid_conflicts().is_empty(),
                "contradictory verification GET must record conflict in shared UID map"
            );
            bad_server.abort();

            // 2. Legitimate replacement at later RV 12: run proved p-k0@7 had
            //    uid-a; after DELETE, verification GET returns p-k0@12 with
            //    uid-b and scoped cleanup List is empty -> clean teardown.
            let mut repl_cm =
                build_configmap("default", "p-k0", "v", "r-other", "a-other", None, Some(12));
            repl_cm.metadata.uid = "uid-b".to_owned();
            let repl_body = String::from_utf8(
                encode_kube_message(&repl_cm, ContentFormat::Json)
                    .expect("encode")
                    .bytes
                    .to_vec(),
            )
            .expect("utf8");
            let (repl_url, repl_server) = r10_serve_cleanup_mock(repl_body, empty_list).await;
            let repl_client = TargetConfig::plain_url(repl_url)
                .build_client(WirePreference::JsonOnly)
                .expect("client");

            let shared_ok = test_shared_state();
            let nonce_ok = shared_ok.begin_create("p-k0");
            shared_ok.finish_create(&nonce_ok, CreateOutcome::Created, Some("uid-a"), None);
            shared_ok.record_version_uid("p-k0", 7, "uid-a");

            let ok_outcome = cleanup_owned_objects(
                &repl_client,
                &collection,
                "default",
                "p-",
                "r-x",
                &selector,
                &shared_ok,
                Duration::ZERO,
            )
            .await;
            assert!(
                ok_outcome.error.is_none(),
                "legitimate replacement at later rv=12 must pass cleanup: {:?}",
                ok_outcome.error
            );
            assert!(
                ok_outcome.unconfirmed.is_none(),
                "legitimate out-of-scope replacement must leave no unconfirmed objects: {:?}",
                ok_outcome.unconfirmed
            );
            assert!(
                shared_ok.version_uid_conflicts().is_empty(),
                "legitimate replacement at rv=12 must not record a UID conflict"
            );
            repl_server.abort();
        });
    }
}
