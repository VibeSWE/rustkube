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
    ClientError, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions, DeleteOptions,
    DeleteResult, GetOptions, GroupVersionResource, ListOptions, ObjectRef, RequestContext,
    ResourceVersionMatch, RkClient, UpdateOptions, WatchOptions, WatchStream,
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
use crate::porcupine::{CheckConfig, CheckResult, Operation, check_operations};
use crate::rng::DstRng;
use crate::watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchReport, WatchStreamRecord, WatchValidator,
    WatchValidatorConfig, WatchViolation, WatchViolationKind,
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
                if index % 2 == 0 {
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
    /// (see [`KvModel::with_delete_retry_budget`]); `0` for a server that
    /// retries without bound, such as stock `kube-apiserver`.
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
    /// The server closed or failed the stream and it could not be
    /// re-established from its last resourceVersion.
    ServerClosed,
    /// The server sent an `ERROR` watch event.
    ServerError,
    /// The run was abandoned before the drain sentinel was announced.
    Aborted,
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
}

/// What cleanup could not establish (see [`Ownership`]).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupUnconfirmed {
    /// Object names whose `Create` request had an unknown outcome and was
    /// never seen to commit: the request may still commit after this run.
    pub unresolved_creates: Vec<String>,
    /// Objects found in this run's label scope that this attempt cannot prove
    /// it created, and therefore left alone.
    pub unowned_objects: Vec<UnownedObject>,
}

impl std::fmt::Display for CleanupUnconfirmed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "creates with unknown outcome that may still commit: {:?}; objects in scope not proven to be this attempt's (left untouched): {:?}",
            self.unresolved_creates,
            self.unowned_objects
                .iter()
                .map(|o| format!("{} (uid={})", o.name, o.uid))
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
    /// the linearizability search ran out of budget, or a watch stream's
    /// coverage was lost to a driver deadline.
    Inconclusive,
}

impl LinearizabilityRunReport {
    /// `true` iff `violation` is `IncompleteCoverage` on a stream that only
    /// stopped because the driver stopped waiting for it.
    fn is_driver_deadline_coverage_loss(&self, violation: &WatchViolation) -> bool {
        violation.kind == WatchViolationKind::IncompleteCoverage
            && self
                .watch_runs
                .iter()
                .any(|r| r.watch_id == violation.watch_id && r.end == WatchEnd::DriverDeadline)
    }

    /// Watch violations that are proved against the server: everything the
    /// validator reported except coverage lost solely to a driver deadline.
    #[must_use]
    pub fn proved_watch_violations(&self) -> Vec<&WatchViolation> {
        match &self.watch_validation {
            Ok(_) => Vec::new(),
            Err(violations) => violations
                .iter()
                .filter(|v| !self.is_driver_deadline_coverage_loss(v))
                .collect(),
        }
    }

    /// `true` iff a watch stream lost coverage solely to a driver deadline.
    #[must_use]
    pub fn coverage_lost_to_driver_deadline(&self) -> bool {
        match &self.watch_validation {
            Ok(_) => false,
            Err(violations) => violations
                .iter()
                .any(|v| self.is_driver_deadline_coverage_loss(v)),
        }
    }

    /// The checker verdict, independent of cleanup.
    #[must_use]
    pub fn verdict(&self) -> RunVerdict {
        if self.porcupine.is_illegal() || !self.proved_watch_violations().is_empty() {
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
    /// UID of the object this request created, once proven.
    uid: Option<String>,
}

/// # Cleanup ownership rule
///
/// An object belongs to this attempt iff this attempt created it, and the
/// driver accepts exactly two proofs of that. Each ties one UID to one
/// specific `Create` request of this attempt:
///
/// 1. **Create response.** The server's successful answer to the request
///    carries the UID it assigned to the object that request created.
/// 2. **Witnessed create nonce.** Every `Create` request carries a fresh,
///    unpredictable 128-bit nonce in the
///    `rk-lincheck-create` annotation. A UID is accepted when it is the
///    FIRST object reported as `ADDED` with that nonce on a watch that
///    replays, without a gap, every change after a resourceVersion this
///    attempt had observed before it sent the request (the run's own watch
///    streams, which are opened before any worker starts, or the watch
///    cleanup opens from the pre-flight List's resourceVersion or from where
///    those streams stopped). Nobody can know the nonce before the object
///    exists, a copy of the manifest can only be made from the object, and
///    such a watch reports commits in order: the first `ADDED` carrying the
///    nonce is the object the request created, whatever copies follow it.
///
/// Nothing else enrols a UID. In particular a List or Get never does, and
/// neither the run label, the attempt annotation nor the nonce found on an
/// object proves anything by itself: anyone who re-creates one of this
/// attempt's objects from its manifest reproduces all three under a new UID.
///
/// Consequences, enforced by routing every enrolment through
/// [`SharedState::finish_create`] / [`SharedState::witness_added`] and every
/// use through [`SharedState::is_proven`]:
///
/// * workers take preconditions only from observations of a proven UID;
/// * cleanup deletes only proven UIDs, each with `preconditions.uid`;
/// * a `Create` with an unknown outcome is tracked until proof 2 arrives.
///   Cleanup waits for it for [`DriverConfig::ambiguous_create_wait`]; if it
///   has not been witnessed by then (it never committed, it will commit
///   later, or no gap-free watch was available), cleanup deletes nothing on
///   its behalf and reports the name in
///   [`CleanupUnconfirmed::unresolved_creates`];
/// * whatever is left in the run's label scope without a proven UID (a
///   replacement, another client's object, or this attempt's own late commit
///   that could not be witnessed) is left untouched and reported in
///   [`CleanupUnconfirmed::unowned_objects`].
#[derive(Debug, Default)]
struct Ownership {
    /// Every `Create` request sent, by nonce.
    creates: BTreeMap<String, CreateRecord>,
    /// `object name -> UIDs proven to be this attempt's creations`.
    proven: BTreeMap<String, BTreeSet<String>>,
}

impl Ownership {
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
                },
            );
        }
        nonce
    }

    /// Records the response to the `Create` carrying `nonce`. `response_uid`
    /// is the UID in a successful response: proof 1 of [`Ownership`].
    fn finish_create(&self, nonce: &str, outcome: CreateOutcome, response_uid: Option<&str>) {
        let Ok(mut o) = self.ownership.lock() else {
            return;
        };
        let Some(rec) = o.creates.get_mut(nonce) else {
            return;
        };
        rec.outcome = outcome;
        let key = rec.key.clone();
        if let Some(uid) = response_uid.filter(|u| !u.is_empty()) {
            rec.uid = Some(uid.to_owned());
            o.enrol(&key, uid);
        }
    }

    /// Records an `ADDED` event for object `name` / `uid` whose manifest
    /// carries create nonce `nonce`, delivered by a gap-free watch: proof 2
    /// of [`Ownership`]. Only the first such event per nonce counts; a later
    /// one is a copy of the manifest.
    fn witness_added(&self, nonce: &str, name: &str, uid: &str) {
        if uid.is_empty() {
            return;
        }
        let Ok(mut o) = self.ownership.lock() else {
            return;
        };
        let Some(rec) = o.creates.get_mut(nonce) else {
            return;
        };
        if rec.key != name || rec.uid.is_some() {
            return;
        }
        rec.uid = Some(uid.to_owned());
        o.enrol(name, uid);
    }

    /// `true` iff `uid` is proven to be an object this attempt created under
    /// `key` (see [`Ownership`]).
    fn is_proven(&self, key: &str, uid: &str) -> bool {
        self.ownership
            .lock()
            .is_ok_and(|o| o.proven.get(key).is_some_and(|uids| uids.contains(uid)))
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

    /// Names of `Create` requests whose outcome is unknown and which have not
    /// been witnessed to commit.
    fn unresolved_creates(&self) -> Vec<String> {
        self.ownership
            .lock()
            .map(|o| {
                o.creates
                    .values()
                    .filter(|rec| {
                        rec.uid.is_none()
                            && matches!(
                                rec.outcome,
                                CreateOutcome::InFlight | CreateOutcome::Ambiguous
                            )
                    })
                    .map(|rec| rec.key.clone())
                    .collect()
            })
            .unwrap_or_default()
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
            Self::Client(e) => write!(f, "{e}"),
        }
    }
}

/// A List that came back malformed is a protocol violation by the server; one
/// that failed in transit is the read failure `read_kind`.
const fn list_error_kind(e: &ListScopedError, read_kind: DriverErrorKind) -> DriverErrorKind {
    match e {
        ListScopedError::DuplicateItem { .. } => DriverErrorKind::ProtocolViolation,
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

    res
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
    let seed_out = create_configmap(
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
        ..
    } = list_scoped(
        admin_client,
        collection,
        scoped_prefix,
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
    for entry in initial_live.values() {
        shared.record_rv(entry.rv);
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
            key_prefix: scoped_prefix.to_owned(),
            initial_state: Some(initial_live.clone()),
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
    let sentinel_out = create_configmap(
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
    shared.push_op(
        config.workers,
        KvInput::Create {
            key: sentinel_key,
            value: sentinel_val,
        },
        sentinel_call,
        sentinel_out,
        sentinel_ret,
    );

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
            scoped_prefix,
            label_selector,
            ListRvMode::Quorum,
            shared,
        )
        .await
        {
            Ok(listed) => break (call, listed, shared.now_ns()),
            Err(ListScopedError::Client(e))
                if !is_hard_client_error(&e) && final_attempt < FINAL_LIST_MAX_ATTEMPTS =>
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
            scoped_prefix,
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
    let operations = shared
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

    let mut op_counts = summarize_ops(&operations);
    op_counts.secondary_quorum_reads_succeeded = shared
        .secondary_quorum_reads_succeeded
        .load(Ordering::Relaxed);
    let wire_formats = WireFormatCounts {
        json: shared.wire_json.load(Ordering::Relaxed),
        protobuf: shared.wire_proto.load(Ordering::Relaxed),
    };

    // The checker budget is one wall-clock allowance for everything below:
    // watch validation, hint construction and the WGL search.
    let check_started = Instant::now();
    let watch_validator = WatchValidator::new(config.watch_validator_config.clone());
    let watch_validation = watch_validator.validate_with_baseline(
        &watches,
        &operations,
        initial_rv,
        &initial_live,
        final_rv,
        &final_live,
    );

    let model = KvModel::with_initial(initial_rv, initial_live)
        .with_pre_baseline_snapshots(pre_baseline_snapshots)
        .with_incarnation_guards(incarnation_guards.clone())
        .with_observation_floors(observation_floors.clone())
        .with_delete_retry_budget(config.delete_retry_budget)
        .with_history_hints(&operations, &watches);
    let mut check_config = config.check_config.clone();
    if let Some(budget) = check_config.timeout {
        check_config.timeout = Some(budget.saturating_sub(check_started.elapsed()));
    }
    let porcupine = check_operations(&model, &operations, &check_config);

    Ok(LinearizabilityRunReport {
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
        delete_retry_budget: config.delete_retry_budget,
        watch_runs,
        cleanup_error: None,
        cleanup_unconfirmed: None,
    })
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

/// Removes every object this attempt is proven to have created and reports
/// what it could not account for. The only objects it ever deletes are the
/// `(name, UID)` pairs of [`SharedState::is_proven`]; see [`Ownership`].
async fn cleanup_owned_objects(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    scoped_prefix: &str,
    label_selector: &str,
    shared: &SharedState,
    ambiguous_create_wait: Duration,
) -> CleanupOutcome {
    let mut errors: Vec<String> = Vec::new();
    let ctx = RequestContext::default();
    let mut failed_uids: BTreeSet<String> = BTreeSet::new();

    // Pass 0 deletes what is already proven. Pass 1 runs only when a `Create`
    // with an unknown outcome is still unresolved: it gives those requests a
    // bounded chance to be witnessed (the names are free by now, so a late
    // commit is not blocked by one of this attempt's own objects) and deletes
    // what that proved.
    for pass in 0..2 {
        if pass == 1 {
            if shared.unresolved_creates().is_empty() {
                break;
            }
            settle_ambiguous_creates(
                admin_client,
                collection,
                scoped_prefix,
                label_selector,
                shared,
                ambiguous_create_wait,
            )
            .await;
        }
        // The List only selects among UIDs that are already proven; it never
        // adds one.
        let targets: Vec<(String, String)> = match cleanup_list(
            admin_client,
            collection,
            scoped_prefix,
            label_selector,
            shared,
        )
        .await
        {
            Ok(listed) => listed
                .uids
                .into_iter()
                .filter(|(name, uid)| shared.is_proven(name, uid) && !failed_uids.contains(uid))
                .collect(),
            Err(err) => {
                // Without a List, address every proven UID directly; a
                // guarded delete of one that is already gone is a harmless
                // 404/409.
                errors.push(err);
                shared
                    .proven_uids()
                    .into_iter()
                    .filter(|(_, uid)| !failed_uids.contains(uid))
                    .collect()
            }
        };
        for (key, uid) in targets {
            if let Err(err) = delete_proven_object(admin_client, &ctx, namespace, &key, &uid).await
            {
                errors.push(err);
                failed_uids.insert(uid);
            }
        }
    }

    // Look again: whatever is still in scope is either a proven object that
    // survived (an error) or something this attempt cannot call its own
    // (reported, never touched).
    let mut unowned_objects = Vec::new();
    match cleanup_list(
        admin_client,
        collection,
        scoped_prefix,
        label_selector,
        shared,
    )
    .await
    {
        Ok(listed) => {
            for (name, uid) in listed.uids {
                if shared.is_proven(&name, &uid) {
                    if !failed_uids.contains(&uid) {
                        errors.push(format!(
                            "{name:?} (uid={uid}) is still present after its delete was acknowledged"
                        ));
                    }
                } else {
                    unowned_objects.push(UnownedObject {
                        carries_attempt_marker: listed.attempt_marked.contains(&name),
                        name,
                        uid,
                    });
                }
            }
        }
        Err(err) => errors.push(format!("post-cleanup verification: {err}")),
    }

    let mut unresolved_creates = shared.unresolved_creates();
    unresolved_creates.sort_unstable();
    unresolved_creates.dedup();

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

/// Quorum List of the run's scope with bounded retries of transient errors.
async fn cleanup_list(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    scoped_prefix: &str,
    label_selector: &str,
    shared: &SharedState,
) -> Result<ScopedList, String> {
    let mut attempt = 0usize;
    loop {
        attempt += 1;
        match list_scoped(
            admin_client,
            collection,
            scoped_prefix,
            label_selector,
            ListRvMode::Quorum,
            shared,
        )
        .await
        {
            Ok(listed) => return Ok(listed),
            Err(ListScopedError::Client(e))
                if !is_hard_client_error(&e) && attempt < CLEANUP_MAX_ATTEMPTS =>
            {
                tokio::time::sleep(Duration::from_millis(20 * attempt as u64)).await;
            }
            Err(e) => return Err(format!("cleanup list failed: {e}")),
        }
    }
}

/// Bounded wait for `Create` requests with an unknown outcome: replays the
/// run's scope on a watch that continues, without a gap, where the run's own
/// streams stopped (or from the pre-flight List when there were none) and
/// lets [`SharedState::witness_added`] prove the objects those requests
/// created. Returns when every such request is resolved, when the watch
/// cannot continue, or after `wait`.
async fn settle_ambiguous_creates(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    scoped_prefix: &str,
    label_selector: &str,
    shared: &SharedState,
    wait: Duration,
) {
    if shared.unresolved_creates().is_empty() {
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
    while !shared.unresolved_creates().is_empty() {
        match tokio::time::timeout_at(deadline, stream.next_event()).await {
            Ok(Some(Ok(ClientWatchEvent::Error(_)) | Err(_)) | None) | Err(_) => return,
            Ok(Some(Ok(ev))) => {
                // Only the ownership side effect matters here.
                let _event = decode_watch_event(ev, scoped_prefix, shared.now_ns(), shared, true);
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
            Ok(_) => return Ok(()),
            Err(e) if e.is_not_found() => return Ok(()),
            Err(e) if e.is_conflict() => {
                // A 409 is the UID precondition failing (our object is gone
                // and another holds the name) OR the server giving up on a
                // contended delete while our object is still live. Only a
                // read can tell the two apart.
                match live_object_uid(admin_client, ctx, &target).await {
                    Ok(None) => return Ok(()),
                    Ok(Some(cur_uid)) if cur_uid != uid => return Ok(()),
                    Ok(Some(_)) => (
                        format!(
                            "delete {key:?} (uid={uid}) answered 409 Conflict while that UID is still live: {e}"
                        ),
                        true,
                    ),
                    Err(read_err) => (
                        format!(
                            "delete {key:?} (uid={uid}) answered 409 Conflict and the follow-up read failed: {read_err}"
                        ),
                        !is_hard_client_error(&read_err),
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

/// UID of the object currently stored at `target` (`None` when absent).
async fn live_object_uid(
    client: &RemoteClient,
    ctx: &RequestContext,
    target: &ObjectRef,
) -> Result<Option<String>, ClientError> {
    match client.get(ctx, target, &GetOptions::default()).await {
        Ok(raw) => decode_kube_message::<ConfigMap>(&raw.body).map(|cm| Some(cm.metadata.uid)),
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
    key_prefix: String,
    initial_state: Option<BTreeMap<String, LiveEntry>>,
    shared: Arc<SharedState>,
    drain_rx: tokio_watch::Receiver<Option<u64>>,
    drain_timeout: Duration,
    /// Label selector and server-side timeout of resumed watch requests.
    label_selector: String,
    timeout_seconds: i64,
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

/// Starts one watch stream and the task that carries it to the drain fence.
///
/// The stream stays available for as long as the workload runs: silence is
/// never a failure, and when the server ends a watch request (at its
/// `timeoutSeconds`, or abnormally) the task opens the next one from the last
/// resourceVersion it was given and appends its events to the same record.
/// The only driver-imposed deadline is [`DriverConfig::watch_drain_timeout`],
/// which starts when the fence is announced (and, for a WatchList, bounds the
/// initial snapshot).
#[allow(clippy::too_many_lines, clippy::cognitive_complexity)]
async fn spawn_watch_task(
    params: WatchTaskParams,
) -> Result<JoinHandle<(WatchStreamRecord, WatchRunInfo)>, String> {
    let ctx = RequestContext::default();
    let mut stream = params
        .client
        .watch(&ctx, &params.collection, &params.opts)
        .await
        .map_err(|e| format!("failed to start watch {}: {e}", params.label))?;
    let negotiated = stream.format();
    params.shared.record_format(negotiated);
    let wire_format = match negotiated {
        ContentFormat::Json => "json",
        ContentFormat::Protobuf => "protobuf",
        ContentFormat::Cbor => "cbor",
    }
    .to_owned();

    // For KEP-3157 WatchList, wait for the initial snapshot + `initial-events-end`
    // bookmark to arrive before starting writers so the initial phase is cleanly
    // established.
    let mut events = Vec::new();
    let mut max_rv = if params.send_initial_events {
        0
    } else {
        params.start_rv
    };
    let mut end: Option<WatchEnd> = None;

    if params.send_initial_events {
        let init_deadline = tokio::time::Instant::now() + params.drain_timeout;
        loop {
            match tokio::time::timeout_at(init_deadline, stream.next_event()).await {
                Ok(Some(Ok(ev))) => {
                    let is_err = matches!(ev, ClientWatchEvent::Error(_));
                    // Snapshot entries are not creations: they prove nothing
                    // about who created the object (see [`Ownership`]).
                    if let Some(rec) = decode_watch_event(
                        ev,
                        &params.key_prefix,
                        params.shared.now_ns(),
                        &params.shared,
                        false,
                    ) {
                        let is_end = rec.initial_events_end;
                        if rec.kind != WatchEventKind::Error {
                            max_rv = max_rv.max(rec.rv);
                        }
                        events.push(rec);
                        if is_end {
                            break;
                        }
                    }
                    if is_err {
                        end = Some(WatchEnd::ServerError);
                        break;
                    }
                }
                Ok(Some(Err(_)) | None) => {
                    end = Some(WatchEnd::ServerClosed);
                    break;
                }
                Err(_) => {
                    end = Some(WatchEnd::DriverDeadline);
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
        let mut segments = 1usize;
        let mut quick_failures = 0usize;
        let mut segment_started = tokio::time::Instant::now();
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
                        None => end = Some(WatchEnd::DriverDeadline),
                        Some(Some(Ok(ev))) => {
                            let is_err = matches!(ev, ClientWatchEvent::Error(_));
                            if let Some(rec) = decode_watch_event(
                                ev,
                                &params.key_prefix,
                                params.shared.now_ns(),
                                &params.shared,
                                true,
                            ) {
                                if rec.kind != WatchEventKind::Error {
                                    max_rv = max_rv.max(rec.rv);
                                    params.shared.advance_watch_high_water(max_rv);
                                    segment_progress = true;
                                }
                                events.push(rec);
                            }
                            if is_err {
                                end = Some(WatchEnd::ServerError);
                            }
                        }
                        Some(Some(Err(_)) | None) => {
                            // The server ended this watch request (normally at
                            // its timeout, or the transport failed): carry on
                            // from the last resourceVersion it delivered.
                            if segment_progress || segment_started.elapsed() >= WATCH_QUICK_FAILURE {
                                quick_failures = 0;
                            } else {
                                quick_failures += 1;
                            }
                            let mut resumed = None;
                            while quick_failures < WATCH_RESUME_MAX_QUICK_FAILURES {
                                if quick_failures > 0 {
                                    tokio::time::sleep(Duration::from_millis(
                                        50 * quick_failures as u64,
                                    ))
                                    .await;
                                }
                                let attempt = resume_watch(&params, max_rv);
                                let opened = match drain_deadline {
                                    Some(deadline) => {
                                        match tokio::time::timeout_at(deadline, attempt).await {
                                            Ok(opened) => opened,
                                            Err(_) => {
                                                end = Some(WatchEnd::DriverDeadline);
                                                break;
                                            }
                                        }
                                    }
                                    None => attempt.await,
                                };
                                match opened {
                                    Ok(next_stream) => {
                                        resumed = Some(next_stream);
                                        break;
                                    }
                                    Err(_) => quick_failures += 1,
                                }
                            }
                            match resumed {
                                Some(next_stream) => {
                                    stream = next_stream;
                                    segments += 1;
                                    segment_started = tokio::time::Instant::now();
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
        };
        let record = WatchStreamRecord {
            watch_id: params.watch_id,
            label: params.label,
            start_rv: params.start_rv,
            send_initial_events: params.send_initial_events,
            allow_bookmarks: params.opts.allow_watch_bookmarks,
            wire_format,
            initial_state: params.initial_state,
            events,
            completed_cleanly: end == WatchEnd::ReachedFence,
            required_fence_rv: drain_target,
        };
        (record, run_info)
    });

    Ok(handle)
}

/// Decodes one watch event. `witness` says whether the event comes from the
/// live part of a gap-free watch, where an `ADDED` object is a creation and
/// may prove which object a `Create` of this attempt created (see
/// [`Ownership`]).
fn decode_watch_event(
    ev: ClientWatchEvent<rk_client_api::RawObject>,
    key_prefix: &str,
    recv_ns: u64,
    shared: &SharedState,
    witness: bool,
) -> Option<RecordedWatchEvent> {
    match ev {
        ClientWatchEvent::Bookmark {
            resource_version,
            initial_events_end,
        } => {
            let rv = resource_version.parse::<u64>().unwrap_or(0);
            Some(RecordedWatchEvent {
                kind: WatchEventKind::Bookmark,
                key: None,
                value: None,
                rv,
                initial_events_end,
                recv_ns,
            })
        }
        ClientWatchEvent::Error(_) => Some(RecordedWatchEvent {
            kind: WatchEventKind::Error,
            key: None,
            value: None,
            rv: 0,
            initial_events_end: false,
            recv_ns,
        }),
        ClientWatchEvent::Added(raw) => decode_data_watch_event(
            WatchEventKind::Added,
            &raw,
            key_prefix,
            recv_ns,
            shared,
            witness,
        ),
        ClientWatchEvent::Modified(raw) => decode_data_watch_event(
            WatchEventKind::Modified,
            &raw,
            key_prefix,
            recv_ns,
            shared,
            false,
        ),
        ClientWatchEvent::Deleted(raw) => decode_data_watch_event(
            WatchEventKind::Deleted,
            &raw,
            key_prefix,
            recv_ns,
            shared,
            false,
        ),
    }
}

fn decode_data_watch_event(
    kind: WatchEventKind,
    raw: &rk_client_api::RawObject,
    key_prefix: &str,
    recv_ns: u64,
    shared: &SharedState,
    witness_creation: bool,
) -> Option<RecordedWatchEvent> {
    shared.record_format(raw.body.format);
    let cm: ConfigMap = decode_kube_message(&raw.body).ok()?;
    let name = cm.metadata.name;
    if !name.starts_with(key_prefix) {
        return None;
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
    let rv = cm.metadata.resource_version.parse::<u64>().unwrap_or(0);
    // Preserve `Option<String>` explicitly (missing `data.v` -> `None`,
    // empty `""` -> `Some("")`) so WatchValidator never treats missing/empty
    // DELETED payloads as wildcards (P1-6).
    let value = cm.data.as_ref().and_then(|d| d.get(DATA_FIELD)).cloned();
    Some(RecordedWatchEvent {
        kind,
        key: Some(name),
        value,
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
                let out = create_configmap(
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
                p.shared
                    .push_op(p.worker_id, KvInput::Create { key, value }, call, out, ret);
            }
            22..=45 => {
                // Optimistic CAS Update on a resourceVersion this attempt owns
                // (so it can only ever apply to this attempt's own object).
                let owned = p.shared.owned_object(&key);
                let expected_rv = pick_expected_rv(&p.shared, owned.as_ref(), &mut rng);
                let value = format!("w{}-s{seq}-u", p.worker_id);
                let call = p.shared.now_ns();
                let out = update_configmap(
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
                let out = delete_configmap(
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
                let out = match read_client.get(&ctx, &target, &opts).await {
                    Ok(raw) => {
                        p.shared.record_format(raw.body.format);
                        match decode_kube_message::<ConfigMap>(&raw.body) {
                            Ok(cm) => {
                                let rv = cm.metadata.resource_version.parse::<u64>().unwrap_or(0);
                                // Feeds later preconditions only when the UID
                                // is proven to be this attempt's creation.
                                p.shared.record_owned(&key, &cm.metadata.uid, rv);
                                let value = cm
                                    .data
                                    .as_ref()
                                    .and_then(|d| d.get(DATA_FIELD))
                                    .cloned()
                                    .unwrap_or_default();
                                p.shared.record_rv(rv);
                                if used_secondary {
                                    p.shared
                                        .secondary_quorum_reads_succeeded
                                        .fetch_add(1, Ordering::Relaxed);
                                }
                                KvOutput::Found { value, rv }
                            }
                            Err(e) => KvOutput::ReadError {
                                detail: format!("decode error: {e}"),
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
                    Err(e) if is_hard_client_error(&e) => {
                        return Err(format!("hard read rejection on GET {key:?}: {e}"));
                    }
                    Err(e) => KvOutput::ReadError {
                        detail: e.to_string(),
                    },
                };
                let ret = p.shared.now_ns();
                p.shared
                    .push_op(p.worker_id, KvInput::Get { key, mode }, call, out, ret);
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
                    &p.key_prefix,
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

async fn create_configmap(
    client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    key: &str,
    value: &str,
    run_label: &str,
    shared: &SharedState,
) -> Result<KvOutput, String> {
    // Registered before the request leaves, so the object it creates can be
    // recognised even if the response never arrives (see [`Ownership`]).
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
            shared.finish_create(&nonce, CreateOutcome::Rejected, None);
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
                Ok(created) => {
                    let rv = created
                        .metadata
                        .resource_version
                        .parse::<u64>()
                        .unwrap_or(0);
                    // The response to this attempt's own CREATE proves the
                    // UID it names is this attempt's creation.
                    shared.finish_create(
                        &nonce,
                        CreateOutcome::Created,
                        Some(&created.metadata.uid),
                    );
                    shared.record_owned(key, &created.metadata.uid, rv);
                    Ok(KvOutput::Created { rv })
                }
                Err(e) => {
                    shared.finish_create(&nonce, CreateOutcome::Ambiguous, None);
                    Ok(KvOutput::Unknown {
                        detail: format!("decode create: {e}"),
                    })
                }
            }
        }
        Err(e) if e.is_already_exists() => {
            shared.finish_create(&nonce, CreateOutcome::Rejected, None);
            Ok(KvOutput::AlreadyExists)
        }
        Err(e) if is_hard_client_error(&e) => {
            shared.finish_create(&nonce, CreateOutcome::Rejected, None);
            Err(format!("hard write rejection on CREATE {key:?}: {e}"))
        }
        Err(e) => {
            shared.finish_create(&nonce, CreateOutcome::Ambiguous, None);
            Ok(KvOutput::Unknown {
                detail: e.to_string(),
            })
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
) -> Result<KvOutput, String> {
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
                    let rv = updated
                        .metadata
                        .resource_version
                        .parse::<u64>()
                        .unwrap_or(0);
                    // An UPDATE response never establishes ownership by
                    // itself: it only refreshes the owned version when it
                    // names the (proven) UID this CAS was built on.
                    if owned.is_some_and(|o| o.uid == updated.metadata.uid) {
                        shared.record_owned(key, &updated.metadata.uid, rv);
                    }
                    Ok(KvOutput::Updated { rv })
                }
                Err(e) => Ok(KvOutput::Unknown {
                    detail: format!("decode update: {e}"),
                }),
            }
        }
        Err(e) if e.is_conflict() => Ok(KvOutput::Conflict),
        Err(e) if e.is_not_found() => Ok(KvOutput::NotFound),
        Err(e) if is_hard_client_error(&e) => {
            Err(format!("hard write rejection on UPDATE {key:?}: {e}"))
        }
        Err(e) => Ok(KvOutput::Unknown {
            detail: e.to_string(),
        }),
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
) -> Result<KvOutput, String> {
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
                Ok(cm) => {
                    let prev_rv = cm.metadata.resource_version.parse::<u64>().ok();
                    let prev_value = cm.data.as_ref().and_then(|d| d.get(DATA_FIELD)).cloned();
                    Ok(KvOutput::Deleted {
                        prev_rv,
                        prev_value,
                    })
                }
                Err(_) => Ok(KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                }),
            }
        }
        Ok(DeleteResult::Status(_)) => Ok(KvOutput::Deleted {
            prev_rv: None,
            prev_value: None,
        }),
        Err(e) if e.is_not_found() => Ok(KvOutput::NotFound),
        Err(e) if e.is_conflict() => Ok(KvOutput::Conflict),
        Err(e) if is_hard_client_error(&e) => {
            Err(format!("hard write rejection on DELETE {key:?}: {e}"))
        }
        Err(e) => Ok(KvOutput::Unknown {
            detail: e.to_string(),
        }),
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
}

async fn list_scoped(
    client: &RemoteClient,
    collection: &CollectionRef,
    key_prefix: &str,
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
    for raw in list.items {
        shared.record_format(raw.body.format);
        let cm: ConfigMap = decode_kube_message(&raw.body).map_err(ListScopedError::Client)?;
        if !cm.metadata.name.starts_with(key_prefix) {
            continue;
        }
        let is_own_attempt = shared.matches_attempt(&cm);
        let name = cm.metadata.name;
        let uid = cm.metadata.uid;
        let rv = cm.metadata.resource_version.parse::<u64>().unwrap_or(0);
        let value = cm
            .data
            .as_ref()
            .and_then(|d| d.get(DATA_FIELD))
            .cloned()
            .unwrap_or_default();
        if items
            .insert(name.clone(), LiveEntry { value, rv })
            .is_some()
        {
            return Err(ListScopedError::DuplicateItem { name, list_rv });
        }
        if is_own_attempt {
            attempt_marked.insert(name.clone());
        }
        if !uid.is_empty() {
            uids.insert(name, uid);
        }
    }
    Ok(ScopedList {
        list_rv,
        items,
        uids,
        attempt_marked,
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
                let ev =
                    decode_data_watch_event(WatchEventKind::Deleted, &raw, "p-", 9, &shared, false)
                        .expect("scoped event must decode");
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
        shared.finish_create(&nonce, CreateOutcome::Created, Some("uid-own"));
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
        shared.finish_create(&nonce, CreateOutcome::Created, Some("uid-x"));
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

    // R5 findings 1 and 9: the single ownership rule. A UID is enrolled only
    // by this attempt's own Create response or by the first ADDED event that
    // carries the request's nonce on a gap-free watch; never by reading an
    // object, whatever markers it carries.
    #[test]
    fn r5_p0_1_only_a_create_response_or_the_first_witnessed_nonce_enrols_a_uid() {
        let shared = test_shared_state();

        // Proof 1: the Create response.
        let nonce_a = shared.begin_create("p-k0");
        assert!(!shared.is_proven("p-k0", "uid-a"));
        shared.finish_create(&nonce_a, CreateOutcome::Created, Some("uid-a"));
        assert!(shared.is_proven("p-k0", "uid-a"));
        assert!(shared.unresolved_creates().is_empty());

        // Reviewer scenario: another client re-creates the object from its
        // manifest (same name, run label, attempt annotation AND create
        // nonce) and the server gives it UID B. No observation of B makes it
        // ours: not a read, not a List, not its ADDED event on the watch.
        shared.record_owned("p-k0", "uid-b", 31);
        assert_eq!(shared.owned_object("p-k0"), None);
        shared.witness_added(&nonce_a, "p-k0", "uid-b");
        assert!(!shared.is_proven("p-k0", "uid-b"));
        assert_eq!(
            shared.proven_uids(),
            vec![("p-k0".to_owned(), "uid-a".to_owned())]
        );
        // The original still is, and only its observations feed preconditions.
        shared.record_owned("p-k0", "uid-a", 30);
        assert_eq!(
            shared.owned_object("p-k0"),
            Some(OwnedObject {
                rv: 30,
                uid: "uid-a".to_owned()
            })
        );

        // Proof 2: an ambiguous Create is unresolved until its nonce is
        // witnessed; the first ADDED carrying it is the object it created,
        // a later one is a copy.
        let nonce_c = shared.begin_create("p-k1");
        shared.finish_create(&nonce_c, CreateOutcome::Ambiguous, None);
        assert_eq!(shared.unresolved_creates(), vec!["p-k1".to_owned()]);
        // A nonce nobody issued, or the right nonce on another name, proves
        // nothing.
        shared.witness_added("0123456789abcdef0123456789abcdef", "p-k1", "uid-x");
        shared.witness_added(&nonce_c, "p-k9", "uid-x");
        assert!(!shared.is_proven("p-k1", "uid-x"));
        assert!(!shared.is_proven("p-k9", "uid-x"));
        assert_eq!(shared.unresolved_creates(), vec!["p-k1".to_owned()]);
        shared.witness_added(&nonce_c, "p-k1", "uid-c");
        assert!(shared.is_proven("p-k1", "uid-c"));
        assert!(shared.unresolved_creates().is_empty());
        shared.witness_added(&nonce_c, "p-k1", "uid-d");
        assert!(!shared.is_proven("p-k1", "uid-d"));

        // A definite rejection leaves nothing to resolve; a request still in
        // flight does.
        let nonce_e = shared.begin_create("p-k2");
        assert_eq!(shared.unresolved_creates(), vec!["p-k2".to_owned()]);
        shared.finish_create(&nonce_e, CreateOutcome::Rejected, None);
        assert!(shared.unresolved_creates().is_empty());

        // Nonces are unpredictable 128-bit values, fresh per request.
        assert_ne!(nonce_a, nonce_c);
        assert_eq!(nonce_a.len(), 32);
        assert!(nonce_a.chars().all(|c| c.is_ascii_hexdigit()));
    }

    // R5 finding 9 (decode half): only an ADDED event on the live part of a
    // gap-free watch can witness a creation.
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
            decode_data_watch_event(kind, &raw, "p-", 9, shared, witness)
                .expect("scoped event must decode");
        };
        let ambiguous = |shared: &SharedState| {
            let nonce = shared.begin_create("p-k0");
            shared.finish_create(&nonce, CreateOutcome::Ambiguous, None);
            nonce
        };

        // A WatchList snapshot entry (or any non-witnessing decode) does not.
        let shared = test_shared_state();
        let nonce = ambiguous(&shared);
        event(&shared, WatchEventKind::Added, &nonce, "uid-snap", false);
        assert!(!shared.is_proven("p-k0", "uid-snap"));
        // The live ADDED does, and the copy that follows it does not.
        event(&shared, WatchEventKind::Added, &nonce, "uid-orig", true);
        event(&shared, WatchEventKind::Added, &nonce, "uid-copy", true);
        assert!(shared.is_proven("p-k0", "uid-orig"));
        assert!(!shared.is_proven("p-k0", "uid-copy"));
        assert!(shared.unresolved_creates().is_empty());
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
            delete_retry_budget: DEFAULT_DELETE_RETRY_BUDGET,
            watch_runs: ends
                .iter()
                .enumerate()
                .map(|(watch_id, &end)| WatchRunInfo {
                    watch_id,
                    segments: 1,
                    end,
                })
                .collect(),
            cleanup_error: None,
            cleanup_unconfirmed: None,
        }
    }

    // R5 finding 6: coverage a stream lost only because the driver stopped
    // waiting is inconclusive; everything else the validator reports, and
    // every coverage loss the server caused, stays a proved violation.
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

        // The same violation on a stream the SERVER ended is proved.
        for end in [WatchEnd::ServerClosed, WatchEnd::ServerError] {
            let closed = r5_report(linearizable(), vec![(incomplete, 0)], &[end]);
            assert_eq!(closed.verdict(), RunVerdict::Violation, "{end:?}");
            assert!(!closed.coverage_lost_to_driver_deadline());
        }
        // An independently proved violation is not excused by a deadline on
        // the same or another stream.
        let both = r5_report(
            linearizable(),
            vec![(incomplete, 0), (WatchViolationKind::MissedEvent, 0)],
            &[WatchEnd::DriverDeadline],
        );
        assert_eq!(both.verdict(), RunVerdict::Violation);
        assert_eq!(both.proved_watch_violations().len(), 1);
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
            unresolved_creates: vec!["p-k0".to_owned()],
            unowned_objects: Vec::new(),
        });
        assert!(unconfirmed.verdict_passed());
        assert!(!unconfirmed.passed());
    }
}
