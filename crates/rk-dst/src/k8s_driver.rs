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
//! * Ownership before mutation: a worker only mutates an object version this
//!   attempt is known to own. Ownership of a key's object is established by
//!   this attempt's own `Create` response, or by reading an object that
//!   carries this attempt's marker (which only this attempt's creates and its
//!   CAS updates of already-owned versions ever write). Every `Update` and
//!   every resourceVersion-preconditioned `Delete` names a resourceVersion
//!   taken from such an owned observation (resourceVersions are unique per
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

use std::collections::BTreeMap;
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
    RemoteClient, RemoteClientConfig, WirePreference, decode_kube_message, encode_kube_message,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch as tokio_watch;
use tokio::task::JoinHandle;

use crate::kv_model::{GetRvMode, KvInput, KvModel, KvOutput, ListRvMode, LiveEntry};
use crate::porcupine::{CheckConfig, CheckResult, Operation, check_operations};
use crate::rng::DstRng;
use crate::watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchReport, WatchStreamRecord, WatchValidator,
    WatchValidatorConfig, WatchViolation,
};

const DATA_FIELD: &str = "v";
const RUN_LABEL_KEY: &str = "rk-lincheck-run";
const ATTEMPT_ANNOTATION_KEY: &str = "rk-lincheck-attempt";

static RUN_NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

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
    /// Maximum duration to wait for watches to drain up to the final sentinel RV.
    pub watch_drain_timeout: Duration,
    /// Longest silence tolerated on a watch stream before the drain fence is
    /// known; a stream quiet for longer is recorded as not cleanly completed.
    pub watch_idle_timeout: Duration,
    /// Porcupine checker budget configuration.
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
            watch_idle_timeout: Duration::from_secs(30),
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
    /// Set when post-run cleanup failed. The checker verdicts above were
    /// computed before cleanup ran and are unaffected by it.
    #[serde(default)]
    pub cleanup_error: Option<String>,
}

impl LinearizabilityRunReport {
    /// Returns `true` iff BOTH Porcupine linearizability AND `WatchValidator`
    /// passed (the checker verdict, independent of cleanup).
    #[must_use]
    pub fn verdict_passed(&self) -> bool {
        self.porcupine.is_linearizable() && self.watch_validation.is_ok()
    }

    /// Returns `true` iff the checker verdict passed AND cleanup left nothing
    /// behind.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.verdict_passed() && self.cleanup_error.is_none()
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
}

impl DriverError {
    fn new(kind: DriverErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
            cleanup_error: None,
        }
    }
}

impl std::fmt::Display for DriverError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)?;
        if let Some(cleanup) = &self.cleanup_error {
            write!(f, "; cleanup failed: {cleanup}")?;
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

struct SharedState {
    epoch: Instant,
    /// Non-overridable per-attempt marker stamped on every ConfigMap created or
    /// updated by THIS run, so uncertain-create UID adoption during cleanup can
    /// NEVER adopt another run's object even on a same-nonce race (P1-1).
    attempt_token: String,
    /// Set when seed CREATE hits definite `AlreadyExists` so cleanup is skipped
    /// completely and never touches another run's seed (P1-1).
    skip_cleanup: AtomicBool,
    min_epoch_rv: AtomicU64,
    next_op_id: AtomicUsize,
    ops: Mutex<Vec<Operation<KvInput, KvOutput>>>,
    known_rvs: Mutex<Vec<u64>>,
    /// Latest owned version observed per key: the ONLY source of
    /// resourceVersion and UID preconditions for worker mutations.
    owned: Mutex<BTreeMap<String, OwnedObject>>,
    /// resourceVersion of this attempt's own seed write. No other object
    /// version can carry it, so a CAS naming it on any other key can never
    /// apply; used when a key has no owned observation yet.
    seed_rv: AtomicU64,
    /// Recorded `object_name -> metadata.uid` for UID-guarded cleanup.
    owned_uids: Mutex<BTreeMap<String, String>>,
    /// `op.id -> guard_rv` for every recorded UID-guarded `Delete`.
    incarnation_guards: Mutex<BTreeMap<usize, u64>>,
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

    fn record_uid(&self, key: &str, uid: &str) {
        if !uid.is_empty() {
            if let Ok(mut m) = self.owned_uids.lock() {
                m.insert(key.to_owned(), uid.to_owned());
            }
        }
    }

    /// Records that this attempt owns `key`'s object `uid` and observed it
    /// at `rv`. Callers must have established ownership first: the object is
    /// the response to this attempt's own `Create`, carries this attempt's
    /// marker, or is the result of a CAS on a version already recorded here.
    fn record_owned(&self, key: &str, uid: &str, rv: u64) {
        if uid.is_empty() || rv == 0 {
            return;
        }
        self.record_uid(key, uid);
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
        seed_rv: AtomicU64::new(0),
        owned_uids: Mutex::new(BTreeMap::new()),
        incarnation_guards: Mutex::new(BTreeMap::new()),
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
    // `AlreadyExists` (never adopt or delete another run's seed!), guards every
    // delete by THIS run's recorded UID (`preconditions.uid`), and retries
    // transient cleanup errors with the same UID guard. A persistent cleanup
    // failure is reported NEXT TO the run's outcome, never instead of it: a
    // completed checker verdict (or the original run error) is kept intact
    // (P1-1 + P2-1).
    if config.cleanup && !shared.skip_cleanup.load(Ordering::SeqCst) {
        if let Err(cleanup_err) = Box::pin(cleanup_owned_objects(
            &admin_client,
            &collection,
            &config.namespace,
            &scoped_prefix,
            &label_selector,
            &shared,
        ))
        .await
        {
            match &mut res {
                Ok(report) => report.cleanup_error = Some(cleanup_err),
                Err(run_err) => run_err.cleanup_error = Some(cleanup_err),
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
    let (initial_rv, initial_live, initial_uids) = list_scoped(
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
    for (k, uid) in &initial_uids {
        shared.record_uid(k, uid);
    }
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
    let mut watch_handles: Vec<JoinHandle<WatchStreamRecord>> = Vec::new();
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
                .with_timeout_seconds(60)
        } else {
            WatchOptions::from_resource_version(initial_rv.to_string())
                .with_label_selector(label_selector.to_owned())
                .with_timeout_seconds(60)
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
            idle_timeout: config.watch_idle_timeout,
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
    // external clusters where unrelated controllers advance `final_rv`), and
    // a stream that has reached it must not be left waiting on its idle
    // timer while the final Lists below run.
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

    let final_call = shared.now_ns();
    let (final_rv, final_live, final_uids) = list_scoped(
        admin_client,
        collection,
        scoped_prefix,
        label_selector,
        ListRvMode::Quorum,
        shared,
    )
    .await
    .map_err(|e| {
        for h in &watch_handles {
            h.abort();
        }
        fail(
            list_error_kind(&e, DriverErrorKind::FinalRead),
            format!("final quorum list failed: {e}"),
        )
    })?;
    let final_ret = shared.now_ns();
    for (k, uid) in &final_uids {
        shared.record_uid(k, uid);
    }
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
            Ok((snap_rv, snap_items, snap_uids)) => {
                for (k, uid) in &snap_uids {
                    shared.record_uid(k, uid);
                }
                KvOutput::ListOk {
                    list_rv: snap_rv,
                    items: snap_items,
                }
            }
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
    for h in watch_handles {
        let mut rec = h.await.map_err(|e| {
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

    let mut op_counts = summarize_ops(&operations);
    op_counts.secondary_quorum_reads_succeeded = shared
        .secondary_quorum_reads_succeeded
        .load(Ordering::Relaxed);
    let wire_formats = WireFormatCounts {
        json: shared.wire_json.load(Ordering::Relaxed),
        protobuf: shared.wire_proto.load(Ordering::Relaxed),
    };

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
        .with_history_hints(&operations, &watches);
    let porcupine = check_operations(&model, &operations, &config.check_config);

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
        cleanup_error: None,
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

async fn cleanup_owned_objects(
    admin_client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    scoped_prefix: &str,
    label_selector: &str,
    shared: &SharedState,
) -> Result<(), String> {
    let mut errors: Vec<String> = Vec::new();

    // Scoped list with bounded transient retries to discover any committed
    // Unknown creates belonging strictly to THIS attempt (`attempt_token`).
    let mut list_err: Option<String> = None;
    for attempt in 0..CLEANUP_MAX_ATTEMPTS {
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
            Ok((_, _, listed_uids)) => {
                for (k, uid) in listed_uids {
                    shared.record_uid(&k, &uid);
                }
                list_err = None;
                break;
            }
            Err(ListScopedError::Client(e))
                if !is_hard_client_error(&e) && attempt + 1 < CLEANUP_MAX_ATTEMPTS =>
            {
                list_err = Some(format!("cleanup list failed: {e}"));
                tokio::time::sleep(Duration::from_millis(20 * (attempt as u64 + 1))).await;
            }
            Err(e) => {
                list_err = Some(format!("cleanup list failed: {e}"));
                break;
            }
        }
    }
    if let Some(err) = list_err {
        errors.push(err);
    }

    let targets: Vec<(String, String)> = shared
        .owned_uids
        .lock()
        .map(|m| {
            m.iter()
                .filter(|(k, uid)| k.starts_with(scoped_prefix) && !uid.is_empty())
                .map(|(k, uid)| (k.clone(), uid.clone()))
                .collect()
        })
        .unwrap_or_default();

    let ctx = RequestContext::default();
    for (key, uid) in targets {
        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            namespace.to_owned(),
            key.clone(),
        );
        // Guard EVERY cleanup delete (and every transient retry!) by THIS run's
        // exact recorded object UID (`preconditions.uid`) so cleanup can NEVER
        // delete an object created by another run or user (P1-1 + P2-1).
        let opts = DeleteOptions {
            preconditions: Some(Box::new(Preconditions {
                uid: Some(uid.clone()),
                ..Preconditions::default()
            })),
            ..DeleteOptions::default()
        };
        let mut del_err: Option<String> = None;
        for attempt in 0..CLEANUP_MAX_ATTEMPTS {
            let last_attempt = attempt + 1 >= CLEANUP_MAX_ATTEMPTS;
            let failure = match admin_client.delete(&ctx, &target, &opts).await {
                Ok(_) => None,
                Err(e) if e.is_not_found() => None,
                Err(e) if e.is_conflict() => {
                    // A 409 is the UID precondition failing (our object is
                    // gone and another holds the name) OR the server giving up
                    // on a contended delete while our object is still live.
                    // Only a read can tell the two apart.
                    match live_object_uid(admin_client, &ctx, &target).await {
                        Ok(None) => None,
                        Ok(Some(cur_uid)) if cur_uid != uid => None,
                        Ok(Some(_)) => Some((
                            format!(
                                "delete {key:?} (uid={uid}) answered 409 Conflict while that UID is still live: {e}"
                            ),
                            true,
                        )),
                        Err(read_err) => Some((
                            format!(
                                "delete {key:?} (uid={uid}) answered 409 Conflict and the follow-up read failed: {read_err}"
                            ),
                            !is_hard_client_error(&read_err),
                        )),
                    }
                }
                Err(e) => Some((
                    format!("delete {key:?} (uid={uid}) failed: {e}"),
                    !is_hard_client_error(&e),
                )),
            };
            match failure {
                None => {
                    del_err = None;
                    break;
                }
                Some((msg, retryable)) => {
                    if !retryable || last_attempt {
                        del_err = Some(if retryable {
                            format!("{msg} (gave up after {CLEANUP_MAX_ATTEMPTS} attempts)")
                        } else {
                            msg
                        });
                        break;
                    }
                    del_err = Some(msg);
                    // Retry with the SAME UID guard.
                    tokio::time::sleep(Duration::from_millis(20 * (attempt as u64 + 1))).await;
                }
            }
        }
        if let Some(err) = del_err {
            errors.push(err);
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("; "))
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
    opts: WatchOptions,
    start_rv: u64,
    send_initial_events: bool,
    key_prefix: String,
    initial_state: Option<BTreeMap<String, LiveEntry>>,
    shared: Arc<SharedState>,
    drain_rx: tokio_watch::Receiver<Option<u64>>,
    drain_timeout: Duration,
    idle_timeout: Duration,
}

#[allow(clippy::too_many_lines)]
async fn spawn_watch_task(
    params: WatchTaskParams,
) -> Result<JoinHandle<WatchStreamRecord>, String> {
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
    let mut completed_cleanly = true;

    if params.send_initial_events {
        let init_deadline = tokio::time::Instant::now() + params.drain_timeout;
        loop {
            match tokio::time::timeout_at(init_deadline, stream.next_event()).await {
                Ok(Some(Ok(ev))) => {
                    let is_err = matches!(ev, ClientWatchEvent::Error(_));
                    if let Some(rec) = decode_watch_event(
                        ev,
                        &params.key_prefix,
                        params.shared.now_ns(),
                        &params.shared,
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
                        completed_cleanly = false;
                        break;
                    }
                }
                Ok(Some(Err(_)) | None) | Err(_) => {
                    completed_cleanly = false;
                    break;
                }
            }
        }
    }

    let mut drain_rx = params.drain_rx;
    let handle = tokio::spawn(async move {
        let mut drain_target: Option<u64> = *drain_rx.borrow();
        let mut drain_deadline: Option<tokio::time::Instant> =
            drain_target.map(|_| tokio::time::Instant::now() + params.drain_timeout);
        let mut reached_fence = false;

        while completed_cleanly {
            if let Some(target) = drain_target {
                if max_rv >= target {
                    reached_fence = true;
                    break;
                }
            }
            let remaining =
                drain_deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
            if remaining == Some(Duration::ZERO) {
                // Timed out before reaching drain sentinel fence!
                completed_cleanly = false;
                break;
            }
            let wait_dur = remaining.unwrap_or(params.idle_timeout);

            tokio::select! {
                ev_res = tokio::time::timeout(wait_dur, stream.next_event()) => {
                    match ev_res {
                        Ok(Some(Ok(ev))) => {
                            let is_err = matches!(ev, ClientWatchEvent::Error(_));
                            if let Some(rec) = decode_watch_event(
                                ev,
                                &params.key_prefix,
                                params.shared.now_ns(),
                                &params.shared,
                            ) {
                                if rec.kind != WatchEventKind::Error {
                                    max_rv = max_rv.max(rec.rv);
                                }
                                events.push(rec);
                            }
                            if is_err {
                                completed_cleanly = false;
                                break;
                            }
                        }
                        Ok(Some(Err(_)) | None) => {
                            completed_cleanly = false;
                            break;
                        }
                        Err(_) => {
                            // Timed out waiting for events / drain fence!
                            completed_cleanly = false;
                            break;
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
                        completed_cleanly = false;
                        break;
                    }
                }
            }
        }

        // If a drain target was set, stream is only cleanly complete when it
        // positively reached `drain_target` (P1-3).
        if let Some(target) = drain_target {
            if !reached_fence || max_rv < target {
                completed_cleanly = false;
            }
        } else {
            // Stream exited before drain target was even announced (early EOF/error).
            completed_cleanly = false;
        }

        WatchStreamRecord {
            watch_id: params.watch_id,
            label: params.label,
            start_rv: params.start_rv,
            send_initial_events: params.send_initial_events,
            allow_bookmarks: params.opts.allow_watch_bookmarks,
            wire_format,
            initial_state: params.initial_state,
            events,
            completed_cleanly,
            required_fence_rv: drain_target,
        }
    });

    Ok(handle)
}

fn decode_watch_event(
    ev: ClientWatchEvent<rk_client_api::RawObject>,
    key_prefix: &str,
    recv_ns: u64,
    shared: &SharedState,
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
        ClientWatchEvent::Added(raw) => {
            decode_data_watch_event(WatchEventKind::Added, &raw, key_prefix, recv_ns, shared)
        }
        ClientWatchEvent::Modified(raw) => {
            decode_data_watch_event(WatchEventKind::Modified, &raw, key_prefix, recv_ns, shared)
        }
        ClientWatchEvent::Deleted(raw) => {
            decode_data_watch_event(WatchEventKind::Deleted, &raw, key_prefix, recv_ns, shared)
        }
    }
}

fn decode_data_watch_event(
    kind: WatchEventKind,
    raw: &rk_client_api::RawObject,
    key_prefix: &str,
    recv_ns: u64,
    shared: &SharedState,
) -> Option<RecordedWatchEvent> {
    shared.record_format(raw.body.format);
    let cm: ConfigMap = decode_kube_message(&raw.body).ok()?;
    let is_own_attempt = shared.matches_attempt(&cm);
    let name = cm.metadata.name;
    if !name.starts_with(key_prefix) {
        return None;
    }
    if matches!(kind, WatchEventKind::Added | WatchEventKind::Modified) && is_own_attempt {
        shared.record_uid(&name, &cm.metadata.uid);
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
                p.shared.push_op(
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
                                // Only an object carrying THIS attempt's marker
                                // may feed later preconditions or cleanup.
                                if p.shared.matches_attempt(&cm) {
                                    p.shared.record_owned(&key, &cm.metadata.uid, rv);
                                }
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
                    Ok((list_rv, items, uids)) => {
                        p.shared.record_rv(list_rv);
                        for (k, entry) in &items {
                            p.shared.record_rv(entry.rv);
                            // `uids` holds only items carrying this attempt's
                            // marker. A historical (`Exact` / `rv=0`) List may
                            // be older than what is already recorded;
                            // `record_owned` keeps the newest version.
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
    rv: Option<u64>,
) -> ConfigMap {
    let mut labels = BTreeMap::new();
    labels.insert(RUN_LABEL_KEY.to_owned(), run_label.to_owned());
    let mut annotations = BTreeMap::new();
    annotations.insert(ATTEMPT_ANNOTATION_KEY.to_owned(), attempt_token.to_owned());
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
    let cm = build_configmap(
        namespace,
        key,
        value,
        run_label,
        &shared.attempt_token,
        None,
    );
    let body = encode_kube_message(&cm, client.wire_preference().preferred_content_format())
        .map_err(|e| format!("local encode error on CREATE {key:?}: {e}"))?;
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
                    // The response to this attempt's own CREATE is the one
                    // place ownership of a new UID originates.
                    shared.record_uid(key, &created.metadata.uid);
                    shared.record_owned(key, &created.metadata.uid, rv);
                    Ok(KvOutput::Created { rv })
                }
                Err(e) => Ok(KvOutput::Unknown {
                    detail: format!("decode create: {e}"),
                }),
            }
        }
        Err(e) if e.is_already_exists() => Ok(KvOutput::AlreadyExists),
        Err(e) if is_hard_client_error(&e) => {
            Err(format!("hard write rejection on CREATE {key:?}: {e}"))
        }
        Err(e) => Ok(KvOutput::Unknown {
            detail: e.to_string(),
        }),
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
                    // itself: its UID is enrolled only when it is the UID
                    // already owned for the version this CAS named.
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

async fn list_scoped(
    client: &RemoteClient,
    collection: &CollectionRef,
    key_prefix: &str,
    label_selector: &str,
    mode: ListRvMode,
    shared: &SharedState,
) -> Result<(u64, BTreeMap<String, LiveEntry>, BTreeMap<String, String>), ListScopedError> {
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
        if is_own_attempt && !uid.is_empty() {
            uids.insert(name, uid);
        }
    }
    Ok((list_rv, items, uids))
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
            seed_rv: AtomicU64::new(0),
            owned_uids: Mutex::new(BTreeMap::new()),
            incarnation_guards: Mutex::new(BTreeMap::new()),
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
        let mut missing = build_configmap("default", "p-k0", "unused", "r-x", "a-test", Some(7));
        missing.data = None;
        let empty = build_configmap("default", "p-k0", "", "r-x", "a-test", Some(7));
        let present = build_configmap("default", "p-k0", "a", "r-x", "a-test", Some(7));

        for fmt in [ContentFormat::Json, ContentFormat::Protobuf] {
            for (cm, want) in [
                (&missing, None),
                (&empty, Some(String::new())),
                (&present, Some("a".to_owned())),
            ] {
                let body = encode_kube_message(cm, fmt).expect("encode ConfigMap");
                let raw = rk_client_api::RawObject::new(body.format, body.bytes);
                let ev = decode_data_watch_event(WatchEventKind::Deleted, &raw, "p-", 9, &shared)
                    .expect("scoped event must decode");
                assert_eq!(ev.value, want, "format {fmt:?}");
                assert_eq!(ev.rv, 7);
                assert_eq!(ev.key.as_deref(), Some("p-k0"));
            }
        }
    }

    // R3 P1-1 (marker half): only objects stamped with THIS attempt's marker
    // are recognised as owned, so a same-named object from another run is never
    // adopted for cleanup.
    #[test]
    fn r3_p1_1_attempt_marker_distinguishes_own_objects_from_foreign_ones() {
        let shared = test_shared_state();
        let own = build_configmap("default", "p-seed", "v", "r-x", "a-test", None);
        let foreign = build_configmap("default", "p-seed", "v", "r-x", "a-other", None);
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
        shared.record_owned("p-k0", "uid-own", 20);
        let owned = shared.owned_object("p-k0").expect("owned");
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..256 {
            seen.insert(pick_expected_rv(&shared, Some(&owned), &mut rng));
        }
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), vec![19, 20]);

        // An older historical observation never replaces a newer one, and an
        // observation without a UID or RV is not an ownership record.
        shared.record_owned("p-k0", "uid-old", 9);
        shared.record_owned("p-k1", "", 30);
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
}
