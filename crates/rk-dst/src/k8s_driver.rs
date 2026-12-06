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
//! # Run isolation (never touches foreign objects)
//! * Every run allocates a fresh random nonce used in BOTH object names
//!   (`<prefix><nonce>-…`) and the `rk-lincheck-run=<nonce>` selector label.
//! * Before any write, an unscoped quorum List fails the run closed if any
//!   pre-existing object already carries the run prefix or label.
//! * Cleanup deletes only objects this run created (recorded UID, or a value
//!   this run wrote) and guards every delete with `preconditions.uid`.
//!
//! # Recorded epoch
//! The collision List's revision starts the modeled epoch (empty scoped
//! state); the seed `Create` and the baseline quorum `List` are recorded in the
//! checked history, and `Exact` targets are drawn only from in-epoch RVs.
//!
//! # Error classification
//! `401`/`403`/`400`/`422`/`405`/`406`/`413`/`415` and local codec errors are
//! hard run errors (never maybe-committed writes); `429` is a definite
//! non-commit; transport loss, timeouts and `5xx` after send are ambiguous.
//!
//! # Drain fence
//! A unique sentinel `Create` must succeed after all workers finish; every
//! watch must positively deliver it, and convergence is checked against an
//! `Exact` List at exactly the sentinel revision. Verification runs through
//! [`crate::kube_check::check_joint`] (joint WGL + watch evidence).

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use rk_api_core::ConfigMap;
use rk_api_meta::{ListOptions, ObjectMeta, Preconditions, TypeMeta};
use rk_client_api::{
    ClientError, ClientErrorKind, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteOptions, DeleteResult, GetOptions, GroupVersionResource, ObjectRef, RequestContext,
    ResourceVersionMatch, RkClient, UpdateOptions, WatchOptions, WatchStream,
};
use rk_client_remote::{
    RemoteClient, RemoteClientConfig, WirePreference, decode_kube_message, encode_kube_message,
};
use serde::{Deserialize, Serialize};
use tokio::sync::watch as tokio_watch;
use tokio::task::JoinHandle;

use crate::kube_check::{JointCheckInput, Verdict, check_joint};
use crate::kv_model::{GetRvMode, KvInput, KvOutput, ListRvMode, LiveEntry};
use crate::porcupine::{CheckConfig, CheckResult, Operation};
use crate::rng::DstRng;
use crate::watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchFence, WatchReport, WatchStreamRecord,
    WatchValidatorConfig, WatchViolation,
};

const DATA_FIELD: &str = "v";
/// Selector label carrying the per-run nonce.
pub const RUN_LABEL_KEY: &str = "rk-lincheck-run";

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
            Self::KubeconfigFile(path) => RemoteClientConfig::from_kubeconfig_file(path)?,
            Self::KubeconfigYaml(yaml) => RemoteClientConfig::from_kubeconfig_yaml(yaml)?,
        };
        cfg = cfg.with_wire_format(wire);
        RemoteClient::from_config(cfg)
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
    /// Object name prefix; each run appends its own unique nonce.
    pub key_prefix: String,
    /// Deterministic PRNG seed controlling workload generation (NOT the nonce).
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
    /// Whether to delete created ConfigMaps after verification completes.
    pub cleanup: bool,
    /// Maximum duration to wait for watches to deliver the drain sentinel.
    pub watch_drain_timeout: Duration,
    /// Porcupine checker budget configuration.
    pub check_config: CheckConfig,
    /// Watch validator configuration.
    pub watch_validator_config: WatchValidatorConfig,
    /// Testing hook: force the run nonce (default `None` allocates a fresh
    /// random nonce per run via [`fresh_run_nonce`]).
    pub nonce_override: Option<String>,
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
            seed: 1,
            workers: 4,
            ops_per_worker: 20,
            key_count: 4,
            watches: 2,
            wire_mode: WireMode::Mixed,
            cleanup: true,
            watch_drain_timeout: Duration::from_secs(5),
            check_config: CheckConfig::default(),
            watch_validator_config: WatchValidatorConfig::default(),
            nonce_override: None,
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
    /// Definite `429` rejections observed.
    pub rejected: usize,
    /// Transient read errors observed.
    pub read_errors: usize,
}

/// Outcome of the UID-guarded cleanup phase.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CleanupReport {
    /// Whether cleanup was requested.
    pub attempted: bool,
    /// Objects deleted (each guarded by `preconditions.uid`).
    pub deleted: usize,
    /// Scoped objects NOT deleted because this run cannot prove it created them.
    pub skipped_foreign: Vec<String>,
    /// Delete / list failures.
    pub errors: Vec<String>,
    /// Run-scoped objects still present after cleanup.
    pub residual: usize,
}

impl CleanupReport {
    /// `true` when cleanup was skipped or left nothing behind without errors.
    #[must_use]
    pub fn clean(&self) -> bool {
        !self.attempted
            || (self.errors.is_empty() && self.skipped_foreign.is_empty() && self.residual == 0)
    }
}

/// Complete output of [`run_http_linearizability`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinearizabilityRunReport {
    /// Per-run random nonce (object names + selector label).
    pub run_nonce: String,
    /// Full per-run object name prefix.
    pub run_prefix: String,
    /// First revision of the modeled epoch (pre-seed collision List).
    pub epoch_rv: u64,
    /// Baseline quorum List revision the standard watches start from.
    pub initial_rv: u64,
    /// Drain fence: sentinel key, revision, and the scoped `Exact` state there.
    pub fence: WatchFence,
    /// Final quorum List revision.
    pub final_rv: u64,
    /// Overall verdict (violation > inconclusive > pass).
    pub verdict: Verdict,
    /// Operation counts executed.
    pub op_counts: OpCounts,
    /// Negotiated wire formats actually received from the server.
    pub wire_formats: WireFormatCounts,
    /// Successful quorum reads served by a secondary (follower) target.
    pub secondary_quorum_reads_ok: usize,
    /// Ambiguous writes proven committed by watch evidence.
    pub watch_confirmed_unknown_writes: usize,
    /// Watch streams that never covered the fence.
    pub incomplete_watches: Vec<usize>,
    /// Historical reads excluded as unverifiable (before the epoch).
    pub unverifiable_op_ids: Vec<usize>,
    /// Porcupine linearizability check result (joint with watch evidence).
    pub porcupine: CheckResult<KvInput, KvOutput>,
    /// Watch validator outcome (`Ok(WatchReport)` or `Err(Vec<WatchViolation>)`).
    pub watch_validation: Result<WatchReport, Vec<WatchViolation>>,
    /// UID-guarded cleanup outcome.
    pub cleanup: CleanupReport,
    /// All recorded CRUD/List operations (real client timestamps).
    pub operations: Vec<Operation<KvInput, KvOutput>>,
    /// The reconciled history the WGL search checked.
    pub checked_operations: Vec<Operation<KvInput, KvOutput>>,
    /// All recorded watch streams.
    pub watches: Vec<WatchStreamRecord>,
}

impl LinearizabilityRunReport {
    /// `true` iff linearizable, watch-valid, fully fence-covered, and cleanly cleaned up.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.verdict == Verdict::Pass
    }
}

struct SharedState {
    epoch: Instant,
    epoch_rv: AtomicU64,
    next_op_id: AtomicUsize,
    ops: Mutex<Vec<Operation<KvInput, KvOutput>>>,
    known_rvs: Mutex<Vec<u64>>,
    last_key_rv: Mutex<BTreeMap<String, u64>>,
    created_uids: Mutex<BTreeSet<String>>,
    written: Mutex<BTreeSet<(String, String)>>,
    wire_json: AtomicUsize,
    wire_proto: AtomicUsize,
    secondary_ok: AtomicUsize,
}

impl SharedState {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos()).unwrap_or(u64::MAX)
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

    /// Remembers an observed in-epoch RV (the `Exact`/`NotOlderThan` target pool).
    fn record_rv(&self, key: Option<&str>, rv: u64) {
        if rv == 0 || rv < self.epoch_rv.load(Ordering::Relaxed) {
            return;
        }
        if let Ok(mut g) = self.known_rvs.lock() {
            if !g.contains(&rv) {
                g.push(rv);
                if g.len() > 64 {
                    let drop_n = g.len() - 64;
                    g.drain(..drop_n);
                }
            }
        }
        if let Some(k) = key {
            if let Ok(mut m) = self.last_key_rv.lock() {
                m.insert(k.to_owned(), rv);
            }
        }
    }

    fn record_written(&self, key: &str, value: &str) {
        if let Ok(mut w) = self.written.lock() {
            w.insert((key.to_owned(), value.to_owned()));
        }
    }

    fn record_uid(&self, uid: &str) {
        if !uid.is_empty() {
            if let Ok(mut u) = self.created_uids.lock() {
                u.insert(uid.to_owned());
            }
        }
    }

    fn push_op(&self, client_id: usize, input: KvInput, call: u64, output: KvOutput, return_: u64) {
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
    }
}

/// Fresh per-run nonce, independent of the workload seed (time, pid, counter,
/// and a randomly keyed SipHash state).
#[must_use]
pub fn fresh_run_nonce() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(now);
    h.write_u32(std::process::id());
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    format!("{:012x}", h.finish() & 0xFFFF_FFFF_FFFF)
}

/// Scoped List result: `name -> (entry, uid)`.
struct ScopedList {
    list_rv: u64,
    items: BTreeMap<String, LiveEntry>,
    uids: BTreeMap<String, String>,
}

/// Runs a full concurrent HTTP/Protobuf CRUD + CAS + List + Watch workload
/// against the configured Kubernetes API server and validates it with the
/// joint WGL + watch checker.
///
/// Returns `Err` for hard run errors (authn/authz/encoding rejections, failed
/// seed or fence writes, name collisions); run-created objects are still
/// cleaned up (UID-guarded) on that path.
pub async fn run_http_linearizability(
    config: &DriverConfig,
) -> Result<LinearizabilityRunReport, String> {
    // Boxed so callers hold a pointer-sized future (`clippy::large_futures`).
    Box::pin(run_with_cleanup(config)).await
}

async fn run_with_cleanup(config: &DriverConfig) -> Result<LinearizabilityRunReport, String> {
    let nonce = config
        .nonce_override
        .clone()
        .unwrap_or_else(fresh_run_nonce);
    let ctx = RunCtx::new(config, nonce)?;
    let result = Box::pin(run_inner(config, &ctx)).await;
    match result {
        Ok(report) => Ok(report),
        Err(e) => {
            if config.cleanup {
                let c = Box::pin(cleanup_scoped(&ctx)).await;
                if !c.clean() {
                    return Err(format!("{e} (cleanup after failure: {c:?})"));
                }
            }
            Err(e)
        }
    }
}

struct RunCtx {
    nonce: String,
    run_prefix: String,
    label_selector: String,
    namespace: String,
    collection: CollectionRef,
    admin: RemoteClient,
    shared: Arc<SharedState>,
}

impl RunCtx {
    fn new(config: &DriverConfig, nonce: String) -> Result<Self, String> {
        let admin = config
            .target
            .build_client(config.wire_mode.preference_for(0))
            .map_err(|e| format!("failed to build primary client: {e}"))?;
        Ok(Self {
            run_prefix: format!("{}{nonce}-", config.key_prefix),
            label_selector: format!("{RUN_LABEL_KEY}={nonce}"),
            nonce,
            namespace: config.namespace.clone(),
            collection: CollectionRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                config.namespace.clone(),
            ),
            admin,
            shared: Arc::new(SharedState {
                epoch: Instant::now(),
                epoch_rv: AtomicU64::new(0),
                next_op_id: AtomicUsize::new(0),
                ops: Mutex::new(Vec::new()),
                known_rvs: Mutex::new(Vec::new()),
                last_key_rv: Mutex::new(BTreeMap::new()),
                created_uids: Mutex::new(BTreeSet::new()),
                written: Mutex::new(BTreeSet::new()),
                wire_json: AtomicUsize::new(0),
                wire_proto: AtomicUsize::new(0),
                secondary_ok: AtomicUsize::new(0),
            }),
        })
    }

    async fn scoped_list(
        &self,
        client: &RemoteClient,
        mode: ListRvMode,
    ) -> Result<Result<ScopedList, String>, ClientError> {
        list_scoped(
            client,
            &self.collection,
            &self.run_prefix,
            &self.label_selector,
            mode,
            &self.shared,
        )
        .await
    }

    /// Records a required admin `Create` and returns its revision.
    async fn required_create(
        &self,
        client_id: usize,
        key: &str,
        value: &str,
        what: &str,
    ) -> Result<u64, String> {
        let call = self.shared.now_ns();
        let out = create_configmap(
            &self.admin,
            &self.collection,
            &self.namespace,
            key,
            value,
            &self.nonce,
            &self.shared,
        )
        .await
        .map_err(|e| format!("{what} write {key:?} failed: {e}"))?;
        let ret = self.shared.now_ns();
        let rv = match &out {
            KvOutput::Created { rv } => Some(*rv),
            _ => None,
        };
        self.shared.push_op(
            client_id,
            KvInput::Create {
                key: key.to_owned(),
                value: value.to_owned(),
            },
            call,
            out.clone(),
            ret,
        );
        rv.ok_or_else(|| format!("{what} write {key:?} did not succeed: {out:?}"))
    }

    /// Records a required admin scoped List.
    async fn required_list(
        &self,
        client_id: usize,
        mode: ListRvMode,
        what: &str,
    ) -> Result<ScopedList, String> {
        let mut last = String::new();
        for _attempt in 0..3 {
            let call = self.shared.now_ns();
            let res = self.scoped_list(&self.admin, mode).await;
            let ret = self.shared.now_ns();
            match res {
                Ok(Ok(l)) => {
                    self.shared.push_op(
                        client_id,
                        KvInput::List { mode },
                        call,
                        KvOutput::ListOk {
                            list_rv: l.list_rv,
                            items: l.items.clone(),
                        },
                        ret,
                    );
                    return Ok(l);
                }
                Ok(Err(malformed)) => return Err(format!("{what} list malformed: {malformed}")),
                Err(e) => {
                    let out = classify_read_error(&e, what)?;
                    if matches!(out, KvOutput::Expired | KvOutput::TooLarge) {
                        return Err(format!("{what} list failed: {out:?}"));
                    }
                    last = e.to_string();
                }
            }
        }
        Err(format!("{what} list failed after retries: {last}"))
    }
}

#[allow(clippy::too_many_lines)]
async fn run_inner(
    config: &DriverConfig,
    ctx: &RunCtx,
) -> Result<LinearizabilityRunReport, String> {
    let admin_id = config.workers;
    let shared = &ctx.shared;

    let mut worker_clients = Vec::with_capacity(config.workers.max(1));
    for w in 0..config.workers.max(1) {
        worker_clients.push(
            config
                .target
                .build_client(config.wire_mode.preference_for(w))
                .map_err(|e| format!("failed to build worker {w} client: {e}"))?,
        );
    }
    let mut secondary_clients = Vec::with_capacity(config.secondary_read_targets.len());
    for (i, t) in config.secondary_read_targets.iter().enumerate() {
        secondary_clients.push(
            t.build_client(config.wire_mode.preference_for(i + 1))
                .map_err(|e| format!("failed to build secondary read client {i}: {e}"))?,
        );
    }

    // 1. Collision check (fail closed) + epoch revision.
    let epoch_rv = collision_check(ctx).await?;
    shared.epoch_rv.store(epoch_rv, Ordering::Relaxed);
    let epoch_live = BTreeMap::new();

    // 2. Required seed write (recorded), so WatchList always has an initial ADDED.
    let seed_key = format!("{}seed", ctx.run_prefix);
    let seed_val = format!("seed-{}", ctx.nonce);
    let seed_rv = ctx
        .required_create(admin_id, &seed_key, &seed_val, "seed")
        .await?;
    shared.record_rv(Some(&seed_key), seed_rv);

    // 3. Baseline quorum List (recorded).
    let baseline = ctx
        .required_list(admin_id, ListRvMode::Quorum, "baseline")
        .await?;
    let (initial_rv, initial_live) = (baseline.list_rv, baseline.items);
    shared.record_rv(None, initial_rv);
    for (k, entry) in &initial_live {
        shared.record_rv(Some(k), entry.rv);
    }

    // 4. Watch streams (standard watch + KEP-3157 WatchList).
    let (fence_tx, fence_rx) = tokio_watch::channel::<Option<(String, u64)>>(None);
    let mut watch_handles: Vec<JoinHandle<WatchStreamRecord>> = Vec::new();
    for w_idx in 0..config.watches {
        let wire_pref = config.wire_mode.preference_for(w_idx);
        let client = config
            .target
            .build_client(wire_pref)
            .map_err(|e| format!("failed to build watch client {w_idx}: {e}"))?;
        let use_watchlist = w_idx % 2 == 1;
        let opts = if use_watchlist {
            WatchOptions::watch_list()
        } else {
            WatchOptions::from_resource_version(initial_rv.to_string())
        }
        .with_label_selector(ctx.label_selector.clone())
        .with_timeout_seconds(120);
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
            collection: ctx.collection.clone(),
            opts,
            start_rv: initial_rv,
            send_initial_events: use_watchlist,
            key_prefix: ctx.run_prefix.clone(),
            initial_state: Some(initial_live.clone()),
            shared: Arc::clone(shared),
            fence_rx: fence_rx.clone(),
            drain_timeout: config.watch_drain_timeout,
        })
        .await?;
        watch_handles.push(handle);
    }

    // 5. Concurrent CRUD / CAS / List workers.
    let mut worker_handles = Vec::with_capacity(config.workers);
    for worker_id in 0..config.workers {
        let params = WorkerParams {
            worker_id,
            client: worker_clients[worker_id % worker_clients.len()].clone(),
            secondary: if secondary_clients.is_empty() {
                None
            } else {
                Some(secondary_clients[worker_id % secondary_clients.len()].clone())
            },
            collection: ctx.collection.clone(),
            namespace: ctx.namespace.clone(),
            key_prefix: ctx.run_prefix.clone(),
            label_selector: ctx.label_selector.clone(),
            run_label: ctx.nonce.clone(),
            key_count: config.key_count.max(1),
            ops_per_worker: config.ops_per_worker,
            seed: config
                .seed
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(u64::try_from(worker_id).unwrap_or(0) + 1),
            shared: Arc::clone(shared),
        };
        // PERF-ALLOW(spawn-in-loop): bounded to config.workers concurrent test clients.
        worker_handles.push(tokio::spawn(
            async move { Box::pin(run_worker(params)).await },
        ));
    }
    let mut worker_err = None;
    for h in worker_handles {
        match h.await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => worker_err = worker_err.or(Some(e)),
            Err(e) => worker_err = worker_err.or(Some(format!("worker task panicked: {e}"))),
        }
    }
    if let Some(e) = worker_err {
        drop(fence_tx);
        return Err(e);
    }

    // 6. Required drain sentinel (scoped fence), exact fence snapshot, final List.
    let sentinel_key = format!("{}drain", ctx.run_prefix);
    let sentinel_val = format!("drain-{}", ctx.nonce);
    let fence_rv = ctx
        .required_create(
            admin_id,
            &sentinel_key,
            &sentinel_val,
            "drain sentinel fence",
        )
        .await?;
    drop(fence_tx.send(Some((sentinel_key.clone(), fence_rv))));
    let fence_list = ctx
        .required_list(admin_id, ListRvMode::Exact(fence_rv), "fence Exact")
        .await?;
    let fence = WatchFence {
        key: sentinel_key,
        rv: fence_rv,
        live: fence_list.items,
    };
    let final_list = ctx
        .required_list(admin_id, ListRvMode::Quorum, "final")
        .await?;

    let mut watches = Vec::with_capacity(watch_handles.len());
    for h in watch_handles {
        watches.push(
            h.await
                .map_err(|e| format!("watch task panicked or cancelled: {e}"))?,
        );
    }

    // 7. UID-guarded cleanup (not part of the verified history).
    let cleanup = if config.cleanup {
        cleanup_scoped(ctx).await
    } else {
        CleanupReport::default()
    };

    // 8. Joint WGL + watch verification.
    let operations = shared
        .ops
        .lock()
        .map_err(|_poisoned| "operations mutex poisoned".to_owned())?
        .clone();
    let outcome = check_joint(&JointCheckInput {
        ops: &operations,
        watches: &watches,
        epoch_rv,
        epoch_live: &epoch_live,
        baseline_live: &initial_live,
        fence: Some(&fence),
        final_rv: final_list.list_rv,
        final_live: &final_list.items,
        check_config: &config.check_config,
        watch_config: &config.watch_validator_config,
    });
    let cleanup_verdict = if cleanup.clean() {
        Verdict::Pass
    } else {
        Verdict::Inconclusive
    };

    Ok(LinearizabilityRunReport {
        run_nonce: ctx.nonce.clone(),
        run_prefix: ctx.run_prefix.clone(),
        epoch_rv,
        initial_rv,
        fence,
        final_rv: final_list.list_rv,
        verdict: outcome.verdict.and(cleanup_verdict),
        op_counts: summarize_ops(&operations),
        wire_formats: WireFormatCounts {
            json: shared.wire_json.load(Ordering::Relaxed),
            protobuf: shared.wire_proto.load(Ordering::Relaxed),
        },
        secondary_quorum_reads_ok: shared.secondary_ok.load(Ordering::Relaxed),
        watch_confirmed_unknown_writes: outcome.watch_confirmed_unknown_writes,
        incomplete_watches: outcome.incomplete_watches,
        unverifiable_op_ids: outcome.unverifiable_op_ids,
        porcupine: outcome.porcupine,
        watch_validation: outcome.watch_validation,
        cleanup,
        operations,
        checked_operations: outcome.checked_operations,
        watches,
    })
}

/// Unscoped quorum List of the namespace: fails closed if ANY object already
/// uses this run's name prefix or nonce label. Returns the epoch revision.
async fn collision_check(ctx: &RunCtx) -> Result<u64, String> {
    let rctx = RequestContext::default();
    let mut last = String::new();
    for _attempt in 0..3 {
        match ctx
            .admin
            .list(&rctx, &ctx.collection, &ListOptions::default())
            .await
        {
            Ok(list) => {
                let Ok(list_rv) = list.metadata.resource_version.parse::<u64>() else {
                    return Err(format!(
                        "collision check: unparsable list resourceVersion {:?}",
                        list.metadata.resource_version
                    ));
                };
                for raw in list.items {
                    let cm: ConfigMap = decode_kube_message(&raw.body)
                        .map_err(|e| format!("collision check: undecodable ConfigMap: {e}"))?;
                    let labelled = cm
                        .metadata
                        .labels
                        .as_ref()
                        .is_some_and(|l| l.get(RUN_LABEL_KEY) == Some(&ctx.nonce));
                    if cm.metadata.name.starts_with(&ctx.run_prefix) || labelled {
                        return Err(format!(
                            "collision: pre-existing ConfigMap {:?} (uid {}) matches run prefix {:?} / label {}; refusing to run",
                            cm.metadata.name, cm.metadata.uid, ctx.run_prefix, ctx.label_selector
                        ));
                    }
                }
                return Ok(list_rv);
            }
            Err(e) => {
                classify_read_error(&e, "collision check")?;
                last = e.to_string();
            }
        }
    }
    Err(format!("collision check list failed after retries: {last}"))
}

/// Deletes only run-created objects, each guarded by `preconditions.uid`
/// (transient failures are retried; a UID mismatch is never "fixed" by
/// deleting whatever now holds the name).
async fn cleanup_scoped(ctx: &RunCtx) -> CleanupReport {
    const ATTEMPTS: usize = 5;
    let mut rep = CleanupReport {
        attempted: true,
        ..CleanupReport::default()
    };
    let rctx = RequestContext::default();
    let created = ctx
        .shared
        .created_uids
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    let written = ctx
        .shared
        .written
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();

    let mut listed = None;
    let mut last = String::new();
    for _ in 0..ATTEMPTS {
        match ctx.scoped_list(&ctx.admin, ListRvMode::Quorum).await {
            Ok(Ok(l)) => {
                listed = Some(l);
                break;
            }
            Ok(Err(e)) => last = format!("cleanup list malformed: {e}"),
            Err(e) => last = format!("cleanup list failed: {e}"),
        }
    }
    let Some(listed) = listed else {
        rep.errors.push(last);
        return rep;
    };

    for (name, entry) in &listed.items {
        let uid = listed.uids.get(name).cloned().unwrap_or_default();
        let ours = !uid.is_empty()
            && name.starts_with(&ctx.run_prefix)
            && (created.contains(&uid) || written.contains(&(name.clone(), entry.value.clone())));
        if !ours {
            rep.skipped_foreign.push(name.clone());
            continue;
        }
        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            ctx.namespace.clone(),
            name.clone(),
        );
        let opts = DeleteOptions {
            preconditions: Some(Box::new(Preconditions {
                uid: Some(uid.clone()),
                ..Preconditions::default()
            })),
            ..DeleteOptions::default()
        };
        let mut outcome = Err(String::new());
        for _ in 0..ATTEMPTS {
            outcome = match ctx.admin.delete(&rctx, &target, &opts).await {
                Ok(_) => Ok(true),
                Err(e) if e.is_not_found() => Ok(false),
                Err(e) if e.is_retryable() => Err(format!("delete {name:?} (uid {uid}): {e}")),
                Err(e) => {
                    outcome = Err(format!("delete {name:?} (uid {uid}): {e}"));
                    break;
                }
            };
            if outcome.is_ok() {
                break;
            }
        }
        match outcome {
            Ok(true) => rep.deleted += 1,
            Ok(false) => {}
            Err(e) => rep.errors.push(e),
        }
    }

    let mut residual = None;
    for _ in 0..ATTEMPTS {
        match ctx.scoped_list(&ctx.admin, ListRvMode::Quorum).await {
            Ok(Ok(l)) => {
                residual = Some(l.items.len());
                break;
            }
            Ok(Err(e)) => last = format!("post-cleanup list malformed: {e}"),
            Err(e) => last = format!("post-cleanup list failed: {e}"),
        }
    }
    match residual {
        Some(n) => rep.residual = n,
        None => rep.errors.push(last),
    }
    rep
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
    fence_rx: tokio_watch::Receiver<Option<(String, u64)>>,
    drain_timeout: Duration,
}

#[allow(clippy::too_many_lines)]
async fn spawn_watch_task(
    params: WatchTaskParams,
) -> Result<JoinHandle<WatchStreamRecord>, String> {
    let ctx = RequestContext::default();
    let mut stream = match params
        .client
        .watch(&ctx, &params.collection, &params.opts)
        .await
    {
        Ok(s) => s,
        Err(e) => {
            classify_read_error(&e, "watch start")?;
            return Err(format!("failed to start watch {}: {e}", params.label));
        }
    };
    let negotiated = stream.format();
    params.shared.record_format(negotiated);
    let wire_format = match negotiated {
        ContentFormat::Json => "json",
        ContentFormat::Protobuf => "protobuf",
        ContentFormat::Cbor => "cbor",
    }
    .to_owned();

    // For KEP-3157 WatchList, wait for the initial snapshot + `initial-events-end`
    // bookmark BEFORE starting writers, so the initial map must equal the baseline.
    let mut events = Vec::new();
    let mut completed_cleanly = true;
    if params.send_initial_events {
        let init_deadline = tokio::time::Instant::now() + params.drain_timeout;
        loop {
            match tokio::time::timeout_at(init_deadline, stream.next_event()).await {
                Ok(Some(Ok(ev))) => {
                    if let Some(rec) = decode_watch_event(
                        ev,
                        &params.key_prefix,
                        params.shared.now_ns(),
                        &params.shared,
                    ) {
                        let is_end = rec.initial_events_end;
                        events.push(rec);
                        if is_end {
                            break;
                        }
                    }
                }
                Ok(Some(Err(_)) | None) | Err(_) => {
                    completed_cleanly = false;
                    break;
                }
            }
        }
    }

    let mut fence_rx = params.fence_rx;
    let handle = tokio::spawn(async move {
        let mut fence: Option<(String, u64)> = fence_rx.borrow().clone();
        let mut deadline: Option<tokio::time::Instant> = fence
            .as_ref()
            .map(|_| tokio::time::Instant::now() + params.drain_timeout);
        let mut done = false;
        while completed_cleanly && !done {
            let remaining =
                deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
            if remaining == Some(Duration::ZERO) {
                break;
            }
            let wait_dur = remaining.unwrap_or(Duration::from_secs(120));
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
                                if let Some((fk, frv)) = &fence {
                                    let is_fence = rec.key.as_deref() == Some(fk.as_str());
                                    let past = rec.kind == WatchEventKind::Bookmark && rec.rv >= *frv;
                                    done = is_fence || past;
                                }
                                events.push(rec);
                            }
                            if is_err {
                                completed_cleanly = false;
                            }
                        }
                        Ok(Some(Err(_)) | None) => completed_cleanly = false,
                        Err(_) => break,
                    }
                }
                changed = fence_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    fence = fence_rx.borrow().clone();
                    if let Some((fk, frv)) = &fence {
                        done = events.iter().any(|r| {
                            r.key.as_deref() == Some(fk.as_str())
                                || (r.kind == WatchEventKind::Bookmark && r.rv >= *frv)
                        });
                        deadline = Some(tokio::time::Instant::now() + params.drain_timeout);
                    }
                }
            }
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
        } => Some(RecordedWatchEvent {
            kind: WatchEventKind::Bookmark,
            key: None,
            value: None,
            rv: resource_version.parse::<u64>().unwrap_or(0),
            initial_events_end,
            recv_ns,
        }),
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
    let name = cm.metadata.name;
    if !name.starts_with(key_prefix) {
        return None;
    }
    let rv = cm.metadata.resource_version.parse::<u64>().unwrap_or(0);
    let value = cm
        .data
        .as_ref()
        .and_then(|d| d.get(DATA_FIELD))
        .cloned()
        .unwrap_or_default();
    Some(RecordedWatchEvent {
        kind,
        key: Some(name),
        value: Some(value),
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
                let value = format!("w{}-s{seq}-c", p.worker_id);
                p.shared.record_written(&key, &value);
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
                    p.shared.record_rv(Some(&key), *rv);
                }
                p.shared
                    .push_op(p.worker_id, KvInput::Create { key, value }, call, out, ret);
            }
            22..=45 => {
                let expected_rv = pick_expected_rv(&p.shared, &key, &mut rng);
                let value = format!("w{}-s{seq}-u", p.worker_id);
                p.shared.record_written(&key, &value);
                let call = p.shared.now_ns();
                let out = update_configmap(
                    &p.client,
                    &p.namespace,
                    &key,
                    expected_rv,
                    &value,
                    &p.run_label,
                    &p.shared,
                )
                .await?;
                let ret = p.shared.now_ns();
                if let KvOutput::Updated { rv } = &out {
                    p.shared.record_rv(Some(&key), *rv);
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
                let precondition_rv = if rng.gen_bool() {
                    Some(pick_expected_rv(&p.shared, &key, &mut rng))
                } else {
                    None
                };
                let call = p.shared.now_ns();
                let out =
                    delete_configmap(&p.client, &p.namespace, &key, precondition_rv, &p.shared)
                        .await?;
                let ret = p.shared.now_ns();
                p.shared.push_op(
                    p.worker_id,
                    KvInput::Delete {
                        key,
                        precondition_rv,
                    },
                    call,
                    out,
                    ret,
                );
            }
            59..=78 => {
                let mode = if rng.chance(3, 4) {
                    GetRvMode::Quorum
                } else {
                    GetRvMode::Any
                };
                let (read_client, via_secondary) = match (&p.secondary, mode) {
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
                            Ok(cm) => match cm.metadata.resource_version.parse::<u64>() {
                                Ok(rv) if rv > 0 => {
                                    let value = cm
                                        .data
                                        .as_ref()
                                        .and_then(|d| d.get(DATA_FIELD))
                                        .cloned()
                                        .unwrap_or_default();
                                    p.shared.record_rv(Some(&key), rv);
                                    KvOutput::Found { value, rv }
                                }
                                _ => KvOutput::Malformed {
                                    detail: format!(
                                        "GET returned resourceVersion {:?}",
                                        cm.metadata.resource_version
                                    ),
                                },
                            },
                            Err(e) => KvOutput::Malformed {
                                detail: format!("GET 200 body undecodable: {e}"),
                            },
                        }
                    }
                    Err(e) if e.is_not_found() => KvOutput::NotFound,
                    Err(e) => classify_read_error(&e, "get")?,
                };
                let ret = p.shared.now_ns();
                if via_secondary && matches!(out, KvOutput::Found { .. } | KvOutput::NotFound) {
                    p.shared.secondary_ok.fetch_add(1, Ordering::Relaxed);
                }
                p.shared
                    .push_op(p.worker_id, KvInput::Get { key, mode }, call, out, ret);
            }
            _ => {
                let mode = match rng.gen_range(0..4) {
                    0 => ListRvMode::Quorum,
                    1 => ListRvMode::Any,
                    2 => pick_known_rv(&p.shared, &mut rng)
                        .map_or(ListRvMode::Quorum, ListRvMode::NotOlderThan),
                    _ => pick_known_rv(&p.shared, &mut rng)
                        .map_or(ListRvMode::Quorum, ListRvMode::Exact),
                };
                let (read_client, via_secondary) = match (&p.secondary, mode) {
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
                    Ok(Ok(l)) => {
                        p.shared.record_rv(None, l.list_rv);
                        for (k, entry) in &l.items {
                            p.shared.record_rv(Some(k), entry.rv);
                        }
                        KvOutput::ListOk {
                            list_rv: l.list_rv,
                            items: l.items,
                        }
                    }
                    Ok(Err(detail)) => KvOutput::Malformed { detail },
                    Err(e) => classify_read_error(&e, "list")?,
                };
                let ret = p.shared.now_ns();
                if via_secondary && matches!(out, KvOutput::ListOk { .. }) {
                    p.shared.secondary_ok.fetch_add(1, Ordering::Relaxed);
                }
                p.shared
                    .push_op(p.worker_id, KvInput::List { mode }, call, out, ret);
            }
        }
    }
    Ok(())
}

/// Definite rejections that indicate a misconfigured run (credentials,
/// permissions, malformed requests) rather than a server consistency outcome.
fn is_hard_rejection(e: &ClientError) -> bool {
    e.is_unauthorized()
        || e.is_forbidden()
        || e.is_bad_request()
        || e.is_invalid()
        || e.is_method_not_allowed()
        || matches!(e.status_code(), Some(406 | 413 | 415))
        || matches!(
            e.kind(),
            ClientErrorKind::Codec | ClientErrorKind::InvalidArgument
        )
}

fn is_too_large_error(e: &ClientError) -> bool {
    e.status_code() == Some(504)
        || e.message().contains("too large")
        || e.message().contains("Too large")
        || e.message().contains("future")
}

/// Classifies a failed read: `Err` = hard run error.
fn classify_read_error(e: &ClientError, what: &str) -> Result<KvOutput, String> {
    if e.is_gone() {
        return Ok(KvOutput::Expired);
    }
    if is_too_large_error(e) {
        return Ok(KvOutput::TooLarge);
    }
    if is_hard_rejection(e) {
        return Err(format!(
            "{what}: definite rejection (HTTP {:?}, {:?}): {e}",
            e.status_code(),
            e.kind()
        ));
    }
    if e.is_too_many_requests() {
        return Ok(KvOutput::Rejected {
            detail: e.to_string(),
        });
    }
    Ok(KvOutput::ReadError {
        detail: e.to_string(),
    })
}

/// Classifies a failed write: definite rejections are hard errors or
/// `Rejected`; everything after send that is not definite is `Unknown`.
fn classify_write_error(e: &ClientError, what: &str) -> Result<KvOutput, String> {
    if is_hard_rejection(e) {
        return Err(format!(
            "{what}: definite rejection (HTTP {:?}, {:?}): {e}",
            e.status_code(),
            e.kind()
        ));
    }
    if e.is_too_many_requests() {
        return Ok(KvOutput::Rejected {
            detail: e.to_string(),
        });
    }
    Ok(KvOutput::Unknown {
        detail: e.to_string(),
    })
}

fn pick_known_rv(shared: &SharedState, rng: &mut DstRng) -> Option<u64> {
    let g = shared.known_rvs.lock().ok()?;
    rng.choose(&g).copied()
}

fn pick_expected_rv(shared: &SharedState, key: &str, rng: &mut DstRng) -> u64 {
    if let Ok(m) = shared.last_key_rv.lock() {
        if let Some(&rv) = m.get(key) {
            // Occasionally inject a slightly stale RV to exercise 409 Conflict paths.
            if rng.chance(1, 5) && rv > 1 {
                return rv - 1;
            }
            return rv;
        }
    }
    pick_known_rv(shared, rng).unwrap_or(1)
}

fn build_configmap(
    namespace: &str,
    name: &str,
    value: &str,
    run_label: &str,
    rv: Option<u64>,
) -> ConfigMap {
    let mut labels = BTreeMap::new();
    labels.insert(RUN_LABEL_KEY.to_owned(), run_label.to_owned());
    let mut data = BTreeMap::new();
    data.insert(DATA_FIELD.to_owned(), value.to_owned());
    ConfigMap {
        type_meta: TypeMeta::new("v1", "ConfigMap"),
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: namespace.to_owned(),
            resource_version: rv.map_or_else(String::new, |r| r.to_string()),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        data: Some(data),
        ..ConfigMap::default()
    }
}

/// Parses a `2xx` write response body: `(rv, uid)` or a `Malformed` detail.
fn parse_written(raw: &rk_client_api::RawObject, what: &str) -> Result<(u64, String), String> {
    let cm = decode_kube_message::<ConfigMap>(&raw.body)
        .map_err(|e| format!("{what} 2xx body undecodable: {e}"))?;
    match cm.metadata.resource_version.parse::<u64>() {
        Ok(rv) if rv > 0 => Ok((rv, cm.metadata.uid)),
        _ => Err(format!(
            "{what} 2xx resourceVersion {:?}",
            cm.metadata.resource_version
        )),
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
    let cm = build_configmap(namespace, key, value, run_label, None);
    let body = encode_kube_message(&cm, client.wire_preference().preferred_content_format())
        .map_err(|e| format!("encode create {key:?}: {e}"))?;
    let ctx = RequestContext::default();
    match client
        .create(&ctx, collection, body, &CreateOptions::default())
        .await
    {
        Ok(raw) => {
            shared.record_format(raw.body.format);
            Ok(match parse_written(&raw, "create") {
                Ok((rv, uid)) => {
                    shared.record_uid(&uid);
                    KvOutput::Created { rv }
                }
                Err(detail) => KvOutput::Malformed { detail },
            })
        }
        Err(e) if e.is_already_exists() => Ok(KvOutput::AlreadyExists),
        Err(e) => classify_write_error(&e, "create"),
    }
}

async fn update_configmap(
    client: &RemoteClient,
    namespace: &str,
    key: &str,
    expected_rv: u64,
    value: &str,
    run_label: &str,
    shared: &SharedState,
) -> Result<KvOutput, String> {
    let cm = build_configmap(namespace, key, value, run_label, Some(expected_rv));
    let body = encode_kube_message(&cm, client.wire_preference().preferred_content_format())
        .map_err(|e| format!("encode update {key:?}: {e}"))?;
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
            Ok(match parse_written(&raw, "update") {
                Ok((rv, _)) => KvOutput::Updated { rv },
                Err(detail) => KvOutput::Malformed { detail },
            })
        }
        Err(e) if e.is_conflict() => Ok(KvOutput::Conflict),
        Err(e) if e.is_not_found() => Ok(KvOutput::NotFound),
        Err(e) => classify_write_error(&e, "update"),
    }
}

async fn delete_configmap(
    client: &RemoteClient,
    namespace: &str,
    key: &str,
    precondition_rv: Option<u64>,
    shared: &SharedState,
) -> Result<KvOutput, String> {
    let target = ObjectRef::namespaced(
        GroupVersionResource::core_v1("configmaps"),
        namespace.to_owned(),
        key.to_owned(),
    );
    let opts = DeleteOptions {
        preconditions: precondition_rv.map(|rv| {
            Box::new(Preconditions {
                resource_version: Some(rv.to_string()),
                ..Preconditions::default()
            })
        }),
        ..DeleteOptions::default()
    };
    let ctx = RequestContext::default();
    match client.delete(&ctx, &target, &opts).await {
        Ok(DeleteResult::Object(raw)) => {
            shared.record_format(raw.body.format);
            Ok(match decode_kube_message::<ConfigMap>(&raw.body) {
                Ok(cm) => KvOutput::Deleted {
                    prev_rv: cm.metadata.resource_version.parse::<u64>().ok(),
                    prev_value: cm.data.as_ref().and_then(|d| d.get(DATA_FIELD)).cloned(),
                },
                Err(e) => KvOutput::Malformed {
                    detail: format!("delete 2xx body undecodable: {e}"),
                },
            })
        }
        Ok(DeleteResult::Status(_)) => Ok(KvOutput::Deleted {
            prev_rv: None,
            prev_value: None,
        }),
        Err(e) if e.is_not_found() => Ok(KvOutput::NotFound),
        Err(e) if e.is_conflict() => Ok(KvOutput::Conflict),
        Err(e) => classify_write_error(&e, "delete"),
    }
}

/// Scoped List: `Ok(Err(detail))` is a malformed `200` (duplicate names,
/// unparsable revisions, undecodable items) that no correct server returns.
async fn list_scoped(
    client: &RemoteClient,
    collection: &CollectionRef,
    key_prefix: &str,
    label_selector: &str,
    mode: ListRvMode,
    shared: &SharedState,
) -> Result<Result<ScopedList, String>, ClientError> {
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
    let list = client.list(&ctx, collection, &opts).await?;
    Ok(parse_scoped_list(
        &list.metadata.resource_version,
        list.items.iter().map(|raw| {
            shared.record_format(raw.body.format);
            decode_kube_message::<ConfigMap>(&raw.body).map_err(|e| e.to_string())
        }),
        key_prefix,
    ))
}

fn parse_scoped_list(
    list_rv: &str,
    items: impl Iterator<Item = Result<ConfigMap, String>>,
    key_prefix: &str,
) -> Result<ScopedList, String> {
    let list_rv = match list_rv.parse::<u64>() {
        Ok(rv) if rv > 0 => rv,
        _ => return Err(format!("list resourceVersion {list_rv:?}")),
    };
    let mut out = ScopedList {
        list_rv,
        items: BTreeMap::new(),
        uids: BTreeMap::new(),
    };
    for cm in items {
        let cm = cm.map_err(|e| format!("undecodable list item: {e}"))?;
        if !cm.metadata.name.starts_with(key_prefix) {
            continue;
        }
        let rv = match cm.metadata.resource_version.parse::<u64>() {
            Ok(rv) if rv > 0 => rv,
            _ => {
                return Err(format!(
                    "list item {:?} resourceVersion {:?}",
                    cm.metadata.name, cm.metadata.resource_version
                ));
            }
        };
        let value = cm
            .data
            .as_ref()
            .and_then(|d| d.get(DATA_FIELD))
            .cloned()
            .unwrap_or_default();
        let name = cm.metadata.name;
        if out.items.contains_key(&name) {
            return Err(format!("duplicate list item {name:?}"));
        }
        out.uids.insert(name.clone(), cm.metadata.uid);
        out.items.insert(name, LiveEntry { value, rv });
    }
    Ok(out)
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
            KvOutput::Rejected { .. } => c.rejected += 1,
            KvOutput::ReadError { .. } => c.read_errors += 1,
            _ => {}
        }
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cm(name: &str, value: &str, rv: &str) -> ConfigMap {
        let mut c = build_configmap("default", name, value, "n", None);
        c.metadata.resource_version = rv.to_owned();
        c.metadata.uid = format!("uid-{name}");
        c
    }

    /// Astra R1 P2-3: duplicate List items with the same name are malformed
    /// (never silently overwritten in the map).
    #[test]
    fn duplicate_list_items_are_malformed() {
        let items = vec![Ok(cm("p-a", "1", "5")), Ok(cm("p-a", "2", "6"))];
        let err = parse_scoped_list("7", items.into_iter(), "p-")
            .err()
            .unwrap_or_default();
        assert!(err.contains("duplicate list item"), "{err}");

        let ok = parse_scoped_list(
            "7",
            vec![Ok(cm("p-a", "1", "5")), Ok(cm("other", "x", "6"))].into_iter(),
            "p-",
        );
        assert!(ok.is_ok_and(|l| l.items.len() == 1 && l.uids.len() == 1));
        assert!(parse_scoped_list("", Vec::new().into_iter(), "p-").is_err());
    }

    #[test]
    fn run_nonces_are_unique_and_dns_safe() {
        let a = fresh_run_nonce();
        let b = fresh_run_nonce();
        assert_ne!(a, b);
        assert_eq!(a.len(), 12);
        assert!(
            a.bytes()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );
    }

    #[test]
    fn definite_rejections_are_hard_errors_not_unknown_writes() {
        use rk_api_meta::Status;
        for code in [400, 401, 403, 422, 405, 415] {
            let e = ClientError::from_status(Status {
                code,
                reason: String::new(),
                message: format!("status {code}"),
                ..Status::default()
            });
            assert!(classify_write_error(&e, "w").is_err(), "{code}");
            assert!(classify_read_error(&e, "r").is_err(), "{code}");
        }
        let throttled = ClientError::from_status(Status {
            code: 429,
            reason: "TooManyRequests".to_owned(),
            ..Status::default()
        });
        assert!(matches!(
            classify_write_error(&throttled, "w"),
            Ok(KvOutput::Rejected { .. })
        ));
        let unavailable = ClientError::from_status(Status {
            code: 503,
            reason: "ServiceUnavailable".to_owned(),
            ..Status::default()
        });
        assert!(matches!(
            classify_write_error(&unavailable, "w"),
            Ok(KvOutput::Unknown { .. })
        ));
        assert!(matches!(
            classify_write_error(&ClientError::timeout("deadline"), "w"),
            Ok(KvOutput::Unknown { .. })
        ));
        assert!(classify_write_error(&ClientError::codec("bad"), "w").is_err());
    }
}
