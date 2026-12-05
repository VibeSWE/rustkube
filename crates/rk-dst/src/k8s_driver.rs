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
//! * Concurrent `Create`, `Get` (quorum + `resourceVersion=0`), `List` (quorum,
//!   `resourceVersion=0`, `NotOlderThan`, and `Exact`), `Update` (optimistic
//!   concurrency CAS on `resourceVersion`), and `Delete` (with and without
//!   `preconditions.resourceVersion`).
//! * Concurrent `Watch` streams (standard watch with `allowWatchBookmarks=true`
//!   and KEP-3157 WatchList with `sendInitialEvents=true`) in JSON and Protobuf.
//! * Deterministic drain via a tracked sentinel `Create` so watch streams drain
//!   up to the final revision without arbitrary sleeps.
//! * Full verification via [`crate::porcupine::check_operations`] with
//!   [`crate::kv_model::KvModel`] and [`crate::watch_validator::WatchValidator`].

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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
    /// Unique object name prefix isolating this run from unrelated ConfigMaps
    /// (such as `kube-root-ca.crt` on external `kube-apiserver` clusters).
    pub key_prefix: String,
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
    /// Whether to delete created ConfigMaps after verification completes.
    pub cleanup: bool,
    /// Maximum duration to wait for watches to drain up to the final sentinel RV.
    pub watch_drain_timeout: Duration,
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
}

/// Complete output of [`run_http_linearizability`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LinearizabilityRunReport {
    /// Initial baseline revision observed prior to concurrent traffic.
    pub initial_rv: u64,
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
}

impl LinearizabilityRunReport {
    /// Returns `true` iff BOTH Porcupine linearizability AND `WatchValidator` passed.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.porcupine.is_linearizable() && self.watch_validation.is_ok()
    }
}

struct SharedState {
    epoch: Instant,
    next_op_id: AtomicUsize,
    ops: Mutex<Vec<Operation<KvInput, KvOutput>>>,
    known_rvs: Mutex<Vec<u64>>,
    last_key_rv: Mutex<BTreeMap<String, u64>>,
    wire_json: AtomicUsize,
    wire_proto: AtomicUsize,
}

impl SharedState {
    fn now_ns(&self) -> u64 {
        let nanos = self.epoch.elapsed().as_nanos();
        u64::try_from(nanos).unwrap_or(u64::MAX)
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

    fn record_rv(&self, key: Option<&str>, rv: u64) {
        if rv == 0 {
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

/// Runs a full concurrent HTTP/Protobuf CRUD + CAS + List + Watch workload
/// against the configured Kubernetes API server and validates linearizability
/// (Porcupine `KvModel`) and watch invariants (`WatchValidator`).
#[allow(clippy::too_many_lines)]
pub async fn run_http_linearizability(
    config: &DriverConfig,
) -> Result<LinearizabilityRunReport, String> {
    let run_label = format!("r{:x}", config.seed);
    let label_selector = format!("{RUN_LABEL_KEY}={run_label}");
    let collection = CollectionRef::namespaced(
        GroupVersionResource::core_v1("configmaps"),
        config.namespace.clone(),
    );

    let admin_client = config
        .target
        .build_client(config.wire_mode.preference_for(0))
        .map_err(|e| format!("failed to build primary client: {e}"))?;

    let mut worker_clients = Vec::with_capacity(config.workers.max(1));
    for w in 0..config.workers.max(1) {
        let c = config
            .target
            .build_client(config.wire_mode.preference_for(w))
            .map_err(|e| format!("failed to build worker {w} client: {e}"))?;
        worker_clients.push(c);
    }

    let mut secondary_clients = Vec::with_capacity(config.secondary_read_targets.len());
    for (i, t) in config.secondary_read_targets.iter().enumerate() {
        let c = t
            .build_client(config.wire_mode.preference_for(i + 1))
            .map_err(|e| format!("failed to build secondary read client {i}: {e}"))?;
        secondary_clients.push(c);
    }

    let shared = Arc::new(SharedState {
        epoch: Instant::now(),
        next_op_id: AtomicUsize::new(0),
        ops: Mutex::new(Vec::new()),
        known_rvs: Mutex::new(Vec::new()),
        last_key_rv: Mutex::new(BTreeMap::new()),
        wire_json: AtomicUsize::new(0),
        wire_proto: AtomicUsize::new(0),
    });

    // 1. Seed one initial key BEFORE taking the baseline snapshot so KEP-3157
    //    WatchList streams always receive at least one real initial ADDED event
    //    followed by the `k8s.io/initial-events-end` BOOKMARK.
    let seed_key = format!("{}seed", config.key_prefix);
    let seed_val = format!("seed-{run_label}");
    let _ = create_configmap(
        &admin_client,
        &collection,
        &config.namespace,
        &seed_key,
        &seed_val,
        &run_label,
        &shared,
    )
    .await;

    // 2. Initial baseline quorum List.
    let (initial_rv, initial_live) = list_scoped(
        &admin_client,
        &collection,
        &config.key_prefix,
        &label_selector,
        ListRvMode::Quorum,
        &shared,
    )
    .await
    .map_err(|e| format!("initial baseline list failed: {e}"))?;
    shared.record_rv(None, initial_rv);
    for (k, entry) in &initial_live {
        shared.record_rv(Some(k), entry.rv);
    }

    // 3. Start concurrent Watch streams (standard watch + KEP-3157 WatchList).
    let (drain_tx, drain_rx) = tokio_watch::channel::<Option<u64>>(None);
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
                .with_label_selector(label_selector.clone())
                .with_timeout_seconds(60)
        } else {
            WatchOptions::from_resource_version(initial_rv.to_string())
                .with_label_selector(label_selector.clone())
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
            start_rv: if use_watchlist { 0 } else { initial_rv },
            send_initial_events: use_watchlist,
            key_prefix: config.key_prefix.clone(),
            initial_state: if use_watchlist {
                None
            } else {
                Some(initial_live.clone())
            },
            shared: Arc::clone(&shared),
            drain_rx: drain_rx.clone(),
            drain_timeout: config.watch_drain_timeout,
        })
        .await?;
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
        let key_prefix = config.key_prefix.clone();
        let label_selector = label_selector.clone();
        let run_label = run_label.clone();
        let key_count = config.key_count.max(1);
        let ops_per_worker = config.ops_per_worker;
        let seed = config
            .seed
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(u64::try_from(worker_id).unwrap_or(0) + 1);
        let shared = Arc::clone(&shared);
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
            .await;
        }));
    }

    for h in worker_handles {
        h.await
            .map_err(|e| format!("worker task panicked or cancelled: {e}"))?;
    }

    // 5. Write a tracked drain sentinel so every active watch stream deterministically
    //    advances to `drain_rv`, then perform a final quorum List.
    let sentinel_key = format!("{}drain", config.key_prefix);
    let sentinel_val = format!("drain-{run_label}");
    let sentinel_call = shared.now_ns();
    let sentinel_out = create_configmap(
        &admin_client,
        &collection,
        &config.namespace,
        &sentinel_key,
        &sentinel_val,
        &run_label,
        &shared,
    )
    .await;
    let sentinel_ret = shared.now_ns();
    let sentinel_rv = match &sentinel_out {
        KvOutput::Created { rv } => *rv,
        _ => 0,
    };
    shared.push_op(
        config.workers,
        KvInput::Create {
            key: sentinel_key.clone(),
            value: sentinel_val,
        },
        sentinel_call,
        sentinel_out,
        sentinel_ret,
    );

    let final_call = shared.now_ns();
    let (final_rv, final_live) = list_scoped(
        &admin_client,
        &collection,
        &config.key_prefix,
        &label_selector,
        ListRvMode::Quorum,
        &shared,
    )
    .await
    .map_err(|e| format!("final quorum list failed: {e}"))?;
    let final_ret = shared.now_ns();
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

    let drain_target = final_rv.max(sentinel_rv);
    let _sent = drain_tx.send(Some(drain_target));

    let mut watches = Vec::with_capacity(watch_handles.len());
    for h in watch_handles {
        let rec = h
            .await
            .map_err(|e| format!("watch task panicked or cancelled: {e}"))?;
        watches.push(rec);
    }

    // 6. Optional cleanup of test ConfigMaps (not recorded in the verified history).
    if config.cleanup {
        let ctx = RequestContext::default();
        for key in final_live.keys() {
            let target = ObjectRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                config.namespace.clone(),
                key.clone(),
            );
            drop(
                admin_client
                    .delete(&ctx, &target, &DeleteOptions::default())
                    .await,
            );
        }
    }

    // 7. Run WatchValidator and Porcupine linearizability checker.
    let operations = shared
        .ops
        .lock()
        .map_err(|_poisoned| "operations mutex poisoned".to_owned())?
        .clone();

    let op_counts = summarize_ops(&operations);
    let wire_formats = WireFormatCounts {
        json: shared.wire_json.load(Ordering::Relaxed),
        protobuf: shared.wire_proto.load(Ordering::Relaxed),
    };

    let watch_validator = WatchValidator::new(config.watch_validator_config.clone());
    let watch_validation =
        watch_validator.validate(&watches, &operations, &initial_live, final_rv, &final_live);

    let model =
        KvModel::with_initial(initial_rv, initial_live).with_history_hints(&operations, &watches);
    let porcupine = check_operations(&model, &operations, &config.check_config);

    Ok(LinearizabilityRunReport {
        initial_rv,
        final_rv,
        op_counts,
        wire_formats,
        porcupine,
        watch_validation,
        operations,
        watches,
    })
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
    let mut max_rv = params.start_rv;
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
                        if rec.kind != WatchEventKind::Error {
                            max_rv = max_rv.max(rec.rv);
                        }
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

    let mut drain_rx = params.drain_rx;
    let handle = tokio::spawn(async move {
        let mut drain_target: Option<u64> = *drain_rx.borrow();
        let mut drain_deadline: Option<tokio::time::Instant> =
            drain_target.map(|_| tokio::time::Instant::now() + params.drain_timeout);

        while completed_cleanly {
            if let Some(target) = drain_target {
                if max_rv >= target {
                    break;
                }
            }
            let remaining =
                drain_deadline.map(|dl| dl.saturating_duration_since(tokio::time::Instant::now()));
            if remaining == Some(Duration::ZERO) {
                break;
            }
            let wait_dur = remaining.unwrap_or(Duration::from_secs(30));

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
                            // Drain timeout reached.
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
                        break;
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
async fn run_worker(p: WorkerParams) {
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
                .await;
                let ret = p.shared.now_ns();
                if let KvOutput::Created { rv } = &out {
                    p.shared.record_rv(Some(&key), *rv);
                }
                p.shared
                    .push_op(p.worker_id, KvInput::Create { key, value }, call, out, ret);
            }
            22..=45 => {
                // Optimistic CAS Update on resourceVersion
                let expected_rv = pick_expected_rv(&p.shared, &key, &mut rng);
                let value = format!("w{}-s{seq}-u", p.worker_id);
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
                .await;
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
                // Delete (half with preconditions.resourceVersion, half unconditional)
                let precondition_rv = if rng.gen_bool() {
                    Some(pick_expected_rv(&p.shared, &key, &mut rng))
                } else {
                    None
                };
                let call = p.shared.now_ns();
                let out =
                    delete_configmap(&p.client, &p.namespace, &key, precondition_rv, &p.shared)
                        .await;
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
                // Get (mostly Quorum, some rv=0)
                let mode = if rng.chance(3, 4) {
                    GetRvMode::Quorum
                } else {
                    GetRvMode::Any
                };
                let read_client = match (&p.secondary, mode) {
                    (Some(sec), GetRvMode::Quorum) if rng.gen_bool() => sec,
                    _ => &p.client,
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
                                let value = cm
                                    .data
                                    .as_ref()
                                    .and_then(|d| d.get(DATA_FIELD))
                                    .cloned()
                                    .unwrap_or_default();
                                p.shared.record_rv(Some(&key), rv);
                                KvOutput::Found { value, rv }
                            }
                            Err(e) => KvOutput::ReadError {
                                detail: format!("decode error: {e}"),
                            },
                        }
                    }
                    Err(e) if e.is_not_found() => KvOutput::NotFound,
                    Err(e) if e.is_gone() => KvOutput::Expired,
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
                let read_client = match (&p.secondary, mode) {
                    (Some(sec), ListRvMode::Quorum) if rng.gen_bool() => sec,
                    _ => &p.client,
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
                    Ok((list_rv, items)) => {
                        p.shared.record_rv(None, list_rv);
                        for (k, entry) in &items {
                            p.shared.record_rv(Some(k), entry.rv);
                        }
                        KvOutput::ListOk { list_rv, items }
                    }
                    Err(e) if e.is_gone() => KvOutput::Expired,
                    Err(e) if is_too_large_error(&e) => KvOutput::TooLarge,
                    Err(e) => KvOutput::ReadError {
                        detail: e.to_string(),
                    },
                };
                let ret = p.shared.now_ns();
                p.shared
                    .push_op(p.worker_id, KvInput::List { mode }, call, out, ret);
            }
        }
    }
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

async fn create_configmap(
    client: &RemoteClient,
    collection: &CollectionRef,
    namespace: &str,
    key: &str,
    value: &str,
    run_label: &str,
    shared: &SharedState,
) -> KvOutput {
    let cm = build_configmap(namespace, key, value, run_label, None);
    let body = match encode_kube_message(&cm, client.wire_preference().preferred_content_format()) {
        Ok(b) => b,
        Err(e) => {
            return KvOutput::Unknown {
                detail: format!("encode create: {e}"),
            };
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
                    KvOutput::Created { rv }
                }
                Err(e) => KvOutput::Unknown {
                    detail: format!("decode create: {e}"),
                },
            }
        }
        Err(e) if e.is_already_exists() => KvOutput::AlreadyExists,
        Err(e) => KvOutput::Unknown {
            detail: e.to_string(),
        },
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
) -> KvOutput {
    let cm = build_configmap(namespace, key, value, run_label, Some(expected_rv));
    let body = match encode_kube_message(&cm, client.wire_preference().preferred_content_format()) {
        Ok(b) => b,
        Err(e) => {
            return KvOutput::Unknown {
                detail: format!("encode update: {e}"),
            };
        }
    };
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
                    KvOutput::Updated { rv }
                }
                Err(e) => KvOutput::Unknown {
                    detail: format!("decode update: {e}"),
                },
            }
        }
        Err(e) if e.is_conflict() => KvOutput::Conflict,
        Err(e) if e.is_not_found() => KvOutput::NotFound,
        Err(e) => KvOutput::Unknown {
            detail: e.to_string(),
        },
    }
}

async fn delete_configmap(
    client: &RemoteClient,
    namespace: &str,
    key: &str,
    precondition_rv: Option<u64>,
    shared: &SharedState,
) -> KvOutput {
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
            match decode_kube_message::<ConfigMap>(&raw.body) {
                Ok(cm) => {
                    let prev_rv = cm.metadata.resource_version.parse::<u64>().ok();
                    let prev_value = cm.data.as_ref().and_then(|d| d.get(DATA_FIELD)).cloned();
                    KvOutput::Deleted {
                        prev_rv,
                        prev_value,
                    }
                }
                Err(_) => KvOutput::Deleted {
                    prev_rv: None,
                    prev_value: None,
                },
            }
        }
        Ok(DeleteResult::Status(_)) => KvOutput::Deleted {
            prev_rv: None,
            prev_value: None,
        },
        Err(e) if e.is_not_found() => KvOutput::NotFound,
        Err(e) if e.is_conflict() => KvOutput::Conflict,
        Err(e) => KvOutput::Unknown {
            detail: e.to_string(),
        },
    }
}

async fn list_scoped(
    client: &RemoteClient,
    collection: &CollectionRef,
    key_prefix: &str,
    label_selector: &str,
    mode: ListRvMode,
    shared: &SharedState,
) -> Result<(u64, BTreeMap<String, LiveEntry>), ClientError> {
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
    let list_rv = list.metadata.resource_version.parse::<u64>().unwrap_or(0);
    let mut items = BTreeMap::new();
    for raw in list.items {
        shared.record_format(raw.body.format);
        let cm: ConfigMap = decode_kube_message(&raw.body)?;
        if !cm.metadata.name.starts_with(key_prefix) {
            continue;
        }
        let rv = cm.metadata.resource_version.parse::<u64>().unwrap_or(0);
        let value = cm
            .data
            .as_ref()
            .and_then(|d| d.get(DATA_FIELD))
            .cloned()
            .unwrap_or_default();
        items.insert(cm.metadata.name, LiveEntry { value, rv });
    }
    Ok((list_rv, items))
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
