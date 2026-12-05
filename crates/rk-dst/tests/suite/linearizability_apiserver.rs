//! End-to-end linearizability (`Porcupine` + `KvModel`) and `WatchValidator`
//! integration tests driving live `rk-apiserver` over HTTP (`application/json`
//! and `application/vnd.kubernetes.protobuf`):
//!
//! * Live `rk-apiserver` over `MvccCacher` (JSON + Protobuf, concurrent CRUD,
//!   CAS, quorum / `rv=0` / `NotOlderThan` / `Exact` List, Watch + WatchList).
//! * Live `rk-apiserver` with `rk-dst` deterministic `FaultPlan` injection
//!   (`TransientRead`, `WriteNotCommitted`, `CommittedThenError`, `CompactionJump`)
//!   plus deterministic multi-seed `ActorScheduler` + `SimKvStore` sweep.
//! * Real 3-voter `HaRaftStore` cluster (TCP + rustls TLS 1.3 mTLS) backing
//!   `rk-apiserver` (leader writes + follower `ReadIndex` quorum reads).
//! * Seeded known-bad cacher / store negative controls (stale linearizable read,
//!   lost CAS update, dropped watch event, out-of-order watch RV) deterministically
//!   caught with clear counterexamples.
//! * External `kube-apiserver` control path verification via `--kubeconfig` file,
//!   unrelated-object isolation (`kube-root-ca.crt`), and the `rk-linearizability` CLI.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::print_stderr
)]

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::thread;
use std::time::{Duration, Instant};

use rk_apiserver::auth::{Authorizer, AuthzAttributes, Decision};
use rk_apiserver::{ApiPipeline, ApiServer, ServerHandle};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, LeafKeyUsage, SystemClock};
use rk_client_api::{
    CollectionRef, CreateOptions, DeleteOptions, GetOptions, GroupVersionResource, ObjectRef,
    RequestContext, RkClient, UpdateOptions,
};
use rk_client_remote::{WirePreference, decode_kube_message, encode_kube_message};
use rk_dst::k8s_driver::{
    DriverConfig, DriverError, DriverErrorKind, RunVerdict, TargetConfig, WatchEnd, WireMode,
    run_http_linearizability,
};
use rk_dst::kv_model::{
    DEFAULT_DELETE_RETRY_BUDGET, GetRvMode, KvInput, KvModel, KvOutput, LiveEntry,
};
use rk_dst::porcupine::{CheckConfig, CheckResult, Operation, check_operations};
use rk_dst::watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchStreamRecord, WatchValidator, WatchViolationKind,
};
use rk_dst::{
    DstConfig, DstCtx, DstRng, Fault, FaultPlan, FaultPoint, SimClock, SimKvStore, Sweep, Trace,
    yield_now,
};
use rk_mvcc_cacher::MvccCacher;
use rk_raft_store::ha::tls::{TlsIdentity, TlsTransport, TlsTransportConfig, peer_dns_name};
use rk_raft_store::ha::{HaConfig, HaRaftStore, HaStoreConfig, Role};
use rk_raft_store::{DirCheckpointOptions, DirCheckpointStore};
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, Clock as _, ExpectRev, KvEntry, KvStore, ListPage, Revision,
    StoreError, TxnOutcome, TxnRequest, WatchCursor, WatchEvent, WriteOp,
};
use rk_wal::{Geometry, LinuxDirectStore, LinuxStoreConfig, SyncChoice, SyncMode};

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("tokio runtime")
}

async fn bind_apiserver<S>(store: S) -> ServerHandle
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    bind_apiserver_with_bookmarks(store, Duration::from_millis(120)).await
}

async fn bind_apiserver_with_bookmarks<S>(store: S, bookmark_interval: Duration) -> ServerHandle
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    let pipeline = Arc::new(ApiPipeline::new(store));
    ApiServer::new(pipeline)
        .with_bookmark_interval(bookmark_interval)
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind ApiServer")
}

// ============================================================================
// 1. Live rk-apiserver over HTTP (JSON + Protobuf) backed by MvccCacher
// ============================================================================

#[test]
fn rk_apiserver_http_json_and_protobuf_linearizability_and_watch() {
    rt().block_on(async {
        let server = bind_apiserver(MvccCacher::new()).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.seed = 42;
        cfg.workers = 4;
        cfg.ops_per_worker = 30;
        cfg.key_count = 4;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Mixed;

        let report = run_http_linearizability(&cfg)
            .await
            .expect("driver should succeed");

        assert!(
            report.porcupine.is_linearizable(),
            "expected linearizable history, got {:?}",
            report.porcupine
        );
        let wrep = report
            .watch_validation
            .as_ref()
            .expect("watch validation should pass");
        assert_eq!(wrep.streams_checked, 2);
        assert!(
            wrep.initial_events_end_observed >= 1,
            "expected KEP-3157 WatchList initial-events-end bookmark: {wrep:?}"
        );
        assert!(
            report.wire_formats.json > 0 && report.wire_formats.protobuf > 0,
            "expected both JSON and Protobuf traffic, got {:?}",
            report.wire_formats
        );
        assert!(report.op_counts.create > 0);
        assert!(report.op_counts.update > 0);
        assert!(report.op_counts.delete > 0);
        assert!(report.op_counts.get_quorum > 0);
        assert!(report.op_counts.get_any > 0);
        assert!(report.op_counts.list_quorum > 0);
        assert!(report.op_counts.list_any > 0);
        assert!(report.op_counts.list_not_older_than > 0);
        assert!(report.op_counts.list_exact > 0);

        server.shutdown().await;
    });
}

// ============================================================================
// 2. rk-dst Fault Injection over Live rk-apiserver + Deterministic SimKvStore
// ============================================================================

struct FaultInjectingStore<S> {
    inner: S,
    state: Mutex<(DstRng, FaultPlan, Trace)>,
    /// Set once the drain sentinel is written so worker traffic is strictly
    /// distinguished from post-run cleanup (P2-2).
    drain_seen: AtomicBool,
    /// Counts ONLY actual `TxnOutcome::Committed` outcomes converted to
    /// `StoreError::UncertainWrite` during worker traffic (P2-2).
    worker_committed_then_error: AtomicUsize,
}

impl<S> FaultInjectingStore<S> {
    fn new(inner: S, rng: DstRng, plan: FaultPlan, trace: Trace) -> Self {
        Self {
            inner,
            state: Mutex::new((rng, plan, trace)),
            drain_seen: AtomicBool::new(false),
            worker_committed_then_error: AtomicUsize::new(0),
        }
    }

    fn take_fault(&self, point: FaultPoint, key: Option<&[u8]>) -> Option<Fault> {
        let mut g = self.state.lock().unwrap();
        let (rng, plan, trace) = &mut *g;
        let f = plan.take(point, key, rng)?;
        // Do NOT count `CommittedThenError` pre-commit; it is counted only
        // when a worker txn actually returns `TxnOutcome::Committed` and is
        // converted to `StoreError::UncertainWrite` (P2-2).
        if !matches!(f, Fault::CommittedThenError) {
            trace.count(f.name());
        }
        Some(f)
    }

    fn trace_count(&self, name: &str) -> u64 {
        self.state.lock().unwrap().2.get(name)
    }

    fn worker_committed_then_error_count(&self) -> usize {
        self.worker_committed_then_error.load(Ordering::SeqCst)
    }
}

impl<S: KvStore> KvStore for FaultInjectingStore<S> {
    type Watch = S::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        let fault = self.take_fault(FaultPoint::Read, None);
        async move {
            match fault {
                Some(Fault::TransientRead) => Err(StoreError::Transient("injected transient_read")),
                Some(Fault::CompactionJump) => {
                    let cur = self.inner.current_revision();
                    let _compacted = self.inner.compact(cur).await;
                    self.inner.read_index().await
                }
                _ => self.inner.read_index().await,
            }
        }
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let key_owned = key.to_vec();
        let fault = self.take_fault(FaultPoint::Read, Some(key));
        async move {
            match fault {
                Some(Fault::TransientRead) => Err(StoreError::Transient("injected transient_read")),
                Some(Fault::CompactionJump) => {
                    let cur = self.inner.current_revision();
                    let _compacted = self.inner.compact(cur).await;
                    self.inner.get(&key_owned, at).await
                }
                _ => self.inner.get(&key_owned, at).await,
            }
        }
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let prefix_owned = prefix.to_vec();
        let after_owned = start_after.map(<[u8]>::to_vec);
        let fault = self.take_fault(FaultPoint::Read, Some(prefix));
        async move {
            match fault {
                Some(Fault::TransientRead) => Err(StoreError::Transient("injected transient_read")),
                _ => {
                    self.inner
                        .list_page(&prefix_owned, after_owned.as_deref(), limit, at)
                        .await
                }
            }
        }
    }

    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let is_configmap = req.key.starts_with(b"/registry/configmaps/");
        let is_drain = req.key.ends_with(b"drain");
        if is_drain {
            self.drain_seen.store(true, Ordering::SeqCst);
        }
        let is_sentinel = req.key.ends_with(b"seed") || is_drain;
        let in_worker_traffic = !self.drain_seen.load(Ordering::SeqCst);
        let fault = if is_configmap && !is_sentinel && in_worker_traffic {
            self.take_fault(FaultPoint::Write, Some(&req.key))
        } else {
            None
        };
        async move {
            match fault {
                Some(Fault::WriteNotCommitted) => {
                    Err(StoreError::Transient("injected write_not_committed"))
                }
                Some(Fault::CommittedThenError) => {
                    let out = self.inner.txn(req).await?;
                    if matches!(out, TxnOutcome::Committed { .. }) {
                        // Count ONLY actual Committed outcomes converted to
                        // UncertainWrite during worker traffic (P2-2).
                        self.worker_committed_then_error
                            .fetch_add(1, Ordering::SeqCst);
                        self.state.lock().unwrap().2.count("committed_then_error");
                        Err(StoreError::UncertainWrite)
                    } else {
                        Ok(out)
                    }
                }
                Some(Fault::CompactionJump) => {
                    let out = self.inner.txn(req).await?;
                    let cur = self.inner.current_revision();
                    let _compacted = self.inner.compact(cur).await;
                    Ok(out)
                }
                _ => self.inner.txn(req).await,
            }
        }
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

struct SharedStore<S>(Arc<S>);

impl<S: KvStore> KvStore for SharedStore<S> {
    type Watch = S::Watch;

    fn current_revision(&self) -> Revision {
        self.0.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.0.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.0.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        self.0.get(key, at)
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        self.0.list_page(prefix, start_after, limit, at)
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.0.txn(req)
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.0.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.0.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.0.watch_list(prefix)
    }
}

/// Text every fault injected by [`FaultInjectingStore`] puts into the error of
/// the one request it hit (the API server passes a store's `Transient` reason
/// through to the client). A failure is attributed to an injected fault only
/// when the failing request's own error carries one of these.
const INJECTED_FAULT_MARKERS: [&str; 2] =
    ["injected transient_read", "injected write_not_committed"];

fn injected_fault_in(error_text: &str) -> Option<&'static str> {
    INJECTED_FAULT_MARKERS
        .into_iter()
        .find(|marker| error_text.contains(marker))
}

/// Decides whether a driver failure may be retried by the fault-injection
/// test: `Ok(class)` iff the step that failed is one an injected fault can
/// break AND the error of that very step names the injected fault. Faults
/// that fired elsewhere in the attempt explain nothing.
fn classify_driver_failure(e: &DriverError) -> Result<String, String> {
    let injectable_step = matches!(
        e.kind,
        DriverErrorKind::PreflightRead
            | DriverErrorKind::SeedWrite
            | DriverErrorKind::BaselineRead
            | DriverErrorKind::WatchStart
            | DriverErrorKind::SentinelWrite
            | DriverErrorKind::FinalRead
    );
    if !injectable_step {
        return Err(format!(
            "driver step {:?} cannot be broken by an injected fault: {e}",
            e.kind
        ));
    }
    let Some(marker) = injected_fault_in(&e.message) else {
        return Err(format!(
            "driver step {:?} failed for a reason no fault injected into it explains: {e}",
            e.kind
        ));
    };
    if let Some(cleanup_err) = &e.cleanup_error {
        classify_cleanup_failure(cleanup_err)?;
    }
    Ok(format!("{marker} broke driver step {:?}", e.kind))
}

/// Same rule for a cleanup failure: every part of it must name the injected
/// fault that hit that cleanup request.
fn classify_cleanup_failure(cleanup_err: &str) -> Result<String, String> {
    for part in cleanup_err.split("; ") {
        if injected_fault_in(part).is_none() {
            return Err(format!(
                "cleanup failed for a reason no fault injected into it explains: {part}"
            ));
        }
    }
    Ok("injected fault broke cleanup (verdict passed)".to_owned())
}

/// `true` iff some `Create` of `key` ended in an ambiguous outcome whose own
/// error names an injected fault.
fn unresolved_create_is_injected(ops: &[Operation<KvInput, KvOutput>], key: &str) -> bool {
    ops.iter().any(|op| {
        matches!(&op.input, KvInput::Create { key: k, .. } if k == key)
            && matches!(&op.output, KvOutput::Unknown { detail } if injected_fault_in(detail).is_some())
    })
}

#[test]
fn rk_apiserver_dst_fault_injection_and_deterministic_sim_linearizability() {
    // Part A: Live HTTP rk-apiserver backed by FaultInjectingStore<MvccCacher>
    // with seeded TransientRead, WriteNotCommitted, and CommittedThenError faults.
    // Every retry attempt gets a FRESH store + server (P1-2) and the accepted run
    // MUST actually exercise CommittedThenError (P2-7).
    rt().block_on(async {
        // Why an attempt was not accepted, by class. Only two classes exist:
        // an injected fault broke one of the driver's own setup/drain steps
        // (so no checker verdict was produced), or the attempt passed without
        // the fault this test must exercise. Anything else fails the test.
        let mut retries: BTreeMap<String, usize> = BTreeMap::new();
        let mut accepted = None;
        for attempt in 0..16u64 {
            let plan = FaultPlan::none()
                .rate(Fault::TransientRead, 1, 10)
                .rate(Fault::WriteNotCommitted, 1, 10)
                .rate(Fault::CommittedThenError, 1, 7);
            let faulty = Arc::new(FaultInjectingStore::new(
                MvccCacher::new(),
                DstRng::new(0x5EED_F001 ^ attempt.wrapping_mul(0x9E37_79B9_7F4A_7C15)),
                plan,
                Trace::new(),
            ));
            let server = bind_apiserver(SharedStore(Arc::clone(&faulty))).await;
            let url = format!("http://{}", server.local_addr());

            let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
            cfg.seed = 99 + attempt;
            cfg.workers = 3;
            cfg.ops_per_worker = 30;
            cfg.key_count = 3;
            cfg.watches = 2;
            cfg.wire_mode = WireMode::Mixed;
            // A create hit by `WriteNotCommitted` never commits; cleanup
            // waits this long for it before reporting it unresolved.
            cfg.ambiguous_create_wait = Duration::from_millis(100);

            let res = run_http_linearizability(&cfg).await;
            let committed_then_err = faulty.worker_committed_then_error_count() as u64;
            let transient_reads = faulty.trace_count("transient_read");
            let total_faults =
                transient_reads + faulty.trace_count("write_not_committed") + committed_then_err;
            server.shutdown().await;

            let leftover = faulty
                .inner
                .list_page(b"/registry/configmaps/default/", None, 1000, None)
                .await
                .unwrap()
                .entries
                .len();
            let retry_class = match res {
                Ok(r) => {
                    // EVERY completed attempt is a checker verdict on a
                    // fault-injected but correct server, so it must pass even
                    // when the attempt is not the one accepted below.
                    assert!(
                        r.porcupine.is_linearizable(),
                        "attempt {attempt}: fault-injected history must remain linearizable: {:?}",
                        r.porcupine
                    );
                    assert!(
                        r.watch_validation.is_ok(),
                        "attempt {attempt}: watch validation failed under DST faults: {:?}",
                        r.watch_validation
                    );
                    // Cleanup never leaves or reports an object it cannot
                    // account for, and a create it could not resolve is one
                    // whose own request was hit by an injected fault.
                    if let Some(unconfirmed) = &r.cleanup_unconfirmed {
                        assert!(
                            unconfirmed.unowned_objects.is_empty(),
                            "attempt {attempt}: cleanup found objects it cannot account for: {unconfirmed}"
                        );
                        for key in &unconfirmed.unresolved_creates {
                            assert!(
                                unresolved_create_is_injected(&r.operations, key),
                                "attempt {attempt}: create of {key:?} is unresolved although no fault was injected into it"
                            );
                        }
                    }
                    if let Some(cleanup_err) = &r.cleanup_error {
                        // Cleanup requests go through the same fault-injecting
                        // store; the verdict above was still checked.
                        match classify_cleanup_failure(cleanup_err) {
                            Ok(class) => class,
                            Err(why) => panic!("attempt {attempt}: {why}"),
                        }
                    } else {
                        assert_eq!(
                            leftover, 0,
                            "attempt {attempt}: cleanup reported success but left objects behind"
                        );
                        if committed_then_err > 0 {
                            accepted = Some((r, committed_then_err, total_faults, attempt));
                            break;
                        }
                        "passed without firing committed_then_error".to_owned()
                    }
                }
                Err(e) => match classify_driver_failure(&e) {
                    Ok(class) => class,
                    Err(why) => panic!("attempt {attempt}: {why}"),
                },
            };
            // A skipped attempt is a driver-level outcome, never a checker
            // verdict; log it so a stress run shows how often and why
            // attempts are retried.
            eprintln!("fault-injection retry: attempt {attempt}: {retry_class}");
            *retries.entry(retry_class).or_default() += 1;
        }
        let (report, committed_then_err, total_faults, accepted_attempt) = accepted
            .unwrap_or_else(|| panic!("no fault-injected attempt was accepted: {retries:?}"));
        eprintln!(
            "fault-injection summary: accepted_attempt={accepted_attempt} retried={} classes={retries:?}",
            retries.values().sum::<usize>()
        );

        assert!(
            committed_then_err > 0,
            "expected CommittedThenError fault to fire in accepted run"
        );
        assert!(
            total_faults > 0,
            "expected seeded DST faults to fire during HTTP workload"
        );
        assert!(
            report.porcupine.is_linearizable(),
            "fault-injected history must remain linearizable: {:?}",
            report.porcupine
        );
        assert!(
            report.watch_validation.is_ok(),
            "watch validation failed under DST faults: {:?}",
            report.watch_validation
        );
    });

    // Part B: Deterministic multi-seed ActorScheduler + SimKvStore Porcupine + WatchValidator sweep.
    let rep = Sweep::new("dst_sim_store_porcupine_watch")
        .config(DstConfig {
            first_seed: 1,
            iters: 8,
            require_coverage: false,
        })
        .run(|ctx: &mut DstCtx| {
            let store = SimKvStore::new(
                ctx.fork_rng(1),
                ctx.trace.clone(),
                FaultPlan::none()
                    .rate(Fault::TransientRead, 1, 8)
                    .rate(Fault::WriteNotCommitted, 1, 10)
                    .rate(Fault::CommittedThenError, 1, 8),
            );
            let init_rv = store.current_revision().get();
            let mut watch = store
                .subscribe(b"/k/", Revision(init_rv))
                .map_err(|e| e.to_string())?;
            let ops = Arc::new(Mutex::new(Vec::<Operation<KvInput, KvOutput>>::new()));
            let next_id = Arc::new(AtomicUsize::new(0));
            let keys = ["k0", "k1", "k2"];
            let clock = SimClock::new(1, 1);

            let mut sched = ctx.scheduler().max_rounds(50_000);
            let tick_clock = clock.clone();
            sched.on_tick(move |_| tick_clock.advance_ticks(1));
            for cid in 0..3usize {
                let store = store.clone();
                let ops = Arc::clone(&ops);
                let next_id = Arc::clone(&next_id);
                let clock = clock.clone();
                let mut rng = ctx.fork_rng(10 + cid as u64);
                sched.spawn(format!("c{cid}"), async move {
                    for step in 0..10usize {
                        let k = keys[rng.gen_index(keys.len())];
                        let skey = format!("/k/{k}");
                        let call = clock.now_monotonic_ns();
                        let (input, output) = match rng.gen_range(0..4) {
                            0 => {
                                let val = format!("c{cid}-{step}");
                                let out = match store
                                    .txn(TxnRequest::create(skey.clone(), val.clone()))
                                    .await
                                {
                                    Ok(TxnOutcome::Committed { rev, .. }) => {
                                        KvOutput::Created { rv: rev.get() }
                                    }
                                    Ok(TxnOutcome::Conflict { .. }) => KvOutput::AlreadyExists,
                                    Err(_) => KvOutput::Unknown {
                                        detail: "injected".to_owned(),
                                    },
                                };
                                (
                                    KvInput::Create {
                                        key: k.to_owned(),
                                        value: val,
                                    },
                                    out,
                                )
                            }
                            1 => {
                                let out = match store.get(skey.as_bytes(), None).await {
                                    Ok((Some(e), _)) => KvOutput::Found {
                                        value: String::from_utf8_lossy(&e.value).into_owned(),
                                        rv: e.mod_rev.get(),
                                    },
                                    Ok((None, _)) => KvOutput::NotFound,
                                    Err(e) => KvOutput::ReadError {
                                        detail: e.to_string(),
                                    },
                                };
                                (
                                    KvInput::Get {
                                        key: k.to_owned(),
                                        mode: GetRvMode::Quorum,
                                    },
                                    out,
                                )
                            }
                            2 => {
                                let cur = store
                                    .snapshot_live()
                                    .get(skey.as_bytes())
                                    .map_or(init_rv, |e| e.mod_rev.get());
                                let val = format!("c{cid}-{step}-u");
                                let out = match store
                                    .txn(TxnRequest::update(
                                        skey.clone(),
                                        Revision(cur),
                                        val.clone(),
                                    ))
                                    .await
                                {
                                    Ok(TxnOutcome::Committed { rev, .. }) => {
                                        KvOutput::Updated { rv: rev.get() }
                                    }
                                    Ok(TxnOutcome::Conflict { current: None, .. }) => {
                                        KvOutput::NotFound
                                    }
                                    Ok(TxnOutcome::Conflict { .. }) => KvOutput::Conflict,
                                    Err(_) => KvOutput::Unknown {
                                        detail: "injected".to_owned(),
                                    },
                                };
                                (
                                    KvInput::Update {
                                        key: k.to_owned(),
                                        expected_rv: cur,
                                        value: val,
                                    },
                                    out,
                                )
                            }
                            _ => {
                                let out = match store
                                    .txn(TxnRequest::delete(skey.clone(), None))
                                    .await
                                {
                                    Ok(TxnOutcome::Committed { prev, .. }) => KvOutput::Deleted {
                                        prev_rv: prev.as_ref().map(|p| p.mod_rev.get()),
                                        prev_value: prev.as_ref().map(|p| {
                                            String::from_utf8_lossy(&p.value).into_owned()
                                        }),
                                    },
                                    Ok(TxnOutcome::Conflict { .. }) => KvOutput::Conflict,
                                    Err(StoreError::NotFound) => KvOutput::NotFound,
                                    Err(_) => KvOutput::Unknown {
                                        detail: "injected".to_owned(),
                                    },
                                };
                                (
                                    KvInput::Delete {
                                        key: k.to_owned(),
                                        precondition_rv: None,
                                    },
                                    out,
                                )
                            }
                        };
                        let return_ = clock.now_monotonic_ns();
                        let id = next_id.fetch_add(1, Ordering::Relaxed);
                        ops.lock().unwrap().push(Operation {
                            id,
                            client_id: cid,
                            input,
                            call,
                            output,
                            return_,
                        });
                        yield_now().await;
                    }
                });
            }
            sched.run().map_err(|l| format!("livelock: {l:?}"))?;

            let mut events = Vec::new();
            while let Some(ev) = watch.try_next().map_err(|e| e.to_string())? {
                let rec = match ev {
                    WatchEvent::Added { entry } => RecordedWatchEvent {
                        kind: WatchEventKind::Added,
                        key: Some(
                            String::from_utf8_lossy(&entry.key)
                                .trim_start_matches("/k/")
                                .to_owned(),
                        ),
                        value: Some(String::from_utf8_lossy(&entry.value).into_owned()),
                        rv: entry.mod_rev.get(),
                        initial_events_end: false,
                        recv_ns: 0,
                    },
                    WatchEvent::Modified { entry, .. } => RecordedWatchEvent {
                        kind: WatchEventKind::Modified,
                        key: Some(
                            String::from_utf8_lossy(&entry.key)
                                .trim_start_matches("/k/")
                                .to_owned(),
                        ),
                        value: Some(String::from_utf8_lossy(&entry.value).into_owned()),
                        rv: entry.mod_rev.get(),
                        initial_events_end: false,
                        recv_ns: 0,
                    },
                    WatchEvent::Deleted { prev, rev } => RecordedWatchEvent {
                        kind: WatchEventKind::Deleted,
                        key: Some(
                            String::from_utf8_lossy(&prev.key)
                                .trim_start_matches("/k/")
                                .to_owned(),
                        ),
                        value: Some(String::from_utf8_lossy(&prev.value).into_owned()),
                        rv: rev.get(),
                        initial_events_end: false,
                        recv_ns: 0,
                    },
                    WatchEvent::Bookmark {
                        rev,
                        initial_events_end,
                    } => RecordedWatchEvent {
                        kind: WatchEventKind::Bookmark,
                        key: None,
                        value: None,
                        rv: rev.get(),
                        initial_events_end,
                        recv_ns: 0,
                    },
                };
                events.push(rec);
            }

            let stream = WatchStreamRecord {
                watch_id: 0,
                label: "sim-watch".to_owned(),
                start_rv: init_rv,
                send_initial_events: false,
                allow_bookmarks: true,
                wire_format: "sim".to_owned(),
                initial_state: Some(BTreeMap::new()),
                events,
                completed_cleanly: true,
                required_fence_rv: None,
            };
            let final_rv = store.current_revision().get();
            let final_live: BTreeMap<String, LiveEntry> = store
                .snapshot_live()
                .into_iter()
                .map(|(k, e)| {
                    (
                        String::from_utf8_lossy(&k)
                            .trim_start_matches("/k/")
                            .to_owned(),
                        LiveEntry {
                            value: String::from_utf8_lossy(&e.value).into_owned(),
                            rv: e.mod_rev.get(),
                        },
                    )
                })
                .collect();

            let recorded_ops = ops.lock().unwrap().clone();
            WatchValidator::default()
                .validate(
                    std::slice::from_ref(&stream),
                    &recorded_ops,
                    &BTreeMap::new(),
                    final_rv,
                    &final_live,
                )
                .map_err(|vs| format!("watch violations: {vs:?}"))?;

            let model = KvModel::with_initial(init_rv, BTreeMap::new())
                .with_history_hints(&recorded_ops, &[stream]);
            match check_operations(&model, &recorded_ops, &CheckConfig::default()) {
                CheckResult::Linearizable { .. } => Ok(()),
                other => Err(format!("Porcupine failed: {other:?}")),
            }
        });
    assert_eq!(rep.config.iters, 8);
}

// ============================================================================
// 3. Real 3-voter HaRaftStore Cluster Backing Live rk-apiserver
// ============================================================================

const RAFT_CLUSTER_ID: u64 = 0x7199;
const RAFT_SUFFIX: &str = "raft.lincheck.local";

struct RaftPki {
    ca: ClusterCa,
}

impl RaftPki {
    fn new() -> Self {
        Self {
            ca: ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap(),
        }
    }

    fn identity(&self, node_id: u64) -> TlsIdentity {
        let mut spec = LeafCertSpec::server(
            format!("node-{node_id}"),
            vec![peer_dns_name(node_id, RAFT_SUFFIX)],
            Vec::new(),
        );
        spec.usages = LeafKeyUsage::ClientAndServerAuth;
        let leaf = self.ca.sign_leaf(&spec, &SystemClock).unwrap();
        TlsIdentity {
            ca_der: self.ca.cert_der().to_vec(),
            cert_chain_der: vec![leaf.cert_der.clone()],
            key_pkcs8_der: leaf.key_pkcs8_der.to_vec(),
        }
    }
}

fn open_raft_voter(
    root: &Path,
    id: u64,
    voters: &[u64],
    pki: &RaftPki,
    listener: TcpListener,
    peers: &BTreeMap<u64, SocketAddr>,
) -> HaRaftStore {
    let dir = root.join(format!("n{id}"));
    fs::create_dir_all(&dir).unwrap();
    let wal_cfg = LinuxStoreConfig {
        geometry: Geometry {
            segment_len: 1 << 20,
            slots: 8,
        },
        sync: SyncChoice::Fixed(SyncMode::BufferedFdatasync),
        allow_volatile: true,
        ..LinuxStoreConfig::new(dir.join("wal"))
    };
    let wal = LinuxDirectStore::open(wal_cfg).unwrap();
    let ckpts = DirCheckpointStore::open_with(
        dir.join("snap"),
        DirCheckpointOptions {
            allow_volatile: true,
        },
    )
    .unwrap();
    let mut ha = HaConfig::new(RAFT_CLUSTER_ID, id, voters);
    ha.checkpoint_every_entries = 0;
    ha.log_retain_entries = 64;
    ha.node.seed = 0xB007 ^ id;
    let mut cfg = HaStoreConfig::new(ha);
    cfg.tick = Duration::from_millis(20);
    let mut tcfg = TlsTransportConfig::new(RAFT_CLUSTER_ID, id, pki.identity(id));
    tcfg.dns_suffix = RAFT_SUFFIX.to_owned();
    tcfg.peers = peers
        .iter()
        .filter(|&(p, _)| *p != id)
        .map(|(&p, &a)| (p, a))
        .collect();
    tcfg.backoff_min = Duration::from_millis(20);
    tcfg.backoff_max = Duration::from_millis(200);
    tcfg.thread_stack_bytes = 512 * 1024;
    HaRaftStore::open(cfg, wal, ckpts, move |inbound| {
        TlsTransport::start(tcfg, listener, inbound)
    })
    .unwrap()
}

fn wait_raft_leader(stores: &BTreeMap<u64, Arc<HaRaftStore>>) -> u64 {
    let start = Instant::now();
    loop {
        let statuses: Vec<_> = stores.values().filter_map(|s| s.status().ok()).collect();
        if let Some(leader) = statuses.iter().find(|s| s.role == Role::Leader) {
            if statuses
                .iter()
                .all(|s| s.leader == leader.id && s.term == leader.term)
            {
                return leader.id;
            }
        }
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "timed out waiting for 3-voter HaRaftStore leader election"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn rk_apiserver_three_voter_raft_cluster_linearizability_and_watch() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-lincheck-3voter-{}", std::process::id()));
    drop(fs::remove_dir_all(&root));
    fs::create_dir_all(&root).unwrap();

    let pki = RaftPki::new();
    let voters = [1u64, 2, 3];
    let mut listeners = BTreeMap::new();
    let mut peers = BTreeMap::new();
    for id in voters {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        peers.insert(id, l.local_addr().unwrap());
        listeners.insert(id, l);
    }

    let mut stores: BTreeMap<u64, Arc<HaRaftStore>> = BTreeMap::new();
    for id in voters {
        let l = listeners.remove(&id).unwrap();
        stores.insert(
            id,
            Arc::new(open_raft_voter(&root, id, &voters, &pki, l, &peers)),
        );
    }

    let leader_id = wait_raft_leader(&stores);
    let follower_id = voters.into_iter().find(|&id| id != leader_id).unwrap();

    let leader_store = Arc::clone(&stores[&leader_id]);
    let follower_store = Arc::clone(&stores[&follower_id]);

    rt().block_on(async move {
        let leader_srv = bind_apiserver(SharedStore(leader_store)).await;
        let follower_srv = bind_apiserver(SharedStore(follower_store)).await;

        let leader_url = format!("http://{}", leader_srv.local_addr());
        let follower_url = format!("http://{}", follower_srv.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(leader_url));
        cfg.secondary_read_targets = vec![TargetConfig::plain_url(follower_url)];
        cfg.seed = 303;
        cfg.workers = 4;
        cfg.ops_per_worker = 20;
        cfg.key_count = 4;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Mixed;

        let report = run_http_linearizability(&cfg)
            .await
            .expect("3-voter linearizability run should succeed");

        assert!(
            report.porcupine.is_linearizable(),
            "3-voter Raft cluster history must be linearizable: {:?}",
            report.porcupine
        );
        assert!(
            report.watch_validation.is_ok(),
            "3-voter Raft cluster watch validation failed: {:?}",
            report.watch_validation
        );
        assert!(
            report.wire_formats.json > 0 && report.wire_formats.protobuf > 0,
            "expected both JSON and Protobuf on 3-voter cluster: {:?}",
            report.wire_formats
        );
        assert!(
            report.op_counts.secondary_quorum_reads_succeeded > 0,
            "expected at least one successful quorum read explicitly served by Raft follower: {:?}",
            report.op_counts
        );

        leader_srv.shutdown().await;
        follower_srv.shutdown().await;
    });

    for s in stores.values() {
        s.shutdown();
    }
    drop(stores);
    drop(fs::remove_dir_all(&root));
}

// ============================================================================
// 4. Seeded Known-Bad Cacher / Store Variants (CRITICAL NEGATIVE CONTROLS)
// ============================================================================

#[derive(Copy, Clone, Debug)]
enum BadCacherBug {
    /// Linearizable `get(key, None)` silently reads from `rev - 1` once active.
    StaleLinearizableRead,
    /// `get` during update serves a stale entry AND `txn` drops `ExpectRev::Exact`
    /// CAS precondition, silently allowing a stale PUT to overwrite a newer version.
    LostCasUpdate,
    /// Watch hub silently drops one live `Added`/`Modified` event.
    DroppedWatchEvent,
    /// Watch hub emits two consecutive live events in reversed RV order.
    OutOfOrderWatchRv,
}

struct FaultyCacherStore {
    inner: MvccCacher,
    bug: BadCacherBug,
    armed: Arc<AtomicBool>,
    writes: Arc<AtomicUsize>,
    bug_triggered: Arc<AtomicBool>,
}

impl FaultyCacherStore {
    fn new(bug: BadCacherBug) -> Self {
        Self {
            inner: MvccCacher::new(),
            bug,
            armed: Arc::new(AtomicBool::new(false)),
            writes: Arc::new(AtomicUsize::new(0)),
            bug_triggered: Arc::new(AtomicBool::new(false)),
        }
    }

    fn arm(&self) {
        self.armed.store(true, Ordering::SeqCst);
    }

    fn was_triggered(&self) -> bool {
        self.bug_triggered.load(Ordering::SeqCst)
    }
}

struct FaultyWatch<W> {
    inner: W,
    bug: BadCacherBug,
    bug_triggered: Arc<AtomicBool>,
    seen_live: usize,
    buffered: VecDeque<WatchEvent>,
    pending_swap: Option<WatchEvent>,
}

impl<W: WatchCursor> WatchCursor for FaultyWatch<W> {
    fn rev_has_more(&self) -> bool {
        self.inner.rev_has_more()
    }

    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        if let Some(ev) = self.buffered.pop_front() {
            return Poll::Ready(Ok(ev));
        }

        loop {
            let ev = match self.inner.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(ev)) => ev,
            };

            let is_cm_data = match &ev {
                WatchEvent::Added { entry } | WatchEvent::Modified { entry, .. } => {
                    entry.key.starts_with(b"/registry/configmaps/")
                        && !entry.key.ends_with(b"seed")
                        && !entry.key.ends_with(b"drain")
                }
                _ => false,
            };

            if !is_cm_data {
                if let Some(held) = self.pending_swap.take() {
                    self.buffered.push_back(ev);
                    return Poll::Ready(Ok(held));
                }
                return Poll::Ready(Ok(ev));
            }

            self.seen_live += 1;
            match self.bug {
                BadCacherBug::DroppedWatchEvent
                    if self.seen_live == 2 && !self.bug_triggered.swap(true, Ordering::SeqCst) =>
                {
                    // Silently drop the 2nd live ConfigMap event!
                    continue;
                }
                BadCacherBug::OutOfOrderWatchRv => {
                    if let Some(first) = self.pending_swap.take() {
                        // Emit the NEWER event before the OLDER event!
                        self.bug_triggered.store(true, Ordering::SeqCst);
                        self.buffered.push_back(first);
                        return Poll::Ready(Ok(ev));
                    }
                    // Hold any live data event after the first until the
                    // next one arrives. A non-data event (e.g. a DELETED)
                    // releases the held event in order, so the hook stays
                    // armed until two data events are actually adjacent
                    // instead of depending on what follows the 2nd one.
                    if self.seen_live >= 2 && !self.bug_triggered.load(Ordering::SeqCst) {
                        self.pending_swap = Some(ev);
                        continue;
                    }
                }
                _ => {}
            }
            return Poll::Ready(Ok(ev));
        }
    }
}

impl KvStore for FaultyCacherStore {
    type Watch = FaultyWatch<<MvccCacher as KvStore>::Watch>;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let key_owned = key.to_vec();
        let armed = self.armed.load(Ordering::SeqCst);
        let effective_at = match (self.bug, at, armed) {
            (BadCacherBug::StaleLinearizableRead | BadCacherBug::LostCasUpdate, None, true)
                if key_owned.starts_with(b"/registry/configmaps/") =>
            {
                let cur = self.inner.current_revision().get();
                if cur > 2 {
                    self.bug_triggered.store(true, Ordering::SeqCst);
                    Some(Revision(cur - 1))
                } else {
                    None
                }
            }
            _ => at,
        };
        async move { self.inner.get(&key_owned, effective_at).await }
    }

    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let prefix_owned = prefix.to_vec();
        let after_owned = start_after.map(<[u8]>::to_vec);
        async move {
            self.inner
                .list_page(&prefix_owned, after_owned.as_deref(), limit, at)
                .await
        }
    }

    fn txn(
        &self,
        mut req: TxnRequest,
    ) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let armed = self.armed.load(Ordering::SeqCst);
        if matches!(self.bug, BadCacherBug::LostCasUpdate)
            && armed
            && matches!(req.expect, ExpectRev::Exact(_))
            && matches!(req.op, WriteOp::Put { .. })
        {
            req.expect = ExpectRev::Any;
            self.bug_triggered.store(true, Ordering::SeqCst);
        }
        self.writes.fetch_add(1, Ordering::Relaxed);
        async move { self.inner.txn(req).await }
    }

    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        Ok(FaultyWatch {
            inner: self.inner.subscribe(prefix, from_rev)?,
            bug: self.bug,
            bug_triggered: Arc::clone(&self.bug_triggered),
            seen_live: 0,
            buffered: VecDeque::new(),
            pending_swap: None,
        })
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        Ok(FaultyWatch {
            inner: self.inner.watch_list(prefix)?,
            bug: self.bug,
            bug_triggered: Arc::clone(&self.bug_triggered),
            seen_live: 0,
            buffered: VecDeque::new(),
            pending_swap: None,
        })
    }
}

fn make_cm(name: &str, value: &str, rv: Option<u64>) -> rk_api_core::ConfigMap {
    let mut data = BTreeMap::new();
    data.insert("v".to_owned(), value.to_owned());
    rk_api_core::ConfigMap {
        type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
        metadata: rk_api_meta::ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            resource_version: rv.map_or_else(String::new, |r| r.to_string()),
            ..rk_api_meta::ObjectMeta::default()
        },
        data: Some(data),
        ..rk_api_core::ConfigMap::default()
    }
}

#[test]
fn negative_control_stale_linearizable_read_caught() {
    rt().block_on(async {
        let store = Arc::new(FaultyCacherStore::new(BadCacherBug::StaleLinearizableRead));
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());
        let client = TargetConfig::plain_url(url)
            .build_client(WirePreference::ProtobufPreferred)
            .unwrap();
        let ctx = RequestContext::default();
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            "default",
            "cm-a",
        );

        // 1. Create cm-a = "v1"
        let c_body = encode_kube_message(
            &make_cm("cm-a", "v1", None),
            rk_client_api::ContentFormat::Protobuf,
        )
        .unwrap();
        let created_raw = client
            .create(&ctx, &col, c_body, &CreateOptions::default())
            .await
            .unwrap();
        let created: rk_api_core::ConfigMap = decode_kube_message(&created_raw.body).unwrap();
        let rv1: u64 = created.metadata.resource_version.parse().unwrap();

        // 2. Update cm-a = "v2" (rv2 > rv1)
        let u_body = encode_kube_message(
            &make_cm("cm-a", "v2", Some(rv1)),
            rk_client_api::ContentFormat::Protobuf,
        )
        .unwrap();
        let updated_raw = client
            .update(&ctx, &target, u_body, &UpdateOptions::default())
            .await
            .unwrap();
        let updated: rk_api_core::ConfigMap = decode_kube_message(&updated_raw.body).unwrap();
        let rv2: u64 = updated.metadata.resource_version.parse().unwrap();
        assert!(rv2 > rv1);

        // 3. Arm stale-read bug, then perform linearizable quorum Get (rv="") over HTTP!
        store.arm();
        let got_raw = client
            .get(&ctx, &target, &GetOptions::default())
            .await
            .unwrap();
        let got: rk_api_core::ConfigMap = decode_kube_message(&got_raw.body).unwrap();
        let got_rv: u64 = got.metadata.resource_version.parse().unwrap();
        let got_val = got.data.unwrap().remove("v").unwrap();
        assert!(store.was_triggered(), "bug must have fired");

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "cm-a".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: rv1 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 0,
                input: KvInput::Update {
                    key: "cm-a".to_owned(),
                    expected_rv: rv1,
                    value: "v2".to_owned(),
                },
                call: 30,
                output: KvOutput::Updated { rv: rv2 },
                return_: 40,
            },
            Operation {
                id: 2,
                client_id: 1,
                input: KvInput::Get {
                    key: "cm-a".to_owned(),
                    mode: GetRvMode::Quorum,
                },
                call: 50,
                output: KvOutput::Found {
                    value: got_val,
                    rv: got_rv,
                },
                return_: 60,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        match check_operations(&model, &ops, &CheckConfig::default()) {
            CheckResult::Illegal(ce) => {
                assert_eq!(ce.max_linearized_prefix, vec![0, 1]);
                assert_eq!(ce.blocking_ops.len(), 1);
                assert_eq!(ce.blocking_ops[0].id, 2);
                assert!(ce.summary.contains("op#2"), "{}", ce.summary);
            }
            other => {
                panic!("expected Illegal counterexample for stale linearizable read, got {other:?}")
            }
        }

        server.shutdown().await;
    });
}

#[test]
fn negative_control_lost_cas_update_caught() {
    rt().block_on(async {
        let store = Arc::new(FaultyCacherStore::new(BadCacherBug::LostCasUpdate));
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());
        let client = TargetConfig::plain_url(url)
            .build_client(WirePreference::JsonOnly)
            .unwrap();
        let ctx = RequestContext::default();
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            "default",
            "cm-cas",
        );

        // 1. Create cm-cas = "v1" -> rv1
        let c_body = encode_kube_message(
            &make_cm("cm-cas", "v1", None),
            rk_client_api::ContentFormat::Json,
        )
        .unwrap();
        let created: rk_api_core::ConfigMap = decode_kube_message(
            &client
                .create(&ctx, &col, c_body, &CreateOptions::default())
                .await
                .unwrap()
                .body,
        )
        .unwrap();
        let rv1: u64 = created.metadata.resource_version.parse().unwrap();

        // 2. Valid CAS Update expecting rv1 -> "v2" at rv2
        let u1_body = encode_kube_message(
            &make_cm("cm-cas", "v2", Some(rv1)),
            rk_client_api::ContentFormat::Json,
        )
        .unwrap();
        let u1: rk_api_core::ConfigMap = decode_kube_message(
            &client
                .update(&ctx, &target, u1_body, &UpdateOptions::default())
                .await
                .unwrap()
                .body,
        )
        .unwrap();
        let rv2: u64 = u1.metadata.resource_version.parse().unwrap();

        // 3. Arm LostCasUpdate bug and submit a STALE CAS Update still expecting rv1!
        store.arm();
        let u2_body = encode_kube_message(
            &make_cm("cm-cas", "v3-stale-cas", Some(rv1)),
            rk_client_api::ContentFormat::Json,
        )
        .unwrap();
        let u2: rk_api_core::ConfigMap = decode_kube_message(
            &client
                .update(&ctx, &target, u2_body, &UpdateOptions::default())
                .await
                .unwrap()
                .body,
        )
        .unwrap();
        let rv3: u64 = u2.metadata.resource_version.parse().unwrap();
        assert!(store.was_triggered(), "lost CAS bug must have fired");
        assert!(rv3 > rv2);

        let ops = vec![
            Operation {
                id: 0,
                client_id: 0,
                input: KvInput::Create {
                    key: "cm-cas".to_owned(),
                    value: "v1".to_owned(),
                },
                call: 10,
                output: KvOutput::Created { rv: rv1 },
                return_: 20,
            },
            Operation {
                id: 1,
                client_id: 1,
                input: KvInput::Update {
                    key: "cm-cas".to_owned(),
                    expected_rv: rv1,
                    value: "v2".to_owned(),
                },
                call: 30,
                output: KvOutput::Updated { rv: rv2 },
                return_: 40,
            },
            Operation {
                id: 2,
                client_id: 2,
                input: KvInput::Update {
                    key: "cm-cas".to_owned(),
                    expected_rv: rv1,
                    value: "v3-stale-cas".to_owned(),
                },
                call: 50,
                output: KvOutput::Updated { rv: rv3 },
                return_: 60,
            },
        ];
        let model = KvModel::with_initial(1, BTreeMap::new()).with_history_hints(&ops, &[]);
        match check_operations(&model, &ops, &CheckConfig::default()) {
            CheckResult::Illegal(ce) => {
                assert_eq!(ce.max_linearized_prefix, vec![0, 1]);
                assert_eq!(ce.blocking_ops[0].id, 2);
                assert!(ce.summary.contains("op#2"), "{}", ce.summary);
            }
            other => panic!("expected Illegal counterexample for lost CAS update, got {other:?}"),
        }

        server.shutdown().await;
    });
}

#[test]
fn negative_control_dropped_watch_event_caught() {
    rt().block_on(async {
        let store = Arc::new(FaultyCacherStore::new(BadCacherBug::DroppedWatchEvent));
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.seed = 701;
        cfg.workers = 2;
        cfg.ops_per_worker = 12;
        cfg.key_count = 3;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Protobuf;
        cfg.watch_drain_timeout = Duration::from_secs(3);

        let report = run_http_linearizability(&cfg)
            .await
            .expect("driver should complete and report violation");
        assert!(store.was_triggered(), "dropped watch event bug must fire");
        let violations = report
            .watch_validation
            .expect_err("WatchValidator MUST catch dropped watch event");
        assert!(
            violations
                .iter()
                .any(|v| v.kind == WatchViolationKind::MissedEvent),
            "expected MissedEvent violation, got {violations:?}"
        );

        server.shutdown().await;
    });
}

#[test]
fn negative_control_out_of_order_watch_rv_caught() {
    rt().block_on(async {
        let store = Arc::new(FaultyCacherStore::new(BadCacherBug::OutOfOrderWatchRv));
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.seed = 702;
        cfg.workers = 2;
        // The swap needs two adjacent live data events after the first one.
        cfg.ops_per_worker = 30;
        cfg.key_count = 3;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        cfg.watch_drain_timeout = Duration::from_secs(3);

        let report = run_http_linearizability(&cfg)
            .await
            .expect("driver should complete and report violation");
        assert!(store.was_triggered(), "out-of-order watch RV bug must fire");
        let violations = report
            .watch_validation
            .expect_err("WatchValidator MUST catch out-of-order watch RV");
        assert!(
            violations
                .iter()
                .any(|v| v.kind == WatchViolationKind::NonMonotonicRv),
            "expected NonMonotonicRv violation, got {violations:?}"
        );

        server.shutdown().await;
    });
}

// ============================================================================
// 5. External kube-apiserver Control Path (--kubeconfig / --url / CLI binary)
// ============================================================================

#[test]
fn external_kubeconfig_and_url_control_path_verified() {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("rk-lincheck-kc-{}", std::process::id()));
    drop(fs::remove_dir_all(&tmp));
    fs::create_dir_all(&tmp).unwrap();
    let kc_path: PathBuf = tmp.join("kubeconfig.yaml");
    let report_path: PathBuf = tmp.join("report.json");

    rt().block_on(async {
        let server = bind_apiserver(MvccCacher::new()).await;
        let url = format!("http://{}", server.local_addr());

        // Pre-seed an unrelated ConfigMap (like stock kube-apiserver's `kube-root-ca.crt`)
        // to prove prefix + label scoping neither breaks on nor deletes foreign objects.
        let setup_client = TargetConfig::plain_url(&url)
            .build_client(WirePreference::JsonOnly)
            .unwrap();
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let foreign_body = encode_kube_message(
            &make_cm("kube-root-ca.crt", "ca-pem-placeholder", None),
            rk_client_api::ContentFormat::Json,
        )
        .unwrap();
        setup_client
            .create(
                &RequestContext::default(),
                &col,
                foreign_body,
                &CreateOptions::default(),
            )
            .await
            .unwrap();

        let kc_yaml = format!(
            "apiVersion: v1\nkind: Config\ncurrent-context: control\nclusters:\n- name: ext\n  cluster:\n    server: {url}\ncontexts:\n- name: control\n  context:\n    cluster: ext\n    user: admin\nusers:\n- name: admin\n  user: {{}}\n"
        );
        fs::write(&kc_path, kc_yaml).unwrap();

        // 1. Run via library `TargetConfig::KubeconfigFile`.
        let mut cfg = DriverConfig::new(TargetConfig::KubeconfigFile(kc_path.clone()));
        cfg.seed = 505;
        cfg.workers = 3;
        cfg.ops_per_worker = 15;
        cfg.key_count = 3;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Mixed;
        cfg.cleanup = true;

        let report = run_http_linearizability(&cfg)
            .await
            .expect("kubeconfig run should pass");
        assert!(report.passed(), "kubeconfig run failed: {report:?}");

        // 2. Run the actual `rk-linearizability` CLI binary (`--help` + `--kubeconfig`).
        let bin = env!("CARGO_BIN_EXE_rk-linearizability");
        let help_out = Command::new(bin).arg("--help").output().unwrap();
        assert!(help_out.status.success());
        let help_str = String::from_utf8_lossy(&help_out.stdout);
        assert!(help_str.contains("--kubeconfig") && help_str.contains("--url"));

        let kc_clone = kc_path.clone();
        let rep_clone = report_path.clone();
        let cli_out = tokio::task::spawn_blocking(move || {
            Command::new(bin)
                .args([
                    "--kubeconfig",
                    kc_clone.to_str().unwrap(),
                    "--prefix",
                    "cli-ctrl-",
                    "--format",
                    "mixed",
                    "--workers",
                    "2",
                    "--ops-per-worker",
                    "10",
                    "--keys",
                    "3",
                    "--watches",
                    "2",
                    "--seed",
                    "606",
                    "--json-report",
                    rep_clone.to_str().unwrap(),
                ])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        assert!(
            cli_out.status.success(),
            "CLI failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&cli_out.stdout),
            String::from_utf8_lossy(&cli_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&cli_out.stdout);
        assert!(stdout.contains("porcupine: LINEARIZABLE"), "{stdout}");
        assert!(stdout.contains("watch_validator: OK"), "{stdout}");
        assert!(report_path.exists(), "expected JSON report file");

        // Foreign object `kube-root-ca.crt` must still exist untouched after cleanup!
        let foreign_ref = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            "default",
            "kube-root-ca.crt",
        );
        let foreign = setup_client
            .get(&RequestContext::default(), &foreign_ref, &GetOptions::default())
            .await
            .expect("foreign ConfigMap must not be touched or deleted");
        let foreign_cm: rk_api_core::ConfigMap = decode_kube_message(&foreign.body).unwrap();
        assert_eq!(foreign_cm.metadata.name, "kube-root-ca.crt");

        server.shutdown().await;
    });

    drop(fs::remove_dir_all(&tmp));
}

// ============================================================================
// 6. R2 Regression & Counterexample Reproducer Tests (P1-1, P1-2, P1-3, P1-10, P2-4)
// ============================================================================

#[test]
fn p1_1_isolated_nonces_collision_rejection_and_uid_guarded_cleanup() {
    rt().block_on(async {
        let server = bind_apiserver(MvccCacher::new()).await;
        let url = format!("http://{}", server.local_addr());

        // 1. Two runs with IDENTICAL seed and cleanup=false allocate distinct
        //    nonces in object names & selector labels and never collide!
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(&url));
        cfg.seed = 42;
        cfg.workers = 2;
        cfg.ops_per_worker = 8;
        cfg.key_count = 2;
        cfg.watches = 1;
        cfg.cleanup = false;

        let r1 = run_http_linearizability(&cfg).await.expect("run 1");
        let r2 = run_http_linearizability(&cfg).await.expect("run 2");
        assert_ne!(
            r1.run_nonce, r2.run_nonce,
            "runs with identical seed MUST allocate independent unique nonces"
        );
        assert!(r1.passed(), "run 1 failed: {r1:?}");
        assert!(r2.passed(), "run 2 failed: {r2:?}");

        // 2. Pre-existing object name collision with matching nonce MUST be rejected
        //    before workers run!
        let mut collide_cfg = DriverConfig::new(TargetConfig::plain_url(&url));
        collide_cfg.run_nonce_override = Some(r1.run_nonce.clone());
        collide_cfg.workers = 1;
        collide_cfg.ops_per_worker = 4;
        collide_cfg.watches = 0;
        let err = run_http_linearizability(&collide_cfg)
            .await
            .expect_err("pre-existing object collision MUST be rejected");
        let (err_kind, err) = (err.kind, err.to_string());
        assert!(
            err.contains("pre-existing object collision"),
            "unexpected collision error: {err}"
        );
        assert_eq!(err_kind, DriverErrorKind::Collision);

        server.shutdown().await;
    });
}

struct FailFinalListStore {
    inner: MvccCacher,
    list_calls: AtomicUsize,
    /// ConfigMap List calls (0-based) that fail.
    failing_calls: std::ops::Range<usize>,
}

impl KvStore for FailFinalListStore {
    type Watch = <MvccCacher as KvStore>::Watch;
    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.inner.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let n = self.list_calls.fetch_add(1, Ordering::SeqCst);
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move {
            // Call 0: pre-flight collision list; Call 1: baseline list;
            // Calls 2..: the final list and its retries, then the cleanup
            // lists, which must succeed so cleanup can purge all owned objects.
            if self.failing_calls.contains(&n) && p.starts_with(b"/registry/configmaps/") {
                return Err(StoreError::Transient("injected final list failure"));
            }
            self.inner.list_page(&p, a.as_deref(), limit, at).await
        }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.inner.txn(req)
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

#[test]
fn p1_2_cleanup_runs_even_when_final_list_fails() {
    rt().block_on(async {
        // Every attempt of the final List (calls 2, 3 and 4) fails.
        let store = Arc::new(FailFinalListStore {
            inner: MvccCacher::new(),
            list_calls: AtomicUsize::new(0),
            failing_calls: 2..5,
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(&url));
        cfg.workers = 0; // Only pre-flight (0), baseline (1), and final list (2..) run!
        cfg.ops_per_worker = 0;
        cfg.watches = 0;
        cfg.cleanup = true;

        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("injected final list failure should return Err");
        let (err_kind, err) = (err.kind, err.to_string());
        assert!(err.contains("final quorum list failed"), "{err}");
        assert_eq!(err_kind, DriverErrorKind::FinalRead);

        // Seed AND drain ConfigMaps created prior to final list MUST be cleaned up!
        let remaining = store
            .inner
            .list_page(b"/registry/configmaps/default/", None, 100, None)
            .await
            .unwrap();
        assert!(
            remaining.entries.is_empty(),
            "cleanup MUST purge owned ConfigMaps even when final List fails, remaining={}",
            remaining.entries.len()
        );

        server.shutdown().await;

        // R5 P2: ONE transient failure of the final List is retried instead
        // of throwing the recorded history away.
        let store = Arc::new(FailFinalListStore {
            inner: MvccCacher::new(),
            list_calls: AtomicUsize::new(0),
            failing_calls: 2..3,
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.workers = 0;
        cfg.ops_per_worker = 0;
        cfg.watches = 0;
        let report = run_http_linearizability(&cfg)
            .await
            .expect("a single transient final List failure must be retried");
        assert!(report.passed(), "{report:?}");
        server.shutdown().await;
    });
}

struct ImmediateEofWatch;
impl WatchCursor for ImmediateEofWatch {
    fn rev_has_more(&self) -> bool {
        false
    }
    fn is_closed(&self) -> bool {
        true
    }
    fn poll_event(&mut self, _cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        Poll::Ready(Err(StoreError::Transient("watch eof")))
    }
}

struct EofWatchStore(MvccCacher);
impl KvStore for EofWatchStore {
    type Watch = ImmediateEofWatch;
    fn current_revision(&self) -> Revision {
        self.0.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.0.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.0.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.0.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move { self.0.list_page(&p, a.as_deref(), limit, at).await }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.0.txn(req)
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.0.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.compact(rev)
    }
    fn subscribe(&self, _prefix: &[u8], _from_rev: Revision) -> Result<Self::Watch, StoreError> {
        Ok(ImmediateEofWatch)
    }
    fn watch_list(&self, _prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        Ok(ImmediateEofWatch)
    }
}

#[test]
fn p1_3_early_eof_watch_fails_with_incomplete_coverage() {
    rt().block_on(async {
        let server = bind_apiserver(EofWatchStore(MvccCacher::new())).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.watches = 1;
        cfg.watch_drain_timeout = Duration::from_secs(1);

        let report = run_http_linearizability(&cfg)
            .await
            .expect("driver should complete and report watch IncompleteCoverage");
        let errs = report
            .watch_validation
            .as_ref()
            .expect_err("HTTP 200 watch that EOFs with 0 events MUST NOT pass clean");
        assert!(
            errs.iter()
                .any(|v| v.kind == WatchViolationKind::IncompleteCoverage),
            "expected IncompleteCoverage, got {errs:?}"
        );
        // P2-5: sentinel_rv MUST be stamped onto every joined WatchStreamRecord
        // even when the stream exited early before drain announcement!
        assert_eq!(
            report.watches[0].required_fence_rv,
            Some(report.sentinel_rv),
            "early-EOF watch must still carry required_fence_rv = Some(sentinel_rv)"
        );
        assert!(!report.passed());
        // R5 finding 6: the SERVER ended this stream (with an ERROR event),
        // so the lost coverage is a proved violation and not the
        // inconclusive outcome reserved for a driver deadline.
        assert_eq!(report.watch_runs[0].end, WatchEnd::ServerError);
        assert!(!report.coverage_lost_to_driver_deadline());
        assert_eq!(report.verdict(), RunVerdict::Violation);

        server.shutdown().await;
    });
}

struct ReadOnlyAuthorizer {
    allow_seed_create: bool,
    creates_seen: AtomicUsize,
}

impl Authorizer for ReadOnlyAuthorizer {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
        match attrs.verb {
            "get" | "list" | "watch" => Decision::Allow,
            "create" if self.allow_seed_create => {
                if self.creates_seen.fetch_add(1, Ordering::SeqCst) == 0 {
                    Decision::Allow
                } else {
                    Decision::Deny("read-only worker account".to_owned())
                }
            }
            "delete" if self.allow_seed_create => Decision::Allow,
            _ => Decision::Deny("read-only account cannot mutate ConfigMaps".to_owned()),
        }
    }
}

#[test]
fn p1_10_read_only_403_account_fails_cleanly() {
    rt().block_on(async {
        // Case A: pure read-only account denied with 403 at seed creation.
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()).with_authorizer(
            ReadOnlyAuthorizer {
                allow_seed_create: false,
                creates_seen: AtomicUsize::new(0),
            },
        ));
        let server = ApiServer::new(pipeline)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.workers = 1;
        cfg.ops_per_worker = 6;
        cfg.watches = 1;
        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("403 read-only account MUST fail cleanly, never pass");
        let (err_kind, err) = (err.kind, err.to_string());
        assert!(
            err.contains("Forbidden") || err.contains("403") || err.contains("read-only"),
            "expected 403/Forbidden error, got: {err}"
        );
        assert_eq!(err_kind, DriverErrorKind::SeedWrite);
        server.shutdown().await;

        // Case B: seed succeeds, worker writes denied with 403 -> hard error (never Unknown!).
        let store = Arc::new(MvccCacher::new());
        let pipeline = Arc::new(
            ApiPipeline::new(SharedStore(Arc::clone(&store))).with_authorizer(ReadOnlyAuthorizer {
                allow_seed_create: true,
                creates_seen: AtomicUsize::new(0),
            }),
        );
        let server = ApiServer::new(pipeline)
            .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.workers = 2;
        cfg.ops_per_worker = 12;
        cfg.watches = 0;
        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("403 worker write MUST fail hard, never become Unknown");
        let (err_kind, err) = (err.kind, err.to_string());
        assert!(
            err.contains("hard write rejection")
                || err.contains("Forbidden")
                || err.contains("403"),
            "expected hard write rejection error, got: {err}"
        );
        assert_eq!(err_kind, DriverErrorKind::WorkerRejected);
        // Seed must also have been cleaned up on worker error!
        let remaining = store
            .list_page(b"/registry/configmaps/default/", None, 100, None)
            .await
            .unwrap();
        assert!(
            remaining.entries.is_empty(),
            "seed should be cleaned up after worker 403 failure"
        );
        server.shutdown().await;
    });
}

struct DuplicateListItemStore(MvccCacher);
impl KvStore for DuplicateListItemStore {
    type Watch = <MvccCacher as KvStore>::Watch;
    fn current_revision(&self) -> Revision {
        self.0.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.0.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.0.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.0.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move {
            let mut page = self.0.list_page(&p, a.as_deref(), limit, at).await?;
            // Duplicate the first ConfigMap entry in the list response!
            if p.starts_with(b"/registry/configmaps/") && !page.entries.is_empty() {
                let dup = page.entries[0].clone();
                page.entries.push(dup);
            }
            Ok(page)
        }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.0.txn(req)
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.0.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.0.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.0.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.0.watch_list(prefix)
    }
}

#[test]
fn p2_4_duplicate_list_items_rejected_instead_of_overwriting() {
    rt().block_on(async {
        let server = bind_apiserver(DuplicateListItemStore(MvccCacher::new())).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.watches = 0;

        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("duplicate ConfigMap in List response MUST be rejected");
        let (err_kind, err) = (err.kind, err.to_string());
        assert!(
            err.contains("duplicate ConfigMap"),
            "expected duplicate ConfigMap error, got: {err}"
        );
        assert_eq!(err_kind, DriverErrorKind::ProtocolViolation);

        server.shutdown().await;
    });
}

// ============================================================================
// 7. R3 Regression & Counterexample Reproducer Tests (P1-1, P1-7)
// ============================================================================

fn decode_stored_cm(bytes: &[u8]) -> (rk_api_core::ConfigMap, rk_client_api::ContentFormat) {
    let format = if bytes.starts_with(b"k8s\x00") {
        rk_client_api::ContentFormat::Protobuf
    } else {
        rk_client_api::ContentFormat::Json
    };
    let body = rk_client_api::EncodedBody {
        format,
        bytes: bytes.to_vec().into(),
    };
    let cm: rk_api_core::ConfigMap = decode_kube_message(&body).expect("decode stored ConfigMap");
    (cm, format)
}

fn encode_stored_cm(
    cm: &rk_api_core::ConfigMap,
    format: rk_client_api::ContentFormat,
) -> rk_store_api::Bytes {
    encode_kube_message(cm, format)
        .expect("encode stored ConfigMap")
        .bytes
}

/// Simulates a concurrent winner creating the exact same-nonce seed ConfigMap
/// AFTER the loser passes pre-flight collision check and right BEFORE the
/// loser's seed CREATE executes, so the loser hits definite `AlreadyExists`.
struct RaceSeedCollisionStore {
    inner: MvccCacher,
    winner_injected: AtomicBool,
    winner_uid: Mutex<Option<String>>,
    /// When set, the loser's own seed CREATE fails with an ambiguous
    /// `UncertainWrite` (without committing) instead of a definite
    /// `AlreadyExists`, so cleanup DOES run and must rely on the per-attempt
    /// marker to leave the winner's seed alone.
    loser_create_is_ambiguous: bool,
    /// ConfigMap List calls reaching the store, and that count at the moment
    /// the collision was injected. The driver stops at the failed seed, so
    /// every later List is a cleanup List.
    configmap_list_calls: AtomicUsize,
    list_calls_at_injection: AtomicUsize,
}

impl KvStore for RaceSeedCollisionStore {
    type Watch = <MvccCacher as KvStore>::Watch;
    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.inner.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        if prefix.starts_with(b"/registry/configmaps/") {
            self.configmap_list_calls.fetch_add(1, Ordering::SeqCst);
        }
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move { self.inner.list_page(&p, a.as_deref(), limit, at).await }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let inject = req.key.starts_with(b"/registry/configmaps/")
            && req.key.ends_with(b"seed")
            && matches!(req.expect, ExpectRev::Absent)
            && !self.winner_injected.swap(true, Ordering::SeqCst);
        async move {
            if inject {
                self.list_calls_at_injection.store(
                    self.configmap_list_calls.load(Ordering::SeqCst),
                    Ordering::SeqCst,
                );
                // Inject the winner's seed with the same run label/name but a
                // distinct UID and distinct per-attempt marker BEFORE the loser's
                // CREATE runs, so the loser hits definite `AlreadyExists`!
                let raw_bytes: &[u8] = match &req.op {
                    WriteOp::Put { value, .. } => value.as_ref(),
                    WriteOp::Delete | WriteOp::Check => b"{}",
                };
                let (mut cm, fmt) = decode_stored_cm(raw_bytes);
                cm.metadata.uid = "winner-uid-9999".to_owned();
                let anns = cm.metadata.annotations.get_or_insert_with(BTreeMap::new);
                anns.insert(
                    "rk-lincheck-attempt".to_owned(),
                    "winner-attempt-token".to_owned(),
                );
                // The winner is an independent run: its Create carries its
                // own nonce, it cannot know the loser's.
                anns.insert(
                    "rk-lincheck-create".to_owned(),
                    "00000000000000000000000000000001".to_owned(),
                );
                if let Some(d) = cm.data.as_mut() {
                    d.insert("v".to_owned(), "winner-seed-value".to_owned());
                }
                *self.winner_uid.lock().unwrap() = Some(cm.metadata.uid.clone());
                let winner_bytes = encode_stored_cm(&cm, fmt);
                let winner_req = TxnRequest::create(req.key.clone(), winner_bytes);
                let winner_out = self.inner.txn(winner_req).await?;
                assert!(
                    matches!(winner_out, TxnOutcome::Committed { .. }),
                    "winner seed inject must commit: {winner_out:?}"
                );
                if self.loser_create_is_ambiguous {
                    return Err(StoreError::UncertainWrite);
                }
            }
            self.inner.txn(req).await
        }
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

#[test]
fn r3_p1_1_same_nonce_seed_collision_does_not_delete_winner_seed() {
    rt().block_on(async {
        // Case 0: the loser's seed CREATE gets a definite `AlreadyExists`
        //         (cleanup is skipped outright).
        // Case 1: the loser's seed CREATE fails ambiguously, so cleanup runs and
        //         lists the winner's same-name, same-label seed. Nothing proves
        //         the loser created it, so it is left alone and reported.
        for (case, ambiguous) in [false, true].into_iter().enumerate() {
            let store = Arc::new(RaceSeedCollisionStore {
                inner: MvccCacher::new(),
                winner_injected: AtomicBool::new(false),
                winner_uid: Mutex::new(None),
                loser_create_is_ambiguous: ambiguous,
                configmap_list_calls: AtomicUsize::new(0),
                list_calls_at_injection: AtomicUsize::new(0),
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let url = format!("http://{}", server.local_addr());

            let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
            cfg.run_nonce_override = Some(format!("deadbeef000{case}"));
            cfg.workers = 1;
            cfg.ops_per_worker = 2;
            cfg.watches = 0;
            cfg.cleanup = true;
            cfg.ambiguous_create_wait = Duration::from_millis(300);

            let err = run_http_linearizability(&cfg)
                .await
                .expect_err("loser of a same-nonce seed collision MUST fail");
            // R5 findings 1 + 9: after the ambiguous seed create, cleanup
            // reports both what it could not resolve (its own create) and
            // what it found but cannot call its own (the winner's seed).
            match &err.cleanup_unconfirmed {
                None => assert!(!ambiguous, "case {case}: {err}"),
                Some(unconfirmed) => {
                    assert!(ambiguous, "case {case}: {err}");
                    assert_eq!(unconfirmed.unresolved_creates.len(), 1, "{unconfirmed}");
                    assert!(unconfirmed.unresolved_creates[0].ends_with("seed"));
                    assert_eq!(unconfirmed.unowned_objects.len(), 1, "{unconfirmed}");
                    let unowned = &unconfirmed.unowned_objects[0];
                    assert_eq!(unowned.uid, "winner-uid-9999");
                    assert!(!unowned.carries_attempt_marker);
                }
            }
            let (err_kind, err) = (err.kind, err.to_string());
            assert!(
                err.contains("did not commit cleanly"),
                "case {case}: expected seed commit failure, got: {err}"
            );
            assert_eq!(
                err.contains("AlreadyExists"),
                !ambiguous,
                "case {case}: unexpected seed outcome: {err}"
            );
            assert!(
                !err.contains("cleanup failed"),
                "case {case}: cleanup must not fail: {err}"
            );
            assert_eq!(err_kind, DriverErrorKind::SeedWrite);

            // R4 finding 11: a definite `AlreadyExists` skips cleanup
            // outright (no cleanup List reaches the store at all); the
            // ambiguous outcome does run cleanup, which lists the winner's
            // seed and still leaves it alone.
            let cleanup_lists = store.configmap_list_calls.load(Ordering::SeqCst)
                - store.list_calls_at_injection.load(Ordering::SeqCst);
            if ambiguous {
                assert!(
                    cleanup_lists > 0,
                    "case {case}: an ambiguous seed create must still run cleanup"
                );
            } else {
                assert_eq!(
                    cleanup_lists, 0,
                    "case {case}: a definite AlreadyExists must skip cleanup entirely"
                );
            }

            // Winner's seed MUST still exist untouched in the store!
            let remaining = store
                .inner
                .list_page(b"/registry/configmaps/default/", None, 100, None)
                .await
                .unwrap();
            assert_eq!(
                remaining.entries.len(),
                1,
                "case {case}: loser MUST NOT delete the winner's seed"
            );
            let (winner_cm, _) = decode_stored_cm(&remaining.entries[0].value);
            assert_eq!(winner_cm.metadata.uid, "winner-uid-9999");
            assert_eq!(
                store.winner_uid.lock().unwrap().as_deref(),
                Some("winner-uid-9999")
            );

            server.shutdown().await;
        }
    });
}

#[derive(Copy, Clone)]
enum BaselineCorruption {
    StaleListRv,
    WrongSeedValue,
}

struct CorruptBaselineListStore {
    inner: MvccCacher,
    mode: BaselineCorruption,
    list_calls: AtomicUsize,
}

impl KvStore for CorruptBaselineListStore {
    type Watch = <MvccCacher as KvStore>::Watch;
    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.inner.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let n = self.list_calls.fetch_add(1, Ordering::SeqCst);
        let mode = self.mode;
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move {
            let mut page = self.inner.list_page(&p, a.as_deref(), limit, at).await?;
            // Call 0: pre-flight list; Call 1: baseline quorum List!
            if n == 1 && p.starts_with(b"/registry/configmaps/") {
                match mode {
                    BaselineCorruption::StaleListRv => {
                        page.rev = Revision(page.rev.get().saturating_sub(1));
                    }
                    BaselineCorruption::WrongSeedValue => {
                        if let Some(entry) = page.entries.first_mut() {
                            let (mut cm, fmt) = decode_stored_cm(&entry.value);
                            if let Some(d) = cm.data.as_mut() {
                                d.insert("v".to_owned(), "CORRUPTED-SEED-VAL".to_owned());
                            }
                            entry.value = encode_stored_cm(&cm, fmt);
                        }
                    }
                }
            }
            Ok(page)
        }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        self.inner.txn(req)
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

#[test]
fn r3_p1_7_baseline_list_verifies_rv_floor_and_exact_seed_map() {
    rt().block_on(async {
        for mode in [
            BaselineCorruption::StaleListRv,
            BaselineCorruption::WrongSeedValue,
        ] {
            let store = Arc::new(CorruptBaselineListStore {
                inner: MvccCacher::new(),
                mode,
                list_calls: AtomicUsize::new(0),
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let url = format!("http://{}", server.local_addr());

            let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
            cfg.workers = 0;
            cfg.ops_per_worker = 0;
            cfg.watches = 0;
            cfg.cleanup = true;

            let err = run_http_linearizability(&cfg)
                .await
                .expect_err("corrupted baseline List MUST be rejected immediately");
            let (err_kind, err) = (err.kind, err.to_string());
            let want = match mode {
                BaselineCorruption::StaleListRv => "initial baseline list returned stale",
                BaselineCorruption::WrongSeedValue => "initial baseline list map mismatch",
            };
            assert!(
                err.contains(want),
                "expected {want:?} rejection, got: {err}"
            );
            assert_eq!(err_kind, DriverErrorKind::BaselineMismatch);
            // The driver's own seed was cleaned up again after the rejection.
            let remaining = store
                .inner
                .list_page(b"/registry/configmaps/default/", None, 100, None)
                .await
                .unwrap();
            assert!(remaining.entries.is_empty(), "seed must be cleaned up");

            server.shutdown().await;
        }
    });
}

/// P2-1 regression store: fails cleanup deletes either transiently (recovering on
/// retry with the same UID guard) or persistently (propagating cleanup error).
struct CleanupFaultStore {
    inner: MvccCacher,
    drain_seen: AtomicBool,
    fail_deletes_remaining: AtomicUsize,
}

impl KvStore for CleanupFaultStore {
    type Watch = <MvccCacher as KvStore>::Watch;
    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.inner.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move { self.inner.list_page(&p, a.as_deref(), limit, at).await }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        if req.key.ends_with(b"drain") {
            self.drain_seen.store(true, Ordering::SeqCst);
        }
        let is_cleanup_del =
            self.drain_seen.load(Ordering::SeqCst) && matches!(req.op, WriteOp::Delete);
        let should_fail = is_cleanup_del && {
            let mut dec = false;
            loop {
                let cur = self.fail_deletes_remaining.load(Ordering::SeqCst);
                if cur == 0 {
                    break;
                }
                if self
                    .fail_deletes_remaining
                    .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    dec = true;
                    break;
                }
            }
            dec
        };
        async move {
            if should_fail {
                return Err(StoreError::Transient("injected transient cleanup delete"));
            }
            self.inner.txn(req).await
        }
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

#[test]
fn r3_p2_1_cleanup_retries_transient_errors_and_propagates_persistent_failures() {
    rt().block_on(async {
        // Case A: 2 transient cleanup delete errors recover via UID-guarded retries.
        let transient_store = Arc::new(CleanupFaultStore {
            inner: MvccCacher::new(),
            drain_seen: AtomicBool::new(false),
            fail_deletes_remaining: AtomicUsize::new(2),
        });
        let srv1 = bind_apiserver(SharedStore(Arc::clone(&transient_store))).await;
        let mut cfg1 = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            srv1.local_addr()
        )));
        cfg1.workers = 0;
        cfg1.ops_per_worker = 0;
        cfg1.watches = 0;
        cfg1.cleanup = true;

        let rep = run_http_linearizability(&cfg1)
            .await
            .expect("transient cleanup delete failures MUST recover on retry");
        assert!(rep.passed());
        let rem = transient_store
            .inner
            .list_page(b"/registry/configmaps/default/", None, 100, None)
            .await
            .unwrap();
        assert!(rem.entries.is_empty(), "all owned objects must be deleted");
        srv1.shutdown().await;

        // Case B: persistent cleanup delete failures are propagated.
        let persistent_store = Arc::new(CleanupFaultStore {
            inner: MvccCacher::new(),
            drain_seen: AtomicBool::new(false),
            fail_deletes_remaining: AtomicUsize::new(100),
        });
        let srv2 = bind_apiserver(SharedStore(Arc::clone(&persistent_store))).await;
        let mut cfg2 = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            srv2.local_addr()
        )));
        cfg2.workers = 0;
        cfg2.ops_per_worker = 0;
        cfg2.watches = 0;
        cfg2.cleanup = true;

        // R4 finding 9: the failure is reported NEXT TO the completed
        // verdict, not instead of it.
        let rep = run_http_linearizability(&cfg2)
            .await
            .expect("a completed run keeps its verdict when cleanup fails");
        let cleanup_err = rep
            .cleanup_error
            .as_deref()
            .expect("persistent cleanup failure MUST be propagated");
        assert!(
            cleanup_err.contains("injected transient cleanup delete")
                || cleanup_err.contains("failed"),
            "unexpected cleanup error: {cleanup_err}"
        );
        assert!(rep.verdict_passed(), "verdict must survive: {rep:?}");
        assert!(!rep.passed(), "a failed cleanup is not a clean pass");
        srv2.shutdown().await;
    });
}

// ============================================================================
// 8. R4 Regression Tests (findings 1, 7, 8, 9)
// ============================================================================

const FOREIGN_UID: &str = "foreign-uid-4242";
const FOREIGN_VALUE: &str = "foreign-value";
const FOREIGN_MARKER: &str = "foreign-attempt-token";

/// When another client's object appears under one of the run's worker names.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ForeignObject {
    Never,
    /// Created at `<prefix>k0` after the pre-flight check, before any worker.
    AfterPreflight,
    /// Created at `<prefix>k0` right after a worker's Delete of the run's
    /// own `k0` commits (a same-named replacement).
    ReplacesFirstDeletedKey,
    /// Like `ReplacesFirstDeletedKey`, but the replacement is re-created
    /// from the deleted object's manifest: run label, attempt annotation,
    /// create nonce and value are all preserved; only the UID is new.
    ExactCopyReplacesFirstDeletedKey,
}

/// Programmable store for the R4 driver regressions.
struct R4Store {
    inner: MvccCacher,
    drain_seen: AtomicBool,
    /// Delay of every ConfigMap List once the drain sentinel is written.
    post_drain_list_delay: Duration,
    /// Cleanup deletes to answer with a CAS conflict although the object is
    /// unchanged (the server turns 16 of these into one HTTP 409).
    conflict_cleanup_deletes: AtomicUsize,
    /// Fail every cleanup delete.
    fail_cleanup_deletes: bool,
    foreign: ForeignObject,
    /// `(store key, revision)` of the injected foreign object.
    foreign_at: Mutex<Option<(Vec<u8>, Revision)>>,
    /// The object the latest committed Create of `k0` stored: the manifest an
    /// exact copy is re-created from (create nonce included).
    k0_created_as: Mutex<Option<Vec<u8>>>,
}

impl R4Store {
    fn new() -> Self {
        Self {
            inner: MvccCacher::new(),
            drain_seen: AtomicBool::new(false),
            post_drain_list_delay: Duration::ZERO,
            conflict_cleanup_deletes: AtomicUsize::new(0),
            fail_cleanup_deletes: false,
            foreign: ForeignObject::Never,
            foreign_at: Mutex::new(None),
            k0_created_as: Mutex::new(None),
        }
    }

    /// Writes another client's ConfigMap at `key`, shaped after `template`
    /// but with its own UID, value and attempt marker and WITHOUT the run
    /// label (so it stays outside the run's scoped Lists and watches and is
    /// reachable only by name, as a worker request would reach it).
    ///
    /// For [`ForeignObject::ExactCopyReplacesFirstDeletedKey`] everything
    /// but the UID is kept instead: the object is indistinguishable from the
    /// run's own by any label or annotation.
    async fn inject_foreign(&self, key: Vec<u8>, template: &[u8]) {
        let (mut cm, fmt) = decode_stored_cm(template);
        let name = String::from_utf8_lossy(&key)
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        cm.metadata.name = name;
        cm.metadata.uid = FOREIGN_UID.to_owned();
        if self.foreign != ForeignObject::ExactCopyReplacesFirstDeletedKey {
            cm.metadata.labels = None;
            cm.metadata
                .annotations
                .get_or_insert_with(BTreeMap::new)
                .insert("rk-lincheck-attempt".to_owned(), FOREIGN_MARKER.to_owned());
            cm.data
                .get_or_insert_with(BTreeMap::new)
                .insert("v".to_owned(), FOREIGN_VALUE.to_owned());
        }
        let out = self
            .inner
            .txn(TxnRequest::create(key.clone(), encode_stored_cm(&cm, fmt)))
            .await
            .expect("foreign create");
        let TxnOutcome::Committed { rev, .. } = out else {
            panic!("foreign object create must commit: {out:?}");
        };
        *self.foreign_at.lock().unwrap() = Some((key, rev));
    }

    fn take_cleanup_conflict(&self) -> bool {
        let mut left = self.conflict_cleanup_deletes.load(Ordering::SeqCst);
        while left > 0 {
            match self.conflict_cleanup_deletes.compare_exchange(
                left,
                left - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return true,
                Err(now) => left = now,
            }
        }
        false
    }
}

impl KvStore for R4Store {
    type Watch = <MvccCacher as KvStore>::Watch;
    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        async move { self.inner.get(&k, at).await }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let delay = if self.drain_seen.load(Ordering::SeqCst)
            && prefix.starts_with(b"/registry/configmaps/")
        {
            self.post_drain_list_delay
        } else {
            Duration::ZERO
        };
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            self.inner.list_page(&p, a.as_deref(), limit, at).await
        }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let is_configmap = req.key.starts_with(b"/registry/configmaps/");
        if is_configmap && req.key.ends_with(b"drain") {
            self.drain_seen.store(true, Ordering::SeqCst);
        }
        let post_drain = self.drain_seen.load(Ordering::SeqCst);
        let is_delete = matches!(req.op, WriteOp::Delete);
        let is_cleanup_delete = is_configmap && post_drain && is_delete;
        let not_yet_injected = self.foreign_at.lock().unwrap().is_none();
        let seed_create =
            is_configmap && req.key.ends_with(b"seed") && matches!(req.expect, ExpectRev::Absent);
        let inject_before =
            self.foreign == ForeignObject::AfterPreflight && not_yet_injected && seed_create;
        let inject_after = matches!(
            self.foreign,
            ForeignObject::ReplacesFirstDeletedKey
                | ForeignObject::ExactCopyReplacesFirstDeletedKey
        ) && not_yet_injected
            && is_configmap
            && !post_drain
            && is_delete
            && req.key.ends_with(b"-k0");
        async move {
            if inject_before {
                let template: Vec<u8> = match &req.op {
                    WriteOp::Put { value, .. } => value.to_vec(),
                    WriteOp::Delete | WriteOp::Check => panic!("seed create must be a Put"),
                };
                let mut key = req.key.to_vec();
                key.truncate(key.len() - b"seed".len());
                key.extend_from_slice(b"k0");
                self.inject_foreign(key, &template).await;
            }
            if is_cleanup_delete {
                if self.fail_cleanup_deletes {
                    return Err(StoreError::Transient("injected cleanup delete failure"));
                }
                if self.take_cleanup_conflict() {
                    let (current, rev) = self.inner.get(&req.key, None).await?;
                    return Ok(TxnOutcome::Conflict { rev, current });
                }
            }
            let key = req.key.to_vec();
            // The run's own object is the template of its replacement: as
            // stored now, or (exact copy) as it was created.
            let template = if inject_after {
                let stored = self
                    .inner
                    .get(&key, None)
                    .await?
                    .0
                    .map(|e| e.value.to_vec());
                if self.foreign == ForeignObject::ExactCopyReplacesFirstDeletedKey {
                    stored.and(self.k0_created_as.lock().unwrap().clone())
                } else {
                    stored
                }
            } else {
                None
            };
            let created_as = match &req.op {
                WriteOp::Put { value, .. }
                    if is_configmap
                        && key.ends_with(b"-k0")
                        && matches!(req.expect, ExpectRev::Absent) =>
                {
                    Some(value.to_vec())
                }
                _ => None,
            };
            let out = self.inner.txn(req).await?;
            if let (Some(created_as), TxnOutcome::Committed { .. }) = (created_as, &out) {
                *self.k0_created_as.lock().unwrap() = Some(created_as);
            }
            if let (Some(template), TxnOutcome::Committed { .. }) = (template, &out) {
                // Two worker Deletes can both reach this point; one injects.
                if self.foreign_at.lock().unwrap().is_none() {
                    self.inject_foreign(key, &template).await;
                }
            }
            Ok(out)
        }
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

async fn stored_configmaps(store: &R4Store) -> Vec<KvEntry> {
    store
        .inner
        .list_page(b"/registry/configmaps/default/", None, 1000, None)
        .await
        .unwrap()
        .entries
}

// R4 finding 1: neither a worker mutation nor cleanup may touch an object
// this attempt did not create, whether it appeared before the workers started
// or replaced one of the run's own objects mid-run.
#[test]
fn r4_p0_1_workers_and_cleanup_never_touch_an_object_the_attempt_does_not_own() {
    rt().block_on(async {
        for foreign in [
            ForeignObject::AfterPreflight,
            ForeignObject::ReplacesFirstDeletedKey,
        ] {
            let store = Arc::new(R4Store {
                foreign,
                ..R4Store::new()
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let url = format!("http://{}", server.local_addr());

            let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
            cfg.seed = 7;
            cfg.workers = 3;
            cfg.ops_per_worker = 40;
            cfg.key_count = 1;
            cfg.watches = 1;
            cfg.cleanup = true;

            // The run is contaminated by design, so its verdict is not the
            // subject here; it must complete without a driver error though.
            let report = run_http_linearizability(&cfg)
                .await
                .unwrap_or_else(|e| panic!("{foreign:?}: driver error: {e}"));
            assert!(
                report.op_counts.update > 0 && report.op_counts.delete > 0,
                "{foreign:?}: workload must issue updates and deletes: {:?}",
                report.op_counts
            );
            assert_eq!(report.cleanup_error, None, "{foreign:?}");
            // Outside the run's label scope: cleanup does not even see it.
            assert_eq!(report.cleanup_unconfirmed, None, "{foreign:?}");

            let (foreign_key, foreign_rev) =
                store.foreign_at.lock().unwrap().clone().unwrap_or_else(|| {
                    panic!("{foreign:?}: the foreign object was never injected")
                });
            let remaining = stored_configmaps(&store).await;
            assert_eq!(
                remaining.len(),
                1,
                "{foreign:?}: exactly the foreign object must remain, got {} entries",
                remaining.len()
            );
            let entry = &remaining[0];
            assert_eq!(entry.key.as_ref(), foreign_key.as_slice(), "{foreign:?}");
            assert_eq!(
                entry.mod_rev, foreign_rev,
                "{foreign:?}: the foreign object was rewritten"
            );
            let (cm, _) = decode_stored_cm(&entry.value);
            assert_eq!(cm.metadata.uid, FOREIGN_UID, "{foreign:?}");
            assert_eq!(
                cm.data
                    .as_ref()
                    .and_then(|d| d.get("v"))
                    .map(String::as_str),
                Some(FOREIGN_VALUE),
                "{foreign:?}"
            );
            assert_eq!(
                cm.metadata
                    .annotations
                    .as_ref()
                    .and_then(|a| a.get("rk-lincheck-attempt"))
                    .map(String::as_str),
                Some(FOREIGN_MARKER),
                "{foreign:?}: the attempt marker was stamped on a foreign object"
            );

            server.shutdown().await;
        }
    });
}

// R4 finding 1 (model half): a UID-guarded Delete that finds the key held by
// a later incarnation answers 409 on a correct server. The driver records
// which Deletes were guarded, and a clean run with one hot key (so guards go
// stale constantly) must still be accepted.
#[test]
fn r4_p0_1_uid_guarded_deletes_keep_a_clean_run_linearizable() {
    rt().block_on(async {
        let server = bind_apiserver(MvccCacher::new()).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.seed = 11;
        cfg.workers = 4;
        cfg.ops_per_worker = 60;
        cfg.key_count = 1;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Mixed;

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(report.passed(), "{:?}", report.porcupine);
        assert!(
            !report.incarnation_guards.is_empty(),
            "worker Deletes of owned keys must be UID-guarded"
        );
        // Taking preconditions only from owned observations must not starve
        // the workload of successful conditional writes.
        let count = |want: fn(&KvInput, &KvOutput) -> bool| {
            report
                .operations
                .iter()
                .filter(|op| want(&op.input, &op.output))
                .count()
        };
        let updated = count(|i, o| {
            matches!(i, KvInput::Update { .. }) && matches!(o, KvOutput::Updated { .. })
        });
        let deleted = count(|i, o| {
            matches!(i, KvInput::Delete { .. }) && matches!(o, KvOutput::Deleted { .. })
        });
        assert!(
            updated >= 5 && deleted >= 5,
            "updated={updated} deleted={deleted}: {:?}",
            report.op_counts
        );
        let guarded_conflicts = report
            .operations
            .iter()
            .filter(|op| {
                report.incarnation_guards.contains_key(&op.id)
                    && matches!(
                        (&op.input, &op.output),
                        (
                            KvInput::Delete {
                                precondition_rv: None,
                                ..
                            },
                            KvOutput::Conflict
                        )
                    )
            })
            .count();

        // The recorded guards are what make those Conflicts explicable: the
        // same history without them is rejected iff such a Conflict occurred.
        let model = |with_guards: bool| {
            let seed_key = report
                .operations
                .iter()
                .find_map(|op| match &op.output {
                    KvOutput::ListOk { items, .. } => {
                        items.keys().find(|k| k.ends_with("seed")).cloned()
                    }
                    _ => None,
                })
                .expect("seed key in a List");
            let seed_entry = report
                .watches
                .iter()
                .find_map(|w| w.initial_state.as_ref()?.get(&seed_key).cloned())
                .expect("seed entry in a watch baseline");
            let mut initial = BTreeMap::new();
            initial.insert(seed_key, seed_entry);
            let guards = if with_guards {
                report.incarnation_guards.clone()
            } else {
                BTreeMap::new()
            };
            KvModel::with_initial(report.initial_rv, initial)
                .with_incarnation_guards(guards)
                .with_observation_floors(report.observation_floors.clone())
                .with_delete_retry_budget(report.delete_retry_budget)
                .with_history_hints(&report.operations, &report.watches)
        };
        let with_guards =
            check_operations(&model(true), &report.operations, &CheckConfig::default());
        assert!(with_guards.is_linearizable(), "{with_guards:?}");
        let without = check_operations(&model(false), &report.operations, &CheckConfig::default());
        assert_eq!(
            without.is_illegal(),
            guarded_conflicts > 0,
            "guarded_conflicts={guarded_conflicts}: {without:?}"
        );

        server.shutdown().await;
    });
}

// R4 finding 7: the drain fence is announced as soon as the sentinel RV is
// known. A stream that already delivered the sentinel stops there and is not
// kept on any driver timer while a slow final List runs.
#[test]
fn r4_p1_7_slow_final_list_does_not_expire_a_fully_covered_watch() {
    rt().block_on(async {
        let store = Arc::new(R4Store {
            post_drain_list_delay: Duration::from_millis(2000),
            ..R4Store::new()
        });
        // No periodic bookmarks: after the sentinel the streams stay silent.
        let server = bind_apiserver_with_bookmarks(
            SharedStore(Arc::clone(&store)),
            Duration::from_secs(3600),
        )
        .await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.workers = 0;
        cfg.ops_per_worker = 0;
        cfg.watches = 2;
        cfg.watch_drain_timeout = Duration::from_millis(750);
        cfg.cleanup = false;

        let started = Instant::now();
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            started.elapsed() >= Duration::from_millis(2000),
            "the final List must have been delayed past the drain timeout"
        );
        for w in &report.watches {
            assert!(
                w.completed_cleanly,
                "watch {} covered the sentinel and must complete cleanly",
                w.label
            );
        }
        for run in &report.watch_runs {
            assert_eq!(run.end, WatchEnd::ReachedFence, "{run:?}");
            assert_eq!(run.segments, 1, "{run:?}");
        }
        assert!(
            report.watch_validation.is_ok(),
            "{:?}",
            report.watch_validation
        );
        assert!(report.passed());

        server.shutdown().await;
    });
}

// R4 finding 8: a cleanup 409 is proof of nothing by itself. The server also
// answers 409 after exhausting its CAS retries while the very same UID is
// still live; cleanup must look, retry with the same guard, and report
// exhaustion.
#[test]
fn r4_p1_8_cleanup_conflict_with_the_same_uid_still_live_is_retried_and_surfaced() {
    rt().block_on(async {
        let run = |conflicts: usize| async move {
            let store = Arc::new(R4Store {
                conflict_cleanup_deletes: AtomicUsize::new(conflicts),
                ..R4Store::new()
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
                "http://{}",
                server.local_addr()
            )));
            cfg.workers = 0;
            cfg.ops_per_worker = 0;
            cfg.watches = 0;
            cfg.cleanup = true;
            let report = run_http_linearizability(&cfg).await.expect("driver");
            let remaining = stored_configmaps(&store).await.len();
            server.shutdown().await;
            (report, remaining)
        };

        // 20 store-level conflicts: the first DELETE burns the server's 16
        // internal retries and answers 409 with the object untouched.
        let (report, remaining) = Box::pin(run(20)).await;
        assert_eq!(report.cleanup_error, None);
        assert!(report.passed());
        assert_eq!(
            remaining, 0,
            "a 409 with the same UID still live must be retried until the object is gone"
        );

        // Conflicts forever: cleanup gives up and says so; the verdict stays.
        let (report, remaining) = Box::pin(run(usize::MAX)).await;
        let cleanup_err = report
            .cleanup_error
            .as_deref()
            .expect("exhausted cleanup conflicts must be surfaced");
        assert!(
            cleanup_err.contains("409 Conflict while that UID is still live")
                && cleanup_err.contains("gave up"),
            "{cleanup_err}"
        );
        assert!(report.verdict_passed());
        assert!(!report.passed());
        assert_eq!(remaining, 2, "seed and drain sentinel are still stored");
    });
}

// R4 finding 9: a completed checker FAILURE survives a cleanup failure.
#[test]
fn r4_p1_9_cleanup_failure_never_discards_a_checker_failure() {
    rt().block_on(async {
        // The foreign object under a worker name makes the history
        // non-linearizable (the run observes a value nobody in it wrote).
        let store = Arc::new(R4Store {
            foreign: ForeignObject::AfterPreflight,
            fail_cleanup_deletes: true,
            ..R4Store::new()
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.seed = 7;
        cfg.workers = 2;
        cfg.ops_per_worker = 30;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.cleanup = true;

        let report = run_http_linearizability(&cfg)
            .await
            .expect("a completed run keeps its verdict when cleanup fails");
        assert!(
            report.porcupine.is_illegal(),
            "expected the checker failure to be preserved: {:?}",
            report.porcupine
        );
        let cleanup_err = report
            .cleanup_error
            .as_deref()
            .expect("cleanup failure must be reported alongside the verdict");
        assert!(
            cleanup_err.contains("injected cleanup delete failure")
                || cleanup_err.contains("failed"),
            "{cleanup_err}"
        );
        assert!(!report.verdict_passed());
        assert!(!report.passed());
        server.shutdown().await;

        // A run error keeps its kind and text; the cleanup failure is added.
        let store = Arc::new(R4Store {
            fail_cleanup_deletes: true,
            ..R4Store::new()
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.workers = 0;
        cfg.ops_per_worker = 0;
        cfg.watches = 0;
        let first = run_http_linearizability(&cfg).await.expect("first run");
        assert!(first.cleanup_error.is_some());
        // Same nonce again: the leftovers of the first run collide.
        cfg.run_nonce_override = Some(first.run_nonce.clone());
        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("leftover objects must be reported as a collision");
        assert_eq!(err.kind, DriverErrorKind::Collision);
        assert!(err.message.contains("pre-existing object collision"));
        server.shutdown().await;
    });
}

// ============================================================================
// 9. R5 Regression Tests (findings 1, 3, 6, 8, 9)
// ============================================================================

// R5 finding 1: another client re-creates one of the run's objects from its
// manifest, keeping the run label, the attempt annotation and the create
// nonce; the server gives the replacement a new UID. No marker distinguishes
// it from the run's own object, so only the UID-based ownership rule keeps
// workers and cleanup away from it.
#[test]
fn r5_p0_1_cleanup_never_adopts_a_replacement_that_copies_every_marker() {
    rt().block_on(async {
        let store = Arc::new(R4Store {
            foreign: ForeignObject::ExactCopyReplacesFirstDeletedKey,
            ..R4Store::new()
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.seed = 7;
        cfg.workers = 3;
        cfg.ops_per_worker = 40;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.cleanup = true;

        // The run is contaminated by design, so its verdict is not the
        // subject here; it must complete without a driver error though.
        let report = run_http_linearizability(&cfg)
            .await
            .unwrap_or_else(|e| panic!("driver error: {e}"));
        let (foreign_key, foreign_rev) = store
            .foreign_at
            .lock()
            .unwrap()
            .clone()
            .expect("the replacement was never injected");

        // The replacement is still stored, at the revision it was created at.
        let remaining = stored_configmaps(&store).await;
        assert_eq!(
            remaining.len(),
            1,
            "exactly the replacement must remain, got {} entries",
            remaining.len()
        );
        let entry = &remaining[0];
        assert_eq!(entry.key.as_ref(), foreign_key.as_slice());
        assert_eq!(entry.mod_rev, foreign_rev, "the replacement was rewritten");
        let (cm, _) = decode_stored_cm(&entry.value);
        assert_eq!(cm.metadata.uid, FOREIGN_UID);
        // It really does carry every marker of the run's own objects.
        let annotations = cm.metadata.annotations.clone().unwrap_or_default();
        assert!(annotations.contains_key("rk-lincheck-attempt"));
        assert!(annotations.contains_key("rk-lincheck-create"));
        assert_ne!(
            annotations.get("rk-lincheck-attempt").map(String::as_str),
            Some(FOREIGN_MARKER)
        );
        assert!(
            cm.metadata
                .labels
                .as_ref()
                .is_some_and(|l| l.contains_key("rk-lincheck-run"))
        );

        // Cleanup did its job on everything it owns and surfaced the object
        // it could not prove to be its own instead of deleting it.
        assert_eq!(report.cleanup_error, None);
        let unconfirmed = report
            .cleanup_unconfirmed
            .as_ref()
            .expect("the replacement must be reported");
        assert!(unconfirmed.unresolved_creates.is_empty(), "{unconfirmed}");
        assert_eq!(unconfirmed.unowned_objects.len(), 1, "{unconfirmed}");
        let unowned = &unconfirmed.unowned_objects[0];
        assert_eq!(unowned.uid, FOREIGN_UID);
        assert_eq!(unowned.name, cm.metadata.name);
        assert!(unowned.carries_attempt_marker);
        assert!(!report.passed());

        server.shutdown().await;
    });
}

/// Watch cursor of [`R5Store`].
struct R5Watch<W> {
    inner: W,
    withhold_drain_event: bool,
    /// Drop the first ADDED event of a worker key on this stream.
    drop_one_worker_added: bool,
}

impl<W: WatchCursor> WatchCursor for R5Watch<W> {
    fn rev_has_more(&self) -> bool {
        self.inner.rev_has_more()
    }
    fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }
    fn poll_event(&mut self, cx: &mut Context<'_>) -> Poll<Result<WatchEvent, StoreError>> {
        loop {
            let ev = match self.inner.poll_event(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(ev)) => ev,
            };
            if let WatchEvent::Added { entry } = &ev {
                let is_drain = entry.key.ends_with(b"drain");
                if self.withhold_drain_event && is_drain {
                    continue;
                }
                if self.drop_one_worker_added && !is_drain && !entry.key.ends_with(b"seed") {
                    self.drop_one_worker_added = false;
                    continue;
                }
            }
            return Poll::Ready(Ok(ev));
        }
    }
}

type DeleteRoundTicket = tokio::sync::oneshot::Sender<()>;

/// Programmable store for the R5 driver regressions.
struct R5Store {
    inner: MvccCacher,
    drain_seen: AtomicBool,
    /// Finding 3: every Delete txn of a key ending in `contended` first hands
    /// the test a ticket and waits until the test returns it.
    delete_rounds: Mutex<Option<tokio::sync::mpsc::Sender<DeleteRoundTicket>>>,
    /// Finding 6: never deliver the drain sentinel's ADDED event on a watch.
    withhold_drain_event: bool,
    /// Finding 6: every watch also drops its first worker-key ADDED event.
    drop_one_worker_added: bool,
    /// Finding 8: fail the next read of a worker key with the injected-fault
    /// marker, once.
    inject_one_get_fault: AtomicBool,
    injected_get_faults: AtomicUsize,
    /// Finding 8: fail every ConfigMap List after the drain sentinel with
    /// this reason.
    post_drain_list_error: Option<&'static str>,
    /// Finding 9: answer the first worker Create of `k0` with an ambiguous
    /// error WITHOUT committing it, and keep the request.
    hold_first_k0_create: bool,
    held_create: Mutex<Option<TxnRequest>>,
    create_was_held: AtomicBool,
    /// Finding 9: commit the held Create right after cleanup has deleted the
    /// seed (the last of the run's proven objects).
    commit_held_after_seed_delete: bool,
}

impl R5Store {
    fn new() -> Self {
        Self {
            inner: MvccCacher::new(),
            drain_seen: AtomicBool::new(false),
            delete_rounds: Mutex::new(None),
            withhold_drain_event: false,
            drop_one_worker_added: false,
            inject_one_get_fault: AtomicBool::new(false),
            injected_get_faults: AtomicUsize::new(0),
            post_drain_list_error: None,
            hold_first_k0_create: false,
            held_create: Mutex::new(None),
            create_was_held: AtomicBool::new(false),
            commit_held_after_seed_delete: false,
        }
    }

    /// Commits the held Create now, as a request that reached the store late.
    async fn commit_held(&self) -> Option<TxnOutcome> {
        let held = self.held_create.lock().unwrap().take()?;
        Some(self.inner.txn(held).await.expect("late commit"))
    }

    async fn stored(&self) -> Vec<KvEntry> {
        self.inner
            .list_page(b"/registry/configmaps/default/", None, 1000, None)
            .await
            .unwrap()
            .entries
    }
}

impl KvStore for R5Store {
    type Watch = R5Watch<<MvccCacher as KvStore>::Watch>;
    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }
    fn watch_progress_revision(&self) -> Revision {
        self.inner.watch_progress_revision()
    }
    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }
    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }
    fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> impl Future<Output = Result<(Option<KvEntry>, Revision), StoreError>> + Send {
        let k = key.to_vec();
        let is_worker_key = k.starts_with(b"/registry/configmaps/")
            && !k.ends_with(b"seed")
            && !k.ends_with(b"drain");
        let inject = is_worker_key && self.inject_one_get_fault.swap(false, Ordering::SeqCst);
        async move {
            if inject {
                self.injected_get_faults.fetch_add(1, Ordering::SeqCst);
                return Err(StoreError::Transient("injected transient_read"));
            }
            self.inner.get(&k, at).await
        }
    }
    fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> impl Future<Output = Result<ListPage, StoreError>> + Send {
        let fail = if self.drain_seen.load(Ordering::SeqCst)
            && prefix.starts_with(b"/registry/configmaps/")
        {
            self.post_drain_list_error
        } else {
            None
        };
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move {
            if let Some(reason) = fail {
                return Err(StoreError::Transient(reason));
            }
            self.inner.list_page(&p, a.as_deref(), limit, at).await
        }
    }
    fn txn(&self, req: TxnRequest) -> impl Future<Output = Result<TxnOutcome, StoreError>> + Send {
        let is_configmap = req.key.starts_with(b"/registry/configmaps/");
        let is_create = matches!(req.expect, ExpectRev::Absent);
        let is_delete = matches!(req.op, WriteOp::Delete);
        if is_configmap && is_create && req.key.ends_with(b"drain") {
            self.drain_seen.store(true, Ordering::SeqCst);
        }
        let post_drain = self.drain_seen.load(Ordering::SeqCst);
        let round_tx = if is_configmap && is_delete && req.key.ends_with(b"contended") {
            self.delete_rounds.lock().unwrap().clone()
        } else {
            None
        };
        let hold = self.hold_first_k0_create
            && is_configmap
            && is_create
            && !post_drain
            && req.key.ends_with(b"-k0")
            && !self.create_was_held.swap(true, Ordering::SeqCst);
        let commit_held_after = self.commit_held_after_seed_delete
            && is_configmap
            && is_delete
            && post_drain
            && req.key.ends_with(b"seed");
        async move {
            if let Some(round_tx) = round_tx {
                let (ticket, returned) = tokio::sync::oneshot::channel();
                if round_tx.send(ticket).await.is_ok() {
                    drop(returned.await);
                }
            }
            if hold {
                *self.held_create.lock().unwrap() = Some(req);
                return Err(StoreError::UncertainWrite);
            }
            let out = self.inner.txn(req).await?;
            if commit_held_after && matches!(out, TxnOutcome::Committed { .. }) {
                let late = self.commit_held().await;
                assert!(
                    matches!(late, Some(TxnOutcome::Committed { .. })),
                    "the held Create must commit once the name is free: {late:?}"
                );
            }
            Ok(out)
        }
    }
    fn batch_txn(
        &self,
        req: BatchTxnRequest,
    ) -> impl Future<Output = Result<BatchTxnResponse, StoreError>> + Send {
        self.inner.batch_txn(req)
    }
    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }
    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        Ok(R5Watch {
            inner: self.inner.subscribe(prefix, from_rev)?,
            withhold_drain_event: self.withhold_drain_event,
            drop_one_worker_added: self.drop_one_worker_added,
        })
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        Ok(R5Watch {
            inner: self.inner.watch_list(prefix)?,
            withhold_drain_event: self.withhold_drain_event,
            drop_one_worker_added: self.drop_one_worker_added,
        })
    }
}

// R5 finding 3: the RustKube API server answers 409 to a Delete whose UID
// precondition still holds once its read-then-CAS loop has lost
// `DEFAULT_DELETE_RETRY_BUDGET` rounds in a row. Here every round of a real
// request loses to a real overlapping Update; the recorded history must be
// accepted with the server's budget, and rejected for a server declared to
// retry without bound.
#[test]
fn r5_p0_3_real_retry_exhaustion_409_is_accepted_only_with_its_overlapping_writes() {
    rt().block_on(async {
        let (round_tx, mut round_rx) = tokio::sync::mpsc::channel(1);
        let store = Arc::new(R5Store {
            delete_rounds: Mutex::new(Some(round_tx)),
            ..R5Store::new()
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let client = TargetConfig::plain_url(format!("http://{}", server.local_addr()))
            .build_client(WirePreference::JsonOnly)
            .unwrap();
        let ctx = RequestContext::default();
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let name = "r5-contended";
        let target =
            ObjectRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default", name);
        let epoch = Instant::now();
        let now = || u64::try_from(epoch.elapsed().as_nanos()).unwrap();
        let json = rk_client_api::ContentFormat::Json;
        let mut ops: Vec<Operation<KvInput, KvOutput>> = Vec::new();
        let mut record = |input: KvInput, call: u64, output: KvOutput, return_: u64| {
            let id = ops.len();
            ops.push(Operation {
                id,
                client_id: id,
                input,
                call,
                output,
                return_,
            });
            id
        };

        let call = now();
        let created_raw = client
            .create(
                &ctx,
                &col,
                encode_kube_message(&make_cm(name, "v0", None), json).unwrap(),
                &CreateOptions::default(),
            )
            .await
            .unwrap();
        let created: rk_api_core::ConfigMap = decode_kube_message(&created_raw.body).unwrap();
        let uid = created.metadata.uid.clone();
        let rv0: u64 = created.metadata.resource_version.parse().unwrap();
        record(
            KvInput::Create {
                key: name.to_owned(),
                value: "v0".to_owned(),
            },
            call,
            KvOutput::Created { rv: rv0 },
            now(),
        );

        // The Delete names only the UID it saw at `rv0`.
        let delete_call = now();
        let mut delete_task = {
            let client = client.clone();
            let ctx = ctx.clone();
            let target = target.clone();
            let uid = uid.clone();
            tokio::spawn(async move {
                let opts = DeleteOptions {
                    preconditions: Some(Box::new(rk_api_meta::Preconditions {
                        uid: Some(uid),
                        ..rk_api_meta::Preconditions::default()
                    })),
                    ..DeleteOptions::default()
                };
                client.delete(&ctx, &target, &opts).await.map(|_| ())
            })
        };
        // Each time the server is about to CAS the delete, a real Update of
        // the same object commits first.
        let mut rv = rv0;
        let mut rounds = 0usize;
        let delete_result = loop {
            tokio::select! {
                done = &mut delete_task => break done.expect("delete task"),
                ticket = round_rx.recv() => {
                    let ticket = ticket.expect("store alive");
                    rounds += 1;
                    let value = format!("v{rounds}");
                    let call = now();
                    let updated_raw = client
                        .update(
                            &ctx,
                            &target,
                            encode_kube_message(&make_cm(name, &value, Some(rv)), json).unwrap(),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("overlapping update");
                    let updated: rk_api_core::ConfigMap =
                        decode_kube_message(&updated_raw.body).unwrap();
                    assert_eq!(updated.metadata.uid, uid);
                    let new_rv: u64 = updated.metadata.resource_version.parse().unwrap();
                    record(
                        KvInput::Update {
                            key: name.to_owned(),
                            expected_rv: rv,
                            value,
                        },
                        call,
                        KvOutput::Updated { rv: new_rv },
                        now(),
                    );
                    rv = new_rv;
                    ticket.send(()).expect("store waits for its ticket");
                }
            }
        };
        let delete_return = now();
        let err = delete_result.expect_err("the server must give up with 409");
        assert!(err.is_conflict(), "{err}");
        // This pins the model's default to the server's actual retry budget.
        assert_eq!(rounds, DEFAULT_DELETE_RETRY_BUDGET);
        let delete_id = record(
            KvInput::Delete {
                key: name.to_owned(),
                precondition_rv: None,
            },
            delete_call,
            KvOutput::Conflict,
            delete_return,
        );

        // The very same incarnation is still live: its UID precondition held
        // throughout.
        let call = now();
        let got_raw = client
            .get(&ctx, &target, &GetOptions::default())
            .await
            .unwrap();
        let got: rk_api_core::ConfigMap = decode_kube_message(&got_raw.body).unwrap();
        assert_eq!(got.metadata.uid, uid);
        assert_eq!(got.metadata.resource_version, rv.to_string());
        record(
            KvInput::Get {
                key: name.to_owned(),
                mode: GetRvMode::Quorum,
            },
            call,
            KvOutput::Found {
                value: format!("v{rounds}"),
                rv,
            },
            now(),
        );
        server.shutdown().await;

        let check = |budget: Option<usize>| {
            let mut model = KvModel::with_initial(rv0 - 1, BTreeMap::new())
                .with_incarnation_guards([(delete_id, rv0)].into());
            if let Some(budget) = budget {
                model = model.with_delete_retry_budget(budget);
            }
            let model = model.with_history_hints(&ops, &[]);
            check_operations(&model, &ops, &CheckConfig::default())
        };
        let res = check(None);
        assert!(
            res.is_linearizable(),
            "a 409 after {rounds} lost CAS rounds is what this server does: {res:?}"
        );
        // A server that retries without bound (stock kube-apiserver) cannot
        // produce this history.
        let res = check(Some(0));
        assert!(res.is_illegal(), "{res:?}");
        // Nor can a server with a larger budget than the writes that overlap.
        let res = check(Some(rounds + 1));
        assert!(res.is_illegal(), "{res:?}");
    });
}

// R5 finding 6: a healthy watch that goes quiet stays available. The server
// ends each watch request at its `timeoutSeconds`; the driver resumes from
// the last resourceVersion, and the stream still validates end to end.
#[test]
fn r5_p1_6_quiet_watch_is_resumed_across_server_timeouts_and_stays_covered() {
    rt().block_on(async {
        // No periodic bookmarks: during the quiet period the streams carry
        // nothing at all.
        let server =
            bind_apiserver_with_bookmarks(MvccCacher::new(), Duration::from_secs(3600)).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.seed = 5;
        cfg.workers = 2;
        cfg.ops_per_worker = 15;
        cfg.key_count = 2;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Mixed;
        cfg.watch_timeout_seconds = 1;
        cfg.quiet_before_drain = Duration::from_millis(2500);
        // The deadline for delivering the sentinel is far shorter than the
        // quiet period: it must not start before the sentinel exists.
        cfg.watch_drain_timeout = Duration::from_millis(1500);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            report.watch_validation.is_ok(),
            "{:?}",
            report.watch_validation
        );
        assert!(report.passed(), "{:?}", report.porcupine);
        assert_eq!(report.verdict(), RunVerdict::Passed);
        assert_eq!(report.watch_runs.len(), 2);
        for run in &report.watch_runs {
            assert_eq!(run.end, WatchEnd::ReachedFence, "{run:?}");
            assert!(
                run.segments >= 2,
                "the server ended this watch at least once during the quiet period: {run:?}"
            );
        }
        // Every stream delivered the sentinel, after the join(s).
        for w in &report.watches {
            assert!(w.completed_cleanly, "{}", w.label);
            assert!(w.events.iter().any(|e| e.rv == report.sentinel_rv));
        }
        server.shutdown().await;
    });
}

// R5 finding 6: a stream that is open and silent when the drain deadline
// expires has lost coverage to the driver's own deadline. That is
// inconclusive, not a violation; anything the stream itself proves wrong
// stays a violation.
#[test]
fn r5_p1_6_coverage_lost_to_the_drain_deadline_is_inconclusive_not_a_violation() {
    rt().block_on(async {
        let run = |drop_one_worker_added: bool| async move {
            let store = Arc::new(R5Store {
                withhold_drain_event: true,
                drop_one_worker_added,
                ..R5Store::new()
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
                "http://{}",
                server.local_addr()
            )));
            cfg.seed = 9;
            cfg.workers = 1;
            cfg.ops_per_worker = 20;
            cfg.watches = 1;
            cfg.watch_drain_timeout = Duration::from_millis(600);
            let report = run_http_linearizability(&cfg).await.expect("driver");
            server.shutdown().await;
            report
        };

        // Silent stream: nothing distinguishes a withheld sentinel from a
        // slow one.
        let report = run(false).await;
        assert!(report.porcupine.is_linearizable(), "{:?}", report.porcupine);
        assert_eq!(report.watch_runs[0].end, WatchEnd::DriverDeadline);
        let violations = report
            .watch_validation
            .as_ref()
            .expect_err("the stream never covered the sentinel");
        assert!(
            violations
                .iter()
                .all(|v| v.kind == WatchViolationKind::IncompleteCoverage),
            "{violations:?}"
        );
        assert!(report.coverage_lost_to_driver_deadline());
        assert!(report.proved_watch_violations().is_empty());
        assert_eq!(report.verdict(), RunVerdict::Inconclusive);
        assert!(!report.verdict_passed() && !report.passed());

        // The same deadline, on a stream that ALSO skipped an event it then
        // moved past: that omission is proved by the stream itself, and one
        // proved violation decides the run whatever the deadline cost.
        let report = run(true).await;
        assert_eq!(report.watch_runs[0].end, WatchEnd::DriverDeadline);
        assert!(report.coverage_lost_to_driver_deadline());
        let proved = report.proved_watch_violations();
        assert!(
            proved
                .iter()
                .any(|v| v.kind == WatchViolationKind::MissedEvent),
            "{:?}",
            report.watch_validation
        );
        assert!(
            proved
                .iter()
                .all(|v| v.kind != WatchViolationKind::IncompleteCoverage),
            "{proved:?}"
        );
        assert_eq!(report.verdict(), RunVerdict::Violation);
    });
}

// R5 finding 8: an injected fault explains a failure only when it hit the
// request that failed. Here one read fault is injected into an unrelated
// worker request, and later the final List (a step injected faults CAN
// break) fails for a different reason.
#[test]
fn r5_p1_8_a_fault_elsewhere_in_the_attempt_does_not_excuse_a_failing_step() {
    rt().block_on(async {
        let run = |final_list_error: &'static str| async move {
            let store = Arc::new(R5Store {
                inject_one_get_fault: AtomicBool::new(true),
                post_drain_list_error: Some(final_list_error),
                ..R5Store::new()
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
                "http://{}",
                server.local_addr()
            )));
            cfg.seed = 21;
            cfg.workers = 2;
            cfg.ops_per_worker = 20;
            cfg.key_count = 2;
            cfg.watches = 1;
            let err = run_http_linearizability(&cfg)
                .await
                .expect_err("the final List fails on every attempt");
            server.shutdown().await;
            (err, store.injected_get_faults.load(Ordering::SeqCst))
        };

        // The reviewer's case. An attempt-wide rule ("the step can be broken
        // by a fault, and a read fault fired during the attempt") holds here
        // and would retry; the failing request itself carries no fault.
        let (err, injected_reads) = run("backend unavailable").await;
        assert_eq!(err.kind, DriverErrorKind::FinalRead);
        assert_eq!(injected_reads, 1, "the unrelated read fault must have fired");
        assert!(err.message.contains("backend unavailable"), "{err}");
        let why = classify_driver_failure(&err)
            .expect_err("a failure nobody injected must not be retried");
        assert!(
            why.contains("no fault injected into it explains"),
            "{why}"
        );

        // Control: the same step failing BECAUSE of an injected fault.
        let (err, injected_reads) = run("injected transient_read").await;
        assert_eq!(err.kind, DriverErrorKind::FinalRead);
        assert_eq!(injected_reads, 1);
        let class = classify_driver_failure(&err).expect("an injected failure is retried");
        assert!(class.contains("injected transient_read"), "{class}");

        // A step no injected fault can break is never retried, whatever its
        // error text says.
        let rejected = DriverError {
            kind: DriverErrorKind::WorkerRejected,
            message: "hard read rejection: injected transient_read".to_owned(),
            cleanup_error: None,
            cleanup_unconfirmed: None,
        };
        assert!(classify_driver_failure(&rejected).is_err());
        // Cleanup failures follow the same per-request rule, part by part.
        assert!(
            classify_cleanup_failure("cleanup list failed: unavailable: injected transient_read")
                .is_ok()
        );
        assert!(
            classify_cleanup_failure(
                "delete \"k\" (uid=u) answered 409 Conflict while that UID is still live: conflict"
            )
            .is_err()
        );
        assert!(
            classify_cleanup_failure(
                "cleanup list failed: injected transient_read; delete \"k\" (uid=u) failed: forbidden"
            )
            .is_err()
        );
        let mut with_cleanup = err.clone();
        with_cleanup.cleanup_error = Some("delete \"k\" (uid=u) failed: forbidden".to_owned());
        assert!(classify_driver_failure(&with_cleanup).is_err());
    });
}

// R5 finding 9: a Create whose response was lost may commit after the final
// List and after cleanup has looked. Cleanup tracks it: a commit inside its
// bounded wait is witnessed, proven and removed; one that has not happened by
// then is reported as unresolved instead of being passed off as a clean
// server.
#[test]
fn r5_p1_9_ambiguous_create_committing_late_is_tracked_through_cleanup() {
    rt().block_on(async {
        for commits_during_cleanup in [true, false] {
            let store = Arc::new(R5Store {
                hold_first_k0_create: true,
                commit_held_after_seed_delete: commits_during_cleanup,
                ..R5Store::new()
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
                "http://{}",
                server.local_addr()
            )));
            cfg.seed = 3;
            cfg.workers = 2;
            cfg.ops_per_worker = 20;
            cfg.key_count = 1;
            cfg.watches = 2;
            cfg.ambiguous_create_wait = if commits_during_cleanup {
                Duration::from_secs(10)
            } else {
                Duration::from_millis(300)
            };

            let started = Instant::now();
            let report = run_http_linearizability(&cfg)
                .await
                .unwrap_or_else(|e| panic!("commits_during_cleanup={commits_during_cleanup}: {e}"));
            assert!(
                store.create_was_held.load(Ordering::SeqCst),
                "the workload must issue a Create of k0"
            );
            // The checker verdict is computed before cleanup and kept.
            assert!(
                report.verdict_passed(),
                "commits_during_cleanup={commits_during_cleanup}: {:?} / {:?}",
                report.porcupine,
                report.watch_validation
            );
            assert_eq!(report.cleanup_error, None);

            if commits_during_cleanup {
                // Witnessed on the watch cleanup opened, proven by its create
                // nonce, deleted by UID; the wait ended as soon as it resolved.
                assert_eq!(report.cleanup_unconfirmed, None);
                assert!(report.passed());
                assert!(store.held_create.lock().unwrap().is_none());
                assert_eq!(
                    store.stored().await.len(),
                    0,
                    "the late object must be removed"
                );
                assert!(
                    started.elapsed() < Duration::from_secs(8),
                    "cleanup must stop waiting once the create is resolved"
                );
            } else {
                let unconfirmed = report
                    .cleanup_unconfirmed
                    .as_ref()
                    .expect("an unresolved create must be reported");
                assert_eq!(unconfirmed.unresolved_creates.len(), 1, "{unconfirmed}");
                assert!(unconfirmed.unresolved_creates[0].ends_with("-k0"));
                assert!(unconfirmed.unowned_objects.is_empty(), "{unconfirmed}");
                assert!(
                    !report.passed(),
                    "an unconfirmed cleanup is not a clean pass"
                );
                // Nothing is stored yet; the request then commits, exactly
                // the leftover the report warned about.
                assert_eq!(store.stored().await.len(), 0);
                let late = store.commit_held().await;
                assert!(
                    matches!(late, Some(TxnOutcome::Committed { .. })),
                    "{late:?}"
                );
                let leftover = store.stored().await;
                assert_eq!(leftover.len(), 1);
                assert!(leftover[0].key.ends_with(b"-k0"));
            }
            server.shutdown().await;
        }
    });
}
