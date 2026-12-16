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
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation,
    clippy::print_stderr
)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::future::Future;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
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
    CleanupUnconfirmed, DriverConfig, DriverError, DriverErrorKind, RunVerdict, TargetConfig,
    UnownedObject, UnresolvedCreate, WatchEnd, WireMode, run_http_linearizability,
};
use rk_dst::kv_model::{GetRvMode, KvInput, KvModel, KvOutput, LiveEntry};
use rk_dst::porcupine::{CheckConfig, CheckResult, Operation, check_operations};
use rk_dst::watch_validator::{
    RecordedWatchEvent, WatchEventKind, WatchStreamRecord, WatchValidator, WatchViolationKind,
};
use rk_dst::{
    DstConfig, DstCtx, DstRng, Fault, FaultPlan, FaultPoint, SimClock, SimKvStore, Sweep,
    TestStore, Trace, yield_now,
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

async fn bind_apiserver(store: TestStore) -> ServerHandle {
    bind_apiserver_with_bookmarks(store, Duration::from_millis(120)).await
}

async fn bind_apiserver_with_bookmarks(
    store: TestStore,
    bookmark_interval: Duration,
) -> ServerHandle {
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
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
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
    /// Exact `rk-lincheck-create` nonces of Create requests hit by an injected
    /// write fault (`WriteNotCommitted` or `CommittedThenError`) (R6 finding 11).
    injected_create_nonces: Mutex<BTreeSet<String>>,
    /// Exact `(name, uid, rk-lincheck-create nonce)` tuples of Create requests
    /// that actually committed before being converted to `UncertainWrite`
    /// (R6 findings 1 & 11, R7 P1-15).
    committed_then_error_creates: Mutex<BTreeSet<(String, String, String)>>,
}

impl<S> FaultInjectingStore<S> {
    fn new(inner: S, rng: DstRng, plan: FaultPlan, trace: Trace) -> Self {
        Self {
            inner,
            state: Mutex::new((rng, plan, trace)),
            drain_seen: AtomicBool::new(false),
            worker_committed_then_error: AtomicUsize::new(0),
            injected_create_nonces: Mutex::new(BTreeSet::new()),
            committed_then_error_creates: Mutex::new(BTreeSet::new()),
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

    fn injected_create_nonces(&self) -> BTreeSet<String> {
        self.injected_create_nonces.lock().unwrap().clone()
    }

    fn committed_then_error_creates(&self) -> BTreeSet<(String, String, String)> {
        self.committed_then_error_creates.lock().unwrap().clone()
    }
}

fn extract_create_identity(req: &TxnRequest) -> Option<(String, String, String)> {
    if !matches!(req.expect, ExpectRev::Absent) {
        return None;
    }
    let WriteOp::Put { value, .. } = &req.op else {
        return None;
    };
    let (cm, _) = decode_stored_cm(value);
    if cm.metadata.name.is_empty() || cm.metadata.uid.is_empty() {
        return None;
    }
    let nonce = cm
        .metadata
        .annotations
        .as_ref()?
        .get("rk-lincheck-create")?
        .clone();
    Some((cm.metadata.name, cm.metadata.uid, nonce))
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
        let create_identity = if is_configmap && !is_sentinel && in_worker_traffic {
            extract_create_identity(&req)
        } else {
            None
        };
        let fault = if is_configmap && !is_sentinel && in_worker_traffic {
            self.take_fault(FaultPoint::Write, Some(&req.key))
        } else {
            None
        };
        async move {
            match fault {
                Some(Fault::WriteNotCommitted) => {
                    if let Some((_, _, nonce)) = create_identity {
                        self.injected_create_nonces.lock().unwrap().insert(nonce);
                    }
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
                        if let Some((name, uid, nonce)) = create_identity {
                            self.injected_create_nonces
                                .lock()
                                .unwrap()
                                .insert(nonce.clone());
                            self.committed_then_error_creates
                                .lock()
                                .unwrap()
                                .insert((name, uid, nonce));
                        }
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

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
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

/// Decides whether a [`CleanupUnconfirmed`] report is completely explained by
/// injected faults on the exact failing Create requests (R6 finding 11).
///
/// **Acceptance condition:**
/// - Every [`UnresolvedCreate`] carries its own exact `create_nonce` (never
///   deduplicated by object name), AND that exact nonce must have been hit by
///   an injected write fault recorded by [`FaultInjectingStore`] (and when
///   `ops` is supplied, its recorded `op_id` must match a `Create` with
///   `Unknown`).
/// - Every [`UnownedObject`] must carry this attempt's marker AND a
///   `create_nonce` that suffered `CommittedThenError` (which committed in the
///   store without returning an HTTP Create response, so Finding 1 forbids
///   deleting it).
fn classify_cleanup_unconfirmed(
    unconfirmed: &CleanupUnconfirmed,
    injected_create_nonces: &BTreeSet<String>,
    committed_then_error_creates: &BTreeSet<(String, String, String)>,
    ops: Option<&[Operation<KvInput, KvOutput>]>,
) -> Result<(), String> {
    for u in &unconfirmed.unresolved_creates {
        if !injected_create_nonces.contains(&u.create_nonce) {
            return Err(format!(
                "unresolved create {:?} (nonce={}, op_id={:?}, detail={:?}) was not hit by an injected write fault",
                u.key, u.create_nonce, u.op_id, u.detail
            ));
        }
        if let (Some(ops), Some(op_id)) = (ops, u.op_id) {
            let Some(op) = ops.iter().find(|o| o.id == op_id) else {
                return Err(format!(
                    "unresolved create {:?} (nonce={}) references missing op_id={op_id}",
                    u.key, u.create_nonce
                ));
            };
            let matches_op = matches!(&op.input, KvInput::Create { key, .. } if key == &u.key)
                && matches!(&op.output, KvOutput::Unknown { .. });
            if !matches_op {
                return Err(format!(
                    "unresolved create {:?} (nonce={}) does not match recorded op {op:?}",
                    u.key, u.create_nonce
                ));
            }
        }
    }
    for obj in &unconfirmed.unowned_objects {
        let Some(nonce) = obj.create_nonce.as_deref() else {
            return Err(format!(
                "unowned object {:?} (uid={}) has no create_nonce and cannot be attributed to CommittedThenError",
                obj.name, obj.uid
            ));
        };
        let exact = (obj.name.clone(), obj.uid.clone(), nonce.to_owned());
        if !obj.carries_attempt_marker || !committed_then_error_creates.contains(&exact) {
            return Err(format!(
                "unowned object {:?} (uid={}, nonce={nonce}) does not match any injected CommittedThenError Create (name, uid, nonce)",
                obj.name, obj.uid
            ));
        }
    }
    Ok(())
}

/// Verifies that every surviving object in the backing store matches BOTH
/// `cleanup_unconfirmed.unowned_objects` AND an exact `(name, uid, nonce)`
/// recorded by `FaultInjectingStore` at `CommittedThenError` fault injection
/// (R7 P1-15, R8 P1-12).
fn verify_leftover_entries(
    leftover_entries: &[rk_store_api::KvEntry],
    cleanup_unconfirmed: Option<&CleanupUnconfirmed>,
    committed_creates: &BTreeSet<(String, String, String)>,
) -> Result<(), String> {
    let expected_unowned: BTreeSet<(String, String, Option<String>)> = cleanup_unconfirmed
        .map(|u| {
            u.unowned_objects
                .iter()
                .map(|o| (o.name.clone(), o.uid.clone(), o.create_nonce.clone()))
                .collect()
        })
        .unwrap_or_default();
    let actual_leftover: BTreeSet<(String, String, Option<String>)> = leftover_entries
        .iter()
        .map(|e| {
            let (cm, _) = decode_stored_cm(&e.value);
            let nonce = cm
                .metadata
                .annotations
                .as_ref()
                .and_then(|a| a.get("rk-lincheck-create"))
                .cloned();
            (cm.metadata.name, cm.metadata.uid, nonce)
        })
        .collect();
    if actual_leftover != expected_unowned {
        return Err(format!(
            "leftover stored objects differ from accounted unowned objects: actual={actual_leftover:?}, expected={expected_unowned:?}"
        ));
    }
    for (name, uid, nonce_opt) in &actual_leftover {
        let nonce = nonce_opt.as_deref().unwrap_or("");
        if !committed_creates.contains(&(name.clone(), uid.clone(), nonce.to_owned())) {
            return Err(format!(
                "leftover stored object ({name:?}, uid={uid}, nonce={nonce:?}) was NOT committed by an injected CommittedThenError Create"
            ));
        }
    }
    Ok(())
}

/// Decides whether a driver failure may be retried by the fault-injection
/// test: `Ok(class)` iff the step that failed is one an injected fault can
/// break, the error of that very step names the injected fault, any
/// `cleanup_error` or `cleanup_unconfirmed` carried by the error is also
/// explained per-request by injected faults, AND when cleanup reported success
/// (`e.cleanup_error.is_none()`), `leftover_entries` contains zero unreported
/// stored survivors (R6 finding 11, R7 P1-15, R8 P1-12).
fn classify_driver_failure(
    e: &DriverError,
    injected_create_nonces: &BTreeSet<String>,
    committed_then_error_creates: &BTreeSet<(String, String, String)>,
    leftover_entries: &[rk_store_api::KvEntry],
) -> Result<String, String> {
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
    if let Some(unconfirmed) = &e.cleanup_unconfirmed {
        classify_cleanup_unconfirmed(
            unconfirmed,
            injected_create_nonces,
            committed_then_error_creates,
            None,
        )?;
    }
    if e.cleanup_error.is_none() {
        verify_leftover_entries(
            leftover_entries,
            e.cleanup_unconfirmed.as_ref(),
            committed_then_error_creates,
        )?;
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
            let server = bind_apiserver(TestStore::shared(Arc::clone(&faulty))).await;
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
            let injected_create_nonces = faulty.injected_create_nonces();
            let committed_creates = faulty.committed_then_error_creates();
            server.shutdown().await;

            let leftover_entries = faulty
                .inner
                .list_page(b"/registry/configmaps/default/", None, 1000, None)
                .await
                .unwrap()
                .entries;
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
                    // Cleanup must account for every unresolved create and
                    // every unowned object by exact injected create_nonce
                    // (R6 findings 1 & 11).
                    if let Some(unconfirmed) = &r.cleanup_unconfirmed {
                        if let Err(why) = classify_cleanup_unconfirmed(
                            unconfirmed,
                            &injected_create_nonces,
                            &committed_creates,
                            Some(&r.operations),
                        ) {
                            panic!("attempt {attempt}: {why}");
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
                        // Every surviving object in the store must match BOTH
                        // the cleanup report's unowned objects AND the exact
                        // `(name, uid, nonce)` recorded by `FaultInjectingStore`
                        // at CommittedThenError fault injection (R7 P1-15, R8 P1-12).
                        if let Err(why) = verify_leftover_entries(
                            &leftover_entries,
                            r.cleanup_unconfirmed.as_ref(),
                            &committed_creates,
                        ) {
                            panic!("attempt {attempt}: {why}");
                        }
                        if committed_then_err > 0 {
                            accepted = Some((r, committed_then_err, total_faults, attempt));
                            break;
                        }
                        "passed without firing committed_then_error".to_owned()
                    }
                }
                Err(e) => match classify_driver_failure(
                    &e,
                    &injected_create_nonces,
                    &committed_creates,
                    &leftover_entries,
                ) {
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
                        ..Default::default()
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
                        ..Default::default()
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
                        ..Default::default()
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
                        ..Default::default()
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
                ..Default::default()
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
    RAFT_SUFFIX.clone_into(&mut tcfg.dns_suffix);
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
        let leader_srv = bind_apiserver(TestStore::shared(leader_store)).await;
        let follower_srv = bind_apiserver(TestStore::shared(follower_store)).await;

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

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        Ok(FaultyWatch {
            inner: self
                .inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)?,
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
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
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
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
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
    fn subscribe_prefixes_from_or_future(
        &self,
        _prefixes: &[&[u8]],
        _from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        Ok(ImmediateEofWatch)
    }
}

#[test]
fn p1_3_early_eof_watch_fails_with_incomplete_coverage() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(EofWatchStore(MvccCacher::new()))).await;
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
        let pipeline = Arc::new(
            ApiPipeline::new(TestStore::new(MvccCacher::new())).with_authorizer(
                ReadOnlyAuthorizer {
                    allow_seed_create: false,
                    creates_seen: AtomicUsize::new(0),
                },
            ),
        );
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
            ApiPipeline::new(TestStore::shared(Arc::clone(&store))).with_authorizer(
                ReadOnlyAuthorizer {
                    allow_seed_create: true,
                    creates_seen: AtomicUsize::new(0),
                },
            ),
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
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.0.subscribe_prefixes_from_or_future(prefixes, from_rev)
    }
}

#[test]
fn p2_4_duplicate_list_items_rejected_instead_of_overwriting() {
    rt().block_on(async {
        let server =
            bind_apiserver(TestStore::new(DuplicateListItemStore(MvccCacher::new()))).await;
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
                "winner-uid-9999".clone_into(&mut cm.metadata.uid);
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
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
                    assert!(unconfirmed.unresolved_creates[0].key.ends_with("seed"));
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
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
        let srv1 = bind_apiserver(TestStore::shared(Arc::clone(&transient_store))).await;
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
        let srv2 = bind_apiserver(TestStore::shared(Arc::clone(&persistent_store))).await;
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
    /// Conflicts left before advancing the server clock. MAX expires every
    /// cleanup attempt. Zero allows the guarded retry to commit.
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
        FOREIGN_UID.clone_into(&mut cm.metadata.uid);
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

    fn take_cleanup_conflict(&self) -> Option<usize> {
        let mut left = self.conflict_cleanup_deletes.load(Ordering::SeqCst);
        while left > 0 {
            if left == usize::MAX {
                return Some(left);
            }
            match self.conflict_cleanup_deletes.compare_exchange(
                left,
                left - 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => return Some(left),
                Err(now) => left = now,
            }
        }
        None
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
                if let Some(left) = self.take_cleanup_conflict() {
                    let (current, rev) = self.inner.get(&req.key, None).await?;
                    if matches!(left, 1 | usize::MAX) {
                        expire_delete().await;
                    }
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
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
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
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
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
            TestStore::shared(Arc::clone(&store)),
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

// A genuine precondition conflict must still trigger the follow-up GET.
// Only the cleanup DELETEs are sent through a stale UID in this zero-worker run.
#[test]
fn r4_p1_8_cleanup_conflict_with_the_same_uid_still_live_is_retried_and_surfaced() {
    rt().block_on(async {
        for persistent in [false, true] {
            let store = Arc::new(R4Store::new());
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
            let proxy = R7Proxy::start(
                server.local_addr(),
                R7ProxyMode::StaleDeleteUid { persistent },
            )
            .await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.wire_mode = WireMode::Json;
            cfg.workers = 0;
            cfg.ops_per_worker = 0;
            cfg.watches = 0;
            cfg.cleanup = true;
            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert!(
                proxy.was_fault_injected(),
                "server must reject the stale UID with 409"
            );
            let remaining = stored_configmaps(&store).await.len();
            if !persistent {
                assert!(report.passed(), "{:?}", report.cleanup_error);
                assert_eq!(remaining, 0);
            } else {
                let err = report.cleanup_error.as_deref().expect("persistent 409");
                assert!(
                    err.contains("409 Conflict while that UID is still live")
                        && err.contains("gave up"),
                    "{err}"
                );
                assert!(report.verdict_passed() && !report.passed());
                assert_eq!(remaining, 2);
            }
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// Named DELETE now retries until its 34 s deadline. Drive one more
// conflict than the former count limit before expiring the request.
const DELETE_RACE_ROUNDS: usize = 1025;

// Use a separate current-thread runtime so a jump in the server clock
// cannot trip the HTTP client's 30 s transport timer. The clock runs
// normally between jumps, including while waiting for real TCP traffic.
struct RetryServer {
    addr: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Vec<(String, String, u16)>>,
}

impl RetryServer {
    async fn start(store: TestStore) -> Self {
        let (ready, addr) = tokio::sync::oneshot::channel();
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::task::spawn_blocking(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let log = Arc::new(Mutex::new(Vec::new()));
                    let observed = Arc::clone(&log);
                    let server = ApiServer::new(Arc::new(ApiPipeline::new(store)))
                        .with_bookmark_interval(Duration::from_millis(120))
                        .with_request_observer(move |r| {
                            let path = r.target.split('?').next().unwrap().to_owned();
                            observed
                                .lock()
                                .unwrap()
                                .push((r.method.clone(), path, r.status));
                        })
                        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                        .await
                        .unwrap();
                    ready.send(server.local_addr()).unwrap();
                    drop(stopped.await);
                    server.shutdown().await;
                    std::mem::take(&mut *log.lock().unwrap())
                })
        });
        Self {
            addr: addr.await.unwrap(),
            stop,
            task,
        }
    }

    async fn shutdown(self) -> Vec<(String, String, u16)> {
        self.stop.send(()).unwrap();
        self.task.await.unwrap()
    }
}

async fn expire_delete() {
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(35)).await;
    tokio::time::resume();
}

#[test]
fn r4_p1_8_cleanup_timeout_with_the_same_uid_still_live_is_retried_and_surfaced() {
    rt().block_on(async {
        let run = |conflicts: usize| async move {
            let store = Arc::new(R4Store {
                conflict_cleanup_deletes: AtomicUsize::new(conflicts),
                ..R4Store::new()
            });
            let server = RetryServer::start(TestStore::shared(Arc::clone(&store))).await;
            let mut cfg =
                DriverConfig::new(TargetConfig::plain_url(format!("http://{}", server.addr)));
            cfg.workers = 0;
            cfg.ops_per_worker = 0;
            cfg.watches = 0;
            cfg.cleanup = true;
            let report = run_http_linearizability(&cfg).await.expect("driver");
            let remaining = stored_configmaps(&store).await.len();
            let requests = server.shutdown().await;
            let mut timeouts = 0;
            for (i, (method, path, status)) in requests.iter().enumerate() {
                if method != "DELETE" || *status != 504 {
                    continue;
                }
                timeouts += 1;
                // A real 504 must be followed by a live read of this exact key.
                assert_eq!(
                    requests.get(i + 1),
                    Some(&("GET".to_owned(), path.clone(), 200)),
                    "{requests:?}"
                );
                if conflicts != usize::MAX {
                    let retry = requests.get(i + 2).expect("guarded retry");
                    assert_eq!(retry.0, "DELETE");
                    assert_eq!(retry.1, *path);
                    assert!((200..300).contains(&retry.2));
                }
            }
            // One failed attempt then success, or five failures for each
            // of the seed and drain objects.
            assert_eq!(
                timeouts,
                if conflicts == usize::MAX { 10 } else { 1 },
                "{requests:?}"
            );
            (report, remaining)
        };

        // Force one complete server timeout, then allow a guarded retry.
        let (report, remaining) = Box::pin(run(DELETE_RACE_ROUNDS)).await;
        assert_eq!(report.cleanup_error, None);
        assert!(report.passed());
        assert_eq!(remaining, 0, "a 504 must not be treated as success");

        // Conflicts forever: cleanup gives up and says so; the verdict stays.
        let (report, remaining) = Box::pin(run(usize::MAX)).await;
        let cleanup_err = report
            .cleanup_error
            .as_deref()
            .expect("exhausted cleanup conflicts must be surfaced");
        assert!(
            cleanup_err.contains("504 Timeout while that UID is still live")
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
    /// R6 finding 7: drop the first DELETED event of a worker key on this stream.
    drop_one_worker_delete: bool,
    /// R6 finding 1: drop ADDED and DELETED events of `k0` whose UID is NOT
    /// `FOREIGN_UID` (simulating a buggy cacher dropping the original object's
    /// events while delivering the copied replacement's ADDED).
    drop_non_foreign_k0_events: bool,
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
            if self.drop_non_foreign_k0_events {
                let drop_orig = match &ev {
                    WatchEvent::Added { entry } if entry.key.ends_with(b"-k0") => {
                        let (cm, _) = decode_stored_cm(&entry.value);
                        cm.metadata.uid != FOREIGN_UID
                    }
                    WatchEvent::Deleted { prev, .. } if prev.key.ends_with(b"-k0") => {
                        let (cm, _) = decode_stored_cm(&prev.value);
                        cm.metadata.uid != FOREIGN_UID
                    }
                    _ => false,
                };
                if drop_orig {
                    continue;
                }
            }
            match &ev {
                WatchEvent::Added { entry } => {
                    let is_drain = entry.key.ends_with(b"drain");
                    if self.withhold_drain_event && is_drain {
                        continue;
                    }
                    if self.drop_one_worker_added && !is_drain && !entry.key.ends_with(b"seed") {
                        self.drop_one_worker_added = false;
                        continue;
                    }
                }
                WatchEvent::Deleted { prev, .. }
                    if self.drop_one_worker_delete
                        && !prev.key.ends_with(b"drain")
                        && !prev.key.ends_with(b"seed") =>
                {
                    self.drop_one_worker_delete = false;
                    continue;
                }
                _ => {}
            }
            return Poll::Ready(Ok(ev));
        }
    }
}

// The test signals expiry only after the last overlapping update commits.
type DeleteRoundTicket = tokio::sync::oneshot::Sender<bool>;

/// Programmable store for the R5/R6 driver regressions.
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
    /// R6 finding 7: every watch drops its first worker-key DELETED event.
    drop_one_worker_delete: bool,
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
    /// R6 P2: instant at which `commit_held()` committed the held Create.
    late_commit_at: Mutex<Option<Instant>>,
    /// R6 finding 1: commit the first `Create(k0)` (UID A), delete UID A,
    /// recreate its exact manifest under `FOREIGN_UID` (UID B), drop A's watch
    /// events, and return `UncertainWrite` to the Create caller.
    replace_first_k0_create_with_foreign_copy: bool,
    foreign_copy_at: Mutex<Option<(Vec<u8>, Revision)>>,
    /// R6 finding 2: after the first post-drain List, strip `rk-lincheck-run`
    /// from the seed ConfigMap to simulate another client removing the label.
    strip_seed_label_after_final_list: bool,
    seed_label_stripped: AtomicBool,
    /// R6 finding 2 (survivor check): acknowledge post-drain DELETE of `seed`
    /// without actually removing it from storage.
    ignore_seed_cleanup_delete: bool,
}

impl R5Store {
    fn new() -> Self {
        Self {
            inner: MvccCacher::new(),
            drain_seen: AtomicBool::new(false),
            delete_rounds: Mutex::new(None),
            withhold_drain_event: false,
            drop_one_worker_added: false,
            drop_one_worker_delete: false,
            inject_one_get_fault: AtomicBool::new(false),
            injected_get_faults: AtomicUsize::new(0),
            post_drain_list_error: None,
            hold_first_k0_create: false,
            held_create: Mutex::new(None),
            create_was_held: AtomicBool::new(false),
            commit_held_after_seed_delete: false,
            late_commit_at: Mutex::new(None),
            replace_first_k0_create_with_foreign_copy: false,
            foreign_copy_at: Mutex::new(None),
            strip_seed_label_after_final_list: false,
            seed_label_stripped: AtomicBool::new(false),
            ignore_seed_cleanup_delete: false,
        }
    }

    /// Commits the held Create now, as a request that reached the store late.
    async fn commit_held(&self) -> Option<TxnOutcome> {
        let held = self.held_create.lock().unwrap().take()?;
        let out = self.inner.txn(held).await.expect("late commit");
        *self.late_commit_at.lock().unwrap() = Some(Instant::now());
        Some(out)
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
        let do_strip = self.strip_seed_label_after_final_list
            && self.drain_seen.load(Ordering::SeqCst)
            && prefix.starts_with(b"/registry/configmaps/")
            && at.is_none()
            && !self.seed_label_stripped.swap(true, Ordering::SeqCst);
        let p = prefix.to_vec();
        let a = start_after.map(<[u8]>::to_vec);
        async move {
            if let Some(reason) = fail {
                return Err(StoreError::Transient(reason));
            }
            let page = self.inner.list_page(&p, a.as_deref(), limit, at).await?;
            if do_strip {
                for e in &page.entries {
                    if e.key.ends_with(b"seed") {
                        let (mut cm, fmt) = decode_stored_cm(&e.value);
                        if let Some(labels) = cm.metadata.labels.as_mut() {
                            labels.remove("rk-lincheck-run");
                        }
                        let encoded = encode_kube_message(&cm, fmt).unwrap();
                        let _ = self
                            .inner
                            .txn(TxnRequest {
                                key: e.key.clone(),
                                expect: ExpectRev::Exact(e.mod_rev),
                                op: WriteOp::Put {
                                    value: encoded.bytes,
                                    ttl_secs: None,
                                    rv_offset: None,
                                },
                                return_flags: Default::default(),
                            })
                            .await
                            .unwrap();
                    }
                }
            }
            Ok(page)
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
        let replace_k0 = self.replace_first_k0_create_with_foreign_copy
            && is_configmap
            && is_create
            && !post_drain
            && req.key.ends_with(b"-k0")
            && !self.create_was_held.swap(true, Ordering::SeqCst);
        let ignore_seed_del = self.ignore_seed_cleanup_delete
            && is_configmap
            && is_delete
            && post_drain
            && req.key.ends_with(b"seed");
        let commit_held_after = self.commit_held_after_seed_delete
            && is_configmap
            && is_delete
            && post_drain
            && req.key.ends_with(b"seed");
        async move {
            if let Some(round_tx) = round_tx {
                let (ticket, returned) = tokio::sync::oneshot::channel();
                round_tx.send(ticket).await.expect("issue delete ticket");
                let expire = returned.await.expect("competing update acknowledged");
                let outcome = self.inner.txn(req).await?;
                assert!(matches!(outcome, TxnOutcome::Conflict { .. }));
                if expire {
                    expire_delete().await;
                }
                return Ok(outcome);
            }
            if hold {
                *self.held_create.lock().unwrap() = Some(req);
                return Err(StoreError::UncertainWrite);
            }
            if replace_k0 {
                let key = req.key.to_vec();
                let template = match &req.op {
                    WriteOp::Put { value, .. } => value.to_vec(),
                    _ => panic!("Create must be Put"),
                };
                // 1. Commit original UID A.
                let out = self.inner.txn(req).await?;
                if matches!(out, TxnOutcome::Committed { .. }) {
                    // 2. Foreign client deletes UID A and recreates the EXACT
                    //    same manifest (including run label, attempt marker,
                    //    and create nonce) under FOREIGN_UID (UID B).
                    let _ = self
                        .inner
                        .txn(TxnRequest::delete(key.clone(), None))
                        .await?;
                    let (mut cm, fmt) = decode_stored_cm(&template);
                    FOREIGN_UID.clone_into(&mut cm.metadata.uid);
                    let out_b = self
                        .inner
                        .txn(TxnRequest::create(key.clone(), encode_stored_cm(&cm, fmt)))
                        .await?;
                    let TxnOutcome::Committed { rev, .. } = out_b else {
                        panic!("foreign copy create must commit: {out_b:?}");
                    };
                    *self.foreign_copy_at.lock().unwrap() = Some((key, rev));
                    // 3. Original Create caller loses its HTTP response.
                    return Err(StoreError::UncertainWrite);
                }
                return Ok(out);
            }
            if ignore_seed_del {
                let (prev, rev) = self.inner.get(&req.key, None).await?;
                return Ok(TxnOutcome::Committed {
                    rev,
                    prev,
                    current: None,
                });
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
            drop_one_worker_delete: self.drop_one_worker_delete,
            drop_non_foreign_k0_events: self.replace_first_k0_create_with_foreign_copy,
        })
    }
    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        Ok(R5Watch {
            inner: self.inner.watch_list(prefix)?,
            withhold_drain_event: self.withhold_drain_event,
            drop_one_worker_added: self.drop_one_worker_added,
            drop_one_worker_delete: self.drop_one_worker_delete,
            drop_non_foreign_k0_events: self.replace_first_k0_create_with_foreign_copy,
        })
    }
    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        Ok(R5Watch {
            inner: self
                .inner
                .subscribe_prefixes_from_or_future(prefixes, from_rev)?,
            withhold_drain_event: self.withhold_drain_event,
            drop_one_worker_added: self.drop_one_worker_added,
            drop_one_worker_delete: self.drop_one_worker_delete,
            drop_non_foreign_k0_events: self.replace_first_k0_create_with_foreign_copy,
        })
    }
}

// Every CAS in a real UID-only DELETE loses to a real overlapping Update.
// Exhaustion is a timeout. Only a stale precondition explains a 409.
#[test]
fn r5_p0_3_real_retry_exhaustion_times_out_and_stale_rv_still_conflicts() {
    rt().block_on(async {
        let (round_tx, mut round_rx) = tokio::sync::mpsc::channel(1);
        let store = Arc::new(R5Store {
            delete_rounds: Mutex::new(Some(round_tx)),
            ..R5Store::new()
        });
        let server = RetryServer::start(TestStore::shared(Arc::clone(&store))).await;
        let client = TargetConfig::plain_url(format!("http://{}", server.addr))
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
                    ticket.send(rounds == DELETE_RACE_ROUNDS).expect("store waits for its ticket");
                }
            }
        };
        let delete_return = now();
        let err = delete_result.expect_err("the server must time out");
        assert_eq!(err.status_code(), Some(504), "{err}");
        assert_eq!(err.reason(), Some("Timeout"));
        assert!(!err.is_conflict());
        assert_eq!(rounds, DELETE_RACE_ROUNDS);
        let delete_id = record(
            KvInput::Delete {
                key: name.to_owned(),
                precondition_rv: None,
            },
            delete_call,
            KvOutput::Unknown {
                detail: err.to_string(),
            },
            delete_return,
        );

        // A stale resourceVersion, in contrast, is a definite rejection.
        *store.delete_rounds.lock().unwrap() = None;
        let opts = DeleteOptions {
            preconditions: Some(Box::new(rk_api_meta::Preconditions {
                uid: Some(uid.clone()),
                resource_version: Some(rv0.to_string()),
            })),
            ..DeleteOptions::default()
        };
        let call = now();
        let stale = client
            .delete(&ctx, &target, &opts)
            .await
            .map(|_| ())
            .expect_err("stale DELETE");
        assert_eq!(stale.status_code(), Some(409), "{stale}");
        assert!(stale.is_conflict());
        record(
            KvInput::Delete {
                key: name.to_owned(),
                precondition_rv: Some(rv0),
            },
            call,
            KvOutput::Conflict,
            now(),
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
        let requests = server.shutdown().await;
        let deletes: Vec<_> = requests
            .iter()
            .filter(|r| r.0 == "DELETE")
            .map(|r| r.2)
            .collect();
        assert_eq!(deletes, [504, 409]);

        let check = |history: &[Operation<KvInput, KvOutput>]| {
            let model = KvModel::with_initial(rv0 - 1, BTreeMap::new())
                .with_incarnation_guards([(delete_id, rv0)].into())
                .with_history_hints(history, &[]);
            check_operations(&model, history, &CheckConfig::default())
        };
        let res = check(&ops);
        assert!(
            res.is_linearizable(),
            "timeout plus stale-RV conflict: {res:?}"
        );
        // Even this many real overlapping writes do not license a spurious
        // 409 for the UID-only request on this server.
        ops[delete_id].output = KvOutput::Conflict;
        let res = check(&ops);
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
        let server = bind_apiserver_with_bookmarks(
            TestStore::new(MvccCacher::new()),
            Duration::from_secs(3600),
        )
        .await;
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
        cfg.quiet_before_drain = Duration::from_secs(4);
        // The deadline for delivering the sentinel is shorter than the quiet
        // period (must not start before the sentinel exists) while leaving
        // comfortable scheduling margin under CI load (R6 P2).
        cfg.watch_drain_timeout = Duration::from_secs(3);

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
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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
        let empty_nonces = BTreeSet::new();
        let empty_creates = BTreeSet::new();
        let why = classify_driver_failure(&err, &empty_nonces, &empty_creates, &[])
            .expect_err("a failure nobody injected must not be retried");
        assert!(
            why.contains("no fault injected into it explains"),
            "{why}"
        );

        // Control: the same step failing BECAUSE of an injected fault.
        let (err, injected_reads) = run("injected transient_read").await;
        assert_eq!(err.kind, DriverErrorKind::FinalRead);
        assert_eq!(injected_reads, 1);
        let class = classify_driver_failure(&err, &empty_nonces, &empty_creates, &[])
            .expect("an injected failure is retried");
        assert!(class.contains("injected transient_read"), "{class}");

        // A step no injected fault can break is never retried, whatever its
        // error text says.
        let rejected = DriverError {
            kind: DriverErrorKind::WorkerRejected,
            message: "hard read rejection: injected transient_read".to_owned(),
            cleanup_error: None,
            cleanup_unconfirmed: None,
        };
        assert!(classify_driver_failure(&rejected, &empty_nonces, &empty_creates, &[]).is_err());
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
        let mut with_cleanup = err;
        with_cleanup.cleanup_error = Some("delete \"k\" (uid=u) failed: forbidden".to_owned());
        assert!(
            classify_driver_failure(&with_cleanup, &empty_nonces, &empty_creates, &[]).is_err()
        );
    });
}

// R5 finding 9 + R6 finding 1 & P2: a Create whose response was lost may
// commit after the final List. Under R6 finding 1, watch-witnessed nonces
// NEVER enrol delete authority: cleanup witnesses a late commit promptly
// (stopping its bounded wait as soon as the watch delivers it, measured from
// the late commit rather than total run elapsed) and reports BOTH the
// unresolved Create and the unowned late object in `cleanup_unconfirmed`
// without deleting it; one that has not committed yet is reported as
// unresolved.
#[test]
fn r5_p1_9_ambiguous_create_committing_late_is_tracked_through_cleanup() {
    rt().block_on(async {
        for commits_during_cleanup in [true, false] {
            let store = Arc::new(R5Store {
                hold_first_k0_create: true,
                commit_held_after_seed_delete: commits_during_cleanup,
                ..R5Store::new()
            });
            let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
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

            let report = run_http_linearizability(&cfg)
                .await
                .unwrap_or_else(|e| panic!("commits_during_cleanup={commits_during_cleanup}: {e}"));
            let done_at = Instant::now();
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

            let unconfirmed = report
                .cleanup_unconfirmed
                .as_ref()
                .expect("an ambiguous create must be reported in cleanup_unconfirmed");
            assert_eq!(unconfirmed.unresolved_creates.len(), 1, "{unconfirmed}");
            assert!(unconfirmed.unresolved_creates[0].key.ends_with("-k0"));
            assert!(!unconfirmed.unresolved_creates[0].create_nonce.is_empty());
            assert!(
                !report.passed(),
                "an unconfirmed cleanup is not a clean pass"
            );

            if commits_during_cleanup {
                // Witnessed on the watch cleanup opened, never deleted (R6
                // finding 1), and reported in unowned_objects; the wait ended
                // promptly after the late commit (R6 P2: measured from the
                // late commit instant, not total run duration).
                assert!(store.held_create.lock().unwrap().is_none());
                let late_at = store
                    .late_commit_at
                    .lock()
                    .unwrap()
                    .expect("late commit timestamp must be recorded");
                assert!(
                    done_at.saturating_duration_since(late_at) < Duration::from_secs(5),
                    "cleanup must stop waiting promptly once the late create is observed"
                );
                assert_eq!(unconfirmed.unowned_objects.len(), 1, "{unconfirmed}");
                assert_eq!(
                    unconfirmed.unowned_objects[0].create_nonce.as_deref(),
                    Some(unconfirmed.unresolved_creates[0].create_nonce.as_str())
                );
                assert_eq!(
                    store.stored().await.len(),
                    1,
                    "watch-only late object must NOT be deleted (R6 finding 1)"
                );
            } else {
                assert!(unconfirmed.unowned_objects.is_empty(), "{unconfirmed}");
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

// ============================================================================
// 10. R6 Regression Tests (findings 1, 2, 6, 7, 8, 9, 11)
// ============================================================================

// R6 finding 1: if a buggy cacher drops the original ADDED for UID A of an
// ambiguous Create while another client deletes A and recreates the EXACT same
// manifest (same run label, attempt marker, and create nonce) under UID B,
// seeing ADDED for UID B MUST NOT enrol UID B as proven or delete it.
#[test]
fn r6_p0_1_dropped_original_added_and_copied_replacement_never_enrols_foreign_uid() {
    rt().block_on(async {
        let store = Arc::new(R5Store {
            replace_first_k0_create_with_foreign_copy: true,
            ..R5Store::new()
        });
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.seed = 3;
        cfg.workers = 2;
        cfg.ops_per_worker = 20;
        cfg.key_count = 1;
        cfg.watches = 2;
        cfg.cleanup = true;
        cfg.ambiguous_create_wait = Duration::from_millis(200);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        let (foreign_key, foreign_rev) = store
            .foreign_copy_at
            .lock()
            .unwrap()
            .clone()
            .expect("foreign replacement must have been injected");

        // Foreign UID B MUST survive completely untouched at its creation RV!
        let remaining = store.stored().await;
        assert_eq!(
            remaining.len(),
            1,
            "foreign replacement UID B must remain untouched, got {}",
            remaining.len()
        );
        assert_eq!(remaining[0].key.as_ref(), foreign_key.as_slice());
        assert_eq!(
            remaining[0].mod_rev, foreign_rev,
            "foreign replacement UID B must never be rewritten"
        );
        let (cm, _) = decode_stored_cm(&remaining[0].value);
        assert_eq!(cm.metadata.uid, FOREIGN_UID);

        assert_eq!(report.cleanup_error, None);
        let unconfirmed = report
            .cleanup_unconfirmed
            .as_ref()
            .expect("cleanup must report both unresolved create and unowned foreign object");
        assert!(!unconfirmed.unresolved_creates.is_empty(), "{unconfirmed}");
        assert!(
            unconfirmed
                .unowned_objects
                .iter()
                .any(|o| o.uid == FOREIGN_UID && o.carries_attempt_marker),
            "{unconfirmed}"
        );
        assert!(!report.passed(), "unconfirmed cleanup must not pass");
        server.shutdown().await;
    });
}

// R6 finding 2: removing the run label from a proven ConfigMap after the final
// observation must not let cleanup pass while that proven UID survives:
// (a) healthy server: direct UID-guarded DELETE removes it and passes;
// (b) buggy server acknowledging DELETE without removing it: direct name GET
//     survivor verification catches it and populates `cleanup_error`.
#[test]
fn r6_p0_2_cleanup_deletes_proven_uid_even_after_run_label_is_removed() {
    rt().block_on(async {
        // (a) Healthy server: proven seed is deleted directly even without label.
        let store = Arc::new(R5Store {
            strip_seed_label_after_final_list: true,
            ..R5Store::new()
        });
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.workers = 0;
        cfg.ops_per_worker = 0;
        cfg.watches = 0;
        cfg.cleanup = true;
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            store.seed_label_stripped.load(Ordering::SeqCst),
            "label strip must have fired"
        );
        let remaining = store.stored().await;
        assert!(
            remaining.is_empty(),
            "proven seed UID must be deleted even after its run label was removed; remaining={}",
            remaining.len()
        );
        assert!(report.passed(), "{:?}", report.cleanup_error);
        server.shutdown().await;

        // (b) Buggy server ignores DELETE after acknowledging it while label
        //     was also stripped: name-based GET catches the surviving proven UID.
        let buggy_store = Arc::new(R5Store {
            strip_seed_label_after_final_list: true,
            ignore_seed_cleanup_delete: true,
            ..R5Store::new()
        });
        let buggy_server = bind_apiserver(TestStore::shared(Arc::clone(&buggy_store))).await;
        let mut buggy_cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            buggy_server.local_addr()
        )));
        buggy_cfg.workers = 0;
        buggy_cfg.ops_per_worker = 0;
        buggy_cfg.watches = 0;
        buggy_cfg.cleanup = true;
        let buggy_report = run_http_linearizability(&buggy_cfg).await.expect("driver");
        assert!(
            buggy_store.seed_label_stripped.load(Ordering::SeqCst),
            "label strip must have fired"
        );
        let err = buggy_report
            .cleanup_error
            .as_deref()
            .expect("surviving label-stripped proven UID must populate cleanup_error");
        assert!(
            err.contains("still present after its delete was acknowledged"),
            "{err}"
        );
        assert!(!buggy_report.passed());
        buggy_server.shutdown().await;
    });
}

// R6 finding 7 (HTTP end-to-end): a missing DELETED event before a later
// delivered event on a stream that subsequently hits `DriverDeadline` MUST be
// classified as `RunVerdict::Violation` (not downgraded to `Inconclusive`).
#[test]
fn r6_p0_7_http_missing_delete_before_later_event_with_timeout_is_violation() {
    rt().block_on(async {
        let store = Arc::new(R5Store {
            withhold_drain_event: true,
            drop_one_worker_delete: true,
            ..R5Store::new()
        });
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.seed = 17;
        cfg.workers = 1;
        cfg.ops_per_worker = 45;
        cfg.key_count = 2;
        cfg.watches = 1;
        cfg.watch_drain_timeout = Duration::from_millis(600);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert_eq!(report.watch_runs[0].end, WatchEnd::DriverDeadline);
        assert_eq!(
            report.verdict(),
            RunVerdict::Violation,
            "missing DELETED before later delivered events + deadline must be Violation: porcupine={:?} watch={:?}",
            report.porcupine,
            report.watch_validation
        );
        server.shutdown().await;
    });
}

/// Fault modes for the lightweight HTTP/1.1 watch proxy used to test wire-level
/// watch behavior (Findings 6, 8, 9) against a real `rk-apiserver` without
/// introducing extra `ApiPipeline<S>` monomorphizations.
#[derive(Copy, Clone, Debug)]
enum WatchProxyFault {
    HoldWatchListInitial,
    Http410OnResume,
    InBandError410OnResume,
    Http500OnResume,
    MalformedWireFrame,
    CorruptObjectPayload,
    OutOfSelectorEvent,
    WrongUidModified,
}

struct WatchFaultProxy {
    addr: SocketAddr,
    watch_requests: Arc<AtomicUsize>,
    fault_injected: Arc<AtomicBool>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl WatchFaultProxy {
    async fn start(upstream: SocketAddr, fault: WatchProxyFault) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind watch proxy");
        let addr = listener.local_addr().unwrap();
        let watch_requests = Arc::new(AtomicUsize::new(0));
        let fault_injected = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let watch_requests_bg = Arc::clone(&watch_requests);
        let fault_injected_bg = Arc::clone(&fault_injected);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let reqs = Arc::clone(&watch_requests_bg);
                        let inj = Arc::clone(&fault_injected_bg);
                        tokio::spawn(async move {
                            drop(Box::pin(handle_proxy_conn(stream, upstream, fault, reqs, inj)).await);
                        });
                    }
                }
            }
        });
        Self {
            addr,
            watch_requests,
            fault_injected,
            shutdown: Some(tx),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn watch_request_count(&self) -> usize {
        self.watch_requests.load(Ordering::SeqCst)
    }

    fn was_fault_injected(&self) -> bool {
        self.fault_injected.load(Ordering::SeqCst)
    }

    fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

fn force_connection_close(headers: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(headers);
    let mut out = String::with_capacity(text.len() + 24);
    for (idx, line) in text.split("\r\n").enumerate() {
        if line.is_empty() {
            break;
        }
        let lower = line.to_ascii_lowercase();
        if idx > 0 && (lower.starts_with("connection:") || lower.starts_with("accept-encoding:")) {
            continue;
        }
        out.push_str(line);
        out.push_str("\r\n");
    }
    out.push_str("Connection: close\r\n\r\n");
    out.into_bytes()
}

fn parse_content_length(headers: &[u8]) -> usize {
    let text = String::from_utf8_lossy(headers);
    for line in text.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                if let Ok(n) = v.trim().parse::<usize>() {
                    return n;
                }
            }
        }
    }
    0
}

async fn write_chunk(stream: &mut tokio::net::TcpStream, data: &[u8]) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let hdr = format!("{:x}\r\n", data.len());
    stream.write_all(hdr.as_bytes()).await?;
    stream.write_all(data).await?;
    stream.write_all(b"\r\n").await?;
    stream.flush().await
}

async fn read_next_chunk(
    up: &mut tokio::net::TcpStream,
    buf: &mut Vec<u8>,
) -> std::io::Result<Option<Vec<u8>>> {
    use tokio::io::AsyncReadExt as _;
    let mut tmp = [0u8; 4096];
    let size_end = loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            break pos;
        }
        let n = up.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    };
    let size_str = String::from_utf8_lossy(&buf[..size_end]);
    let size =
        usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
    buf.drain(..size_end + 2);
    if size == 0 {
        return Ok(None);
    }
    while buf.len() < size + 2 {
        let n = up.read(&mut tmp).await?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let payload = buf[..size].to_vec();
    buf.drain(..size + 2);
    Ok(Some(payload))
}

fn is_chunked_response(headers: &[u8]) -> bool {
    let text = String::from_utf8_lossy(headers);
    text.split("\r\n").skip(1).any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        } else {
            false
        }
    })
}

async fn write_frame(
    stream: &mut tokio::net::TcpStream,
    data: &[u8],
    chunked: bool,
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    if chunked {
        write_chunk(stream, data).await
    } else {
        stream.write_all(data).await?;
        stream.flush().await
    }
}

async fn finish_body(stream: &mut tokio::net::TcpStream, chunked: bool) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    if chunked {
        stream.write_all(b"0\r\n\r\n").await?;
    }
    stream.flush().await
}

async fn handle_proxy_conn(
    mut client: tokio::net::TcpStream,
    upstream: SocketAddr,
    fault: WatchProxyFault,
    watch_requests: Arc<AtomicUsize>,
    fault_injected: Arc<AtomicBool>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut req_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        req_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&req_buf) {
            break end;
        }
    };
    let content_len = parse_content_length(&req_buf[..header_end]);
    while req_buf.len() < header_end + content_len {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        req_buf.extend_from_slice(&tmp[..n]);
    }
    let first_line = String::from_utf8_lossy(&req_buf[..header_end])
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let is_watch = first_line.starts_with("GET ") && first_line.contains("watch=true");
    if !is_watch {
        let mut up = tokio::net::TcpStream::connect(upstream).await?;
        up.write_all(&force_connection_close(&req_buf[..header_end]))
            .await?;
        up.write_all(&req_buf[header_end..]).await?;
        up.flush().await?;
        drop(tokio::io::copy(&mut up, &mut client).await);
        return Ok(());
    }

    let req_idx = watch_requests.fetch_add(1, Ordering::SeqCst);
    match fault {
        WatchProxyFault::HoldWatchListInitial if first_line.contains("sendInitialEvents=true") => {
            client
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await?;
            client.flush().await?;
            // Hold stream open without sending initial-events-end until client closes.
            let mut drain = [0u8; 64];
            drop(tokio::time::timeout(Duration::from_secs(15), client.read(&mut drain)).await);
            return Ok(());
        }
        WatchProxyFault::Http410OnResume if req_idx >= 1 => {
            let body = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old resource version: 1 (2)","reason":"Expired","code":410}"#;
            let resp = format!(
                "HTTP/1.1 410 Gone\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            client.write_all(resp.as_bytes()).await?;
            client.write_all(body).await?;
            client.flush().await?;
            return Ok(());
        }
        WatchProxyFault::InBandError410OnResume if req_idx >= 1 => {
            client
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await?;
            write_chunk(
                &mut client,
                br#"{"type":"ERROR","object":{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old resource version","reason":"Expired","code":410}}
"#,
            )
            .await?;
            client.write_all(b"0\r\n\r\n").await?;
            client.flush().await?;
            return Ok(());
        }
        WatchProxyFault::Http500OnResume if req_idx >= 1 => {
            let body = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"simulated internal server error","reason":"InternalError","code":500}"#;
            let resp = format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            client.write_all(resp.as_bytes()).await?;
            client.write_all(body).await?;
            client.flush().await?;
            return Ok(());
        }
        _ => {}
    }

    // Forward watch request to upstream and optionally mutate its JSON lines.
    let mut up = tokio::net::TcpStream::connect(upstream).await?;
    up.write_all(&force_connection_close(&req_buf[..header_end]))
        .await?;
    up.flush().await?;

    let mutate_this_stream = req_idx == 0
        && matches!(
            fault,
            WatchProxyFault::MalformedWireFrame
                | WatchProxyFault::CorruptObjectPayload
                | WatchProxyFault::OutOfSelectorEvent
                | WatchProxyFault::WrongUidModified
        );
    if !mutate_this_stream {
        drop(tokio::io::copy(&mut up, &mut client).await);
        return Ok(());
    }

    let mut resp_buf = Vec::new();
    let resp_hdr_end = loop {
        let n = up.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&resp_buf) {
            break end;
        }
    };
    let chunked = is_chunked_response(&resp_buf[..resp_hdr_end]);
    client.write_all(&resp_buf[..resp_hdr_end]).await?;
    client.flush().await?;
    resp_buf.drain(..resp_hdr_end);

    let mut line_buf = Vec::new();
    let mut injected = false;
    loop {
        let next_bytes = if chunked {
            Box::pin(read_next_chunk(&mut up, &mut resp_buf)).await?
        } else if !resp_buf.is_empty() {
            Some(std::mem::take(&mut resp_buf))
        } else {
            let n = up.read(&mut tmp).await?;
            if n == 0 {
                None
            } else {
                Some(tmp[..n].to_vec())
            }
        };
        let Some(bytes) = next_bytes else {
            break;
        };
        line_buf.extend_from_slice(&bytes);
        while let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
            let mut line: Vec<u8> = line_buf.drain(..=nl).collect();
            if !injected {
                match fault {
                    WatchProxyFault::MalformedWireFrame => {
                        // Send a complete malformed watch frame (`{"type":"BOGUS",...}`)
                        // BEFORE forwarding the fence so the driver MUST hit
                        // `ClientErrorKind::Codec` and stop without resuming.
                        write_frame(&mut client, &line, chunked).await?;
                        write_frame(
                            &mut client,
                            b"{\"type\":\"BOGUS\",\"object\":{}}\n",
                            chunked,
                        )
                        .await?;
                        fault_injected.store(true, Ordering::SeqCst);
                        drop(finish_body(&mut client, chunked).await);
                        return Ok(());
                    }
                    WatchProxyFault::CorruptObjectPayload => {
                        write_frame(&mut client, &line, chunked).await?;
                        write_frame(
                            &mut client,
                            br#"{"type":"ADDED","object":{"kind":"ConfigMap","apiVersion":"v1","metadata":"not-an-object"}}
"#,
                            chunked,
                        )
                        .await?;
                        fault_injected.store(true, Ordering::SeqCst);
                        drop(finish_body(&mut client, chunked).await);
                        return Ok(());
                    }
                    WatchProxyFault::OutOfSelectorEvent => {
                        let rv = serde_json::from_slice::<serde_json::Value>(&line)
                            .ok()
                            .and_then(|v| {
                                v.get("object")?
                                    .get("metadata")?
                                    .get("resourceVersion")?
                                    .as_str()?
                                    .parse::<u64>()
                                    .ok()
                            })
                            .unwrap_or(1);
                        // Emit the out-of-selector event BEFORE forwarding `line`
                        // so it is always processed before the fence can end the stream.
                        let foreign = format!(
                            "{{\"type\":\"ADDED\",\"object\":{{\"kind\":\"ConfigMap\",\"apiVersion\":\"v1\",\"metadata\":{{\"name\":\"unrelated-cm\",\"namespace\":\"default\",\"uid\":\"uid-unrel\",\"resourceVersion\":\"{rv}\",\"labels\":{{\"other\":\"yes\"}}}},\"data\":{{\"v\":\"x\"}}}}}}\n"
                        );
                        write_frame(&mut client, foreign.as_bytes(), chunked).await?;
                        write_frame(&mut client, &line, chunked).await?;
                        injected = true;
                        fault_injected.store(true, Ordering::SeqCst);
                        continue;
                    }
                    WatchProxyFault::WrongUidModified => {
                        if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&line) {
                            if val.get("type").and_then(|t| t.as_str()) == Some("MODIFIED") {
                                if let Some(meta) = val
                                    .get_mut("object")
                                    .and_then(|o| o.get_mut("metadata"))
                                    .and_then(|m| m.as_object_mut())
                                {
                                    meta.insert(
                                        "uid".to_owned(),
                                        serde_json::Value::String("uid-substituted".to_owned()),
                                    );
                                    let mut rewritten = serde_json::to_vec(&val).unwrap();
                                    rewritten.push(b'\n');
                                    line = rewritten;
                                    injected = true;
                                    fault_injected.store(true, Ordering::SeqCst);
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            write_frame(&mut client, &line, chunked).await?;
        }
    }
    drop(finish_body(&mut client, chunked).await);
    Ok(())
}

// R6 finding 6 (HTTP end-to-end):
// (a) WatchList initial phase cut short by DriverDeadline -> Inconclusive (NOT Violation).
// (b) Quiet watch resumed into HTTP 410 Gone -> WatchEnd::HistoryCompacted -> Inconclusive.
// (c) Quiet watch resumed into in-band ERROR 410 -> WatchEnd::HistoryCompacted -> Inconclusive.
// (d) Nearest Violation case: quiet watch resumed into HTTP 500 -> ServerClosed -> Violation.
#[test]
fn r6_p0_6_http_watchlist_initial_deadline_and_410_compaction_are_inconclusive() {
    rt().block_on(async {
        // (a) WatchList initial phase held open past watch_drain_timeout.
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy =
            WatchFaultProxy::start(server.local_addr(), WatchProxyFault::HoldWatchListInitial)
                .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 2; // watch 1 is WatchList (`sendInitialEvents=true`)
        cfg.wire_mode = WireMode::Json;
        cfg.watch_drain_timeout = Duration::from_millis(500);
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert_eq!(report.watch_runs[1].end, WatchEnd::DriverDeadline);
        assert_eq!(
            report.verdict(),
            RunVerdict::Inconclusive,
            "WatchList initial deadline must be Inconclusive, not Violation: {:?}",
            report.watch_validation
        );
        assert!(report.proved_watch_violations().is_empty());
        proxy.shutdown();
        server.shutdown().await;

        // (b) & (c) Quiet watch resumed into HTTP 410 and in-band ERROR 410.
        for fault in [
            WatchProxyFault::Http410OnResume,
            WatchProxyFault::InBandError410OnResume,
        ] {
            let server = bind_apiserver_with_bookmarks(
                TestStore::new(MvccCacher::new()),
                Duration::from_secs(3600),
            )
            .await;
            let proxy = WatchFaultProxy::start(server.local_addr(), fault).await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.workers = 1;
            cfg.ops_per_worker = 4;
            cfg.key_count = 1;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;
            cfg.watch_timeout_seconds = 1;
            cfg.quiet_before_drain = Duration::from_millis(2200);
            cfg.watch_drain_timeout = Duration::from_secs(2);
            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert_eq!(
                report.watch_runs[0].end,
                WatchEnd::HistoryCompacted,
                "{fault:?}: {:?}",
                report.watch_runs
            );
            assert_eq!(
                report.verdict(),
                RunVerdict::Inconclusive,
                "{fault:?}: compacted resume must be Inconclusive: {:?}",
                report.watch_validation
            );
            assert!(report.proved_watch_violations().is_empty(), "{fault:?}");
            proxy.shutdown();
            server.shutdown().await;
        }

        // (d) Nearest Violation case: non-410 server error (HTTP 500) on resume
        //     must immediately terminate as ServerError -> Violation (R7 P1-11)!
        let server = bind_apiserver_with_bookmarks(
            TestStore::new(MvccCacher::new()),
            Duration::from_secs(3600),
        )
        .await;
        let proxy =
            WatchFaultProxy::start(server.local_addr(), WatchProxyFault::Http500OnResume).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        cfg.watch_timeout_seconds = 1;
        cfg.quiet_before_drain = Duration::from_millis(2200);
        cfg.watch_drain_timeout = Duration::from_secs(2);
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert_eq!(report.watch_runs[0].end, WatchEnd::ServerError);
        assert_eq!(
            report.verdict(),
            RunVerdict::Violation,
            "HTTP 500 on watch resume must remain Violation: {:?}",
            report.watch_validation
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R6 finding 8 (HTTP end-to-end): malformed wire frame MUST NOT be resumed
// past, and a corrupt ConfigMap payload MUST be recorded as ProtocolViolation.
#[test]
fn r6_p0_8_http_malformed_watch_frame_and_corrupt_object_are_protocol_violations() {
    rt().block_on(async {
        for fault in [
            WatchProxyFault::MalformedWireFrame,
            WatchProxyFault::CorruptObjectPayload,
        ] {
            let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
            let proxy = WatchFaultProxy::start(server.local_addr(), fault).await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.seed = 11;
            cfg.workers = 2;
            cfg.ops_per_worker = 20;
            cfg.key_count = 1;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;
            cfg.watch_drain_timeout = Duration::from_secs(2);

            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert!(
                proxy.was_fault_injected(),
                "{fault:?}: proxy must have injected the wire fault"
            );
            assert_eq!(
                report.watch_runs[0].end,
                WatchEnd::ProtocolError,
                "{fault:?}: {:?}",
                report.watch_runs
            );
            assert_eq!(
                proxy.watch_request_count(),
                1,
                "{fault:?}: driver MUST NOT resume a watch after a wire/object protocol error"
            );
            let errs = report
                .watch_validation
                .as_ref()
                .expect_err("protocol error must fail watch validation");
            assert!(
                errs.iter()
                    .any(|e| e.kind == WatchViolationKind::ProtocolViolation),
                "{fault:?}: expected ProtocolViolation, got {errs:?}"
            );
            assert_eq!(report.verdict(), RunVerdict::Violation, "{fault:?}");
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// R6 finding 9 (HTTP end-to-end):
// (a) Out-of-selector watch event is flagged as SelectorMismatch (never silently dropped).
// (b) MODIFIED event carrying a substituted wrong UID is caught as IllegalStateTransition.
#[test]
fn r6_p0_9_http_out_of_selector_event_and_wrong_uid_modified_are_violations() {
    rt().block_on(async {
        // (a) Out-of-selector event.
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy =
            WatchFaultProxy::start(server.local_addr(), WatchProxyFault::OutOfSelectorEvent).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.seed = 31;
        cfg.workers = 1;
        cfg.ops_per_worker = 12;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            proxy.was_fault_injected(),
            "proxy must have injected the out-of-selector watch event"
        );
        let errs = report
            .watch_validation
            .as_ref()
            .expect_err("out-of-selector event must fail watch validation");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::SelectorMismatch),
            "expected SelectorMismatch, got {errs:?}"
        );
        assert_eq!(report.verdict(), RunVerdict::Violation);
        proxy.shutdown();
        server.shutdown().await;

        // (b) Wrong UID on MODIFIED.
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy =
            WatchFaultProxy::start(server.local_addr(), WatchProxyFault::WrongUidModified).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.seed = 11;
        cfg.workers = 2;
        cfg.ops_per_worker = 25;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            proxy.was_fault_injected(),
            "proxy must have rewritten a MODIFIED event's UID"
        );
        let errs = report
            .watch_validation
            .as_ref()
            .expect_err("wrong UID on MODIFIED must fail watch validation");
        assert!(
            errs.iter().any(|e| matches!(
                e.kind,
                WatchViolationKind::IllegalStateTransition
                    | WatchViolationKind::PhantomEvent
                    | WatchViolationKind::FinalStateMismatch
            )),
            "expected UID violation, got {errs:?}"
        );
        assert_eq!(report.verdict(), RunVerdict::Violation);
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R6 finding 11: unresolved Creates are NEVER deduplicated by key, every
// unresolved Create and unowned object is matched by its exact injected
// `create_nonce`, and retryable `DriverError`s also validate `cleanup_unconfirmed`.
#[test]
fn r6_p1_11_driver_error_must_check_cleanup_unconfirmed() {
    let empty_nonces: BTreeSet<String> = BTreeSet::new();
    let empty_creates: BTreeSet<(String, String, String)> = BTreeSet::new();
    let err = DriverError {
        kind: DriverErrorKind::FinalRead,
        message: "final quorum list failed: unavailable: injected transient_read".to_owned(),
        cleanup_error: None,
        cleanup_unconfirmed: Some(CleanupUnconfirmed {
            unresolved_creates: Vec::new(),
            unowned_objects: vec![UnownedObject {
                name: "p-k0".to_owned(),
                uid: "uid-unexplained".to_owned(),
                carries_attempt_marker: false,
                create_nonce: None,
            }],
        }),
    };
    assert!(
        classify_driver_failure(&err, &empty_nonces, &empty_creates, &[]).is_err(),
        "DriverError carrying an unexplained unowned object must NOT be excused as retryable"
    );

    // Two Creates of the SAME key `p-k0`: only `nonce-1` was hit by an injected
    // fault; `nonce-2` was NOT injected and must NOT be excused by `nonce-1`!
    let injected: BTreeSet<String> = ["nonce-1".to_owned()].into_iter().collect();
    let two_same_key = CleanupUnconfirmed {
        unresolved_creates: vec![
            UnresolvedCreate {
                key: "p-k0".to_owned(),
                create_nonce: "nonce-1".to_owned(),
                op_id: Some(0),
                detail: Some("injected write_not_committed".to_owned()),
            },
            UnresolvedCreate {
                key: "p-k0".to_owned(),
                create_nonce: "nonce-2".to_owned(),
                op_id: Some(1),
                detail: Some("unexpected server timeout".to_owned()),
            },
        ],
        unowned_objects: Vec::new(),
    };
    assert!(
        classify_cleanup_unconfirmed(&two_same_key, &injected, &empty_creates, None).is_err(),
        "second uninjected unresolved Create of same key must NOT be excused"
    );

    // Nearest valid case: BOTH nonces were injected, and a CommittedThenError
    // Create's exact `(name, uid, create_nonce)` explains its surviving UnownedObject.
    let both_injected: BTreeSet<String> = ["nonce-1".to_owned(), "nonce-2".to_owned()]
        .into_iter()
        .collect();
    let committed: BTreeSet<(String, String, String)> = [(
        "p-k0".to_owned(),
        "uid-committed-then-err".to_owned(),
        "nonce-2".to_owned(),
    )]
    .into_iter()
    .collect();
    let explained = CleanupUnconfirmed {
        unresolved_creates: two_same_key.unresolved_creates,
        unowned_objects: vec![UnownedObject {
            name: "p-k0".to_owned(),
            uid: "uid-committed-then-err".to_owned(),
            carries_attempt_marker: true,
            create_nonce: Some("nonce-2".to_owned()),
        }],
    };
    assert!(
        classify_cleanup_unconfirmed(&explained, &both_injected, &committed, None).is_ok(),
        "exact injected (name, uid, nonce) must be accepted"
    );
    let err_explained = DriverError {
        cleanup_unconfirmed: Some(explained),
        ..err
    };
    let mut ann = BTreeMap::new();
    ann.insert("rk-lincheck-create".to_owned(), "nonce-2".to_owned());
    let survivor_cm = rk_api_core::ConfigMap {
        type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
        metadata: rk_api_meta::ObjectMeta {
            name: "p-k0".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-committed-then-err".to_owned(),
            annotations: Some(ann),
            ..rk_api_meta::ObjectMeta::default()
        },
        ..rk_api_core::ConfigMap::default()
    };
    let survivor_encoded =
        rk_client_remote::encode_kube_message(&survivor_cm, rk_client_api::ContentFormat::Json)
            .unwrap();
    let matching_leftover = vec![rk_store_api::KvEntry {
        key: bytes::Bytes::from_static(b"/registry/configmaps/default/p-k0"),
        value: survivor_encoded.bytes,
        create_rev: Revision(1),
        mod_rev: Revision(1),
        version: 1,
    }];
    assert!(
        classify_driver_failure(
            &err_explained,
            &both_injected,
            &committed,
            &matching_leftover
        )
        .is_ok(),
        "DriverError with exact injected cleanup_unconfirmed must be retryable"
    );
}

// ============================================================================
// R7 regression tests (P0-1, P1-2, P1-9, P0-10, P1-11, P1-12, P1-13, P1-14, P1-15)
// ============================================================================

#[derive(Clone, Debug)]
enum R7ProxyMode {
    /// Forward one or all cleanup deletes with a mismatched UID so the
    /// real server rejects them, leaving the stored object intact.
    StaleDeleteUid { persistent: bool },
    /// Intercepts POST Create of worker key `k0` and replies 201 with the
    /// pre-existing foreign ConfigMap JSON body without forwarding to upstream.
    ForeignCreateResponse {
        target_name: String,
        foreign_json: Vec<u8>,
    },
    /// Intercepts cleanup DELETE after drain sentinel (returns fake 200 Status
    /// without deleting upstream), and clears `metadata.uid` to `""` on
    /// subsequent cleanup GET and LIST responses.
    FakeDeleteAndEmptyUidCleanupReads { drain_seen: Arc<AtomicBool> },
    /// On WatchList (`sendInitialEvents=true`) first open (`req_idx == 0`),
    /// waits `delay` and ends cleanly with `0\r\n\r\n` (no initial-events-end).
    /// If `always` is true, does so on every WatchList open.
    WatchListTimeoutEof { delay: Duration, always: bool },
    /// Returns HTTP 410 Gone on the very first watch open (`req_idx == 0`).
    InitialWatchHttp410,
    /// On first watch stream (`req_idx == 0`), forwards one line then sends a
    /// truncated JSON frame followed by clean chunked EOF (`0\r\n\r\n`).
    TruncatedWatchFrameAtCleanEof,
    /// On first resume (`req_idx == 1`), returns HTTP `first_status` (500 or 403);
    /// on second resume (`req_idx >= 2`), either forwards to upstream (`then_410 == false`)
    /// or returns HTTP 410 Gone (`then_410 == true`).
    NonRecoverableFirstResume { first_status: u16, then_410: bool },
    /// Rewrites scoped LIST responses after drain sentinel to add `binaryData`
    /// (if `add_binary_data`) or clear `metadata.namespace` to `""`.
    TamperFinalList {
        drain_seen: Arc<AtomicBool>,
        add_binary_data: bool,
    },
    /// Corrupts one successful HTTP 200 CRUD response body:
    /// `"GET"`, `"PUT"`, or `"DELETE"` (forwarding PUT/DELETE upstream first so
    /// the mutation genuinely commits and appears in watch & final List).
    CorruptCrudSuccessBody {
        method: &'static str,
        drain_seen: Arc<AtomicBool>,
    },
    /// R8 P1-4: On first WatchList open, sends regressing progress bookmarks
    /// (rv=9 then rv=8) followed by clean EOF; subsequent WatchList opens
    /// forward cleanly to upstream.
    WatchListRegressingBookmarksThenHealthy,
    /// R8 P1-5: On the first `count` WatchList opens, delays BEFORE sending
    /// HTTP response headers by `delay` then immediately sends clean EOF;
    /// attempt `count + 1` forwards cleanly to upstream.
    DelayedWatchHeadersThenCleanEof {
        delay: Duration,
        count: usize,
        seen: Arc<AtomicUsize>,
    },
    /// R8 P1-8: Rewrites `kind` on one successful JSON CRUD response (matching
    /// `method` and `target_seed_only`) to `wrong_kind` (e.g. `"Secret"` or
    /// `"NoSuchKind"`), keeping all metadata/data identical.
    WrongKindOnCrud {
        method: &'static str,
        wrong_kind: &'static str,
        target_seed_only: bool,
        drain_seen: Arc<AtomicBool>,
    },
    /// R8 P1-9: Replaces one worker HTTP 200 DELETE response with a JSON
    /// `Status` carrying `status: "Failure"` (HTTP 200).
    Http200DeleteFailureStatus { drain_seen: Arc<AtomicBool> },
    /// R8 P1-10: Rewrites `metadata.uid` to a foreign non-empty UID on one
    /// successful worker GET response while preserving name, value, and RV.
    SpoofGetUid { drain_seen: Arc<AtomicBool> },
    /// R8 P1-14: First watch connection negotiates protobuf and closes cleanly
    /// after 300ms; resumed connection negotiates JSON and sends ONLY a fence
    /// bookmark covering `sentinel_rv`.
    ResumedProtobufWatchDowngradesToJson { sentinel_rv: Arc<AtomicU64> },
    /// R10 P1-4: Captures the drain sentinel ConfigMap returned by upstream
    /// POST (UID A), delivers a watch ADDED event for that exact ConfigMap with
    /// contradicting UID B at the same RV, waits for the watch client to close,
    /// then fails all 3 attempts of the final quorum List with HTTP 503 while
    /// allowing cleanup DELETE/GET/LIST to succeed normally.
    WatchUidConflictThenFinalList503 {
        drain_cm_json: Arc<Mutex<Option<Vec<u8>>>>,
        watch_consumed: Arc<AtomicBool>,
        final_list_failures: Arc<AtomicUsize>,
    },
}

struct R7Proxy {
    addr: SocketAddr,
    watch_requests: Arc<AtomicUsize>,
    fault_injected: Arc<AtomicBool>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl R7Proxy {
    async fn start(upstream: SocketAddr, mode: R7ProxyMode) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind r7 proxy");
        let addr = listener.local_addr().unwrap();
        let watch_requests = Arc::new(AtomicUsize::new(0));
        let fault_injected = Arc::new(AtomicBool::new(false));
        let (tx, mut rx) = tokio::sync::oneshot::channel();
        let reqs_bg = Arc::clone(&watch_requests);
        let inj_bg = Arc::clone(&fault_injected);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let m = mode.clone();
                        let r = Arc::clone(&reqs_bg);
                        let i = Arc::clone(&inj_bg);
                        tokio::spawn(async move {
                            drop(Box::pin(handle_r7_proxy_conn(stream, upstream, m, r, i)).await);
                        });
                    }
                }
            }
        });
        Self {
            addr,
            watch_requests,
            fault_injected,
            shutdown: Some(tx),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn watch_request_count(&self) -> usize {
        self.watch_requests.load(Ordering::SeqCst)
    }

    fn was_fault_injected(&self) -> bool {
        self.fault_injected.load(Ordering::SeqCst)
    }

    fn shutdown(mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _sent = tx.send(());
        }
    }
}

async fn forward_buffered_http(
    upstream: SocketAddr,
    req_headers: &[u8],
    req_body: &[u8],
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut up = tokio::net::TcpStream::connect(upstream).await?;
    up.write_all(&force_connection_close(req_headers)).await?;
    up.write_all(req_body).await?;
    up.flush().await?;
    let mut resp = Vec::new();
    up.read_to_end(&mut resp).await?;
    let hdr_end = find_header_end(&resp).unwrap_or(resp.len());
    let hdrs = resp[..hdr_end].to_vec();
    let raw_body = &resp[hdr_end..];
    let body = if is_chunked_response(&hdrs) {
        decode_chunked_bytes(raw_body)
    } else {
        raw_body.to_vec()
    };
    Ok((hdrs, body))
}

fn decode_chunked_bytes(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size_str = String::from_utf8_lossy(&data[..pos]);
        let size =
            usize::from_str_radix(size_str.split(';').next().unwrap_or("").trim(), 16).unwrap_or(0);
        data = &data[pos + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

async fn write_json_response(
    client: &mut tokio::net::TcpStream,
    status_line: &str,
    body: &[u8],
) -> std::io::Result<()> {
    use tokio::io::AsyncWriteExt as _;
    let hdr = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(hdr.as_bytes()).await?;
    client.write_all(body).await?;
    client.flush().await
}

async fn handle_r7_truncated_watch(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    req_headers: &[u8],
    fault_injected: &AtomicBool,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut up = tokio::net::TcpStream::connect(upstream).await?;
    up.write_all(&force_connection_close(req_headers)).await?;
    up.flush().await?;
    let mut tmp = [0u8; 4096];
    let mut resp_buf = Vec::new();
    let resp_hdr_end = loop {
        let n = up.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        resp_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&resp_buf) {
            break end;
        }
    };
    let chunked = is_chunked_response(&resp_buf[..resp_hdr_end]);
    client.write_all(&resp_buf[..resp_hdr_end]).await?;
    client.flush().await?;
    resp_buf.drain(..resp_hdr_end);
    let mut line_buf = Vec::new();
    loop {
        let next_bytes = if chunked {
            Box::pin(read_next_chunk(&mut up, &mut resp_buf)).await?
        } else if !resp_buf.is_empty() {
            Some(std::mem::take(&mut resp_buf))
        } else {
            let n = up.read(&mut tmp).await?;
            if n == 0 {
                None
            } else {
                Some(tmp[..n].to_vec())
            }
        };
        let Some(bytes) = next_bytes else {
            break;
        };
        line_buf.extend_from_slice(&bytes);
        if let Some(nl) = line_buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = line_buf.drain(..=nl).collect();
            write_frame(client, &line, chunked).await?;
            write_frame(
                client,
                br#"{"type":"MODIFIED","object":{"metadata":{"name":"trunc"#,
                chunked,
            )
            .await?;
            fault_injected.store(true, Ordering::SeqCst);
            drop(finish_body(client, chunked).await);
            return Ok(());
        }
    }
    Ok(())
}

fn rewrite_empty_uids(body: &[u8]) -> Option<Vec<u8>> {
    let mut val = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    if let Some(items) = val.get_mut("items").and_then(|i| i.as_array_mut()) {
        for item in items {
            if let Some(meta) = item.get_mut("metadata").and_then(|m| m.as_object_mut()) {
                meta.insert("uid".to_owned(), serde_json::Value::String(String::new()));
            }
        }
    } else if let Some(meta) = val.get_mut("metadata").and_then(|m| m.as_object_mut()) {
        meta.insert("uid".to_owned(), serde_json::Value::String(String::new()));
    }
    serde_json::to_vec(&val).ok()
}

fn rewrite_tampered_list(body: &[u8], add_binary_data: bool) -> Option<Vec<u8>> {
    let mut val = serde_json::from_slice::<serde_json::Value>(body).ok()?;
    let items = val.get_mut("items").and_then(|i| i.as_array_mut())?;
    let first = items.first_mut()?;
    if add_binary_data {
        first.as_object_mut()?.insert(
            "binaryData".to_owned(),
            serde_json::json!({"extra": "AA=="}),
        );
    } else {
        let meta = first.get_mut("metadata").and_then(|m| m.as_object_mut())?;
        meta.insert(
            "namespace".to_owned(),
            serde_json::Value::String(String::new()),
        );
    }
    serde_json::to_vec(&val).ok()
}

fn extract_status_line(hdrs: &[u8]) -> String {
    String::from_utf8_lossy(hdrs)
        .lines()
        .next()
        .unwrap_or("HTTP/1.1 200 OK")
        .strip_prefix("HTTP/1.1 ")
        .unwrap_or("200 OK")
        .to_owned()
}

async fn handle_r8_wrong_kind_on_crud(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    wrong_kind: &'static str,
    req_headers: &[u8],
    req_body: &[u8],
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
    let status_line = extract_status_line(&hdrs);
    if status_line.starts_with("200") || status_line.starts_with("201") {
        if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&body) {
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "kind".to_owned(),
                    serde_json::Value::String(wrong_kind.to_owned()),
                );
                if let Ok(rewritten) = serde_json::to_vec(&val) {
                    fault_injected.store(true, Ordering::SeqCst);
                    write_json_response(client, &status_line, &rewritten).await?;
                    return Ok(true);
                }
            }
        }
    }
    write_json_response(client, &status_line, &body).await?;
    Ok(true)
}

async fn handle_r8_http200_delete_failure_status(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    req_headers: &[u8],
    req_body: &[u8],
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
    let status_line = extract_status_line(&hdrs);
    if status_line.starts_with("200") {
        fault_injected.store(true, Ordering::SeqCst);
        let bad_status = br#"{"apiVersion":"v1","kind":"Status","metadata":{},"status":"Failure","reason":"InternalError","code":200,"message":"simulated HTTP 200 Status Failure"}"#;
        write_json_response(client, "200 OK", bad_status).await?;
    } else {
        write_json_response(client, &status_line, &body).await?;
    }
    Ok(true)
}

async fn handle_r8_spoof_get_uid(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    req_headers: &[u8],
    req_body: &[u8],
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
    let status_line = extract_status_line(&hdrs);
    if status_line.starts_with("200") {
        if let Ok(mut val) = serde_json::from_slice::<serde_json::Value>(&body) {
            if let Some(meta) = val.get_mut("metadata").and_then(|m| m.as_object_mut()) {
                meta.insert(
                    "uid".to_owned(),
                    serde_json::Value::String("uid-foreign-spoofed-r8".to_owned()),
                );
                if let Ok(rewritten) = serde_json::to_vec(&val) {
                    fault_injected.store(true, Ordering::SeqCst);
                    write_json_response(client, &status_line, &rewritten).await?;
                    return Ok(true);
                }
            }
        }
    }
    write_json_response(client, &status_line, &body).await?;
    Ok(true)
}

async fn handle_r8_capture_sentinel_rv(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    req_headers: &[u8],
    req_body: &[u8],
    sentinel_rv: &AtomicU64,
) -> std::io::Result<bool> {
    use tokio::io::AsyncWriteExt as _;
    let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
    let fmt = if body.starts_with(b"k8s\0") {
        rk_client_api::ContentFormat::Protobuf
    } else {
        rk_client_api::ContentFormat::Json
    };
    let encoded = rk_client_api::EncodedBody::new(fmt, body.clone());
    if let Ok(cm) = rk_client_remote::decode_kube_message::<rk_api_core::ConfigMap>(&encoded) {
        if let Ok(rv) = cm.metadata.resource_version.parse::<u64>() {
            sentinel_rv.store(rv, Ordering::SeqCst);
        }
    }
    let status_line = extract_status_line(&hdrs);
    let ct = if fmt == rk_client_api::ContentFormat::Protobuf {
        "application/vnd.kubernetes.protobuf"
    } else {
        "application/json"
    };
    let resp_hdr = format!(
        "HTTP/1.1 {status_line}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    client.write_all(resp_hdr.as_bytes()).await?;
    client.write_all(&body).await?;
    client.flush().await?;
    Ok(true)
}

async fn handle_r8_resumed_protobuf_downgrade_watch(
    client: &mut tokio::net::TcpStream,
    req_idx: usize,
    sentinel_rv: &AtomicU64,
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    use tokio::io::AsyncWriteExt as _;
    if req_idx == 0 {
        client
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/vnd.kubernetes.protobuf;stream=watch\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
            )
            .await?;
        client.flush().await?;
        tokio::time::sleep(Duration::from_millis(300)).await;
        client.write_all(b"0\r\n\r\n").await?;
        client.flush().await?;
        return Ok(true);
    }
    fault_injected.store(true, Ordering::SeqCst);
    client
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await?;
    client.flush().await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let target_rv = loop {
        let rv = sentinel_rv.load(Ordering::SeqCst);
        if rv > 0 || tokio::time::Instant::now() >= deadline {
            break rv.max(1);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let bm = format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{{\"resourceVersion\":\"{target_rv}\"}}}}}}\n"
    );
    write_frame(client, bm.as_bytes(), true).await?;
    client.write_all(b"0\r\n\r\n").await?;
    client.flush().await?;
    Ok(true)
}

async fn handle_r10_watch_uid_conflict(
    client: &mut tokio::net::TcpStream,
    drain_cm_json: &Mutex<Option<Vec<u8>>>,
    watch_consumed: &AtomicBool,
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    client
        .write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        )
        .await?;
    client.flush().await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let raw_cm = loop {
        let maybe_body = drain_cm_json.lock().ok().and_then(|g| g.clone());
        if let Some(body) = maybe_body {
            break body;
        }
        if tokio::time::Instant::now() >= deadline {
            client.write_all(b"0\r\n\r\n").await?;
            client.flush().await?;
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };
    if let Ok(mut cm_val) = serde_json::from_slice::<serde_json::Value>(&raw_cm) {
        if let Some(meta) = cm_val
            .get_mut("metadata")
            .and_then(serde_json::Value::as_object_mut)
        {
            meta.insert(
                "uid".to_owned(),
                serde_json::Value::String("uid-watch-contradiction-r10".to_owned()),
            );
        }
        let ev = serde_json::json!({
            "type": "ADDED",
            "object": cm_val,
        });
        if let Ok(mut frame) = serde_json::to_vec(&ev) {
            frame.push(b'\n');
            fault_injected.store(true, Ordering::SeqCst);
            write_frame(client, &frame, true).await?;
        }
    }
    // Wait until the driver's watch task has decoded the tampered ADDED event,
    // recorded the UID conflict, reached `sentinel_rv`, and closed its socket.
    let mut tmp = [0u8; 16];
    drop(tokio::time::timeout(Duration::from_secs(2), client.read(&mut tmp)).await);
    watch_consumed.store(true, Ordering::SeqCst);
    drop(client.write_all(b"0\r\n\r\n").await);
    drop(client.flush().await);
    Ok(true)
}

async fn handle_r10_capture_drain_cm(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    req_headers: &[u8],
    req_body: &[u8],
    drain_cm_json: &Mutex<Option<Vec<u8>>>,
) -> std::io::Result<bool> {
    let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
    let status_line = extract_status_line(&hdrs);
    if status_line.starts_with("201") {
        if let Ok(mut slot) = drain_cm_json.lock() {
            *slot = Some(body.clone());
        }
    }
    write_json_response(client, &status_line, &body).await?;
    Ok(true)
}

async fn handle_r10_fail_final_list(
    client: &mut tokio::net::TcpStream,
    attempt: usize,
    watch_consumed: &AtomicBool,
) -> std::io::Result<bool> {
    if attempt == 2 {
        let wait_until = tokio::time::Instant::now() + Duration::from_secs(2);
        while !watch_consumed.load(Ordering::SeqCst) && tokio::time::Instant::now() < wait_until {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    let err_body = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"injected final list 503","reason":"ServiceUnavailable","code":503}"#;
    write_json_response(client, "503 Service Unavailable", err_body).await?;
    Ok(true)
}

async fn handle_r7_non_watch(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    mode: &R7ProxyMode,
    first_line: &str,
    req_headers: &[u8],
    req_body: &[u8],
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    match mode {
        R7ProxyMode::StaleDeleteUid { persistent }
            if first_line.starts_with("DELETE ")
                && (*persistent || !fault_injected.load(Ordering::SeqCst)) =>
        {
            let mut opts: serde_json::Value = serde_json::from_slice(req_body).unwrap();
            let uid = opts["preconditions"]["uid"].as_str().expect("UID guard");
            assert!(!uid.is_empty());
            let stale = "x".repeat(uid.len());
            opts["preconditions"]["uid"] = serde_json::Value::String(stale);
            let body = serde_json::to_vec(&opts).unwrap();
            assert_eq!(body.len(), req_body.len(), "preserve Content-Length");
            let (hdrs, reply) = forward_buffered_http(upstream, req_headers, &body).await?;
            let status = extract_status_line(&hdrs);
            assert!(status.starts_with("409"), "{status}");
            fault_injected.store(true, Ordering::SeqCst);
            write_json_response(client, &status, &reply).await?;
            return Ok(true);
        }
        R7ProxyMode::ForeignCreateResponse {
            target_name,
            foreign_json,
        } if first_line.starts_with("POST ") => {
            if let Ok(val) = serde_json::from_slice::<serde_json::Value>(req_body) {
                if val
                    .get("metadata")
                    .and_then(|m| m.get("name"))
                    .and_then(|n| n.as_str())
                    == Some(target_name.as_str())
                {
                    fault_injected.store(true, Ordering::SeqCst);
                    write_json_response(client, "201 Created", foreign_json).await?;
                    return Ok(true);
                }
            }
        }
        R7ProxyMode::FakeDeleteAndEmptyUidCleanupReads { drain_seen }
            if drain_seen.load(Ordering::SeqCst) =>
        {
            if first_line.starts_with("DELETE ") {
                fault_injected.store(true, Ordering::SeqCst);
                let ok_status = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Success","code":200}"#;
                write_json_response(client, "200 OK", ok_status).await?;
                return Ok(true);
            }
            if first_line.starts_with("GET ") && fault_injected.load(Ordering::SeqCst) {
                let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
                let status_line = extract_status_line(&hdrs);
                let out = if status_line.starts_with("200") {
                    rewrite_empty_uids(&body).unwrap_or(body)
                } else {
                    body
                };
                write_json_response(client, &status_line, &out).await?;
                return Ok(true);
            }
        }
        R7ProxyMode::TamperFinalList {
            drain_seen,
            add_binary_data,
        } if drain_seen.load(Ordering::SeqCst)
            && first_line.starts_with("GET ")
            && first_line.contains("labelSelector=")
            && !fault_injected.load(Ordering::SeqCst) =>
        {
            let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
            let status_line = extract_status_line(&hdrs);
            let out = if status_line.starts_with("200") {
                if let Some(rewritten) = rewrite_tampered_list(&body, *add_binary_data) {
                    fault_injected.store(true, Ordering::SeqCst);
                    rewritten
                } else {
                    body
                }
            } else {
                body
            };
            write_json_response(client, &status_line, &out).await?;
            return Ok(true);
        }
        R7ProxyMode::CorruptCrudSuccessBody { method, drain_seen }
            if !drain_seen.load(Ordering::SeqCst)
                && first_line.starts_with(&format!("{method} "))
                && !first_line.contains("labelSelector=")
                && first_line.contains("/configmaps/")
                && !fault_injected.load(Ordering::SeqCst) =>
        {
            let (hdrs, body) = forward_buffered_http(upstream, req_headers, req_body).await?;
            let status_line = extract_status_line(&hdrs);
            if status_line.starts_with("200") {
                fault_injected.store(true, Ordering::SeqCst);
                let bad_body = br#"{"kind":"ConfigMap","apiVersion":"v1","metadata":"corrupt"}"#;
                write_json_response(client, &status_line, bad_body).await?;
            } else {
                write_json_response(client, &status_line, &body).await?;
            }
            return Ok(true);
        }
        R7ProxyMode::WrongKindOnCrud {
            method,
            wrong_kind,
            target_seed_only,
            drain_seen,
        } if !drain_seen.load(Ordering::SeqCst)
            && first_line.starts_with(&format!("{method} "))
            && !first_line.contains("labelSelector=")
            && !fault_injected.load(Ordering::SeqCst) =>
        {
            let matches_path = if *method == "POST" {
                first_line.contains("/configmaps")
                    && (!*target_seed_only || req_body.windows(4).any(|w| w == b"seed"))
            } else {
                first_line.contains("/configmaps/")
            };
            if matches_path {
                return Box::pin(handle_r8_wrong_kind_on_crud(
                    client,
                    upstream,
                    wrong_kind,
                    req_headers,
                    req_body,
                    fault_injected,
                ))
                .await;
            }
        }
        R7ProxyMode::Http200DeleteFailureStatus { drain_seen }
            if !drain_seen.load(Ordering::SeqCst)
                && first_line.starts_with("DELETE ")
                && first_line.contains("/configmaps/")
                && !fault_injected.load(Ordering::SeqCst) =>
        {
            return Box::pin(handle_r8_http200_delete_failure_status(
                client,
                upstream,
                req_headers,
                req_body,
                fault_injected,
            ))
            .await;
        }
        R7ProxyMode::SpoofGetUid { drain_seen }
            if !drain_seen.load(Ordering::SeqCst)
                && first_line.starts_with("GET ")
                && !first_line.contains("labelSelector=")
                && first_line.contains("/configmaps/")
                && !fault_injected.load(Ordering::SeqCst) =>
        {
            return Box::pin(handle_r8_spoof_get_uid(
                client,
                upstream,
                req_headers,
                req_body,
                fault_injected,
            ))
            .await;
        }
        R7ProxyMode::ResumedProtobufWatchDowngradesToJson { sentinel_rv }
            if first_line.starts_with("POST ") && req_body.windows(5).any(|w| w == b"drain") =>
        {
            return Box::pin(handle_r8_capture_sentinel_rv(
                client,
                upstream,
                req_headers,
                req_body,
                sentinel_rv,
            ))
            .await;
        }
        R7ProxyMode::WatchUidConflictThenFinalList503 { drain_cm_json, .. }
            if first_line.starts_with("POST ") && req_body.windows(5).any(|w| w == b"drain") =>
        {
            return Box::pin(handle_r10_capture_drain_cm(
                client,
                upstream,
                req_headers,
                req_body,
                drain_cm_json,
            ))
            .await;
        }
        R7ProxyMode::WatchUidConflictThenFinalList503 {
            drain_cm_json,
            watch_consumed,
            final_list_failures,
        } if first_line.starts_with("GET ")
            && first_line.contains("labelSelector=")
            && drain_cm_json.lock().is_ok_and(|g| g.is_some()) =>
        {
            let attempt = final_list_failures.fetch_add(1, Ordering::SeqCst);
            if attempt < 3 {
                return Box::pin(handle_r10_fail_final_list(client, attempt, watch_consumed)).await;
            }
        }
        _ => {}
    }
    Ok(false)
}

async fn handle_r7_watch(
    client: &mut tokio::net::TcpStream,
    upstream: SocketAddr,
    mode: &R7ProxyMode,
    first_line: &str,
    req_headers: &[u8],
    req_idx: usize,
    fault_injected: &AtomicBool,
) -> std::io::Result<bool> {
    use tokio::io::AsyncWriteExt as _;
    match mode {
        R7ProxyMode::WatchListTimeoutEof { delay, always }
            if first_line.contains("sendInitialEvents=true")
                && (*always || !fault_injected.swap(true, Ordering::SeqCst)) =>
        {
            client
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await?;
            client.flush().await?;
            tokio::time::sleep(*delay).await;
            client.write_all(b"0\r\n\r\n").await?;
            client.flush().await?;
            return Ok(true);
        }
        R7ProxyMode::InitialWatchHttp410 if req_idx == 0 => {
            fault_injected.store(true, Ordering::SeqCst);
            let body = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old resource version: 1 (2)","reason":"Expired","code":410}"#;
            write_json_response(client, "410 Gone", body).await?;
            return Ok(true);
        }
        R7ProxyMode::NonRecoverableFirstResume {
            first_status,
            then_410,
        } => {
            if req_idx == 1 {
                fault_injected.store(true, Ordering::SeqCst);
                let (status_line, body): (&str, &[u8]) = if *first_status == 403 {
                    (
                        "403 Forbidden",
                        br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"forbidden resume","reason":"Forbidden","code":403}"#,
                    )
                } else {
                    (
                        "500 Internal Server Error",
                        br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"transient-looking 500 on first resume","reason":"InternalError","code":500}"#,
                    )
                };
                write_json_response(client, status_line, body).await?;
                return Ok(true);
            }
            if req_idx >= 2 && *then_410 {
                let body = br#"{"kind":"Status","apiVersion":"v1","metadata":{},"status":"Failure","message":"too old resource version","reason":"Expired","code":410}"#;
                write_json_response(client, "410 Gone", body).await?;
                return Ok(true);
            }
        }
        R7ProxyMode::TruncatedWatchFrameAtCleanEof if req_idx == 0 => {
            Box::pin(handle_r7_truncated_watch(
                client,
                upstream,
                req_headers,
                fault_injected,
            ))
            .await?;
            return Ok(true);
        }
        R7ProxyMode::WatchListRegressingBookmarksThenHealthy
            if first_line.contains("sendInitialEvents=true")
                && !fault_injected.swap(true, Ordering::SeqCst) =>
        {
            client
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await?;
            let bm9 = br#"{"type":"BOOKMARK","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"resourceVersion":"9"}}}"#;
            let mut f9 = bm9.to_vec();
            f9.push(b'\n');
            write_frame(client, &f9, true).await?;
            let bm8 = br#"{"type":"BOOKMARK","object":{"apiVersion":"v1","kind":"ConfigMap","metadata":{"resourceVersion":"8"}}}"#;
            let mut f8 = bm8.to_vec();
            f8.push(b'\n');
            write_frame(client, &f8, true).await?;
            client.write_all(b"0\r\n\r\n").await?;
            client.flush().await?;
            return Ok(true);
        }
        R7ProxyMode::DelayedWatchHeadersThenCleanEof { delay, count, seen }
            if first_line.contains("sendInitialEvents=true") =>
        {
            let idx = seen.fetch_add(1, Ordering::SeqCst);
            if idx < *count {
                fault_injected.store(true, Ordering::SeqCst);
                // Delay BEFORE sending response headers, then immediately send
                // headers + legal clean EOF (R8 P1-5).
                tokio::time::sleep(*delay).await;
                client
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
                    )
                    .await?;
                client.flush().await?;
                return Ok(true);
            }
        }
        R7ProxyMode::ResumedProtobufWatchDowngradesToJson { sentinel_rv } => {
            return Box::pin(handle_r8_resumed_protobuf_downgrade_watch(
                client,
                req_idx,
                sentinel_rv,
                fault_injected,
            ))
            .await;
        }
        R7ProxyMode::WatchUidConflictThenFinalList503 {
            drain_cm_json,
            watch_consumed,
            ..
        } if req_idx == 0 => {
            return Box::pin(handle_r10_watch_uid_conflict(
                client,
                drain_cm_json,
                watch_consumed,
                fault_injected,
            ))
            .await;
        }
        _ => {}
    }
    Ok(false)
}

async fn handle_r7_proxy_conn(
    mut client: tokio::net::TcpStream,
    upstream: SocketAddr,
    mode: R7ProxyMode,
    watch_requests: Arc<AtomicUsize>,
    fault_injected: Arc<AtomicBool>,
) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut req_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        req_buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = find_header_end(&req_buf) {
            break end;
        }
    };
    let content_len = parse_content_length(&req_buf[..header_end]);
    while req_buf.len() < header_end + content_len {
        let n = client.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        req_buf.extend_from_slice(&tmp[..n]);
    }
    let first_line = String::from_utf8_lossy(&req_buf[..header_end])
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let is_watch = first_line.starts_with("GET ") && first_line.contains("watch=true");
    let req_body = &req_buf[header_end..];

    if first_line.starts_with("POST ") && req_body.windows(5).any(|w| w == b"drain") {
        match &mode {
            R7ProxyMode::FakeDeleteAndEmptyUidCleanupReads { drain_seen }
            | R7ProxyMode::TamperFinalList { drain_seen, .. }
            | R7ProxyMode::CorruptCrudSuccessBody { drain_seen, .. }
            | R7ProxyMode::WrongKindOnCrud { drain_seen, .. }
            | R7ProxyMode::Http200DeleteFailureStatus { drain_seen }
            | R7ProxyMode::SpoofGetUid { drain_seen } => {
                drain_seen.store(true, Ordering::SeqCst);
            }
            _ => {}
        }
    }

    if !is_watch {
        if handle_r7_non_watch(
            &mut client,
            upstream,
            &mode,
            &first_line,
            &req_buf[..header_end],
            req_body,
            &fault_injected,
        )
        .await?
        {
            return Ok(());
        }
    } else {
        let req_idx = watch_requests.fetch_add(1, Ordering::SeqCst);
        if Box::pin(handle_r7_watch(
            &mut client,
            upstream,
            &mode,
            &first_line,
            &req_buf[..header_end],
            req_idx,
            &fault_injected,
        ))
        .await?
        {
            return Ok(());
        }
    }

    let mut up = tokio::net::TcpStream::connect(upstream).await?;
    up.write_all(&force_connection_close(&req_buf[..header_end]))
        .await?;
    up.write_all(req_body).await?;
    up.flush().await?;
    drop(tokio::io::copy(&mut up, &mut client).await);
    Ok(())
}

// R7 P0-1: A foreign ConfigMap returned for the driver's POST Create must NOT
// be enrolled into Ownership::proven or deleted during cleanup; it must fail
// as a protocol violation and retain the Create as unresolved.
#[test]
fn r7_p0_1_foreign_create_response_not_enrolled_or_deleted() {
    rt().block_on(async {
        let store = Arc::new(MvccCacher::new());
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
        let direct_url = format!("http://{}", server.local_addr());

        // Pre-create a foreign object using an external client AFTER we pick
        // a deterministic run nonce for a different object name (`k0`).
        // To pass preflight (which rejects names with the prefix), we intercept
        // the POST for `<prefix><nonce>-seed` and answer with a foreign object
        // whose name is `foreign-cm` (different name, different nonce, different UID)!
        let direct_client = TargetConfig::plain_url(direct_url)
            .build_client(WirePreference::JsonOnly)
            .expect("client");
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let foreign_cm = rk_api_core::ConfigMap {
            type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
            metadata: rk_api_meta::ObjectMeta {
                name: "foreign-owned-cm".to_owned(),
                namespace: "default".to_owned(),
                ..rk_api_meta::ObjectMeta::default()
            },
            data: Some(BTreeMap::from([("v".to_owned(), "foreign".to_owned())])),
            ..rk_api_core::ConfigMap::default()
        };
        let encoded = encode_kube_message(&foreign_cm, rk_client_api::ContentFormat::Json).unwrap();
        let created_raw = direct_client
            .create(
                &RequestContext::default(),
                &col,
                encoded,
                &CreateOptions::default(),
            )
            .await
            .expect("create foreign cm");
        let created_foreign: rk_api_core::ConfigMap =
            decode_kube_message(&created_raw.body).expect("decode foreign");
        let foreign_uid = created_foreign.metadata.uid.clone();
        assert!(!foreign_uid.is_empty());

        // Rewrite a copy claiming the driver's seed name but carrying the foreign UID
        // and foreign annotations (simulating an existing foreign object created at `k`
        // after preflight!). Also store it directly under the seed name after preflight?
        // Even simpler: use the real created foreign object's UID AND place a foreign
        // ConfigMap with the target seed name? No — if the server returns `foreign-owned-cm`
        // (or a ConfigMap with `seed_name` and `foreign_uid` & no matching nonce), the
        // buggy driver in aa5cb4e enrolls `(seed_name, foreign_uid)` and sends DELETE for
        // `seed_name` with `preconditions.uid = foreign_uid`!
        let run_nonce = "r7p01test001";
        let seed_name = format!("lincheck-{run_nonce}-seed");
        let mut fake_resp_cm = created_foreign.clone();
        fake_resp_cm.metadata.name = seed_name.clone();
        let fake_resp_bytes =
            encode_kube_message(&fake_resp_cm, rk_client_api::ContentFormat::Json)
                .unwrap()
                .bytes
                .to_vec();

        // Also track whether ANY DELETE request carrying `foreign_uid` is ever sent!
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::ForeignCreateResponse {
                target_name: seed_name.clone(),
                foreign_json: fake_resp_bytes,
            },
        )
        .await;

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.run_nonce_override = Some(run_nonce.to_owned());
        cfg.workers = 1;
        cfg.ops_per_worker = 2;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        cfg.ambiguous_create_wait = Duration::from_millis(50);

        let res = run_http_linearizability(&cfg).await;
        assert!(
            proxy.was_fault_injected(),
            "proxy must have intercepted seed Create"
        );

        // Must fail as ProtocolViolation (not enroll foreign UID!) and keep
        // the Create unresolved in cleanup_unconfirmed.
        match res {
            Err(err) => {
                assert_eq!(
                    err.kind,
                    DriverErrorKind::ProtocolViolation,
                    "foreign Create response must fail with ProtocolViolation, got {err:?}"
                );
                let unconfirmed = err
                    .cleanup_unconfirmed
                    .as_ref()
                    .expect("foreign Create must remain unresolved in cleanup_unconfirmed");
                assert!(
                    unconfirmed
                        .unresolved_creates
                        .iter()
                        .any(|u| u.key == seed_name),
                    "seed Create must be retained as unresolved: {unconfirmed:?}"
                );
            }
            Ok(report) => {
                panic!(
                    "foreign Create response must NOT pass seed creation (verdict={:?})",
                    report.verdict()
                );
            }
        }
        // Foreign object must still exist untouched.
        let still = direct_client
            .get(
                &RequestContext::default(),
                &ObjectRef::namespaced(
                    GroupVersionResource::core_v1("configmaps"),
                    "default",
                    "foreign-owned-cm",
                ),
                &GetOptions::default(),
            )
            .await
            .expect("foreign object must survive");
        let still_cm: rk_api_core::ConfigMap = decode_kube_message(&still.body).unwrap();
        assert_eq!(still_cm.metadata.uid, foreign_uid);

        proxy.shutdown();
        server.shutdown().await;
    });
}

// R7 P1-2: Malformed cleanup GET/LIST returning an empty UID must NEVER certify
// a surviving proven object as gone.
#[test]
fn r7_p1_2_malformed_cleanup_get_and_list_do_not_certify_survivor_gone() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let drain_seen = Arc::new(AtomicBool::new(false));
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::FakeDeleteAndEmptyUidCleanupReads {
                drain_seen: Arc::clone(&drain_seen),
            },
        )
        .await;

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        cfg.ambiguous_create_wait = Duration::from_millis(50);

        let report = run_http_linearizability(&cfg)
            .await
            .expect("driver should complete and run cleanup");
        assert!(proxy.was_fault_injected(), "proxy must have faked cleanup DELETE");
        assert!(
            report.cleanup_error.is_some(),
            "cleanup MUST report an error when verification GET/LIST return empty UIDs for surviving objects, got cleanup_error=None, unconfirmed={:?}",
            report.cleanup_unconfirmed
        );

        proxy.shutdown();
        server.shutdown().await;
    });
}

// R7 P1-9:
// (a) Legal server timeoutSeconds EOF during WatchList initialization retries
//     before writers start and succeeds (or returns Inconclusive on deadline,
//     NEVER Violation).
// (b) Initial HTTP 410 on watch open is preserved as WatchEnd::HistoryCompacted
//     (Inconclusive), NOT DriverErrorKind::WatchStart.
#[test]
fn r7_p1_9_watchlist_timeout_eof_and_initial_http_410() {
    rt().block_on(async {
        // (a1) Single WatchList timeoutSeconds EOF before bookmark -> retries and passes!
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::WatchListTimeoutEof {
                delay: Duration::from_millis(950),
                always: false,
            },
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Json;
        cfg.watch_timeout_seconds = 1;
        cfg.watch_drain_timeout = Duration::from_secs(4);
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(proxy.was_fault_injected());
        assert_eq!(
            report.verdict(),
            RunVerdict::Passed,
            "single server timeoutSeconds EOF during WatchList init must retry and pass: runs={:?} watch={:?}",
            report.watch_runs,
            report.watch_validation
        );
        proxy.shutdown();
        server.shutdown().await;

        // (a2) Repeated server timeoutSeconds EOF during WatchList init until deadline -> Inconclusive!
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::WatchListTimeoutEof {
                delay: Duration::from_millis(950),
                always: true,
            },
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 2;
        cfg.wire_mode = WireMode::Json;
        cfg.watch_timeout_seconds = 1;
        cfg.watch_drain_timeout = Duration::from_millis(2200);
        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert_eq!(
            report.verdict(),
            RunVerdict::Inconclusive,
            "repeated legal server timeoutSeconds EOF during WatchList init must be Inconclusive, NEVER Violation: runs={:?} watch={:?}",
            report.watch_runs,
            report.watch_validation
        );
        assert!(report.proved_watch_violations().is_empty());
        proxy.shutdown();
        server.shutdown().await;

        // (b) Initial HTTP 410 on watch open -> WatchEnd::HistoryCompacted + Inconclusive!
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy = R7Proxy::start(server.local_addr(), R7ProxyMode::InitialWatchHttp410).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        let report = run_http_linearizability(&cfg)
            .await
            .expect("initial HTTP 410 must NOT fail with DriverErrorKind::WatchStart");
        assert_eq!(report.watch_runs[0].end, WatchEnd::HistoryCompacted);
        assert_eq!(report.verdict(), RunVerdict::Inconclusive);
        assert!(report.proved_watch_violations().is_empty());
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R7 P0-10 (end-to-end): A truncated trailing watch frame at clean HTTP EOF
// must fail with WatchEnd::ProtocolError + Violation and NEVER resume past it.
#[test]
fn r7_p0_10_truncated_watch_frame_at_clean_eof_is_protocol_violation() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::TruncatedWatchFrameAtCleanEof,
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.seed = 11;
        cfg.workers = 2;
        cfg.ops_per_worker = 20;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(proxy.was_fault_injected());
        assert_eq!(
            proxy.watch_request_count(),
            1,
            "driver must NOT resume after a truncated trailing frame at clean HTTP EOF"
        );
        assert_eq!(
            report.watch_runs[0].end,
            WatchEnd::ProtocolError,
            "expected ProtocolError, got {:?}",
            report.watch_runs
        );
        assert_eq!(report.verdict(), RunVerdict::Violation);
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R7 P1-11: A non-recoverable API error (500 or 403) when opening a resumed
// watch stream must NOT be retried even if a second resume would succeed or
// return 410 Gone.
#[test]
fn r7_p1_11_nonrecoverable_resume_error_retained_even_when_second_resume_succeeds_or_410() {
    rt().block_on(async {
        for (first_status, then_410) in [(500u16, false), (403u16, true)] {
            let server =
                bind_apiserver_with_bookmarks(TestStore::new(MvccCacher::new()), Duration::from_secs(3600)).await;
            let proxy = R7Proxy::start(
                server.local_addr(),
                R7ProxyMode::NonRecoverableFirstResume {
                    first_status,
                    then_410,
                },
            )
            .await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.workers = 1;
            cfg.ops_per_worker = 4;
            cfg.key_count = 1;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;
            cfg.watch_timeout_seconds = 1;
            cfg.quiet_before_drain = Duration::from_millis(2200);
            cfg.watch_drain_timeout = Duration::from_secs(2);

            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert!(proxy.was_fault_injected());
            assert_eq!(
                proxy.watch_request_count(),
                2,
                "first_status={first_status} then_410={then_410}: must stop after first terminal resume error (no 2nd resume)"
            );
            assert_eq!(
                report.watch_runs[0].end,
                WatchEnd::ServerError,
                "first_status={first_status} then_410={then_410}: {:?}",
                report.watch_runs
            );
            assert_eq!(
                report.verdict(),
                RunVerdict::Violation,
                "first_status={first_status} then_410={then_410}: non-recoverable resume error must remain Violation"
            );
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// R7 P1-12 (end-to-end): Scoped final List adding `binaryData` or clearing
// `metadata.namespace` must be rejected as a protocol violation.
#[test]
fn r7_p1_12_list_binary_data_and_empty_namespace_rejected() {
    rt().block_on(async {
        for add_binary_data in [true, false] {
            let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
            let drain_seen = Arc::new(AtomicBool::new(false));
            let proxy = R7Proxy::start(
                server.local_addr(),
                R7ProxyMode::TamperFinalList {
                    drain_seen,
                    add_binary_data,
                },
            )
            .await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.workers = 1;
            cfg.ops_per_worker = 4;
            cfg.key_count = 1;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;

            let res = run_http_linearizability(&cfg).await;
            assert!(proxy.was_fault_injected());
            match res {
                Err(e) => {
                    assert_eq!(
                        e.kind,
                        DriverErrorKind::ProtocolViolation,
                        "add_binary_data={add_binary_data}: expected ProtocolViolation, got {e:?}"
                    );
                }
                Ok(report) => {
                    assert_eq!(
                        report.verdict(),
                        RunVerdict::Violation,
                        "add_binary_data={add_binary_data}: tampered List must NOT pass"
                    );
                }
            }
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// R7 P1-13: Malformed successful HTTP 200 GET, UPDATE, and DELETE response
// bodies must produce RunVerdict::Violation even when watches & final List are valid.
#[test]
fn r7_p1_13_malformed_successful_crud_responses_fail_as_violation() {
    rt().block_on(async {
        for method in ["GET", "PUT", "DELETE"] {
            let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
            let drain_seen = Arc::new(AtomicBool::new(false));
            let proxy = R7Proxy::start(
                server.local_addr(),
                R7ProxyMode::CorruptCrudSuccessBody { method, drain_seen },
            )
            .await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.seed = 42;
            cfg.workers = 2;
            cfg.ops_per_worker = 25;
            cfg.key_count = 2;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;

            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert!(
                proxy.was_fault_injected(),
                "method={method}: proxy must have corrupted a 200 response"
            );
            assert_eq!(
                report.verdict(),
                RunVerdict::Violation,
                "method={method}: malformed 200 {method} response must produce Violation, not {:?}",
                report.verdict()
            );
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// R7 P1-14: The advertised checker timeout must cover watch validation (returning
// Inconclusive on expiry while preserving any violations already proved).
#[test]
fn r7_p1_14_checker_timeout_covers_watch_validation_and_preserves_proved_violations() {
    rt().block_on(async {
        // (a) Zero checker timeout on a clean run -> Inconclusive + checker_budget_exhausted,
        //     AND watch_validation must also respect the expired deadline (never Ok!).
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(format!(
            "http://{}",
            server.local_addr()
        )));
        cfg.workers = 2;
        cfg.ops_per_worker = 8;
        cfg.key_count = 2;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        cfg.check_config.timeout = Some(Duration::ZERO);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert_eq!(report.verdict(), RunVerdict::Inconclusive);
        assert!(report.checker_budget_exhausted());
        assert!(
            report.watch_validation.is_err(),
            "watch_validation must NOT return Ok after checker timeout expired: {:?}",
            report.watch_validation
        );
        server.shutdown().await;

        // (b) Expired checker timeout when a watch protocol violation was ALREADY
        //     proved must preserve RunVerdict::Violation!
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy =
            WatchFaultProxy::start(server.local_addr(), WatchProxyFault::MalformedWireFrame).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.seed = 11;
        cfg.workers = 2;
        cfg.ops_per_worker = 20;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;
        cfg.check_config.timeout = Some(Duration::ZERO);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(proxy.was_fault_injected());
        assert_eq!(report.watch_runs[0].end, WatchEnd::ProtocolError);
        assert_eq!(
            report.verdict(),
            RunVerdict::Violation,
            "already-proved ProtocolViolation must NOT be lost when checker timeout expires: {:?}",
            report.watch_validation
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R7 P1-15: A copied replacement carrying the same `(name, create_nonce)` and
// attempt marker but a DIFFERENT UID must NOT qualify as an injected-fault survivor.
#[test]
fn r7_p1_15_copied_replacement_with_different_uid_rejected() {
    let injected: BTreeSet<String> = ["nonce-1".to_owned()].into_iter().collect();
    let committed: BTreeSet<(String, String, String)> = [(
        "p-k0".to_owned(),
        "uid-original-committed".to_owned(),
        "nonce-1".to_owned(),
    )]
    .into_iter()
    .collect();
    let copied = CleanupUnconfirmed {
        unresolved_creates: vec![UnresolvedCreate {
            key: "p-k0".to_owned(),
            create_nonce: "nonce-1".to_owned(),
            op_id: Some(0),
            detail: Some("uncertain".to_owned()),
        }],
        unowned_objects: vec![UnownedObject {
            name: "p-k0".to_owned(),
            uid: "uid-copied-replacement".to_owned(),
            carries_attempt_marker: true,
            create_nonce: Some("nonce-1".to_owned()),
        }],
    };
    assert!(
        classify_cleanup_unconfirmed(&copied, &injected, &committed, None).is_err(),
        "copied replacement with a different UID must be rejected even with matching nonce & attempt marker"
    );
    // Nearest legal case: exact `(name, uid, nonce)` tuple matches.
    let exact = CleanupUnconfirmed {
        unresolved_creates: copied.unresolved_creates,
        unowned_objects: vec![UnownedObject {
            name: "p-k0".to_owned(),
            uid: "uid-original-committed".to_owned(),
            carries_attempt_marker: true,
            create_nonce: Some("nonce-1".to_owned()),
        }],
    };
    assert!(
        classify_cleanup_unconfirmed(&exact, &injected, &committed, None).is_ok(),
        "exact (name, uid, nonce) from CommittedThenError must be accepted"
    );
}

// ============================================================================
// R8 regression tests (P1-4, P1-5, P1-6, P1-8, P1-9, P1-10, P1-11, P1-12, P1-14)
// ============================================================================

// R8 P1-4: WatchList initial segment delivering regressing progress bookmarks
// (9 -> 8) followed by EOF and a healthy retry must NOT clear/hide the
// regressing bookmarks; it must report RegressingBookmark -> Violation.
#[test]
fn r8_p1_4_watchlist_regressing_bookmarks_before_eof_and_healthy_retry() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::WatchListRegressingBookmarksThenHealthy,
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 2; // w0 = standard watch, w1 = WatchList
        cfg.wire_mode = WireMode::Json;

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(proxy.was_fault_injected());
        assert_eq!(
            report.verdict(),
            RunVerdict::Violation,
            "regressing bookmarks (9 -> 8) before WatchList EOF must NOT vanish on retry: {:?}",
            report.watch_validation
        );
        let errs = report
            .watch_validation
            .as_ref()
            .expect_err("expected watch violation");
        assert!(
            errs.iter()
                .any(|e| e.kind == WatchViolationKind::RegressingBookmark),
            "expected RegressingBookmark violation, got {errs:?}"
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R8 P1-5: Delayed WatchList response headers near `timeoutSeconds` followed by
// three legal clean EOFs must count header wait toward watch duration and retry
// cleanly rather than producing a false ServerClosed Violation.
#[test]
fn r8_p1_5_delayed_watch_headers_and_legal_clean_eof_not_false_violation() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let seen = Arc::new(AtomicUsize::new(0));
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::DelayedWatchHeadersThenCleanEof {
                delay: Duration::from_millis(850),
                count: 3,
                seen: Arc::clone(&seen),
            },
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 4;
        cfg.key_count = 1;
        cfg.watches = 2; // w1 = WatchList
        cfg.wire_mode = WireMode::Json;
        cfg.watch_timeout_seconds = 1;
        cfg.watch_drain_timeout = Duration::from_secs(10);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(proxy.was_fault_injected());
        assert!(
            seen.load(Ordering::SeqCst) >= 4,
            "expected 3 delayed-header clean EOFs + 4th healthy retry, got {}",
            seen.load(Ordering::SeqCst)
        );
        assert_eq!(
            report.verdict(),
            RunVerdict::Passed,
            "3 delayed-header legal clean EOFs followed by healthy WatchList must PASS, got {:?}",
            report.watch_validation
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R8 P1-6 (live driver half): When a watch resume hits HTTP 403/500 (ServerError)
// AND the checker timeout expires, RunVerdict MUST stay Violation (never
// downgraded to mere SearchBudgetExhausted / Inconclusive).
#[test]
fn r8_p1_6_expired_checker_timeout_preserves_watch_resume_server_error() {
    rt().block_on(async {
        for status in [403u16, 500u16] {
            let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
            let proxy = R7Proxy::start(
                server.local_addr(),
                R7ProxyMode::NonRecoverableFirstResume {
                    first_status: status,
                    then_410: false,
                },
            )
            .await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.workers = 1;
            cfg.ops_per_worker = 4;
            cfg.key_count = 1;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;
            cfg.watch_timeout_seconds = 1;
            cfg.quiet_before_drain = Duration::from_millis(1200);
            cfg.check_config.timeout = Some(Duration::ZERO);

            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert!(
                proxy.was_fault_injected(),
                "status={status}: resume error must have fired"
            );
            assert_eq!(report.watch_runs[0].end, WatchEnd::ServerError);
            assert_eq!(
                report.verdict(),
                RunVerdict::Violation,
                "status={status}: ServerError resume must stay Violation even when checker timeout expired: {:?}",
                report.watch_validation
            );
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// R8 P1-8: Successful JSON CRUD response with wrong `kind` (e.g. `Secret` or
// `NoSuchKind`) and matching metadata/data must fail as ProtocolViolation!
#[test]
fn r8_p1_8_crud_response_wrong_kind_flagged_as_protocol_violation() {
    rt().block_on(async {
        for (method, wrong_kind) in [("GET", "Secret"), ("PUT", "NoSuchKind")] {
            let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
            let drain_seen = Arc::new(AtomicBool::new(false));
            let proxy = R7Proxy::start(
                server.local_addr(),
                R7ProxyMode::WrongKindOnCrud {
                    method,
                    wrong_kind,
                    target_seed_only: false,
                    drain_seen,
                },
            )
            .await;
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
            cfg.seed = 42;
            cfg.workers = 2;
            cfg.ops_per_worker = 25;
            cfg.key_count = 2;
            cfg.watches = 1;
            cfg.wire_mode = WireMode::Json;

            let report = run_http_linearizability(&cfg).await.expect("driver");
            assert!(
                proxy.was_fault_injected(),
                "method={method} kind={wrong_kind}: proxy must have rewritten kind"
            );
            assert_eq!(
                report.verdict(),
                RunVerdict::Violation,
                "method={method} kind={wrong_kind}: wrong kind on CRUD must produce Violation"
            );
            assert!(
                report.has_crud_protocol_error(),
                "expected KvOutput::ProtocolError for wrong kind"
            );
            proxy.shutdown();
            server.shutdown().await;
        }
    });
}

// R8 P1-9: HTTP 200 DELETE carrying a `Status` with `status: "Failure"` must
// be recorded as ProtocolError -> Violation, NOT projected as Deleted!
#[test]
fn r8_p1_9_http200_delete_failure_status_flagged_as_protocol_violation() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let drain_seen = Arc::new(AtomicBool::new(false));
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::Http200DeleteFailureStatus { drain_seen },
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.seed = 42;
        cfg.workers = 2;
        cfg.ops_per_worker = 30;
        cfg.key_count = 2;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            proxy.was_fault_injected(),
            "proxy must have injected HTTP 200 Status Failure on DELETE"
        );
        assert_eq!(
            report.verdict(),
            RunVerdict::Violation,
            "HTTP 200 DELETE Status Failure must produce Violation, not Deleted"
        );
        assert!(
            report.has_crud_protocol_error(),
            "HTTP 200 DELETE Status Failure must record KvOutput::ProtocolError"
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R8 P1-10: A GET returning the right name/value/RV with a different non-empty
// foreign UID must be flagged as a violation rather than silently ignored!
#[test]
fn r8_p1_10_get_mismatched_foreign_uid_flagged_as_violation() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let drain_seen = Arc::new(AtomicBool::new(false));
        let proxy =
            R7Proxy::start(server.local_addr(), R7ProxyMode::SpoofGetUid { drain_seen }).await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.seed = 42;
        cfg.workers = 2;
        cfg.ops_per_worker = 25;
        cfg.key_count = 2;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Json;

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(
            proxy.was_fault_injected(),
            "proxy must have spoofed UID on a worker GET"
        );
        assert_eq!(
            report.verdict(),
            RunVerdict::Violation,
            "GET returning foreign/mismatched UID must produce Violation"
        );
        assert!(
            report.has_crud_protocol_error(),
            "GET with spoofed UID must record KvOutput::ProtocolError"
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R8 P1-11: CLI exits 1 on seed Create ProtocolViolation (proved violation),
// and exits 2 on unreachable/transport driver errors.
#[test]
fn r8_p1_11_cli_exits_1_on_seed_protocol_violation_and_2_on_driver_error() {
    let bin = env!("CARGO_BIN_EXE_rk-linearizability");
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let drain_seen = Arc::new(AtomicBool::new(false));
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::WrongKindOnCrud {
                method: "POST",
                wrong_kind: "Secret",
                target_seed_only: true,
                drain_seen,
            },
        )
        .await;
        let output = tokio::task::spawn_blocking({
            let url = proxy.url();
            move || {
                std::process::Command::new(bin)
                    .args([
                        "--url",
                        &url,
                        "--format",
                        "json",
                        "--workers",
                        "1",
                        "--ops-per-worker",
                        "2",
                        "--watches",
                        "1",
                    ])
                    .output()
                    .expect("run rk-linearizability")
            }
        })
        .await
        .expect("join");
        assert!(
            proxy.was_fault_injected(),
            "seed POST must have been tampered"
        );
        assert_eq!(
            output.status.code(),
            Some(1),
            "seed Create ProtocolViolation must exit 1 (proved violation), stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        proxy.shutdown();
        server.shutdown().await;

        // Control: unreachable transport error exits 2.
        let closed_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let dead_addr = closed_listener.local_addr().expect("addr");
        drop(closed_listener);
        let dead_url = format!("http://{dead_addr}");
        let output2 = std::process::Command::new(bin)
            .args([
                "--url",
                &dead_url,
                "--format",
                "json",
                "--workers",
                "1",
                "--ops-per-worker",
                "1",
                "--watches",
                "1",
            ])
            .output()
            .expect("run rk-linearizability");
        assert_eq!(
            output2.status.code(),
            Some(2),
            "transport failure must exit 2, stderr: {}",
            String::from_utf8_lossy(&output2.stderr)
        );
    });
}

// R8 P1-12: The Err branch of the fault-injection harness MUST inspect
// `leftover_entries` when cleanup reported success, failing if any unreported
// stored survivor remains.
#[test]
fn r8_p1_12_err_branch_rejects_unreported_leftover_survivor() {
    let empty_nonces = BTreeSet::new();
    let empty_creates = BTreeSet::new();
    let err = DriverError {
        kind: DriverErrorKind::FinalRead,
        message: "final quorum list failed: injected transient_read".to_owned(),
        cleanup_error: None,
        cleanup_unconfirmed: None,
    };
    // Build a stored ConfigMap entry left behind in the backing store.
    let cm = rk_api_core::ConfigMap {
        type_meta: rk_api_meta::TypeMeta::new("v1", "ConfigMap"),
        metadata: rk_api_meta::ObjectMeta {
            name: "lincheck-leaked-k0".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-unreported-survivor".to_owned(),
            ..rk_api_meta::ObjectMeta::default()
        },
        ..rk_api_core::ConfigMap::default()
    };
    let encoded =
        rk_client_remote::encode_kube_message(&cm, rk_client_api::ContentFormat::Json).unwrap();
    let leftover = vec![rk_store_api::KvEntry {
        key: bytes::Bytes::from_static(b"/registry/configmaps/default/lincheck-leaked-k0"),
        value: encoded.bytes,
        create_rev: Revision(1),
        mod_rev: Revision(1),
        version: 1,
    }];

    // Clean store -> retryable.
    assert!(
        classify_driver_failure(&err, &empty_nonces, &empty_creates, &[]).is_ok(),
        "fault-marked FinalRead with zero leftovers must be retryable"
    );
    // Unreported stored survivor -> MUST FAIL!
    let why = classify_driver_failure(&err, &empty_nonces, &empty_creates, &leftover)
        .expect_err("Err branch must NOT excuse an unreported stored survivor");
    assert!(
        why.contains("leftover stored objects differ"),
        "expected leftover mismatch reason, got: {why}"
    );
}

// R8 P1-14: A resumed protobuf watch that negotiates JSON and delivers ONLY a
// fence bookmark MUST record JSON in BOTH `wire_formats` counts AND the watch
// stream's per-segment `wire_formats` list so pure-protobuf smoke catches it.
#[test]
fn r8_p1_14_resumed_protobuf_watch_negotiating_json_is_recorded() {
    rt().block_on(async {
        let server = bind_apiserver(TestStore::new(MvccCacher::new())).await;
        let sentinel_rv = Arc::new(AtomicU64::new(0));
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::ResumedProtobufWatchDowngradesToJson {
                sentinel_rv: Arc::clone(&sentinel_rv),
            },
        )
        .await;
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(proxy.url()));
        cfg.workers = 1;
        cfg.ops_per_worker = 2;
        cfg.key_count = 1;
        cfg.watches = 1;
        cfg.wire_mode = WireMode::Protobuf;
        cfg.watch_timeout_seconds = 1;
        cfg.quiet_before_drain = Duration::from_millis(500);

        let report = run_http_linearizability(&cfg).await.expect("driver");
        assert!(proxy.was_fault_injected());
        assert_eq!(report.watch_runs[0].segments, 2);
        assert!(
            report.wire_formats.json > 0,
            "resumed JSON bookmark-only watch MUST increment report.wire_formats.json: {:?}",
            report.wire_formats
        );
        assert_eq!(
            report.watches[0].wire_formats,
            vec!["protobuf".to_owned(), "json".to_owned()],
            "watch record must track every connection's negotiated wire format"
        );
        proxy.shutdown();
        server.shutdown().await;
    });
}

// R9 P1-7 / P1-8: the release smoke report validator (run under
// PYTHONOPTIMIZE=1) requires an explicit non-empty `wire_formats` list with
// exactly one entry per segment, and checks every segment of every watch
// against the exact format assigned to THAT watch (mixed: even json, odd
// protobuf), rejecting e.g. `wire_formats: []` and `[json, json, json, protobuf]`.
#[test]
fn r9_p1_7_p1_8_release_smoke_report_validator_rejects_bad_wire_formats() {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/apiserver-linearizability/run-release-smoke.sh");
    let out = Command::new("bash")
        .arg(&script)
        .arg("--self-test")
        .env("PYTHONOPTIMIZE", "1")
        .output()
        .expect("run release smoke --self-test (needs bash + python3)");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "release smoke report validator self-test failed: {stderr}"
    );
    for case in [
        "p1_7-empty-wire-formats (reject)",
        "p1_7-missing-wire-formats (reject)",
        "p1_7-more-formats-than-segments (reject)",
        "p1_8-mixed-watch1-negotiated-json (reject)",
        "p1_8-mixed-swapped (reject)",
        "ok-mixed-4 (pass)",
    ] {
        assert!(
            stderr.contains(&format!("ok   {case}")),
            "self-test case {case} missing from output: {stderr}"
        );
    }
}

// R10 P1-4: a Create response records UID A for `<drain>@rv`, then a watch
// event records contradicting UID B for `<drain>@rv`, and then the final quorum
// List exhausts its transport retries (`FinalRead`). The driver must resolve
// the recorded UID conflict on the common return path (CLI exit 1, NOT exit 2),
// retain the `FinalRead` transport failure as secondary detail, and still run
// cleanup to purge all owned ConfigMaps.
#[test]
fn r10_p1_4_uid_conflict_before_final_list_transport_failure_exits_1_and_runs_cleanup() {
    let bin = env!("CARGO_BIN_EXE_rk-linearizability");
    rt().block_on(async {
        let store = Arc::new(MvccCacher::new());
        let server = bind_apiserver(TestStore::shared(Arc::clone(&store))).await;
        let drain_cm_json = Arc::new(Mutex::new(None));
        let watch_consumed = Arc::new(AtomicBool::new(false));
        let final_list_failures = Arc::new(AtomicUsize::new(0));
        let proxy = R7Proxy::start(
            server.local_addr(),
            R7ProxyMode::WatchUidConflictThenFinalList503 {
                drain_cm_json: Arc::clone(&drain_cm_json),
                watch_consumed: Arc::clone(&watch_consumed),
                final_list_failures: Arc::clone(&final_list_failures),
            },
        )
        .await;

        let output = tokio::task::spawn_blocking({
            let url = proxy.url();
            move || {
                Command::new(bin)
                    .args([
                        "--url",
                        &url,
                        "--format",
                        "json",
                        "--workers",
                        "0",
                        "--ops-per-worker",
                        "0",
                        "--watches",
                        "1",
                    ])
                    .output()
                    .expect("run rk-linearizability")
            }
        })
        .await
        .expect("join");

        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            proxy.was_fault_injected(),
            "proxy must have injected contradicting watch UID; stderr: {stderr}"
        );
        assert!(
            final_list_failures.load(Ordering::SeqCst) >= 3,
            "all 3 final quorum List attempts must have failed; stderr: {stderr}"
        );
        assert_eq!(
            output.status.code(),
            Some(1),
            "recorded UID contradiction must override FinalRead for CLI exit 1, stderr: {stderr}"
        );
        assert!(
            stderr.contains("uid-watch-contradiction-r10"),
            "stderr must include recorded UID contradiction, got: {stderr}"
        );
        assert!(
            stderr.contains("FinalRead") && stderr.contains("final quorum list failed"),
            "stderr must retain FinalRead transport failure as secondary detail, got: {stderr}"
        );

        // Cleanup MUST still have deleted both seed and drain ConfigMaps.
        let remaining = store
            .list_page(b"/registry/configmaps/default/", None, 100, None)
            .await
            .expect("list backing store");
        assert!(
            remaining.entries.is_empty(),
            "cleanup MUST purge all owned ConfigMaps even after UID conflict + FinalRead, remaining={}",
            remaining.entries.len()
        );

        proxy.shutdown();
        server.shutdown().await;
    });
}
