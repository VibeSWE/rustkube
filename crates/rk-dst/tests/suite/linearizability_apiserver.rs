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
    CollectionRef, CreateOptions, GetOptions, GroupVersionResource, ObjectRef, RequestContext,
    RkClient, UpdateOptions,
};
use rk_client_remote::{WirePreference, decode_kube_message, encode_kube_message};
use rk_dst::k8s_driver::{DriverConfig, TargetConfig, WireMode, run_http_linearizability};
use rk_dst::kv_model::{GetRvMode, KvInput, KvModel, KvOutput, LiveEntry};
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
    let pipeline = Arc::new(ApiPipeline::new(store));
    ApiServer::new(pipeline)
        .with_bookmark_interval(Duration::from_millis(120))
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

#[test]
fn rk_apiserver_dst_fault_injection_and_deterministic_sim_linearizability() {
    // Part A: Live HTTP rk-apiserver backed by FaultInjectingStore<MvccCacher>
    // with seeded TransientRead, WriteNotCommitted, and CommittedThenError faults.
    // Every retry attempt gets a FRESH store + server (P1-2) and the accepted run
    // MUST actually exercise CommittedThenError (P2-7).
    rt().block_on(async {
        let mut last_err: Option<String> = None;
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

            let res = run_http_linearizability(&cfg).await;
            let committed_then_err = faulty.worker_committed_then_error_count() as u64;
            let total_faults = faulty.trace_count("transient_read")
                + faulty.trace_count("write_not_committed")
                + committed_then_err;
            server.shutdown().await;

            match res {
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
                    if committed_then_err > 0 {
                        accepted = Some((r, committed_then_err, total_faults));
                        break;
                    }
                    last_err = Some(format!(
                        "attempt {attempt} succeeded without firing committed_then_error"
                    ));
                }
                Err(e) => {
                    last_err = Some(format!("attempt {attempt}: {e}"));
                }
            }
            // A skipped attempt is a driver-level outcome (an injected fault hit
            // the seed/baseline/final step), never a checker verdict; log it so
            // a stress run shows how often and why attempts are retried.
            eprintln!("fault-injection retry: {last_err:?}");
        }
        let (report, committed_then_err, total_faults) = accepted
            .unwrap_or_else(|| panic!("fault-injected run failed after retries: {last_err:?}"));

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
                    if self.seen_live == 2 && !self.bug_triggered.load(Ordering::SeqCst) {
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
        cfg.ops_per_worker = 12;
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
        assert!(
            err.contains("pre-existing object collision"),
            "unexpected collision error: {err}"
        );

        server.shutdown().await;
    });
}

struct FailFinalListStore {
    inner: MvccCacher,
    list_calls: AtomicUsize,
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
            // Call 0: pre-flight collision list; Call 1: baseline list; Call 2: final list -> FAIL!
            // Call 3+: cleanup list -> succeed so cleanup can verify and purge all owned objects.
            if n == 2 && p.starts_with(b"/registry/configmaps/") {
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
        let store = Arc::new(FailFinalListStore {
            inner: MvccCacher::new(),
            list_calls: AtomicUsize::new(0),
        });
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(&url));
        cfg.workers = 0; // Only pre-flight (0), baseline (1), and final list (2) run!
        cfg.ops_per_worker = 0;
        cfg.watches = 0;
        cfg.cleanup = true;

        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("injected final list failure should return Err");
        assert!(err.contains("final quorum list failed"), "{err}");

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
        assert!(
            err.contains("Forbidden") || err.contains("403") || err.contains("read-only"),
            "expected 403/Forbidden error, got: {err}"
        );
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
        assert!(
            err.contains("hard write rejection")
                || err.contains("Forbidden")
                || err.contains("403"),
            "expected hard write rejection error, got: {err}"
        );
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
        assert!(
            err.contains("duplicate ConfigMap"),
            "expected duplicate ConfigMap error, got: {err}"
        );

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
        //         lists the winner's same-name, same-label seed; only the
        //         per-attempt marker stops it from adopting the winner's UID.
        for (case, ambiguous) in [false, true].into_iter().enumerate() {
            let store = Arc::new(RaceSeedCollisionStore {
                inner: MvccCacher::new(),
                winner_injected: AtomicBool::new(false),
                winner_uid: Mutex::new(None),
                loser_create_is_ambiguous: ambiguous,
            });
            let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
            let url = format!("http://{}", server.local_addr());

            let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
            cfg.run_nonce_override = Some(format!("deadbeef000{case}"));
            cfg.workers = 1;
            cfg.ops_per_worker = 2;
            cfg.watches = 0;
            cfg.cleanup = true;

            let err = run_http_linearizability(&cfg)
                .await
                .expect_err("loser of a same-nonce seed collision MUST fail");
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
            let want = match mode {
                BaselineCorruption::StaleListRv => "initial baseline list returned stale",
                BaselineCorruption::WrongSeedValue => "initial baseline list map mismatch",
            };
            assert!(
                err.contains(want),
                "expected {want:?} rejection, got: {err}"
            );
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

        // Case B: persistent cleanup delete failures propagate as Err.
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

        let err = run_http_linearizability(&cfg2)
            .await
            .expect_err("persistent cleanup failure MUST be propagated");
        assert!(
            err.contains("cleanup failed"),
            "expected cleanup failure propagation, got: {err}"
        );
        srv2.shutdown().await;
    });
}
