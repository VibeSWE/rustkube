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
//!   lost CAS update, dropped watch event, out-of-order watch RV), each driven
//!   through the real HTTP workload driver and caught as a proven violation.
//! * Read-only (`403 Forbidden`) credentials fail the run cleanly; a name/label
//!   collision with pre-existing objects fails closed without touching them.
//! * External `kube-apiserver` control path verification via `--kubeconfig` file,
//!   unrelated-object isolation (`kube-root-ca.crt`), and the `rk-linearizability`
//!   CLI. The real pinned stock `kube-apiserver v1.37.3` + `etcd` control run is
//!   `tools/apiserver-linearizability/run-stock-control.sh` (sandbox only).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::cast_possible_truncation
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

use rk_apiserver::{ApiPipeline, ApiServer, Authorizer, AuthzAttributes, Decision, ServerHandle};
use rk_authn::{CaBootstrapConfig, ClusterCa, LeafCertSpec, LeafKeyUsage, SystemClock};
use rk_client_api::{
    CollectionRef, CreateOptions, GetOptions, GroupVersionResource, ObjectRef, RequestContext,
    RkClient,
};
use rk_client_remote::{WirePreference, decode_kube_message, encode_kube_message};
use rk_dst::k8s_driver::{
    DriverConfig, LinearizabilityRunReport, RUN_LABEL_KEY, TargetConfig, WireMode,
    run_http_linearizability,
};
use rk_dst::kube_check::Verdict;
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
    bind_pipeline(ApiPipeline::new(store)).await
}

async fn bind_pipeline<S>(pipeline: ApiPipeline<S>) -> ServerHandle
where
    S: KvStore + 'static,
    S::Watch: 'static,
{
    ApiServer::new(Arc::new(pipeline))
        .with_bookmark_interval(Duration::from_millis(120))
        .bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .expect("bind ApiServer")
}

/// Asserts a fully clean run: joint WGL + watch pass, every watch covered the
/// drain fence, and the UID-guarded cleanup left nothing behind.
fn assert_clean_pass(report: &LinearizabilityRunReport, what: &str) {
    // Keep the full history + watches for offline counterexample analysis.
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("lincheck-failed-{}.json", report.run_nonce));
    if !report.passed() {
        drop(fs::write(
            &path,
            serde_json::to_vec_pretty(report).unwrap_or_default(),
        ));
    }
    let what = format!("{what} (full report on failure: {})", path.display());
    assert!(
        report.porcupine.is_linearizable(),
        "{what}: expected linearizable history, got {:?}",
        report.porcupine
    );
    let wrep = report
        .watch_validation
        .as_ref()
        .unwrap_or_else(|v| panic!("{what}: watch validation failed: {v:?}"));
    assert!(
        report.incomplete_watches.is_empty(),
        "{what}: incomplete watches {:?}",
        report.incomplete_watches
    );
    assert_eq!(
        wrep.fence_covered_streams, wrep.streams_checked,
        "{what}: every stream must positively deliver the drain sentinel"
    );
    assert!(
        report.cleanup.clean(),
        "{what}: cleanup {:?}",
        report.cleanup
    );
    assert_eq!(report.verdict, Verdict::Pass, "{what}");
    assert!(report.passed());
    assert!(report.fence.live.contains_key(&report.fence.key));
    assert!(report.run_prefix.contains(&report.run_nonce));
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

        assert_clean_pass(&report, "MvccCacher");
        let wrep = report.watch_validation.as_ref().unwrap();
        assert_eq!(wrep.streams_checked, 2);
        assert!(wrep.events_matched > 0, "{wrep:?}");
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
}

impl<S> FaultInjectingStore<S> {
    fn new(inner: S, rng: DstRng, plan: FaultPlan, trace: Trace) -> Self {
        Self {
            inner,
            state: Mutex::new((rng, plan, trace)),
        }
    }

    fn take_fault(&self, point: FaultPoint, key: Option<&[u8]>) -> Option<Fault> {
        let mut g = self.state.lock().unwrap();
        let (rng, plan, trace) = &mut *g;
        let f = plan.take(point, key, rng)?;
        trace.count(f.name());
        Some(f)
    }

    fn trace_count(&self, name: &str) -> u64 {
        self.state.lock().unwrap().2.get(name)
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
        let is_sentinel = req.key.ends_with(b"seed") || req.key.ends_with(b"drain");
        let fault = if is_configmap && !is_sentinel {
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
    // with seeded TransientRead, WriteNotCommitted, and CommittedThenError
    // faults. EVERY completed run must pass; at least one accepted run must
    // have actually exercised CommittedThenError (fault fired, client saw an
    // ambiguous write, and the watch proved it committed).
    rt().block_on(async {
        let mut covered = false;
        let mut runs = 0;
        for attempt in 0..8u64 {
            let plan = FaultPlan::none()
                .rate(Fault::TransientRead, 1, 10)
                .rate(Fault::WriteNotCommitted, 1, 10)
                .rate(Fault::CommittedThenError, 1, 6);
            let faulty = Arc::new(FaultInjectingStore::new(
                MvccCacher::new(),
                DstRng::new(0x5EED_F001 ^ attempt),
                plan,
                Trace::new(),
            ));
            let server = bind_apiserver(SharedStore(Arc::clone(&faulty))).await;
            let url = format!("http://{}", server.local_addr());
            let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
            cfg.seed = 99 + attempt;
            cfg.workers = 3;
            cfg.ops_per_worker = 24;
            cfg.key_count = 3;
            cfg.watches = 2;
            cfg.wire_mode = WireMode::Mixed;

            // A transient read can still fail the required baseline/fence List
            // three times in a row; that is a run error, not a verdict.
            let report = run_http_linearizability(&cfg).await;
            server.shutdown().await;
            let Ok(report) = report else { continue };
            runs += 1;
            assert_clean_pass(&report, "fault-injected rk-apiserver");
            let cte = faulty.trace_count("committed_then_error");
            if cte > 0
                && report.op_counts.unknown_writes > 0
                && report.watch_confirmed_unknown_writes > 0
            {
                covered = true;
                break;
            }
        }
        assert!(runs > 0, "no fault-injected run completed");
        assert!(
            covered,
            "no accepted run exercised CommittedThenError -> Unknown -> watch-confirmed commit"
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

        assert_clean_pass(&report, "3-voter HaRaftStore");
        assert!(
            report.secondary_quorum_reads_ok > 0,
            "expected at least one successful quorum read routed to follower {follower_id}"
        );
        assert!(
            report.wire_formats.json > 0 && report.wire_formats.protobuf > 0,
            "expected both JSON and Protobuf on 3-voter cluster: {:?}",
            report.wire_formats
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

/// Drives the real HTTP workload against a known-bad store until the bug
/// fires and becomes observable; every completed run must be a proven
/// violation once the bug has fired visibly, never a pass.
async fn drive_negative_control(
    bug: BadCacherBug,
    wire: WireMode,
    watches: usize,
) -> (Arc<FaultyCacherStore>, LinearizabilityRunReport) {
    let mut last = None;
    for attempt in 0..6u64 {
        let store = Arc::new(FaultyCacherStore::new(bug));
        if matches!(
            bug,
            BadCacherBug::StaleLinearizableRead | BadCacherBug::LostCasUpdate
        ) {
            store.arm();
        }
        let server = bind_apiserver(SharedStore(Arc::clone(&store))).await;
        let url = format!("http://{}", server.local_addr());
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(url));
        cfg.seed = 700 + attempt;
        cfg.workers = 2;
        cfg.ops_per_worker = 30;
        cfg.key_count = 2;
        cfg.watches = watches;
        cfg.wire_mode = wire;
        cfg.watch_drain_timeout = Duration::from_secs(3);
        let res = run_http_linearizability(&cfg).await;
        server.shutdown().await;
        let report = res.unwrap_or_else(|e| panic!("{bug:?}: driver run error: {e}"));
        if store.was_triggered() && report.verdict == Verdict::Violation {
            return (store, report);
        }
        last = Some(report.verdict);
    }
    panic!("{bug:?}: bug never surfaced as a proven violation (last verdict {last:?})");
}

#[test]
fn negative_control_stale_linearizable_read_caught() {
    rt().block_on(async {
        let (_store, report) =
            drive_negative_control(BadCacherBug::StaleLinearizableRead, WireMode::Protobuf, 1)
                .await;
        match &report.porcupine {
            CheckResult::Illegal(ce) => {
                assert!(!ce.blocking_ops.is_empty());
                assert!(ce.summary.contains("op#"), "{}", ce.summary);
            }
            other => {
                panic!("expected Illegal counterexample for stale linearizable read, got {other:?}")
            }
        }
    });
}

#[test]
fn negative_control_lost_cas_update_caught() {
    rt().block_on(async {
        let (_store, report) =
            drive_negative_control(BadCacherBug::LostCasUpdate, WireMode::Json, 1).await;
        match &report.porcupine {
            CheckResult::Illegal(ce) => {
                assert!(ce.summary.contains("op#"), "{}", ce.summary);
            }
            other => panic!("expected Illegal counterexample for lost CAS update, got {other:?}"),
        }
    });
}

#[test]
fn negative_control_dropped_watch_event_caught() {
    rt().block_on(async {
        let (_store, report) =
            drive_negative_control(BadCacherBug::DroppedWatchEvent, WireMode::Protobuf, 1).await;
        let violations = report
            .watch_validation
            .expect_err("WatchValidator MUST catch dropped watch event");
        assert!(
            violations
                .iter()
                .any(|v| v.kind == WatchViolationKind::MissedEvent),
            "expected MissedEvent violation, got {violations:?}"
        );
    });
}

#[test]
fn negative_control_out_of_order_watch_rv_caught() {
    rt().block_on(async {
        let (_store, report) =
            drive_negative_control(BadCacherBug::OutOfOrderWatchRv, WireMode::Json, 1).await;
        let violations = report
            .watch_validation
            .expect_err("WatchValidator MUST catch out-of-order watch RV");
        assert!(
            violations
                .iter()
                .any(|v| v.kind == WatchViolationKind::NonMonotonicRv),
            "expected NonMonotonicRv violation, got {violations:?}"
        );
    });
}

/// Allows only reads, like a `view`-bound service account.
struct ReadOnlyAuthorizer;

impl Authorizer for ReadOnlyAuthorizer {
    fn authorize(&self, attrs: &AuthzAttributes<'_>) -> Decision {
        if !attrs.resource_request || matches!(attrs.verb, "get" | "list" | "watch") {
            Decision::Allow
        } else {
            Decision::Deny("read-only account".to_owned())
        }
    }
}

/// Astra R1 P1-9: a read-only (`403 Forbidden` on writes) account must FAIL
/// the run cleanly instead of recording maybe-committed writes and passing.
#[test]
fn read_only_forbidden_account_fails_run_cleanly() {
    rt().block_on(async {
        let server =
            bind_pipeline(ApiPipeline::new(MvccCacher::new()).with_authorizer(ReadOnlyAuthorizer))
                .await;
        let url = format!("http://{}", server.local_addr());
        let mut cfg = DriverConfig::new(TargetConfig::plain_url(&url));
        cfg.workers = 2;
        cfg.ops_per_worker = 10;
        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("a read-only account must fail the run");
        assert!(
            err.contains("seed") && err.contains("403"),
            "expected a definite 403 rejection of the required seed write: {err}"
        );

        // Nothing was written.
        let client = TargetConfig::plain_url(&url)
            .build_client(WirePreference::JsonOnly)
            .unwrap();
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let list = client
            .list(
                &RequestContext::default(),
                &col,
                &rk_api_meta::ListOptions::default(),
            )
            .await
            .unwrap();
        assert!(list.items.is_empty());
        server.shutdown().await;
    });
}

/// Astra R1 P1-1: a pre-existing object that collides with the run's name
/// prefix fails the run closed, and is never deleted or overwritten.
#[test]
fn run_nonce_collision_fails_closed_without_touching_foreign_object() {
    rt().block_on(async {
        let server = bind_apiserver(MvccCacher::new()).await;
        let url = format!("http://{}", server.local_addr());
        let client = TargetConfig::plain_url(&url)
            .build_client(WirePreference::JsonOnly)
            .unwrap();
        let ctx = RequestContext::default();
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("configmaps"), "default");
        let mut foreign = make_cm("lincheck-feedfacecafe-k0", "foreign-data", None);
        foreign.metadata.labels = Some(BTreeMap::from([(
            RUN_LABEL_KEY.to_owned(),
            "feedfacecafe".to_owned(),
        )]));
        let created: rk_api_core::ConfigMap = decode_kube_message(
            &client
                .create(
                    &ctx,
                    &col,
                    encode_kube_message(&foreign, rk_client_api::ContentFormat::Json).unwrap(),
                    &CreateOptions::default(),
                )
                .await
                .unwrap()
                .body,
        )
        .unwrap();

        let mut cfg = DriverConfig::new(TargetConfig::plain_url(&url));
        cfg.nonce_override = Some("feedfacecafe".to_owned());
        cfg.workers = 1;
        cfg.ops_per_worker = 5;
        let err = run_http_linearizability(&cfg)
            .await
            .expect_err("collision must fail closed");
        assert!(err.contains("collision"), "{err}");

        let target = ObjectRef::namespaced(
            GroupVersionResource::core_v1("configmaps"),
            "default",
            "lincheck-feedfacecafe-k0",
        );
        let still: rk_api_core::ConfigMap = decode_kube_message(
            &client
                .get(&ctx, &target, &GetOptions::default())
                .await
                .expect("foreign object must survive")
                .body,
        )
        .unwrap();
        assert_eq!(still.metadata.uid, created.metadata.uid);
        assert_eq!(
            still.metadata.resource_version,
            created.metadata.resource_version
        );
        assert_eq!(still.data.unwrap()["v"], "foreign-data");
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
        assert_clean_pass(&report, "kubeconfig");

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
        assert!(stdout.contains("verdict: Pass"), "{stdout}");
        assert!(stdout.contains("fence_covered=2/2"), "{stdout}");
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
