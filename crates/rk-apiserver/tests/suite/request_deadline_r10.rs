//! The request deadline, round 10: what a timed-out request still owes
//! and what it must never start.
//!
//! * R9-02: the CRD refresh is a single flight on a task the pipeline owns;
//!   a request timing out while it waits never strands a consumed change.
//! * R9-04: a committed Pod change keeps the quota recount it owes after
//!   its request timed out.
//! * R9-05: an RBAC / `APIService` write submitted from a spawned task
//!   checks the request deadline where it actually submits.

use core::future::Future;
use core::pin::pin;
use core::task::Poll;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rk_admission::{AdmissionChain, AdmissionConfig, BuiltinPlugin};
use rk_apiserver::rest::RestRequest;
use rk_apiserver::{AggregationConfig, ApiPipeline, LoopbackClient, PipelineConfig};
use rk_authn::{CaBootstrapConfig, ClusterCa, SystemClock};
use rk_client_api::Identity;
use rk_mvcc_cacher::MvccCacher;
use rk_store_api::{
    BatchTxnRequest, BatchTxnResponse, KvEntry, KvStore, ListPage, Revision, StoreError,
    TxnOutcome, TxnRequest,
};
use rk_wire::Method;
use serde_json::{Value, json};
use tokio::sync::Notify;

use crate::common::json_of;

/// A shared store whose next `list_page` of a prefix can be held, whose
/// next commit of a key can be delivered late, and which counts
/// submitted transactions.
#[derive(Clone)]
struct GateStore {
    inner: MvccCacher,
    st: Arc<GateState>,
}

#[derive(Default)]
struct GateState {
    list_gate: Mutex<Option<(Vec<u8>, Arc<Notify>)>>,
    held_lists: AtomicUsize,
    delay_quota_read: std::sync::atomic::AtomicBool,
    quota_committed: std::sync::atomic::AtomicBool,
    delayed_reads: AtomicUsize,
    late_commit: Mutex<Option<(Vec<u8>, Duration)>>,
    submissions: AtomicUsize,
}

impl GateStore {
    fn new() -> Self {
        Self {
            inner: MvccCacher::new(),
            st: Arc::new(GateState::default()),
        }
    }

    /// The next `list_page` of `prefix` waits until released.
    fn hold_list(&self, prefix: &str) -> Arc<Notify> {
        let release = Arc::new(Notify::new());
        *self.st.list_gate.lock().unwrap() =
            Some((prefix.as_bytes().to_vec(), Arc::clone(&release)));
        release
    }

    /// The next commit writing `key` is delivered `delay` after it
    /// committed.
    fn deliver_late(&self, key: &str, delay: Duration) {
        *self.st.late_commit.lock().unwrap() = Some((key.as_bytes().to_vec(), delay));
    }

    fn submissions(&self) -> usize {
        self.st.submissions.load(Ordering::SeqCst)
    }

    async fn after_commit(&self, keys: &[&[u8]]) {
        if keys.contains(&QUOTA_KEY.as_bytes())
            && self.st.delay_quota_read.swap(false, Ordering::SeqCst)
        {
            self.st.quota_committed.store(true, Ordering::SeqCst);
        }
        let delay = {
            let mut late = self.st.late_commit.lock().unwrap();
            match late.as_ref() {
                Some((k, d)) if keys.contains(&k.as_slice()) => {
                    let d = *d;
                    *late = None;
                    Some(d)
                }
                _ => None,
            }
        };
        if let Some(d) = delay {
            tokio::time::sleep(d).await;
        }
    }
}

impl KvStore for GateStore {
    type Watch = <MvccCacher as KvStore>::Watch;

    fn current_revision(&self) -> Revision {
        self.inner.current_revision()
    }

    fn compacted_revision(&self) -> Revision {
        self.inner.compacted_revision()
    }

    fn read_index(&self) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.read_index()
    }

    async fn get(
        &self,
        key: &[u8],
        at: Option<Revision>,
    ) -> Result<(Option<KvEntry>, Revision), StoreError> {
        if key == QUOTA_KEY.as_bytes() && self.st.quota_committed.swap(false, Ordering::SeqCst) {
            self.st.delayed_reads.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        self.inner.get(key, at).await
    }

    async fn list_page(
        &self,
        prefix: &[u8],
        start_after: Option<&[u8]>,
        limit: usize,
        at: Option<Revision>,
    ) -> Result<ListPage, StoreError> {
        let release = {
            let mut gate = self.st.list_gate.lock().unwrap();
            match gate.as_ref() {
                Some((p, _)) if prefix.starts_with(p) => gate.take().map(|(_, r)| r),
                _ => None,
            }
        };
        if let Some(release) = release {
            self.st.held_lists.fetch_add(1, Ordering::SeqCst);
            release.notified().await;
        }
        self.inner.list_page(prefix, start_after, limit, at).await
    }

    async fn txn(&self, req: TxnRequest) -> Result<TxnOutcome, StoreError> {
        self.st.submissions.fetch_add(1, Ordering::SeqCst);
        let key = req.key.clone();
        let out = self.inner.txn(req).await;
        if matches!(out, Ok(TxnOutcome::Committed { .. })) {
            self.after_commit(&[&key]).await;
        }
        out
    }

    async fn batch_txn(&self, req: BatchTxnRequest) -> Result<BatchTxnResponse, StoreError> {
        self.st.submissions.fetch_add(1, Ordering::SeqCst);
        let keys: Vec<_> = req.ops.iter().map(|o| o.key.clone()).collect();
        let out = self.inner.batch_txn(req).await;
        if out.is_ok() {
            let keys: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
            self.after_commit(&keys).await;
        }
        out
    }

    fn compact(&self, rev: Revision) -> impl Future<Output = Result<Revision, StoreError>> + Send {
        self.inner.compact(rev)
    }

    fn subscribe(&self, prefix: &[u8], from_rev: Revision) -> Result<Self::Watch, StoreError> {
        self.inner.subscribe(prefix, from_rev)
    }

    fn subscribe_prefixes_from_or_future(
        &self,
        prefixes: &[&[u8]],
        from_rev: Revision,
    ) -> Result<Self::Watch, StoreError> {
        self.inner
            .subscribe_prefixes_from_or_future(prefixes, from_rev)
    }

    fn watch_list(&self, prefix: &[u8]) -> Result<Self::Watch, StoreError> {
        self.inner.watch_list(prefix)
    }
}

type Api = ApiPipeline<GateStore>;

const JSON: &str = "application/json";

async fn send(api: &Api, method: Method, target: &str, body: &Value) -> (u16, Value) {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let id = Identity::new("system:admin").with_group("system:masters");
    let reply = api
        .handle(&RestRequest {
            method,
            target,
            accept: JSON,
            content_type: JSON,
            body: &raw,
            identity: &id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    json_of(reply)
}

/// `send`, failing the test when it is still pending after `within`.
async fn send_within(
    api: &Api,
    method: Method,
    target: &str,
    body: &Value,
    within: Duration,
) -> (u16, Value) {
    tokio::time::timeout(within, send(api, method, target, body))
        .await
        .unwrap_or_else(|_| panic!("{method:?} {target}: still pending after {within:?}"))
}

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";

fn widget_crd(v2: bool) -> Value {
    let schema = json!({"openAPIV3Schema": {"type": "object",
        "x-kubernetes-preserve-unknown-fields": true}});
    let mut versions = vec![json!({"name": "v1", "served": true, "storage": true,
                                   "schema": schema})];
    if v2 {
        versions.push(json!({"name": "v2", "served": true, "storage": false,
                             "schema": schema}));
    }
    json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
           "metadata": {"name": "widgets.example.com"},
           "spec": {"group": "example.com", "scope": "Namespaced",
                    "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
                    "versions": versions}})
}

/// R9-02: pipeline B consumes the notification of A's new `v2` and starts
/// its refresh; the request that consumed it times out while the
/// refresh's CRD list is held. The work stays pending, the refresh is
/// not cancelled with the request, and B serves `v2` once the list
/// completes, with no further CRD change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_request_never_strands_a_crd_change() {
    let store = GateStore::new();
    let a = ApiPipeline::new(store.clone()).with_crds();
    let b = Arc::new(ApiPipeline::new(store.clone()).with_crds());
    // B serves in-process clients: it runs work on tasks of its own.
    let _client = LoopbackClient::new(Arc::clone(&b));
    let (c, o) = send(&a, Method::Post, CRDS, &widget_crd(false)).await;
    assert_eq!(c, 201, "{o}");
    let v1 = "/apis/example.com/v1/namespaces/default/widgets";
    let v2 = "/apis/example.com/v2/namespaces/default/widgets";
    let (c, o) = send(&b, Method::Get, v1, &Value::Null).await;
    assert_eq!(c, 200, "B is warm: {o}");
    assert!(!b.crd_reconcile_pending());

    let (c, mut crd) = send(
        &a,
        Method::Get,
        &format!("{CRDS}/widgets.example.com"),
        &Value::Null,
    )
    .await;
    assert_eq!(c, 200, "{crd}");
    crd["spec"]["versions"] = widget_crd(true)["spec"]["versions"].clone();
    let (c, o) = send(
        &a,
        Method::Put,
        &format!("{CRDS}/widgets.example.com"),
        &crd,
    )
    .await;
    assert_eq!(c, 200, "{o}");
    let (c, o) = send(&a, Method::Get, v2, &Value::Null).await;
    assert_eq!(c, 200, "A serves v2: {o}");

    let release = store.hold_list(rk_crd::CRD_PREFIX);
    let (c, o) = send_within(
        &b,
        Method::Get,
        "/apis?timeout=100ms",
        &Value::Null,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!(
        store.st.held_lists.load(Ordering::SeqCst),
        1,
        "B's CRD list was held"
    );
    assert_eq!((c, o["reason"].as_str()), (504, Some("Timeout")), "{o}");
    assert!(
        b.crd_reconcile_pending(),
        "the consumed change stays pending after the cancellation"
    );
    release.notify_one();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (c, o) = send(&b, Method::Get, v2, &Value::Null).await;
        if c == 200 {
            break;
        }
        assert!(Instant::now() < deadline, "B never served v2: {c} {o}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(!b.crd_reconcile_pending());
}

struct StepClock(Arc<AtomicI64>);

impl rk_apiserver::Clock for StepClock {
    fn now(&self) -> rk_api_meta::Time {
        rk_api_meta::Time::from_unix_seconds(self.0.load(Ordering::SeqCst))
    }
}

const T0: i64 = 1_800_000_000;

fn quota_api(store: GateStore, now: &Arc<AtomicI64>) -> Api {
    let cfg = AdmissionConfig::none()
        .with_plugin(BuiltinPlugin::BuiltinDefaulting, true)
        .with_plugin(BuiltinPlugin::NamespaceLifecycle, true)
        .with_plugin(BuiltinPlugin::LimitRanger, true)
        .with_plugin(BuiltinPlugin::PodSecurity, true)
        .with_plugin(BuiltinPlugin::ResourceQuota, true);
    ApiPipeline::new(store)
        .with_config(PipelineConfig {
            elide_noop_updates: true,
            admission: Some(AdmissionChain::with_config(cfg)),
        })
        .with_clock(StepClock(Arc::clone(now)))
}

/// R9-04 (`admission_psa_quota.rs` `quota_r3_expired_pod_finalizer_
/// removal_recounts_usage` through `T0+61`): the finalizer removal of an
/// expired Pod commits at once but its success is delivered after the
/// request's 100 ms deadline. The request answers `504`; the recount the
/// committed removal owes still runs, so usage drops to zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_timed_out_pod_removal_still_runs_the_recount_it_owes() {
    let now = Arc::new(AtomicI64::new(T0));
    let store = GateStore::new();
    let a = quota_api(store.clone(), &now);
    let (c, o) = send(
        &a,
        Method::Post,
        "/api/v1/namespaces",
        &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "fin"}}),
    )
    .await;
    assert_eq!(c, 201, "{o}");
    let quotas = "/api/v1/namespaces/fin/resourcequotas";
    let hard = json!({"pods": "10", "requests.cpu": "8", "limits.cpu": "8"});
    let (c, o) = send(
        &a,
        Method::Post,
        quotas,
        &json!({"apiVersion": "v1",
        "kind": "ResourceQuota", "metadata": {"name": "q"}, "spec": {"hard": hard}}),
    )
    .await;
    assert_eq!(c, 201, "{o}");
    let pods = "/api/v1/namespaces/fin/pods";
    for name in ["now", "slow"] {
        let pod = json!({"apiVersion": "v1", "kind": "Pod",
            "metadata": {"name": name, "finalizers": ["example.com/hold"]},
            "spec": {"nodeName": "n1", "terminationGracePeriodSeconds": 30,
                     "containers": [{"name": "c", "image": "busybox",
                        "resources": {"requests": {"cpu": "1"}, "limits": {"cpu": "1"}}}]}});
        let (c, o) = send(&a, Method::Post, pods, &pod).await;
        assert_eq!(c, 201, "{o}");
    }
    let stale = json!({"pods": "2", "requests.cpu": "2", "limits.cpu": "2"});
    assert_eq!(used(&a).await, stale);
    let (c, o) = send(
        &a,
        Method::Delete,
        &format!("{pods}/now?gracePeriodSeconds=0"),
        &Value::Null,
    )
    .await;
    assert_eq!(c, 200, "{o}");
    let (c, o) = send(&a, Method::Delete, &format!("{pods}/slow"), &Value::Null).await;
    assert_eq!(c, 200, "{o}");
    now.store(T0 + 61, Ordering::SeqCst);
    assert_eq!(used(&a).await, stale);

    let (c, mut cur) = send(&a, Method::Get, &format!("{pods}/now"), &Value::Null).await;
    assert_eq!(c, 200, "{cur}");
    cur["metadata"]["finalizers"] = json!([]);
    store.deliver_late("/registry/pods/fin/now", Duration::from_millis(200));
    let (c, o) = send_within(
        &a,
        Method::Put,
        &format!("{pods}/now?timeout=100ms"),
        &cur,
        Duration::from_secs(5),
    )
    .await;
    assert_eq!((c, o["reason"].as_str()), (504, Some("Timeout")), "{o}");
    // Whatever the committed removal owes has run by now.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (c, o) = send(&a, Method::Get, &format!("{pods}/now"), &Value::Null).await;
    assert_eq!(c, 404, "the removal committed: {o}");
    assert_eq!(
        used(&a).await,
        json!({"pods": "0", "requests.cpu": "0", "limits.cpu": "0"}),
        "the owed recount ran after the timeout"
    );
}

/// `status.used` of quota `fin/q`.
async fn used(a: &Api) -> Value {
    let (c, q) = send(
        a,
        Method::Get,
        "/api/v1/namespaces/fin/resourcequotas/q",
        &Value::Null,
    )
    .await;
    assert_eq!(c, 200, "{q}");
    q["status"]["used"].clone()
}

/// Polls `fut` (without yielding to the scheduler) until the runtime has
/// more live tasks than `base`: the request is parked on the write task
/// it spawned, which has not run yet.
async fn poll_until_spawned<F: Future>(mut fut: core::pin::Pin<&mut F>, base: usize) {
    for _ in 0..64 {
        let pending =
            core::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx).is_pending())).await;
        assert!(pending, "the request finished before spawning its write");
        if tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
            > base
        {
            return;
        }
    }
    panic!("the request never spawned its write task");
}

/// R9-05: on a current-thread runtime the request spawns its RBAC write
/// task and parks on it; the thread is held past the 100 ms deadline
/// before the task first runs. Nothing is submitted, the Role keeps its
/// revision and the request answers `504`.
#[test]
fn a_spawned_rbac_write_checks_its_deadline_where_it_submits() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let store = GateStore::new();
        let api = ApiPipeline::new(store.clone())
            .with_rbac_snapshot_store(Arc::new(rk_authz::SnapshotStore::default()));
        let roles = "/apis/rbac.authorization.k8s.io/v1/namespaces/default/roles";
        let role = json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
            "metadata": {"name": "r", "namespace": "default"},
            "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]});
        let (c, created) = send(&api, Method::Post, roles, &role).await;
        assert_eq!(c, 201, "{created}");
        let mut update = created.clone();
        update["rules"][0]["verbs"] = json!(["get", "list"]);
        let before = store.submissions();
        let base = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        let target = format!("{roles}/r?timeout=100ms");
        let mut fut = pin!(send(&api, Method::Put, &target, &update));
        poll_until_spawned(fut.as_mut(), base).await;
        std::thread::sleep(Duration::from_millis(150));
        let (c, o) = fut.await;
        assert_eq!((c, o["reason"].as_str()), (504, Some("Timeout")), "{o}");
        assert_eq!(store.submissions(), before, "nothing was submitted");
        let (c, got) = send(&api, Method::Get, &format!("{roles}/r"), &Value::Null).await;
        assert_eq!(c, 200, "{got}");
        assert_eq!(
            got["metadata"]["resourceVersion"], created["metadata"]["resourceVersion"],
            "unchanged: {got}"
        );
        assert_eq!(got["rules"][0]["verbs"], json!(["get"]), "{got}");
    });
}

/// R9-05: the same for an `APIService` write (its outcome reported to the
/// aggregation routes from a spawned task) with aggregation enabled.
#[test]
fn a_spawned_api_service_write_checks_its_deadline_where_it_submits() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap();
    rt.block_on(async {
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &SystemClock).unwrap();
        let cfg = AggregationConfig::generate(ca.cert_pem())
            .unwrap()
            .with_resync_interval(Duration::from_secs(3600));
        let store = GateStore::new();
        let api = ApiPipeline::new(store.clone()).with_aggregation(cfg);
        let services = "/apis/apiregistration.k8s.io/v1/apiservices";
        let svc = json!({"apiVersion": "apiregistration.k8s.io/v1", "kind": "APIService",
            "metadata": {"name": "v1alpha1.wardle.example.com"},
            "spec": {"group": "wardle.example.com", "version": "v1alpha1",
                     "groupPriorityMinimum": 1000, "versionPriority": 15,
                     "insecureSkipTLSVerify": true,
                     "service": {"namespace": "wardle", "name": "api", "port": 443}}});
        let (c, created) = send(&api, Method::Post, services, &svc).await;
        assert_eq!(c, 201, "{created}");
        let mut update = created.clone();
        update["spec"]["versionPriority"] = json!(20);
        let before = store.submissions();
        let base = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        let target = format!("{services}/v1alpha1.wardle.example.com?timeout=100ms");
        let mut fut = pin!(send(&api, Method::Put, &target, &update));
        poll_until_spawned(fut.as_mut(), base).await;
        std::thread::sleep(Duration::from_millis(150));
        let (c, o) = fut.await;
        assert_eq!((c, o["reason"].as_str()), (504, Some("Timeout")), "{o}");
        assert_eq!(store.submissions(), before, "nothing was submitted");
        let (c, got) = send(
            &api,
            Method::Get,
            &format!("{services}/v1alpha1.wardle.example.com"),
            &Value::Null,
        )
        .await;
        assert_eq!(c, 200, "{got}");
        assert_eq!(
            got["metadata"]["resourceVersion"], created["metadata"]["resourceVersion"],
            "unchanged: {got}"
        );
    });
}

const QUOTA_KEY: &str = "/registry/resourcequotas/fin/q";

/// R10-05. No controller or later charge may initialize the status for us.
async fn quota_initialization(update: bool, delay_read: bool) {
    let store = GateStore::new();
    let api = Arc::new(quota_api(store.clone(), &Arc::new(AtomicI64::new(T0))));
    let (code, ns) = send(
        &api,
        Method::Post,
        "/api/v1/namespaces",
        &json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"fin"}}),
    )
    .await;
    assert_eq!(code, 201, "{ns}");
    let quotas = "/api/v1/namespaces/fin/resourcequotas";
    let named = format!("{quotas}/q");
    let mut q = json!({"apiVersion":"v1","kind":"ResourceQuota","metadata":{"name":"q"},
        "spec":{"hard":{"pods":"9"}}});
    if update {
        let (code, created) = send(&api, Method::Post, quotas, &q).await;
        assert_eq!(code, 201, "{created}");
        q = created;
    }
    q["spec"]["hard"]["pods"] = json!("10");
    let (method, path) = if update {
        (Method::Put, named.as_str())
    } else {
        (Method::Post, quotas)
    };
    let target = format!("{path}?timeout=100ms");
    if delay_read {
        store.st.delay_quota_read.store(true, Ordering::SeqCst);
    } else {
        store.deliver_late(QUOTA_KEY, Duration::from_millis(250));
    }
    let received = rk_apiserver::Received::at(method, &target).unwrap();
    let handler = Arc::clone(&api);
    let (code, _) = received
        .serve_detached(
            async move { send(&handler, method, &target, &q).await },
            |e| (e.code(), Value::Null),
        )
        .await;
    assert_eq!(code, 504);
    tokio::time::sleep(Duration::from_millis(450)).await;
    assert_eq!(
        store.st.delayed_reads.load(Ordering::SeqCst),
        usize::from(delay_read)
    );
    let (code, persisted) = send(&api, Method::Get, &named, &Value::Null).await;
    assert_eq!(code, 200, "{persisted}");
    assert_eq!(persisted["spec"]["hard"]["pods"], "10");
    assert_eq!(
        persisted["status"]["hard"]["pods"], "10",
        "committed quota left uninitialized: {persisted}"
    );
    assert_eq!(persisted["status"]["used"]["pods"], "0");
}

#[tokio::test]
async fn quota_create_owes_initialization_after_late_commit() {
    quota_initialization(false, false).await;
}

#[tokio::test]
async fn quota_update_owes_initialization_after_late_commit() {
    quota_initialization(true, false).await;
}

#[tokio::test]
async fn quota_create_owes_initialization_across_stalled_read() {
    quota_initialization(false, true).await;
}

#[tokio::test]
async fn quota_update_owes_initialization_across_stalled_read() {
    quota_initialization(true, true).await;
}

#[tokio::test]
async fn direct_rest_rejects_invalid_timeout_before_other_options() {
    let api = Api::new(GateStore::new());
    let target = "/api/v1/namespaces?dryRun=Wrong&time%6fut=%ff&timeout=1s";
    let obj = json!({"apiVersion":"v1","kind":"Namespace","metadata":{"name":"late"}});
    let (code, status) = send(&api, Method::Post, target, &obj).await;
    assert_eq!(code, 400, "{status}");
    assert!(
        status["message"]
            .as_str()
            .unwrap()
            .contains("invalid timeout specified in the request URL"),
        "{status}"
    );
    let (code, status) = send(
        &api,
        Method::Post,
        "/api/v1/namespaces?dryRun=Wrong&timeout=1s",
        &obj,
    )
    .await;
    assert_eq!(code, 422, "{status}");
    let (code, _) = send(&api, Method::Get, "/api/v1/namespaces/late", &Value::Null).await;
    assert_eq!(code, 404);
}
