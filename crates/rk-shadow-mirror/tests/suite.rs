//! Self-contained two-apiserver integration test suite for `rk-shadow-mirror`.
//!
//! Spins up two live `rk-apiserver` instances (`with_crds()`):
//! - Source behind a strict HTTP method write-tripwire & `410 Gone` fault-injection proxy
//! - Target receiving all mirrored writes
//!
//! Verifies:
//! 1. 28 distinct realistic CRDs (multi-version, structural schemas, `/status`,
//!    cluster & namespaced) + CR instances for all 28 CRDs + built-in resources.
//! 2. Live create (including new namespace race), update, `/status` update,
//!    finalizer-bearing delete (zero stuck terminating zombies), and runtime
//!    dynamic 29th CRD addition + CR creation.
//! 3. Forced `410 Gone` watch expiry + disconnect orphan pruning.
//! 4. Kubeconfig one-shot `--once` sync, drift injection detection, and healing.
//! 5. Strictly 0 non-GET requests ever hit the source tripwire proxy.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![allow(clippy::too_many_lines, clippy::cognitive_complexity, clippy::panic)]

use core::convert::Infallible;
use core::future::Future;
use core::pin::Pin;
use core::task::{Context, Poll, Waker};
use core::time::Duration;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_apiserver::{ApiPipeline, ApiServer, ServerHandle};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GetOptions,
    GroupVersionResource, NamespaceScope, ObjectRef, RequestContext, RkClient as _, Subresource,
    UpdateOptions,
};
use rk_client_remote::{RemoteClient, RemoteClientConfig, WirePreference};
use rk_informer::BackoffConfig;
use rk_mvcc_cacher::MvccCacher;
use rk_shadow_mirror::{
    DiscoveryFilter, MirrorConfig, MirrorEngine, ObjectDiffKind, ReadOnlySource, TargetClient,
    verify_mirror,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::Instant;

// ---------------------------------------------------------------------------
// Live ApiServer + Write-Tripwire Proxy Harness
// ---------------------------------------------------------------------------

struct TestCluster {
    _server: ServerHandle,
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    url: String,
    admin: RemoteClient,
}

impl TestCluster {
    /// A cluster seeded with the `kube-system` identity anchor Namespace
    /// (every real cluster has one; the fail-closed same-cluster guard
    /// requires a distinct anchor uid on both sides).
    async fn start() -> Self {
        let cluster = Self::start_bare().await;
        let _ = cluster
            .create_json(
                GroupVersionResource::core_v1("namespaces"),
                None,
                &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "kube-system"}}),
            )
            .await;
        cluster
    }

    /// A cluster with NO identity anchor Namespaces.
    async fn start_bare() -> Self {
        let pipeline = Arc::new(ApiPipeline::new(MvccCacher::new()).with_crds());
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("loopback addr");
        let server = ApiServer::new(Arc::clone(&pipeline))
            .with_bookmark_interval(Duration::from_millis(250))
            .bind(addr)
            .await
            .expect("bind rk-apiserver");
        let url = format!("http://{}", server.local_addr());
        let cfg = RemoteClientConfig::new(&url)
            .expect("client cfg")
            .with_wire_format(WirePreference::JsonOnly);
        let admin = RemoteClient::from_config(cfg).expect("admin client");
        Self {
            _server: server,
            pipeline,
            url,
            admin,
        }
    }

    /// Seeds a real Pod carrying non-empty `spec.ephemeralContainers` directly
    /// into storage (simulating an ephemeral container added via the
    /// `/ephemeralcontainers` subresource, since Pod `CREATE` rejects them).
    async fn seed_pod_with_ephemeral_container(
        &self,
        name: &str,
        uid: &str,
        restart_policy: &str,
        source_uid: Option<&str>,
        eph_name: &str,
    ) -> Value {
        {
            let mut pod = rk_api_core::Pod::default();
            pod.metadata.name = name.to_owned();
            pod.metadata.namespace = "default".to_owned();
            pod.metadata.uid = uid.to_owned();
            if let Some(src) = source_uid {
                pod.metadata.annotations = Some(std::collections::BTreeMap::from([(
                    rk_shadow_mirror::SOURCE_UID_ANNOTATION.to_owned(),
                    src.to_owned(),
                )]));
            }
            pod.spec.restart_policy = restart_policy.to_owned();
            pod.spec.containers = Some(vec![rk_api_core::core_v1::Container {
                name: "c1".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..rk_api_core::core_v1::Container::default()
            }]);
            pod.spec.ephemeral_containers = vec![rk_api_core::core_v1::EphemeralContainer {
                ephemeral_container_common: rk_api_core::core_v1::EphemeralContainerCommon {
                    name: eph_name.to_owned(),
                    image: "busybox:1.36".to_owned(),
                    ..rk_api_core::core_v1::EphemeralContainerCommon::default()
                },
                target_container_name: String::new(),
            }];
            rk_api_core::defaults::apply_defaults_pod(&mut pod);
            <rk_api_core::Pod as rk_apiserver::ApiKind>::stamp_type_meta(&mut pod);
            let mut buf = Vec::new();
            <rk_api_core::Pod as rk_apiserver::ApiKind>::encode_for_storage(&mut pod, &mut buf)
                .expect("encode pod for storage");
            let key = <rk_api_core::Pod as rk_apiserver::ApiKind>::DEF.key("default", name);
            let _ = self
                .pipeline
                .store()
                .txn_sync(rk_store_api::TxnRequest {
                    key: Bytes::from(key),
                    expect: rk_store_api::ExpectRev::Any,
                    op: rk_store_api::WriteOp::Put {
                        value: Bytes::from(buf),
                        ttl_secs: None,
                        rv_offset: None,
                    },
                    return_flags: rk_store_api::TxnReturnFlags::default(),
                })
                .expect("seed pod in store");
        }
        self.get_json(GroupVersionResource::core_v1("pods"), Some("default"), name)
            .await
            .expect("seeded pod readable via API")
    }

    async fn create_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        body: &Value,
    ) -> Value {
        let scope = match namespace {
            Some(ns) => NamespaceScope::Namespaced(ns.to_owned()),
            None => NamespaceScope::Cluster,
        };
        let col = CollectionRef::new(gvr, scope);
        let bytes = serde_json::to_vec(body).expect("encode json");
        let raw = self
            .admin
            .create(
                &RequestContext::default(),
                &col,
                EncodedBody::new(ContentFormat::Json, bytes),
                &CreateOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("create {body} failed: {e}"));
        serde_json::from_slice(raw.body.as_slice()).expect("decode create response")
    }

    async fn update_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
        body: &Value,
    ) -> Value {
        let target = obj_ref(gvr, namespace, name);
        let bytes = serde_json::to_vec(body).expect("encode json");
        let raw = self
            .admin
            .update(
                &RequestContext::default(),
                &target,
                EncodedBody::new(ContentFormat::Json, bytes),
                &UpdateOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("update {target:?} failed: {e}"));
        serde_json::from_slice(raw.body.as_slice()).expect("decode update response")
    }

    async fn update_status_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
        body: &Value,
    ) -> Value {
        let target = obj_ref(gvr, namespace, name);
        let bytes = serde_json::to_vec(body).expect("encode json");
        let raw = self
            .admin
            .update_subresource(
                &RequestContext::default(),
                &target,
                &Subresource::Status,
                EncodedBody::new(ContentFormat::Json, bytes),
                &UpdateOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("update status {target:?} failed: {e}"));
        serde_json::from_slice(raw.body.as_slice()).expect("decode status response")
    }

    async fn get_json(
        &self,
        gvr: GroupVersionResource,
        namespace: Option<&str>,
        name: &str,
    ) -> Option<Value> {
        let target = obj_ref(gvr, namespace, name);
        match self
            .admin
            .get(&RequestContext::default(), &target, &GetOptions::default())
            .await
        {
            Ok(raw) => Some(serde_json::from_slice(raw.body.as_slice()).expect("decode get")),
            Err(e) if e.is_not_found() => None,
            Err(e) => panic!("get {target:?} failed: {e}"),
        }
    }

    async fn delete(&self, gvr: GroupVersionResource, namespace: Option<&str>, name: &str) {
        let target = obj_ref(gvr, namespace, name);
        let _ = self
            .admin
            .delete(
                &RequestContext::default(),
                &target,
                &DeleteOptions::default(),
            )
            .await
            .unwrap_or_else(|e| panic!("delete {target:?} failed: {e}"));
    }
}

fn uid_of(obj: &Value) -> String {
    obj.pointer("/metadata/uid")
        .and_then(Value::as_str)
        .expect("object uid")
        .to_owned()
}

fn set_field(val: &mut Value, key: &str, new_val: Value) {
    if let Some(map) = val.as_object_mut() {
        map.insert(key.to_owned(), new_val);
    }
}

fn set_nested(val: &mut Value, parent: &str, key: &str, new_val: Value) {
    if let Some(sub) = val.get_mut(parent).and_then(Value::as_object_mut) {
        sub.insert(key.to_owned(), new_val);
    }
}

fn obj_ref(gvr: GroupVersionResource, namespace: Option<&str>, name: &str) -> ObjectRef {
    match namespace {
        Some(ns) => ObjectRef::namespaced(gvr, ns, name),
        None => ObjectRef::cluster(gvr, name),
    }
}

/// Async hook run by the proxy right after forwarding a matching `DELETE`.
type DeleteHook = Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = ()> + Send>> + Send>;

/// Fault-injection rule: requests whose PATH (query stripped) equals `path`
/// (and whose watch-ness matches) get `status` while `remaining > 0`.
struct Fault {
    path: String,
    watch: bool,
    remaining: usize,
    status: u16,
}

/// Oversize rule: non-watch LISTs of `path` with `limit` absent/0 or above
/// `max_limit` get `413` (only for `continue` pages when `only_continue`).
struct Oversize {
    path: String,
    max_limit: i64,
    only_continue: bool,
}

#[derive(Default)]
struct ProxyState {
    tripwire: bool,
    get_count: AtomicUsize,
    non_get_violations: AtomicUsize,
    violation_log: Mutex<Vec<String>>,
    request_log: Mutex<Vec<String>>,
    inject_410_path: Mutex<Option<String>>,
    injected_410_count: AtomicUsize,
    blackout: Mutex<Option<String>>,
    blackout_hits: AtomicUsize,
    faults: Mutex<Vec<Fault>>,
    fault_hits: AtomicUsize,
    oversize: Mutex<Option<Oversize>>,
    oversize_hits: AtomicUsize,
    delay_once: Mutex<Option<(String, Duration)>>,
    delay_started: AtomicUsize,
    delay_done: AtomicUsize,
    delete_hook: Mutex<Option<(String, DeleteHook)>>,
    delete_hook_fired: AtomicUsize,
    pre_hooks: Mutex<Vec<(Method, String, DeleteHook)>>,
    post_hooks: Mutex<Vec<(Method, String, DeleteHook)>>,
    hooks_fired: AtomicUsize,
    blank_uid_paths: Mutex<Vec<String>>,
    pre_delays: Mutex<Vec<PreDelay>>,
    pre_delay_started: AtomicUsize,
    pre_delay_done: AtomicUsize,
    write_faults: Mutex<Vec<WriteFault>>,
    write_fault_hits: AtomicUsize,
    hold: Mutex<HoldState>,
}

/// Watch-frame hold: while `needle` is set, matching live watch bodies
/// deliver NO frames (events stay buffered) until released.
#[derive(Default)]
struct HoldState {
    needle: Option<String>,
    wakers: Vec<Waker>,
}

/// One-shot delay applied BEFORE a matching request is forwarded upstream
/// (so the upstream snapshot is taken after the delay).
struct PreDelay {
    method: Method,
    path: String,
    watch: bool,
    delay: Duration,
}

/// Write fault: matching non-GET requests get `status` (a full Status
/// JSON) while `remaining > 0`; `hook` runs (once) before responding.
struct WriteFault {
    method: Method,
    path: String,
    remaining: usize,
    status: Value,
    hook: Option<DeleteHook>,
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl ProxyState {
    fn blackout_matches(&self, pq: &str) -> bool {
        lock(&self.blackout)
            .as_deref()
            .is_some_and(|needle| pq.contains(needle))
    }
}

/// HTTP proxy placed in front of a test cluster.
///
/// In tripwire mode (source) any non-GET request increments
/// `non_get_violations` and returns `403`. Supports one-shot and persistent
/// (`blackout`: cut live watch streams + `410` new watches) `410 Gone`
/// injection, per-path `503`/`500` faults, delayed responses, `413` oversize
/// list rejection, and post-`DELETE` hooks.
struct SourceTripwireProxy {
    url: String,
    state: Arc<ProxyState>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}

impl SourceTripwireProxy {
    async fn start(upstream_url: &str) -> Self {
        Self::start_with(upstream_url, true).await
    }

    async fn start_passthrough(upstream_url: &str) -> Self {
        Self::start_with(upstream_url, false).await
    }

    async fn start_with(upstream_url: &str, tripwire: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind tripwire proxy");
        let local_addr = listener.local_addr().expect("proxy addr");
        let state = Arc::new(ProxyState {
            tripwire,
            ..ProxyState::default()
        });
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
        let upstream = upstream_url.to_owned();
        let client: HyperClient<HttpConnector, Incoming> =
            HyperClient::builder(TokioExecutor::new()).build_http();

        let st = Arc::clone(&state);
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break; };
                        let upstream_c = upstream.clone();
                        let client_c = client.clone();
                        let st_c = Arc::clone(&st);
                        drop(tokio::spawn(async move {
                            let io = TokioIo::new(stream);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let up = upstream_c.clone();
                                let cl = client_c.clone();
                                let st = Arc::clone(&st_c);
                                async move {
                                    Ok::<_, Infallible>(proxy_request(req, &up, &cl, &st).await)
                                }
                            });
                            drop(
                                AutoBuilder::new(TokioExecutor::new())
                                    .serve_connection(io, svc)
                                    .await,
                            );
                        }));
                    }
                }
            }
        });

        Self {
            url: format!("http://{local_addr}"),
            state,
            shutdown_tx: Some(shutdown_tx),
            task,
        }
    }

    fn get_requests(&self) -> usize {
        self.state.get_count.load(Ordering::SeqCst)
    }

    fn non_get_violations(&self) -> usize {
        self.state.non_get_violations.load(Ordering::SeqCst)
    }

    fn violations(&self) -> Vec<String> {
        lock(&self.state.violation_log).clone()
    }

    fn requests(&self) -> Vec<String> {
        lock(&self.state.request_log).clone()
    }

    fn arm_410_watch(&self, path_substring: &str) {
        *lock(&self.state.inject_410_path) = Some(path_substring.to_owned());
    }

    fn injected_410_count(&self) -> usize {
        self.state.injected_410_count.load(Ordering::SeqCst)
    }

    /// Persistent watch blackout for `needle`: live matching watch streams
    /// are cut (no further frames forwarded) and new matching watches get
    /// `410 Gone` until [`Self::clear_blackout`].
    fn set_blackout(&self, needle: &str) {
        *lock(&self.state.blackout) = Some(needle.to_owned());
    }

    fn clear_blackout(&self) {
        *lock(&self.state.blackout) = None;
    }

    fn blackout_hits(&self) -> usize {
        self.state.blackout_hits.load(Ordering::SeqCst)
    }

    fn add_fault(&self, path: &str, watch: bool, remaining: usize, status: u16) {
        lock(&self.state.faults).push(Fault {
            path: path.to_owned(),
            watch,
            remaining,
            status,
        });
    }

    fn clear_faults(&self) {
        lock(&self.state.faults).clear();
    }

    fn fault_hits(&self) -> usize {
        self.state.fault_hits.load(Ordering::SeqCst)
    }

    fn set_oversize(&self, path: &str, max_limit: i64, only_continue: bool) {
        *lock(&self.state.oversize) = Some(Oversize {
            path: path.to_owned(),
            max_limit,
            only_continue,
        });
    }

    fn clear_oversize(&self) {
        *lock(&self.state.oversize) = None;
    }

    fn oversize_hits(&self) -> usize {
        self.state.oversize_hits.load(Ordering::SeqCst)
    }

    /// Delays the next non-watch GET of exactly `path` by `delay` AFTER the
    /// upstream response was obtained (stale snapshot delivered late).
    fn delay_next_list(&self, path: &str, delay: Duration) {
        *lock(&self.state.delay_once) = Some((path.to_owned(), delay));
    }

    fn delay_started(&self) -> usize {
        self.state.delay_started.load(Ordering::SeqCst)
    }

    fn delay_done(&self) -> usize {
        self.state.delay_done.load(Ordering::SeqCst)
    }

    fn on_next_delete(&self, path: &str, hook: DeleteHook) {
        *lock(&self.state.delete_hook) = Some((path.to_owned(), hook));
    }

    fn delete_hook_fired(&self) -> usize {
        self.state.delete_hook_fired.load(Ordering::SeqCst)
    }

    /// Runs `hook` (once) right BEFORE the next `method` request of exactly
    /// `path` is forwarded upstream (the real server then answers it).
    fn before_next(&self, method: Method, path: &str, hook: DeleteHook) {
        lock(&self.state.pre_hooks).push((method, path.to_owned(), hook));
    }

    /// Runs `hook` (once) right AFTER the next `method` request of exactly
    /// `path` was answered upstream, before the response is delivered.
    fn after_next(&self, method: Method, path: &str, hook: DeleteHook) {
        lock(&self.state.post_hooks).push((method, path.to_owned(), hook));
    }

    fn hooks_fired(&self) -> usize {
        self.state.hooks_fired.load(Ordering::SeqCst)
    }

    /// Non-watch GETs of exactly `path` are answered with `metadata.uid`
    /// blanked (`""`).
    fn blank_uid(&self, path: &str) {
        lock(&self.state.blank_uid_paths).push(path.to_owned());
    }

    /// Delays the next `method` request of exactly `path` (watch or not)
    /// BEFORE forwarding it upstream.
    fn pre_delay_next(&self, method: Method, path: &str, watch: bool, delay: Duration) {
        lock(&self.state.pre_delays).push(PreDelay {
            method,
            path: path.to_owned(),
            watch,
            delay,
        });
    }

    fn pre_delay_started(&self) -> usize {
        self.state.pre_delay_started.load(Ordering::SeqCst)
    }

    fn pre_delay_done(&self) -> usize {
        self.state.pre_delay_done.load(Ordering::SeqCst)
    }

    fn add_write_fault(
        &self,
        method: Method,
        path: &str,
        remaining: usize,
        status: Value,
        hook: Option<DeleteHook>,
    ) {
        lock(&self.state.write_faults).push(WriteFault {
            method,
            path: path.to_owned(),
            remaining,
            status,
            hook,
        });
    }

    fn clear_write_faults(&self) {
        lock(&self.state.write_faults).clear();
    }

    fn write_fault_hits(&self) -> usize {
        self.state.write_fault_hits.load(Ordering::SeqCst)
    }

    /// Holds every matching live (and future) watch stream: frames are
    /// buffered, not forwarded, until [`Self::release_watch`].
    fn hold_watch(&self, needle: &str) {
        lock(&self.state.hold).needle = Some(needle.to_owned());
    }

    fn release_watch(&self) {
        let wakers = {
            let mut hold = lock(&self.state.hold);
            hold.needle = None;
            core::mem::take(&mut hold.wakers)
        };
        for w in wakers {
            w.wake();
        }
    }

    fn non_get_requests(&self) -> Vec<String> {
        self.requests()
            .into_iter()
            .filter(|r| !r.starts_with("GET "))
            .collect()
    }

    async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _sent = tx.send(());
        }
        drop(self.task.await);
    }
}

type ProxyBody = http_body_util::combinators::BoxBody<Bytes, hyper::Error>;

/// Watch response body that stops forwarding frames once a blackout covering
/// its request is armed (simulates a dropped connection that loses events).
struct CuttableBody {
    inner: ProxyBody,
    state: Arc<ProxyState>,
    pq: String,
}

impl http_body::Body for CuttableBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, hyper::Error>>> {
        if self.state.blackout_matches(&self.pq) {
            self.state.blackout_hits.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(None);
        }
        {
            let mut hold = lock(&self.state.hold);
            if hold
                .needle
                .as_deref()
                .is_some_and(|needle| self.pq.contains(needle))
            {
                hold.wakers.push(cx.waker().clone());
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }
}

fn status_json(code: u16, reason: &str, message: &str) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Status",
        "status": "Failure",
        "message": message,
        "reason": reason,
        "code": code
    })
}

fn query_param<'a>(pq: &'a str, key: &str) -> Option<&'a str> {
    let (_, query) = pq.split_once('?')?;
    query.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then_some(v)
    })
}

/// Returns an injected response for GET `pq` if any rule matches.
fn injected_get_response(state: &ProxyState, path: &str, pq: &str) -> Option<Response<ProxyBody>> {
    let is_watch = pq.contains("watch=true");
    if is_watch {
        let one_shot = {
            let mut guard = lock(&state.inject_410_path);
            if guard.as_deref().is_some_and(|needle| pq.contains(needle)) {
                *guard = None;
                true
            } else {
                false
            }
        };
        if one_shot || state.blackout_matches(pq) {
            state.injected_410_count.fetch_add(1, Ordering::SeqCst);
            let gone = status_json(
                410,
                "Expired",
                "too old resource version: injected 410 Gone",
            );
            return Some(boxed_json_response(StatusCode::GONE, &gone));
        }
    }
    {
        let mut faults = lock(&state.faults);
        if let Some(f) = faults
            .iter_mut()
            .find(|f| f.path == path && f.watch == is_watch && f.remaining > 0)
        {
            f.remaining -= 1;
            state.fault_hits.fetch_add(1, Ordering::SeqCst);
            let code = StatusCode::from_u16(f.status).expect("valid status");
            let reason = if f.status == 404 {
                "NotFound"
            } else {
                "ServiceUnavailable"
            };
            let body = status_json(f.status, reason, "injected fault");
            return Some(boxed_json_response(code, &body));
        }
    }
    if !is_watch {
        let guard = lock(&state.oversize);
        if let Some(rule) = guard.as_ref().filter(|r| r.path == path) {
            let limit: i64 = query_param(pq, "limit")
                .and_then(|l| l.parse().ok())
                .unwrap_or(0);
            let has_continue = query_param(pq, "continue").is_some_and(|c| !c.is_empty());
            let too_big = limit <= 0 || limit > rule.max_limit;
            if too_big && (!rule.only_continue || has_continue) {
                state.oversize_hits.fetch_add(1, Ordering::SeqCst);
                let body = status_json(413, "RequestEntityTooLarge", "response too large");
                return Some(boxed_json_response(StatusCode::PAYLOAD_TOO_LARGE, &body));
            }
        }
    }
    None
}

async fn proxy_request(
    mut req: Request<Incoming>,
    upstream_base: &str,
    client: &HyperClient<HttpConnector, Incoming>,
    state: &Arc<ProxyState>,
) -> Response<ProxyBody> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let pq = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    lock(&state.request_log).push(format!("{method} {pq}"));

    if state.tripwire && method != Method::GET {
        state.non_get_violations.fetch_add(1, Ordering::SeqCst);
        lock(&state.violation_log).push(format!("{method} {pq}"));
        let body = status_json(
            403,
            "Forbidden",
            &format!("WRITE TRIPWIRE TRIGGERED: {method} {pq}"),
        );
        return boxed_json_response(StatusCode::FORBIDDEN, &body);
    }

    let is_watch = pq.contains("watch=true");
    let pre_delay = {
        let mut guard = lock(&state.pre_delays);
        guard
            .iter()
            .position(|d| d.method == method && d.path == path && d.watch == is_watch)
            .map(|idx| guard.remove(idx))
    };
    if let Some(d) = pre_delay {
        state.pre_delay_started.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(d.delay).await;
        state.pre_delay_done.fetch_add(1, Ordering::SeqCst);
    }

    if method == Method::GET {
        state.get_count.fetch_add(1, Ordering::SeqCst);
        if let Some(resp) = injected_get_response(state, &path, &pq) {
            return resp;
        }
    } else {
        let fault = {
            let mut guard = lock(&state.write_faults);
            guard
                .iter_mut()
                .find(|f| f.method == method && f.path == path && f.remaining > 0)
                .map(|f| {
                    f.remaining -= 1;
                    (f.status.clone(), f.hook.take())
                })
        };
        if let Some((status, hook)) = fault {
            if let Some(hook) = hook {
                hook().await;
            }
            state.write_fault_hits.fetch_add(1, Ordering::SeqCst);
            let code = status
                .get("code")
                .and_then(Value::as_u64)
                .and_then(|c| u16::try_from(c).ok())
                .unwrap_or(500);
            let code = StatusCode::from_u16(code).expect("valid fault status");
            return boxed_json_response(code, &status);
        }
    }

    if let Some(hook) = take_hook(&state.pre_hooks, &method, &path) {
        hook().await;
        state.hooks_fired.fetch_add(1, Ordering::SeqCst);
    }

    let upstream_uri: Uri = format!("{upstream_base}{pq}")
        .parse()
        .expect("valid upstream uri");
    *req.uri_mut() = upstream_uri;
    req.headers_mut().remove(http::header::HOST);

    let resp = match client.request(req).await {
        Ok(resp) => resp.map(http_body_util::BodyExt::boxed),
        Err(err) => {
            let body = status_json(
                502,
                "InternalError",
                &format!("proxy upstream error: {err}"),
            );
            return boxed_json_response(StatusCode::BAD_GATEWAY, &body);
        }
    };

    if method == Method::DELETE {
        let hook = {
            let mut guard = lock(&state.delete_hook);
            if guard.as_ref().is_some_and(|(p, _)| *p == path) {
                guard.take().map(|(_, h)| h)
            } else {
                None
            }
        };
        if let Some(hook) = hook {
            hook().await;
            state.delete_hook_fired.fetch_add(1, Ordering::SeqCst);
        }
    }
    if let Some(hook) = take_hook(&state.post_hooks, &method, &path) {
        hook().await;
        state.hooks_fired.fetch_add(1, Ordering::SeqCst);
    }

    if method == Method::GET && !is_watch && lock(&state.blank_uid_paths).contains(&path) {
        let (parts, body) = resp.into_parts();
        let bytes = body
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        let bytes = match serde_json::from_slice::<Value>(&bytes) {
            Ok(mut val) => {
                if let Some(meta) = val.get_mut("metadata").and_then(Value::as_object_mut) {
                    meta.insert("uid".to_owned(), json!(""));
                }
                Bytes::from(serde_json::to_vec(&val).expect("re-encode"))
            }
            Err(_) => bytes,
        };
        let mut parts = parts;
        parts.headers.remove(http::header::CONTENT_LENGTH);
        let body = Full::new(bytes)
            .map_err(|never: Infallible| match never {})
            .boxed();
        return Response::from_parts(parts, body);
    }

    if method == Method::GET && !is_watch {
        let delay = {
            let mut guard = lock(&state.delay_once);
            if guard.as_ref().is_some_and(|(p, _)| *p == path) {
                guard.take().map(|(_, d)| d)
            } else {
                None
            }
        };
        if let Some(delay) = delay {
            // Buffer the (stale) upstream snapshot, then deliver it late.
            let (parts, body) = resp.into_parts();
            let bytes = body
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes);
            state.delay_started.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(delay).await;
            state.delay_done.fetch_add(1, Ordering::SeqCst);
            let bytes = bytes.unwrap_or_default();
            let body = Full::new(bytes)
                .map_err(|never: Infallible| match never {})
                .boxed();
            return Response::from_parts(parts, body);
        }
    }

    if pq.contains("watch=true") {
        let (parts, inner) = resp.into_parts();
        let body = CuttableBody {
            inner,
            state: Arc::clone(state),
            pq,
        };
        return Response::from_parts(parts, body.boxed());
    }
    resp
}

/// Removes and returns the first one-shot hook registered for `method` +
/// exactly `path`.
fn take_hook(
    hooks: &Mutex<Vec<(Method, String, DeleteHook)>>,
    method: &Method,
    path: &str,
) -> Option<DeleteHook> {
    let mut guard = lock(hooks);
    let idx = guard
        .iter()
        .position(|(m, p, _)| m == method && p == path)?;
    Some(guard.remove(idx).2)
}

fn boxed_json_response(status: StatusCode, val: &Value) -> Response<ProxyBody> {
    let bytes = serde_json::to_vec(val).expect("serialize status");
    let body = Full::new(Bytes::from(bytes))
        .map_err(|never: Infallible| match never {})
        .boxed();
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    resp
}

// ---------------------------------------------------------------------------
// 28 Realistic CRDs + CR Builders
// ---------------------------------------------------------------------------

struct CrdSpecDef {
    group: &'static str,
    plural: &'static str,
    singular: &'static str,
    kind: &'static str,
    scope: &'static str,
    versions: &'static [(&'static str, bool)], // (version, is_storage)
    has_status: bool,
}

const REALISTIC_28_CRDS: &[CrdSpecDef] = &[
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "certificates",
        singular: "certificate",
        kind: "Certificate",
        scope: "Namespaced",
        versions: &[("v1", true), ("v1beta1", false)],
        has_status: true,
    },
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "certificaterequests",
        singular: "certificaterequest",
        kind: "CertificateRequest",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "issuers",
        singular: "issuer",
        kind: "Issuer",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "cert-manager.io",
        plural: "clusterissuers",
        singular: "clusterissuer",
        kind: "ClusterIssuer",
        scope: "Cluster",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "acme.cert-manager.io",
        plural: "orders",
        singular: "order",
        kind: "Order",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "acme.cert-manager.io",
        plural: "challenges",
        singular: "challenge",
        kind: "Challenge",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "servicemonitors",
        singular: "servicemonitor",
        kind: "ServiceMonitor",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "podmonitors",
        singular: "podmonitor",
        kind: "PodMonitor",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "prometheusrules",
        singular: "prometheusrule",
        kind: "PrometheusRule",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "alertmanagerconfigs",
        singular: "alertmanagerconfig",
        kind: "AlertmanagerConfig",
        scope: "Namespaced",
        versions: &[("v1beta1", true), ("v1alpha1", false)],
        has_status: false,
    },
    CrdSpecDef {
        group: "monitoring.coreos.com",
        plural: "prometheuses",
        singular: "prometheus",
        kind: "Prometheus",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "traefik.io",
        plural: "ingressroutes",
        singular: "ingressroute",
        kind: "IngressRoute",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "traefik.io",
        plural: "middlewares",
        singular: "middleware",
        kind: "Middleware",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "traefik.io",
        plural: "tlsoptions",
        singular: "tlsoption",
        kind: "TLSOption",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "gateway.networking.k8s.io",
        plural: "gateways",
        singular: "gateway",
        kind: "Gateway",
        scope: "Namespaced",
        versions: &[("v1", true), ("v1beta1", false)],
        has_status: true,
    },
    CrdSpecDef {
        group: "gateway.networking.k8s.io",
        plural: "httproutes",
        singular: "httproute",
        kind: "HTTPRoute",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "gateway.networking.k8s.io",
        plural: "gatewayclasses",
        singular: "gatewayclass",
        kind: "GatewayClass",
        scope: "Cluster",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "argoproj.io",
        plural: "applications",
        singular: "application",
        kind: "Application",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "argoproj.io",
        plural: "appprojects",
        singular: "appproject",
        kind: "AppProject",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "source.toolkit.fluxcd.io",
        plural: "gitrepositories",
        singular: "gitrepository",
        kind: "GitRepository",
        scope: "Namespaced",
        versions: &[("v1", true), ("v1beta2", false)],
        has_status: true,
    },
    CrdSpecDef {
        group: "kustomize.toolkit.fluxcd.io",
        plural: "kustomizations",
        singular: "kustomization",
        kind: "Kustomization",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "helm.toolkit.fluxcd.io",
        plural: "helmreleases",
        singular: "helmrelease",
        kind: "HelmRelease",
        scope: "Namespaced",
        versions: &[("v2", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "keda.sh",
        plural: "scaledobjects",
        singular: "scaledobject",
        kind: "ScaledObject",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "keda.sh",
        plural: "triggerauthentications",
        singular: "triggerauthentication",
        kind: "TriggerAuthentication",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: false,
    },
    CrdSpecDef {
        group: "external-secrets.io",
        plural: "externalsecrets",
        singular: "externalsecret",
        kind: "ExternalSecret",
        scope: "Namespaced",
        versions: &[("v1beta1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "external-secrets.io",
        plural: "clustersecretstores",
        singular: "clustersecretstore",
        kind: "ClusterSecretStore",
        scope: "Cluster",
        versions: &[("v1beta1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "bitnami.com",
        plural: "sealedsecrets",
        singular: "sealedsecret",
        kind: "SealedSecret",
        scope: "Namespaced",
        versions: &[("v1alpha1", true)],
        has_status: true,
    },
    CrdSpecDef {
        group: "helm.cattle.io",
        plural: "helmcharts",
        singular: "helmchart",
        kind: "HelmChart",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    },
];

fn build_crd_json(def: &CrdSpecDef) -> Value {
    let versions: Vec<Value> = def
        .versions
        .iter()
        .map(|&(ver, storage)| {
            let mut v = json!({
                "name": ver,
                "served": true,
                "storage": storage,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "target": {"type": "string"},
                                    "replicas": {"type": "integer"},
                                    "enabled": {"type": "boolean"}
                                }
                            },
                            "status": {
                                "type": "object",
                                "properties": {
                                    "ready": {"type": "boolean"},
                                    "observedState": {"type": "string"}
                                }
                            }
                        }
                    }
                }
            });
            if def.has_status {
                if let Some(m) = v.as_object_mut() {
                    m.insert("subresources".to_owned(), json!({"status": {}}));
                }
            }
            v
        })
        .collect();

    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {
            "name": format!("{}.{}", def.plural, def.group),
            "labels": {"suite": "shadow-mirror"}
        },
        "spec": {
            "group": def.group,
            "scope": def.scope,
            "names": {
                "plural": def.plural,
                "singular": def.singular,
                "kind": def.kind
            },
            "versions": versions
        }
    })
}

fn storage_version(def: &CrdSpecDef) -> &'static str {
    def.versions
        .iter()
        .find(|&&(_, s)| s)
        .or_else(|| def.versions.first())
        .map_or("v1", |&(v, _)| v)
}

async fn seed_builtins_and_28_crds(source: &TestCluster) {
    assert_eq!(REALISTIC_28_CRDS.len(), 28);

    // 1. Namespaces
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let mut app_prod_uid = String::new();
    for ns in ["default", "app-prod", "monitoring"] {
        let created = source
            .create_json(
                ns_gvr.clone(),
                None,
                &json!({
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {"name": ns, "labels": {"tier": "seed"}}
                }),
            )
            .await;
        if ns == "app-prod" {
            app_prod_uid = uid_of(&created);
        }
    }

    // 2. Built-in resources
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "app-config",
                    "namespace": "app-prod",
                    "labels": {"app": "web"},
                    "annotations": {"owner": "platform"},
                    "finalizers": ["shadow.rk.io/keep"],
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Namespace",
                        "name": "app-prod",
                        "uid": app_prod_uid
                    }]
                },
                "data": {"mode": "v1", "region": "us-central"}
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::core_v1("secrets"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": "tls-secret", "namespace": "app-prod"},
                "type": "Opaque",
                "data": {"token": "c2VjcmV0LXZhbHVl"}
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::core_v1("services"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "web-svc", "namespace": "app-prod"},
                "spec": {
                    "clusterIP": "None",
                    "selector": {"app": "web"},
                    "ports": [{"name": "http", "port": 80, "targetPort": 8080}]
                }
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::core_v1("serviceaccounts"),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": "web-sa", "namespace": "app-prod"}
            }),
        )
        .await;

    // Deployment + /status
    let deploy_gvr = GroupVersionResource::new("apps", "v1", "deployments");
    let mut deploy = source
        .create_json(
            deploy_gvr.clone(),
            Some("app-prod"),
            &json!({
                "apiVersion": "apps/v1",
                "kind": "Deployment",
                "metadata": {"name": "web-deploy", "namespace": "app-prod", "labels": {"app": "web"}},
                "spec": {
                    "replicas": 2,
                    "selector": {"matchLabels": {"app": "web"}},
                    "template": {
                        "metadata": {"labels": {"app": "web"}},
                        "spec": {
                            "containers": [{"name": "web", "image": "nginx:1.27"}]
                        }
                    }
                }
            }),
        )
        .await;
    set_field(
        &mut deploy,
        "status",
        json!({"replicas": 2, "readyReplicas": 2, "availableReplicas": 2}),
    );
    let _ = source
        .update_status_json(deploy_gvr, Some("app-prod"), "web-deploy", &deploy)
        .await;

    // StatefulSet + /status
    let sts_gvr = GroupVersionResource::new("apps", "v1", "statefulsets");
    let mut sts = source
        .create_json(
            sts_gvr.clone(),
            Some("app-prod"),
            &json!({
                "apiVersion": "apps/v1",
                "kind": "StatefulSet",
                "metadata": {"name": "db-sts", "namespace": "app-prod"},
                "spec": {
                    "serviceName": "web-svc",
                    "replicas": 1,
                    "selector": {"matchLabels": {"app": "db"}},
                    "template": {
                        "metadata": {"labels": {"app": "db"}},
                        "spec": {
                            "containers": [{"name": "db", "image": "postgres:16"}]
                        }
                    }
                }
            }),
        )
        .await;
    set_field(
        &mut sts,
        "status",
        json!({"replicas": 1, "readyReplicas": 1}),
    );
    let _ = source
        .update_status_json(sts_gvr, Some("app-prod"), "db-sts", &sts)
        .await;

    // Pod + /status
    let pod_gvr = GroupVersionResource::core_v1("pods");
    let mut pod = source
        .create_json(
            pod_gvr.clone(),
            Some("app-prod"),
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "web-0", "namespace": "app-prod", "labels": {"app": "web"}},
                "spec": {
                    "containers": [{"name": "web", "image": "nginx:1.27"}]
                }
            }),
        )
        .await;
    set_field(
        &mut pod,
        "status",
        json!({"phase": "Running", "podIP": "10.42.0.12"}),
    );
    let _ = source
        .update_status_json(pod_gvr, Some("app-prod"), "web-0", &pod)
        .await;

    // RBAC built-ins
    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "roles"),
            Some("app-prod"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "Role",
                "metadata": {"name": "reader", "namespace": "app-prod"},
                "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get", "list"]}]
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "rolebindings"),
            Some("app-prod"),
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "RoleBinding",
                "metadata": {"name": "reader-binding", "namespace": "app-prod"},
                "subjects": [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "app-prod"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "reader"}
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            None,
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRole",
                "metadata": {"name": "cluster-reader"},
                "rules": [{"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list"]}]
            }),
        )
        .await;

    let _ = source
        .create_json(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterrolebindings"),
            None,
            &json!({
                "apiVersion": "rbac.authorization.k8s.io/v1",
                "kind": "ClusterRoleBinding",
                "metadata": {"name": "cluster-reader-binding"},
                "subjects": [{"kind": "ServiceAccount", "name": "web-sa", "namespace": "app-prod"}],
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-reader"}
            }),
        )
        .await;

    // 3. All 28 CRDs + one CR instance per CRD (+ /status where enabled)
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    for (idx, def) in REALISTIC_28_CRDS.iter().enumerate() {
        let crd_doc = build_crd_json(def);
        let _ = source.create_json(crd_gvr.clone(), None, &crd_doc).await;

        let ver = storage_version(def);
        let cr_gvr = GroupVersionResource::new(def.group, ver, def.plural);
        let ns = (def.scope == "Namespaced").then_some("app-prod");
        let name = format!("sample-{idx}");
        let mut meta = json!({
            "name": name,
            "labels": {"crd-idx": idx.to_string()},
            "annotations": {"source-group": def.group}
        });
        if let Some(n) = ns {
            set_field(&mut meta, "namespace", json!(n));
        }
        if idx % 7 == 0 {
            set_field(&mut meta, "finalizers", json!(["shadow.rk.io/cr-protect"]));
        }

        let cr_doc = json!({
            "apiVersion": format!("{}/{ver}", def.group),
            "kind": def.kind,
            "metadata": meta,
            "spec": {
                "target": format!("svc-{idx}"),
                "replicas": i64::try_from(idx + 1).expect("fits i64"),
                "enabled": true
            }
        });
        let mut created = source.create_json(cr_gvr.clone(), ns, &cr_doc).await;

        if def.has_status {
            set_field(
                &mut created,
                "status",
                json!({
                    "ready": true,
                    "observedState": format!("active-{idx}")
                }),
            );
            let _ = source.update_status_json(cr_gvr, ns, &name, &created).await;
        }
    }
}

async fn wait_until<F, Fut>(timeout: Duration, mut pred: F)
where
    F: FnMut() -> Fut,
    Fut: core::future::Future<Output = bool>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if pred().await {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for condition");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn http_get_text(url: &str) -> (StatusCode, String) {
    let client: HyperClient<HttpConnector, Full<Bytes>> =
        HyperClient::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::GET)
        .uri(url)
        .body(Full::new(Bytes::new()))
        .expect("req");
    let resp = client.request(req).await.expect("http get");
    let status = resp.status();
    let body = resp
        .into_body()
        .collect()
        .await
        .expect("collect body")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

// ---------------------------------------------------------------------------
// Test 1: 28 CRDs + Built-ins + Live CRUD/Status/Finalizers + Dynamic CRD
// ---------------------------------------------------------------------------

#[tokio::test]
async fn full_28_crd_phased_bootstrap_live_crud_status_finalizers_dynamic_crd_and_verify() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;

    seed_builtins_and_28_crds(&source).await;

    let src_ro =
        ReadOnlySource::from_config(RemoteClientConfig::new(&proxy.url).expect("proxy cfg"))
            .expect("ro source");
    let tgt_client =
        TargetClient::from_config(RemoteClientConfig::new(&target.url).expect("target cfg"))
            .expect("target client");

    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("status addr")),
        reconcile_interval: None,
        backoff: BackoffConfig {
            initial: Duration::from_millis(25),
            max: Duration::from_millis(200),
            ..BackoffConfig::default()
        },
        ..MirrorConfig::default()
    };

    let engine = MirrorEngine::new(src_ro.clone(), tgt_client.clone(), cfg);
    let handle = engine.start().await.expect("mirror start");

    // Verify /healthz, /readyz, and /metrics observability endpoints.
    let status_addr = handle.status_addr().expect("status addr bound");
    let (h_code, h_body) = http_get_text(&format!("http://{status_addr}/healthz")).await;
    assert_eq!(h_code, StatusCode::OK);
    assert_eq!(h_body.trim(), "ok");
    let (r_code, r_body) = http_get_text(&format!("http://{status_addr}/readyz")).await;
    assert_eq!(r_code, StatusCode::OK);
    assert_eq!(r_body.trim(), "ok");
    let (m_code, m_body) = http_get_text(&format!("http://{status_addr}/metrics")).await;
    assert_eq!(m_code, StatusCode::OK);
    assert!(m_body.contains("rk_shadow_mirror_crds_mirrored 28"));
    assert!(m_body.contains("rk_shadow_mirror_bootstrap_complete 1"));

    // Initial steady-state verification: 0 diffs across all 28 CRDs + CRs + built-ins!
    let report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("initial verify");
    assert!(
        report.is_equal(),
        "initial bootstrap verify drift:\n{report}"
    );
    assert!(report.checked_gvrs >= 30);
    assert!(report.checked_source_objects >= 65);

    // --- Live Create: new namespace + ConfigMap + Certificate CR ---
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("namespaces"),
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "live-ns"}}),
        )
        .await;
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "live-cm",
                    "namespace": "live-ns",
                    "finalizers": ["shadow.rk.io/live-fin"]
                },
                "data": {"step": "created"}
            }),
        )
        .await;

    let cert_gvr = GroupVersionResource::new("cert-manager.io", "v1", "certificates");
    let mut live_cert = source
        .create_json(
            cert_gvr.clone(),
            Some("live-ns"),
            &json!({
                "apiVersion": "cert-manager.io/v1",
                "kind": "Certificate",
                "metadata": {
                    "name": "live-cert",
                    "namespace": "live-ns",
                    "finalizers": ["shadow.rk.io/cert-fin"]
                },
                "spec": {"target": "edge-v1", "replicas": 1, "enabled": true}
            }),
        )
        .await;

    // --- Live Update + /status Update ---
    set_nested(&mut live_cert, "spec", "target", json!("edge-v2"));
    let mut live_cert = source
        .update_json(cert_gvr.clone(), Some("live-ns"), "live-cert", &live_cert)
        .await;
    set_field(
        &mut live_cert,
        "status",
        json!({"ready": true, "observedState": "issued-v2"}),
    );
    let _ = source
        .update_status_json(cert_gvr.clone(), Some("live-ns"), "live-cert", &live_cert)
        .await;

    let deploy_gvr = GroupVersionResource::new("apps", "v1", "deployments");
    let mut deploy = source
        .get_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy")
        .await
        .expect("deploy exists");
    set_nested(&mut deploy, "spec", "replicas", json!(4));
    let mut deploy = source
        .update_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy", &deploy)
        .await;
    set_field(
        &mut deploy,
        "status",
        json!({"replicas": 4, "readyReplicas": 4, "availableReplicas": 4}),
    );
    let _ = source
        .update_status_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy", &deploy)
        .await;

    // Wait for live-cm and live-cert (with finalizers!) to appear on target.
    wait_until(Duration::from_secs(10), || async {
        let cm_ok = target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("live-ns"),
                "live-cm",
            )
            .await
            .is_some();
        let cert_ok = target
            .get_json(cert_gvr.clone(), Some("live-ns"), "live-cert")
            .await
            .is_some_and(|c| c.pointer("/status/observedState") == Some(&json!("issued-v2")));
        let dep_ok = target
            .get_json(deploy_gvr.clone(), Some("app-prod"), "web-deploy")
            .await
            .is_some_and(|d| d.pointer("/status/readyReplicas") == Some(&json!(4)));
        cm_ok && cert_ok && dep_ok
    })
    .await;

    // --- Live Delete of objects that carry finalizers on target ---
    // Strip finalizers on source and delete so source removes them cleanly;
    // target must strip its mirrored finalizers and delete completely (no stuck zombies).
    let mut cm_del = source
        .get_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            "live-cm",
        )
        .await
        .expect("live-cm");
    set_nested(&mut cm_del, "metadata", "finalizers", json!([]));
    let _ = source
        .update_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            "live-cm",
            &cm_del,
        )
        .await;
    source
        .delete(
            GroupVersionResource::core_v1("configmaps"),
            Some("live-ns"),
            "live-cm",
        )
        .await;

    // Delete live-cert while target still holds its finalizer!
    // Mark delete on source then remove finalizer on source.
    source
        .delete(cert_gvr.clone(), Some("live-ns"), "live-cert")
        .await;
    if let Some(mut deleting_cert) = source
        .get_json(cert_gvr.clone(), Some("live-ns"), "live-cert")
        .await
    {
        set_nested(&mut deleting_cert, "metadata", "finalizers", json!([]));
        let _ = source
            .update_json(
                cert_gvr.clone(),
                Some("live-ns"),
                "live-cert",
                &deleting_cert,
            )
            .await;
    }

    // --- Dynamic 29th CRD added at runtime + CR instance + /status ---
    let dynamic_def = CrdSpecDef {
        group: "velero.io",
        plural: "backups",
        singular: "backup",
        kind: "Backup",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    };
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    let _ = source
        .create_json(crd_gvr, None, &build_crd_json(&dynamic_def))
        .await;

    let backup_gvr = GroupVersionResource::new("velero.io", "v1", "backups");
    let mut backup = source
        .create_json(
            backup_gvr.clone(),
            Some("live-ns"),
            &json!({
                "apiVersion": "velero.io/v1",
                "kind": "Backup",
                "metadata": {"name": "nightly-01", "namespace": "live-ns"},
                "spec": {"target": "s3://bucket", "replicas": 1, "enabled": true}
            }),
        )
        .await;
    set_field(
        &mut backup,
        "status",
        json!({"ready": true, "observedState": "Completed"}),
    );
    let _ = source
        .update_status_json(backup_gvr.clone(), Some("live-ns"), "nightly-01", &backup)
        .await;

    // Wait for deletions & dynamic 29th CRD + Backup CR + /status to converge.
    wait_until(Duration::from_secs(10), || async {
        let cm_gone = target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("live-ns"),
                "live-cm",
            )
            .await
            .is_none();
        let cert_gone = target
            .get_json(cert_gvr.clone(), Some("live-ns"), "live-cert")
            .await
            .is_none();
        let backup_synced = target
            .get_json(backup_gvr.clone(), Some("live-ns"), "nightly-01")
            .await
            .is_some_and(|b| b.pointer("/status/observedState") == Some(&json!("Completed")));
        cm_gone && cert_gone && backup_synced
    })
    .await;

    // Full-cluster equality check before deleting dynamic 29th CRD: 0 diffs!
    let mid_report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("mid verify");
    assert!(
        mid_report.is_equal(),
        "post-live-mutations verify drift:\n{mid_report}"
    );

    // Confirm periodic watch BOOKMARK frames were processed.
    let live_metrics = handle.metrics();
    wait_until(Duration::from_secs(5), || async {
        live_metrics.bookmarks_total.get() >= 1
    })
    .await;

    // Delete the dynamic 29th CRD on source and verify target tears down watcher + removes CRD.
    let crd_gvr =
        GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions");
    source
        .delete(crd_gvr.clone(), None, "backups.velero.io")
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(crd_gvr.clone(), None, "backups.velero.io")
            .await
            .is_none()
    })
    .await;

    // Final full-cluster equality check: 0 diffs!
    let final_report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("final verify");
    assert!(
        final_report.is_equal(),
        "post-crd-delete verify drift:\n{final_report}"
    );

    // Strict read-only source assertion: ZERO non-GET requests ever hit the tripwire proxy!
    assert_eq!(
        proxy.non_get_violations(),
        0,
        "source write tripwire tripped: {:?}",
        proxy.violations()
    );
    assert!(proxy.get_requests() > 0);

    handle.shutdown().await;
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 2: Forced 410 Gone Watch Recovery + Disconnect Orphan Pruning
// ---------------------------------------------------------------------------

#[tokio::test]
async fn watch_410_gone_relist_and_orphan_pruning() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;

    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let _ = source
        .create_json(
            ns_gvr,
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
        )
        .await;
    for name in ["keep-1", "keep-2", "drop-during-410"] {
        let _ = source
            .create_json(
                cm_gvr.clone(),
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {"name": name, "namespace": "default"},
                    "data": {"k": name}
                }),
            )
            .await;
    }

    let src_ro =
        ReadOnlySource::from_config(RemoteClientConfig::new(&proxy.url).expect("proxy cfg"))
            .expect("ro source");
    let tgt_client =
        TargetClient::from_config(RemoteClientConfig::new(&target.url).expect("target cfg"))
            .expect("target client");

    let cfg = MirrorConfig {
        // Short 1s watch timeout so the watch reliably reconnects and hits the armed 410 Gone.
        watch_timeout_seconds: Some(1),
        reconcile_interval: None,
        backoff: BackoffConfig {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(100),
            ..BackoffConfig::default()
        },
        ..MirrorConfig::default()
    };

    let engine = MirrorEngine::new(src_ro.clone(), tgt_client.clone(), cfg);
    let handle = engine.start().await.expect("start mirror");
    let metrics = handle.metrics();

    // Confirm all 3 ConfigMaps exist on target.
    assert!(
        target
            .get_json(cm_gvr.clone(), Some("default"), "drop-during-410")
            .await
            .is_some()
    );

    let relists_before = metrics.relists_total.get();

    // Arm 410 Gone on the next configmaps watch AND manually plant an extra orphan on target
    // while deleting `drop-during-410` and adding `added-during-410` on source.
    proxy.arm_410_watch("/api/v1/configmaps");
    let _ = target
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "target-only-orphan",
                    "namespace": "default",
                    "finalizers": ["shadow.rk.io/orphan-fin"]
                },
                "data": {"stale": "yes"}
            }),
        )
        .await;
    source
        .delete(cm_gvr.clone(), Some("default"), "drop-during-410")
        .await;
    let _ = source
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "added-during-410", "namespace": "default"},
                "data": {"fresh": "yes"}
            }),
        )
        .await;

    // Wait for 410 Gone to fire, trigger relist, prune both orphans, and sync new item.
    wait_until(Duration::from_secs(10), || async {
        let got_410 = proxy.injected_410_count() >= 1;
        let relisted = metrics.relists_total.get() > relists_before;
        let pruned = metrics.orphan_prunes_total.get() >= 1;
        let orphan_gone = target
            .get_json(cm_gvr.clone(), Some("default"), "target-only-orphan")
            .await
            .is_none();
        let drop_gone = target
            .get_json(cm_gvr.clone(), Some("default"), "drop-during-410")
            .await
            .is_none();
        let added_present = target
            .get_json(cm_gvr.clone(), Some("default"), "added-during-410")
            .await
            .is_some();
        got_410 && relisted && pruned && orphan_gone && drop_gone && added_present
    })
    .await;

    let report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("verify after 410");
    assert!(report.is_equal(), "drift after 410 relist:\n{report}");
    assert_eq!(proxy.non_get_violations(), 0);

    handle.shutdown().await;
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Test 3: Kubeconfig Loading + One-Shot Sync + Verify Drift Detection & Heal
// ---------------------------------------------------------------------------

#[tokio::test]
async fn one_shot_sync_and_verify_drift_detection_via_kubeconfig() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;

    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let _ = source
        .create_json(
            ns_gvr,
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "default"}}),
        )
        .await;
    let _ = source
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cfg-a", "namespace": "default"},
                "data": {"k": "expected"}
            }),
        )
        .await;

    let tmp = tempfile::tempdir().expect("tempdir");
    let src_kc_path = tmp.path().join("source.kubeconfig");
    let tgt_kc_path = tmp.path().join("target.kubeconfig");
    std::fs::write(&src_kc_path, make_kubeconfig("src-ctx", &proxy.url)).expect("write src kc");
    std::fs::write(&tgt_kc_path, make_kubeconfig("tgt-ctx", &target.url)).expect("write tgt kc");

    let src_ro = ReadOnlySource::from_kubeconfig_file(&src_kc_path, Some("src-ctx"))
        .expect("source from kubeconfig");
    let tgt_client = TargetClient::from_kubeconfig_file(&tgt_kc_path, Some("tgt-ctx"))
        .expect("target from kubeconfig");

    let engine = MirrorEngine::new(src_ro.clone(), tgt_client.clone(), MirrorConfig::default());
    let summary = engine.sync_once().await.expect("first sync_once");
    assert!(summary.synced_gvrs >= 1);

    let clean = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("clean verify");
    assert!(clean.is_equal(), "expected clean verify:\n{clean}");

    // Inject target drift: mutate cfg-a and add an extra orphan on target.
    let mut drifted = target
        .get_json(cm_gvr.clone(), Some("default"), "cfg-a")
        .await
        .expect("cfg-a on target");
    set_nested(&mut drifted, "data", "k", json!("tampered"));
    let _ = target
        .update_json(cm_gvr.clone(), Some("default"), "cfg-a", &drifted)
        .await;
    let _ = target
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "rogue-cm", "namespace": "default"},
                "data": {"bad": "1"}
            }),
        )
        .await;

    let drift_report = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("drift verify");
    assert!(!drift_report.is_equal());
    assert!(drift_report.diffs.iter().any(|d| {
        d.name == "cfg-a"
            && matches!(
                &d.detail,
                ObjectDiffKind::ContentMismatch { paths }
                    if paths.iter().any(|p| p == "data.k")
            )
    }));
    assert!(
        drift_report
            .diffs
            .iter()
            .any(|d| { d.name == "rogue-cm" && matches!(d.detail, ObjectDiffKind::ExtraOnTarget) })
    );

    // Re-running sync_once heals both content drift and extra orphan!
    let _ = engine.sync_once().await.expect("healing sync_once");
    let healed = verify_mirror(
        &src_ro,
        &tgt_client,
        &DiscoveryFilter::default(),
        500,
        100_000,
    )
    .await
    .expect("healed verify");
    assert!(healed.is_equal(), "expected healed verify:\n{healed}");

    // Exercise the compiled `rk-shadow-mirror` CLI binary (--verify exit 0, drift exit 1, --once heal).
    let bin = env!("CARGO_BIN_EXE_rk-shadow-mirror");
    let ok_out = tokio::process::Command::new(bin)
        .args([
            "verify",
            "--json",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror verify");
    assert!(
        ok_out.status.success(),
        "expected exit 0 from verify, stderr: {}",
        String::from_utf8_lossy(&ok_out.stderr)
    );

    let _ = target
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "cli-drift-cm", "namespace": "default"},
                "data": {"x": "1"}
            }),
        )
        .await;
    let drift_out = tokio::process::Command::new(bin)
        .args([
            "--verify",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror --verify on drift");
    assert!(
        !drift_out.status.success(),
        "expected non-zero exit on drift"
    );

    let heal_out = tokio::process::Command::new(bin)
        .args([
            "--once",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror --once");
    assert!(
        heal_out.status.success(),
        "expected exit 0 from --once, stderr: {}",
        String::from_utf8_lossy(&heal_out.stderr)
    );

    let reverify_out = tokio::process::Command::new(bin)
        .args([
            "verify",
            "--source-kubeconfig",
            src_kc_path.to_str().expect("src utf8"),
            "--target-kubeconfig",
            tgt_kc_path.to_str().expect("tgt utf8"),
        ])
        .output()
        .await
        .expect("run rk-shadow-mirror verify after heal");
    assert!(
        reverify_out.status.success(),
        "expected exit 0 after CLI --once heal"
    );
    assert_eq!(proxy.non_get_violations(), 0);

    proxy.shutdown().await;
}

fn make_kubeconfig(ctx_name: &str, server_url: &str) -> String {
    format!(
        r#"apiVersion: v1
kind: Config
current-context: {ctx_name}
clusters:
- name: cluster-{ctx_name}
  cluster:
    server: {server_url}
contexts:
- name: {ctx_name}
  context:
    cluster: cluster-{ctx_name}
    user: user-{ctx_name}
users:
- name: user-{ctx_name}
  user: {{}}
"#
    )
}

// ---------------------------------------------------------------------------
// Astra R1 regression tests (P1-1 .. P1-10, P2-4)
// ---------------------------------------------------------------------------

fn ro_source(url: &str) -> ReadOnlySource {
    ReadOnlySource::from_config(RemoteClientConfig::new(url).expect("source cfg"))
        .expect("ro source")
}

fn target_client(url: &str) -> TargetClient {
    TargetClient::from_config(RemoteClientConfig::new(url).expect("target cfg"))
        .expect("target client")
}

fn fast_cfg() -> MirrorConfig {
    MirrorConfig {
        watch_timeout_seconds: Some(1),
        reconcile_interval: None,
        retry_interval: Duration::from_millis(100),
        backoff: BackoffConfig {
            initial: Duration::from_millis(20),
            max: Duration::from_millis(100),
            ..BackoffConfig::default()
        },
        ..MirrorConfig::default()
    }
}

async fn verify_now(src: &ReadOnlySource, tgt: &TargetClient) -> rk_shadow_mirror::VerifyReport {
    verify_mirror(src, tgt, &DiscoveryFilter::default(), 500, 100_000)
        .await
        .expect("verify")
}

async fn assert_verify_equal(src: &ReadOnlySource, tgt: &TargetClient, label: &str) {
    let mut last = verify_now(src, tgt).await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while !last.is_equal() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
        last = verify_now(src, tgt).await;
    }
    assert!(last.is_equal(), "{label}: verify drift:\n{last}");
}

async fn create_ns(cluster: &TestCluster, name: &str) -> Value {
    cluster
        .create_json(
            GroupVersionResource::core_v1("namespaces"),
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": name}}),
        )
        .await
}

async fn create_cm(cluster: &TestCluster, ns: &str, name: &str, extra_meta: Value) -> Value {
    let mut meta = json!({"name": name, "namespace": ns});
    if let (Some(m), Some(extra)) = (meta.as_object_mut(), extra_meta.as_object()) {
        for (k, v) in extra {
            m.insert(k.clone(), v.clone());
        }
    }
    cluster
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some(ns),
            &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": meta, "data": {"k": name}}),
        )
        .await
}

fn crd_gvr_t() -> GroupVersionResource {
    GroupVersionResource::new("apiextensions.k8s.io", "v1", "customresourcedefinitions")
}

fn cm_resource() -> rk_shadow_mirror::DiscoveredResource {
    rk_shadow_mirror::DiscoveredResource {
        gvr: GroupVersionResource::core_v1("configmaps"),
        kind: "ConfigMap".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    }
}

// P1-1 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_1_same_cluster_guard_refuses_identical_and_aliased_endpoints() {
    let cluster = TestCluster::start().await;
    let _ = create_ns(&cluster, "default").await;
    let _ = create_cm(&cluster, "default", "precious", json!({})).await;
    let proxy_a = SourceTripwireProxy::start(&cluster.url).await;
    let proxy_b = SourceTripwireProxy::start(&cluster.url).await;

    // (a) identical normalized endpoint (trailing slash / localhost alias).
    let port = proxy_a.url.rsplit(':').next().expect("port").to_owned();
    for tgt_url in [
        format!("{}/", proxy_a.url),
        format!("http://localhost:{port}"),
    ] {
        let engine =
            MirrorEngine::new(ro_source(&proxy_a.url), target_client(&tgt_url), fast_cfg());
        let err = engine
            .sync_once()
            .await
            .expect_err("identical endpoint refused");
        assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::SameCluster);
        let engine =
            MirrorEngine::new(ro_source(&proxy_a.url), target_client(&tgt_url), fast_cfg());
        let err = engine
            .start()
            .await
            .err()
            .expect("identical endpoint refused");
        assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::SameCluster);
    }

    // (b) aliased endpoint: a second proxy to the SAME cluster (same
    // kube-system UID) at a different address.
    let engine = MirrorEngine::new(
        ro_source(&proxy_a.url),
        target_client(&proxy_b.url),
        fast_cfg(),
    );
    let err = engine
        .sync_once()
        .await
        .expect_err("aliased cluster refused");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::SameCluster);
    assert!(err.message().contains("kube-system"), "{err}");
    let engine = MirrorEngine::new(
        ro_source(&proxy_a.url),
        target_client(&proxy_b.url),
        fast_cfg(),
    );
    let err = engine.start().await.err().expect("aliased cluster refused");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::SameCluster);

    // ZERO non-GET requests reached the cluster through either endpoint.
    assert_eq!(
        proxy_a.non_get_violations(),
        0,
        "{:?}",
        proxy_a.violations()
    );
    assert_eq!(
        proxy_b.non_get_violations(),
        0,
        "{:?}",
        proxy_b.violations()
    );
    assert!(
        cluster
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("default"),
                "precious"
            )
            .await
            .is_some()
    );
    proxy_a.shutdown().await;
    proxy_b.shutdown().await;
}

/// Asserts that BOTH `sync_once` and `start` refuse with
/// `ClusterIdentityUnknown` and that neither cluster saw a single write.
async fn assert_identity_unknown_refused(
    src_proxy: &SourceTripwireProxy,
    tgt_proxy: &SourceTripwireProxy,
    label: &str,
) {
    let engine = MirrorEngine::new(
        ro_source(&src_proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    );
    let err = engine
        .sync_once()
        .await
        .expect_err("--once must refuse unprovable identity");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::ClusterIdentityUnknown,
        "{label}: {err}"
    );
    let engine = MirrorEngine::new(
        ro_source(&src_proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    );
    let err = engine
        .start()
        .await
        .err()
        .expect("continuous start must refuse unprovable identity");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::ClusterIdentityUnknown,
        "{label}: {err}"
    );
    assert_eq!(
        src_proxy.non_get_violations(),
        0,
        "{label}: {:?}",
        src_proxy.violations()
    );
    assert!(
        tgt_proxy.non_get_requests().is_empty(),
        "{label}: target saw writes: {:?}",
        tgt_proxy.non_get_requests()
    );
}

/// R2 P1-1: the guard fails CLOSED when read-only probes cannot prove the
/// clusters are distinct — (a) every anchor Namespace is `404` on both
/// sides, (b) every anchor carries an empty uid — with ZERO writes.
#[tokio::test]
async fn r2_p1_1_same_cluster_guard_fails_closed_without_distinct_identity() {
    // (a) No anchor Namespace on either side (aliases of one bare cluster
    // would look exactly like this).
    let src_bare = TestCluster::start_bare().await;
    let tgt_bare = TestCluster::start_bare().await;
    let _ = create_ns(&src_bare, "apps").await;
    let _ = create_cm(&src_bare, "apps", "precious", json!({})).await;
    let src_proxy = SourceTripwireProxy::start(&src_bare.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&tgt_bare.url).await;
    Box::pin(assert_identity_unknown_refused(
        &src_proxy,
        &tgt_proxy,
        "all anchors 404",
    ))
    .await;
    assert!(
        tgt_bare
            .get_json(GroupVersionResource::core_v1("namespaces"), None, "apps")
            .await
            .is_none(),
        "nothing may be mirrored"
    );
    src_proxy.shutdown().await;
    tgt_proxy.shutdown().await;

    // (b) Anchors exist on both sides but every uid reads back empty.
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    for cluster in [&source, &target] {
        let _ = create_ns(cluster, "default").await;
        let _ = create_ns(cluster, "kube-public").await;
    }
    let src_proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    for proxy in [&src_proxy, &tgt_proxy] {
        for ns in ["kube-system", "default", "kube-public"] {
            proxy.blank_uid(&format!("/api/v1/namespaces/{ns}"));
        }
    }
    Box::pin(assert_identity_unknown_refused(
        &src_proxy,
        &tgt_proxy,
        "all anchor uids empty",
    ))
    .await;

    // Control: once real uids are visible (distinct clusters) startup works.
    let src = ro_source(&source.url);
    let tgt = target_client(&target.url);
    let _ = MirrorEngine::new(src, tgt, fast_cfg())
        .sync_once()
        .await
        .expect("distinct anchor uids prove distinct clusters");
    src_proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// P1-2 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_2_discovery_failure_fails_verify_and_once_and_withholds_readiness() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let widgets = CrdSpecDef {
        group: "example.io",
        plural: "widgets",
        singular: "widget",
        kind: "Widget",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&widgets))
        .await;
    let widget_gvr = GroupVersionResource::new("example.io", "v1", "widgets");
    wait_until(Duration::from_secs(10), || async {
        source
            .admin
            .get_path(&RequestContext::default(), "/apis/example.io/v1")
            .await
            .is_ok()
    })
    .await;
    let _ = source
        .create_json(
            widget_gvr.clone(),
            Some("default"),
            &json!({"apiVersion": "example.io/v1", "kind": "Widget",
                "metadata": {"name": "w1", "namespace": "default"},
                "spec": {"target": "a", "replicas": 1, "enabled": true}}),
        )
        .await;

    // Transient 503 on the group's discovery document.
    proxy.add_fault("/apis/example.io/v1", false, usize::MAX, 503);
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);

    let report = verify_now(&src, &tgt).await;
    assert!(!report.is_equal());
    assert!(
        report.diffs.iter().any(|d| d.gvr == "example.io/v1"
            && matches!(d.detail, ObjectDiffKind::SourceDiscoveryFailed { .. })),
        "verify must flag the failed group:\n{report}"
    );

    let once = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg());
    let err = once
        .sync_once()
        .await
        .expect_err("--once must be incomplete");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::Incomplete);
    assert!(err.message().contains("example.io/v1"), "{err}");

    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("continuous bootstrap tolerates a failed group");
    let status_addr = handle.status_addr().expect("status addr");
    let (code, _) = http_get_text(&format!("http://{status_addr}/readyz")).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!handle.is_ready());
    assert!(handle.metrics().pending_gvrs.get() >= 1);
    assert!(
        target
            .get_json(widget_gvr.clone(), Some("default"), "w1")
            .await
            .is_none(),
        "CRs of an undiscoverable group cannot be mirrored yet"
    );

    // Recovery: retry loop discovers + syncs the group, then readiness flips.
    proxy.clear_faults();
    wait_until(Duration::from_secs(15), || async {
        let (code, _) = http_get_text(&format!("http://{status_addr}/readyz")).await;
        code == StatusCode::OK
            && target
                .get_json(widget_gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;
    assert!(proxy.fault_hits() >= 3);
    assert_verify_equal(&src, &tgt, "after discovery recovery").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// P1-3 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_3_failed_initial_cr_list_is_retried_without_crd_edit() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");

    // The FIRST initial list of the new CR collection fails.
    proxy.add_fault("/apis/velero.io/v1/backups", false, 1, 503);
    let backups = CrdSpecDef {
        group: "velero.io",
        plural: "backups",
        singular: "backup",
        kind: "Backup",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&backups))
        .await;
    wait_until(Duration::from_secs(10), || async {
        proxy.fault_hits() >= 1
    })
    .await;

    // No further CRD modification: only a CR creation.
    let backup_gvr = GroupVersionResource::new("velero.io", "v1", "backups");
    let _ = source
        .create_json(
            backup_gvr.clone(),
            Some("default"),
            &json!({"apiVersion": "velero.io/v1", "kind": "Backup",
                "metadata": {"name": "after-retry", "namespace": "default"},
                "spec": {"target": "s3://b", "replicas": 1, "enabled": true}}),
        )
        .await;
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(backup_gvr.clone(), Some("default"), "after-retry")
            .await
            .is_some()
    })
    .await;
    wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;
    let backup_watchers = handle
        .watched_resources()
        .into_iter()
        .filter(|r| r.gvr.group == "velero.io" && r.gvr.resource == "backups")
        .count();
    assert_eq!(backup_watchers, 1);
    assert_verify_equal(&src, &tgt, "after CR watcher retry").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// P1-4 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_4_single_writer_crd_watchers_version_policy_status_toggle_and_410_deletion() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;

    // preferred (v1) != storage (v1beta1).
    let gadgets = CrdSpecDef {
        group: "example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("v1", false), ("v1beta1", true)],
        has_status: false,
    };
    let toggles = CrdSpecDef {
        group: "example.io",
        plural: "toggles",
        singular: "toggle",
        kind: "Toggle",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    };
    let doomed = CrdSpecDef {
        group: "doomed.io",
        plural: "doomeds",
        singular: "doomed",
        kind: "Doomed",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    };
    for def in [&gadgets, &toggles, &doomed] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(def))
            .await;
    }
    wait_until(Duration::from_secs(10), || async {
        source
            .admin
            .get_path(&RequestContext::default(), "/apis/doomed.io/v1")
            .await
            .is_ok()
            && source
                .admin
                .get_path(&RequestContext::default(), "/apis/example.io/v1beta1")
                .await
                .is_ok()
    })
    .await;
    for (gvr, kind) in [
        (
            GroupVersionResource::new("example.io", "v1beta1", "gadgets"),
            "Gadget",
        ),
        (
            GroupVersionResource::new("example.io", "v1", "toggles"),
            "Toggle",
        ),
        (
            GroupVersionResource::new("doomed.io", "v1", "doomeds"),
            "Doomed",
        ),
    ] {
        let _ = source
            .create_json(
                gvr.clone(),
                Some("default"),
                &json!({"apiVersion": gvr.api_version(), "kind": kind,
                    "metadata": {"name": "one", "namespace": "default"},
                    "spec": {"target": "x", "replicas": 1, "enabled": true},
                    "status": {"ready": false, "observedState": "boot"}}),
            )
            .await;
    }

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");

    let watchers_for = |plural: &'static str| {
        handle
            .watched_resources()
            .into_iter()
            .filter(move |r| r.gvr.resource == plural)
            .collect::<Vec<_>>()
    };
    let gadget_watchers = watchers_for("gadgets");
    assert_eq!(gadget_watchers.len(), 1, "{gadget_watchers:?}");
    assert_eq!(
        gadget_watchers.first().map(|r| r.gvr.version.as_str()),
        Some("v1beta1"),
        "CR watcher must use the CRD storage version, not discovery's preferred version"
    );
    let toggle_watchers = watchers_for("toggles");
    assert_eq!(toggle_watchers.len(), 1);
    assert!(toggle_watchers.iter().all(|r| !r.has_status));
    assert_verify_equal(&src, &tgt, "initial").await;

    // Toggle the /status subresource on: the watcher is replaced (joined
    // first) by exactly one watcher with has_status.
    let mut toggle_crd = source
        .get_json(crd_gvr_t(), None, "toggles.example.io")
        .await
        .expect("toggle crd");
    if let Some(v) = toggle_crd
        .pointer_mut("/spec/versions/0")
        .and_then(Value::as_object_mut)
    {
        v.insert("subresources".to_owned(), json!({"status": {}}));
    }
    let _ = source
        .update_json(crd_gvr_t(), None, "toggles.example.io", &toggle_crd)
        .await;
    wait_until(Duration::from_secs(15), || async {
        let w = watchers_for("toggles");
        w.len() == 1 && w.iter().all(|r| r.has_status)
    })
    .await;
    let toggle_gvr = GroupVersionResource::new("example.io", "v1", "toggles");
    let mut toggle_cr = source
        .get_json(toggle_gvr.clone(), Some("default"), "one")
        .await
        .expect("toggle cr");
    set_field(
        &mut toggle_cr,
        "status",
        json!({"ready": true, "observedState": "via-status"}),
    );
    let _ = source
        .update_status_json(toggle_gvr.clone(), Some("default"), "one", &toggle_cr)
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(toggle_gvr.clone(), Some("default"), "one")
            .await
            .is_some_and(|o| o.pointer("/status/observedState") == Some(&json!("via-status")))
    })
    .await;

    // CRD deletion missed by the live CRD watch (cut stream + 410 Gone):
    // only the relist observes it.
    proxy.set_blackout("/apis/apiextensions.k8s.io/v1/customresourcedefinitions");
    source.delete(crd_gvr_t(), None, "doomeds.doomed.io").await;
    wait_until(Duration::from_secs(15), || async {
        source
            .get_json(crd_gvr_t(), None, "doomeds.doomed.io")
            .await
            .is_none()
    })
    .await;
    wait_until(Duration::from_secs(15), || async {
        watchers_for("doomeds").is_empty()
            && target
                .get_json(crd_gvr_t(), None, "doomeds.doomed.io")
                .await
                .is_none()
    })
    .await;
    assert!(proxy.injected_410_count() + proxy.blackout_hits() >= 1);
    proxy.clear_blackout();

    assert_eq!(watchers_for("gadgets").len(), 1);
    assert_verify_equal(&src, &tgt, "after toggle + 410 CRD deletion").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// P1-5 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_5_owner_reference_uids_translated_and_dangling_detected() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let cm_gvr = GroupVersionResource::core_v1("configmaps");

    let owner_ref = |name: &str, uid: &str| {
        json!({"ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap",
            "name": name, "uid": uid, "controller": true}]})
    };
    // Owner-first (lists before dependent) and dependent-first ordering.
    let owner_a = create_cm(&source, "default", "a-owner", json!({})).await;
    let _ = create_cm(
        &source,
        "default",
        "b-dependent",
        owner_ref("a-owner", &uid_of(&owner_a)),
    )
    .await;
    let owner_z = create_cm(&source, "default", "z-owner", json!({})).await;
    let _ = create_cm(
        &source,
        "default",
        "c-dependent",
        owner_ref("z-owner", &uid_of(&owner_z)),
    )
    .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");

    // Live: dependent Secret owned by a live ConfigMap (cross-watcher race).
    let live_owner = create_cm(&source, "default", "live-owner", json!({})).await;
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("secrets"),
            Some("default"),
            &json!({"apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "live-dep", "namespace": "default",
                    "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap",
                        "name": "live-owner", "uid": uid_of(&live_owner)}]},
                "type": "Opaque", "data": {"k": "dg=="}}),
        )
        .await;

    let check = |dep_gvr: GroupVersionResource, dep: &'static str, owner: &'static str| {
        let target = &target;
        let cm_gvr = cm_gvr.clone();
        async move {
            let Some(dep_obj) = target.get_json(dep_gvr, Some("default"), dep).await else {
                return false;
            };
            let Some(owner_obj) = target.get_json(cm_gvr, Some("default"), owner).await else {
                return false;
            };
            dep_obj.pointer("/metadata/ownerReferences/0/uid") == owner_obj.pointer("/metadata/uid")
        }
    };
    wait_until(Duration::from_secs(15), || async {
        check(cm_gvr.clone(), "b-dependent", "a-owner").await
            && check(cm_gvr.clone(), "c-dependent", "z-owner").await
            && check(
                GroupVersionResource::core_v1("secrets"),
                "live-dep",
                "live-owner",
            )
            .await
    })
    .await;
    let tgt_dep = target
        .get_json(cm_gvr.clone(), Some("default"), "c-dependent")
        .await
        .expect("dependent");
    assert_ne!(
        tgt_dep.pointer("/metadata/ownerReferences/0/uid"),
        Some(&json!(uid_of(&owner_z))),
        "target must never carry the SOURCE owner uid"
    );
    assert_verify_equal(&src, &tgt, "owner translation").await;
    handle.shutdown().await;

    // Tamper: a dangling owner uid on target is caught by verify.
    let mut dangling = target
        .get_json(cm_gvr.clone(), Some("default"), "b-dependent")
        .await
        .expect("dep");
    if let Some(r) = dangling
        .pointer_mut("/metadata/ownerReferences/0")
        .and_then(Value::as_object_mut)
    {
        r.insert("uid".to_owned(), json!(uid_of(&owner_a)));
    }
    let _ = target
        .update_json(cm_gvr.clone(), Some("default"), "b-dependent", &dangling)
        .await;
    let report = verify_now(&src, &tgt).await;
    assert!(
        report.diffs.iter().any(|d| d.name == "b-dependent"
            && matches!(d.detail, ObjectDiffKind::DanglingOwnerReference { .. })),
        "verify must flag the dangling owner uid:\n{report}"
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// P1-6 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_6_rolebinding_recreated_with_new_roleref_across_410_gap() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let role_gvr = GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "roles");
    let rb_gvr = GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "rolebindings");
    for role in ["role-one", "role-two"] {
        let _ = source
            .create_json(
                role_gvr.clone(),
                Some("default"),
                &json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
                    "metadata": {"name": role, "namespace": "default"},
                    "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]}),
            )
            .await;
    }
    let binding = |role: &str| {
        json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
            "metadata": {"name": "rb", "namespace": "default"},
            "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "default"}],
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": role}})
    };
    let _ = source
        .create_json(rb_gvr.clone(), Some("default"), &binding("role-one"))
        .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    let old_target = target
        .get_json(rb_gvr.clone(), Some("default"), "rb")
        .await
        .expect("rb mirrored");

    // Delete + recreate with a different (immutable) roleRef while the
    // rolebindings watch is cut and answered with 410 Gone.
    proxy.set_blackout("/apis/rbac.authorization.k8s.io/v1/rolebindings");
    source.delete(rb_gvr.clone(), Some("default"), "rb").await;
    let recreated = source
        .create_json(rb_gvr.clone(), Some("default"), &binding("role-two"))
        .await;
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(rb_gvr.clone(), Some("default"), "rb")
            .await
            .is_some_and(|o| {
                o.pointer("/roleRef/name") == Some(&json!("role-two"))
                    && o.pointer(&format!(
                        "/metadata/annotations/{}",
                        rk_shadow_mirror::SOURCE_UID_ANNOTATION.replace('/', "~1")
                    )) == Some(&json!(uid_of(&recreated)))
            })
    })
    .await;
    proxy.clear_blackout();
    let new_target = target
        .get_json(rb_gvr.clone(), Some("default"), "rb")
        .await
        .expect("rb");
    assert_ne!(
        uid_of(&new_target),
        uid_of(&old_target),
        "new target incarnation"
    );
    assert_verify_equal(&src, &tgt, "after RoleBinding replacement").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// P1-7 + P1-8 ---------------------------------------------------------------

#[tokio::test]
async fn p1_7_p1_8_status_clearing_and_finalizer_held_termination() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let probes = CrdSpecDef {
        group: "example.io",
        plural: "probes",
        singular: "probe",
        kind: "Probe",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&probes))
        .await;
    let probe_gvr = GroupVersionResource::new("example.io", "v1", "probes");
    wait_until(Duration::from_secs(10), || async {
        source
            .admin
            .get_path(&RequestContext::default(), "/apis/example.io/v1")
            .await
            .is_ok()
    })
    .await;
    let mut cr = source
        .create_json(
            probe_gvr.clone(),
            Some("default"),
            &json!({"apiVersion": "example.io/v1", "kind": "Probe",
                "metadata": {"name": "statusful", "namespace": "default"},
                "spec": {"target": "x", "replicas": 1, "enabled": true}}),
        )
        .await;
    set_field(
        &mut cr,
        "status",
        json!({"ready": true, "observedState": "populated"}),
    );
    let _ = source
        .update_status_json(probe_gvr.clone(), Some("default"), "statusful", &cr)
        .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(probe_gvr.clone(), Some("default"), "statusful")
            .await
            .is_some_and(|o| o.pointer("/status/observedState") == Some(&json!("populated")))
    })
    .await;

    // P1-7: populated -> absent status on source clears target status.
    let mut cleared = source
        .get_json(probe_gvr.clone(), Some("default"), "statusful")
        .await
        .expect("cr");
    if let Some(m) = cleared.as_object_mut() {
        m.remove("status");
    }
    let _ = source
        .update_status_json(probe_gvr.clone(), Some("default"), "statusful", &cleared)
        .await;
    assert!(
        source
            .get_json(probe_gvr.clone(), Some("default"), "statusful")
            .await
            .is_some_and(|o| o.get("status").is_none_or(Value::is_null)),
        "source status must be absent"
    );
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(probe_gvr.clone(), Some("default"), "statusful")
            .await
            .is_some_and(|o| {
                o.get("status").is_none_or(|s| {
                    s.is_null() || s.as_object().is_some_and(serde_json::Map::is_empty)
                })
            })
    })
    .await;
    assert_verify_equal(&src, &tgt, "after status clear").await;

    // P1-8: finalizer-held termination on source is mirrored as termination.
    let _ = source
        .create_json(
            probe_gvr.clone(),
            Some("default"),
            &json!({"apiVersion": "example.io/v1", "kind": "Probe",
                "metadata": {"name": "held", "namespace": "default",
                    "finalizers": ["example.io/hold"]},
                "spec": {"target": "y", "replicas": 1, "enabled": true}}),
        )
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(probe_gvr.clone(), Some("default"), "held")
            .await
            .is_some()
    })
    .await;
    source
        .delete(probe_gvr.clone(), Some("default"), "held")
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(probe_gvr.clone(), Some("default"), "held")
            .await
            .is_some_and(|o| {
                o.pointer("/metadata/deletionTimestamp")
                    .is_some_and(|v| !v.is_null())
                    && o.pointer("/metadata/finalizers") == Some(&json!(["example.io/hold"]))
            })
    })
    .await;
    assert_verify_equal(&src, &tgt, "both terminating").await;

    // Source finalizer removal completes the deletion on both sides.
    let mut held = source
        .get_json(probe_gvr.clone(), Some("default"), "held")
        .await
        .expect("held still terminating");
    set_nested(&mut held, "metadata", "finalizers", json!([]));
    let _ = source
        .update_json(probe_gvr.clone(), Some("default"), "held", &held)
        .await;
    wait_until(Duration::from_secs(10), || async {
        source
            .get_json(probe_gvr.clone(), Some("default"), "held")
            .await
            .is_none()
            && target
                .get_json(probe_gvr.clone(), Some("default"), "held")
                .await
                .is_none()
    })
    .await;
    assert_verify_equal(&src, &tgt, "after termination completes").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// P1-9 ----------------------------------------------------------------------

#[tokio::test]
async fn p1_9_namespace_prune_rechecks_source_during_concurrent_creation() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_cm(&source, "default", "seed", json!({})).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    let metrics = handle.metrics();
    let prunes_before = metrics.orphan_prunes_total.get();

    // The next namespace relist gets a STALE source snapshot, delivered late.
    proxy.delay_next_list("/api/v1/namespaces", Duration::from_secs(2));
    proxy.arm_410_watch("/api/v1/namespaces?");
    wait_until(Duration::from_secs(10), || async {
        proxy.delay_started() >= 1
    })
    .await;

    // Meanwhile a namespace + object appear on source and are mirrored while
    // the namespace watcher is still stuck on its stale relist. (The test
    // apiserver does not enforce NamespaceLifecycle, so the configmap
    // watcher's namespace guard would not fire; materialize the legitimate
    // mirror of `race-ns` -- source-uid annotated -- exactly as
    // `ensure_namespace_mirrored` would.)
    let src_ns = create_ns(&source, "race-ns").await;
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let _ = target
        .create_json(
            ns_gvr.clone(),
            None,
            &json!({"apiVersion": "v1", "kind": "Namespace",
                "metadata": {"name": "race-ns", "annotations": {
                    rk_shadow_mirror::SOURCE_UID_ANNOTATION: uid_of(&src_ns)}}}),
        )
        .await;
    let _ = create_cm(&source, "race-ns", "inside", json!({})).await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("race-ns"),
                "inside",
            )
            .await
            .is_some()
    })
    .await;
    let race_uid = uid_of(
        &target
            .get_json(ns_gvr.clone(), None, "race-ns")
            .await
            .expect("ns"),
    );

    wait_until(Duration::from_secs(10), || async {
        proxy.delay_done() >= 1
    })
    .await;
    // Give the relist's prune phase time to run; the namespace must survive
    // untouched (same uid, never terminating).
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        let ns = target
            .get_json(ns_gvr.clone(), None, "race-ns")
            .await
            .expect("ns kept");
        assert_eq!(uid_of(&ns), race_uid, "namespace was deleted and recreated");
        assert!(
            ns.pointer("/metadata/deletionTimestamp")
                .is_none_or(Value::is_null)
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(metrics.orphan_prunes_total.get(), prunes_before);
    assert_verify_equal(&src, &tgt, "after namespace race").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

#[tokio::test]
async fn p1_9_uid_pinned_delete_never_touches_same_name_replacement() {
    let target = TestCluster::start().await;
    let target_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let fin = json!({"finalizers": ["shadow.rk.io/keep"]});
    let tgt = target_client(&target_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();

    // (a) DELETE pinned to a stale uid never touches the live object.
    let live = create_cm(&target, "default", "victim", fin.clone()).await;
    let deleted = tgt
        .delete_confirmed(
            &cm_resource(),
            Some("default"),
            "victim",
            rk_shadow_mirror::DeletePin::TargetUid("00000000-0000-0000-0000-000000000000"),
            &metrics,
        )
        .await
        .expect("pinned delete");
    assert!(!deleted);
    let still = target
        .get_json(cm_gvr.clone(), Some("default"), "victim")
        .await
        .expect("live");
    assert_eq!(uid_of(&still), uid_of(&live));
    assert!(
        still
            .pointer("/metadata/deletionTimestamp")
            .is_none_or(Value::is_null)
    );

    // (b) Same-name replacement appears between the pinned DELETE and the
    // finalizer strip: the strip must abort and leave the replacement alone.
    let admin = target.admin.clone();
    let hook: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let ctx = RequestContext::default();
            let obj_ref = ObjectRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                "default",
                "victim",
            );
            let raw = admin
                .get(&ctx, &obj_ref, &GetOptions::default())
                .await
                .expect("get victim");
            let mut obj: Value = serde_json::from_slice(raw.body.as_slice()).expect("decode");
            set_nested(&mut obj, "metadata", "finalizers", json!([]));
            let _ = admin
                .update(
                    &ctx,
                    &obj_ref,
                    EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&obj).expect("enc")),
                    &UpdateOptions::default(),
                )
                .await
                .expect("strip old");
            let replacement = json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "victim", "namespace": "default",
                    "finalizers": ["shadow.rk.io/keep"]},
                "data": {"k": "replacement"}});
            let _ = admin
                .create(
                    &ctx,
                    &CollectionRef::new(
                        GroupVersionResource::core_v1("configmaps"),
                        NamespaceScope::Namespaced("default".to_owned()),
                    ),
                    EncodedBody::new(
                        ContentFormat::Json,
                        serde_json::to_vec(&replacement).expect("enc"),
                    ),
                    &CreateOptions::default(),
                )
                .await
                .expect("create replacement");
        })
    });
    target_proxy.on_next_delete("/api/v1/namespaces/default/configmaps/victim", hook);
    let deleted = tgt
        .delete_confirmed(
            &cm_resource(),
            Some("default"),
            "victim",
            rk_shadow_mirror::DeletePin::TargetUid(&uid_of(&live)),
            &metrics,
        )
        .await
        .expect("pinned delete with replacement");
    assert_eq!(target_proxy.delete_hook_fired(), 1);
    assert!(
        !deleted,
        "pinned incarnation was replaced: delete must report not-deleted"
    );
    let replacement = target
        .get_json(cm_gvr.clone(), Some("default"), "victim")
        .await
        .expect("replacement must survive");
    assert_ne!(uid_of(&replacement), uid_of(&live));
    assert_eq!(replacement.pointer("/data/k"), Some(&json!("replacement")));
    assert_eq!(
        replacement.pointer("/metadata/finalizers"),
        Some(&json!(["shadow.rk.io/keep"]))
    );
    assert!(
        replacement
            .pointer("/metadata/deletionTimestamp")
            .is_none_or(Value::is_null)
    );
    target_proxy.shutdown().await;
}

// P1-10 ---------------------------------------------------------------------

#[tokio::test]
async fn p1_10_multi_page_continue_and_oversized_page_halving() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    for idx in 0..9 {
        let _ = create_cm(&source, "default", &format!("cm-{idx}"), json!({})).await;
    }
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);

    // (a) Multi-page `continue` pagination with --list-page-size 2.
    let cfg = MirrorConfig {
        list_page_limit: 2,
        ..fast_cfg()
    };
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect("paged sync");
    let cm_pages = proxy
        .requests()
        .iter()
        .filter(|r| r.starts_with("GET /api/v1/configmaps?") && r.contains("continue="))
        .count();
    assert!(
        cm_pages >= 4,
        "expected >= 4 continue pages, saw {cm_pages}"
    );
    assert_verify_equal(&src, &tgt, "after paged sync").await;

    // (b) Oversized first page: 8 -> 4 -> 2.
    let _ = target
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("default"),
            &json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "orphan-1", "namespace": "default"}}),
        )
        .await;
    proxy.set_oversize("/api/v1/configmaps", 2, false);
    let cfg = MirrorConfig {
        list_page_limit: 8,
        ..fast_cfg()
    };
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect("halving sync");
    assert!(proxy.oversize_hits() >= 2);
    let limits: Vec<String> = proxy
        .requests()
        .into_iter()
        .filter(|r| r.starts_with("GET /api/v1/configmaps?"))
        .collect();
    assert!(limits.iter().any(|r| r.contains("limit=8")));
    assert!(limits.iter().any(|r| r.contains("limit=4")));
    assert!(
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("default"),
                "orphan-1"
            )
            .await
            .is_none()
    );
    proxy.clear_oversize();

    // (c) A LATER page is too large: restart from page 1 at half size; the
    // keys from the abandoned snapshot are discarded and the orphan is still
    // pruned only after the complete snapshot.
    let _ = target
        .create_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("default"),
            &json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "orphan-2", "namespace": "default"}}),
        )
        .await;
    let hits_before = proxy.oversize_hits();
    proxy.set_oversize("/api/v1/configmaps", 2, true);
    let cfg = MirrorConfig {
        list_page_limit: 4,
        ..fast_cfg()
    };
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect("restart sync");
    assert!(proxy.oversize_hits() > hits_before);
    proxy.clear_oversize();
    assert!(
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("default"),
                "orphan-2"
            )
            .await
            .is_none()
    );
    for idx in 0..9 {
        assert!(
            target
                .get_json(
                    GroupVersionResource::core_v1("configmaps"),
                    Some("default"),
                    &format!("cm-{idx}")
                )
                .await
                .is_some()
        );
    }
    assert_verify_equal(&src, &tgt, "after halving restarts").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// P2-4 ----------------------------------------------------------------------

#[tokio::test]
async fn p2_4_periodic_reconcile_heals_drift_on_quiet_long_lived_watches() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_cm(&source, "default", "quiet", json!({})).await;
    let quiet_crd = CrdSpecDef {
        group: "quiet.io",
        plural: "silents",
        singular: "silent",
        kind: "Silent",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&quiet_crd))
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let cfg = MirrorConfig {
        // Long-lived watches that never time out during the test.
        watch_timeout_seconds: Some(300),
        reconcile_interval: Some(Duration::from_millis(700)),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    let cm_gvr = GroupVersionResource::core_v1("configmaps");

    // Drift on target only (no source events on any watch).
    let mut drifted = target
        .get_json(cm_gvr.clone(), Some("default"), "quiet")
        .await
        .expect("mirrored");
    set_nested(&mut drifted, "data", "k", json!("tampered"));
    let _ = target
        .update_json(cm_gvr.clone(), Some("default"), "quiet", &drifted)
        .await;
    let mut crd_drift = target
        .get_json(crd_gvr_t(), None, "silents.quiet.io")
        .await
        .expect("crd mirrored");
    set_nested(
        &mut crd_drift,
        "metadata",
        "labels",
        json!({"suite": "tampered"}),
    );
    let _ = target
        .update_json(crd_gvr_t(), None, "silents.quiet.io", &crd_drift)
        .await;

    wait_until(Duration::from_secs(10), || async {
        let cm_ok = target
            .get_json(cm_gvr.clone(), Some("default"), "quiet")
            .await
            .is_some_and(|o| o.pointer("/data/k") == Some(&json!("quiet")));
        let crd_ok = target
            .get_json(crd_gvr_t(), None, "silents.quiet.io")
            .await
            .is_some_and(|o| o.pointer("/metadata/labels/suite") == Some(&json!("shadow-mirror")));
        cm_ok && crd_ok
    })
    .await;
    assert_verify_equal(&src, &tgt, "after periodic heal").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R2 regression tests (R2 P1-1 .. P1-8, P2-1)
// ---------------------------------------------------------------------------

async fn wait_served(cluster: &TestCluster, path: &str) {
    wait_until(Duration::from_secs(10), || async {
        cluster
            .admin
            .get_path(&RequestContext::default(), path)
            .await
            .is_ok()
    })
    .await;
}

/// GET that maps EVERY error (incl. an unserved collection) to `None`.
async fn try_get(
    cluster: &TestCluster,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    name: &str,
) -> Option<Value> {
    let target = obj_ref(gvr, namespace, name);
    let raw = cluster
        .admin
        .get(&RequestContext::default(), &target, &GetOptions::default())
        .await
        .ok()?;
    serde_json::from_slice(raw.body.as_slice()).ok()
}

fn is_terminating(obj: &Value) -> bool {
    obj.pointer("/metadata/deletionTimestamp")
        .is_some_and(|v| !v.is_null())
}

fn cr_body(group: &str, kind: &str, name: &str, extra_meta: &Value) -> Value {
    let mut meta = json!({"name": name, "namespace": "default"});
    if let (Some(m), Some(extra)) = (meta.as_object_mut(), extra_meta.as_object()) {
        for (k, v) in extra {
            m.insert(k.clone(), v.clone());
        }
    }
    json!({"apiVersion": format!("{group}/v1"), "kind": kind, "metadata": meta,
        "spec": {"target": "x", "replicas": 1, "enabled": true}})
}

fn simple_crd(
    group: &'static str,
    plural: &'static str,
    singular: &'static str,
    kind: &'static str,
) -> CrdSpecDef {
    CrdSpecDef {
        group,
        plural,
        singular,
        kind,
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: false,
    }
}

// R2 P1-2 -------------------------------------------------------------------

/// A source CRD that is terminating (still present, held by a finalizer on
/// one of its instances) is replayed as termination — target CRD and the
/// instance enter `Terminating` with finalizers retained, the CR watcher
/// keeps running — and is only removed once the source removal completes.
#[tokio::test]
async fn r2_p1_2_terminating_crd_replayed_as_termination_not_force_deleted() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let holds = simple_crd("hold.example.io", "holds", "hold", "Hold");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&holds))
        .await;
    wait_served(&source, "/apis/hold.example.io/v1").await;
    let hold_gvr = GroupVersionResource::new("hold.example.io", "v1", "holds");
    let crd_name = "holds.hold.example.io";
    let _ = source
        .create_json(
            hold_gvr.clone(),
            Some("default"),
            &cr_body(
                "hold.example.io",
                "Hold",
                "pinned",
                &json!({"finalizers": ["example.io/hold"]}),
            ),
        )
        .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    let hold_watchers = || {
        handle
            .watched_resources()
            .into_iter()
            .filter(|r| r.gvr.resource == "holds")
            .count()
    };
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, hold_gvr.clone(), Some("default"), "pinned")
            .await
            .is_some()
    })
    .await;
    assert_eq!(hold_watchers(), 1);

    // Source CRD deletion: Terminating while the instance finalizer holds it.
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| is_terminating(&c))
            && try_get(&source, hold_gvr.clone(), Some("default"), "pinned")
                .await
                .is_some_and(|o| is_terminating(&o))
    })
    .await;

    // The termination is replayed on target, finalizers retained ...
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| is_terminating(&c))
            && try_get(&target, hold_gvr.clone(), Some("default"), "pinned")
                .await
                .is_some_and(|o| {
                    is_terminating(&o)
                        && o.pointer("/metadata/finalizers") == Some(&json!(["example.io/hold"]))
                })
    })
    .await;
    // ... and NOTHING is force-deleted while the source finalizer holds it.
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        assert!(
            target.get_json(crd_gvr_t(), None, crd_name).await.is_some(),
            "terminating target CRD was force-deleted"
        );
        let inst = try_get(&target, hold_gvr.clone(), Some("default"), "pinned")
            .await
            .expect("finalizer-held target instance was force-deleted");
        assert_eq!(
            inst.pointer("/metadata/finalizers"),
            Some(&json!(["example.io/hold"]))
        );
        assert_eq!(hold_watchers(), 1, "CR watcher must keep running");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(source.get_json(crd_gvr_t(), None, crd_name).await.is_some());

    // Releasing the source finalizer completes the removal on both sides.
    let mut pinned = try_get(&source, hold_gvr.clone(), Some("default"), "pinned")
        .await
        .expect("source instance");
    set_nested(&mut pinned, "metadata", "finalizers", json!([]));
    let _ = source
        .update_json(hold_gvr.clone(), Some("default"), "pinned", &pinned)
        .await;
    wait_until(Duration::from_secs(15), || async {
        source.get_json(crd_gvr_t(), None, crd_name).await.is_none()
            && target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
            && hold_watchers() == 0
    })
    .await;
    assert_verify_equal(&src, &tgt, "after terminating CRD completes").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R2 P1-3 -------------------------------------------------------------------

/// `--max-concurrency 1`: the control loop's CRD relist holds the single
/// permit while a CR watcher queues for it, and that watcher's CRD is gone
/// from the relist snapshot. The relist must stop + join the watcher
/// without deadlocking (permit released before the join; the watcher's
/// permit wait is cancellation-aware).
#[tokio::test]
async fn r2_p1_3_max_concurrency_1_crd_relist_stops_permit_blocked_watcher() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let blockers = simple_crd("block.example.io", "blockers", "blocker", "Blocker");
    let keepers = simple_crd("keep.example.io", "keepers", "keeper", "Keeper");
    for def in [&blockers, &keepers] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(def))
            .await;
    }
    wait_served(&source, "/apis/block.example.io/v1").await;
    wait_served(&source, "/apis/keep.example.io/v1").await;
    let blocker_gvr = GroupVersionResource::new("block.example.io", "v1", "blockers");
    let keeper_gvr = GroupVersionResource::new("keep.example.io", "v1", "keepers");

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let cfg = MirrorConfig {
        max_concurrency: 1,
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    let watchers_for = |plural: &'static str| {
        handle
            .watched_resources()
            .into_iter()
            .filter(|r| r.gvr.resource == plural)
            .count()
    };
    assert_eq!(watchers_for("blockers"), 1);
    assert_eq!(watchers_for("keepers"), 1);

    // Force a CRD relist whose source LIST is held (permit held) for 3s
    // BEFORE it is forwarded, so its snapshot is taken after the deletion.
    let crd_list = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    proxy.pre_delay_next(Method::GET, crd_list, false, Duration::from_secs(3));
    proxy.arm_410_watch("/apis/apiextensions.k8s.io/v1/customresourcedefinitions?");
    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_started() >= 1
    })
    .await;

    // The blockers watcher now queues for the single (held) permit ...
    let _ = source
        .create_json(
            blocker_gvr.clone(),
            Some("default"),
            &cr_body("block.example.io", "Blocker", "queued", &json!({})),
        )
        .await;
    // ... and its CRD disappears before the held relist snapshot is taken.
    source
        .delete(crd_gvr_t(), None, "blockers.block.example.io")
        .await;
    wait_until(Duration::from_secs(5), || async {
        source
            .get_json(crd_gvr_t(), None, "blockers.block.example.io")
            .await
            .is_none()
    })
    .await;
    assert_eq!(
        proxy.pre_delay_done(),
        0,
        "source CRD deletion must complete inside the held relist window"
    );

    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_done() >= 1
    })
    .await;
    let released = Instant::now();
    wait_until(Duration::from_secs(10), || async {
        watchers_for("blockers") == 0
            && target
                .get_json(crd_gvr_t(), None, "blockers.block.example.io")
                .await
                .is_none()
    })
    .await;
    assert!(
        released.elapsed() < Duration::from_secs(5),
        "watcher stop + CRD teardown took {:?}",
        released.elapsed()
    );

    // The control loop and the remaining watcher are still live.
    let _ = source
        .create_json(
            keeper_gvr.clone(),
            Some("default"),
            &cr_body("keep.example.io", "Keeper", "after", &json!({})),
        )
        .await;
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, keeper_gvr.clone(), Some("default"), "after")
            .await
            .is_some()
    })
    .await;
    assert_eq!(watchers_for("keepers"), 1);
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    tokio::time::timeout(Duration::from_secs(10), handle.shutdown())
        .await
        .expect("shutdown must not hang");
    proxy.shutdown().await;
}

// R2 P1-4 -------------------------------------------------------------------

/// A single `503` on `apiextensions.k8s.io/v1` discovery during the first
/// pass keeps the CRD phase pending: `--once` is `Incomplete`, and the
/// continuous mirror withholds `/readyz` `200` until the CRD watch has
/// started, then mirrors CRDs added later.
#[tokio::test]
async fn r2_p1_4_crd_phase_stays_pending_across_transient_discovery_failure() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let early = simple_crd("early.example.io", "earlies", "early", "Early");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&early))
        .await;
    wait_served(&source, "/apis/early.example.io/v1").await;
    let early_gvr = GroupVersionResource::new("early.example.io", "v1", "earlies");
    let _ = source
        .create_json(
            early_gvr.clone(),
            Some("default"),
            &cr_body("early.example.io", "Early", "e1", &json!({})),
        )
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let crd_gv_path = "/apis/apiextensions.k8s.io/v1";

    // (a) --once.
    proxy.add_fault(crd_gv_path, false, 1, 503);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("--once must not succeed without the CRD phase");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::Incomplete);
    assert!(err.message().contains("CRD phase"), "{err}");
    assert_eq!(proxy.fault_hits(), 1);

    // (b) continuous.
    proxy.add_fault(crd_gv_path, false, 1, 503);
    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        retry_interval: Duration::from_millis(400),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    assert_eq!(proxy.fault_hits(), 2);
    let status_addr = handle.status_addr().expect("status addr");
    let (code, _) = http_get_text(&format!("http://{status_addr}/readyz")).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
    let crd_watch_started = || {
        proxy.requests().iter().any(|r| {
            r.starts_with("GET /apis/apiextensions.k8s.io/v1/customresourcedefinitions?")
                && r.contains("watch=true")
        })
    };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (code, _) = http_get_text(&format!("http://{status_addr}/readyz")).await;
        if code == StatusCode::OK {
            assert!(
                crd_watch_started(),
                "/readyz returned 200 before the CRD watch started"
            );
            break;
        }
        assert!(Instant::now() < deadline, "never became ready");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        target
            .get_json(crd_gvr_t(), None, "earlies.early.example.io")
            .await
            .is_some()
    );

    // A CRD added later is mirrored through the (now live) CRD watch.
    let late = simple_crd("late.example.io", "lates", "late", "Late");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&late))
        .await;
    wait_served(&source, "/apis/late.example.io/v1").await;
    let late_gvr = GroupVersionResource::new("late.example.io", "v1", "lates");
    let _ = source
        .create_json(
            late_gvr.clone(),
            Some("default"),
            &cr_body("late.example.io", "Late", "l1", &json!({})),
        )
        .await;
    wait_until(Duration::from_secs(15), || async {
        try_get(&target, late_gvr.clone(), Some("default"), "l1")
            .await
            .is_some()
            && try_get(&target, early_gvr.clone(), Some("default"), "e1")
                .await
                .is_some()
    })
    .await;
    assert_verify_equal(&src, &tgt, "after CRD phase recovery").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R2 P1-5 + P2-1 ------------------------------------------------------------

async fn create_owned_secret(source: &TestCluster, name: &str, owner: &str, owner_uid: &str) {
    let _ = source
        .create_json(
            GroupVersionResource::core_v1("secrets"),
            Some("default"),
            &json!({"apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": name, "namespace": "default",
                    "ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap",
                        "name": owner, "uid": owner_uid}]},
                "type": "Opaque", "data": {"k": "dg=="}}),
        )
        .await;
}

async fn dependent_points_at_owner(target: &TestCluster, dep: &str, owner: &str) -> bool {
    let Some(dep_obj) = target
        .get_json(
            GroupVersionResource::core_v1("secrets"),
            Some("default"),
            dep,
        )
        .await
    else {
        return false;
    };
    let Some(owner_obj) = target
        .get_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("default"),
            owner,
        )
        .await
    else {
        return false;
    };
    dep_obj.pointer("/metadata/ownerReferences/0/uid") == owner_obj.pointer("/metadata/uid")
}

/// Deterministic interleaving: the dependent translates its owner
/// reference while the owner is absent on target, the owner then publishes
/// its mapping (no dependent registered yet), and only afterwards the
/// dependent finishes its target write and registers. The atomic
/// register-and-recheck must repair it — in `--once` (drained before
/// success) and continuously (through the dependent's single writer).
#[tokio::test]
async fn r2_p1_5_owner_published_before_late_dependent_registration_is_repaired() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let cm_posts = "/api/v1/namespaces/default/configmaps";
    let secret_posts = "/api/v1/namespaces/default/secrets";
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    // (a) --once: owner (configmaps) and dependent (secrets) are synced by
    // concurrent workers; the owner write lands at ~1.5s, the dependent's at
    // ~3s (after the owner published its mapping).
    let owner = create_cm(&source, "default", "once-owner", json!({})).await;
    create_owned_secret(&source, "once-dep", "once-owner", &uid_of(&owner)).await;
    tgt_proxy.pre_delay_next(Method::POST, cm_posts, false, Duration::from_millis(1500));
    tgt_proxy.pre_delay_next(
        Method::POST,
        secret_posts,
        false,
        Duration::from_millis(3000),
    );
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("--once");
    assert_eq!(tgt_proxy.pre_delay_done(), 2);
    assert!(
        dependent_points_at_owner(&target, "once-dep", "once-owner").await,
        "--once must drain the late dependent's repair before returning"
    );
    assert_verify_equal(&src, &tgt, "--once owner interleaving").await;

    // R2 P2-1: a target owner mirroring a DIFFERENT source incarnation is
    // flagged even though the dependent's target uid resolves.
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let mut tgt_owner = target
        .get_json(cm_gvr.clone(), Some("default"), "once-owner")
        .await
        .expect("target owner");
    if let Some(ann) = tgt_owner
        .pointer_mut("/metadata/annotations")
        .and_then(Value::as_object_mut)
    {
        ann.insert(
            rk_shadow_mirror::SOURCE_UID_ANNOTATION.to_owned(),
            json!("00000000-0000-0000-0000-00000000dead"),
        );
    }
    let _ = target
        .update_json(cm_gvr.clone(), Some("default"), "once-owner", &tgt_owner)
        .await;
    let report = verify_now(&src, &tgt).await;
    assert!(
        report.diffs.iter().any(|d| d.name == "once-dep"
            && matches!(d.detail, ObjectDiffKind::OwnerIncarnationMismatch { .. })),
        "verify must flag the wrong owner incarnation:\n{report}"
    );

    // (b) continuous: same interleaving on live watch events. (Bootstrap
    // also replaces the tampered owner incarnation, which re-routes
    // `once-dep`'s repair to the secrets watcher.)
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    assert_verify_equal(&src, &tgt, "after owner incarnation heal").await;
    let repairs_before = handle.metrics().owner_repairs_total.get();
    tgt_proxy.pre_delay_next(Method::POST, cm_posts, false, Duration::from_millis(1500));
    tgt_proxy.pre_delay_next(
        Method::POST,
        secret_posts,
        false,
        Duration::from_millis(3000),
    );
    let live_owner = create_cm(&source, "default", "live-owner", json!({})).await;
    create_owned_secret(&source, "live-dep", "live-owner", &uid_of(&live_owner)).await;
    wait_until(Duration::from_secs(15), || async {
        tgt_proxy.pre_delay_done() >= 4
            && dependent_points_at_owner(&target, "live-dep", "live-owner").await
    })
    .await;
    assert!(
        handle.metrics().owner_repairs_total.get() > repairs_before,
        "the repair must run through the dependent's single writer"
    );
    assert_verify_equal(&src, &tgt, "continuous owner interleaving").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R2 P1-6 + P1-7 ------------------------------------------------------------

fn desired_cm(name: &str, value: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": name, "namespace": "default", "uid": format!("src-{name}"),
            "annotations": {rk_shadow_mirror::SOURCE_UID_ANNOTATION: format!("src-{name}")}},
        "data": {"k": value}})
}

fn invalid_status(name: &str, message: &str, cause_reason: &str) -> Value {
    json!({"apiVersion": "v1", "kind": "Status", "status": "Failure", "reason": "Invalid",
        "code": 422, "message": format!("ConfigMap {name:?} is invalid: {message}"),
        "details": {"name": name, "kind": "ConfigMap",
            "causes": [{"reason": cause_reason, "message": message, "field": "data"}]}})
}

/// R2 P1-6: a `409` conflict retry whose refetch sees a DIFFERENT target
/// uid aborts instead of applying stale desired state to the replacement.
/// R2 P1-7: an ordinary `422` on an unannotated target object never
/// deletes it; only an explicit immutable-field `422` replaces it.
#[tokio::test]
async fn r2_p1_6_p1_7_uid_pinned_conflict_retry_and_validation_422_keeps_target() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();

    // P1-6: replacement appears between the conflicting PUT and the refetch.
    let original = create_cm(&target, "default", "contested", json!({})).await;
    let admin = target.admin.clone();
    let hook: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let ctx = RequestContext::default();
            let obj_ref = ObjectRef::namespaced(
                GroupVersionResource::core_v1("configmaps"),
                "default",
                "contested",
            );
            let _ = admin
                .delete(&ctx, &obj_ref, &DeleteOptions::default())
                .await
                .expect("delete original");
            let replacement = json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "contested", "namespace": "default"},
                "data": {"k": "replacement"}});
            let _ = admin
                .create(
                    &ctx,
                    &CollectionRef::new(
                        GroupVersionResource::core_v1("configmaps"),
                        NamespaceScope::Namespaced("default".to_owned()),
                    ),
                    EncodedBody::new(
                        ContentFormat::Json,
                        serde_json::to_vec(&replacement).expect("enc"),
                    ),
                    &CreateOptions::default(),
                )
                .await
                .expect("create replacement");
        })
    });
    tgt_proxy.add_write_fault(
        Method::PUT,
        "/api/v1/namespaces/default/configmaps/contested",
        1,
        status_json(409, "Conflict", "the object has been modified"),
        Some(hook),
    );
    let err = tgt
        .apply_object(
            &cm_resource(),
            &desired_cm("contested", "desired"),
            true,
            &metrics,
        )
        .await
        .expect_err("stale conflict retry must abort");
    assert!(err.message().contains("replaced"), "{err}");
    assert_eq!(tgt_proxy.write_fault_hits(), 1);
    let now = target
        .get_json(cm_gvr.clone(), Some("default"), "contested")
        .await
        .expect("replacement");
    assert_ne!(uid_of(&now), uid_of(&original));
    assert_eq!(
        now.pointer("/data/k"),
        Some(&json!("replacement")),
        "replacement must not be overwritten with stale desired state"
    );

    // P1-7 (a): ordinary validation 422 -> error, target object untouched.
    let legacy = create_cm(&target, "default", "legacy", json!({})).await;
    let legacy_path = "/api/v1/namespaces/default/configmaps/legacy";
    tgt_proxy.add_write_fault(
        Method::PUT,
        legacy_path,
        usize::MAX,
        invalid_status(
            "legacy",
            "data[bad key]: Invalid value: \"bad key\": a valid config key must consist of alphanumeric characters",
            "FieldValueInvalid",
        ),
        None,
    );
    let err = tgt
        .apply_object(&cm_resource(), &desired_cm("legacy", "new"), true, &metrics)
        .await
        .expect_err("validation 422 must surface");
    assert!(
        err.client_error()
            .is_some_and(rk_client_api::ClientError::is_invalid),
        "{err}"
    );
    let still = target
        .get_json(cm_gvr.clone(), Some("default"), "legacy")
        .await
        .expect("legacy target object must survive a validation 422");
    assert_eq!(uid_of(&still), uid_of(&legacy));
    assert!(!is_terminating(&still));
    assert_eq!(still.pointer("/data/k"), Some(&json!("legacy")));
    assert!(
        !tgt_proxy
            .requests()
            .iter()
            .any(|r| r.starts_with("DELETE ") && r.contains(legacy_path)),
        "no DELETE may be issued for an ordinary validation error"
    );
    tgt_proxy.clear_write_faults();

    // P1-7 (b): explicit immutable-field 422 -> incarnation replaced.
    let frozen = create_cm(&target, "default", "frozen", json!({})).await;
    tgt_proxy.add_write_fault(
        Method::PUT,
        "/api/v1/namespaces/default/configmaps/frozen",
        1,
        invalid_status(
            "frozen",
            "data: Forbidden: field is immutable when `immutable` is set",
            "FieldValueForbidden",
        ),
        None,
    );
    let applied = tgt
        .apply_object(
            &cm_resource(),
            &desired_cm("frozen", "fresh"),
            true,
            &metrics,
        )
        .await
        .expect("immutable-field 422 replaces the incarnation");
    assert_eq!(applied.outcome, rk_shadow_mirror::ApplyOutcome::Replaced);
    let replaced = target
        .get_json(cm_gvr.clone(), Some("default"), "frozen")
        .await
        .expect("replaced");
    assert_ne!(uid_of(&replaced), uid_of(&frozen));
    assert_eq!(replaced.pointer("/data/k"), Some(&json!("fresh")));
    tgt_proxy.shutdown().await;
}

// R2 P1-8 -------------------------------------------------------------------

/// Target CR instance cleanup errors propagate: the target CRD of a
/// confirmed-removed source CRD is NOT force-deleted until every instance
/// is gone (a target `DELETE` failure keeps the teardown pending).
#[tokio::test]
async fn r2_p1_8_crd_teardown_waits_for_confirmed_instance_cleanup() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    for cluster in [&source, &target] {
        let _ = create_ns(cluster, "default").await;
    }
    // Target-only CRD (source removal confirmed by a 404) with an instance.
    let orphans = simple_crd("orphan.example.io", "orphans", "orphan", "Orphan");
    let crd_name = "orphans.orphan.example.io";
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&orphans))
        .await;
    wait_served(&target, "/apis/orphan.example.io/v1").await;
    let orphan_gvr = GroupVersionResource::new("orphan.example.io", "v1", "orphans");
    let inst = target
        .create_json(
            orphan_gvr.clone(),
            Some("default"),
            &cr_body(
                "orphan.example.io",
                "Orphan",
                "held-inst",
                &json!({"finalizers": ["example.io/hold"]}),
            ),
        )
        .await;
    let inst_path = "/apis/orphan.example.io/v1/namespaces/default/orphans/held-inst";
    tgt_proxy.add_write_fault(
        Method::DELETE,
        inst_path,
        usize::MAX,
        status_json(500, "InternalError", "injected instance delete failure"),
        None,
    );
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let _err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("instance cleanup error must propagate");
    assert!(tgt_proxy.write_fault_hits() >= 1);
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD must NOT be force-deleted while instances remain");
    assert!(
        !is_terminating(&crd_now),
        "target CRD must not even be deleted"
    );
    let inst_now = try_get(&target, orphan_gvr.clone(), Some("default"), "held-inst")
        .await
        .expect("instance remains");
    assert_eq!(uid_of(&inst_now), uid_of(&inst));
    assert!(
        !tgt_proxy
            .requests()
            .iter()
            .any(|r| r.starts_with("DELETE ") && r.contains(crd_name)),
        "no CRD DELETE before instance cleanup succeeded"
    );

    // Once instance deletion works, teardown completes: instances, then CRD.
    tgt_proxy.clear_write_faults();
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("teardown completes");
    assert!(target.get_json(crd_gvr_t(), None, crd_name).await.is_none());
    assert_verify_equal(&src, &tgt, "after CRD teardown").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R3 regression tests (R3 P1-2, P1-4 .. P1-6, P1-8, P1-9)
// ---------------------------------------------------------------------------

// R3 P1-2 -------------------------------------------------------------------

/// A target instance-collection `404` while the pinned target CRD still
/// exists is NOT "empty": the CRD is never force-deleted and teardown stays
/// pending until a successful, complete, empty `LIST`.
#[tokio::test]
async fn r3_p1_2_collection_404_never_authorizes_forced_crd_deletion() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    for cluster in [&source, &target] {
        let _ = create_ns(cluster, "default").await;
    }
    let gones = simple_crd("gone.example.io", "gones", "gone", "Gone");
    let crd_name = "gones.gone.example.io";
    let crd = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&gones))
        .await;
    wait_served(&target, "/apis/gone.example.io/v1").await;
    let gone_gvr = GroupVersionResource::new("gone.example.io", "v1", "gones");
    let inst = target
        .create_json(
            gone_gvr.clone(),
            Some("default"),
            &cr_body("gone.example.io", "Gone", "survivor", &json!({})),
        )
        .await;
    tgt_proxy.add_fault("/apis/gone.example.io/v1/gones", false, usize::MAX, 404);
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("a collection 404 must leave CRD teardown pending");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::Incomplete);
    assert!(tgt_proxy.fault_hits() >= 1);
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD must survive a collection 404");
    assert_eq!(uid_of(&crd_now), uid_of(&crd));
    assert!(!is_terminating(&crd_now));
    let inst_now = try_get(&target, gone_gvr.clone(), Some("default"), "survivor")
        .await
        .expect("instance must not be stranded");
    assert_eq!(uid_of(&inst_now), uid_of(&inst));
    assert!(
        !tgt_proxy
            .requests()
            .iter()
            .any(|r| r.starts_with("DELETE ") && r.contains(crd_name)),
        "no CRD DELETE without a confirmed empty LIST"
    );

    tgt_proxy.clear_faults();
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("teardown completes once the LIST succeeds");
    assert!(target.get_json(crd_gvr_t(), None, crd_name).await.is_none());
    assert_verify_equal(&src, &tgt, "after pinned CRD teardown").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R3 P1-4 -------------------------------------------------------------------

/// Source starts with an ALREADY-terminating CRD whose instance is held by
/// a finalizer; target starts empty. Bootstrap must establish the target
/// CRD, mirror the held instance, and only then terminate the target CRD;
/// relists (GET-first under the terminating CRD) succeed and verify passes.
#[tokio::test]
async fn r3_p1_4_already_terminating_source_crd_bootstraps_extant_instances_first() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let termbs = simple_crd("termb.example.io", "termbs", "termb", "TermB");
    let crd_name = "termbs.termb.example.io";
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&termbs))
        .await;
    wait_served(&source, "/apis/termb.example.io/v1").await;
    let termb_gvr = GroupVersionResource::new("termb.example.io", "v1", "termbs");
    let _ = source
        .create_json(
            termb_gvr.clone(),
            Some("default"),
            &cr_body(
                "termb.example.io",
                "TermB",
                "held",
                &json!({"finalizers": ["example.io/hold"]}),
            ),
        )
        .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| is_terminating(&c))
            && try_get(&source, termb_gvr.clone(), Some("default"), "held")
                .await
                .is_some_and(|o| is_terminating(&o))
    })
    .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let assert_target_state = |label: &'static str| {
        let target = &target;
        let termb_gvr = termb_gvr.clone();
        async move {
            let crd = target
                .get_json(crd_gvr_t(), None, crd_name)
                .await
                .unwrap_or_else(|| panic!("{label}: target CRD missing"));
            assert!(is_terminating(&crd), "{label}: target CRD not terminating");
            let held = try_get(target, termb_gvr, Some("default"), "held")
                .await
                .unwrap_or_else(|| panic!("{label}: held instance not mirrored"));
            assert!(
                is_terminating(&held),
                "{label}: held instance not terminating"
            );
            assert_eq!(
                held.pointer("/metadata/finalizers"),
                Some(&json!(["example.io/hold"])),
                "{label}"
            );
        }
    };

    // Bootstrap.
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("bootstrap of an already-terminating CRD must succeed");
    assert_target_state("bootstrap").await;
    assert_verify_equal(&src, &tgt, "after terminating-CRD bootstrap").await;

    // Relist against the now-terminating target CRD (GET-first, no 405).
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("relist under a terminating target CRD must succeed");
    assert_target_state("relist").await;

    // Continuous mode, including a forced 410 relist of the CR collection.
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;
    let relists = handle.metrics().relists_total.get();
    proxy.arm_410_watch("/apis/termb.example.io/v1/termbs?");
    wait_until(Duration::from_secs(10), || async {
        proxy.injected_410_count() >= 1 && handle.metrics().relists_total.get() > relists
    })
    .await;
    wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;
    assert_target_state("continuous relist").await;
    assert_verify_equal(&src, &tgt, "continuous terminating CRD").await;

    // Releasing the source finalizer completes the removal on both sides.
    let mut held = try_get(&source, termb_gvr.clone(), Some("default"), "held")
        .await
        .expect("source instance");
    set_nested(&mut held, "metadata", "finalizers", json!([]));
    let _ = source
        .update_json(termb_gvr.clone(), Some("default"), "held", &held)
        .await;
    wait_until(Duration::from_secs(15), || async {
        source.get_json(crd_gvr_t(), None, crd_name).await.is_none()
            && target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    assert_verify_equal(&src, &tgt, "after termination completes").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R3 P1-5 -------------------------------------------------------------------

/// A transient `503` on the initial CRD `LIST` is recorded as a pending CRD
/// phase: `--once` returns `Incomplete`, continuous mode stays alive with
/// `/readyz` `503`, and recovers automatically once the `503` clears.
#[tokio::test]
async fn r3_p1_5_initial_crd_list_failure_is_pending_not_fatal() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let pends = simple_crd("pend.example.io", "pends", "pend", "Pend");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&pends))
        .await;
    wait_served(&source, "/apis/pend.example.io/v1").await;
    let pend_gvr = GroupVersionResource::new("pend.example.io", "v1", "pends");
    let _ = source
        .create_json(
            pend_gvr.clone(),
            Some("default"),
            &cr_body("pend.example.io", "Pend", "p1", &json!({})),
        )
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let crd_list = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";

    // (a) --once.
    proxy.add_fault(crd_list, false, usize::MAX, 503);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("--once must not succeed without the CRD phase");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::Incomplete);
    assert!(
        err.message().contains("CRD phase") && err.message().contains("last error"),
        "{err}"
    );

    // (b) continuous: stays alive and unready while the 503 persists.
    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        retry_interval: Duration::from_millis(150),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("a transient CRD LIST failure must not abort startup");
    let status_addr = handle.status_addr().expect("status addr");
    let hits = proxy.fault_hits();
    let deadline = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < deadline {
        let (code, _) = http_get_text(&format!("http://{status_addr}/readyz")).await;
        assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!handle.is_ready());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        proxy.fault_hits() > hits,
        "continuous mode must keep retrying the CRD phase"
    );
    assert!(
        target
            .get_json(crd_gvr_t(), None, "pends.pend.example.io")
            .await
            .is_none()
    );

    proxy.clear_faults();
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (code, _) = http_get_text(&format!("http://{status_addr}/readyz")).await;
        if code == StatusCode::OK {
            break;
        }
        assert!(Instant::now() < deadline, "never recovered");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, pend_gvr.clone(), Some("default"), "p1")
            .await
            .is_some()
    })
    .await;
    assert_verify_equal(&src, &tgt, "after CRD LIST recovery").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R3 P1-6 -------------------------------------------------------------------

/// A live owner repair arriving while OLDER watch events of the dependent
/// (`MODIFIED` / `DELETED` of incarnation A) are still buffered in the
/// dependent collection's stream must relist and resume from the LIST
/// `resourceVersion`: the buffered A events are never replayed over the
/// freshly mirrored incarnation B.
#[tokio::test]
async fn r3_p1_6_live_repair_relists_and_never_replays_buffered_old_incarnation() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let secrets = GroupVersionResource::core_v1("secrets");
    let cms = GroupVersionResource::core_v1("configmaps");
    let owner = create_cm(&source, "default", "rp-owner", json!({})).await;
    create_owned_secret(&source, "rp-dep", "rp-owner", &uid_of(&owner)).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        dependent_points_at_owner(&target, "rp-dep", "rp-owner").await
    })
    .await;
    let dep_a = source
        .get_json(secrets.clone(), Some("default"), "rp-dep")
        .await
        .expect("dep A");
    let uid_a = uid_of(&dep_a);
    let tagged = |obj: &Value| {
        obj.pointer("/metadata/annotations")
            .and_then(|a| a.get(rk_shadow_mirror::SOURCE_UID_ANNOTATION))
            .and_then(Value::as_str)
            .map(str::to_owned)
    };

    // Buffer incarnation-A events in the (held) secrets watch stream.
    proxy.hold_watch("/api/v1/secrets?");
    let mut modified = dep_a.clone();
    set_field(&mut modified, "data", json!({"k": "bW9kaWZpZWQ="}));
    let _ = source
        .update_json(secrets.clone(), Some("default"), "rp-dep", &modified)
        .await;
    source
        .delete(secrets.clone(), Some("default"), "rp-dep")
        .await;
    create_owned_secret(&source, "rp-dep", "rp-owner", &uid_of(&owner)).await;
    let uid_b = uid_of(
        &source
            .get_json(secrets.clone(), Some("default"), "rp-dep")
            .await
            .expect("dep B"),
    );
    assert_ne!(uid_a, uid_b);

    // Trigger a live owner repair of rp-dep: the owner's target incarnation
    // changes (recreated by the configmaps writer).
    let repairs_before = handle.metrics().owner_repairs_total.get();
    target
        .delete(cms.clone(), Some("default"), "rp-owner")
        .await;
    let mut touched = source
        .get_json(cms.clone(), Some("default"), "rp-owner")
        .await
        .expect("owner");
    set_field(&mut touched, "data", json!({"k": "touched"}));
    let _ = source
        .update_json(cms.clone(), Some("default"), "rp-owner", &touched)
        .await;
    wait_until(Duration::from_secs(10), || async {
        handle.metrics().owner_repairs_total.get() > repairs_before
            && target
                .get_json(secrets.clone(), Some("default"), "rp-dep")
                .await
                .is_some_and(|d| tagged(&d).as_deref() == Some(uid_b.as_str()))
            && dependent_points_at_owner(&target, "rp-dep", "rp-owner").await
    })
    .await;

    // Release the buffered A events: none may be replayed over B.
    let dep_path = "/api/v1/namespaces/default/secrets/rp-dep";
    let count_deletes = || {
        tgt_proxy
            .requests()
            .iter()
            .filter(|r| r.starts_with("DELETE ") && r.contains(dep_path))
            .count()
    };
    let deletes_before = count_deletes();
    proxy.release_watch();
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        let now = target
            .get_json(secrets.clone(), Some("default"), "rp-dep")
            .await;
        if let Some(now) = now {
            assert_ne!(
                tagged(&now).as_deref(),
                Some(uid_a.as_str()),
                "old incarnation A replayed over B"
            );
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        count_deletes(),
        deletes_before,
        "buffered old-incarnation events must not touch the new target incarnation"
    );
    let final_dep = target
        .get_json(secrets.clone(), Some("default"), "rp-dep")
        .await
        .expect("dep B on target");
    assert_eq!(tagged(&final_dep).as_deref(), Some(uid_b.as_str()));
    assert!(dependent_points_at_owner(&target, "rp-dep", "rp-owner").await);
    assert_verify_equal(&src, &tgt, "after live repair relist").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R3 P1-8 + P1-9 ------------------------------------------------------------

/// R3 P1-8: a non-immutable `422` on an unannotated object NAMED
/// `immutable-config` is an error and leaves the target object intact.
/// R3 P1-9: a `/status` `409` whose refetch finds the target gone is an
/// error (never the vanished previous object as success).
#[tokio::test]
async fn r3_p1_8_p1_9_structured_422_and_vanished_status_refetch() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();

    // P1-8.
    let cm_gvr = GroupVersionResource::core_v1("configmaps");
    let named = create_cm(&target, "default", "immutable-config", json!({})).await;
    let named_path = "/api/v1/namespaces/default/configmaps/immutable-config";
    tgt_proxy.add_write_fault(
        Method::PUT,
        named_path,
        usize::MAX,
        invalid_status(
            "immutable-config",
            "data[bad key]: Invalid value: \"bad key\": a valid config key must consist of alphanumeric characters",
            "FieldValueInvalid",
        ),
        None,
    );
    let err = tgt
        .apply_object(
            &cm_resource(),
            &desired_cm("immutable-config", "new"),
            true,
            &metrics,
        )
        .await
        .expect_err("a non-immutable 422 must surface");
    assert!(
        err.client_error()
            .is_some_and(rk_client_api::ClientError::is_invalid),
        "{err}"
    );
    let still = target
        .get_json(cm_gvr.clone(), Some("default"), "immutable-config")
        .await
        .expect("target object must survive");
    assert_eq!(uid_of(&still), uid_of(&named));
    assert!(!is_terminating(&still));
    assert!(
        !tgt_proxy
            .requests()
            .iter()
            .any(|r| r.starts_with("DELETE ") && r.contains(named_path)),
        "an object name containing `immutable` must never trigger a replacement"
    );
    tgt_proxy.clear_write_faults();

    // P1-9.
    let stats = CrdSpecDef {
        group: "stat.example.io",
        plural: "stats",
        singular: "stat",
        kind: "Stat",
        scope: "Namespaced",
        versions: &[("v1", true)],
        has_status: true,
    };
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&stats))
        .await;
    wait_served(&target, "/apis/stat.example.io/v1").await;
    let stat_gvr = GroupVersionResource::new("stat.example.io", "v1", "stats");
    let _ = target
        .create_json(
            stat_gvr.clone(),
            Some("default"),
            &cr_body("stat.example.io", "Stat", "vanishing", &json!({})),
        )
        .await;
    let stat_res = rk_shadow_mirror::DiscoveredResource {
        gvr: stat_gvr.clone(),
        kind: "Stat".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    let mut desired = cr_body(
        "stat.example.io",
        "Stat",
        "vanishing",
        &json!({
            "uid": "src-vanishing",
            "annotations": {rk_shadow_mirror::SOURCE_UID_ANNOTATION: "src-vanishing"}
        }),
    );
    set_field(
        &mut desired,
        "status",
        json!({"ready": true, "observedState": "up"}),
    );
    let admin = target.admin.clone();
    let hook: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let obj_ref = ObjectRef::namespaced(
                GroupVersionResource::new("stat.example.io", "v1", "stats"),
                "default",
                "vanishing",
            );
            let _ = admin
                .delete(
                    &RequestContext::default(),
                    &obj_ref,
                    &DeleteOptions::default(),
                )
                .await
                .expect("delete during status conflict");
        })
    });
    let hits_before = tgt_proxy.write_fault_hits();
    tgt_proxy.add_write_fault(
        Method::PUT,
        "/apis/stat.example.io/v1/namespaces/default/stats/vanishing/status",
        1,
        status_json(409, "Conflict", "the object has been modified"),
        Some(hook),
    );
    let err = tgt
        .apply_object(&stat_res, &desired, true, &metrics)
        .await
        .expect_err("a target vanishing during the /status conflict retry must be an error");
    assert!(err.message().contains("vanished"), "{err}");
    assert_eq!(tgt_proxy.write_fault_hits(), hits_before + 1);
    assert!(
        try_get(&target, stat_gvr, Some("default"), "vanishing")
            .await
            .is_none()
    );
    tgt_proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R4 regression tests (R4 P1-1 .. P1-6, P1-8; P1-7 is unit-tested in
// `target.rs`)
// ---------------------------------------------------------------------------

/// `POST` that retries until the collection is served (a just-created CRD
/// may not accept instances yet); `409 AlreadyExists` returns the existing
/// object.
async fn create_eventually(
    cluster: &TestCluster,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    body: &Value,
) -> Value {
    let name = body
        .pointer("/metadata/name")
        .and_then(Value::as_str)
        .expect("body name")
        .to_owned();
    let scope = match namespace {
        Some(ns) => NamespaceScope::Namespaced(ns.to_owned()),
        None => NamespaceScope::Cluster,
    };
    let col = CollectionRef::new(gvr.clone(), scope);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let bytes = serde_json::to_vec(body).expect("encode json");
        match cluster
            .admin
            .create(
                &RequestContext::default(),
                &col,
                EncodedBody::new(ContentFormat::Json, bytes),
                &CreateOptions::default(),
            )
            .await
        {
            Ok(raw) => return serde_json::from_slice(raw.body.as_slice()).expect("decode"),
            Err(e) if e.is_already_exists() => {
                return try_get(cluster, gvr, namespace, &name)
                    .await
                    .expect("existing object");
            }
            Err(e) => {
                assert!(
                    Instant::now() < deadline,
                    "create {body} never succeeded: {e}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

fn source_uid_tag(obj: &Value) -> Option<String> {
    obj.pointer("/metadata/annotations")
        .and_then(|a| a.get(rk_shadow_mirror::SOURCE_UID_ANNOTATION))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn crd_established(crd: &Value) -> bool {
    crd.pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|conds| {
            conds.iter().any(|c| {
                c.get("type").and_then(Value::as_str) == Some("Established")
                    && c.get("status").and_then(Value::as_str) == Some("True")
            })
        })
}

async fn wait_crd_established_on(cluster: &TestCluster, name: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(crd) = cluster
            .get_json(crd_gvr_t(), None, name)
            .await
            .filter(crd_established)
        {
            return crd;
        }
        assert!(Instant::now() < deadline, "CRD {name} never established");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn readyz(addr: SocketAddr) -> StatusCode {
    http_get_text(&format!("http://{addr}/readyz")).await.0
}

async fn wait_readyz(addr: SocketAddr, want: StatusCode, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if readyz(addr).await == want {
            return;
        }
        assert!(Instant::now() < deadline, "/readyz never became {want}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn target_deletes(proxy: &SourceTripwireProxy, needle: &str) -> Vec<usize> {
    proxy
        .requests()
        .iter()
        .enumerate()
        .filter(|(_, r)| r.starts_with("DELETE ") && r.contains(needle))
        .map(|(i, _)| i)
        .collect()
}

// R4 P1-1 -------------------------------------------------------------------

/// A stale `DELETED` (and terminating `MODIFIED`) event for source CRD A
/// arrives while an UNANNOTATED replacement CRD B (same name) exists on
/// both source and target: B and its instances stay intact (no teardown, no
/// termination, same target uids) and B is adopted (annotated with B's
/// source uid) once B's own event arrives.
#[tokio::test]
async fn r4_p1_1_stale_crd_delete_never_tears_down_unannotated_replacement() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    for cluster in [&source, &target] {
        let _ = create_ns(cluster, "default").await;
    }
    let reps = simple_crd("rep.example.io", "reps", "rep", "Rep");
    let crd_name = "reps.rep.example.io";
    let rep_gvr = GroupVersionResource::new("rep.example.io", "v1", "reps");
    let crd_a = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&reps))
        .await;
    wait_served(&source, "/apis/rep.example.io/v1").await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && target
                .get_json(crd_gvr_t(), None, crd_name)
                .await
                .is_some_and(|c| source_uid_tag(&c) == Some(uid_of(&crd_a)))
    })
    .await;

    // Freeze every watch: A's events below stay buffered (stale).
    proxy.hold_watch("watch=true");
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    let crd_b = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&reps))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        rep_gvr.clone(),
        Some("default"),
        &cr_body("rep.example.io", "Rep", "keep", &json!({})),
    )
    .await;
    // Target: the replacement B exists UNANNOTATED (legacy), with an instance.
    target.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&reps))
        .await;
    let tgt_b = wait_crd_established_on(&target, crd_name).await;
    assert_eq!(source_uid_tag(&tgt_b), None, "legacy target CRD");
    let tgt_keep = create_eventually(
        &target,
        rep_gvr.clone(),
        Some("default"),
        &cr_body("rep.example.io", "Rep", "keep", &json!({})),
    )
    .await;
    let crd_deletes = target_deletes(&tgt_proxy, crd_name).len();
    let keep_deletes = target_deletes(&tgt_proxy, "/reps/keep").len();

    proxy.release_watch();
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| source_uid_tag(&c) == Some(uid_of(&crd_b)))
    })
    .await;
    let now_b = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD B");
    assert_eq!(
        uid_of(&now_b),
        uid_of(&tgt_b),
        "the stale event must never replace the unannotated CRD B"
    );
    assert!(!is_terminating(&now_b), "CRD B must not be terminated");
    let now_keep = try_get(&target, rep_gvr.clone(), Some("default"), "keep")
        .await
        .expect("instance of B must survive");
    assert_eq!(uid_of(&now_keep), uid_of(&tgt_keep));
    assert!(!is_terminating(&now_keep));
    assert_eq!(target_deletes(&tgt_proxy, crd_name).len(), crd_deletes);
    assert_eq!(target_deletes(&tgt_proxy, "/reps/keep").len(), keep_deletes);
    assert_verify_equal(&src, &tgt, "after stale CRD A events").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R4 P1-2 -------------------------------------------------------------------

/// A legacy (unannotated) target CRD whose source CRD changed the
/// immutable `spec.scope` (`422` field is immutable) is torn down through
/// the pinned teardown — its live instances are DELETEd by the mirror
/// before the CRD itself — and only then is the replacement created.
#[tokio::test]
async fn r4_p1_2_legacy_crd_immutable_422_drains_instances_through_teardown() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    for cluster in [&source, &target] {
        let _ = create_ns(cluster, "default").await;
    }
    let namespaced = simple_crd("scope.example.io", "scopes", "scope", "Scope");
    let cluster_scoped = CrdSpecDef {
        scope: "Cluster",
        ..simple_crd("scope.example.io", "scopes", "scope", "Scope")
    };
    let crd_name = "scopes.scope.example.io";
    let scope_gvr = GroupVersionResource::new("scope.example.io", "v1", "scopes");
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&namespaced))
        .await;
    let legacy = wait_crd_established_on(&target, crd_name).await;
    for name in ["live1", "live2"] {
        let _ = create_eventually(
            &target,
            scope_gvr.clone(),
            Some("default"),
            &cr_body("scope.example.io", "Scope", name, &json!({})),
        )
        .await;
    }
    let src_crd = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&cluster_scoped))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("--once replaces the legacy CRD");
    let crd_del = target_deletes(&tgt_proxy, crd_name);
    let first_crd_del = *crd_del.first().expect("legacy CRD DELETE issued");
    for name in ["live1", "live2"] {
        let inst_del = target_deletes(&tgt_proxy, &format!("/scopes/{name}"));
        let first = *inst_del
            .first()
            .unwrap_or_else(|| panic!("{name}: instance must be drained by the pinned teardown"));
        assert!(
            first < first_crd_del,
            "{name}: instance DELETE must precede the CRD DELETE"
        );
    }
    let now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("replacement CRD");
    assert_ne!(uid_of(&now), uid_of(&legacy));
    assert_eq!(now.pointer("/spec/scope"), Some(&json!("Cluster")));
    assert_eq!(source_uid_tag(&now), Some(uid_of(&src_crd)));
    assert_verify_equal(&src, &tgt, "after legacy CRD replacement").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R4 P1-3 -------------------------------------------------------------------

/// Target holds a terminating CRD + held instance; the source's initial CRD
/// `LIST` returns `503`, so terminating state is unknown. The CR collection
/// is deferred (never `POST`ed into the terminating CRD): `--once` returns
/// `Incomplete` (not a `405` error), continuous mode stays alive with
/// `/readyz` `503`, and mirrors cleanly once the `503` clears.
#[tokio::test]
async fn r4_p1_3_unknown_crd_state_defers_cr_collections() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let defs = simple_crd("defer.example.io", "defers", "defer", "Defer");
    let crd_name = "defers.defer.example.io";
    let defer_gvr = GroupVersionResource::new("defer.example.io", "v1", "defers");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&defs))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        defer_gvr.clone(),
        Some("default"),
        &cr_body(
            "defer.example.io",
            "Defer",
            "held",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        try_get(&source, defer_gvr.clone(), Some("default"), "held")
            .await
            .is_some_and(|o| is_terminating(&o))
    })
    .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("seed terminating target CRD");
    let tgt_crd = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD");
    assert!(is_terminating(&tgt_crd));

    let crd_list = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    proxy.add_fault(crd_list, false, usize::MAX, 503);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("--once must not succeed without the CRD phase");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );

    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        retry_interval: Duration::from_millis(150),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("unknown terminating state must not fail startup");
    let addr = handle.status_addr().expect("status addr");
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline {
        assert_eq!(readyz(addr).await, StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    proxy.clear_faults();
    wait_readyz(addr, StatusCode::OK, Duration::from_secs(15)).await;
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD");
    assert_eq!(uid_of(&crd_now), uid_of(&tgt_crd));
    assert!(is_terminating(&crd_now));
    let held = try_get(&target, defer_gvr, Some("default"), "held")
        .await
        .expect("held instance");
    assert!(is_terminating(&held));
    assert_eq!(
        held.pointer("/metadata/finalizers"),
        Some(&json!(["example.io/hold"]))
    );
    assert_verify_equal(&src, &tgt, "after deferred CR collection").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R4 P1-4 -------------------------------------------------------------------

/// A live CRD teardown whose target instance `LIST` returns `404` (after
/// the CR watcher was stopped) drops `/readyz` to `503` until teardown and
/// the CRD watch handoff succeed, then returns `200`.
#[tokio::test]
async fn r4_p1_4_failed_live_crd_teardown_withholds_readiness() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let tds = simple_crd("td.example.io", "tds", "td", "Td");
    let crd_name = "tds.td.example.io";
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&tds))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    let addr = handle.status_addr().expect("status addr");
    wait_readyz(addr, StatusCode::OK, Duration::from_secs(10)).await;
    let tgt_crd = wait_crd_established_on(&target, crd_name).await;

    tgt_proxy.add_fault("/apis/td.example.io/v1/tds", false, usize::MAX, 404);
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_readyz(
        addr,
        StatusCode::SERVICE_UNAVAILABLE,
        Duration::from_secs(10),
    )
    .await;
    let deadline = Instant::now() + Duration::from_millis(600);
    while Instant::now() < deadline {
        assert_eq!(readyz(addr).await, StatusCode::SERVICE_UNAVAILABLE);
        assert!(!handle.is_ready());
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let still = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD must survive a failed teardown");
    assert_eq!(uid_of(&still), uid_of(&tgt_crd));
    assert!(tgt_proxy.fault_hits() >= 1);

    tgt_proxy.clear_faults();
    wait_readyz(addr, StatusCode::OK, Duration::from_secs(15)).await;
    assert!(target.get_json(crd_gvr_t(), None, crd_name).await.is_none());
    assert_verify_equal(&src, &tgt, "after live CRD teardown recovery").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R4 P1-5 -------------------------------------------------------------------

async fn dependent_has_no_owner_refs(target: &TestCluster, dep: &str) -> bool {
    target
        .get_json(
            GroupVersionResource::core_v1("secrets"),
            Some("default"),
            dep,
        )
        .await
        .is_some_and(|d| {
            d.pointer("/metadata/ownerReferences")
                .and_then(Value::as_array)
                .is_none_or(Vec::is_empty)
        })
}

/// With periodic reconciliation disabled, an owner removed via a watch
/// `DELETED` event, and one removed by orphan pruning (`410` relist), each
/// immediately wakes the dependent's writer, which re-reconciles the
/// dependent (dangling owner reference dropped).
#[tokio::test]
async fn r4_p1_5_owner_delete_and_prune_wake_dependents_immediately() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let wd_owner = create_cm(&source, "default", "wd-owner", json!({})).await;
    create_owned_secret(&source, "wd-dep", "wd-owner", &uid_of(&wd_owner)).await;
    let pr_owner = create_cm(&source, "default", "pr-owner", json!({})).await;
    create_owned_secret(&source, "pr-dep", "pr-owner", &uid_of(&pr_owner)).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let cfg = fast_cfg();
    assert!(cfg.reconcile_interval.is_none(), "periodic reconcile off");
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        dependent_points_at_owner(&target, "wd-dep", "wd-owner").await
            && dependent_points_at_owner(&target, "pr-dep", "pr-owner").await
    })
    .await;

    // (a) owner removed via the watch DELETED event.
    let repairs = handle.metrics().owner_repairs_total.get();
    source
        .delete(cms.clone(), Some("default"), "wd-owner")
        .await;
    wait_until(Duration::from_secs(5), || async {
        target
            .get_json(cms.clone(), Some("default"), "wd-owner")
            .await
            .is_none()
            && dependent_has_no_owner_refs(&target, "wd-dep").await
    })
    .await;
    assert!(handle.metrics().owner_repairs_total.get() > repairs);

    // (b) owner removed by orphan pruning: its DELETED event is lost, the
    // configmaps watcher relists (410) and prunes the target owner.
    let repairs = handle.metrics().owner_repairs_total.get();
    proxy.set_blackout("/api/v1/configmaps?");
    wait_until(Duration::from_secs(5), || async {
        proxy.blackout_hits() >= 1
    })
    .await;
    source
        .delete(cms.clone(), Some("default"), "pr-owner")
        .await;
    wait_until(Duration::from_secs(5), || async {
        target
            .get_json(cms.clone(), Some("default"), "pr-owner")
            .await
            .is_none()
            && dependent_has_no_owner_refs(&target, "pr-dep").await
    })
    .await;
    assert!(handle.metrics().owner_repairs_total.get() > repairs);
    proxy.clear_blackout();
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R4 P1-6 -------------------------------------------------------------------

async fn cm_owner_uid(target: &TestCluster, name: &str) -> Option<String> {
    target
        .get_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("default"),
            name,
        )
        .await?
        .pointer("/metadata/ownerReferences/0/uid")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// A CRD teardown (source CRD removed while its watch events were lost)
/// evicts the deleted target CRD's old uid from the owner cache: the
/// dependent owned by the CRD is re-reconciled and never keeps (or is
/// re-written with) the dead target uid.
#[tokio::test]
async fn r4_p1_6_crd_teardown_evicts_old_target_uid_from_owner_cache() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let owns = simple_crd("own.example.io", "owns", "own", "Own");
    let crd_name = "owns.own.example.io";
    let own_gvr = GroupVersionResource::new("own.example.io", "v1", "owns");
    let src_crd = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&owns))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let w1 = create_eventually(
        &source,
        own_gvr.clone(),
        Some("default"),
        &cr_body("own.example.io", "Own", "w1", &json!({})),
    )
    .await;
    let _ = create_cm(
        &source,
        "default",
        "dep-crd",
        json!({"ownerReferences": [{"apiVersion": "apiextensions.k8s.io/v1",
            "kind": "CustomResourceDefinition", "name": crd_name, "uid": uid_of(&src_crd)}]}),
    )
    .await;
    let _ = create_cm(
        &source,
        "default",
        "dep-inst",
        json!({"ownerReferences": [{"apiVersion": "own.example.io/v1",
            "kind": "Own", "name": "w1", "uid": uid_of(&w1)}]}),
    )
    .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    let deadline = Instant::now() + Duration::from_secs(10);
    let old_crd_uid = loop {
        let crd = target.get_json(crd_gvr_t(), None, crd_name).await;
        let inst = try_get(&target, own_gvr.clone(), Some("default"), "w1").await;
        if let (Some(crd), Some(inst)) = (crd, inst) {
            if cm_owner_uid(&target, "dep-crd").await == Some(uid_of(&crd))
                && cm_owner_uid(&target, "dep-inst").await == Some(uid_of(&inst))
            {
                break uid_of(&crd);
            }
        }
        assert!(Instant::now() < deadline, "dependents never resolved");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // Lose the CRD watch events and keep the CRD relist failing until the
    // source CRD is completely gone, so the relist finds the target CRD
    // orphaned and runs the pinned teardown.
    let crd_list = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    proxy.add_fault(crd_list, false, usize::MAX, 503);
    proxy.set_blackout("customresourcedefinitions?");
    wait_until(Duration::from_secs(5), || async {
        proxy.blackout_hits() >= 1
    })
    .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    proxy.clear_faults();
    wait_until(Duration::from_secs(15), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
            && cm_owner_uid(&target, "dep-crd").await.is_none()
            && cm_owner_uid(&target, "dep-inst").await.is_none()
    })
    .await;
    // Never re-written with the dead target uid afterwards.
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        assert_ne!(
            cm_owner_uid(&target, "dep-crd").await.as_deref(),
            Some(old_crd_uid.as_str())
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    proxy.clear_blackout();
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R4 P1-8 -------------------------------------------------------------------

/// `--once`: a CRD owner repair deferred to the sequential drain runs
/// through `mirror_crd`. The source CRD became terminating (with a new held
/// instance) after Phase 3 synced its collection; the repair must mirror
/// the extant instances BEFORE terminating the target CRD (the generic path
/// would terminate it first, so `late` could never be created).
#[tokio::test]
async fn r4_p1_8_once_deferred_crd_repair_uses_mirror_crd_sequencing() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let owner_ns = create_ns(&source, "rp-own").await;
    let lates = simple_crd("late.example.io", "lates", "late", "Late");
    let crd_name = "lates.late.example.io";
    let late_gvr = GroupVersionResource::new("late.example.io", "v1", "lates");
    let mut crd_body = build_crd_json(&lates);
    set_nested(
        &mut crd_body,
        "metadata",
        "ownerReferences",
        json!([{"apiVersion": "v1", "kind": "Namespace", "name": "rp-own",
            "uid": uid_of(&owner_ns)}]),
    );
    let _ = source.create_json(crd_gvr_t(), None, &crd_body).await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        late_gvr.clone(),
        Some("default"),
        &cr_body("late.example.io", "Late", "early", &json!({})),
    )
    .await;
    let _ = create_cm(&source, "default", "slow", json!({})).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    // Phase 3 is held open by a slow configmap write while the CRD repair
    // (owner Namespace mapped in Phase 2) waits in the deferred queue.
    tgt_proxy.pre_delay_next(
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        false,
        Duration::from_millis(4000),
    );
    let once_src = src.clone();
    let once_tgt = tgt.clone();
    let once = tokio::spawn(async move {
        MirrorEngine::new(once_src, once_tgt, fast_cfg())
            .sync_once()
            .await
    });
    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.pre_delay_started() >= 1
            && try_get(&target, late_gvr.clone(), Some("default"), "early")
                .await
                .is_some()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _ = create_eventually(
        &source,
        late_gvr.clone(),
        Some("default"),
        &cr_body(
            "late.example.io",
            "Late",
            "late",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(5), || async {
        try_get(&source, late_gvr.clone(), Some("default"), "late")
            .await
            .is_some_and(|o| is_terminating(&o))
    })
    .await;
    assert_eq!(
        tgt_proxy.pre_delay_done(),
        0,
        "source changed before the repair drain"
    );
    let _ = once
        .await
        .expect("join --once")
        .expect("--once with a terminating CRD repair");

    let crd = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD held by the late instance");
    assert!(is_terminating(&crd));
    let tgt_ns = target
        .get_json(GroupVersionResource::core_v1("namespaces"), None, "rp-own")
        .await
        .expect("owner ns");
    assert_eq!(
        crd.pointer("/metadata/ownerReferences/0/uid"),
        tgt_ns.pointer("/metadata/uid"),
        "the deferred CRD repair ran"
    );
    let late = try_get(&target, late_gvr.clone(), Some("default"), "late")
        .await
        .expect("late instance mirrored before the CRD termination");
    assert!(is_terminating(&late));
    assert_eq!(
        late.pointer("/metadata/finalizers"),
        Some(&json!(["example.io/hold"]))
    );
    assert_verify_equal(&src, &tgt, "after --once CRD repair").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R5 regression tests (R5 P1-1, P1-3, P1-4, P1-5, P1-7, P1-8; P1-2 is
// unit-tested in `target.rs`, P1-6 in `owners.rs`)
// ---------------------------------------------------------------------------

const CRD_LIST_PATH: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";

async fn wait_source_crd_gone(source: &TestCluster, name: &str) {
    wait_until(Duration::from_secs(10), || async {
        source.get_json(crd_gvr_t(), None, name).await.is_none()
    })
    .await;
}

// R5 P1-1 -------------------------------------------------------------------

/// `mirror_crd`'s provenance check observes target CRD A (annotated with
/// the listed source uid); before `apply_crd` runs, A is replaced by B on
/// BOTH sides (target B annotated with source B's uid, holding an
/// instance). The pinned apply sees a different target uid and restarts
/// provenance validation, which proves the listed event A stale: B is never
/// drained or replaced, its instance survives untouched.
#[tokio::test]
async fn r5_p1_1_target_crd_swapped_after_provenance_check_restarts_never_drains() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    for cluster in [&source, &target] {
        let _ = create_ns(cluster, "default").await;
    }
    let swaps = simple_crd("swap.example.io", "swaps", "swap", "Swap");
    let crd_name = "swaps.swap.example.io";
    let swap_gvr = GroupVersionResource::new("swap.example.io", "v1", "swaps");
    let crd_a = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&swaps))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("seed --once");
    let tgt_a = wait_crd_established_on(&target, crd_name).await;
    assert_eq!(source_uid_tag(&tgt_a), Some(uid_of(&crd_a)));

    // The provenance GET's (A) response is delivered late; A -> B meanwhile.
    let crd_path = format!("{CRD_LIST_PATH}/{crd_name}");
    tgt_proxy.delay_next_list(&crd_path, Duration::from_millis(4000));
    let (once_src, once_tgt) = (src.clone(), tgt.clone());
    let once = tokio::spawn(async move {
        MirrorEngine::new(once_src, once_tgt, fast_cfg())
            .sync_once()
            .await
    });
    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.delay_started() >= 1
    })
    .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    let crd_b = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&swaps))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        swap_gvr.clone(),
        Some("default"),
        &cr_body("swap.example.io", "Swap", "keep", &json!({})),
    )
    .await;
    target.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    let mut tgt_b_body = build_crd_json(&swaps);
    set_nested(
        &mut tgt_b_body,
        "metadata",
        "annotations",
        json!({rk_shadow_mirror::SOURCE_UID_ANNOTATION: uid_of(&crd_b)}),
    );
    let _ = target.create_json(crd_gvr_t(), None, &tgt_b_body).await;
    let tgt_b = wait_crd_established_on(&target, crd_name).await;
    let tgt_keep = create_eventually(
        &target,
        swap_gvr.clone(),
        Some("default"),
        &cr_body("swap.example.io", "Swap", "keep", &json!({})),
    )
    .await;
    assert_eq!(
        tgt_proxy.delay_done(),
        0,
        "A -> B must happen inside the provenance window"
    );

    let _ = once
        .await
        .expect("join --once")
        .expect("--once after the A -> B swap");
    assert_eq!(tgt_proxy.delay_done(), 1);
    let now_b = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD B");
    assert_eq!(
        uid_of(&now_b),
        uid_of(&tgt_b),
        "B must never be drained / replaced for the stale event A"
    );
    assert!(!is_terminating(&now_b));
    assert_eq!(source_uid_tag(&now_b), Some(uid_of(&crd_b)));
    let now_keep = try_get(&target, swap_gvr.clone(), Some("default"), "keep")
        .await
        .expect("B's instance must survive");
    assert_eq!(uid_of(&now_keep), uid_of(&tgt_keep));
    assert!(
        target_deletes(&tgt_proxy, "/swaps/keep").is_empty(),
        "{:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        target_deletes(&tgt_proxy, crd_name).is_empty(),
        "{:?}",
        tgt_proxy.non_get_requests()
    );
    assert_verify_equal(&src, &tgt, "after the A -> B swap").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R5 P1-3 -------------------------------------------------------------------

/// A persistent `503` on the target CRD `LIST` makes the Phase 3
/// classification of CRD-backed collections impossible: it is recorded
/// pending (never propagated) — `--once` returns `Incomplete` without
/// syncing any Phase 3 collection, continuous startup survives with
/// `/readyz` `503`, retries, and mirrors everything once the `503` clears.
#[tokio::test]
async fn r5_p1_3_target_crd_list_failure_in_phase3_is_pending() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let clss = simple_crd("cls.example.io", "clss", "cls", "Cls");
    let crd_name = "clss.cls.example.io";
    let cls_gvr = GroupVersionResource::new("cls.example.io", "v1", "clss");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&clss))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        cls_gvr.clone(),
        Some("default"),
        &cr_body("cls.example.io", "Cls", "c1", &json!({})),
    )
    .await;
    let _ = create_cm(&source, "default", "plain", json!({})).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    tgt_proxy.add_fault(CRD_LIST_PATH, false, usize::MAX, 503);

    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("--once must not succeed while classification fails");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(err.message().contains("unclassified"), "{err}");
    let cms = GroupVersionResource::core_v1("configmaps");
    assert!(
        target
            .get_json(cms.clone(), Some("default"), "plain")
            .await
            .is_none(),
        "no unclassified Phase 3 collection is synced"
    );
    assert!(
        try_get(&target, cls_gvr.clone(), Some("default"), "c1")
            .await
            .is_none()
    );

    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        retry_interval: Duration::from_millis(150),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("a failed target CRD LIST must not abort continuous startup");
    let addr = handle.status_addr().expect("status addr");
    let deadline = Instant::now() + Duration::from_millis(800);
    while Instant::now() < deadline {
        assert_eq!(readyz(addr).await, StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let hits = tgt_proxy.fault_hits();
    wait_until(Duration::from_secs(5), || async {
        tgt_proxy.fault_hits() > hits
    })
    .await;
    tgt_proxy.clear_faults();
    wait_readyz(addr, StatusCode::OK, Duration::from_secs(15)).await;
    assert!(
        try_get(&target, cls_gvr.clone(), Some("default"), "c1")
            .await
            .is_some()
    );
    assert!(
        target
            .get_json(cms.clone(), Some("default"), "plain")
            .await
            .is_some()
    );
    assert_verify_equal(&src, &tgt, "after classification recovery").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R5 P1-4 -------------------------------------------------------------------

/// While `apiextensions.k8s.io/v1` discovery keeps failing, the retry path
/// must stop BEFORE topology reconciliation: the CR collection of a
/// terminating target CRD is never started as a built-in (no `POST` into
/// the terminating CRD); once discovery recovers it mirrors cleanly.
#[tokio::test]
async fn r5_p1_4_unresolved_crd_discovery_never_starts_cr_collection_as_builtin() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let pends = simple_crd("pend.example.io", "pends", "pend", "Pend");
    let crd_name = "pends.pend.example.io";
    let pend_gvr = GroupVersionResource::new("pend.example.io", "v1", "pends");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&pends))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        pend_gvr.clone(),
        Some("default"),
        &cr_body(
            "pend.example.io",
            "Pend",
            "held",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        try_get(&source, pend_gvr.clone(), Some("default"), "held")
            .await
            .is_some_and(|o| is_terminating(&o))
    })
    .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("seed terminating target CRD");
    let tgt_crd = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD");
    assert!(is_terminating(&tgt_crd));

    let cr_posts = || {
        tgt_proxy
            .non_get_requests()
            .into_iter()
            .filter(|r| r.starts_with("POST /apis/pend.example.io/"))
            .count()
    };
    let posts_before = cr_posts();
    proxy.add_fault("/apis/apiextensions.k8s.io/v1", false, usize::MAX, 503);
    let cfg = MirrorConfig {
        status_addr: Some("127.0.0.1:0".parse().expect("addr")),
        retry_interval: Duration::from_millis(100),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    let addr = handle.status_addr().expect("status addr");
    let hits = proxy.fault_hits();
    let deadline = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < deadline {
        assert_eq!(readyz(addr).await, StatusCode::SERVICE_UNAVAILABLE);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        proxy.fault_hits() > hits,
        "the retry path re-attempted CRD discovery"
    );
    assert_eq!(
        cr_posts(),
        posts_before,
        "no POST into the terminating CRD while the CRD phase is unresolved: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        !handle
            .watched_resources()
            .iter()
            .any(|r| r.gvr.group == "pend.example.io"),
        "the CR collection must not start as a built-in"
    );

    proxy.clear_faults();
    wait_readyz(addr, StatusCode::OK, Duration::from_secs(15)).await;
    assert_eq!(
        cr_posts(),
        posts_before,
        "GET-first under a terminating CRD"
    );
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD");
    assert_eq!(uid_of(&crd_now), uid_of(&tgt_crd));
    let held = try_get(&target, pend_gvr, Some("default"), "held")
        .await
        .expect("held instance");
    assert!(is_terminating(&held));
    assert_verify_equal(&src, &tgt, "after CRD discovery recovery").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R5 P1-5 -------------------------------------------------------------------

/// The source CRD `LIST` snapshot still contains CRD X, which the source
/// deleted before `mirror_crd`'s provenance `GET` (target X is legacy, so
/// provenance is checked and proves the entry stale). The CRD pass is
/// relisted, so `--once` prunes target X instead of reporting success with
/// an unpruned orphan.
#[tokio::test]
async fn r5_p1_5_stale_listed_crd_is_relisted_and_target_orphan_pruned() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let gones = simple_crd("gone.example.io", "gones", "gone", "Gone");
    let crd_name = "gones.gone.example.io";
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gones))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&gones))
        .await;
    let legacy = wait_crd_established_on(&target, crd_name).await;
    assert_eq!(source_uid_tag(&legacy), None, "legacy target CRD");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);

    proxy.delay_next_list(CRD_LIST_PATH, Duration::from_millis(3000));
    let (once_src, once_tgt) = (src.clone(), tgt.clone());
    let once = tokio::spawn(async move {
        MirrorEngine::new(once_src, once_tgt, fast_cfg())
            .sync_once()
            .await
    });
    wait_until(Duration::from_secs(10), || async {
        proxy.delay_started() >= 1
    })
    .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    assert_eq!(proxy.delay_done(), 0, "the delivered LIST is stale");
    let _ = once
        .await
        .expect("join --once")
        .expect("--once after relisting the CRDs");
    assert_eq!(proxy.delay_done(), 1);
    assert!(
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none(),
        "the stale-listed CRD's target orphan must be pruned before --once succeeds"
    );
    assert_verify_equal(&src, &tgt, "after stale CRD list").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// R5 P1-7 -------------------------------------------------------------------

/// The dependent `dep-inst` is owned by CR instance `w1`. `w1` disappears
/// from target (finalization) while every source event / relist of its
/// collection is lost, so its cached `source -> target` mapping is never
/// evicted by a watch event, a prune, or the drain `LIST` (which sees no
/// instance). Confirmed removal of the CRD incarnation must still evict
/// it and repair `dep-inst` (dangling owner reference dropped).
#[tokio::test]
async fn r5_p1_7_crd_teardown_evicts_instance_mappings_unseen_by_drain() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let evs = simple_crd("ev.example.io", "evs", "ev", "Ev");
    let crd_name = "evs.ev.example.io";
    let ev_gvr = GroupVersionResource::new("ev.example.io", "v1", "evs");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&evs))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let w1 = create_eventually(
        &source,
        ev_gvr.clone(),
        Some("default"),
        &cr_body("ev.example.io", "Ev", "w1", &json!({})),
    )
    .await;
    let _ = create_cm(
        &source,
        "default",
        "dep-inst",
        json!({"ownerReferences": [{"apiVersion": "ev.example.io/v1",
            "kind": "Ev", "name": "w1", "uid": uid_of(&w1)}]}),
    )
    .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    let deadline = Instant::now() + Duration::from_secs(10);
    let tgt_w1_uid = loop {
        if let Some(inst) = try_get(&target, ev_gvr.clone(), Some("default"), "w1").await {
            if cm_owner_uid(&target, "dep-inst").await == Some(uid_of(&inst)) {
                break uid_of(&inst);
            }
        }
        assert!(Instant::now() < deadline, "dep-inst never resolved");
        tokio::time::sleep(Duration::from_millis(25)).await;
    };

    // Lose every source event / relist of the instance collection.
    let ev_path = "/apis/ev.example.io/v1/evs";
    proxy.add_fault(ev_path, false, usize::MAX, 503);
    proxy.add_fault(ev_path, true, usize::MAX, 503);
    proxy.set_blackout("/apis/ev.example.io/v1/evs?");
    wait_until(Duration::from_secs(5), || async {
        proxy.blackout_hits() >= 1
    })
    .await;
    // Target finalization removes w1 before any drain LIST runs.
    target.delete(ev_gvr.clone(), Some("default"), "w1").await;
    wait_until(Duration::from_secs(5), || async {
        try_get(&target, ev_gvr.clone(), Some("default"), "w1")
            .await
            .is_none()
    })
    .await;
    assert_eq!(
        cm_owner_uid(&target, "dep-inst").await.as_deref(),
        Some(tgt_w1_uid.as_str()),
        "still pointing at the removed instance"
    );

    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    wait_until(Duration::from_secs(15), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
            && cm_owner_uid(&target, "dep-inst").await.is_none()
    })
    .await;
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        assert_ne!(
            cm_owner_uid(&target, "dep-inst").await.as_deref(),
            Some(tgt_w1_uid.as_str()),
            "never re-written with the dead instance uid"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    proxy.clear_blackout();
    proxy.clear_faults();
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R5 P1-8 -------------------------------------------------------------------

/// `--once`: the source CRD is recreated (new uid, new instance) after
/// Phase 3 synced the old incarnation's collection. The deferred CRD owner
/// repair tears the old target incarnation down and creates the new one —
/// whose CR collection must then be reconciled before `--once` completes
/// (never left empty).
#[tokio::test]
async fn r5_p1_8_once_repair_that_recreates_a_crd_reconciles_its_collection() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let owner_ns = create_ns(&source, "rc-own").await;
    let recs = simple_crd("rec.example.io", "recs", "rec", "Rec");
    let crd_name = "recs.rec.example.io";
    let rec_gvr = GroupVersionResource::new("rec.example.io", "v1", "recs");
    let mut crd_body = build_crd_json(&recs);
    set_nested(
        &mut crd_body,
        "metadata",
        "ownerReferences",
        json!([{"apiVersion": "v1", "kind": "Namespace", "name": "rc-own",
            "uid": uid_of(&owner_ns)}]),
    );
    let _ = source.create_json(crd_gvr_t(), None, &crd_body).await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        rec_gvr.clone(),
        Some("default"),
        &cr_body("rec.example.io", "Rec", "a-inst", &json!({})),
    )
    .await;
    let _ = create_cm(&source, "default", "slow", json!({})).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    // Phase 3 is held open by a slow configmap write while the CRD repair
    // (owner Namespace mapped in Phase 2) waits in the deferred queue.
    tgt_proxy.pre_delay_next(
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        false,
        Duration::from_millis(4000),
    );
    let (once_src, once_tgt) = (src.clone(), tgt.clone());
    let once = tokio::spawn(async move {
        MirrorEngine::new(once_src, once_tgt, fast_cfg())
            .sync_once()
            .await
    });
    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.pre_delay_started() >= 1
            && try_get(&target, rec_gvr.clone(), Some("default"), "a-inst")
                .await
                .is_some()
    })
    .await;
    let tgt_a = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD A");
    // Recreate the source CRD: new uid, new instance.
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    let crd_b = source.create_json(crd_gvr_t(), None, &crd_body).await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        rec_gvr.clone(),
        Some("default"),
        &cr_body("rec.example.io", "Rec", "b-inst", &json!({})),
    )
    .await;
    assert_eq!(
        tgt_proxy.pre_delay_done(),
        0,
        "source changed before the repair drain"
    );
    let _ = once
        .await
        .expect("join --once")
        .expect("--once with a CRD-recreating repair");

    let now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("replacement target CRD");
    assert_ne!(uid_of(&now), uid_of(&tgt_a), "old incarnation replaced");
    assert_eq!(source_uid_tag(&now), Some(uid_of(&crd_b)));
    assert!(
        try_get(&target, rec_gvr.clone(), Some("default"), "b-inst")
            .await
            .is_some(),
        "the recreated CRD's collection must be reconciled before --once completes"
    );
    assert!(
        try_get(&target, rec_gvr, Some("default"), "a-inst")
            .await
            .is_none()
    );
    assert_verify_equal(&src, &tgt, "after CRD-recreating --once repair").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R6 regression tests (R6 P1-5, P1-6; P1-1 is unit-tested in
// `target.rs`, P1-2/P1-3/P1-4 in `engine_r6_tests.rs`)
// ---------------------------------------------------------------------------

/// Shared `--once` setup: CRD `<plural>.<group>` owned by Namespace
/// `<owner_ns>` with instance `a-inst`; Phase 3 is held open by a slow
/// configmap write while the CRD's owner repair waits in the deferred
/// queue. Returns the running `--once` task once Phase 3 synced `a-inst`.
async fn once_with_deferred_crd_repair(
    source: &TestCluster,
    target: &TestCluster,
    proxy: &SourceTripwireProxy,
    tgt_proxy: &SourceTripwireProxy,
    def: &CrdSpecDef,
    owner_ns: &str,
) -> (
    Value,
    JoinHandle<Result<rk_shadow_mirror::SyncSummary, rk_shadow_mirror::MirrorError>>,
) {
    let _ = create_ns(source, "default").await;
    let owner = create_ns(source, owner_ns).await;
    let crd_name = format!("{}.{}", def.plural, def.group);
    let gvr = GroupVersionResource::new(def.group, "v1", def.plural);
    let mut crd_body = build_crd_json(def);
    set_nested(
        &mut crd_body,
        "metadata",
        "ownerReferences",
        json!([{"apiVersion": "v1", "kind": "Namespace", "name": owner_ns,
            "uid": uid_of(&owner)}]),
    );
    let _ = source.create_json(crd_gvr_t(), None, &crd_body).await;
    let _ = wait_crd_established_on(source, &crd_name).await;
    let _ = create_eventually(
        source,
        gvr.clone(),
        Some("default"),
        &cr_body(def.group, def.kind, "a-inst", &json!({})),
    )
    .await;
    let _ = create_cm(source, "default", "slow", json!({})).await;
    tgt_proxy.pre_delay_next(
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        false,
        Duration::from_millis(4000),
    );
    let (once_src, once_tgt) = (ro_source(&proxy.url), target_client(&tgt_proxy.url));
    let once = tokio::spawn(async move {
        MirrorEngine::new(once_src, once_tgt, fast_cfg())
            .sync_once()
            .await
    });
    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.pre_delay_started() >= 1
            && try_get(target, gvr.clone(), Some("default"), "a-inst")
                .await
                .is_some()
    })
    .await;
    (crd_body, once)
}

// R6 P1-5 -------------------------------------------------------------------

/// `--once`: the source CRD is recreated (B) after Phase 3 synced A's
/// collection. The deferred CRD repair drains + deletes target A; right
/// after that, a concurrent creator wins the name with a target CRD already
/// annotated with B's source uid, so the repair's create gets `409
/// AlreadyExists`, restarts provenance validation and ADOPTS it (`Kept`). B's CR collection must
/// still be reconciled before `--once` completes.
#[tokio::test]
async fn r6_p1_5_once_crd_repair_409_kept_after_drain_reconciles_collection() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let kepts = simple_crd("kept.example.io", "kepts", "kept", "Kept");
    let crd_name = "kepts.kept.example.io";
    let kept_gvr = GroupVersionResource::new("kept.example.io", "v1", "kepts");
    let (crd_body, once) =
        once_with_deferred_crd_repair(&source, &target, &proxy, &tgt_proxy, &kepts, "kp-own").await;
    let tgt_a = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD A");

    // Recreate the source CRD: new uid, new instance.
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    let crd_b = source.create_json(crd_gvr_t(), None, &crd_body).await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        kept_gvr.clone(),
        Some("default"),
        &cr_body("kept.example.io", "Kept", "b-inst", &json!({})),
    )
    .await;

    // After the drain deleted target A, a concurrent creator wins the
    // name: the repair's CRD create gets `409 AlreadyExists`, and the
    // target CRD now holding the name is annotated with B's source uid.
    let mut adopted_body = build_crd_json(&kepts);
    set_nested(
        &mut adopted_body,
        "metadata",
        "annotations",
        json!({rk_shadow_mirror::SOURCE_UID_ANNOTATION: uid_of(&crd_b)}),
    );
    let adopted_uid = Arc::new(Mutex::new(None::<String>));
    let adopted_w = Arc::clone(&adopted_uid);
    let admin = target.admin.clone();
    let hook: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let ctx = RequestContext::default();
            let crd_ref = ObjectRef::cluster(crd_gvr_t(), crd_name);
            assert!(
                admin
                    .get(&ctx, &crd_ref, &GetOptions::default())
                    .await
                    .is_err_and(|e| e.is_not_found()),
                "target CRD A must be drained + deleted before the create"
            );
            let raw = admin
                .create(
                    &ctx,
                    &CollectionRef::new(crd_gvr_t(), NamespaceScope::Cluster),
                    EncodedBody::new(
                        ContentFormat::Json,
                        serde_json::to_vec(&adopted_body).expect("enc"),
                    ),
                    &CreateOptions::default(),
                )
                .await
                .expect("create adopted target CRD");
            let created: Value = serde_json::from_slice(raw.body.as_slice()).expect("decode");
            *lock(&adopted_w) = Some(uid_of(&created));
        })
    });
    tgt_proxy.add_write_fault(
        Method::POST,
        CRD_LIST_PATH,
        1,
        status_json(
            409,
            "AlreadyExists",
            &format!("customresourcedefinitions \"{crd_name}\" already exists"),
        ),
        Some(hook),
    );
    assert_eq!(
        tgt_proxy.pre_delay_done(),
        0,
        "source changed before the repair drain"
    );

    let _ = once
        .await
        .expect("join --once")
        .expect("--once with a 409 -> Kept CRD repair");
    assert_eq!(tgt_proxy.write_fault_hits(), 1, "the create got 409");
    assert!(
        !target_deletes(&tgt_proxy, crd_name).is_empty(),
        "the drain deleted A: {:?}",
        tgt_proxy.non_get_requests()
    );
    let adopted_uid = lock(&adopted_uid).clone().expect("adopted CRD created");
    let now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("adopted target CRD");
    assert_ne!(uid_of(&now), uid_of(&tgt_a), "old incarnation drained");
    assert_eq!(
        uid_of(&now),
        adopted_uid,
        "the 409 retry adopted (Kept) the existing incarnation"
    );
    assert_eq!(source_uid_tag(&now), Some(uid_of(&crd_b)));
    assert!(
        try_get(&target, kept_gvr.clone(), Some("default"), "b-inst")
            .await
            .is_some(),
        "a Kept CRD repair must reconcile its collection before --once completes"
    );
    assert!(
        try_get(&target, kept_gvr, Some("default"), "a-inst")
            .await
            .is_none()
    );
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&tgt_proxy.url),
        "after 409 -> Kept --once repair",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R6 P1-6 -------------------------------------------------------------------

/// `--once`: the deferred CRD repair's source `GET` returns incarnation B
/// (delivered late); meanwhile the source CRD is recreated as C (or simply
/// deleted). `mirror_crd` proves B stale — which must never be reported as
/// success with the divergent target A left behind: the repair re-reads
/// the source and reconciles C (its instance mirrored), or, on `404`,
/// tears target A down.
#[tokio::test]
async fn r6_p1_6_once_stale_crd_repair_rereads_source_and_never_succeeds_divergent() {
    for recreate in [true, false] {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let stales = simple_crd("stale.example.io", "stales", "stale", "Stale");
        let crd_name = "stales.stale.example.io";
        let stale_gvr = GroupVersionResource::new("stale.example.io", "v1", "stales");
        let (crd_body, once) =
            once_with_deferred_crd_repair(&source, &target, &proxy, &tgt_proxy, &stales, "st-own")
                .await;
        let tgt_a = target
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .expect("target CRD A");
        // Source A -> B before the repair runs.
        source.delete(crd_gvr_t(), None, crd_name).await;
        wait_source_crd_gone(&source, crd_name).await;
        let _crd_b = source.create_json(crd_gvr_t(), None, &crd_body).await;
        let _ = wait_crd_established_on(&source, crd_name).await;
        // The repair's source GET (B) is delivered late; B -> C meanwhile.
        proxy.delay_next_list(
            &format!("{CRD_LIST_PATH}/{crd_name}"),
            Duration::from_millis(4000),
        );
        assert_eq!(
            tgt_proxy.pre_delay_done(),
            0,
            "the stale-read delay was armed before the repair"
        );
        wait_until(Duration::from_secs(15), || async {
            proxy.delay_started() >= 1
        })
        .await;
        source.delete(crd_gvr_t(), None, crd_name).await;
        wait_source_crd_gone(&source, crd_name).await;
        let crd_c = if recreate {
            let crd_c = source.create_json(crd_gvr_t(), None, &crd_body).await;
            let _ = wait_crd_established_on(&source, crd_name).await;
            let _ = create_eventually(
                &source,
                stale_gvr.clone(),
                Some("default"),
                &cr_body("stale.example.io", "Stale", "c-inst", &json!({})),
            )
            .await;
            Some(crd_c)
        } else {
            None
        };
        assert_eq!(proxy.delay_done(), 0, "the delivered repair GET is stale");

        let label = format!("recreate: {recreate}");
        let _ = once
            .await
            .expect("join --once")
            .unwrap_or_else(|e| panic!("{label}: --once after a stale CRD repair: {e}"));
        assert_eq!(proxy.delay_done(), 1, "{label}");
        let now = target.get_json(crd_gvr_t(), None, crd_name).await;
        match crd_c {
            Some(crd_c) => {
                let now = now.expect("target CRD C");
                assert_ne!(uid_of(&now), uid_of(&tgt_a), "{label}: A replaced");
                assert_eq!(
                    source_uid_tag(&now),
                    Some(uid_of(&crd_c)),
                    "{label}: the CURRENT source incarnation is mirrored"
                );
                assert!(
                    try_get(&target, stale_gvr.clone(), Some("default"), "c-inst")
                        .await
                        .is_some(),
                    "{label}: C's collection reconciled"
                );
            }
            None => assert!(
                now.is_none(),
                "{label}: the removed source CRD's target A must be torn down"
            ),
        }
        assert!(
            try_get(&target, stale_gvr.clone(), Some("default"), "a-inst")
                .await
                .is_none(),
            "{label}"
        );
        assert_verify_equal(
            &ro_source(&proxy.url),
            &target_client(&tgt_proxy.url),
            &label,
        )
        .await;
        assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// Astra R7 regression tests fixed in R8 (P1-2, P1-3 "after the final empty
// instance page", P1-4, P1-5; P1-1 / P1-3 "before the first pin check" are
// white-box tested in `engine_r8_tests.rs`)
// ---------------------------------------------------------------------------

fn with_source_uid(mut body: Value, src_uid: &str) -> Value {
    set_nested(
        &mut body,
        "metadata",
        "annotations",
        json!({rk_shadow_mirror::SOURCE_UID_ANNOTATION: src_uid}),
    );
    body
}

async fn admin_get(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    name: &str,
) -> Option<Value> {
    let raw = admin
        .get(
            &RequestContext::default(),
            &obj_ref(gvr, namespace, name),
            &GetOptions::default(),
        )
        .await
        .ok()?;
    serde_json::from_slice(raw.body.as_slice()).ok()
}

/// Creates `body` through `admin`, retrying while the collection is not
/// yet served.
async fn admin_create_eventually(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    namespace: Option<&str>,
    body: &Value,
) -> Value {
    let scope = match namespace {
        Some(ns) => NamespaceScope::Namespaced(ns.to_owned()),
        None => NamespaceScope::Cluster,
    };
    let col = CollectionRef::new(gvr, scope);
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let bytes = serde_json::to_vec(body).expect("encode json");
        match admin
            .create(
                &RequestContext::default(),
                &col,
                EncodedBody::new(ContentFormat::Json, bytes),
                &CreateOptions::default(),
            )
            .await
        {
            Ok(raw) => return serde_json::from_slice(raw.body.as_slice()).expect("decode"),
            Err(e) => {
                assert!(
                    Instant::now() < deadline,
                    "create {body} never succeeded: {e}"
                );
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    }
}

/// Hook replacing target CRD `crd_name` (incarnation A, drained or
/// terminating) — once A is gone — with a DIFFERENT incarnation B —
/// annotated with an unrelated source uid and holding instance `b-inst` —
/// and recording B's uid in `swapped`.
fn swap_target_crd_hook(
    admin: RemoteClient,
    crd_name: &'static str,
    crd_b: Value,
    inst_gvr: GroupVersionResource,
    inst_b: Value,
    swapped: Arc<Mutex<Option<String>>>,
) -> DeleteHook {
    Box::new(move || {
        Box::pin(async move {
            // A may already be terminating (or gone): the outcome is ignored.
            let _deleted = admin
                .delete(
                    &RequestContext::default(),
                    &ObjectRef::cluster(crd_gvr_t(), crd_name),
                    &DeleteOptions::default(),
                )
                .await;
            let deadline = Instant::now() + Duration::from_secs(10);
            while admin_get(&admin, crd_gvr_t(), None, crd_name)
                .await
                .is_some()
            {
                assert!(Instant::now() < deadline, "target CRD A never removed");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let created = admin_create_eventually(&admin, crd_gvr_t(), None, &crd_b).await;
            let _ = admin_create_eventually(&admin, inst_gvr, Some("default"), &inst_b).await;
            *lock(&swapped) = Some(uid_of(&created));
        })
    })
}

// R8 P1-2 -------------------------------------------------------------------

/// `--once`: the source CRD is DELETED after Phase 3 synced its collection,
/// so the deferred CRD repair's very first source `GET` is a `404`. It must
/// take the confirmed-removal path (observe target -> recheck source ->
/// pinned teardown): target CRD A and its instance are torn down instead of
/// `--once` succeeding with stale target state left behind.
#[tokio::test]
async fn r8_p1_2_once_initial_deferred_repair_404_tears_down_target_crd() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let gones = simple_crd("gone.example.io", "gones", "gone", "Gone");
    let crd_name = "gones.gone.example.io";
    let gone_gvr = GroupVersionResource::new("gone.example.io", "v1", "gones");
    let (_crd_body, once) =
        once_with_deferred_crd_repair(&source, &target, &proxy, &tgt_proxy, &gones, "gn-own").await;
    let _tgt_a = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD A");

    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    assert_eq!(
        tgt_proxy.pre_delay_done(),
        0,
        "the source CRD was removed before the deferred repair's first GET"
    );

    let _ = once
        .await
        .expect("join --once")
        .expect("--once with an initial-404 CRD repair");
    assert!(
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none(),
        "the removed source CRD's target CRD must be torn down"
    );
    assert!(
        try_get(&target, gone_gvr, Some("default"), "a-inst")
            .await
            .is_none(),
        "its instances must be torn down"
    );
    assert!(
        !target_deletes(&tgt_proxy, &format!("customresourcedefinitions/{crd_name}")).is_empty(),
        "the target CRD was deleted by the repair: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&tgt_proxy.url),
        "after initial-404 --once repair",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R8 P1-3 (after the final empty instance page) -----------------------------

/// `--once` orphan pass: target CRD A (source CRD gone) is drained; after
/// the final EMPTY instance page — right before the uid-pinned CRD `DELETE`
/// reaches the server — A is replaced by B (unrelated source uid, with an
/// instance). The teardown reports `Replaced` (never `NotDeleted`), so the
/// CRD pass relists and tears down the orphan B instead of finishing with B
/// still present.
#[tokio::test]
async fn r8_p1_3_replacement_after_final_empty_page_relists_and_removes_orphan() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let swaps = simple_crd("swap.example.io", "swaps", "swap", "Swap");
    let crd_name = "swaps.swap.example.io";
    let swap_gvr = GroupVersionResource::new("swap.example.io", "v1", "swaps");
    let crd_a = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&swaps), "src-a-gone"),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let _ = create_eventually(
        &target,
        swap_gvr.clone(),
        Some("default"),
        &cr_body("swap.example.io", "Swap", "a-inst", &json!({})),
    )
    .await;

    let swapped = Arc::new(Mutex::new(None::<String>));
    tgt_proxy.before_next(
        Method::DELETE,
        &format!("{CRD_LIST_PATH}/{crd_name}"),
        swap_target_crd_hook(
            target.admin.clone(),
            crd_name,
            with_source_uid(build_crd_json(&swaps), "src-b-other"),
            swap_gvr.clone(),
            cr_body("swap.example.io", "Swap", "b-inst", &json!({})),
            Arc::clone(&swapped),
        ),
    );

    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("--once with a replacement after the final empty page");
    assert_eq!(tgt_proxy.hooks_fired(), 1, "the swap ran");
    let b_uid = lock(&swapped).clone().expect("B created");
    assert_ne!(b_uid, uid_of(&crd_a));
    assert!(
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none(),
        "the orphan replacement B must be relisted and torn down, not left behind"
    );
    assert!(
        try_get(&target, swap_gvr, Some("default"), "b-inst")
            .await
            .is_none()
    );
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&tgt_proxy.url),
        "after replacement at the final CRD DELETE",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R8 P1-4 -------------------------------------------------------------------

/// Non-watch source CRD `LIST`s seen by `state` (CRD relists).
fn crd_relists(state: &ProxyState) -> usize {
    lock(&state.request_log)
        .iter()
        .filter(|r| r.starts_with(&format!("GET {CRD_LIST_PATH}?")) && !r.contains("watch=true"))
        .count()
}

/// Live mode with periodic reconciliation DISABLED: the live source CRD
/// `DELETED` event tears down target CRD A (already terminating on target,
/// held by a target instance finalizer). After A's collection watcher was
/// stopped, while the drain strips that instance, A finishes and is
/// replaced by B (unrelated source uid, with an instance): the drain
/// reports `Replaced`. That outcome reaches the control loop, which relists
/// CRDs IMMEDIATELY and removes the orphan B — instead of advancing the
/// watch cursor and leaving B behind forever.
#[tokio::test]
async fn r8_p1_4_live_delete_replaced_triggers_immediate_crd_relist() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let lives = simple_crd("live.example.io", "lives", "live", "Live");
    let crd_name = "lives.live.example.io";
    let live_gvr = GroupVersionResource::new("live.example.io", "v1", "lives");
    let lives_path = "/apis/live.example.io/v1/lives";
    let src_crd = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&lives))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;

    let cfg = fast_cfg();
    assert!(
        cfg.reconcile_interval.is_none(),
        "periodic reconciliation disabled"
    );
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| crd_established(&c) && source_uid_tag(&c) == Some(uid_of(&src_crd)))
    })
    .await;
    let crd_a = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD A");

    // Target A is terminating, held by a target instance's finalizer, so
    // the source CRD's terminating `MODIFIED` event is a no-op and the live
    // `DELETED` event drives the teardown.
    let _ = create_eventually(
        &target,
        live_gvr.clone(),
        Some("default"),
        &cr_body(
            "live.example.io",
            "Live",
            "t-fin",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;
    target.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| is_terminating(&c))
    })
    .await;
    // The source collection's own watcher never relists / prunes meanwhile.
    proxy.add_fault(lives_path, false, usize::MAX, 503);
    proxy.add_fault(lives_path, true, usize::MAX, 503);

    // While the drain strips `t-fin`, A finishes and B replaces it.
    let swapped = Arc::new(Mutex::new(None::<String>));
    let swap = swap_target_crd_hook(
        target.admin.clone(),
        crd_name,
        with_source_uid(build_crd_json(&lives), "src-b-other"),
        live_gvr.clone(),
        cr_body("live.example.io", "Live", "b-inst", &json!({})),
        Arc::clone(&swapped),
    );
    let relists_at_swap = Arc::new(AtomicUsize::new(usize::MAX));
    let (src_state, relists_w) = (Arc::clone(&proxy.state), Arc::clone(&relists_at_swap));
    let hook: DeleteHook = Box::new(move || {
        Box::pin(async move {
            relists_w.store(crd_relists(&src_state), Ordering::SeqCst);
            swap().await;
        })
    });
    tgt_proxy.after_next(
        Method::PUT,
        "/apis/live.example.io/v1/namespaces/default/lives/t-fin",
        hook,
    );
    let relists_before = crd_relists(&proxy.state);
    source.delete(crd_gvr_t(), None, crd_name).await;

    wait_until(Duration::from_secs(20), || async {
        tgt_proxy.hooks_fired() == 1
            && target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
            && try_get(&target, live_gvr.clone(), Some("default"), "b-inst")
                .await
                .is_none()
    })
    .await;
    let b_uid = lock(&swapped).clone().expect("B created");
    assert_ne!(b_uid, uid_of(&crd_a), "B replaced A during the teardown");
    let at_swap = relists_at_swap.load(Ordering::SeqCst);
    assert_eq!(
        at_swap, relists_before,
        "the teardown ran from the live DELETED event (no CRD relist before the swap)"
    );
    assert!(
        crd_relists(&proxy.state) > at_swap,
        "the Replaced outcome triggered an immediate CRD relist"
    );
    proxy.clear_faults();
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&tgt_proxy.url),
        "after live Replaced teardown",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R8 P1-5 -------------------------------------------------------------------

/// A legacy (unannotated) target PVC differs from source in the immutable
/// `spec.accessModes`: the real `rk-apiserver` rejects the update with its
/// PVC immutable-spec diagnostic, which is classified as an immutable-field
/// rejection, so `--once` converges by delete + recreate instead of
/// looping on `422`.
#[tokio::test]
async fn r8_p1_5_legacy_pvc_access_modes_change_converges_by_replacement() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let pvc_gvr = GroupVersionResource::core_v1("persistentvolumeclaims");
    let pvc = |mode: &str| {
        json!({"apiVersion": "v1", "kind": "PersistentVolumeClaim",
            "metadata": {"name": "data", "namespace": "default"},
            "spec": {"accessModes": [mode],
                "resources": {"requests": {"storage": "1Gi"}}}})
    };
    let src_pvc = source
        .create_json(pvc_gvr.clone(), Some("default"), &pvc("ReadWriteMany"))
        .await;
    let legacy = target
        .create_json(pvc_gvr.clone(), Some("default"), &pvc("ReadWriteOnce"))
        .await;
    assert_eq!(source_uid_tag(&legacy), None, "legacy target PVC");

    // The real server's rejection of the accessModes change is classified.
    let mut changed = legacy.clone();
    set_nested(
        &mut changed,
        "spec",
        "accessModes",
        json!(["ReadWriteMany"]),
    );
    let err = target
        .admin
        .update(
            &RequestContext::default(),
            &obj_ref(pvc_gvr.clone(), Some("default"), "data"),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&changed).expect("enc"),
            ),
            &UpdateOptions::default(),
        )
        .await
        .expect_err("accessModes are immutable");
    assert!(err.is_invalid(), "{err}");
    let pvc_res = rk_shadow_mirror::DiscoveredResource {
        gvr: pvc_gvr.clone(),
        kind: "PersistentVolumeClaim".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    assert!(
        rk_shadow_mirror::is_immutable_field_rejection_for(&pvc_res, &err),
        "rk-apiserver's PVC immutable diagnostic must be classified: {err}"
    );

    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&target.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("--once converges on an immutable PVC spec change");
    let now = target
        .get_json(pvc_gvr, Some("default"), "data")
        .await
        .expect("target PVC");
    assert_ne!(
        uid_of(&now),
        uid_of(&legacy),
        "legacy PVC replaced (delete + recreate)"
    );
    assert_eq!(
        now.pointer("/spec/accessModes"),
        Some(&json!(["ReadWriteMany"]))
    );
    assert_eq!(source_uid_tag(&now), Some(uid_of(&src_pvc)));
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&target.url),
        "after legacy PVC replacement",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R8 regression tests fixed in R9 (P1-1, P1-2, P1-4, P1-5; P1-3 is
// white-box tested against real apiservers in `engine_r9_tests.rs` and P1-5's
// full `validate_pod_update` matrix in `target.rs`)
// ---------------------------------------------------------------------------

// R9 P1-1 -------------------------------------------------------------------

/// When a uid-pinned CRD `DELETE` returns `409 Conflict` (e.g., optimistic
/// concurrency retry exhaustion) while the pinned CRD incarnation A STILL
/// holds the name on target, `teardown_target_crd` must return a retryable
/// `Err(...)` instead of `Ok(NotDeleted)`: `--once` must NOT succeed with
/// orphan CRD A left behind, and retrying once the `409` clears must remove A.
#[tokio::test]
async fn r9_p1_1_crd_delete_409_while_pinned_uid_present_errors_and_retries() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let stuck = simple_crd("r9p11.example.io", "stucks", "stuck", "Stuck");
    let crd_name = "stucks.r9p11.example.io";
    let stuck_gvr = GroupVersionResource::new("r9p11.example.io", "v1", "stucks");
    let crd_a = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&stuck), "src-a-gone"),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let _ = create_eventually(
        &target,
        stuck_gvr.clone(),
        Some("default"),
        &cr_body("r9p11.example.io", "Stuck", "a-inst", &json!({})),
    )
    .await;

    // Inject persistent 409 Conflict on CRD DELETE while CRD A still holds the name.
    tgt_proxy.add_write_fault(
        Method::DELETE,
        &format!("{CRD_LIST_PATH}/{crd_name}"),
        usize::MAX,
        status_json(
            409,
            "Conflict",
            &format!("optimistic concurrency conflict deleting {crd_name}"),
        ),
        None,
    );

    let err = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect_err("unconfirmed 409 DELETE while pinned CRD A still exists must error, not succeed");
    assert!(
        tgt_proxy.write_fault_hits() >= 1,
        "the 409 fault on CRD DELETE was hit"
    );
    assert!(
        err.message().contains("still present"),
        "expected retryable teardown error, got: {err}"
    );
    let still = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("CRD A still present while DELETE returns 409");
    assert_eq!(uid_of(&still), uid_of(&crd_a));

    // Once the transient 409 clears, retrying `--once` tears down A cleanly.
    tgt_proxy.clear_write_faults();
    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("retry after 409 clears succeeds");
    assert!(
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none(),
        "orphan CRD A removed on retry"
    );
    assert!(
        try_get(&target, stuck_gvr, Some("default"), "a-inst")
            .await
            .is_none()
    );
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&tgt_proxy.url),
        "after 409 CRD delete recovery",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R9 P1-2 -------------------------------------------------------------------

/// `--once` deferred CRD repair after a source `404`:
/// 1. `repair_crd_once` observes target CRD A (`GET` #1) and rechecks source (`404`);
/// 2. target CRD A vanishes before `teardown_target_crd`'s `resolve_crd_pin`
///    (`GET` #2 -> `PinState::Missing`), entering `forget_missing_crd`;
/// 3. live replacement source CRD B (and instance `b-inst`) appears before
///    `forget_missing_crd`'s fresh source `GET`;
/// 4. `forget_missing_crd` propagates the observed source `Value` back into
///    `repair_crd_once`, so `--once` mirrors B and `b-inst` instead of
///    discarding B and exiting successfully.
#[tokio::test]
async fn r9_p1_2_forget_missing_crd_live_source_replacement_mirrors_in_once() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let repls = simple_crd("r9p12.example.io", "repls", "repl", "Repl");
    let crd_name = "repls.r9p12.example.io";
    let repl_gvr = GroupVersionResource::new("r9p12.example.io", "v1", "repls");
    let crd_path = format!("{CRD_LIST_PATH}/{crd_name}");
    let (crd_body, once) =
        once_with_deferred_crd_repair(&source, &target, &proxy, &tgt_proxy, &repls, "p12-own")
            .await;
    let tgt_a = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD A");

    // Delete source CRD A so the deferred repair starts with a source `404`.
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;

    // Hook 1: right after `repair_crd_once` observes target CRD A (target GET #1),
    // finalize target CRD A so `resolve_crd_pin` (target GET #2) sees `PinState::Missing`.
    let tgt_admin = target.admin.clone();
    let hook1: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let _deleted = tgt_admin
                .delete(
                    &RequestContext::default(),
                    &ObjectRef::cluster(crd_gvr_t(), crd_name),
                    &DeleteOptions::default(),
                )
                .await;
            let deadline = Instant::now() + Duration::from_secs(10);
            while admin_get(&tgt_admin, crd_gvr_t(), None, crd_name)
                .await
                .is_some()
            {
                assert!(Instant::now() < deadline, "target CRD A never vanished");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
    });
    tgt_proxy.after_next(Method::GET, &crd_path, hook1);

    // Hook 2: right after `resolve_crd_pin` gets `404` (`PinState::Missing`,
    // target GET #2), create live replacement source CRD B + `b-inst` BEFORE
    // `forget_missing_crd`'s fresh source GET runs.
    let src_admin = source.admin.clone();
    let src_b_uid = Arc::new(Mutex::new(None::<String>));
    let src_b_uid_w = Arc::clone(&src_b_uid);
    let crd_b_body = crd_body.clone();
    let repl_gvr_h = repl_gvr.clone();
    let hook2: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let created = admin_create_eventually(&src_admin, crd_gvr_t(), None, &crd_b_body).await;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if admin_get(&src_admin, crd_gvr_t(), None, crd_name)
                    .await
                    .is_some_and(|c| crd_established(&c))
                {
                    break;
                }
                assert!(Instant::now() < deadline, "source CRD B never established");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let _ = admin_create_eventually(
                &src_admin,
                repl_gvr_h,
                Some("default"),
                &cr_body("r9p12.example.io", "Repl", "b-inst", &json!({})),
            )
            .await;
            *lock(&src_b_uid_w) = Some(uid_of(&created));
        })
    });
    tgt_proxy.after_next(Method::GET, &crd_path, hook2);

    assert_eq!(
        tgt_proxy.pre_delay_done(),
        0,
        "hooks armed before deferred CRD repair ran"
    );

    let _ = once
        .await
        .expect("join --once")
        .expect("--once mirrors replacement CRD B observed by forget_missing_crd");
    assert_eq!(
        tgt_proxy.hooks_fired(),
        2,
        "both target GET hooks fired (observed -> Missing -> source B)"
    );
    let src_b_uid = lock(&src_b_uid).clone().expect("source CRD B created");
    let tgt_b = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("replacement CRD B must be mirrored on target, never discarded");
    assert_ne!(uid_of(&tgt_b), uid_of(&tgt_a), "new target incarnation B");
    assert_eq!(
        source_uid_tag(&tgt_b).as_deref(),
        Some(src_b_uid.as_str()),
        "target CRD mirrors replacement source CRD B"
    );
    assert!(
        try_get(&target, repl_gvr.clone(), Some("default"), "b-inst")
            .await
            .is_some(),
        "replacement CRD B's instance b-inst must be mirrored before --once exits"
    );
    assert!(
        try_get(&target, repl_gvr, Some("default"), "a-inst")
            .await
            .is_none(),
        "old instance a-inst is gone"
    );
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&tgt_proxy.url),
        "after forget_missing_crd observed replacement source CRD B",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R9 P1-4 -------------------------------------------------------------------

/// Against a real `rk-apiserver`: when a target Pod differs in an immutable
/// field (legacy `422` path OR stale-incarnation replacement path) AND the
/// desired Pod carries non-empty `spec.ephemeralContainers`, the mirror must
/// NOT delete the existing target Pod (since Pod CREATE rejects
/// `spec.ephemeralContainers`): the existing Pod is preserved intact and the
/// apply reports `MirrorErrorKind::Incomplete`.
#[tokio::test]
async fn r9_p1_4_ephemeral_containers_pod_preserves_existing_target_pod() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let pod_gvr = GroupVersionResource::core_v1("pods");
    let pod_res = rk_shadow_mirror::DiscoveredResource {
        gvr: pod_gvr.clone(),
        kind: "Pod".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    let tgt = target_client(&tgt_proxy.url);
    let metrics = Arc::new(rk_shadow_mirror::MirrorMetrics::default());

    let pod_body = |name: &str, restart_policy: &str, containers: Value| {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": name, "namespace": "default"},
            "spec": {
                "restartPolicy": restart_policy,
                "containers": containers,
            }
        })
    };

    // Case 1: legacy (unannotated) target Pod hitting immutable-field 422 on UPDATE.
    let legacy = target
        .create_json(
            pod_gvr.clone(),
            Some("default"),
            &pod_body(
                "eph-legacy",
                "Always",
                json!([{"name": "c1", "image": "busybox:1.36"}]),
            ),
        )
        .await;
    assert_eq!(source_uid_tag(&legacy), None, "legacy target Pod");

    // Verify directly that real rk-apiserver rejects the update as an
    // immutable-field 422 (so without the R9 P1-4 guard, apply_object would
    // delete `eph-legacy` and then fail CREATE on `spec.ephemeralContainers`).
    let mut probe_update = legacy.clone();
    set_nested(&mut probe_update, "spec", "restartPolicy", json!("Never"));
    set_nested(
        &mut probe_update,
        "spec",
        "ephemeralContainers",
        json!([{"name": "dbg", "image": "busybox:1.36"}]),
    );
    let probe_err = target
        .admin
        .update(
            &RequestContext::default(),
            &obj_ref(pod_gvr.clone(), Some("default"), "eph-legacy"),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&probe_update).expect("enc"),
            ),
            &UpdateOptions::default(),
        )
        .await
        .expect_err("real rk-apiserver rejects immutable Pod update");
    assert!(probe_err.is_invalid(), "{probe_err}");
    assert!(
        rk_shadow_mirror::is_immutable_field_rejection_for(&pod_res, &probe_err),
        "real Pod 422 is classified as immutable: {probe_err}"
    );

    let mut desired_legacy = with_source_uid(
        pod_body(
            "eph-legacy",
            "Never",
            json!([{"name": "c1", "image": "busybox:1.36"}]),
        ),
        "src-eph-1",
    );
    set_nested(
        &mut desired_legacy,
        "spec",
        "ephemeralContainers",
        json!([{"name": "dbg", "image": "busybox:1.36"}]),
    );

    let err = tgt
        .apply_object(&pod_res, &desired_legacy, true, &metrics)
        .await
        .expect_err("desired Pod with ephemeralContainers must not delete legacy target Pod");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(
        target_deletes(&tgt_proxy, "/pods/eph-legacy").is_empty(),
        "must never DELETE existing Pod: {:?}",
        tgt_proxy.non_get_requests()
    );
    let preserved = target
        .get_json(pod_gvr.clone(), Some("default"), "eph-legacy")
        .await
        .expect("legacy target Pod must still exist intact");
    assert_eq!(uid_of(&preserved), uid_of(&legacy));
    assert_eq!(
        preserved.pointer("/metadata/resourceVersion"),
        legacy.pointer("/metadata/resourceVersion")
    );

    // Case 2: tracked (annotated) target Pod whose source UID changed (`needs_replacement`).
    let tracked = target
        .create_json(
            pod_gvr.clone(),
            Some("default"),
            &with_source_uid(
                pod_body(
                    "eph-tracked",
                    "Always",
                    json!([{"name": "c1", "image": "busybox:1.36"}]),
                ),
                "src-old",
            ),
        )
        .await;
    let mut desired_tracked = with_source_uid(
        pod_body(
            "eph-tracked",
            "Always",
            json!([{"name": "c1", "image": "busybox:1.36"}]),
        ),
        "src-new",
    );
    set_nested(
        &mut desired_tracked,
        "spec",
        "ephemeralContainers",
        json!([{"name": "dbg", "image": "busybox:1.36"}]),
    );
    let err2 = tgt
        .apply_object(&pod_res, &desired_tracked, true, &metrics)
        .await
        .expect_err("tracked replacement with ephemeralContainers must preserve target Pod");
    assert_eq!(
        err2.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err2}"
    );
    assert!(
        target_deletes(&tgt_proxy, "/pods/eph-tracked").is_empty(),
        "must never DELETE tracked Pod: {:?}",
        tgt_proxy.non_get_requests()
    );
    let preserved2 = target
        .get_json(pod_gvr, Some("default"), "eph-tracked")
        .await
        .expect("tracked target Pod must still exist intact");
    assert_eq!(uid_of(&preserved2), uid_of(&tracked));
    tgt_proxy.shutdown().await;
}

// R9 P1-5 -------------------------------------------------------------------

/// Against a real `rk-apiserver`: a legacy (unannotated) target Pod with 1
/// container differs from a source Pod with 2 containers. The real server
/// rejects the update with `"pod updates may not add or remove containers"`,
/// which is classified in `IMMUTABLE_FIELD_DIAGNOSTICS`, so `--once` converges
/// cleanly by delete + recreate instead of looping on `422`.
#[tokio::test]
async fn r9_p1_5_legacy_pod_container_count_change_converges_by_replacement() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let pod_gvr = GroupVersionResource::core_v1("pods");
    let pod_with = |containers: Value| {
        json!({
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "web", "namespace": "default"},
            "spec": {"containers": containers}
        })
    };

    let src_pod = source
        .create_json(
            pod_gvr.clone(),
            Some("default"),
            &pod_with(json!([
                {"name": "c1", "image": "busybox:1.36"},
                {"name": "c2", "image": "busybox:1.36"},
            ])),
        )
        .await;
    let legacy = target
        .create_json(
            pod_gvr.clone(),
            Some("default"),
            &pod_with(json!([{"name": "c1", "image": "busybox:1.36"}])),
        )
        .await;
    assert_eq!(source_uid_tag(&legacy), None, "legacy target Pod");

    // Verify directly that real rk-apiserver rejects 1 -> 2 containers with
    // `"pod updates may not add or remove containers"` and it is classified.
    let mut grown = legacy.clone();
    set_nested(
        &mut grown,
        "spec",
        "containers",
        json!([
            {"name": "c1", "image": "busybox:1.36"},
            {"name": "c2", "image": "busybox:1.36"},
        ]),
    );
    let err = target
        .admin
        .update(
            &RequestContext::default(),
            &obj_ref(pod_gvr.clone(), Some("default"), "web"),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&grown).expect("enc"),
            ),
            &UpdateOptions::default(),
        )
        .await
        .expect_err("Pod updates may not add containers");
    assert!(err.is_invalid(), "{err}");
    assert!(
        err.to_string()
            .contains("pod updates may not add or remove containers"),
        "expected container-count diagnostic, got: {err}"
    );
    let pod_res = rk_shadow_mirror::DiscoveredResource {
        gvr: pod_gvr.clone(),
        kind: "Pod".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    assert!(
        rk_shadow_mirror::is_immutable_field_rejection_for(&pod_res, &err),
        "container-count 422 must be classified as immutable: {err}"
    );

    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&target.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("--once converges legacy 1-container Pod to 2-container source Pod");

    let now = target
        .get_json(pod_gvr, Some("default"), "web")
        .await
        .expect("target Pod web");
    assert_ne!(
        uid_of(&now),
        uid_of(&legacy),
        "legacy Pod replaced (delete + recreate)"
    );
    let names: Vec<&str> = now
        .pointer("/spec/containers")
        .and_then(Value::as_array)
        .expect("containers array")
        .iter()
        .filter_map(|c| c.get("name").and_then(Value::as_str))
        .collect();
    assert_eq!(names, vec!["c1", "c2"]);
    assert_eq!(source_uid_tag(&now), Some(uid_of(&src_pod)));
    assert_verify_equal(
        &ro_source(&proxy.url),
        &target_client(&target.url),
        "after legacy Pod container-count replacement",
    )
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R9 regression tests fixed in R10 (P1-1, P1-3, P1-4, P1-5; P1-2 and
// P1-3 relist-restart white-box tests live in `engine_r10_tests.rs`, and
// P1-5's resource+field diagnostic matrix in `target.rs`)
// ---------------------------------------------------------------------------

// R10 P1-1 ------------------------------------------------------------------

/// Source CRD `LIST` misses replacement CRD B while target CRD `LIST` finds
/// predecessor CRD A (with stale instance `a-inst`), and the subsequent source
/// `GET` returns B (with instance `b-inst`). `reconcile_crds_pass` must return
/// `Ok(None)` (triggering the bounded relist) instead of `continue`, so CRD B
/// is mirrored FIRST (tearing down A and draining `a-inst`) before B's
/// instances are synced — never writing `b-inst` under predecessor A!
#[tokio::test]
async fn r10_p1_1_source_list_misses_b_target_has_a_relists_and_replaces_a() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r10p11.example.io", "relists", "relist", "Relist");
    let crd_name = "relists.r10p11.example.io";
    let gvr = GroupVersionResource::new("r10p11.example.io", "v1", "relists");

    // Target holds predecessor CRD A (annotated with old source UID) + a-inst.
    let crd_a = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&def), "src-predecessor-a"),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let _ = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &cr_body("r10p11.example.io", "Relist", "a-inst", &json!({})),
    )
    .await;

    // Right AFTER the first source CRD LIST returns (empty, missing B), create
    // source CRD B + `b-inst` BEFORE `reconcile_crds_pass`'s source GET runs.
    let src_admin = source.admin.clone();
    let crd_b_body = build_crd_json(&def);
    let gvr_h = gvr.clone();
    let src_b_uid = Arc::new(Mutex::new(None::<String>));
    let src_b_uid_w = Arc::clone(&src_b_uid);
    let hook: DeleteHook = Box::new(move || {
        Box::pin(async move {
            let created = admin_create_eventually(&src_admin, crd_gvr_t(), None, &crd_b_body).await;
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if admin_get(&src_admin, crd_gvr_t(), None, crd_name)
                    .await
                    .is_some_and(|c| crd_established(&c))
                {
                    break;
                }
                assert!(Instant::now() < deadline, "source CRD B never established");
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let _ = admin_create_eventually(
                &src_admin,
                gvr_h,
                Some("default"),
                &cr_body("r10p11.example.io", "Relist", "b-inst", &json!({})),
            )
            .await;
            *lock(&src_b_uid_w) = Some(uid_of(&created));
        })
    });
    proxy.after_next(Method::GET, CRD_LIST_PATH, hook);

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("--once relists when source GET observes B over target predecessor A");

    assert_eq!(proxy.hooks_fired(), 1, "source CRD LIST hook fired");
    let src_b_uid = lock(&src_b_uid).clone().expect("source CRD B created");
    let tgt_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD B present");
    assert_ne!(
        uid_of(&tgt_now),
        uid_of(&crd_a),
        "predecessor CRD A must have been replaced by B, never left in place"
    );
    assert_eq!(
        source_uid_tag(&tgt_now).as_deref(),
        Some(src_b_uid.as_str()),
        "target CRD must be mirrored from B"
    );
    assert!(
        try_get(&target, gvr.clone(), Some("default"), "b-inst")
            .await
            .is_some(),
        "B's instance b-inst mirrored under B"
    );
    assert!(
        try_get(&target, gvr, Some("default"), "a-inst")
            .await
            .is_none(),
        "predecessor A's instance a-inst drained"
    );
    assert_verify_equal(&src, &tgt, "after R10 P1-1 CRD relist").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// R10 P1-3 ------------------------------------------------------------------

/// Live continuous mode: after a CRD, a CR instance, and a ConfigMap owned by
/// that CR instance are mirrored, the CRD watch is blacked out (`410 Gone`)
/// while BOTH source and target CRDs finalize. When the `410 Gone` relist runs,
/// `reconcile_crds_pass` evicts the vanished retained CRD via
/// `forget_vanished_crd` and routes the dependent repair so the target
/// ConfigMap drops the dead target CR UID without waiting for periodic
/// reconcile or manual intervention.
#[tokio::test]
async fn r10_p1_3_410_gone_crd_relist_evicts_both_vanished_crd_and_repairs_dependent() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;

    let def = simple_crd("r10p13.example.io", "vanishes", "vanish", "Vanish");
    let crd_name = "vanishes.r10p13.example.io";
    let gvr = GroupVersionResource::new("r10p13.example.io", "v1", "vanishes");
    let cm_gvr = GroupVersionResource::core_v1("configmaps");

    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let src_cr = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r10p13.example.io", "Vanish", "v1", &json!({})),
    )
    .await;
    let _ = source
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "cm-dep",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "r10p13.example.io/v1",
                        "kind": "Vanish",
                        "name": "v1",
                        "uid": uid_of(&src_cr),
                    }]
                },
                "data": {"k": "v"}
            }),
        )
        .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let cfg = MirrorConfig {
        reconcile_interval: None,
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start mirror");

    // Wait until CR + dependent ConfigMap are mirrored with translated target UID.
    wait_until(Duration::from_secs(10), || async {
        let Some(tgt_cr) = try_get(&target, gvr.clone(), Some("default"), "v1").await else {
            return false;
        };
        let Some(tgt_cm) = target
            .get_json(cm_gvr.clone(), Some("default"), "cm-dep")
            .await
        else {
            return false;
        };
        tgt_cm.pointer("/metadata/ownerReferences/0/uid") == Some(&json!(uid_of(&tgt_cr)))
    })
    .await;

    // Cut the CRD watch with 410 Gone, then finalize the CRD on BOTH clusters.
    proxy.set_blackout(CRD_LIST_PATH);
    source.delete(crd_gvr_t(), None, crd_name).await;
    target.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    proxy.clear_blackout();

    // The 410 Gone CRD relist must evict the vanished CRD's collection
    // mappings and route a repair to the configmaps watcher so `cm-dep`
    // strips the dead target CR UID.
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(cm_gvr.clone(), Some("default"), "cm-dep")
            .await
            .is_some_and(|cm| {
                cm.pointer("/metadata/ownerReferences")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
            })
    })
    .await;

    assert_verify_equal(&src, &tgt, "after 410 Gone CRD relist eviction").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

// R10 P1-4 ------------------------------------------------------------------

/// Against real `rk-apiserver` clusters on the default `prefer_update = false`
/// bootstrap / full-relist path:
/// 1. When an identical target Pod carrying non-empty `spec.ephemeralContainers`
///    already exists, `apply_object(..., prefer_update = false, ...)` AND
///    `MirrorEngine::sync_once()` force GET-first and converge cleanly
///    (`Unchanged`) without issuing a failing `POST` (`422`) or blocking relist.
/// 2. When an existing target Pod differs and desired carries non-empty
///    `spec.ephemeralContainers`, `prefer_update = false` still forces GET-first,
///    runs `reconcile_existing`, preserves the existing Pod (zero `DELETE` /
///    `POST`), and returns `MirrorErrorKind::Incomplete` (not `TargetApi` `422`).
#[tokio::test]
async fn r10_p1_4_ephemeral_containers_pod_get_first_on_default_prefer_update_false() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let pod_gvr = GroupVersionResource::core_v1("pods");
    let pod_res = rk_shadow_mirror::DiscoveredResource {
        gvr: pod_gvr.clone(),
        kind: "Pod".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    let tgt = target_client(&tgt_proxy.url);
    let metrics = Arc::new(rk_shadow_mirror::MirrorMetrics::default());

    // Case 1: identical target Pod already exists with ephemeralContainers.
    let src_same = source
        .seed_pod_with_ephemeral_container("eph-same", "src-eph-same", "Always", None, "dbg")
        .await;
    let tgt_same = target
        .seed_pod_with_ephemeral_container(
            "eph-same",
            "tgt-eph-same",
            "Always",
            Some("src-eph-same"),
            "dbg",
        )
        .await;

    let desired_same = with_source_uid(src_same.clone(), "src-eph-same");
    let applied = tgt
        .apply_object(&pod_res, &desired_same, false, &metrics)
        .await
        .expect(
            "prefer_update=false on identical ephemeralContainers Pod must converge via GET-first",
        );
    assert_eq!(applied.outcome, rk_shadow_mirror::ApplyOutcome::Unchanged);
    assert_eq!(applied.target_uid(), uid_of(&tgt_same));

    // Full `--once` bootstrap (default `prefer_update = false`) converges cleanly!
    let _ = MirrorEngine::new(ro_source(&proxy.url), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("--once bootstrap must not fail 422 on identical ephemeralContainers Pod");

    // Case 2: existing target Pod differs (immutable `restartPolicy` + legacy);
    // `prefer_update = false` must force GET-first, preserve the Pod (no POST,
    // no DELETE), and return `MirrorErrorKind::Incomplete`.
    let tgt_diff = target
        .seed_pod_with_ephemeral_container("eph-diff", "tgt-eph-diff", "Always", None, "dbg")
        .await;
    let mut desired_diff = with_source_uid(src_same, "src-eph-diff");
    set_nested(&mut desired_diff, "metadata", "name", json!("eph-diff"));
    set_nested(&mut desired_diff, "spec", "restartPolicy", json!("Never"));

    let err = tgt
        .apply_object(&pod_res, &desired_diff, false, &metrics)
        .await
        .expect_err("divergent ephemeralContainers Pod must return Incomplete");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "must return Incomplete from reconcile_existing, not TargetApi 422 from POST: {err}"
    );
    assert!(
        target_deletes(&tgt_proxy, "/pods/eph-diff").is_empty(),
        "existing Pod must never be deleted: {:?}",
        tgt_proxy.non_get_requests()
    );
    let preserved = target
        .get_json(pod_gvr, Some("default"), "eph-diff")
        .await
        .expect("divergent target Pod preserved");
    assert_eq!(uid_of(&preserved), uid_of(&tgt_diff));
    assert_eq!(
        preserved.pointer("/metadata/resourceVersion"),
        tgt_diff.pointer("/metadata/resourceVersion")
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R10 P1-5 ------------------------------------------------------------------

/// Against a real `rk-apiserver`: a CRD with a CEL transition rule emitting
/// `"must be less than or equal to previous value"` (even on a field named
/// `spec.activeDeadlineSeconds`!) MUST NEVER be misclassified as a Pod
/// immutable-field rejection or trigger delete-and-recreate of a legacy
/// (unannotated) custom resource.
#[tokio::test]
async fn r10_p1_5_crd_cel_transition_rule_never_deletes_legacy_cr() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;

    let crd_name = "budgets.r10p15.example.io";
    let gvr = GroupVersionResource::new("r10p15.example.io", "v1", "budgets");
    let cr_res = rk_shadow_mirror::DiscoveredResource {
        gvr: gvr.clone(),
        kind: "Budget".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    };
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": crd_name},
        "spec": {
            "group": "r10p15.example.io",
            "scope": "Namespaced",
            "names": {"plural": "budgets", "singular": "budget", "kind": "Budget"},
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "activeDeadlineSeconds": {
                                        "type": "integer",
                                        "x-kubernetes-validations": [{
                                            "rule": "self <= oldSelf",
                                            "message": "must be less than or equal to previous value"
                                        }]
                                    }
                                }
                            }
                        }
                    }
                }
            }]
        }
    });
    let _ = target.create_json(crd_gvr_t(), None, &crd).await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Legacy (unannotated) CR on target with activeDeadlineSeconds = 10.
    let legacy = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &json!({
            "apiVersion": "r10p15.example.io/v1",
            "kind": "Budget",
            "metadata": {"name": "b1", "namespace": "default"},
            "spec": {"activeDeadlineSeconds": 10}
        }),
    )
    .await;
    assert_eq!(source_uid_tag(&legacy), None, "legacy CR");

    // Verify directly that real rk-apiserver rejects raising 10 -> 20 with a
    // structured 422 carrying `"must be less than or equal to previous value"`.
    let mut raised = legacy.clone();
    set_nested(&mut raised, "spec", "activeDeadlineSeconds", json!(20));
    let probe_err = target
        .admin
        .update(
            &RequestContext::default(),
            &obj_ref(gvr.clone(), Some("default"), "b1"),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&raised).expect("enc"),
            ),
            &UpdateOptions::default(),
        )
        .await
        .expect_err("CEL transition rule rejects raising activeDeadlineSeconds");
    assert!(probe_err.is_invalid(), "{probe_err}");
    assert!(
        probe_err
            .to_string()
            .contains("must be less than or equal to previous value"),
        "expected CEL message, got: {probe_err}"
    );

    // Apply desired CR with activeDeadlineSeconds = 20: MUST fail with 422
    // without deleting or recreating the legacy CR!
    let tgt = target_client(&tgt_proxy.url);
    let metrics = Arc::new(rk_shadow_mirror::MirrorMetrics::default());
    let desired = with_source_uid(
        json!({
            "apiVersion": "r10p15.example.io/v1",
            "kind": "Budget",
            "metadata": {"name": "b1", "namespace": "default"},
            "spec": {"activeDeadlineSeconds": 20}
        }),
        "src-budget-1",
    );
    let err = tgt
        .apply_object(&cr_res, &desired, true, &metrics)
        .await
        .expect_err("CRD CEL transition rule must NOT trigger delete-and-recreate");
    assert!(
        err.client_error()
            .is_some_and(rk_client_api::ClientError::is_invalid),
        "expected 422 TargetApi error, got: {err}"
    );
    assert!(
        target_deletes(&tgt_proxy, "/budgets/b1").is_empty(),
        "legacy CR must NEVER be deleted: {:?}",
        tgt_proxy.non_get_requests()
    );
    let still = target
        .get_json(gvr, Some("default"), "b1")
        .await
        .expect("legacy CR preserved intact");
    assert_eq!(uid_of(&still), uid_of(&legacy));
    assert_eq!(
        still.pointer("/spec/activeDeadlineSeconds"),
        Some(&json!(10))
    );
    tgt_proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// Astra R10 regression tests fixed in R11 (P1-1, P1-2; P1-2, P1-3, P1-4
// white-box tests live in `engine_r11_tests.rs`, and P1-1's built-in vs.
// custom-resource classification matrix in `target.rs`)
// ---------------------------------------------------------------------------

// R11 P1-1 ------------------------------------------------------------------

/// Against a real `rk-apiserver`: a custom resource with CEL transition rules
/// emitting generic immutable diagnostics (`"may not change once set"` and
/// `"field is immutable"`) MUST propagate `422` and NEVER delete/recreate an
/// existing legacy (unannotated) CR.
#[tokio::test]
async fn r11_p1_1_cr_cel_generic_immutable_message_propagates_422_without_delete() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;

    let crd_name = "items.r11p11.example.io";
    let gvr = GroupVersionResource::new("r11p11.example.io", "v1", "items");
    let cr_res = rk_shadow_mirror::DiscoveredResource {
        gvr: gvr.clone(),
        kind: "Item".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    };
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": crd_name},
        "spec": {
            "group": "r11p11.example.io",
            "scope": "Namespaced",
            "names": {"plural": "items", "singular": "item", "kind": "Item"},
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {
                    "openAPIV3Schema": {
                        "type": "object",
                        "properties": {
                            "spec": {
                                "type": "object",
                                "properties": {
                                    "token": {
                                        "type": "string",
                                        "x-kubernetes-validations": [{
                                            "rule": "self == oldSelf",
                                            "message": "may not change once set"
                                        }]
                                    },
                                    "region": {
                                        "type": "string",
                                        "x-kubernetes-validations": [{
                                            "rule": "self == oldSelf",
                                            "message": "field is immutable"
                                        }]
                                    }
                                }
                            }
                        }
                    }
                }
            }]
        }
    });
    let _ = target.create_json(crd_gvr_t(), None, &crd).await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    let legacy = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &json!({
            "apiVersion": "r11p11.example.io/v1",
            "kind": "Item",
            "metadata": {"name": "item-1", "namespace": "default"},
            "spec": {"token": "tok-a", "region": "us-east"}
        }),
    )
    .await;
    assert_eq!(source_uid_tag(&legacy), None, "legacy CR");

    let tgt = target_client(&tgt_proxy.url);
    let metrics = Arc::new(rk_shadow_mirror::MirrorMetrics::default());

    for (field, new_val, expected_msg) in [
        ("token", "tok-b", "may not change once set"),
        ("region", "eu-west", "field is immutable"),
    ] {
        // Confirm real rk-apiserver emits the exact structured 422 message.
        let mut probe = legacy.clone();
        set_nested(&mut probe, "spec", field, json!(new_val));
        let probe_err = target
            .admin
            .update(
                &RequestContext::default(),
                &obj_ref(gvr.clone(), Some("default"), "item-1"),
                EncodedBody::new(
                    ContentFormat::Json,
                    serde_json::to_vec(&probe).expect("enc"),
                ),
                &UpdateOptions::default(),
            )
            .await
            .expect_err("CEL transition rule rejects update");
        assert!(probe_err.is_invalid(), "{probe_err}");
        assert!(
            probe_err.to_string().contains(expected_msg),
            "expected {expected_msg:?}, got: {probe_err}"
        );

        let mut desired = with_source_uid(
            json!({
                "apiVersion": "r11p11.example.io/v1",
                "kind": "Item",
                "metadata": {"name": "item-1", "namespace": "default"},
                "spec": {"token": "tok-a", "region": "us-east"}
            }),
            "src-item-1",
        );
        set_nested(&mut desired, "spec", field, json!(new_val));

        let err = tgt
            .apply_object(&cr_res, &desired, true, &metrics)
            .await
            .expect_err("CR CEL 422 must propagate and NEVER delete/recreate");
        assert!(
            err.client_error()
                .is_some_and(rk_client_api::ClientError::is_invalid),
            "expected 422 TargetApi error for {field}, got: {err}"
        );
        assert!(
            target_deletes(&tgt_proxy, "/items/item-1").is_empty(),
            "legacy CR must NEVER be deleted on {field}: {:?}",
            tgt_proxy.non_get_requests()
        );
        let still = target
            .get_json(gvr.clone(), Some("default"), "item-1")
            .await
            .expect("legacy CR preserved intact");
        assert_eq!(uid_of(&still), uid_of(&legacy));
        assert_eq!(still.pointer("/spec/token"), Some(&json!("tok-a")));
        assert_eq!(still.pointer("/spec/region"), Some(&json!("us-east")));
    }

    tgt_proxy.shutdown().await;
}

// R11 P1-2 ------------------------------------------------------------------

/// Continuous mode with real `410 Gone` CRD relist: mirrored CRD A (owning
/// dependent ConfigMap `cm-crd-dep` directly) disappears from BOTH clusters,
/// and an unannotated target CRD B takes its name before the `410 Gone` relist
/// fires. `reconcile_crds_pass` must evict retained identity A FIRST before
/// pruning orphan B so `cm-crd-dep` strips A's dead target UID cleanly.
#[tokio::test]
async fn r11_p1_2_410_relist_evicts_vanished_crd_a_before_pruning_target_b() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "default").await;

    let def = simple_crd("r11p12.example.io", "ghosts", "ghost", "Ghost");
    let crd_name = "ghosts.r11p12.example.io";
    let cm_gvr = GroupVersionResource::core_v1("configmaps");

    let src_crd_a = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = source
        .create_json(
            cm_gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {
                    "name": "cm-crd-dep",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "apiextensions.k8s.io/v1",
                        "kind": "CustomResourceDefinition",
                        "name": crd_name,
                        "uid": uid_of(&src_crd_a),
                    }]
                },
                "data": {"k": "v"}
            }),
        )
        .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let cfg = MirrorConfig {
        reconcile_interval: None,
        watch_timeout_seconds: Some(30),
        ..fast_cfg()
    };
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start mirror");

    // Wait until CRD A and `cm-crd-dep` (pointing at target CRD A UID) are mirrored.
    let tgt_crd_a_uid = {
        wait_until(Duration::from_secs(10), || {
            let target_ref = &target;
            let cm_gvr_c = cm_gvr.clone();
            async move {
                let Some(tgt_crd) = target_ref.get_json(crd_gvr_t(), None, crd_name).await else {
                    return false;
                };
                let Some(tgt_cm) = target_ref
                    .get_json(cm_gvr_c, Some("default"), "cm-crd-dep")
                    .await
                else {
                    return false;
                };
                tgt_cm.pointer("/metadata/ownerReferences/0/uid") == Some(&json!(uid_of(&tgt_crd)))
            }
        })
        .await;
        let tgt_crd = target
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .expect("target CRD A");
        uid_of(&tgt_crd)
    };

    // Hold the live CRD watch so no watch events or early relists fire while
    // CRD A vanishes on BOTH clusters and unannotated target CRD B takes its name.
    proxy.hold_watch(CRD_LIST_PATH);
    source.delete(crd_gvr_t(), None, crd_name).await;
    target.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;

    let tgt_crd_b = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    assert_ne!(uid_of(&tgt_crd_b), tgt_crd_a_uid);
    assert_eq!(source_uid_tag(&tgt_crd_b), None, "target CRD B unannotated");

    // Now force a `410 Gone` relist on the CRD watch while orphan target CRD B
    // holds the name.
    proxy.set_blackout(CRD_LIST_PATH);
    proxy.release_watch();
    wait_until(Duration::from_secs(5), || async {
        proxy.blackout_hits() > 0
    })
    .await;
    proxy.clear_blackout();

    // After the 410 Gone relist: orphan B is pruned AND retained A was evicted
    // BEFORE pruning B so `cm-crd-dep` strips A's dead target UID!
    wait_until(Duration::from_secs(5), || async {
        let crd_gone = target.get_json(crd_gvr_t(), None, crd_name).await.is_none();
        let cm_repaired = target
            .get_json(cm_gvr.clone(), Some("default"), "cm-crd-dep")
            .await
            .is_some_and(|cm| {
                cm.pointer("/metadata/ownerReferences")
                    .and_then(Value::as_array)
                    .is_none_or(Vec::is_empty)
            });
        crd_gone && cm_repaired
    })
    .await;

    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}
