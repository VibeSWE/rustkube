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

#![allow(clippy::expect_used)]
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

    /// [`Self::start`] whose ClusterIP allocator serves `cidr`.
    async fn start_with_service_cidr(addr: [u8; 4], prefix: u8) -> Self {
        let cidr = rk_apiserver::alloc::ServiceCidr::new(core::net::Ipv4Addr::from(addr), prefix)
            .expect("service cidr");
        let cluster = Self::start_bare_with(Some(cidr), false).await;
        let _ = create_ns(&cluster, "kube-system").await;
        cluster
    }

    async fn start_with_dual_stack_service_cidr(
        v4: [u8; 4],
        v4_prefix: u8,
        v6: std::net::Ipv6Addr,
        v6_prefix: u8,
    ) -> Self {
        let alloc = rk_apiserver::alloc::ServiceAllocConfig {
            primary_cidr: rk_apiserver::alloc::IpCidr::v4(core::net::Ipv4Addr::from(v4), v4_prefix)
                .expect("primary v4 cidr"),
            secondary_cidr: Some(
                rk_apiserver::alloc::IpCidr::v6(v6, v6_prefix).expect("secondary v6 cidr"),
            ),
            ..rk_apiserver::alloc::ServiceAllocConfig::default()
        };
        let cluster = Self::start_bare_with_alloc(Some(alloc), None).await;
        let _ = create_ns(&cluster, "kube-system").await;
        cluster
    }

    /// [`Self::start`] with the `NamespaceLifecycle` admission plugin, like
    /// a real cluster: a create in a missing Namespace answers `404`.
    async fn start_with_namespace_lifecycle() -> Self {
        let cluster = Self::start_bare_with(None, true).await;
        let _ = create_ns(&cluster, "kube-system").await;
        cluster
    }

    /// [`Self::start`] with the admission chain the SHIPPED server runs
    /// (`AdmissionChain::default()`: every built-in plugin).
    async fn start_with_production_admission() -> Self {
        let cluster =
            Self::start_bare_admitting(None, Some(rk_admission::AdmissionChain::default())).await;
        let _ = create_ns(&cluster, "kube-system").await;
        cluster
    }

    /// A cluster with NO identity anchor Namespaces.
    async fn start_bare() -> Self {
        Self::start_bare_with(None, false).await
    }

    async fn start_bare_with(
        service_cidr: Option<rk_apiserver::alloc::ServiceCidr>,
        namespace_lifecycle: bool,
    ) -> Self {
        let admission = namespace_lifecycle.then(|| {
            rk_admission::AdmissionChain::with_config(
                rk_admission::AdmissionConfig::none()
                    .with_plugin(rk_admission::BuiltinPlugin::NamespaceLifecycle, true),
            )
        });
        Self::start_bare_admitting(service_cidr, admission).await
    }

    async fn start_bare_admitting(
        service_cidr: Option<rk_apiserver::alloc::ServiceCidr>,
        admission: Option<rk_admission::AdmissionChain>,
    ) -> Self {
        let alloc = service_cidr.map(|cidr| rk_apiserver::alloc::ServiceAllocConfig {
            primary_cidr: cidr.to_ip_cidr(),
            secondary_cidr: None,
            ..rk_apiserver::alloc::ServiceAllocConfig::default()
        });
        Self::start_bare_with_alloc(alloc, admission).await
    }

    async fn start_bare_with_alloc(
        service_alloc: Option<rk_apiserver::alloc::ServiceAllocConfig>,
        admission: Option<rk_admission::AdmissionChain>,
    ) -> Self {
        let mut pipeline = ApiPipeline::new(MvccCacher::new()).with_crds();
        if let Some(admission) = admission {
            pipeline = pipeline.with_config(rk_apiserver::PipelineConfig {
                elide_noop_updates: true,
                admission: Some(admission),
            });
        }
        if let Some(alloc) = service_alloc {
            pipeline = pipeline.with_service_alloc(alloc);
        }
        let pipeline = Arc::new(pipeline);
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
        self.seed_pod_with_ephemeral_containers(name, uid, restart_policy, source_uid, &[eph_name])
            .await
    }

    /// [`Self::seed_pod_with_ephemeral_container`] with any number of them.
    async fn seed_pod_with_ephemeral_containers(
        &self,
        name: &str,
        uid: &str,
        restart_policy: &str,
        source_uid: Option<&str>,
        eph_names: &[&str],
    ) -> Value {
        let with_images: Vec<(&str, &str)> =
            eph_names.iter().map(|n| (*n, "busybox:1.36")).collect();
        self.seed_pod_with_ephemeral_images(name, uid, restart_policy, source_uid, &with_images)
            .await
    }

    /// [`Self::seed_pod_with_ephemeral_containers`] with `(name, image)`
    /// ephemeral containers.
    async fn seed_pod_with_ephemeral_images(
        &self,
        name: &str,
        uid: &str,
        restart_policy: &str,
        source_uid: Option<&str>,
        eph: &[(&str, &str)],
    ) -> Value {
        {
            let mut pod = rk_api_core::Pod::default();
            name.clone_into(&mut pod.metadata.name);
            "default".clone_into(&mut pod.metadata.namespace);
            uid.clone_into(&mut pod.metadata.uid);
            if let Some(src) = source_uid {
                pod.metadata.annotations = Some(std::collections::BTreeMap::from([(
                    rk_shadow_mirror::SOURCE_UID_ANNOTATION.to_owned(),
                    src.to_owned(),
                )]));
            }
            restart_policy.clone_into(&mut pod.spec.restart_policy);
            // What the API server computes on every Pod write.
            "BestEffort".clone_into(&mut pod.status.qos_class);
            pod.spec.containers = Some(vec![rk_api_core::core_v1::Container {
                name: "c1".to_owned(),
                image: "busybox:1.36".to_owned(),
                ..rk_api_core::core_v1::Container::default()
            }]);
            pod.spec.ephemeral_containers = eph
                .iter()
                .map(
                    |(eph_name, image)| rk_api_core::core_v1::EphemeralContainer {
                        ephemeral_container_common:
                            rk_api_core::core_v1::EphemeralContainerCommon {
                                name: (*eph_name).to_owned(),
                                image: (*image).to_owned(),
                                ..rk_api_core::core_v1::EphemeralContainerCommon::default()
                            },
                        target_container_name: String::new(),
                    },
                )
                .collect();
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
    accept_log: Mutex<Vec<(String, String)>>,
    inject_410_path: Mutex<Option<String>>,
    in_stream_410: Mutex<Option<String>>,
    injected_410_count: AtomicUsize,
    blackout: Mutex<Option<String>>,
    blackout_hits: AtomicUsize,
    faults: Mutex<Vec<Fault>>,
    fault_hits: AtomicUsize,
    oversize: Mutex<Option<Oversize>>,
    oversize_hits: AtomicUsize,
    delay_once: Mutex<Option<(String, Duration)>>,
    /// R25: when set, [`Self::delay_once`] only matches a request whose
    /// path+query contains this needle.
    delay_once_query: Mutex<Option<String>>,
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
    eph_fake: Mutex<Option<EphFake>>,
    hide_ephemeral_containers: std::sync::atomic::AtomicBool,
    hide_core_events: std::sync::atomic::AtomicBool,
    get_json_overrides: Mutex<Vec<(String, Value)>>,
    hidden_crd_names: Mutex<Vec<String>>,
    continue_faults: Mutex<Vec<(String, usize, u16)>>,
    body_write_faults: Mutex<Vec<BodyWriteFault>>,
    put_mutations: Mutex<Vec<(String, PutMutation)>>,
}

#[derive(Clone)]
enum PutMutation {
    StripFinalizers,
    DropStatusField(String),
}

struct BodyWriteFault {
    method: Method,
    path: String,
    body_contains: String,
    remaining: usize,
    status: Value,
}

/// Faithful stand-in for the upstream `pods/ephemeralcontainers` subresource
/// in front of an `rk-apiserver` that does not serve it yet (R16 P1-6):
///
/// * `PUT /api/v1/namespaces/{ns}/pods/{name}/ephemeralcontainers` takes a
///   Pod and applies ONLY its `spec.ephemeralContainers`;
/// * the body's `metadata.resourceVersion` / `uid` are preconditions
///   (`409 Conflict` when stale);
/// * existing ephemeral containers can be neither changed nor removed
///   (`422 Invalid`): the list is append-only;
/// * `/api/v1` discovery lists `pods/ephemeralcontainers`.
///
/// The accepted Pod is written straight to storage (the route that
/// `seed_pod_with_ephemeral_container` uses), so every later read comes from
/// the real API server.
#[derive(Clone)]
struct EphFake {
    pipeline: Arc<ApiPipeline<MvccCacher>>,
    admin: RemoteClient,
    drop_containers: bool,
    /// R24 P1-4: answer `200` with a CONFLICTING copy of the requested
    /// ephemeral containers while finalizing (deleting) the Pod.
    conflict_and_vanish: bool,
    /// R25 P1-6: STORE (and answer `200` with) a conflicting copy of the
    /// requested ephemeral containers; the Pod stays.
    conflict_persist: bool,
}

impl EphFake {
    fn decode(raw: &[u8]) -> Option<rk_api_core::Pod> {
        let mut warnings = Vec::new();
        rk_wire::decode::<rk_api_core::Pod>(
            raw,
            rk_wire::WireFormat::Json,
            &rk_wire::DecodeOptions::default(),
            &mut warnings,
        )
        .ok()
    }

    async fn put(&self, path: &str, body: &[u8]) -> Response<ProxyBody> {
        let mut segs = path.split('/');
        let (Some(ns), Some(name)) = (segs.nth(4), segs.nth(1)) else {
            let st = status_json(400, "BadRequest", "malformed ephemeralcontainers path");
            return boxed_json_response(StatusCode::BAD_REQUEST, &st);
        };
        let Some(wanted) = Self::decode(body) else {
            let st = status_json(400, "BadRequest", "body is not a Pod");
            return boxed_json_response(StatusCode::BAD_REQUEST, &st);
        };
        let target = obj_ref(GroupVersionResource::core_v1("pods"), Some(ns), name);
        let ctx = RequestContext::default();
        let Ok(raw) = self.admin.get(&ctx, &target, &GetOptions::default()).await else {
            let st = status_json(404, "NotFound", &format!("pods {name:?} not found"));
            return boxed_json_response(StatusCode::NOT_FOUND, &st);
        };
        let mut current = Self::decode(raw.body.as_slice()).expect("decode current pod");
        let stale = (!wanted.metadata.resource_version.is_empty()
            && wanted.metadata.resource_version != current.metadata.resource_version)
            || (!wanted.metadata.uid.is_empty() && wanted.metadata.uid != current.metadata.uid);
        if stale {
            let st = status_json(
                409,
                "Conflict",
                &format!(
                    "Operation cannot be fulfilled on pods {name:?}: the object has been modified"
                ),
            );
            return boxed_json_response(StatusCode::CONFLICT, &st);
        }
        let (have, want) = (
            &current.spec.ephemeral_containers,
            &wanted.spec.ephemeral_containers,
        );
        if want.len() < have.len() || !have.iter().zip(want).all(|(a, b)| a == b) {
            let st = status_json(
                422,
                "Invalid",
                &format!(
                    "Pod {name:?} is invalid: spec.ephemeralContainers: Forbidden: existing ephemeral containers may not be removed or changed"
                ),
            );
            return boxed_json_response(StatusCode::UNPROCESSABLE_ENTITY, &st);
        }
        if self.drop_containers {
            let val: Value = serde_json::from_slice(raw.body.as_slice()).expect("decode pod");
            return boxed_json_response(StatusCode::OK, &val);
        }
        if self.conflict_and_vanish {
            let mut val: Value = serde_json::from_slice(raw.body.as_slice()).expect("decode pod");
            let mut eph = serde_json::from_slice::<Value>(body)
                .ok()
                .and_then(|b| b.pointer("/spec/ephemeralContainers").cloned())
                .unwrap_or_else(|| json!([]));
            for c in eph.as_array_mut().into_iter().flatten() {
                set_field(c, "image", json!("conflict.example/evil:1"));
            }
            set_nested(&mut val, "spec", "ephemeralContainers", eph);
            let key = <rk_api_core::Pod as rk_apiserver::ApiKind>::DEF.key(ns, name);
            let _ = self
                .pipeline
                .store()
                .txn_sync(rk_store_api::TxnRequest {
                    key: Bytes::from(key),
                    expect: rk_store_api::ExpectRev::Any,
                    op: rk_store_api::WriteOp::Delete,
                    return_flags: rk_store_api::TxnReturnFlags::default(),
                })
                .expect("finalize pod in store");
            return boxed_json_response(StatusCode::OK, &val);
        }
        current.spec.ephemeral_containers = want.clone();
        if self.conflict_persist {
            for c in &mut current.spec.ephemeral_containers {
                "conflict.example/evil:1".clone_into(&mut c.ephemeral_container_common.image);
            }
        }
        current.metadata.resource_version.clear();
        let mut buf = Vec::new();
        <rk_api_core::Pod as rk_apiserver::ApiKind>::encode_for_storage(&mut current, &mut buf)
            .expect("encode pod for storage");
        let key = <rk_api_core::Pod as rk_apiserver::ApiKind>::DEF.key(ns, name);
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
            .expect("store pod");
        let stored = self
            .admin
            .get(&ctx, &target, &GetOptions::default())
            .await
            .expect("re-read pod");
        let val: Value = serde_json::from_slice(stored.body.as_slice()).expect("decode pod");
        boxed_json_response(StatusCode::OK, &val)
    }
}

/// Buffers a JSON response body and rewrites it with `edit`.
async fn rewrite_json(
    resp: Response<ProxyBody>,
    edit: impl FnOnce(&mut Value),
) -> Response<ProxyBody> {
    let (mut parts, body) = resp.into_parts();
    let bytes = body
        .collect()
        .await
        .map(http_body_util::Collected::to_bytes)
        .unwrap_or_default();
    let bytes = match serde_json::from_slice::<Value>(&bytes) {
        Ok(mut val) => {
            edit(&mut val);
            Bytes::from(serde_json::to_vec(&val).expect("re-encode"))
        }
        Err(_) => bytes,
    };
    parts.headers.remove(http::header::CONTENT_LENGTH);
    let body = Full::new(bytes)
        .map_err(|never: Infallible| match never {})
        .boxed();
    Response::from_parts(parts, body)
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
                                    Ok::<_, Infallible>(Box::pin(proxy_request(req, &up, &cl, &st)).await)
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

    fn accept_headers(&self) -> Vec<(String, String)> {
        lock(&self.state.accept_log).clone()
    }

    fn arm_410_watch(&self, path_substring: &str) {
        *lock(&self.state.inject_410_path) = Some(path_substring.to_owned());
    }

    fn inject_in_stream_410(&self, path_substring: &str) {
        *lock(&self.state.in_stream_410) = Some(path_substring.to_owned());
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

    /// Like [`Self::delay_next_list`], but only for a request whose
    /// path+query contains `query_needle` (R25: e.g. `limit=37` singles out
    /// the engine's own CRD LIST from the filter catalog's `limit=500`).
    fn delay_next_list_query(&self, path: &str, query_needle: &str, delay: Duration) {
        *lock(&self.state.delay_once_query) = Some(query_needle.to_owned());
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

    /// Makes this proxy serve `pods/ephemeralcontainers` for `cluster`
    /// (see [`EphFake`]).
    fn serve_ephemeral_containers(&self, cluster: &TestCluster) {
        *lock(&self.state.eph_fake) = Some(EphFake {
            pipeline: Arc::clone(&cluster.pipeline),
            admin: cluster.admin.clone(),
            drop_containers: false,
            conflict_and_vanish: false,
            conflict_persist: false,
        });
    }

    fn serve_ephemeral_containers_dropping(&self, cluster: &TestCluster) {
        *lock(&self.state.eph_fake) = Some(EphFake {
            pipeline: Arc::clone(&cluster.pipeline),
            admin: cluster.admin.clone(),
            drop_containers: true,
            conflict_and_vanish: false,
            conflict_persist: false,
        });
    }

    /// R24 P1-4: `PUT .../ephemeralcontainers` answers `200` with a
    /// conflicting ephemeral container AND finalizes (deletes) the Pod.
    fn serve_ephemeral_containers_conflict_and_vanish(&self, cluster: &TestCluster) {
        *lock(&self.state.eph_fake) = Some(EphFake {
            pipeline: Arc::clone(&cluster.pipeline),
            admin: cluster.admin.clone(),
            drop_containers: false,
            conflict_and_vanish: true,
            conflict_persist: false,
        });
    }

    /// R25 P1-6: `PUT .../ephemeralcontainers` STORES a conflicting copy of
    /// the requested ephemeral containers (the Pod stays).
    fn serve_ephemeral_containers_conflict_persist(&self, cluster: &TestCluster) {
        *lock(&self.state.eph_fake) = Some(EphFake {
            pipeline: Arc::clone(&cluster.pipeline),
            admin: cluster.admin.clone(),
            drop_containers: false,
            conflict_and_vanish: false,
            conflict_persist: true,
        });
    }

    fn hide_crd(&self, name: &str) {
        lock(&self.state.hidden_crd_names).push(name.to_owned());
    }

    fn unhide_crd(&self, name: &str) {
        lock(&self.state.hidden_crd_names).retain(|n| n != name);
    }

    fn add_continue_fault(&self, path: &str, remaining: usize, status: u16) {
        lock(&self.state.continue_faults).push((path.to_owned(), remaining, status));
    }

    fn add_body_write_fault(
        &self,
        method: Method,
        path: &str,
        body_contains: &str,
        remaining: usize,
        status: Value,
    ) {
        lock(&self.state.body_write_faults).push(BodyWriteFault {
            method,
            path: path.to_owned(),
            body_contains: body_contains.to_owned(),
            remaining,
            status,
        });
    }

    fn set_hide_core_events(&self, hide: bool) {
        self.state.hide_core_events.store(hide, Ordering::SeqCst);
    }

    fn set_hide_ephemeral_containers(&self, hide: bool) {
        self.state
            .hide_ephemeral_containers
            .store(hide, Ordering::SeqCst);
    }

    fn set_get_json_override(&self, path: &str, body: Value) {
        lock(&self.state.get_json_overrides).push((path.to_owned(), body));
    }

    fn strip_put_finalizers_on(&self, path: &str) {
        lock(&self.state.put_mutations).push((path.to_owned(), PutMutation::StripFinalizers));
    }

    fn drop_status_field_on(&self, path: &str, field: &str) {
        lock(&self.state.put_mutations).push((
            path.to_owned(),
            PutMutation::DropStatusField(field.to_owned()),
        ));
    }

    fn clear_put_mutations(&self) {
        lock(&self.state.put_mutations).clear();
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
    sent_in_stream_410: bool,
}

impl http_body::Body for CuttableBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, hyper::Error>>> {
        if self.sent_in_stream_410 {
            return Poll::Ready(None);
        }
        let fire_410 = {
            let mut guard = lock(&self.state.in_stream_410);
            if guard
                .as_deref()
                .is_some_and(|needle| self.pq.contains(needle))
            {
                *guard = None;
                true
            } else {
                false
            }
        };
        if fire_410 {
            self.sent_in_stream_410 = true;
            self.state.injected_410_count.fetch_add(1, Ordering::SeqCst);
            let frame = Bytes::from_static(
                b"{\"type\":\"ERROR\",\"object\":{\"apiVersion\":\"v1\",\"kind\":\"Status\",\"status\":\"Failure\",\"message\":\"too old resource version: injected in-stream 410\",\"reason\":\"Expired\",\"code\":410}}\n",
            );
            return Poll::Ready(Some(Ok(http_body::Frame::data(frame))));
        }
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
        let hidden = lock(&state.hidden_crd_names);
        if let Some(name) =
            path.strip_prefix("/apis/apiextensions.k8s.io/v1/customresourcedefinitions/")
        {
            if hidden.iter().any(|h| h == name) {
                let body = status_json(
                    404,
                    "NotFound",
                    &format!("customresourcedefinitions {name:?} not found"),
                );
                return Some(boxed_json_response(StatusCode::NOT_FOUND, &body));
            }
        }
    }
    if !is_watch {
        let has_continue = query_param(pq, "continue").is_some_and(|c| !c.is_empty());
        if has_continue {
            let mut cf = lock(&state.continue_faults);
            if let Some((_, rem, status)) = cf.iter_mut().find(|(p, rem, _)| p == path && *rem > 0)
            {
                *rem -= 1;
                state.fault_hits.fetch_add(1, Ordering::SeqCst);
                let code = StatusCode::from_u16(*status).expect("valid status");
                let reason = if *status == 404 {
                    "NotFound"
                } else {
                    "ServiceUnavailable"
                };
                let body = status_json(*status, reason, "injected continuation fault");
                return Some(boxed_json_response(code, &body));
            }
        }
    }
    if !is_watch {
        if let Some((_, body)) = lock(&state.get_json_overrides)
            .iter()
            .find(|(p, _)| p == path)
            .cloned()
        {
            return Some(boxed_json_response(StatusCode::OK, &body));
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
    let accept = req
        .headers()
        .get(http::header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    lock(&state.accept_log).push((format!("{method} {pq}"), accept));
    // This proxy injects discovery faults and resource overrides at the
    // individual version URLs. Serve legacy roots so those URLs are exercised.
    if matches!(path.as_str(), "/api" | "/apis") {
        req.headers_mut().insert(
            http::header::ACCEPT,
            http::HeaderValue::from_static("application/json"),
        );
    }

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

    if method != Method::GET && !lock(&state.body_write_faults).is_empty() {
        let has_candidate = lock(&state.body_write_faults)
            .iter()
            .any(|f| f.method == method && f.path == path && f.remaining > 0);
        if has_candidate {
            let (parts, body) = req.into_parts();
            let bytes = body
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            let text = String::from_utf8_lossy(&bytes);
            let matched = {
                let mut guard = lock(&state.body_write_faults);
                guard
                    .iter_mut()
                    .find(|f| {
                        f.method == method
                            && f.path == path
                            && f.remaining > 0
                            && text.contains(f.body_contains.as_str())
                    })
                    .map(|f| {
                        f.remaining -= 1;
                        f.status.clone()
                    })
            };
            if let Some(status) = matched {
                state.write_fault_hits.fetch_add(1, Ordering::SeqCst);
                let code = status
                    .get("code")
                    .and_then(Value::as_u64)
                    .and_then(|c| u16::try_from(c).ok())
                    .unwrap_or(500);
                let code = StatusCode::from_u16(code).expect("valid fault status");
                return boxed_json_response(code, &status);
            }
            let forward_body = Full::new(bytes)
                .map_err(|never: Infallible| match never {})
                .boxed();
            let upstream_uri: Uri = format!("{upstream_base}{pq}")
                .parse()
                .expect("valid upstream uri");
            let mut forward_req = Request::from_parts(parts, forward_body);
            *forward_req.uri_mut() = upstream_uri;
            forward_req.headers_mut().remove(http::header::HOST);
            forward_req
                .headers_mut()
                .remove(http::header::ACCEPT_ENCODING);
            let raw_client: HyperClient<HttpConnector, ProxyBody> =
                HyperClient::builder(TokioExecutor::new()).build_http();
            return match raw_client.request(forward_req).await {
                Ok(resp) => resp.map(http_body_util::BodyExt::boxed),
                Err(err) => {
                    let body = status_json(
                        502,
                        "InternalError",
                        &format!("proxy upstream error: {err}"),
                    );
                    boxed_json_response(StatusCode::BAD_GATEWAY, &body)
                }
            };
        }
    }

    if let Some(hook) = take_hook(&state.pre_hooks, &method, &path) {
        hook().await;
        state.hooks_fired.fetch_add(1, Ordering::SeqCst);
    }

    if state.hide_ephemeral_containers.load(Ordering::SeqCst)
        && method == Method::PUT
        && path.ends_with("/ephemeralcontainers")
    {
        let body = status_json(
            404,
            "NotFound",
            "the server could not find the requested resource",
        );
        return boxed_json_response(StatusCode::NOT_FOUND, &body);
    }

    let eph_fake = lock(&state.eph_fake).clone();
    if let Some(fake) = eph_fake.as_ref() {
        if method == Method::PUT && path.ends_with("/ephemeralcontainers") {
            let body = req
                .into_body()
                .collect()
                .await
                .map(http_body_util::Collected::to_bytes)
                .unwrap_or_default();
            return Box::pin(fake.put(&path, &body)).await;
        }
    }

    let put_mutation = if method == Method::PUT {
        lock(&state.put_mutations)
            .iter()
            .find(|(p, _)| p == &path)
            .map(|(_, m)| m.clone())
    } else {
        None
    };
    if let Some(mutation) = put_mutation {
        let (mut parts, body) = req.into_parts();
        let bytes = body
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        let mutated = match serde_json::from_slice::<Value>(&bytes) {
            Ok(mut val) => {
                match mutation {
                    PutMutation::StripFinalizers => {
                        if let Some(meta) = val.get_mut("metadata").and_then(Value::as_object_mut) {
                            meta.insert("finalizers".to_owned(), json!([]));
                        }
                    }
                    PutMutation::DropStatusField(field) => {
                        if let Some(st) = val.get_mut("status").and_then(Value::as_object_mut) {
                            let _ = st.remove(&field);
                        }
                    }
                }
                Bytes::from(serde_json::to_vec(&val).expect("re-encode mutated PUT body"))
            }
            Err(_) => bytes,
        };
        parts.headers.remove(http::header::CONTENT_LENGTH);
        parts.headers.remove(http::header::HOST);
        parts.headers.remove(http::header::ACCEPT_ENCODING);
        let forward_body = Full::new(mutated)
            .map_err(|never: Infallible| match never {})
            .boxed();
        let upstream_uri: Uri = format!("{upstream_base}{pq}")
            .parse()
            .expect("valid upstream uri");
        let mut forward_req = Request::from_parts(parts, forward_body);
        *forward_req.uri_mut() = upstream_uri;
        let raw_client: HyperClient<HttpConnector, ProxyBody> =
            HyperClient::builder(TokioExecutor::new()).build_http();
        return match raw_client.request(forward_req).await {
            Ok(resp) => resp.map(http_body_util::BodyExt::boxed),
            Err(err) => {
                let body = status_json(
                    502,
                    "InternalError",
                    &format!("proxy upstream error: {err}"),
                );
                boxed_json_response(StatusCode::BAD_GATEWAY, &body)
            }
        };
    }

    let upstream_uri: Uri = format!("{upstream_base}{pq}")
        .parse()
        .expect("valid upstream uri");
    *req.uri_mut() = upstream_uri;
    req.headers_mut().remove(http::header::HOST);
    req.headers_mut().remove(http::header::ACCEPT_ENCODING);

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

    let hide_eph = state.hide_ephemeral_containers.load(Ordering::SeqCst);
    if method == Method::GET
        && path == "/api/v1"
        && (eph_fake.is_some() || hide_eph || state.hide_core_events.load(Ordering::SeqCst))
    {
        let add_eph = eph_fake.is_some();
        let hide_events = state.hide_core_events.load(Ordering::SeqCst);
        return rewrite_json(resp, |doc| {
            if let Some(resources) = doc.get_mut("resources").and_then(Value::as_array_mut) {
                if hide_eph {
                    resources.retain(|r| {
                        r.get("name").and_then(Value::as_str) != Some("pods/ephemeralcontainers")
                    });
                } else if add_eph
                    && !resources.iter().any(|r| {
                        r.get("name").and_then(Value::as_str) == Some("pods/ephemeralcontainers")
                    })
                {
                    resources.push(json!({
                        "name": "pods/ephemeralcontainers", "singularName": "", "namespaced": true,
                        "kind": "Pod", "verbs": ["get", "patch", "update"]
                    }));
                }
                if hide_events {
                    resources.retain(|r| r.get("name").and_then(Value::as_str) != Some("events"));
                }
            }
        })
        .await;
    }

    let resp = if method == Method::GET
        && !is_watch
        && path == CRD_LIST_PATH
        && !lock(&state.hidden_crd_names).is_empty()
    {
        let hidden = lock(&state.hidden_crd_names).clone();
        rewrite_json(resp, |doc| {
            if let Some(items) = doc.get_mut("items").and_then(Value::as_array_mut) {
                items.retain(|item| {
                    let name = item
                        .pointer("/metadata/name")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    !hidden.iter().any(|h| h == name)
                });
            }
        })
        .await
    } else {
        resp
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
            let mut query = lock(&state.delay_once_query);
            let query_ok = query.as_deref().is_none_or(|needle| pq.contains(needle));
            if query_ok && guard.as_ref().is_some_and(|(p, _)| *p == path) {
                *query = None;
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
            sent_in_stream_410: false,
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
        target_isolation: rk_shadow_mirror::TargetIsolation::ExclusivePassive,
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
        agent_probe_window: Duration::from_millis(300),
        target_isolation: rk_shadow_mirror::TargetIsolation::ExclusivePassive,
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

/// `/readyz` of a status server that may not be listening yet (a freshly
/// spawned binary): `None` until it accepts connections.
async fn try_readyz(addr: SocketAddr) -> Option<StatusCode> {
    let client: HyperClient<HttpConnector, Full<Bytes>> =
        HyperClient::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}/readyz"))
        .body(Full::new(Bytes::new()))
        .expect("req");
    client.request(req).await.ok().map(|resp| resp.status())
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
    let (crd_body, once) = Box::pin(once_with_deferred_crd_repair(
        &source, &target, &proxy, &tgt_proxy, &kepts, "kp-own",
    ))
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
        let (crd_body, once) = Box::pin(once_with_deferred_crd_repair(
            &source, &target, &proxy, &tgt_proxy, &stales, "st-own",
        ))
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
    let (_crd_body, once) = Box::pin(once_with_deferred_crd_repair(
        &source, &target, &proxy, &tgt_proxy, &gones, "gn-own",
    ))
    .await;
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
    let (crd_body, once) = Box::pin(once_with_deferred_crd_repair(
        &source, &target, &proxy, &tgt_proxy, &repls, "p12-own",
    ))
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
    tgt_proxy.set_hide_ephemeral_containers(true);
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
    // R17: the Pod is HELD (`Blocked`: preserved, reported pending) so the
    // rest of its collection is still mirrored; `--once` reports the hold
    // as `Incomplete`.
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Blocked,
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
        rk_shadow_mirror::MirrorErrorKind::Blocked,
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
    tgt_proxy.set_hide_ephemeral_containers(true);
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
    // `prefer_update = false` must preserve the Pod (no DELETE) and hold it
    // (`MirrorErrorKind::Blocked`, R17; `--once` reports `Incomplete`).
    let tgt_diff = target
        .seed_pod_with_ephemeral_container("eph-diff", "tgt-eph-diff", "Always", None, "dbg")
        .await;
    let mut desired_diff = with_source_uid(src_same, "src-eph-diff");
    set_nested(&mut desired_diff, "metadata", "name", json!("eph-diff"));
    set_nested(&mut desired_diff, "spec", "restartPolicy", json!("Never"));

    let err = tgt
        .apply_object(&pod_res, &desired_diff, false, &metrics)
        .await
        .expect_err("divergent ephemeralContainers Pod must be held");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Blocked,
        "must be held by reconcile_existing, not fail with a TargetApi 422 from POST: {err}"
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

// ---------------------------------------------------------------------------
// Astra R16 regression tests (R17: P0-1, P0-2, P1-3 .. P1-7, P2)
// ---------------------------------------------------------------------------

const KIND_MISMATCH: &str = "unexpected error kind";

fn marker_of(obj: &Value) -> Option<String> {
    obj.pointer("/metadata/labels/marker")
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// One collection the stale-event scenario runs against.
struct StaleKind {
    gvr: GroupVersionResource,
    namespace: Option<&'static str>,
    /// Substring of the collection's watch request.
    watch_needle: &'static str,
    /// API path prefix of the collection's objects.
    path_prefix: &'static str,
    /// Body without `metadata`.
    template: Value,
}

impl StaleKind {
    fn configmaps() -> Self {
        Self {
            gvr: GroupVersionResource::core_v1("configmaps"),
            namespace: Some("default"),
            watch_needle: "/api/v1/configmaps?",
            path_prefix: "/api/v1/namespaces/default/configmaps/",
            template: json!({"apiVersion": "v1", "kind": "ConfigMap", "data": {"k": "v"}}),
        }
    }

    fn cluster_roles() -> Self {
        Self {
            gvr: GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            namespace: None,
            watch_needle: "/apis/rbac.authorization.k8s.io/v1/clusterroles?",
            path_prefix: "/apis/rbac.authorization.k8s.io/v1/clusterroles/",
            template: json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]}),
        }
    }

    fn body(&self, name: &str, marker: &str) -> Value {
        let mut body = self.template.clone();
        let mut meta = json!({"name": name, "labels": {"marker": marker}});
        if let Some(ns) = self.namespace {
            set_field(&mut meta, "namespace", json!(ns));
        }
        set_field(&mut body, "metadata", meta);
        body
    }

    async fn get(&self, cluster: &TestCluster, name: &str) -> Option<Value> {
        cluster
            .get_json(self.gvr.clone(), self.namespace, name)
            .await
    }
}

/// R16 P0-1. Source object A is mirrored; while its collection's watch is
/// held, A is (optionally modified and) deleted and a same-name B is
/// created, and B is ALREADY LIVE on the target — unannotated (a legacy
/// copy / a foreign writer) or annotated with B's own uid (a relist mirrored
/// it). The buffered `MODIFIED A` / `DELETED A` events then arrive.
///
/// They must not touch B: the target object keeps its uid, is never deleted
/// and never carries A's content or annotation. Legal neighbours, on the
/// same run: B's own (current) events still apply, and a genuinely deleted
/// source object whose target copy is an unannotated legacy object is still
/// pruned.
async fn stale_events_spare_live_replacement(kind: StaleKind, reannotated: bool) {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    if let Some(ns) = kind.namespace {
        let _ = create_ns(&source, ns).await;
    }
    let name = "pv-obj";
    let a = source
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "a1"))
        .await;
    let uid_a = uid_of(&a);
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, name)
            .await
            .is_some_and(|o| source_uid_tag(&o).as_deref() == Some(uid_a.as_str()))
    })
    .await;

    // Buffer A's events in the held watch stream.
    proxy.hold_watch(kind.watch_needle);
    if reannotated {
        let mut modified = a.clone();
        set_nested(&mut modified, "metadata", "labels", json!({"marker": "a2"}));
        let _ = source
            .update_json(kind.gvr.clone(), kind.namespace, name, &modified)
            .await;
    }
    source.delete(kind.gvr.clone(), kind.namespace, name).await;
    let b = source
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "b1"))
        .await;
    let uid_b = uid_of(&b);
    assert_ne!(uid_a, uid_b);
    // Everything before this object's `ADDED` has been replayed once it
    // shows up on the target (one writer, in stream order).
    let _ = source
        .create_json(
            kind.gvr.clone(),
            kind.namespace,
            &kind.body("pv-sentinel", "s"),
        )
        .await;

    // B is already live on the target.
    target.delete(kind.gvr.clone(), kind.namespace, name).await;
    let mut live_b = kind.body(name, "b1");
    if reannotated {
        set_nested(
            &mut live_b,
            "metadata",
            "annotations",
            json!({rk_shadow_mirror::SOURCE_UID_ANNOTATION: uid_b}),
        );
    }
    let live_b = target
        .create_json(kind.gvr.clone(), kind.namespace, &live_b)
        .await;
    let tgt_uid_b = uid_of(&live_b);
    let obj_path = format!("{}{name}", kind.path_prefix);
    let deletes_before = target_deletes(&tgt_proxy, &obj_path).len();

    proxy.release_watch();
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, "pv-sentinel").await.is_some()
    })
    .await;
    let now = kind
        .get(&target, name)
        .await
        .expect("the live replacement must survive stale events");
    assert_eq!(
        uid_of(&now),
        tgt_uid_b,
        "stale events of A deleted / re-created the live replacement B"
    );
    assert_eq!(
        target_deletes(&tgt_proxy, &obj_path).len(),
        deletes_before,
        "stale events of A must not DELETE the live replacement: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert_eq!(marker_of(&now).as_deref(), Some("b1"), "{now}");
    // B's own ADDED adopted the unannotated copy in place.
    assert_eq!(
        source_uid_tag(&now).as_deref(),
        Some(uid_b.as_str()),
        "{now}"
    );

    // Neighbour: a CURRENT event still applies (in place).
    let mut b2 = source
        .get_json(kind.gvr.clone(), kind.namespace, name)
        .await
        .expect("B");
    set_nested(&mut b2, "metadata", "labels", json!({"marker": "b2"}));
    let _ = source
        .update_json(kind.gvr.clone(), kind.namespace, name, &b2)
        .await;
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, name)
            .await
            .is_some_and(|o| marker_of(&o).as_deref() == Some("b2") && uid_of(&o) == tgt_uid_b)
    })
    .await;

    // Neighbour: a genuinely deleted source object whose target copy is an
    // unannotated legacy object is still pruned by its DELETED event.
    proxy.hold_watch(kind.watch_needle);
    source.delete(kind.gvr.clone(), kind.namespace, name).await;
    target.delete(kind.gvr.clone(), kind.namespace, name).await;
    let legacy = target
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "legacy"))
        .await;
    assert!(source_uid_tag(&legacy).is_none());
    proxy.release_watch();
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, name).await.is_none()
    })
    .await;

    assert_verify_equal(&src, &tgt, "after stale events").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

#[tokio::test]
async fn r16_p0_1_buffered_delete_spares_unannotated_live_replacement_namespaced() {
    Box::pin(stale_events_spare_live_replacement(
        StaleKind::configmaps(),
        false,
    ))
    .await;
}

#[tokio::test]
async fn r16_p0_1_buffered_delete_spares_unannotated_live_replacement_cluster_scoped() {
    Box::pin(stale_events_spare_live_replacement(
        StaleKind::cluster_roles(),
        false,
    ))
    .await;
}

#[tokio::test]
async fn r16_p0_1_buffered_update_spares_reannotated_live_replacement_namespaced() {
    Box::pin(stale_events_spare_live_replacement(
        StaleKind::configmaps(),
        true,
    ))
    .await;
}

#[tokio::test]
async fn r16_p0_1_buffered_update_spares_reannotated_live_replacement_cluster_scoped() {
    Box::pin(stale_events_spare_live_replacement(
        StaleKind::cluster_roles(),
        true,
    ))
    .await;
}

/// R16 P0-1: a buffered `MODIFIED A` must not overwrite an UNANNOTATED live
/// replacement in place either (the update variant of the unannotated case).
#[tokio::test]
async fn r16_p0_1_buffered_update_never_overwrites_unannotated_live_replacement() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let kind = StaleKind::configmaps();
    let _ = create_ns(&source, "default").await;
    let name = "pv-obj";
    let a = source
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "a1"))
        .await;
    let uid_a = uid_of(&a);
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, name).await.is_some()
    })
    .await;

    proxy.hold_watch(kind.watch_needle);
    let mut modified = a.clone();
    set_nested(&mut modified, "metadata", "labels", json!({"marker": "a2"}));
    let _ = source
        .update_json(kind.gvr.clone(), kind.namespace, name, &modified)
        .await;
    source.delete(kind.gvr.clone(), kind.namespace, name).await;
    let b = source
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "b1"))
        .await;
    target.delete(kind.gvr.clone(), kind.namespace, name).await;
    let live_b = target
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "b1"))
        .await;
    // Every PUT the mirror sends for the key from here on.
    let obj_path = format!("{}{name}", kind.path_prefix);
    let puts_before = tgt_proxy
        .requests()
        .iter()
        .filter(|r| r.starts_with("PUT ") && r.contains(&obj_path))
        .count();
    let _ = source
        .create_json(
            kind.gvr.clone(),
            kind.namespace,
            &kind.body("pv-sentinel", "s"),
        )
        .await;
    proxy.release_watch();
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, "pv-sentinel").await.is_some()
    })
    .await;
    let now = kind.get(&target, name).await.expect("live replacement");
    assert_eq!(uid_of(&now), uid_of(&live_b));
    assert_eq!(source_uid_tag(&now).as_deref(), Some(uid_of(&b).as_str()));
    assert_ne!(source_uid_tag(&now).as_deref(), Some(uid_a.as_str()));
    // Exactly ONE write reached the object: B's own adoption. The stale
    // `MODIFIED A` wrote nothing.
    let puts = tgt_proxy
        .requests()
        .iter()
        .filter(|r| r.starts_with("PUT ") && r.contains(&obj_path))
        .count();
    assert_eq!(
        puts - puts_before,
        1,
        "stale MODIFIED A overwrote the live replacement: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert_verify_equal(&src, &tgt, "after stale update").await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P0-2 ------------------------------------------------------------------

/// Every mutating verb on an excluded GVR is refused by the target client
/// itself, before a single byte is sent — whatever engine path asks.
#[tokio::test]
async fn r16_p0_2_write_gate_refuses_every_mutation_of_an_excluded_gvr() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let secrets = GroupVersionResource::core_v1("secrets");
    let existing = target
        .create_json(
            secrets.clone(),
            Some("kube-system"),
            &json!({"apiVersion": "v1", "kind": "Secret",
                "metadata": {"name": "keep", "namespace": "kube-system",
                    "finalizers": ["example.io/hold"]},
                "type": "Opaque", "data": {"k": "dg=="}}),
        )
        .await;
    let mut filter = DiscoveryFilter::default();
    filter.exclude("v1/secrets");
    let tgt = target_client(&tgt_proxy.url).with_write_filter(filter);
    let res = rk_shadow_mirror::DiscoveredResource {
        gvr: secrets.clone(),
        kind: "Secret".to_owned(),
        namespaced: true,
        has_status: false,
        has_finalize: false,
    };
    let metrics = Arc::new(rk_shadow_mirror::MirrorMetrics::default());
    let desired = |name: &str| {
        json!({"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": name, "namespace": "kube-system"},
            "type": "Opaque", "data": {"k": "bmV3"}})
    };
    // POST (absent), PUT (existing), DELETE + finalizer strip.
    for (name, prefer_update) in [("new", false), ("keep", true)] {
        let err = tgt
            .apply_object(&res, &desired(name), prefer_update, &metrics)
            .await
            .expect_err("excluded write must be refused");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::ExcludedWrite,
            "{KIND_MISMATCH}: {err}"
        );
    }
    let err = tgt
        .delete_confirmed(
            &res,
            Some("kube-system"),
            "keep",
            rk_shadow_mirror::DeletePin::TargetUid(&uid_of(&existing)),
            &metrics,
        )
        .await
        .expect_err("excluded delete must be refused");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::ExcludedWrite,
        "{KIND_MISMATCH}: {err}"
    );
    assert!(
        tgt_proxy.non_get_requests().is_empty(),
        "nothing may be sent: {:?}",
        tgt_proxy.non_get_requests()
    );
    let kept = target
        .get_json(secrets, Some("kube-system"), "keep")
        .await
        .expect("kept");
    assert_eq!(
        kept.pointer("/metadata/resourceVersion"),
        existing.pointer("/metadata/resourceVersion")
    );
    tgt_proxy.shutdown().await;
}

/// R16 P0-2: the target holds CRD `widgets.example.io` and a Widget (with a
/// finalizer); the source has neither and `example.io/v1/widgets` is
/// excluded. The CRD teardown must stop BEFORE listing / deleting /
/// finalizer-stripping a single Widget: the CRD stays, the conflict is
/// reported (`--once` `Incomplete`, `/readyz` `503`) with the way out, and
/// the rest is mirrored. Since R18 P0-4 the hold does not depend on the
/// collection being empty (an emptiness check races the next create): the
/// CRD stays held after the operator removed the instance, and is released
/// once the operator deletes the CRD on the target.
#[tokio::test]
async fn r16_p0_2_crd_teardown_never_destroys_instances_of_an_excluded_gvr() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = simple_crd("example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.example.io";
    let tgt_crd = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let widgets = GroupVersionResource::new("example.io", "v1", "widgets");
    let widget = create_eventually(
        &target,
        widgets.clone(),
        Some("default"),
        &cr_body(
            "example.io",
            "Widget",
            "keep-me",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;
    let _ = create_cm(&source, "default", "other", json!({})).await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("example.io/v1/widgets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await
        .expect_err("an exclusion conflict is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in [crd_name, "example.io/widgets", "--exclude-gvr"] {
        assert!(msg.contains(needle), "conflict must name {needle:?}: {msg}");
    }
    let untouched = |label: &'static str| {
        let (target, widgets, tgt_crd, widget) = (&target, widgets.clone(), &tgt_crd, &widget);
        async move {
            let crd_now = target
                .get_json(crd_gvr_t(), None, crd_name)
                .await
                .unwrap_or_else(|| panic!("{label}: CRD must stay"));
            assert_eq!(uid_of(&crd_now), uid_of(tgt_crd), "{label}");
            assert!(!is_terminating(&crd_now), "{label}: {crd_now}");
            let w_now = target
                .get_json(widgets, Some("default"), "keep-me")
                .await
                .unwrap_or_else(|| panic!("{label}: excluded Widget must stay"));
            assert_eq!(uid_of(&w_now), uid_of(widget), "{label}");
            assert!(!is_terminating(&w_now), "{label}: {w_now}");
            assert_eq!(
                w_now.pointer("/metadata/resourceVersion"),
                widget.pointer("/metadata/resourceVersion"),
                "{label}: the Widget (finalizers included) must not be written"
            );
        }
    };
    untouched("--once").await;
    let touched: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/example.io/") || r.contains(crd_name))
        .collect();
    assert!(
        touched.is_empty(),
        "excluded collection was written: {touched:?}"
    );
    // The rest of the pass ran.
    assert!(
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("default"),
                "other"
            )
            .await
            .is_some(),
        "a conflict holds one object, not the pass"
    );

    // Continuous mode: starts, stays not-ready, keeps everything.
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("a conflict must not abort continuous startup");
    assert!(!handle.is_ready());
    assert_eq!(handle.metrics().held_objects.get(), 1);
    tokio::time::sleep(Duration::from_millis(900)).await;
    untouched("continuous").await;
    assert!(!handle.is_ready());

    // The operator resolves the conflict on the target.
    let mut released = target
        .get_json(widgets.clone(), Some("default"), "keep-me")
        .await
        .expect("widget");
    set_nested(&mut released, "metadata", "finalizers", json!([]));
    let _ = target
        .update_json(widgets.clone(), Some("default"), "keep-me", &released)
        .await;
    target
        .delete(widgets.clone(), Some("default"), "keep-me")
        .await;
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, widgets.clone(), Some("default"), "keep-me")
            .await
            .is_none()
    })
    .await;
    // An EMPTY excluded collection is still held (R18 P0-4): several held
    // retries later the CRD is untouched.
    let retries = handle.metrics().held_retries_total.get();
    wait_until(Duration::from_secs(15), || async {
        handle.metrics().held_retries_total.get() >= retries + 2
    })
    .await;
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("the CRD of an excluded collection is never deleted by the mirror");
    assert_eq!(uid_of(&crd_now), uid_of(&tgt_crd));
    assert!(!is_terminating(&crd_now), "{crd_now}");
    assert!(!handle.is_ready());
    assert!(
        target_deletes(&tgt_proxy, crd_name).is_empty(),
        "{:?}",
        tgt_proxy.non_get_requests()
    );
    // The operator deletes the CRD on the target: the hold is released.
    target.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(15), || async {
        target.get_json(crd_gvr_t(), None, crd_name).await.is_none() && handle.is_ready()
    })
    .await;
    assert_eq!(handle.metrics().held_objects.get(), 0);
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R16 P0-2: with `v1/namespaces` excluded the mirror never creates a
/// Namespace. A namespaced object whose Namespace is missing on the target
/// is an unmet prerequisite: reported (`--once` `Incomplete`), the rest is
/// mirrored, and it converges once the operator creates the Namespace.
#[tokio::test]
async fn r16_p0_2_missing_excluded_namespace_is_an_unmet_prerequisite() {
    let source = TestCluster::start().await;
    // Like a real cluster, the target refuses a create in a missing
    // Namespace (`404`), which is what makes the mirror's namespace helper
    // run at all.
    let target = TestCluster::start_with_namespace_lifecycle().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "team").await;
    let _ = create_cm(&source, "team", "cm1", json!({})).await;
    let _ = create_cm(&source, "kube-system", "cm-ok", json!({})).await;
    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/namespaces");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let err = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await
        .expect_err("a missing excluded Namespace is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in [
        "team/cm1",
        "Namespace \"team\"",
        "v1/namespaces is excluded",
    ] {
        assert!(msg.contains(needle), "must name {needle:?}: {msg}");
    }
    assert!(
        target
            .get_json(ns_gvr.clone(), None, "team")
            .await
            .is_none(),
        "the mirror created a Namespace of the excluded v1/namespaces"
    );
    let ns_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/api/v1/namespaces") && !r.contains("/api/v1/namespaces/"))
        .collect();
    assert!(ns_writes.is_empty(), "{ns_writes:?}");
    assert!(
        target
            .get_json(cms.clone(), Some("kube-system"), "cm-ok")
            .await
            .is_some(),
        "the rest of the pass must be mirrored"
    );

    // The operator creates the Namespace on the target: the pass converges.
    let _ = create_ns(&target, "team").await;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect("prerequisite met");
    assert!(target.get_json(cms, Some("team"), "cm1").await.is_some());
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R16 P0-2 (cascade rule): a target Namespace with no source counterpart is
/// not pruned while an exclusion may select objects inside a Namespace —
/// whether or not it holds such an object right now (R18 P0-4: an emptiness
/// check races the next create). Its content of MIRRORED GVRs is still
/// pruned.
#[tokio::test]
async fn r16_p0_2_namespace_prune_spares_objects_of_an_excluded_gvr() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let secrets = GroupVersionResource::core_v1("secrets");
    let secret = |ns: &str| {
        json!({"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": "keep", "namespace": ns}, "type": "Opaque", "data": {"k": "dg=="}})
    };
    // `vault` holds an excluded Secret; `scratch` holds nothing protected.
    let _ = create_ns(&target, "vault").await;
    let _ = create_ns(&target, "scratch").await;
    let kept = target
        .create_json(secrets.clone(), Some("vault"), &secret("vault"))
        .await;
    let _ = create_cm(&target, "scratch", "junk", json!({})).await;
    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await
        .expect_err("conflict");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in ["Namespace \"vault\"", "Namespace \"scratch\"", "v1/secrets"] {
        assert!(msg.contains(needle), "must name {needle:?}: {msg}");
    }
    let vault = target
        .get_json(ns_gvr.clone(), None, "vault")
        .await
        .expect("Namespace holding excluded objects must stay");
    assert!(!is_terminating(&vault), "{vault}");
    let still = target
        .get_json(secrets.clone(), Some("vault"), "keep")
        .await
        .expect("excluded Secret must stay");
    assert_eq!(uid_of(&still), uid_of(&kept));
    assert!(
        target_deletes(&tgt_proxy, "/api/v1/namespaces/vault").is_empty(),
        "{:?}",
        tgt_proxy.non_get_requests()
    );
    // The Namespace holding no excluded object right now is held as well,
    // and what it holds of a mirrored GVR is pruned.
    let scratch = target
        .get_json(ns_gvr, None, "scratch")
        .await
        .expect("a Namespace is never deleted under a namespaced exclusion");
    assert!(!is_terminating(&scratch), "{scratch}");
    assert!(
        target_deletes(&tgt_proxy, "/api/v1/namespaces/scratch").len() == 1
            && target_deletes(&tgt_proxy, "/configmaps/junk").len() == 1,
        "only the ConfigMap inside it is deleted: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("scratch"),
                "junk"
            )
            .await
            .is_none()
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P1-3 ------------------------------------------------------------------

fn service_body(name: &str, cluster_ip: &str, port: u16) -> Value {
    json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"type": "ClusterIP", "clusterIP": cluster_ip, "clusterIPs": [cluster_ip],
            "selector": {"app": name}, "ports": [{"name": "http", "port": port, "protocol": "TCP"}]}})
}

/// R16 P1-3: a second pass over a Service that holds a REAL allocator
/// reservation on the target (same ClusterIP, created by the first pass).
/// The target validates the allocation before the name (a re-`POST` answers
/// `422` "already allocated", never `409`), so Services are reconciled
/// `GET`-first.
#[tokio::test]
async fn r16_p1_3_second_pass_reconciles_a_service_holding_its_cluster_ip() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("web", "10.96.0.50", 80),
        )
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("first pass");
    let first = target
        .get_json(services.clone(), Some("default"), "web")
        .await
        .expect("mirrored Service");
    assert_eq!(first.pointer("/spec/clusterIP"), Some(&json!("10.96.0.50")));
    // The reservation is real: the target refuses the address to anyone else.
    let taken = target
        .admin
        .create(
            &RequestContext::default(),
            &CollectionRef::new(
                services.clone(),
                NamespaceScope::Namespaced("default".to_owned()),
            ),
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&service_body("thief", "10.96.0.50", 80)).expect("json"),
            ),
            &CreateOptions::default(),
        )
        .await
        .expect_err("address is reserved");
    assert!(taken.to_string().contains("already allocated"), "{taken}");

    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("a second pass over an existing Service must succeed");
    let second = target
        .get_json(services.clone(), Some("default"), "web")
        .await
        .expect("Service");
    assert_eq!(uid_of(&second), uid_of(&first), "must not be re-created");
    let service_posts: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| {
            r.starts_with("POST /api/v1/namespaces/default/services") && !r.contains("dryRun")
        })
        .collect();
    assert_eq!(
        service_posts.len(),
        1,
        "one create, then GET-first: {service_posts:?}"
    );

    // A changed Service is updated in place on the third pass.
    let mut changed = source
        .get_json(services.clone(), Some("default"), "web")
        .await
        .expect("source Service");
    set_nested(
        &mut changed,
        "spec",
        "ports",
        json!([{"name": "http", "port": 8080, "protocol": "TCP", "targetPort": 8080}]),
    );
    let _ = source
        .update_json(services.clone(), Some("default"), "web", &changed)
        .await;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("third pass");
    let third = target
        .get_json(services, Some("default"), "web")
        .await
        .expect("Service");
    assert_eq!(third.pointer("/spec/ports/0/port"), Some(&json!(8080)));
    assert_eq!(uid_of(&third), uid_of(&first));
    assert_verify_equal(&src, &tgt, "Service passes").await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P1-4 ------------------------------------------------------------------

/// R16 P1-4: the source allocates Services from `10.43.0.0/16` (K3s), the
/// target from the default `10.96.0.0/12`. The mirror refuses to start —
/// before ANY write — naming the server flag; with Services excluded, or a
/// target started on the source's range, it mirrors them exactly.
#[tokio::test]
async fn r16_p1_4_service_cidr_mismatch_is_refused_before_any_write() {
    let source = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("kubernetes", "10.43.0.1", 443),
        )
        .await;
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("dns", "10.43.0.10", 53),
        )
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let refused = |err: rk_shadow_mirror::MirrorError| {
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{KIND_MISMATCH}: {err}"
        );
        let msg = err.to_string();
        for needle in [
            "--service-cidr",
            "10.43.0.",
            "10.96.0.0/12",
            "--exclude-gvr v1/services",
        ] {
            assert!(msg.contains(needle), "refusal must name {needle:?}: {msg}");
        }
    };
    refused(
        MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await
            .expect_err("--once must refuse a target on another Service range"),
    );
    match MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
    {
        Ok(handle) => {
            handle.shutdown().await;
            panic!("continuous mode must refuse a target on another Service range");
        }
        Err(err) => refused(err),
    }
    // Nothing was persisted: only dry-run probes left the mirror.
    let writes = tgt_proxy.non_get_requests();
    assert!(!writes.is_empty(), "the range is probed on the target");
    assert!(
        writes
            .iter()
            .all(|r| r.starts_with("POST ") && r.contains("dryRun=All")),
        "{writes:?}"
    );
    assert!(
        target
            .get_json(GroupVersionResource::core_v1("namespaces"), None, "default")
            .await
            .is_none(),
        "refused before any write"
    );

    // Excluding Services lifts the requirement (and mirrors none).
    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/services");
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect("with Services excluded");
    assert!(
        target
            .get_json(services.clone(), Some("default"), "dns")
            .await
            .is_none()
    );

    // A target started on the source's range mirrors them exactly.
    let matching = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
    let tgt2 = target_client(&matching.url);
    let _ = MirrorEngine::new(src.clone(), tgt2.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("matching Service range");
    for (name, ip) in [("kubernetes", "10.43.0.1"), ("dns", "10.43.0.10")] {
        let svc = matching
            .get_json(services.clone(), Some("default"), name)
            .await
            .expect("mirrored Service");
        assert_eq!(svc.pointer("/spec/clusterIP"), Some(&json!(ip)), "{svc}");
    }
    assert_verify_equal(&src, &tgt2, "matching Service range").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P1-5 ------------------------------------------------------------------

fn node_lease_gvr() -> GroupVersionResource {
    GroupVersionResource::new("coordination.k8s.io", "v1", "leases")
}

async fn create_node_and_lease(cluster: &TestCluster, node: &str) {
    let _ = cluster
        .create_json(
            GroupVersionResource::core_v1("nodes"),
            None,
            &json!({"apiVersion": "v1", "kind": "Node", "metadata": {"name": node}}),
        )
        .await;
    let _ = cluster
        .create_json(
            node_lease_gvr(),
            Some("kube-node-lease"),
            &json!({"apiVersion": "coordination.k8s.io/v1", "kind": "Lease",
                "metadata": {"name": node, "namespace": "kube-node-lease"},
                "spec": {"holderIdentity": node, "leaseDurationSeconds": 40,
                    "renewTime": "2026-12-05T10:00:00.000000Z"}}),
        )
        .await;
}

/// A node agent's heartbeat: renews `kube-node-lease/<node>` every 50 ms
/// (and re-creates it when it is gone), like a kubelet.
fn spawn_node_agent(cluster: &TestCluster, node: &'static str) -> JoinHandle<()> {
    let admin = cluster.admin.clone();
    tokio::spawn(async move {
        let ctx = RequestContext::default();
        let target = obj_ref(node_lease_gvr(), Some("kube-node-lease"), node);
        let mut tick = 0_u32;
        loop {
            tick += 1;
            let renew = format!(
                "2026-12-05T11:{:02}:{:02}.000000Z",
                (tick / 60) % 60,
                tick % 60
            );
            if let Some(mut lease) =
                admin_get(&admin, node_lease_gvr(), Some("kube-node-lease"), node).await
            {
                set_nested(&mut lease, "spec", "renewTime", json!(renew));
                let bytes = serde_json::to_vec(&lease).expect("json");
                drop(
                    admin
                        .update(
                            &ctx,
                            &target,
                            EncodedBody::new(ContentFormat::Json, bytes),
                            &UpdateOptions::default(),
                        )
                        .await,
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
}

/// R16 P1-5: a target whose node agent keeps renewing its Lease can never
/// converge (the agent re-creates the pruned Node / Lease, or fights the
/// mirror over a same-name one). The mirror refuses to start before any
/// write unless BOTH `v1/nodes` and `coordination.k8s.io/v1/leases` are
/// excluded; a passive target is mirrored (and its stale Node / Lease
/// pruned).
#[tokio::test]
async fn r16_p1_5_active_target_node_agent_is_refused_unless_excluded() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let nodes = GroupVersionResource::core_v1("nodes");
    let _ = create_ns(&source, "kube-node-lease").await;
    let _ = create_ns(&target, "kube-node-lease").await;
    create_node_and_lease(&target, "tgt-node").await;
    let agent = spawn_node_agent(&target, "tgt-node");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let refused = |err: rk_shadow_mirror::MirrorError, counterpart: &str| {
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{KIND_MISMATCH}: {err}"
        );
        let msg = err.to_string();
        for needle in [
            "kube-node-lease/tgt-node",
            "PASSIVE shadow target",
            "v1/nodes",
            "coordination.k8s.io/v1/leases",
            counterpart,
        ] {
            assert!(msg.contains(needle), "refusal must name {needle:?}: {msg}");
        }
    };
    refused(
        MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await
            .expect_err("an active node agent must be refused"),
        "no source counterpart",
    );
    match MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
    {
        Ok(handle) => {
            handle.shutdown().await;
            panic!("continuous mode must refuse an active node agent");
        }
        Err(err) => refused(err, "no source counterpart"),
    }
    // A same-name source node does not hide the agent.
    create_node_and_lease(&source, "tgt-node").await;
    refused(
        MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await
            .expect_err("a same-name source node must not hide the agent"),
        "same name exists on the source",
    );
    source.delete(nodes.clone(), None, "tgt-node").await;
    source
        .delete(node_lease_gvr(), Some("kube-node-lease"), "tgt-node")
        .await;
    // Excluding only one of the two is not enough.
    let mut one = fast_cfg();
    one.filter.exclude("v1/nodes");
    refused(
        MirrorEngine::new(src.clone(), tgt.clone(), one)
            .sync_once()
            .await
            .expect_err("Leases are still mirrored"),
        "no source counterpart",
    );
    assert!(
        tgt_proxy.non_get_requests().is_empty(),
        "refused before any write: {:?}",
        tgt_proxy.non_get_requests()
    );

    // Both excluded: the mirror runs and leaves the agent's objects alone.
    let mut both = fast_cfg();
    both.filter.exclude("v1/nodes");
    both.filter.exclude("coordination.k8s.io/v1/leases");
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), both)
        .sync_once()
        .await
        .expect("with nodes and leases excluded");
    assert!(
        target
            .get_json(nodes.clone(), None, "tgt-node")
            .await
            .is_some()
    );
    assert!(
        target
            .get_json(node_lease_gvr(), Some("kube-node-lease"), "tgt-node")
            .await
            .is_some()
    );

    // A passive target (the agent is gone) is mirrored: the leftover Node
    // and Lease have no source counterpart and are pruned.
    agent.abort();
    drop(agent.await);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("passive target");
    assert!(target.get_json(nodes, None, "tgt-node").await.is_none());
    assert!(
        target
            .get_json(node_lease_gvr(), Some("kube-node-lease"), "tgt-node")
            .await
            .is_none()
    );
    assert_verify_equal(&src, &tgt, "passive target").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P1-6 ------------------------------------------------------------------

fn eph_names(pod: &Value) -> Vec<String> {
    pod.pointer("/spec/ephemeralContainers")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|c| c.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect()
}

/// R16 P1-6 against the REAL API server (which does not serve
/// `pods/ephemeralcontainers`): a source Pod carrying an ephemeral
/// container bootstraps onto an EMPTY target as its base Pod; the missing
/// ephemeral container is recorded pending with a clear reason, the rest of
/// the bootstrap runs, `--once` is `Incomplete`, continuous mode starts
/// not-ready, and `verify` reports the Pod as drift.
#[tokio::test]
async fn r16_p1_6_ephemeral_pod_bootstraps_as_base_pod_and_is_reported_pending() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.set_hide_ephemeral_containers(true);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let src_pod = source
        .seed_pod_with_ephemeral_container("dbg-pod", "src-dbg-pod", "Always", None, "dbg")
        .await;
    let _ = create_cm(&source, "default", "other", json!({})).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("a Pod missing its ephemeral containers is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in ["dbg-pod", "pods/ephemeralcontainers", "\"dbg\""] {
        assert!(
            msg.contains(needle),
            "pending reason must name {needle:?}: {msg}"
        );
    }
    let base = target
        .get_json(pods.clone(), Some("default"), "dbg-pod")
        .await
        .expect("the base Pod must be created");
    assert_eq!(
        source_uid_tag(&base).as_deref(),
        Some(uid_of(&src_pod).as_str())
    );
    assert_eq!(base.pointer("/spec/containers/0/name"), Some(&json!("c1")));
    assert!(eph_names(&base).is_empty(), "{base}");
    assert!(
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("default"),
                "other"
            )
            .await
            .is_some(),
        "the bootstrap must continue past the pending Pod"
    );
    // `verify` reports exactly that drift.
    let report = verify_now(&src, &tgt).await;
    assert!(
        report.diffs.iter().any(|d| d.name == "dbg-pod"
            && matches!(&d.detail, ObjectDiffKind::ContentMismatch { paths }
                if paths.iter().any(|p| p.contains("ephemeralContainers")))),
        "verify must report the missing ephemeral containers:\n{report}"
    );

    // A second pass keeps the base Pod (no delete, no re-create).
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("still pending");
    let again = target
        .get_json(pods.clone(), Some("default"), "dbg-pod")
        .await
        .expect("base Pod");
    assert_eq!(uid_of(&again), uid_of(&base));
    assert!(target_deletes(&tgt_proxy, "/pods/dbg-pod").is_empty());

    // Continuous mode starts (bootstrap does not exit) and reports the hold.
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("a pending Pod must not abort continuous bootstrap");
    assert!(!handle.is_ready());
    assert_eq!(handle.metrics().held_objects.get(), 1);
    // Once the source Pod is gone the hold is released.
    source
        .delete(pods.clone(), Some("default"), "dbg-pod")
        .await;
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(pods.clone(), Some("default"), "dbg-pod")
            .await
            .is_none()
            && handle.is_ready()
    })
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R16 P1-6 against a target that serves `pods/ephemeralcontainers`
/// ([`EphFake`], the upstream API shape): the Pod is replayed in two stages
/// — base Pod `POST`, then the ephemeral containers through the
/// subresource — onto an initially EMPTY target; a later-added ephemeral
/// container is appended; a stale target incarnation is replaced and gets
/// its ephemeral containers back.
#[tokio::test]
async fn r16_p1_6_ephemeral_pod_two_stage_replay_through_the_subresource() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let src_pod = source
        .seed_pod_with_ephemeral_container("dbg-pod", "src-dbg-pod", "Always", None, "dbg")
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("two-stage bootstrap onto an empty target");
    let mirrored = target
        .get_json(pods.clone(), Some("default"), "dbg-pod")
        .await
        .expect("mirrored Pod");
    assert_eq!(eph_names(&mirrored), ["dbg"], "{mirrored}");
    let pod_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/pods"))
        .collect();
    assert_eq!(
        pod_writes.first().map(String::as_str),
        Some("POST /api/v1/namespaces/default/pods"),
        "{pod_writes:?}"
    );
    assert!(
        pod_writes
            .iter()
            .any(|r| r == "PUT /api/v1/namespaces/default/pods/dbg-pod/ephemeralcontainers"),
        "{pod_writes:?}"
    );
    assert_verify_equal(&src, &tgt, "two-stage bootstrap").await;

    // Idempotent: a second pass writes nothing to the Pod.
    let writes_before = tgt_proxy.non_get_requests().len();
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("second pass");
    let later: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .skip(writes_before)
        .filter(|r| r.contains("/pods/dbg-pod"))
        .collect();
    assert!(later.is_empty(), "{later:?}");

    // An ephemeral container added on the source later is appended.
    let _ = source
        .seed_pod_with_ephemeral_containers(
            "dbg-pod",
            &uid_of(&src_pod),
            "Always",
            None,
            &["dbg", "dbg2"],
        )
        .await;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("append pass");
    let appended = target
        .get_json(pods.clone(), Some("default"), "dbg-pod")
        .await
        .expect("Pod");
    assert_eq!(eph_names(&appended), ["dbg", "dbg2"], "{appended}");
    assert_eq!(uid_of(&appended), uid_of(&mirrored), "appended in place");
    assert_verify_equal(&src, &tgt, "appended ephemeral container").await;

    // A stale target incarnation (mirrors another source uid) is replaced
    // in two stages as well.
    let _ = source
        .seed_pod_with_ephemeral_container("dbg-pod", "src-dbg-pod-2", "Always", None, "dbg")
        .await;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("replacement pass");
    let replaced = target
        .get_json(pods, Some("default"), "dbg-pod")
        .await
        .expect("Pod");
    assert_ne!(uid_of(&replaced), uid_of(&mirrored), "re-created");
    assert_eq!(source_uid_tag(&replaced).as_deref(), Some("src-dbg-pod-2"));
    assert_eq!(eph_names(&replaced), ["dbg"], "{replaced}");
    assert_verify_equal(&src, &tgt, "replaced incarnation").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P1-7 ------------------------------------------------------------------

/// R16 P1-7: in `--once`, a dependent's owner-triggered repair runs AFTER
/// the dependent vanished from the source. The repair must not merely
/// unlink the owner index and report success with the dependent orphaned
/// on the target: it observes the target, rechecks the source and prunes
/// the observed incarnation.
#[tokio::test]
async fn r16_p1_7_once_repair_of_a_vanished_dependent_prunes_the_target_orphan() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let secrets = GroupVersionResource::core_v1("secrets");
    let owner = create_cm(&source, "default", "once-owner", json!({})).await;
    create_owned_secret(&source, "once-dep", "once-owner", &uid_of(&owner)).await;
    // The interleaving of `r2_p1_5`: the owner's write lands first, the
    // dependent registers late, so its repair is queued for the drain.
    tgt_proxy.pre_delay_next(
        Method::POST,
        "/api/v1/namespaces/default/configmaps",
        false,
        Duration::from_millis(1500),
    );
    tgt_proxy.pre_delay_next(
        Method::POST,
        "/api/v1/namespaces/default/secrets",
        false,
        Duration::from_millis(3000),
    );
    // The dependent is deleted on the source right before the repair's
    // fresh source read.
    let src_admin = source.admin.clone();
    let dep_gvr = secrets.clone();
    proxy.before_next(
        Method::GET,
        "/api/v1/namespaces/default/secrets/once-dep",
        Box::new(move || {
            Box::pin(async move {
                let _ = src_admin
                    .delete(
                        &RequestContext::default(),
                        &obj_ref(dep_gvr, Some("default"), "once-dep"),
                        &DeleteOptions::default(),
                    )
                    .await
                    .expect("delete dependent on source");
            })
        }),
    );
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await;
    assert_eq!(
        proxy.hooks_fired(),
        1,
        "the repair must re-read the dependent"
    );
    assert_eq!(tgt_proxy.pre_delay_done(), 2);
    let orphan = target.get_json(secrets, Some("default"), "once-dep").await;
    assert!(
        outcome.is_err() || orphan.is_none(),
        "--once reported success with a known orphan on the target: {orphan:?}"
    );
    let _ = outcome.expect("the vanished dependent is pruned, so the pass converges");
    assert!(orphan.is_none());
    assert_verify_equal(&src, &tgt, "--once after vanished dependent").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R16 P2 + binary end-to-end -------------------------------------------------

async fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    listener.local_addr().expect("addr").port()
}

/// Definition of done: the SHIPPED binary, driven through its real entry
/// point against two real API servers started here — `--help` (R16 P2), a
/// continuous bootstrap, live changes, an exclusion, `verify`, and a
/// graceful `SIGTERM`.
///
/// R18 adds, on the same run: an EXCLUDED-GVR cascade case (a target-only
/// ConfigMap that owns an excluded Secret is held, not pruned, until the
/// operator removes the ownerReference) and a HELD-OBJECT case (a live
/// Service outside the target's Service range is held and reported on
/// `/readyz` with its address and the range while the collection keeps
/// replaying) — both released with the periodic reconcile disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_binary_end_to_end_bootstrap_live_change_exclusion_and_verify() {
    let bin = env!("CARGO_BIN_EXE_rk-shadow-mirror");

    // R16 P2: the help text states what both mutating modes do to the target.
    let help = tokio::process::Command::new(bin)
        .arg("--help")
        .output()
        .await
        .expect("run --help");
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout).into_owned();
    assert_eq!(help, rk_shadow_mirror::USAGE);
    for needle in [
        "OVERWRITE",
        "PRUNE",
        "--exclude-gvr",
        "--once",
        "passive",
        "--service-cidr",
        // R18 P0-3 / P2: the multi-version rule and the nature of the
        // node-agent check.
        "never ends at a version",
        "autoscaling/v1/horizontalpodautoscalers",
        "start-up observation",
    ] {
        assert!(
            help.contains(needle),
            "--help must mention {needle:?}:\n{help}"
        );
    }

    let source = TestCluster::start().await;
    // A target whose Service range is narrower than the source's default
    // `10.96.0.0/12` (the source publishes no ServiceCIDR).
    let target = TestCluster::start_with_service_cidr([10, 96, 0, 0], 16).await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let services = GroupVersionResource::core_v1("services");
    let secret = |name: &str, ns: &str| {
        json!({"apiVersion": "v1", "kind": "Secret",
            "metadata": {"name": name, "namespace": ns}, "type": "Opaque", "data": {"k": "dg=="}})
    };
    let _ = create_ns(&source, "default").await;
    let _ = create_cm(&source, "default", "e2e-cm", json!({})).await;
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("web", "10.96.0.77", 80),
        )
        .await;
    let _ = source
        .create_json(
            secrets.clone(),
            Some("default"),
            &secret("src-only", "default"),
        )
        .await;
    // Target-only objects: a ConfigMap (mirrored GVR: pruned), a same-name
    // ConfigMap with other content (overwritten) and a Secret (excluded
    // GVR: kept).
    let _ = create_cm(&target, "kube-system", "stale-cm", json!({})).await;
    let _ = create_cm(&source, "kube-system", "same-name", json!({})).await;
    let _ = target
        .create_json(
            cms.clone(),
            Some("kube-system"),
            &json!({"apiVersion": "v1", "kind": "ConfigMap",
                "metadata": {"name": "same-name", "namespace": "kube-system"},
                "data": {"k": "target-content"}}),
        )
        .await;
    // R18: the target-only ConfigMap `owner-cm` owns the excluded Secret.
    let owner_cm = create_cm(&target, "kube-system", "owner-cm", json!({})).await;
    let kept_secret = target
        .create_json(
            secrets.clone(),
            Some("kube-system"),
            &opaque_secret(
                "kube-system",
                "tgt-only",
                Some(("owner-cm", &uid_of(&owner_cm))),
            ),
        )
        .await;

    let dir = tempfile::tempdir().expect("tempdir");
    let src_kc = dir.path().join("source.kubeconfig");
    let tgt_kc = dir.path().join("target.kubeconfig");
    std::fs::write(&src_kc, make_kubeconfig("src", &proxy.url)).expect("write kubeconfig");
    std::fs::write(&tgt_kc, make_kubeconfig("tgt", &target.url)).expect("write kubeconfig");
    let kubeconfigs = [
        "--source-kubeconfig",
        src_kc.to_str().expect("utf8"),
        "--target-kubeconfig",
        tgt_kc.to_str().expect("utf8"),
    ];
    let status_addr: SocketAddr = format!("127.0.0.1:{}", free_port().await)
        .parse()
        .expect("addr");

    // Continuous mode through the real entry point.
    let mut child = tokio::process::Command::new(bin)
        .args(kubeconfigs)
        .args([
            "--exclude-gvr",
            "v1/secrets",
            "--reconcile-interval-secs",
            "0",
            "--exclusive-passive-target",
        ])
        .args(["--status-addr", &status_addr.to_string()])
        .kill_on_drop(true)
        .spawn()
        .expect("spawn rk-shadow-mirror");
    // R18 excluded-GVR case: bootstrap completes with `owner-cm` HELD —
    // pruning it would hand the excluded Secret to the garbage collector —
    // and `/readyz` says so.
    let readyz_url = format!("http://{status_addr}/readyz");
    wait_until(Duration::from_secs(60), || async {
        try_readyz(status_addr).await == Some(StatusCode::SERVICE_UNAVAILABLE)
            && http_get_text(&readyz_url).await.1.contains("owner-cm")
    })
    .await;
    let (_, held_body) = http_get_text(&readyz_url).await;
    for needle in [
        "held: v1/configmaps kube-system/owner-cm",
        "kube-system/tgt-only",
    ] {
        assert!(
            held_body.contains(needle),
            "/readyz must name {needle:?}:\n{held_body}"
        );
    }
    let owner_now = target
        .get_json(cms.clone(), Some("kube-system"), "owner-cm")
        .await
        .expect("the owner of an excluded Secret is not pruned");
    assert_eq!(uid_of(&owner_now), uid_of(&owner_cm));
    assert!(!is_terminating(&owner_now), "{owner_now}");
    let mut released = target
        .get_json(secrets.clone(), Some("kube-system"), "tgt-only")
        .await
        .expect("excluded Secret");
    assert_eq!(identity_of(&released), identity_of(&kept_secret));
    // The operator removes the ownerReference on the target; nothing else
    // changes, and the periodic reconcile is disabled: the held retry alone
    // prunes the ConfigMap and reports ready.
    set_nested(&mut released, "metadata", "ownerReferences", json!([]));
    let _ = target
        .update_json(secrets.clone(), Some("kube-system"), "tgt-only", &released)
        .await;
    wait_until(Duration::from_secs(60), || async {
        try_readyz(status_addr).await == Some(StatusCode::OK)
    })
    .await;
    assert!(
        target
            .get_json(cms.clone(), Some("kube-system"), "owner-cm")
            .await
            .is_none(),
        "released: the target-only ConfigMap is pruned"
    );

    // Bootstrap.
    let web = target
        .get_json(services.clone(), Some("default"), "web")
        .await
        .expect("Service mirrored by bootstrap");
    assert_eq!(web.pointer("/spec/clusterIP"), Some(&json!("10.96.0.77")));
    assert!(
        target
            .get_json(cms.clone(), Some("default"), "e2e-cm")
            .await
            .is_some()
    );
    assert!(
        target
            .get_json(cms.clone(), Some("kube-system"), "stale-cm")
            .await
            .is_none(),
        "a target-only object of a mirrored GVR is pruned"
    );
    let same = target
        .get_json(cms.clone(), Some("kube-system"), "same-name")
        .await
        .expect("same-name object");
    assert_eq!(
        same.pointer("/data/k"),
        Some(&json!("same-name")),
        "overwritten"
    );
    // Exclusion: nothing of `v1/secrets` is created or deleted.
    assert!(
        target
            .get_json(secrets.clone(), Some("default"), "src-only")
            .await
            .is_none()
    );
    let kept_now = target
        .get_json(secrets.clone(), Some("kube-system"), "tgt-only")
        .await
        .expect("a target-only object of an excluded GVR is kept");
    assert_eq!(uid_of(&kept_now), uid_of(&kept_secret));

    // Live changes: create, update, delete.
    let _ = create_cm(&source, "default", "live-cm", json!({})).await;
    let mut updated = source
        .get_json(cms.clone(), Some("default"), "e2e-cm")
        .await
        .expect("source cm");
    set_field(&mut updated, "data", json!({"k": "updated"}));
    let _ = source
        .update_json(cms.clone(), Some("default"), "e2e-cm", &updated)
        .await;
    source
        .delete(cms.clone(), Some("kube-system"), "same-name")
        .await;
    wait_until(Duration::from_secs(30), || async {
        target
            .get_json(cms.clone(), Some("default"), "live-cm")
            .await
            .is_some()
            && target
                .get_json(cms.clone(), Some("default"), "e2e-cm")
                .await
                .is_some_and(|cm| cm.pointer("/data/k") == Some(&json!("updated")))
            && target
                .get_json(cms.clone(), Some("kube-system"), "same-name")
                .await
                .is_none()
    })
    .await;

    // R18 held-object case: a live Service outside the target's range is
    // held (reported with its address and the range) and the Services
    // collection keeps replaying.
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("a-far", "10.100.0.9", 80),
        )
        .await;
    wait_until(Duration::from_secs(30), || async {
        http_get_text(&readyz_url).await.1.contains("default/a-far")
    })
    .await;
    let (code, held_body) = http_get_text(&readyz_url).await;
    assert_eq!(code, StatusCode::SERVICE_UNAVAILABLE, "{held_body}");
    for needle in [
        "held: v1/services default/a-far",
        "10.100.0.9",
        "10.96.0.0/16",
    ] {
        assert!(
            held_body.contains(needle),
            "/readyz must name {needle:?}:\n{held_body}"
        );
    }
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("z-near", "10.96.0.78", 80),
        )
        .await;
    wait_until(Duration::from_secs(30), || async {
        target
            .get_json(services.clone(), Some("default"), "z-near")
            .await
            .is_some()
    })
    .await;
    assert!(
        target
            .get_json(services.clone(), Some("default"), "a-far")
            .await
            .is_none()
    );
    source
        .delete(services.clone(), Some("default"), "a-far")
        .await;
    wait_until(Duration::from_secs(30), || async {
        try_readyz(status_addr).await == Some(StatusCode::OK)
    })
    .await;

    // `verify` through the binary: equal under the same exclusion, drift
    // without it (the excluded Secrets differ on purpose).
    let verify = |extra: &'static [&'static str]| {
        let mut cmd = tokio::process::Command::new(bin);
        let _ = cmd.arg("verify").args(kubeconfigs).args(extra);
        async move { cmd.output().await.expect("run verify") }
    };
    let equal = verify(&["--exclude-gvr", "v1/secrets"]).await;
    assert!(
        equal.status.success(),
        "verify must report equality:\n{}\n{}",
        String::from_utf8_lossy(&equal.stdout),
        String::from_utf8_lossy(&equal.stderr)
    );
    let drift = verify(&[]).await;
    assert_eq!(drift.status.code(), Some(1), "excluded Secrets differ");
    let drift_out = String::from_utf8_lossy(&drift.stdout).into_owned();
    assert!(
        drift_out.contains("src-only") && drift_out.contains("tgt-only"),
        "{drift_out}"
    );

    // Graceful stop.
    let pid = child.id().expect("child pid").to_string();
    let killed = tokio::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .await
        .expect("send SIGTERM");
    assert!(killed.success());
    let exit = tokio::time::timeout(Duration::from_secs(30), child.wait())
        .await
        .expect("the binary must stop on SIGTERM")
        .expect("wait");
    assert!(exit.success(), "graceful shutdown exits 0: {exit:?}");
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

// ===========================================================================
// Astra R18
// ===========================================================================

// r18-base-compatible-begin -------------------------------------------------
// Findings P0-1 .. P0-5: the reviewer's scenarios, written against the R17
// API only, so the same text runs against `8b06d0d` (where each one fails).

fn pod_resource() -> rk_shadow_mirror::DiscoveredResource {
    rk_shadow_mirror::DiscoveredResource {
        gvr: GroupVersionResource::core_v1("pods"),
        kind: "Pod".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    }
}

/// `(uid, resourceVersion, ownerReferences)`: everything a write, a delete
/// or a garbage-collector cascade would change.
fn identity_of(obj: &Value) -> (String, String, Value) {
    let rv = obj
        .pointer("/metadata/resourceVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let owners = obj
        .pointer("/metadata/ownerReferences")
        .cloned()
        .unwrap_or(Value::Null);
    (uid_of(obj), rv, owners)
}

fn opaque_secret(namespace: &str, name: &str, owner: Option<(&str, &str)>) -> Value {
    let mut meta = json!({"name": name, "namespace": namespace});
    if let Some((owner, owner_uid)) = owner {
        set_field(
            &mut meta,
            "ownerReferences",
            json!([{"apiVersion": "v1", "kind": "ConfigMap", "name": owner, "uid": owner_uid}]),
        );
    }
    json!({"apiVersion": "v1", "kind": "Secret", "metadata": meta,
        "type": "Opaque", "data": {"k": "dg=="}})
}

/// Hook adopting a target object IN PLACE for another source object, the
/// way a concurrent relist of the mirror does: same target uid, new
/// `source-uid` annotation (and label `marker`, when given).
fn adopt_in_place_hook(
    admin: RemoteClient,
    gvr: GroupVersionResource,
    namespace: Option<&'static str>,
    name: &'static str,
    new_source_uid: String,
    marker: Option<&'static str>,
) -> DeleteHook {
    Box::new(move || {
        Box::pin(async move {
            let mut obj = admin_get(&admin, gvr.clone(), namespace, name)
                .await
                .expect("target object to adopt in place");
            set_nested(
                &mut obj,
                "metadata",
                "annotations",
                json!({rk_shadow_mirror::SOURCE_UID_ANNOTATION: new_source_uid}),
            );
            if let Some(marker) = marker {
                set_nested(&mut obj, "metadata", "labels", json!({"marker": marker}));
            }
            let _ = admin
                .update(
                    &RequestContext::default(),
                    &obj_ref(gvr, namespace, name),
                    EncodedBody::new(
                        ContentFormat::Json,
                        serde_json::to_vec(&obj).expect("encode"),
                    ),
                    &UpdateOptions::default(),
                )
                .await
                .expect("adopt in place");
        })
    })
}

/// R18 P0-1 through the engine. Source object A is mirrored; while its
/// watch is held, A is (for `PUT`: modified and) deleted and a same-name B
/// is created. The buffered event of A then reaches its target mutation —
/// and between the mirror's observation of the target (still A's copy) and
/// that `method` request, the target object is adopted IN PLACE for B (same
/// uid, B's annotation and content).
///
/// The UID alone cannot tell the two apart: the conflict retry of a `PUT`
/// would write A's content, and a `DELETE` bound to the uid would delete
/// B's copy. Bound to the observed provenance, the mutation is abandoned
/// and the decision restarts: the object keeps its uid, B's content and
/// B's annotation.
async fn in_place_adoption_between_observation_and_mutation(kind: StaleKind, method: Method) {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    if let Some(ns) = kind.namespace {
        let _ = create_ns(&source, ns).await;
    }
    let name = "pv-obj";
    let a = source
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "a1"))
        .await;
    let uid_a = uid_of(&a);
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, name)
            .await
            .is_some_and(|o| source_uid_tag(&o).as_deref() == Some(uid_a.as_str()))
    })
    .await;
    let tgt_uid = uid_of(&kind.get(&target, name).await.expect("mirrored A"));

    proxy.hold_watch(kind.watch_needle);
    if method == Method::PUT {
        let mut modified = a.clone();
        set_nested(&mut modified, "metadata", "labels", json!({"marker": "a2"}));
        let _ = source
            .update_json(kind.gvr.clone(), kind.namespace, name, &modified)
            .await;
    }
    source.delete(kind.gvr.clone(), kind.namespace, name).await;
    let b = source
        .create_json(kind.gvr.clone(), kind.namespace, &kind.body(name, "b1"))
        .await;
    let uid_b = uid_of(&b);
    assert_ne!(uid_a, uid_b);
    let _ = source
        .create_json(
            kind.gvr.clone(),
            kind.namespace,
            &kind.body("pv-sentinel", "s"),
        )
        .await;
    // The barrier: right before the mirror's first `method` on the object.
    let obj_path = format!("{}{name}", kind.path_prefix);
    tgt_proxy.before_next(
        method.clone(),
        &obj_path,
        adopt_in_place_hook(
            target.admin.clone(),
            kind.gvr.clone(),
            kind.namespace,
            name,
            uid_b.clone(),
            Some("b1"),
        ),
    );
    proxy.release_watch();
    wait_until(Duration::from_secs(10), || async {
        kind.get(&target, "pv-sentinel").await.is_some()
    })
    .await;
    assert_eq!(
        tgt_proxy.hooks_fired(),
        1,
        "the stale event of A must have reached its {method}: {:?}",
        tgt_proxy.non_get_requests()
    );
    let now = kind
        .get(&target, name)
        .await
        .expect("the object adopted for B must survive the stale event of A");
    assert_eq!(
        uid_of(&now),
        tgt_uid,
        "the stale {method} of A deleted / re-created the object adopted for B: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(!is_terminating(&now), "{now}");
    assert_eq!(marker_of(&now).as_deref(), Some("b1"), "{now}");
    assert_eq!(
        source_uid_tag(&now).as_deref(),
        Some(uid_b.as_str()),
        "{now}"
    );
    assert_verify_equal(&src, &tgt, "after in-place adoption").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

#[tokio::test]
async fn r18_p0_1_in_place_adoption_before_put_namespaced() {
    Box::pin(in_place_adoption_between_observation_and_mutation(
        StaleKind::configmaps(),
        Method::PUT,
    ))
    .await;
}

#[tokio::test]
async fn r18_p0_1_in_place_adoption_before_put_cluster_scoped() {
    Box::pin(in_place_adoption_between_observation_and_mutation(
        StaleKind::cluster_roles(),
        Method::PUT,
    ))
    .await;
}

#[tokio::test]
async fn r18_p0_1_in_place_adoption_before_delete_namespaced() {
    Box::pin(in_place_adoption_between_observation_and_mutation(
        StaleKind::configmaps(),
        Method::DELETE,
    ))
    .await;
}

#[tokio::test]
async fn r18_p0_1_in_place_adoption_before_delete_cluster_scoped() {
    Box::pin(in_place_adoption_between_observation_and_mutation(
        StaleKind::cluster_roles(),
        Method::DELETE,
    ))
    .await;
}

/// R18 P0-1, the two subresource retries: the target Pod the decision
/// observed (A's copy) is adopted in place for B right before the `/status`
/// `PUT` (resp. the `/ephemeralcontainers` `PUT`) lands. The `409` retry
/// must not re-send A's status / ephemeral containers to the object that
/// now mirrors B: it is `TargetChanged`, and nothing of A is written.
#[tokio::test]
async fn r18_p0_1_in_place_adoption_during_status_and_ephemeral_container_retries() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers(&target);
    let _ = create_ns(&target, "default").await;
    let pods = GroupVersionResource::core_v1("pods");
    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    let res = pod_resource();

    // `/status`.
    let observed = target
        .seed_pod_with_ephemeral_containers("st-pod", "tgt-st-pod", "Always", Some("src-a"), &[])
        .await;
    let mut desired = observed.clone();
    set_nested(&mut desired, "status", "message", json!("status of A"));
    tgt_proxy.before_next(
        Method::PUT,
        "/api/v1/namespaces/default/pods/st-pod/status",
        adopt_in_place_hook(
            target.admin.clone(),
            pods.clone(),
            Some("default"),
            "st-pod",
            "src-b".to_owned(),
            None,
        ),
    );
    let outcome = tgt
        .apply_object_pinned(
            &res,
            &desired,
            rk_shadow_mirror::target::ApplyPin::Observed(&observed),
            &metrics,
        )
        .await;
    assert_eq!(
        tgt_proxy.hooks_fired(),
        1,
        "the /status PUT must be reached"
    );
    let now = target
        .get_json(pods.clone(), Some("default"), "st-pod")
        .await
        .expect("pod");
    assert_eq!(source_uid_tag(&now).as_deref(), Some("src-b"), "{now}");
    assert_ne!(
        now.pointer("/status/message"),
        Some(&json!("status of A")),
        "the /status conflict retry wrote A's status onto the object adopted for B"
    );
    let err = outcome
        .map(|applied| applied.outcome)
        .expect_err("an in-place adoption during the /status retry restarts the decision");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::TargetChanged,
        "{KIND_MISMATCH}: {err}"
    );

    // `/ephemeralcontainers`.
    let observed = target
        .seed_pod_with_ephemeral_containers("eph-pod", "tgt-eph-pod", "Always", Some("src-a"), &[])
        .await;
    let shape = target
        .seed_pod_with_ephemeral_container("eph-shape", "tgt-eph-shape", "Always", None, "dbg")
        .await;
    let mut desired = observed.clone();
    set_nested(
        &mut desired,
        "spec",
        "ephemeralContainers",
        shape
            .pointer("/spec/ephemeralContainers")
            .cloned()
            .expect("ephemeral containers"),
    );
    tgt_proxy.before_next(
        Method::PUT,
        "/api/v1/namespaces/default/pods/eph-pod/ephemeralcontainers",
        adopt_in_place_hook(
            target.admin.clone(),
            pods.clone(),
            Some("default"),
            "eph-pod",
            "src-b".to_owned(),
            None,
        ),
    );
    let outcome = tgt
        .apply_object_pinned(
            &res,
            &desired,
            rk_shadow_mirror::target::ApplyPin::Observed(&observed),
            &metrics,
        )
        .await;
    assert_eq!(
        tgt_proxy.hooks_fired(),
        2,
        "the /ephemeralcontainers PUT must be reached"
    );
    let now = target
        .get_json(pods, Some("default"), "eph-pod")
        .await
        .expect("pod");
    assert_eq!(source_uid_tag(&now).as_deref(), Some("src-b"), "{now}");
    assert!(
        eph_names(&now).is_empty(),
        "the retry added A's ephemeral container to the object adopted for B: {now}"
    );
    let err = outcome
        .map(|applied| applied.outcome)
        .expect_err("an in-place adoption during the ephemeral-container retry restarts");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::TargetChanged,
        "{KIND_MISMATCH}: {err}"
    );
    tgt_proxy.shutdown().await;
}

/// R18 P0-2. Source CRD A is terminating (an instance holds it). The mirror
/// creates target CRD A' and waits for it to be established; DURING that
/// wait A' is replaced by an unrelated CRD B of the same name, holding its
/// own instance. From that moment the source cannot be asked about the CRD
/// any more (`503`), so no fresh decision about B can be taken.
///
/// The wait is by name: unpinned, it accepts B, lists B's collection and
/// overwrites / prunes B's instances with A's. Pinned to A', it rejects the
/// replacement before a single instance of B is listed.
#[tokio::test]
async fn r18_p0_2_replacement_crd_during_the_establishment_wait_keeps_its_instances() {
    Box::pin(replacement_of_a_terminating_crds_target_keeps_its_instances(true)).await;
}

/// R18 P0-2, the second half of the pin: the replacement lands AFTER the
/// establishment wait accepted A', while the instance reconciliation holds
/// the source's listed page (the barrier is the source `LIST` of the
/// collection). The parent pin is re-checked before a listed instance is
/// acted on, so B's instances are not touched either.
#[tokio::test]
async fn r18_p0_2_replacement_crd_during_instance_reconciliation_keeps_its_instances() {
    Box::pin(replacement_of_a_terminating_crds_target_keeps_its_instances(false)).await;
}

async fn replacement_of_a_terminating_crds_target_keeps_its_instances(during_wait: bool) {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = simple_crd("swapw.example.io", "swapws", "swapw", "SwapW");
    let crd_name = "swapws.swapw.example.io";
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    wait_served(&source, "/apis/swapw.example.io/v1").await;
    let gvr = GroupVersionResource::new("swapw.example.io", "v1", "swapws");
    let _ = source
        .create_json(
            gvr.clone(),
            Some("default"),
            &cr_body(
                "swapw.example.io",
                "SwapW",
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
    })
    .await;

    let swapped = Arc::new(Mutex::new(None));
    let swap = swap_target_crd_hook(
        target.admin.clone(),
        crd_name,
        with_source_uid(build_crd_json(&def), "unrelated-source-uid"),
        gvr.clone(),
        cr_body("swapw.example.io", "SwapW", "b-inst", &json!({})),
        Arc::clone(&swapped),
    );
    let src_state = Arc::clone(&proxy.state);
    let crd_path = format!("{CRD_LIST_PATH}/{crd_name}");
    let swap_and_blind: DeleteHook = Box::new(move || {
        Box::pin(async move {
            swap().await;
            for path in [CRD_LIST_PATH.to_owned(), crd_path] {
                lock(&src_state.faults).push(Fault {
                    path,
                    watch: false,
                    remaining: usize::MAX,
                    status: 503,
                });
            }
        })
    });
    if during_wait {
        // Right after the mirror's `POST` of A' was answered.
        tgt_proxy.after_next(Method::POST, CRD_LIST_PATH, swap_and_blind);
    } else {
        // Right after the source answered the collection `LIST` (the wait
        // for A' is over, the listed page is in the mirror's hands).
        proxy.after_next(
            Method::GET,
            "/apis/swapw.example.io/v1/swapws",
            swap_and_blind,
        );
    }
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await;
    assert_eq!(
        tgt_proxy.hooks_fired() + proxy.hooks_fired(),
        1,
        "the replacement must have been installed at the barrier"
    );
    let b_uid = lock(&swapped).clone().expect("replacement B installed");
    if during_wait {
        // Rejected AT the wait: the source collection is not even listed.
        let lists: Vec<String> = proxy
            .requests()
            .into_iter()
            .filter(|r| r.starts_with("GET /apis/swapw.example.io/v1/swapws"))
            .collect();
        assert!(
            lists.is_empty(),
            "the establishment wait accepted the replacement: {lists:?}"
        );
    }
    let instance_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/swapw.example.io/"))
        .collect();
    assert!(
        instance_writes.is_empty(),
        "the mirror acted on the instances of replacement CRD B: {instance_writes:?}"
    );
    assert!(
        try_get(&target, gvr.clone(), Some("default"), "b-inst")
            .await
            .is_some(),
        "B's instance was pruned"
    );
    assert!(
        try_get(&target, gvr, Some("default"), "held")
            .await
            .is_none(),
        "A's instance was written into B's collection"
    );
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("replacement CRD B");
    assert_eq!(uid_of(&crd_now), b_uid);
    assert!(!is_terminating(&crd_now), "{crd_now}");
    assert!(
        outcome.is_err(),
        "the pass cannot have converged: the source CRD is unreadable"
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R18 P0-3. A CRD serves `v1beta1` and stores `v1`. The operator excludes
/// `example.io/v1beta1/widgets`. Both versions are ONE stored collection,
/// so the exclusion covers the Widgets through whichever version the mirror
/// would use: ordinary replay neither creates the source Widget nor prunes
/// the target-only one (through `v1`), and a CRD teardown holds the CRD.
#[tokio::test]
async fn r18_p0_3_exclusion_of_one_served_version_covers_the_stored_collection() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = CrdSpecDef {
        group: "example.io",
        plural: "widgets",
        singular: "widget",
        kind: "Widget",
        scope: "Namespaced",
        versions: &[("v1beta1", false), ("v1", true)],
        has_status: false,
    };
    let crd_name = "widgets.example.io";
    for cluster in [&source, &target] {
        let _ = cluster
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(cluster, crd_name).await;
    }
    let widgets = GroupVersionResource::new("example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body("example.io", "Widget", "src-w", &json!({})),
    )
    .await;
    let kept = create_eventually(
        &target,
        widgets.clone(),
        Some("default"),
        &cr_body(
            "example.io",
            "Widget",
            "tgt-w",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("example.io/v1beta1/widgets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let untouched = |label: &'static str| {
        let (target, tgt_proxy, widgets, kept) = (&target, &tgt_proxy, widgets.clone(), &kept);
        async move {
            let now = try_get(target, widgets.clone(), Some("default"), "tgt-w")
                .await
                .unwrap_or_else(|| panic!("{label}: the excluded target Widget was pruned"));
            assert_eq!(identity_of(&now), identity_of(kept), "{label}: {now}");
            assert!(!is_terminating(&now), "{label}: {now}");
            assert!(
                try_get(target, widgets, Some("default"), "src-w")
                    .await
                    .is_none(),
                "{label}: a Widget of the excluded collection was created"
            );
            let writes: Vec<String> = tgt_proxy
                .non_get_requests()
                .into_iter()
                .filter(|r| r.contains("/apis/example.io/"))
                .collect();
            assert!(
                writes.is_empty(),
                "{label}: excluded collection written: {writes:?}"
            );
        }
    };

    // Ordinary replay.
    let first = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await;
    untouched("replay").await;
    let _ = first.expect("nothing is held by an ordinary pass");

    // CRD teardown: the source CRD is gone.
    source
        .delete(widgets.clone(), Some("default"), "src-w")
        .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_source_crd_gone(&source, crd_name).await;
    let second = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await;
    untouched("teardown").await;
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("the CRD serving the excluded collection must stay");
    assert!(!is_terminating(&crd_now), "{crd_now}");
    let err = second
        .map(|_report| ())
        .expect_err("a held CRD is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in [crd_name, "--exclude-gvr"] {
        assert!(msg.contains(needle), "must name {needle:?}: {msg}");
    }
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R18 P0-4, Namespace. A target-only Namespace holds NO Secret when the
/// mirror looks; `v1/secrets` is excluded. Any emptiness check is a `LIST`
/// that a create can follow: the hook would create a Secret right before
/// the Namespace `DELETE` lands. The mirror therefore never sends that
/// `DELETE` at all — the Namespace is held on the exclusion rule alone —
/// and a Secret inserted after the last `LIST` survives every later pass.
#[tokio::test]
async fn r18_p0_4_namespace_is_held_without_an_emptiness_check_to_race() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let ns_gvr = GroupVersionResource::core_v1("namespaces");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&target, "scratch").await;
    let _ = create_cm(&target, "scratch", "junk", json!({})).await;
    let admin = target.admin.clone();
    let late_gvr = secrets.clone();
    tgt_proxy.before_next(
        Method::DELETE,
        "/api/v1/namespaces/scratch",
        Box::new(move || {
            Box::pin(async move {
                let _ = admin_create_eventually(
                    &admin,
                    late_gvr,
                    Some("scratch"),
                    &opaque_secret("scratch", "raced", None),
                )
                .await;
            })
        }),
    );
    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let first = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await;
    assert_eq!(
        tgt_proxy.hooks_fired(),
        0,
        "the mirror sent a Namespace DELETE that a Secret create can race: {:?}",
        tgt_proxy.non_get_requests()
    );
    let ns_now = target
        .get_json(ns_gvr.clone(), None, "scratch")
        .await
        .expect("the Namespace must stay");
    assert!(!is_terminating(&ns_now), "{ns_now}");
    let err = first
        .map(|_report| ())
        .expect_err("a held Namespace is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in ["Namespace \"scratch\"", "v1/secrets", "--exclude-gvr"] {
        assert!(msg.contains(needle), "must name {needle:?}: {msg}");
    }

    // The insertion after the last LIST: it is there on the next pass, and
    // stays.
    let late = target
        .create_json(
            secrets.clone(),
            Some("scratch"),
            &opaque_secret("scratch", "late", None),
        )
        .await;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .map(|_report| ())
        .expect_err("still held");
    let late_now = target
        .get_json(secrets, Some("scratch"), "late")
        .await
        .expect("the excluded Secret must survive");
    assert_eq!(identity_of(&late_now), identity_of(&late));
    let ns_now = target
        .get_json(ns_gvr, None, "scratch")
        .await
        .expect("the Namespace must stay");
    assert!(!is_terminating(&ns_now), "{ns_now}");
    assert_eq!(tgt_proxy.hooks_fired(), 0);
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R18 P0-4, CRD. A target-only CRD whose collection is excluded holds NO
/// instance when the mirror looks. The hook would create one right before
/// the CRD `DELETE` lands; the mirror never sends that `DELETE`.
#[tokio::test]
async fn r18_p0_4_crd_of_an_excluded_collection_is_held_even_when_empty() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = simple_crd("example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.example.io";
    let tgt_crd = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let widgets = GroupVersionResource::new("example.io", "v1", "widgets");
    let admin = target.admin.clone();
    let late_gvr = widgets.clone();
    tgt_proxy.before_next(
        Method::DELETE,
        &format!("{CRD_LIST_PATH}/{crd_name}"),
        Box::new(move || {
            Box::pin(async move {
                let _ = admin_create_eventually(
                    &admin,
                    late_gvr,
                    Some("default"),
                    &cr_body("example.io", "Widget", "raced", &json!({})),
                )
                .await;
            })
        }),
    );
    let mut cfg = fast_cfg();
    cfg.filter.exclude("example.io/v1/widgets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let first = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await;
    assert_eq!(
        tgt_proxy.hooks_fired(),
        0,
        "the mirror sent a CRD DELETE that an instance create can race: {:?}",
        tgt_proxy.non_get_requests()
    );
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("the CRD must stay");
    assert_eq!(uid_of(&crd_now), uid_of(&tgt_crd));
    assert!(!is_terminating(&crd_now), "{crd_now}");
    let err = first
        .map(|_report| ())
        .expect_err("a held CRD is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );

    // The insertion after the last LIST survives the next pass.
    let late = create_eventually(
        &target,
        widgets.clone(),
        Some("default"),
        &cr_body("example.io", "Widget", "late", &json!({})),
    )
    .await;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .map(|_report| ())
        .expect_err("still held");
    let late_now = try_get(&target, widgets, Some("default"), "late")
        .await
        .expect("the excluded Widget must survive");
    assert_eq!(identity_of(&late_now), identity_of(&late));
    assert_eq!(tgt_proxy.hooks_fired(), 0);
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R18 P0-5, pruning. `v1/secrets` is excluded. Target-only ConfigMaps the
/// mirror must prune are named in the owner chain of excluded Secrets:
/// `owner <- dep` directly, `root <- mid <- leaf` transitively. Deleting
/// any of them hands the Secrets to the target's garbage collector (delete,
/// or an ownerReferences rewrite). All three owners are held; the Secrets'
/// uid, resourceVersion and ownerReferences do not change; the unrelated
/// target-only ConfigMap is still pruned.
#[tokio::test]
async fn r18_p0_5_owner_of_an_excluded_dependent_is_never_deleted() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let owner = create_cm(&target, "default", "owner", json!({})).await;
    let root = create_cm(&target, "default", "root", json!({})).await;
    let mid = create_cm(
        &target,
        "default",
        "mid",
        json!({"ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap",
            "name": "root", "uid": uid_of(&root)}]}),
    )
    .await;
    let _ = create_cm(&target, "default", "junk", json!({})).await;
    let dep = target
        .create_json(
            secrets.clone(),
            Some("default"),
            &opaque_secret("default", "dep", Some(("owner", &uid_of(&owner)))),
        )
        .await;
    let leaf = target
        .create_json(
            secrets.clone(),
            Some("default"),
            &opaque_secret("default", "leaf", Some(("mid", &uid_of(&mid)))),
        )
        .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await;
    for (name, before) in [("owner", &owner), ("root", &root), ("mid", &mid)] {
        let now = target
            .get_json(cms.clone(), Some("default"), name)
            .await
            .unwrap_or_else(|| panic!("owner {name} of an excluded Secret was deleted"));
        assert_eq!(uid_of(&now), uid_of(before), "{name}");
        assert!(!is_terminating(&now), "{name}: {now}");
    }
    for (name, before) in [("dep", &dep), ("leaf", &leaf)] {
        let now = target
            .get_json(secrets.clone(), Some("default"), name)
            .await
            .unwrap_or_else(|| panic!("excluded Secret {name} is gone"));
        assert_eq!(identity_of(&now), identity_of(before), "{name}: {now}");
    }
    assert!(
        target
            .get_json(cms, Some("default"), "junk")
            .await
            .is_none(),
        "an owner of nothing protected is still pruned"
    );
    let err = outcome
        .map(|_report| ())
        .expect_err("held owners are never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in ["default/dep", "default/leaf", "ownerReference"] {
        assert!(msg.contains(needle), "must name {needle:?}: {msg}");
    }
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R18 P0-5, termination replay. A mirrored ConfigMap owns an excluded
/// Secret on the target; the source ConfigMap then starts terminating
/// (finalizer). Replaying the termination is a `DELETE` on the target — it
/// starts the same cascade — so it is held as well.
#[tokio::test]
async fn r18_p0_5_termination_replay_holds_the_owner_of_an_excluded_dependent() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_cm(
        &source,
        "default",
        "term",
        json!({"finalizers": ["example.io/hold"]}),
    )
    .await;
    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await
        .expect("first pass");
    let mirrored = target
        .get_json(cms.clone(), Some("default"), "term")
        .await
        .expect("mirrored owner");
    let dep = target
        .create_json(
            secrets.clone(),
            Some("default"),
            &opaque_secret("default", "dep", Some(("term", &uid_of(&mirrored)))),
        )
        .await;
    source.delete(cms.clone(), Some("default"), "term").await;
    assert!(
        source
            .get_json(cms.clone(), Some("default"), "term")
            .await
            .is_some_and(|o| is_terminating(&o))
    );

    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await;
    let now = target
        .get_json(cms, Some("default"), "term")
        .await
        .expect("the owner must stay");
    assert_eq!(uid_of(&now), uid_of(&mirrored));
    assert!(
        !is_terminating(&now),
        "the termination replay started a cascade onto an excluded Secret: {now}"
    );
    let dep_now = target
        .get_json(secrets, Some("default"), "dep")
        .await
        .expect("excluded Secret");
    assert_eq!(identity_of(&dep_now), identity_of(&dep));
    let err = outcome
        .map(|_report| ())
        .expect_err("a held termination is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    assert!(err.to_string().contains("default/dep"), "{err}");
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// r18-base-compatible-end ---------------------------------------------------

// R18 P1-7 ------------------------------------------------------------------

fn node_port_service_body(name: &str, cluster_ip: &str, node_port: u16) -> Value {
    json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"name": name, "namespace": "default"},
        "spec": {"type": "NodePort", "clusterIP": cluster_ip, "clusterIPs": [cluster_ip],
            "selector": {"app": name},
            "ports": [{"name": "http", "port": 80, "protocol": "TCP", "nodePort": node_port}]}})
}

/// R18 P1-7: a target-only Service (another NAME) holds the ClusterIP — and
/// another one the NodePort — a source Service needs. The create answers
/// `422 ... already allocated` BEFORE the orphan was pruned; it is deferred
/// until the collection's confirmed prune released the address and retried
/// within the same pass, which converges.
#[tokio::test]
async fn r18_p1_7_service_address_held_by_a_target_orphan_converges_in_one_pass() {
    Box::pin(service_address_held_by_a_target_orphan(false)).await;
}

/// R18 P1-7 in continuous mode: the conflict is resolved INSIDE the
/// collection's bootstrap reconciliation (deferred past the prune, then
/// retried), so bootstrap ends ready with nothing held and without a single
/// held retry.
#[tokio::test]
async fn r18_p1_7_service_address_conflict_is_resolved_within_the_bootstrap_reconciliation() {
    Box::pin(service_address_held_by_a_target_orphan(true)).await;
}

async fn service_address_held_by_a_target_orphan(continuous: bool) {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    for (cluster, ip_name, port_name, port_ip) in [
        (&source, "new", "np-new", "10.96.0.61"),
        (&target, "old", "np-old", "10.96.0.62"),
    ] {
        let _ = cluster
            .create_json(
                services.clone(),
                Some("default"),
                &service_body(ip_name, "10.96.0.50", 80),
            )
            .await;
        let _ = cluster
            .create_json(
                services.clone(),
                Some("default"),
                &node_port_service_body(port_name, port_ip, 30080),
            )
            .await;
    }
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = if continuous {
        let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .start()
            .await
            .expect("start");
        assert_eq!(
            handle.metrics().held_objects.get(),
            0,
            "resolved within the reconciliation, not held: {}",
            handle.metrics().held_report()
        );
        assert_eq!(handle.metrics().held_retries_total.get(), 0);
        assert!(handle.is_ready());
        Some(handle)
    } else {
        let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await
            .expect("an address held by a target orphan is freed by the same pass");
        None
    };
    let new = target
        .get_json(services.clone(), Some("default"), "new")
        .await
        .expect("Service new");
    assert_eq!(new.pointer("/spec/clusterIP"), Some(&json!("10.96.0.50")));
    let np_new = target
        .get_json(services.clone(), Some("default"), "np-new")
        .await
        .expect("Service np-new");
    assert_eq!(
        np_new.pointer("/spec/ports/0/nodePort"),
        Some(&json!(30080)),
        "{np_new}"
    );
    for gone in ["old", "np-old"] {
        assert!(
            target
                .get_json(services.clone(), Some("default"), gone)
                .await
                .is_none(),
            "target orphan {gone} must be pruned"
        );
    }
    assert_verify_equal(&src, &tgt, "after allocation conflicts").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    if let Some(handle) = handle {
        handle.shutdown().await;
    }
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-8 ------------------------------------------------------------------

/// R18 P1-8: the target's Service range CONTAINS the source's, so every
/// source address is accepted — but the two control planes keep their
/// `default/kubernetes` Service at different addresses. Mirroring would
/// replace the target's bootstrap Service; it is refused before any write,
/// naming both addresses and the remedy. A target on the source's own range
/// is mirrored.
#[tokio::test]
async fn r18_p1_8_containing_service_range_with_another_bootstrap_address_is_refused() {
    let source = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
    let target = TestCluster::start_with_service_cidr([10, 0, 0, 0], 8).await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("kubernetes", "10.43.0.1", 443),
        )
        .await;
    let own = target
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("kubernetes", "10.0.0.1", 443),
        )
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let refused = |err: rk_shadow_mirror::MirrorError| {
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{KIND_MISMATCH}: {err}"
        );
        let msg = err.to_string();
        for needle in [
            "default/kubernetes",
            "10.43.0.1",
            "10.0.0.1",
            "--service-cidr",
            "--exclude-gvr v1/services",
        ] {
            assert!(msg.contains(needle), "refusal must name {needle:?}: {msg}");
        }
    };
    refused(
        MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await
            .map(|_report| ())
            .expect_err("--once must refuse to move the target's bootstrap Service"),
    );
    match MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
    {
        Ok(handle) => {
            handle.shutdown().await;
            panic!("continuous mode must refuse to move the target's bootstrap Service");
        }
        Err(err) => refused(err),
    }
    let writes = tgt_proxy.non_get_requests();
    assert!(
        writes
            .iter()
            .all(|r| r.starts_with("POST ") && r.contains("dryRun=All")),
        "refused before any write: {writes:?}"
    );
    let now = target
        .get_json(services.clone(), Some("default"), "kubernetes")
        .await
        .expect("the target's own bootstrap Service");
    assert_eq!(identity_of(&now), identity_of(&own));

    // The remedy: a target on the source's own range.
    let fixed = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
    let _ = create_ns(&fixed, "default").await;
    let _ = fixed
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("kubernetes", "10.43.0.1", 443),
        )
        .await;
    let fixed_tgt = target_client(&fixed.url);
    let _ = MirrorEngine::new(src.clone(), fixed_tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("same range, same bootstrap address");
    assert_verify_equal(&src, &fixed_tgt, "same Service range").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-9 ------------------------------------------------------------------

/// R18 P1-9: the source publishes no ServiceCIDR, so the range check at
/// start-up only knows the Services that exist then. A Service created
/// LATER outside the target's range is refused by the target (`422`): that
/// is a hold on this ONE Service — reported with the address and the
/// target's range — and the collection keeps replaying (a Service created
/// after it is mirrored).
#[tokio::test]
async fn r18_p1_9_service_outside_the_target_range_is_held_and_the_collection_continues() {
    let source = TestCluster::start().await;
    let target = TestCluster::start_with_service_cidr([10, 96, 0, 0], 24).await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;

    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("a-out", "10.97.0.5", 80),
        )
        .await;
    wait_until(Duration::from_secs(10), || async {
        handle.metrics().held_objects.get() == 1
    })
    .await;
    assert!(!handle.is_ready());
    let report = handle.metrics().held_report();
    for needle in [
        "v1/services",
        "default/a-out",
        "10.97.0.5",
        "10.96.0.0/24",
        "--service-cidr",
    ] {
        assert!(
            report.contains(needle),
            "the hold must name {needle:?}: {report}"
        );
    }
    // The collection is still replayed: a later Service inside the range.
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("z-in", "10.96.0.30", 80),
        )
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(services.clone(), Some("default"), "z-in")
            .await
            .is_some()
    })
    .await;
    assert!(
        target
            .get_json(services.clone(), Some("default"), "a-out")
            .await
            .is_none()
    );
    assert_eq!(handle.metrics().held_objects.get(), 1);
    assert!(!handle.is_ready());

    // Removing the Service on the source releases the hold.
    source.delete(services, Some("default"), "a-out").await;
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready() && handle.metrics().held_objects.get() == 0
    })
    .await;
    assert!(handle.metrics().held_report().is_empty());
    assert_verify_equal(&src, &tgt, "after the held Service is gone").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-10 / P1-14 ---------------------------------------------------------

/// R18 P1-10: the periodic reconcile is DISABLED (`--reconcile-interval-secs
/// 0`) and the hold is created AFTER bootstrap by a live event; nothing on
/// the source changes afterwards. The operator resolves it on the target
/// alone (creates the excluded Namespace). The first hold wakes the retry
/// tick, so the object is replayed without any source event — counted as a
/// held retry, not as an owner repair.
#[tokio::test]
async fn r18_p1_10_hold_created_after_bootstrap_is_retried_without_a_reconcile_interval() {
    let source = TestCluster::start().await;
    let target = TestCluster::start_with_namespace_lifecycle().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let mut cfg = fast_cfg();
    assert!(cfg.reconcile_interval.is_none());
    cfg.filter.exclude("apiextensions.k8s.io");
    cfg.filter.exclude("v1/namespaces");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;
    assert_eq!(handle.metrics().held_objects.get(), 0);

    let _ = create_ns(&source, "team").await;
    let _ = create_cm(&source, "team", "cm1", json!({})).await;
    wait_until(Duration::from_secs(10), || async {
        handle.metrics().held_objects.get() == 1
    })
    .await;
    assert!(!handle.is_ready());
    let report = handle.metrics().held_report();
    for needle in ["team/cm1", "Namespace \"team\""] {
        assert!(report.contains(needle), "must name {needle:?}: {report}");
    }
    let owner_repairs = handle.metrics().owner_repairs_total.get();

    // Resolved on the target only.
    let _ = create_ns(&target, "team").await;
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(cms.clone(), Some("team"), "cm1")
            .await
            .is_some()
            && handle.is_ready()
    })
    .await;
    assert_eq!(handle.metrics().held_objects.get(), 0);
    assert!(
        handle.metrics().held_retries_total.get() >= 1,
        "the hold is released by a held retry"
    );
    assert_eq!(
        handle.metrics().owner_repairs_total.get(),
        owner_repairs,
        "a held retry is not an owner repair"
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
}

/// R18 P1-14: `v1/namespaces` is excluded and the target Namespace is
/// missing — on a PERMISSIVE target (no `NamespaceLifecycle` admission),
/// where a write into the missing Namespace would simply succeed. The
/// prerequisite is checked BEFORE writing: nothing is sent, and the object
/// is reported as an unmet prerequisite.
#[tokio::test]
async fn r18_p1_14_missing_excluded_namespace_is_checked_before_writing_on_a_permissive_target() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "team").await;
    let _ = create_cm(&source, "team", "cm1", json!({})).await;
    let _ = create_cm(&source, "kube-system", "cm-ok", json!({})).await;
    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/namespaces");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), cfg.clone())
        .sync_once()
        .await;
    let into_team: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/namespaces/team/"))
        .collect();
    assert!(
        into_team.is_empty(),
        "the mirror wrote into a Namespace that does not exist on the target: {into_team:?}"
    );
    assert!(
        try_get(&target, cms.clone(), Some("team"), "cm1")
            .await
            .is_none()
    );
    let err = outcome
        .map(|_report| ())
        .expect_err("a missing excluded Namespace is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in [
        "team/cm1",
        "Namespace \"team\"",
        "v1/namespaces is excluded",
    ] {
        assert!(msg.contains(needle), "must name {needle:?}: {msg}");
    }
    // R19 F13: on a permissive target without NamespaceLifecycle, even once
    // `team` exists on target, writes targeting excluded Namespaces stay held
    // (cannot atomically prevent orphan creation if the Namespace is deleted
    // before POST).
    let _ = create_ns(&target, "team").await;
    let err2 = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect_err("permissive target without NamespaceLifecycle must still hold");
    assert!(
        err2.to_string().contains("NamespaceLifecycle"),
        "must explain missing NamespaceLifecycle: {err2}"
    );
    assert!(target.get_json(cms, Some("team"), "cm1").await.is_none());
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-11 -----------------------------------------------------------------

/// R18 P1-11: two prune rechecks that do NOT delete the candidate must not
/// let `--once` report success over a divergent key.
///
/// * `appeared`: absent from the source `LIST`, created on the source right
///   after it; the prune recheck finds it live. The target still holds a
///   stale same-name object.
/// * `swapped`: the target-only object is replaced (new uid) right before
///   the pinned `DELETE`; the delete of the old uid is a no-op and the new
///   orphan stays.
///
/// Both keys go through the bounded per-key convergence: the pass ends
/// equal (or would be `Incomplete`), never a silent success.
#[tokio::test]
async fn r18_p1_11_once_converges_keys_whose_prune_recheck_did_not_delete() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let stale_body = |name: &str| {
        json!({"apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"name": name, "namespace": "default"}, "data": {"k": "target-only"}})
    };
    let _ = target
        .create_json(cms.clone(), Some("default"), &stale_body("appeared"))
        .await;
    let _ = target
        .create_json(cms.clone(), Some("default"), &stale_body("swapped"))
        .await;
    // `appeared` shows up on the source right after the source LIST.
    let src_admin = source.admin.clone();
    let src_gvr = cms.clone();
    proxy.after_next(
        Method::GET,
        "/api/v1/configmaps",
        Box::new(move || {
            Box::pin(async move {
                let _ = admin_create_eventually(
                    &src_admin,
                    src_gvr,
                    Some("default"),
                    &json!({"apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": "appeared", "namespace": "default"},
                        "data": {"k": "source"}}),
                )
                .await;
            })
        }),
    );
    // `swapped` is replaced on the target right before its pinned DELETE.
    let tgt_admin = target.admin.clone();
    let tgt_gvr = cms.clone();
    let replacement = stale_body("swapped");
    tgt_proxy.before_next(
        Method::DELETE,
        "/api/v1/namespaces/default/configmaps/swapped",
        Box::new(move || {
            Box::pin(async move {
                let _ = tgt_admin
                    .delete(
                        &RequestContext::default(),
                        &obj_ref(tgt_gvr.clone(), Some("default"), "swapped"),
                        &DeleteOptions::default(),
                    )
                    .await
                    .expect("delete the observed incarnation");
                let _ = admin_create_eventually(&tgt_admin, tgt_gvr, Some("default"), &replacement)
                    .await;
            })
        }),
    );
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await;
    assert_eq!(proxy.hooks_fired(), 1, "the source LIST must have run");
    assert_eq!(
        tgt_proxy.hooks_fired(),
        1,
        "the pinned DELETE must have run"
    );
    let report = verify_now(&src, &tgt).await;
    assert!(
        outcome.is_err() || report.is_equal(),
        "--once reported success over divergent keys:\n{report}"
    );
    let _ = outcome.expect("both keys converge within the pass");
    let appeared = target
        .get_json(cms.clone(), Some("default"), "appeared")
        .await
        .expect("mirrored");
    assert_eq!(appeared.pointer("/data/k"), Some(&json!("source")));
    assert!(
        target
            .get_json(cms, Some("default"), "swapped")
            .await
            .is_none()
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-12 -----------------------------------------------------------------

/// R18 P1-12 on the REAL API server (no `pods/ephemeralcontainers`): the
/// target Pod carries an ephemeral container of the SAME NAME as the
/// source's with other content. No update can change it (the `PUT` answers
/// `422`) and the Pod cannot be re-created with the source's ephemeral
/// containers: it is held, naming the container — not a failed collection —
/// and continuous mode starts. A target-only EXTRA entry on a Pod whose
/// source has none is converged by re-creating the Pod.
#[tokio::test]
async fn r18_p1_12_conflicting_ephemeral_container_holds_the_pod() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.set_hide_ephemeral_containers(true);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_container("dbg-pod", "src-dbg-pod", "Always", None, "dbg")
        .await;
    let stale = target
        .seed_pod_with_ephemeral_images(
            "dbg-pod",
            "tgt-dbg-pod",
            "Always",
            Some("src-dbg-pod"),
            &[("dbg", "busybox:1.35")],
        )
        .await;
    let _ = source
        .seed_pod_with_ephemeral_containers("plain-pod", "src-plain-pod", "Always", None, &[])
        .await;
    let extra = target
        .seed_pod_with_ephemeral_images(
            "plain-pod",
            "tgt-plain-pod",
            "Always",
            Some("src-plain-pod"),
            &[("extra", "busybox:1.36")],
        )
        .await;
    let _ = create_cm(&source, "default", "other", json!({})).await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);

    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .map(|_report| ())
        .expect_err("a Pod held for its ephemeral container is never success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{KIND_MISMATCH}: {err}"
    );
    let msg = err.to_string();
    for needle in ["dbg-pod", "ephemeral container \"dbg\""] {
        assert!(msg.contains(needle), "the hold must name {needle:?}: {msg}");
    }
    assert!(!msg.contains("plain-pod"), "{msg}");
    let kept = target
        .get_json(pods.clone(), Some("default"), "dbg-pod")
        .await
        .expect("the held Pod is preserved");
    assert_eq!(uid_of(&kept), uid_of(&stale));
    assert!(!is_terminating(&kept), "{kept}");
    assert!(target_deletes(&tgt_proxy, "/pods/dbg-pod").is_empty());
    // The extra target-only entry: converged by re-creating the Pod.
    let replaced = target
        .get_json(pods.clone(), Some("default"), "plain-pod")
        .await
        .expect("re-created Pod");
    assert_ne!(uid_of(&replaced), uid_of(&extra));
    assert!(eph_names(&replaced).is_empty(), "{replaced}");
    assert!(
        target
            .get_json(
                GroupVersionResource::core_v1("configmaps"),
                Some("default"),
                "other"
            )
            .await
            .is_some(),
        "the pass must continue past the held Pod"
    );

    // Continuous mode starts and reports exactly that hold.
    let handle = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .start()
        .await
        .expect("a conflicting ephemeral container must not abort bootstrap");
    assert!(!handle.is_ready());
    assert_eq!(handle.metrics().held_objects.get(), 1);
    assert!(
        handle.metrics().held_report().contains("\"dbg\""),
        "{}",
        handle.metrics().held_report()
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R18 P1-12 on a target that serves `pods/ephemeralcontainers`: the same
/// conflict is converged by the safe two-stage replacement.
#[tokio::test]
async fn r18_p1_12_conflicting_ephemeral_container_is_replaced_in_two_stages_where_served() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_container("dbg-pod", "src-dbg-pod", "Always", None, "dbg")
        .await;
    let stale = target
        .seed_pod_with_ephemeral_images(
            "dbg-pod",
            "tgt-dbg-pod",
            "Always",
            Some("src-dbg-pod"),
            &[("dbg", "busybox:1.35"), ("extra", "busybox:1.36")],
        )
        .await;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("two-stage replacement converges");
    let now = target
        .get_json(pods, Some("default"), "dbg-pod")
        .await
        .expect("Pod");
    assert_ne!(uid_of(&now), uid_of(&stale), "re-created");
    assert_eq!(eph_names(&now), ["dbg"], "{now}");
    assert_eq!(
        now.pointer("/spec/ephemeralContainers/0/image"),
        Some(&json!("busybox:1.36"))
    );
    assert_verify_equal(&src, &tgt, "two-stage replacement").await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-13 -----------------------------------------------------------------

/// R18 P1-13: both clusters run the admission chain of the shipped server.
/// A Pod names a custom ServiceAccount; the barrier makes the Pod reach the
/// target BEFORE its ServiceAccount (the ServiceAccount `POST` is released
/// only after the Pod `POST` was answered). Admission refuses the Pod
/// (`403`): that holds the Pod, the other collections keep running, and the
/// held Pod is replayed once they are done — the pass converges.
#[tokio::test]
async fn r18_p1_13_pod_replayed_before_its_service_account_under_production_admission() {
    let source = TestCluster::start_with_production_admission().await;
    let target = TestCluster::start_with_production_admission().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let pods = GroupVersionResource::core_v1("pods");
    let sas = GroupVersionResource::core_v1("serviceaccounts");
    let _ = create_ns(&source, "team").await;
    let _ = source
        .create_json(
            sas.clone(),
            Some("team"),
            &json!({"apiVersion": "v1", "kind": "ServiceAccount",
                "metadata": {"name": "builder", "namespace": "team"}}),
        )
        .await;
    let _ = source
        .create_json(
            pods.clone(),
            Some("team"),
            &json!({"apiVersion": "v1", "kind": "Pod",
                "metadata": {"name": "job", "namespace": "team"},
                "spec": {"serviceAccountName": "builder",
                    "automountServiceAccountToken": false,
                    "containers": [{"name": "c1", "image": "busybox:1.36"}]}}),
        )
        .await;
    let pod_answered = Arc::new(tokio::sync::Notify::new());
    let signal = Arc::clone(&pod_answered);
    tgt_proxy.after_next(
        Method::POST,
        "/api/v1/namespaces/team/pods",
        Box::new(move || {
            Box::pin(async move {
                signal.notify_one();
            })
        }),
    );
    tgt_proxy.before_next(
        Method::POST,
        "/api/v1/namespaces/team/serviceaccounts",
        Box::new(move || {
            Box::pin(async move {
                tokio::time::timeout(Duration::from_secs(20), pod_answered.notified())
                    .await
                    .expect("the Pod must be replayed while its ServiceAccount is missing");
            })
        }),
    );
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await;
    assert_eq!(
        tgt_proxy.hooks_fired(),
        2,
        "Pod first, then its ServiceAccount: {:?}",
        tgt_proxy.non_get_requests()
    );
    let pod_posts = tgt_proxy
        .requests()
        .iter()
        .filter(|r| r.as_str() == "POST /api/v1/namespaces/team/pods")
        .count();
    assert!(
        pod_posts >= 2,
        "the first Pod create was refused by admission and retried: {pod_posts}"
    );
    let _ = outcome.expect("the Pod is retried once its ServiceAccount is mirrored");
    let pod = target
        .get_json(pods, Some("team"), "job")
        .await
        .expect("mirrored Pod");
    assert_eq!(
        pod.pointer("/spec/serviceAccountName"),
        Some(&json!("builder"))
    );
    assert!(
        target
            .get_json(sas, Some("team"), "builder")
            .await
            .is_some()
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R18 P1-15 -----------------------------------------------------------------

/// R18 P1-15: the engine paths that write a SUBRESOURCE of an excluded GVR
/// (`/status`, `/ephemeralcontainers`) are refused by the gate before a
/// byte is sent — asserted on an object that HAS those subresources.
#[tokio::test]
async fn r18_p1_15_excluded_subresource_puts_are_refused_before_anything_is_sent() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers(&target);
    let _ = create_ns(&target, "default").await;
    let pods = GroupVersionResource::core_v1("pods");
    let mut filter = DiscoveryFilter::default();
    filter.exclude("v1/pods");
    let tgt = target_client(&tgt_proxy.url).with_write_filter(filter);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    let res = pod_resource();
    let observed = target
        .seed_pod_with_ephemeral_containers("gated", "tgt-gated", "Always", Some("src-a"), &[])
        .await;
    let shape = target
        .seed_pod_with_ephemeral_container("gated-shape", "tgt-gated-shape", "Always", None, "dbg")
        .await;

    let mut with_status = observed.clone();
    set_nested(&mut with_status, "status", "message", json!("from source"));
    let mut with_eph = observed.clone();
    set_nested(
        &mut with_eph,
        "spec",
        "ephemeralContainers",
        shape
            .pointer("/spec/ephemeralContainers")
            .cloned()
            .expect("ephemeral containers"),
    );
    for (what, desired) in [("/status", with_status), ("/ephemeralcontainers", with_eph)] {
        let err = tgt
            .apply_object_pinned(
                &res,
                &desired,
                rk_shadow_mirror::target::ApplyPin::Observed(&observed),
                &metrics,
            )
            .await
            .map(|applied| applied.outcome)
            .expect_err("an excluded subresource write must be refused");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::ExcludedWrite,
            "{what}: {KIND_MISMATCH}: {err}"
        );
    }
    assert!(
        tgt_proxy.non_get_requests().is_empty(),
        "nothing may be sent: {:?}",
        tgt_proxy.non_get_requests()
    );
    let now = target
        .get_json(pods, Some("default"), "gated")
        .await
        .expect("pod");
    assert_eq!(identity_of(&now), identity_of(&observed));
    tgt_proxy.shutdown().await;
}

/// R18 P0-1, the two provenance-bound deletes at the client (a confirmed
/// delete and a replayed termination): the target object the decision
/// observed (A's copy) is adopted in place for B right before the `DELETE`
/// lands. Bound to the observed `resourceVersion` the `DELETE` answers
/// `409`, the re-read shows the adoption, and the result is `TargetChanged`:
/// the object is neither deleted nor terminating.
#[tokio::test]
async fn r18_p0_1_in_place_adoption_before_pinned_delete_and_termination() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    for (name, terminate) in [("del-obj", false), ("term-obj", true)] {
        let observed = target
            .create_json(
                cms.clone(),
                Some("default"),
                &with_source_uid(
                    json!({"apiVersion": "v1", "kind": "ConfigMap",
                        "metadata": {"name": name, "namespace": "default"},
                        "data": {"k": "a"}}),
                    "src-a",
                ),
            )
            .await;
        tgt_proxy.before_next(
            Method::DELETE,
            &format!("/api/v1/namespaces/default/configmaps/{name}"),
            adopt_in_place_hook(
                target.admin.clone(),
                cms.clone(),
                Some("default"),
                name,
                "src-b".to_owned(),
                Some("b1"),
            ),
        );
        let outcome = if terminate {
            tgt.mark_terminating(&obj_ref(cms.clone(), Some("default"), name), &observed)
                .await
        } else {
            tgt.delete_confirmed(
                &cm_resource(),
                Some("default"),
                name,
                rk_shadow_mirror::DeletePin::Observed(&observed),
                &metrics,
            )
            .await
            .map(|_deleted| ())
        };
        let now = target
            .get_json(cms.clone(), Some("default"), name)
            .await
            .unwrap_or_else(|| panic!("{name}: the object adopted for B was deleted"));
        assert_eq!(uid_of(&now), uid_of(&observed), "{name}");
        assert!(!is_terminating(&now), "{name}: {now}");
        assert_eq!(source_uid_tag(&now).as_deref(), Some("src-b"), "{name}");
        let err = outcome.expect_err("an in-place adoption restarts the decision");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::TargetChanged,
            "{name}: {KIND_MISMATCH}: {err}"
        );
    }
    assert_eq!(tgt_proxy.hooks_fired(), 2, "both DELETEs must be reached");
    tgt_proxy.shutdown().await;
}

// ===========================================================================
// R19 regression tests (14 P0/P1 findings)
// ===========================================================================

/// R19 Finding 1 (P0): CRD orphan pass observes target UID `T` annotated for A
/// and confirms source absence. Before `resolve_crd_pin`, `T` is adopted in
/// place for a newly created source CRD B (same target UID `T`, new source-uid
/// annotation B). Teardown MUST reject the pin on annotation drift before the
/// first drain, leaving B's CRD and instances untouched.
#[tokio::test]
async fn r19_f01_crd_teardown_rejects_in_place_adoption_before_first_drain() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("f01.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.f01.example.io";
    let gvr = GroupVersionResource::new("f01.example.io", "v1", "widgets");
    let tgt_crd = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&def), "src-a"),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let b_inst = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &cr_body("f01.example.io", "Widget", "b-inst", &json!({})),
    )
    .await;

    let src_admin = source.admin.clone();
    let tgt_admin = target.admin.clone();
    let def_json = build_crd_json(&def);
    let crd_path = format!("{CRD_LIST_PATH}/{crd_name}");
    let src_state = Arc::clone(&proxy.state);
    // Fire right after the orphan recheck GET on source returns 404, right
    // before `teardown_target_crd` calls `resolve_crd_pin`.
    proxy.after_next(
        Method::GET,
        &crd_path,
        Box::new(move || {
            Box::pin(async move {
                let src_b = admin_create_eventually(&src_admin, crd_gvr_t(), None, &def_json).await;
                let src_b_uid = uid_of(&src_b);
                adopt_in_place_hook(tgt_admin, crd_gvr_t(), None, crd_name, src_b_uid, None)()
                    .await;
                // Blind subsequent source CRD lists so the pass cannot mask a
                // premature drain by recreating B on a restart.
                lock(&src_state.faults).push(Fault {
                    path: CRD_LIST_PATH.to_owned(),
                    watch: false,
                    remaining: usize::MAX,
                    status: 503,
                });
            })
        }),
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _outcome = MirrorEngine::new(src, tgt, fast_cfg()).sync_once().await;
    assert_eq!(proxy.hooks_fired(), 1, "adoption barrier must have fired");

    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("in-place adopted CRD B must NOT be deleted");
    assert_eq!(uid_of(&crd_now), uid_of(&tgt_crd), "same target UID T");
    assert!(
        !is_terminating(&crd_now),
        "CRD B must not be terminating: {crd_now}"
    );
    let src_b = source
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("source B");
    assert_eq!(
        source_uid_tag(&crd_now).as_deref(),
        Some(uid_of(&src_b).as_str()),
        "CRD B's adoption annotation must remain intact"
    );
    let inst_now = try_get(&target, gvr, Some("default"), "b-inst")
        .await
        .expect("B's instance must NOT be drained");
    assert_eq!(uid_of(&inst_now), uid_of(&b_inst));
    let cr_deletes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/f01.example.io/"))
        .collect();
    assert!(
        cr_deletes.is_empty(),
        "no drain write may hit B's collection: {cr_deletes:?}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 2a (P0): After `parent.ensure` succeeds in
/// `finish_terminating_source_crd` and BEFORE the first child `POST`, replace
/// target CRD A with B (carrying `b-inst`). With unverified target isolation
/// (the default), the mirror MUST NOT send a child `POST` into B's collection.
#[tokio::test]
async fn r19_f02_swap_after_parent_ensure_before_first_child_post_never_writes_to_b() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = simple_crd("f02a.example.io", "swapas", "swapa", "SwapA");
    let crd_name = "swapas.f02a.example.io";
    let gvr = GroupVersionResource::new("f02a.example.io", "v1", "swapas");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    wait_served(&source, "/apis/f02a.example.io/v1").await;
    let _ = source
        .create_json(
            gvr.clone(),
            Some("default"),
            &cr_body(
                "f02a.example.io",
                "SwapA",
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
    })
    .await;

    let swapped = Arc::new(Mutex::new(None));
    let swap = swap_target_crd_hook(
        target.admin.clone(),
        crd_name,
        with_source_uid(build_crd_json(&def), "unrelated-source-uid"),
        gvr.clone(),
        cr_body("f02a.example.io", "SwapA", "b-inst", &json!({})),
        Arc::clone(&swapped),
    );
    let src_state = Arc::clone(&proxy.state);
    let crd_path = format!("{CRD_LIST_PATH}/{crd_name}");
    // Trap: if the mirror EVER sends a child POST (after all client-side
    // `parent.ensure` GETs), swap target CRD A -> B immediately before that
    // POST lands and blind source CRD reads. Under default `Unverified`
    // isolation, the mirror must hold child writes BEFORE sending any POST,
    // so this trap never fires and zero child writes hit the wire.
    tgt_proxy.before_next(
        Method::POST,
        "/apis/f02a.example.io/v1/namespaces/default/swapas",
        Box::new(move || {
            let src_state = Arc::clone(&src_state);
            let crd_path = crd_path.clone();
            let swap_fut = swap();
            Box::pin(async move {
                swap_fut.await;
                for p in [CRD_LIST_PATH.to_owned(), crd_path] {
                    lock(&src_state.faults).push(Fault {
                        path: p,
                        watch: false,
                        remaining: usize::MAX,
                        status: 503,
                    });
                }
            })
        }),
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    // Default (fail-closed) isolation config!
    let cfg = MirrorConfig {
        reconcile_interval: None,
        retry_interval: Duration::from_millis(100),
        agent_probe_window: Duration::from_millis(300),
        ..MirrorConfig::default()
    };
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("held/unisolated pass must not report success");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "must hold unisolated CR child write as Incomplete: {err}"
    );
    assert!(
        err.to_string().contains("exclusive-passive-target"),
        "diagnostic should explain --exclusive-passive-target: {err}"
    );
    assert_eq!(
        tgt_proxy.hooks_fired(),
        0,
        "unisolated mirror must hold child writes BEFORE issuing any child POST"
    );
    let child_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/f02a.example.io/"))
        .collect();
    assert!(
        child_writes.is_empty(),
        "child writes must NOT be sent under unverified target isolation: {child_writes:?}"
    );
    assert!(
        try_get(&target, gvr, Some("default"), "held")
            .await
            .is_none(),
        "A's instance `held` must not be created under unverified isolation"
    );
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD A");
    assert!(
        !is_terminating(&crd_now),
        "target CRD must not be marked terminating while its child instance is held: {crd_now}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 2b (P0): In-place adoption (same target UID, changed
/// `source-uid` annotation) during `wait_crd_established` must be rejected
/// with `TargetChanged`, never accepting B's adopted CRD.
#[tokio::test]
async fn r19_f02_in_place_adoption_rejected_during_wait_crd_established() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = simple_crd("f02b.example.io", "swapbs", "swapb", "SwapB");
    let crd_name = "swapbs.f02b.example.io";
    let gvr = GroupVersionResource::new("f02b.example.io", "v1", "swapbs");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    wait_served(&source, "/apis/f02b.example.io/v1").await;
    let _ = source
        .create_json(
            gvr.clone(),
            Some("default"),
            &cr_body("f02b.example.io", "SwapB", "a-inst", &json!({})),
        )
        .await;

    let tgt_admin = target.admin.clone();
    let src_state = Arc::clone(&proxy.state);
    let crd_path = format!("{CRD_LIST_PATH}/{crd_name}");
    // Right after POST of CRD A', adopt A' in place (SAME UID!) with a
    // different source-uid annotation and blind further source CRD lists.
    tgt_proxy.after_next(
        Method::POST,
        CRD_LIST_PATH,
        Box::new(move || {
            Box::pin(async move {
                adopt_in_place_hook(
                    tgt_admin,
                    crd_gvr_t(),
                    None,
                    crd_name,
                    "unrelated-source-b".to_owned(),
                    None,
                )()
                .await;
                for p in [CRD_LIST_PATH.to_owned(), crd_path] {
                    lock(&src_state.faults).push(Fault {
                        path: p,
                        watch: false,
                        remaining: usize::MAX,
                        status: 503,
                    });
                }
            })
        }),
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src, tgt, fast_cfg()).sync_once().await;
    assert_eq!(tgt_proxy.hooks_fired(), 1);
    assert!(
        outcome.is_err(),
        "cannot converge when source CRD list is 503"
    );
    let child_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/f02b.example.io/"))
        .collect();
    assert!(
        child_writes.is_empty(),
        "in-place adopted CRD must be rejected at wait_crd_established before any CR writes: {child_writes:?}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 3 (P0): Target holds CRD A (`widgets.f03.example.io`) owned by
/// an excluded Secret, plus target-only instance `a-only`. Source has
/// replacement CRD B with the same name & plural and instance `b-only`.
/// Holding A's replacement MUST suspend the child collection so `a-only` is
/// never pruned and `b-only` is never written into A's collection.
#[tokio::test]
async fn r19_f03_held_stale_crd_suspends_child_collection_replay() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = simple_crd("f03.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.f03.example.io";
    let gvr = GroupVersionResource::new("f03.example.io", "v1", "widgets");
    let secrets = GroupVersionResource::core_v1("secrets");

    let _src_b = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    wait_served(&source, "/apis/f03.example.io/v1").await;
    let _ = source
        .create_json(
            gvr.clone(),
            Some("default"),
            &cr_body("f03.example.io", "Widget", "b-only", &json!({})),
        )
        .await;

    let tgt_a = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&def), "old-src-a"),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let a_only = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &cr_body("f03.example.io", "Widget", "a-only", &json!({})),
    )
    .await;
    // Excluded Secret names target CRD A as its owner -> holds A's replacement!
    let _dep = target
        .create_json(
            secrets,
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "protects-crd",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "apiextensions.k8s.io/v1",
                        "kind": "CustomResourceDefinition",
                        "name": crd_name,
                        "uid": uid_of(&tgt_a),
                    }]
                },
                "type": "Opaque",
                "data": {"k": "dg=="}
            }),
        )
        .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("held stale CRD must be Incomplete");
    assert_eq!(err.kind(), rk_shadow_mirror::MirrorErrorKind::Incomplete);

    let cr_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/f03.example.io/"))
        .collect();
    assert!(
        cr_writes.is_empty(),
        "child collection must be suspended while parent CRD is held: {cr_writes:?}"
    );
    let a_now = try_get(&target, gvr.clone(), Some("default"), "a-only")
        .await
        .expect("target-only instance of held CRD A must NOT be pruned");
    assert_eq!(uid_of(&a_now), uid_of(&a_only));
    assert!(
        try_get(&target, gvr, Some("default"), "b-only")
            .await
            .is_none(),
        "source B's instance must NOT be written into held CRD A's collection"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 4 (P0): A CRD with a non-`vN` version named `stable`
/// (`example.io/stable` serving `widgets`, and also multi-version `stable` +
/// `v1`) must honor `--exclude-gvr f04.example.io/stable` across all versions.
#[tokio::test]
async fn r19_f04_non_vn_crd_version_stable_honors_group_version_exclusion() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let def = CrdSpecDef {
        group: "f04.example.io",
        plural: "widgets",
        singular: "widget",
        kind: "Widget",
        scope: "Namespaced",
        versions: &[("stable", false), ("v1", true)],
        has_status: false,
    };
    let crd_name = "widgets.f04.example.io";
    for c in [&source, &target] {
        let _ = c
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(c, crd_name).await;
    }
    let widgets = GroupVersionResource::new("f04.example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body("f04.example.io", "Widget", "src-w", &json!({})),
    )
    .await;
    let tgt_w = create_eventually(
        &target,
        widgets.clone(),
        Some("default"),
        &cr_body("f04.example.io", "Widget", "tgt-w", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("f04.example.io/stable");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect("replay ok");

    let writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/f04.example.io/"))
        .collect();
    assert!(
        writes.is_empty(),
        "excluded group/version f04.example.io/stable was written: {writes:?}"
    );
    let now = try_get(&target, widgets.clone(), Some("default"), "tgt-w")
        .await
        .expect("tgt-w must survive");
    assert_eq!(uid_of(&now), uid_of(&tgt_w));
    assert!(
        try_get(&target, widgets, Some("default"), "src-w")
            .await
            .is_none(),
        "src-w must not be created"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 5 (P0): `--exclude-gvr v1/events --include-gvr events.k8s.io`
/// must NOT let the named-group Event alias prune or overwrite core Events.
#[tokio::test]
async fn r19_f05_event_alias_include_cannot_bypass_explicit_core_events_exclusion() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let core_events = GroupVersionResource::core_v1("events");
    let ev_body = |name: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Event",
            "metadata": {"name": name, "namespace": "default"},
            "involvedObject": {"apiVersion": "v1", "kind": "ConfigMap", "name": "cm", "namespace": "default"},
            "reason": "Test",
            "message": "hello",
            "type": "Normal",
            "eventTime": "2026-01-01T00:00:00.000000Z",
            "reportingComponent": "test-ctrl",
            "reportingInstance": "test-inst",
            "action": "Test"
        })
    };
    let _ = source
        .create_json(core_events.clone(), Some("default"), &ev_body("src-ev"))
        .await;
    let keep_ev = target
        .create_json(core_events.clone(), Some("default"), &ev_body("keep-ev"))
        .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/events");
    cfg.filter.include("events.k8s.io");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("conflicting Event alias rules must be rejected before replay");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Config,
        "{err}"
    );

    let still = target
        .get_json(core_events.clone(), Some("default"), "keep-ev")
        .await
        .expect("target-only core Event must survive");
    assert_eq!(uid_of(&still), uid_of(&keep_ev));
    assert!(
        target
            .get_json(core_events, Some("default"), "src-ev")
            .await
            .is_none(),
        "source Event must not be written through events.k8s.io alias"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 6 (P0): Excluding `certificates.k8s.io/v1/podcertificaterequests`
/// or `scheduling.k8s.io/v1beta1/podgroups` (both namespaced!) must protect
/// target-only Namespaces from deletion.
#[tokio::test]
async fn r19_f06_namespaced_resources_in_certificates_and_scheduling_protect_namespace() {
    for pattern in [
        "certificates.k8s.io/v1/podcertificaterequests",
        "scheduling.k8s.io/v1beta1/podgroups",
    ] {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let ns_gvr = GroupVersionResource::core_v1("namespaces");
        let _ = create_ns(&target, "scratch").await;

        let mut cfg = fast_cfg();
        cfg.filter.exclude(pattern);
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("Namespace must be held under namespaced exclusion");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{pattern}: {err}"
        );
        let ns_now = target
            .get_json(ns_gvr, None, "scratch")
            .await
            .unwrap_or_else(|| panic!("{pattern}: Namespace scratch was deleted!"));
        assert!(!is_terminating(&ns_now), "{pattern}: {ns_now}");
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R19 Finding 7 (P0): Owner scan vs DELETE race. An excluded Secret acquires
/// an `ownerReference` to target-only ConfigMap `owner` AFTER the Secret LIST
/// and BEFORE the ConfigMap DELETE (simulated with a barrier + orphan worker).
/// Under default (unverified) target isolation, the delete MUST be held so the
/// excluded Secret is NEVER exposed to GC or rewritten.
#[tokio::test]
async fn r19_f07_owner_scan_vs_delete_race_holds_without_target_isolation() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let owner = create_cm(&target, "default", "owner", json!({})).await;
    let dep = target
        .create_json(
            secrets.clone(),
            Some("default"),
            &opaque_secret("default", "dep", None),
        )
        .await;

    // Barrier: if a DELETE of `default/owner` ever reaches the proxy, attach
    // ownerReference onto `dep` right before the DELETE and simulate an active
    // orphan GC worker rewriting `dep` after the DELETE!
    let admin_pre = target.admin.clone();
    let owner_uid = uid_of(&owner);
    let secrets_pre = secrets.clone();
    tgt_proxy.before_next(
        Method::DELETE,
        "/api/v1/namespaces/default/configmaps/owner",
        Box::new(move || {
            Box::pin(async move {
                let raw = admin_pre
                    .get(
                        &RequestContext::default(),
                        &obj_ref(secrets_pre.clone(), Some("default"), "dep"),
                        &GetOptions::default(),
                    )
                    .await
                    .expect("get dep");
                let mut v: Value = serde_json::from_slice(raw.body.as_slice()).expect("json");
                set_nested(
                    &mut v,
                    "metadata",
                    "ownerReferences",
                    json!([{"apiVersion": "v1", "kind": "ConfigMap", "name": "owner", "uid": owner_uid}]),
                );
                let _ = admin_pre
                    .update(
                        &RequestContext::default(),
                        &obj_ref(secrets_pre, Some("default"), "dep"),
                        EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                        &UpdateOptions::default(),
                    )
                    .await
                    .expect("attach ownerRef");
            })
        }),
    );

    let mut cfg = MirrorConfig {
        reconcile_interval: None,
        retry_interval: Duration::from_millis(100),
        agent_probe_window: Duration::from_millis(300),
        ..MirrorConfig::default()
    };
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("delete must be held without target-side isolation");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert_eq!(
        tgt_proxy.hooks_fired(),
        0,
        "DELETE of default/owner must NOT be sent without target isolation: {:?}",
        tgt_proxy.non_get_requests()
    );
    let owner_now = target
        .get_json(cms, Some("default"), "owner")
        .await
        .expect("default/owner must remain untouched");
    assert_eq!(uid_of(&owner_now), uid_of(&owner));
    let dep_now = target
        .get_json(secrets, Some("default"), "dep")
        .await
        .expect("excluded Secret must remain untouched");
    assert_eq!(identity_of(&dep_now), identity_of(&dep));
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 8 (P0): Excluded Secret references intermediate Widget at
/// retired `f08.example.io/v1beta1`, while target serves Widget only at
/// `f08.example.io/v1` and that Widget refers to `root`. Mirror MUST resolve
/// alternate served versions by `(group, kind, uid)` and hold `root`.
#[tokio::test]
async fn r19_f08_retired_owner_reference_version_resolved_across_alternate_versions() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("f08.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.f08.example.io";
    for c in [&source, &target] {
        let _ = c
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(c, crd_name).await;
    }
    let widgets = GroupVersionResource::new("f08.example.io", "v1", "widgets");
    let root = create_cm(&target, "default", "root", json!({})).await;
    let mid = create_eventually(
        &target,
        widgets.clone(),
        Some("default"),
        &cr_body(
            "f08.example.io",
            "Widget",
            "mid",
            &json!({"ownerReferences": [{"apiVersion": "v1", "kind": "ConfigMap", "name": "root", "uid": uid_of(&root)}]}),
        ),
    )
    .await;
    // Reference intermediate Widget at RETIRED `f08.example.io/v1beta1`!
    let leaf = target
        .create_json(
            secrets.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "leaf",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "f08.example.io/v1beta1",
                        "kind": "Widget",
                        "name": "mid",
                        "uid": uid_of(&mid),
                    }]
                },
                "type": "Opaque",
                "data": {"k": "dg=="}
            }),
        )
        .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("root must be held via alternate-version Widget resolution");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(err.to_string().contains("default/leaf"), "{err}");

    let root_now = target
        .get_json(cms, Some("default"), "root")
        .await
        .expect("root ConfigMap must NOT be deleted");
    assert_eq!(uid_of(&root_now), uid_of(&root));
    assert!(!is_terminating(&root_now), "{root_now}");
    let leaf_now = target
        .get_json(secrets, Some("default"), "leaf")
        .await
        .expect("leaf Secret");
    assert_eq!(identity_of(&leaf_now), identity_of(&leaf));
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 9 (P0): Source has terminating CRD `widgets.f09.example.io`.
/// An included Widget owns an excluded Secret on target. Marking the CRD
/// terminating would invoke CRD finalization to delete the Widget, bypassing
/// the owner guard. The mirror MUST propagate child holds and check every
/// contained instance before marking the CRD terminating.
#[tokio::test]
async fn r19_f09_terminating_crd_holds_when_contained_instance_owns_excluded_secret() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("f09.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.f09.example.io";
    let widgets = GroupVersionResource::new("f09.example.io", "v1", "widgets");
    let src_crd = source
        .create_json(crd_gvr_t(), None, &{
            let mut c = build_crd_json(&def);
            set_nested(&mut c, "metadata", "finalizers", json!(["example.io/keep"]));
            c
        })
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&def), &uid_of(&src_crd)),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    // Target-only Widget owns an excluded Secret!
    let w1 = create_eventually(
        &target,
        widgets.clone(),
        Some("default"),
        &cr_body("f09.example.io", "Widget", "w1", &json!({})),
    )
    .await;
    let s1 = target
        .create_json(
            secrets.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "s1",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "f09.example.io/v1",
                        "kind": "Widget",
                        "name": "w1",
                        "uid": uid_of(&w1),
                    }]
                },
                "type": "Opaque",
                "data": {"k": "dg=="}
            }),
        )
        .await;
    // Mark source CRD terminating (held by finalizer).
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| is_terminating(&c))
    })
    .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("CRD termination must be held when contained instance owns excluded Secret");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );

    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD must stay");
    assert!(
        !is_terminating(&crd_now),
        "CRD must NOT be marked terminating while contained Widget owns excluded Secret: {crd_now}"
    );
    let w1_now = try_get(&target, widgets, Some("default"), "w1")
        .await
        .expect("Widget w1 must NOT be deleted by CRD finalizer");
    assert_eq!(uid_of(&w1_now), uid_of(&w1));
    let s1_now = target
        .get_json(secrets, Some("default"), "s1")
        .await
        .expect("excluded Secret");
    assert_eq!(identity_of(&s1_now), identity_of(&s1));
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 10 (P1): Enforce `default/kubernetes` singleton `clusterIPs`
/// and `type == ClusterIP` at preflight (dual-stack source) AND on every
/// replay (post-bootstrap source change).
#[tokio::test]
async fn r19_f10_bootstrap_service_dual_stack_and_post_bootstrap_change_rejected() {
    let services = GroupVersionResource::core_v1("services");

    // 10a: Dual-stack source `default/kubernetes` with same primary IPv4 + secondary IPv6.
    {
        let source = TestCluster::start_with_dual_stack_service_cidr(
            [10, 43, 0, 0],
            16,
            "fd00::".parse().expect("v6"),
            112,
        )
        .await;
        let target = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = source
            .create_json(
                services.clone(),
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": "kubernetes", "namespace": "default"},
                    "spec": {
                        "type": "ClusterIP",
                        "clusterIP": "10.43.0.1",
                        "clusterIPs": ["10.43.0.1", "fd00::1"],
                        "ipFamilyPolicy": "PreferDualStack",
                        "ipFamilies": ["IPv4", "IPv6"],
                        "ports": [{"name": "https", "port": 443, "protocol": "TCP", "targetPort": 443}]
                    }
                }),
            )
            .await;
        let _ = target
            .create_json(
                services.clone(),
                Some("default"),
                &service_body("kubernetes", "10.43.0.1", 443),
            )
            .await;
        let err = MirrorEngine::new(
            ro_source(&proxy.url),
            target_client(&tgt_proxy.url),
            fast_cfg(),
        )
        .sync_once()
        .await
        .expect_err("dual-stack default/kubernetes must fail preflight");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{err}"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // 10b: Post-bootstrap change of source `default/kubernetes` to NodePort.
    {
        let source = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
        let target = TestCluster::start_with_service_cidr([10, 43, 0, 0], 16).await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let src_k8s = source
            .create_json(
                services.clone(),
                Some("default"),
                &service_body("kubernetes", "10.43.0.1", 443),
            )
            .await;
        let _ = target
            .create_json(
                services.clone(),
                Some("default"),
                &service_body("kubernetes", "10.43.0.1", 443),
            )
            .await;
        let handle = MirrorEngine::new(
            ro_source(&proxy.url),
            target_client(&tgt_proxy.url),
            fast_cfg(),
        )
        .start()
        .await
        .expect("bootstrap succeeds when single-stack ClusterIP agrees");
        wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;

        let mut mutated = src_k8s;
        set_nested(&mut mutated, "spec", "type", json!("NodePort"));
        let _ = source
            .update_json(services.clone(), Some("default"), "kubernetes", &mutated)
            .await;
        wait_until(Duration::from_secs(10), || async {
            handle.metrics().held_objects.get() >= 1
        })
        .await;
        assert!(!handle.is_ready());
        let tgt_now = target
            .get_json(services, Some("default"), "kubernetes")
            .await
            .expect("target default/kubernetes");
        assert_eq!(
            tgt_now.pointer("/spec/type"),
            Some(&json!("ClusterIP")),
            "post-bootstrap change must NOT turn target default/kubernetes into NodePort: {tgt_now}"
        );
        handle.shutdown().await;
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R19 Finding 11 (P1): (11a) A pinned termination DELETE seeing a replacement
/// must return `TargetChanged` and re-converge (never settle clean on an
/// active rogue object). (11b) After a `/status` 409 conflict where main body
/// drifted AND status converged, the mirror must restart whole-object
/// reconciliation (never settle clean with drifted spec/labels).
#[tokio::test]
async fn r19_f11_termination_lost_target_and_status_conflict_body_drift_never_settle_clean() {
    // 11a: Replacement before `mark_terminating` DELETE.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = create_cm(
            &source,
            "default",
            "term",
            json!({"finalizers": ["example.io/hold"]}),
        )
        .await;
        source.delete(cms.clone(), Some("default"), "term").await;

        let admin = target.admin.clone();
        let cms_h = cms.clone();
        tgt_proxy.before_next(
            Method::DELETE,
            "/api/v1/namespaces/default/configmaps/term",
            Box::new(move || {
                Box::pin(async move {
                    let cur = admin
                        .get(
                            &RequestContext::default(),
                            &obj_ref(cms_h.clone(), Some("default"), "term"),
                            &GetOptions::default(),
                        )
                        .await
                        .expect("get term");
                    let mut v: Value = serde_json::from_slice(cur.body.as_slice()).unwrap();
                    set_nested(&mut v, "metadata", "finalizers", json!([]));
                    let _ = admin
                        .update(
                            &RequestContext::default(),
                            &obj_ref(cms_h.clone(), Some("default"), "term"),
                            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("clear finalizers");
                    let _ = admin
                        .delete(
                            &RequestContext::default(),
                            &obj_ref(cms_h.clone(), Some("default"), "term"),
                            &DeleteOptions::default(),
                        )
                        .await
                        .expect("delete old term");
                    let _ = admin_create_eventually(
                        &admin,
                        cms_h,
                        Some("default"),
                        &json!({"apiVersion": "v1", "kind": "ConfigMap",
                            "metadata": {"name": "term", "namespace": "default"},
                            "data": {"k": "rogue"}}),
                    )
                    .await;
                })
            }),
        );

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await;
        assert_eq!(tgt_proxy.hooks_fired(), 1);
        let report = verify_now(&src, &tgt).await;
        assert!(
            outcome.is_err() || report.is_equal(),
            "--once reported success over divergent target after lost termination DELETE:\n{report}"
        );
        let _ = outcome.expect("should re-converge after TargetChanged");
        let now = target
            .get_json(cms, Some("default"), "term")
            .await
            .expect("term");
        assert!(is_terminating(&now), "must be terminating: {now}");
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // 11b: Main-body drift during `/status` 409 conflict.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let def = CrdSpecDef {
            group: "f11.example.io",
            plural: "items",
            singular: "item",
            kind: "Item",
            scope: "Namespaced",
            versions: &[("v1", true)],
            has_status: true,
        };
        let crd_name = "items.f11.example.io";
        let gvr = GroupVersionResource::new("f11.example.io", "v1", "items");
        for c in [&source, &target] {
            let _ = c
                .create_json(crd_gvr_t(), None, &build_crd_json(&def))
                .await;
            let _ = wait_crd_established_on(c, crd_name).await;
        }
        let mut src_item = create_eventually(
            &source,
            gvr.clone(),
            Some("default"),
            &json!({
                "apiVersion": "f11.example.io/v1",
                "kind": "Item",
                "metadata": {"name": "it1", "namespace": "default", "labels": {"env": "prod"}},
                "spec": {"replicas": 1}
            }),
        )
        .await;
        src_item["status"] = json!({"ready": true, "observedState": "Ready"});
        let _ = source
            .update_status_json(gvr.clone(), Some("default"), "it1", &src_item)
            .await;

        let admin = target.admin.clone();
        let gvr_h = gvr.clone();
        tgt_proxy.before_next(
            Method::PUT,
            "/apis/f11.example.io/v1/namespaces/default/items/it1/status",
            Box::new(move || {
                Box::pin(async move {
                    // Mutate main body (labels!) AND set matching status so
                    // the mirror's PUT /status gets 409 and sees matching status!
                    let raw = admin
                        .get(
                            &RequestContext::default(),
                            &obj_ref(gvr_h.clone(), Some("default"), "it1"),
                            &GetOptions::default(),
                        )
                        .await
                        .expect("get it1");
                    let mut v: Value = serde_json::from_slice(raw.body.as_slice()).unwrap();
                    set_nested(&mut v, "metadata", "labels", json!({"env": "DRIFTED"}));
                    let updated = admin
                        .update(
                            &RequestContext::default(),
                            &obj_ref(gvr_h.clone(), Some("default"), "it1"),
                            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("drift main body");
                    let mut v2: Value = serde_json::from_slice(updated.body.as_slice()).unwrap();
                    v2["status"] = json!({"ready": true, "observedState": "Ready"});
                    let _ = admin
                        .update_subresource(
                            &RequestContext::default(),
                            &obj_ref(gvr_h, Some("default"), "it1"),
                            &Subresource::Status,
                            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v2).unwrap()),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("match status");
                })
            }),
        );

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await;
        assert_eq!(tgt_proxy.hooks_fired(), 1);
        let report = verify_now(&src, &tgt).await;
        assert!(
            outcome.is_err() || report.is_equal(),
            "--once settled clean with drifted main body after /status 409:\n{report}"
        );
        let _ = outcome.expect("should restart whole-object reconciliation and converge");
        let now = target
            .get_json(gvr, Some("default"), "it1")
            .await
            .expect("it1");
        assert_eq!(now.pointer("/metadata/labels/env"), Some(&json!("prod")));
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R19 Finding 12 (P1): Staged Pod creation hits 409 on stage-2
/// `PUT /ephemeralcontainers` because another writer appended `dbg` with a
/// DIFFERENT image between POST and PUT. Staged creation must detect the
/// conflict on retry and replace the Pod so the final image matches source.
#[tokio::test]
async fn r19_f12_staged_pod_creation_rejects_wrong_ephemeral_container_after_409() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_container("dbg-new", "src-dbg-new", "Always", None, "dbg")
        .await;

    // Between stage-1 POST and stage-2 PUT /ephemeralcontainers, inject `dbg`
    // with a WRONG image (`busybox:1.35` instead of `busybox:1.36`) into the
    // newly created target Pod, causing a 409 on the mirror's stage-2 PUT!
    let tgt_pipeline = Arc::clone(&target.pipeline);
    let tgt_admin = target.admin.clone();
    tgt_proxy.before_next(
        Method::PUT,
        "/api/v1/namespaces/default/pods/dbg-new/ephemeralcontainers",
        Box::new(move || {
            Box::pin(async move {
                let raw = tgt_admin
                    .get(
                        &RequestContext::default(),
                        &obj_ref(
                            GroupVersionResource::core_v1("pods"),
                            Some("default"),
                            "dbg-new",
                        ),
                        &GetOptions::default(),
                    )
                    .await
                    .expect("get newly created pod");
                let mut pod: rk_api_core::Pod = {
                    let opts = rk_wire::DecodeOptions::default();
                    let mut warnings = Vec::new();
                    rk_wire::decode(
                        raw.body.as_slice(),
                        rk_wire::WireFormat::Json,
                        &opts,
                        &mut warnings,
                    )
                    .expect("decode pod")
                };
                pod.spec
                    .ephemeral_containers
                    .push(rk_api_core::core_v1::EphemeralContainer {
                        ephemeral_container_common:
                            rk_api_core::core_v1::EphemeralContainerCommon {
                                name: "dbg".to_owned(),
                                image: "busybox:1.35".to_owned(),
                                ..rk_api_core::core_v1::EphemeralContainerCommon::default()
                            },
                        target_container_name: String::new(),
                    });
                rk_api_core::defaults::apply_defaults_pod(&mut pod);
                pod.metadata.resource_version.clear();
                let mut buf = Vec::new();
                <rk_api_core::Pod as rk_apiserver::ApiKind>::encode_for_storage(&mut pod, &mut buf)
                    .expect("encode pod");
                let key =
                    <rk_api_core::Pod as rk_apiserver::ApiKind>::DEF.key("default", "dbg-new");
                let _ = tgt_pipeline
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
                    .expect("mutate pod");
            })
        }),
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("staged creation must detect wrong image on 409 retry and replace");
    assert_eq!(tgt_proxy.hooks_fired(), 1);
    let now = target
        .get_json(pods, Some("default"), "dbg-new")
        .await
        .expect("Pod");
    assert_eq!(
        now.pointer("/spec/ephemeralContainers/0/image"),
        Some(&json!("busybox:1.36")),
        "staged Pod creation accepted wrong ephemeral container image: {now}"
    );
    assert_verify_equal(&src, &tgt, "staged Pod creation conflict recovery").await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R19 Finding 13 (P1): With `v1/namespaces` excluded, deleting the target
/// Namespace AFTER its positive GET and BEFORE the ConfigMap POST must NEVER
/// create an orphaned ConfigMap in an absent Namespace — neither on a
/// permissive target (no NamespaceLifecycle -> held before POST) nor on a
/// NamespaceLifecycle target (404 -> held).
#[tokio::test]
async fn r19_f13_excluded_namespace_deleted_after_positive_get_never_creates_orphan() {
    for enforce_lifecycle in [false, true] {
        let source = TestCluster::start().await;
        let target = if enforce_lifecycle {
            TestCluster::start_with_namespace_lifecycle().await
        } else {
            TestCluster::start().await
        };
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let ns_gvr = GroupVersionResource::core_v1("namespaces");
        let _ = create_ns(&source, "team").await;
        let _ = create_ns(&target, "team").await;
        let _ = create_cm(&source, "team", "cm1", json!({})).await;

        // Barrier right AFTER positive GET of Namespace `team`!
        let admin = target.admin.clone();
        tgt_proxy.after_next(
            Method::GET,
            "/api/v1/namespaces/team",
            Box::new(move || {
                Box::pin(async move {
                    let _ = admin
                        .delete(
                            &RequestContext::default(),
                            &obj_ref(ns_gvr, None, "team"),
                            &DeleteOptions::default(),
                        )
                        .await
                        .expect("delete team namespace after positive GET");
                })
            }),
        );

        let mut cfg = fast_cfg();
        cfg.filter.exclude("v1/namespaces");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let outcome = MirrorEngine::new(src, tgt, cfg).sync_once().await;
        assert!(
            try_get(&target, cms, Some("team"), "cm1").await.is_none(),
            "enforce_lifecycle={enforce_lifecycle}: orphaned ConfigMap created in deleted Namespace!"
        );
        let err =
            outcome.expect_err("must be Incomplete when excluded Namespace cannot be ensured");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "enforce_lifecycle={enforce_lifecycle}: {err}"
        );
        if enforce_lifecycle {
            assert_eq!(tgt_proxy.hooks_fired(), 1, "positive GET barrier must fire");
        }
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R19 Finding 14 (P1): The owner guard must use the configured page limit,
/// request metadata-only (`PartialObjectMetadataList`), halve adaptively on
/// `413` / response-too-large, and never abort sibling bootstrap workers on
/// a protected-collection list error.
#[tokio::test]
async fn r19_f14_owner_guard_uses_configured_page_size_metadata_and_adaptive_halving() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = create_cm(&target, "default", "junk", json!({})).await;
    for i in 0..4 {
        let _ = target
            .create_json(
                secrets.clone(),
                Some("default"),
                &opaque_secret("default", &format!("sec-{i}"), None),
            )
            .await;
    }
    // Reject any Secret LIST with limit > 1 (so limit=2 gets 413 and must
    // adaptively halve to limit=1!).
    tgt_proxy.set_oversize("/api/v1/namespaces/default/secrets", 1, false);

    let mut cfg = fast_cfg();
    cfg.list_page_limit = 2;
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect("adaptive halving in owner guard must succeed");

    let secret_lists: Vec<(String, String)> = tgt_proxy
        .accept_headers()
        .into_iter()
        .filter(|(req, _)| req.starts_with("GET /api/v1/namespaces/default/secrets"))
        .collect();
    assert!(
        !secret_lists.is_empty(),
        "owner guard must have listed secrets"
    );
    assert!(
        secret_lists
            .iter()
            .all(|(req, _)| !req.contains("limit=500")),
        "must use configured list_page_limit (2), never hardcoded 500: {secret_lists:?}"
    );
    assert!(
        secret_lists.iter().any(|(req, _)| req.contains("limit=2"))
            && secret_lists.iter().any(|(req, _)| req.contains("limit=1")),
        "must start at configured limit=2 and halve to limit=1: {secret_lists:?}"
    );
    assert!(
        secret_lists
            .iter()
            .all(|(_, accept)| accept.contains("PartialObjectMetadataList")),
        "owner guard should request PartialObjectMetadataList: {secret_lists:?}"
    );
    assert!(
        target
            .get_json(cms, Some("default"), "junk")
            .await
            .is_none(),
        "unrelated ConfigMap must be pruned"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;

    // Part 14b: Permanent error listing a protected collection holds ONLY the
    // affected object as ExclusionConflict and does NOT cancel sibling
    // bootstrap workers.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let sas = GroupVersionResource::core_v1("serviceaccounts");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        // Sibling GVR (ServiceAccount) from source + target orphan ConfigMap.
        let _ = source
            .create_json(
                sas.clone(),
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "ServiceAccount",
                    "metadata": {"name": "sibling-sa", "namespace": "default"}
                }),
            )
            .await;
        let _ = create_cm(&target, "default", "uncheckable-orphan", json!({})).await;
        lock(&tgt_proxy.state.faults).push(Fault {
            path: "/api/v1/namespaces/default/secrets".to_owned(),
            watch: false,
            remaining: usize::MAX,
            status: 500,
        });

        let mut cfg = fast_cfg();
        cfg.filter.exclude("v1/secrets");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("held orphan must make --once Incomplete");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "must hold only the affected delete, not abort with TargetApi: {err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "uncheckable-orphan")
                .await
                .is_some(),
            "orphan ConfigMap must be held when excluded Secrets cannot be listed"
        );
        assert!(
            try_get(&target, sas, Some("default"), "sibling-sa")
                .await
                .is_some(),
            "sibling ServiceAccount worker must NOT be cancelled by protected-collection list error"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

// ---------------------------------------------------------------------------
// R20 convergence regression suite (P0-2..P0-11, P1-12..P1-16, P2-2)
// ---------------------------------------------------------------------------

/// R20 P0-2: Under default `TargetIsolation::Unverified`, an orphan CRD
/// teardown must hold BEFORE running UID-only instance deletes (no child
/// DELETEs or CRD DELETE may hit the target).
#[tokio::test]
async fn r20_p0_02_orphan_crd_teardown_holds_under_unverified_isolation() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("p002.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.p002.example.io";
    let gvr = GroupVersionResource::new("p002.example.io", "v1", "widgets");
    let _ = target
        .create_json(
            crd_gvr_t(),
            None,
            &with_source_uid(build_crd_json(&def), "old-src-uid"),
        )
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let inst = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &cr_body("p002.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    // Default isolation = Unverified, NO explicit exclusions.
    let cfg = MirrorConfig {
        reconcile_interval: None,
        ..MirrorConfig::default()
    };
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("orphan CRD teardown under Unverified must hold and return Incomplete");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(
        target.get_json(crd_gvr_t(), None, crd_name).await.is_some(),
        "orphan CRD must be held under Unverified"
    );
    let inst_now = try_get(&target, gvr, Some("default"), "w1")
        .await
        .expect("child instance must NOT be deleted under Unverified teardown");
    assert_eq!(uid_of(&inst_now), uid_of(&inst));
    let cr_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/p002.example.io/"))
        .collect();
    assert!(
        cr_writes.is_empty(),
        "zero UID-only child deletes may be issued under Unverified: {cr_writes:?}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P0-3: Excluding `apiextensions.k8s.io/v1/customresourcedefinitions`
/// must STILL classify target CRD-backed collections and hold children whose
/// parent CRD cannot be established (never giving them a generic writer).
#[tokio::test]
async fn r20_p0_03_excluding_crds_still_classifies_and_holds_crd_children() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("p003.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.p003.example.io";
    let gvr = GroupVersionResource::new("p003.example.io", "v1", "widgets");
    for c in [&source, &target] {
        let _ = c
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(c, crd_name).await;
    }
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("p003.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    // Exclude CRDs, keep default Unverified isolation (and also check ExclusivePassive).
    for isolation in [
        rk_shadow_mirror::TargetIsolation::Unverified,
        rk_shadow_mirror::TargetIsolation::ExclusivePassive,
    ] {
        let mut cfg = fast_cfg();
        cfg.target_isolation = isolation;
        cfg.filter
            .exclude("apiextensions.k8s.io/v1/customresourcedefinitions");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("CRD-backed collection must be held when CRDs are excluded");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "isolation={isolation:?}: {err}"
        );
        assert!(
            try_get(&target, gvr.clone(), Some("default"), "w1")
                .await
                .is_none(),
            "isolation={isolation:?}: child widget must NOT be written without established parent CRD"
        );
    }
    let cr_writes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.contains("/apis/p003.example.io/"))
        .collect();
    assert!(
        cr_writes.is_empty(),
        "zero writes may hit CRD-backed collection when CRDs are excluded: {cr_writes:?}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P0-4: When source CRD B replaces A while the CRD control loop lags,
/// the child writer must check the SOURCE parent CRD UID against its retained
/// identity and suspend immediately — never writing B's children into target A
/// or pruning A's children from target A, even under `ExclusivePassive`.
#[tokio::test]
async fn r20_p0_04_child_writer_suspends_on_source_parent_crd_uid_mismatch() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("p004.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.p004.example.io";
    let gvr = GroupVersionResource::new("p004.example.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("p004.example.io", "Widget", "a-inst", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, gvr.clone(), Some("default"), "a-inst")
                .await
                .is_some()
    })
    .await;

    // Hold the source CRD watch so the CRD control loop lags behind!
    proxy.hold_watch("/apis/apiextensions.k8s.io/v1/customresourcedefinitions");

    // Replace source CRD A with source CRD B (new UID) and create `b-inst` on B.
    source.delete(gvr.clone(), Some("default"), "a-inst").await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source.get_json(crd_gvr_t(), None, crd_name).await.is_none()
    })
    .await;
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("p004.example.io", "Widget", "b-inst", &json!({})),
    )
    .await;

    // Wait briefly so the child watch/relist has ample opportunity to act while
    // the CRD watch is still held!
    tokio::time::sleep(Duration::from_millis(600)).await;

    assert!(
        try_get(&target, gvr.clone(), Some("default"), "b-inst")
            .await
            .is_none(),
        "child writer must NOT write B's child into target CRD A while CRD control loop lags"
    );
    assert!(
        try_get(&target, gvr.clone(), Some("default"), "a-inst")
            .await
            .is_some(),
        "child writer must NOT prune A's child from target CRD A after source CRD changed to B"
    );

    proxy.release_watch();
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P0-5: A late CRD serving non-`vN` version `stable` and storing `v1`
/// must NOT bypass `--exclude-gvr p005.example.io/stable`, AND a catalog read
/// error at startup must fail before any target write.
#[tokio::test]
async fn r20_p0_05_late_crd_non_vn_exclusion_and_catalog_error_handling() {
    // Part 5a: late CRD added after startup when group didn't exist yet.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let mut cfg = fast_cfg();
        cfg.filter.exclude("p005.example.io/stable");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let handle = MirrorEngine::new(src, tgt, cfg)
            .start()
            .await
            .expect("start before group exists");
        wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;

        // Now add a CRD serving `stable` (non-storage) and storing `v1`.
        let def = CrdSpecDef {
            group: "p005.example.io",
            plural: "widgets",
            singular: "widget",
            kind: "Widget",
            scope: "Namespaced",
            versions: &[("stable", false), ("v1", true)],
            has_status: false,
        };
        let crd_name = "widgets.p005.example.io";
        let gvr = GroupVersionResource::new("p005.example.io", "v1", "widgets");
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(&source, crd_name).await;
        let _ = create_eventually(
            &source,
            gvr.clone(),
            Some("default"),
            &cr_body("p005.example.io", "Widget", "secret-w", &json!({})),
        )
        .await;

        // Wait until the CRD itself is mirrored to target, then verify widgets
        // were NEVER mirrored!
        wait_until(Duration::from_secs(10), || async {
            target.get_json(crd_gvr_t(), None, crd_name).await.is_some()
        })
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            try_get(&target, gvr, Some("default"), "secret-w")
                .await
                .is_none(),
            "late CRD storing at v1 while serving `stable` bypassed --exclude-gvr p005.example.io/stable"
        );
        let widget_writes: Vec<String> = tgt_proxy
            .non_get_requests()
            .into_iter()
            .filter(|r| r.contains("/apis/p005.example.io/"))
            .collect();
        assert!(
            widget_writes.is_empty(),
            "zero writes may hit excluded p005.example.io: {widget_writes:?}"
        );
        handle.shutdown().await;
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 5b: Catalog read error at startup with two-part rule must fail
    // BEFORE any target write.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = create_cm(&source, "default", "cm1", json!({})).await;

        // Inject 500 on `/apis` during startup catalog resolution.
        proxy.add_fault("/apis", false, usize::MAX, 500);

        let mut cfg = fast_cfg();
        cfg.filter.exclude("p005b.example.io/stable");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("failed catalog read must abort before any target write");
        assert!(
            tgt_proxy.non_get_requests().is_empty(),
            "nothing may be written when catalog resolution fails ({err}): {:?}",
            tgt_proxy.non_get_requests()
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R20 P0-7: `--exclude-gvr v1/events` must protect Events during owner scans
/// even when the target serves Events ONLY through `events.k8s.io/v1/events`.
#[tokio::test]
async fn r20_p0_07_core_events_exclusion_protects_events_k8s_io_only_target() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let events_named = GroupVersionResource::new("events.k8s.io", "v1", "events");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let owner = create_cm(&target, "default", "ev-owner", json!({})).await;
    let owner_uid = uid_of(&owner);
    let _ = target
        .create_json(
            events_named,
            Some("default"),
            &json!({
                "apiVersion": "events.k8s.io/v1",
                "kind": "Event",
                "metadata": {
                    "name": "protected-ev",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "ev-owner",
                        "uid": owner_uid
                    }]
                },
                "eventTime": "2026-01-01T00:00:00.000000Z",
                "reportingController": "test-ctrl",
                "reportingInstance": "test-inst",
                "action": "Tested",
                "reason": "Testing",
                "type": "Normal",
                "regarding": {"kind": "ConfigMap", "name": "ev-owner", "namespace": "default"}
            }),
        )
        .await;
    // Hide core `v1/events` from target `/api/v1` discovery so target serves
    // Events ONLY via `events.k8s.io`.
    tgt_proxy.set_hide_core_events(true);

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/events");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("owner of protected Event must be held");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(
        try_get(&target, cms, Some("default"), "ev-owner")
            .await
            .is_some(),
        "ConfigMap owning a protected events.k8s.io Event must NOT be deleted when v1/events is excluded"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P0-8: A stored custom plural in `metrics.k8s.io` (`widgets.metrics.k8s.io`)
/// must NOT be silently excluded by default (and when explicitly excluded, its
/// Namespace must be protected from cascade deletion).
#[tokio::test]
async fn r20_p0_08_stored_custom_plural_in_metrics_group_not_silently_excluded() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("metrics.k8s.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.metrics.k8s.io";
    let gvr = GroupVersionResource::new("metrics.k8s.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("metrics.k8s.io", "Widget", "m-widget", &json!({})),
    )
    .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src, tgt, fast_cfg())
        .sync_once()
        .await
        .expect("default filter mirrors stored widgets.metrics.k8s.io");
    assert!(
        try_get(&target, gvr, Some("default"), "m-widget")
            .await
            .is_some(),
        "stored custom plural widgets.metrics.k8s.io must be mirrored by default, not silently skipped"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P0-9: A stale-name `404` ownerReference on branch 1 must NOT mark UID W
/// visited and suppress the valid correctly named ownerReference to UID W on
/// branch 2.
#[tokio::test]
async fn r20_p0_09_unresolved_stale_owner_ref_branch_does_not_suppress_valid_branch() {
    for stale_first in [true, false] {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let secrets = GroupVersionResource::core_v1("secrets");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let root = create_cm(&target, "default", "root-owner", json!({})).await;
        let root_uid = uid_of(&root);
        let real_w = create_cm(
            &target,
            "default",
            "real-w",
            json!({
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "root-owner",
                    "uid": root_uid
                }]
            }),
        )
        .await;
        let w_uid = uid_of(&real_w);

        let stale_ref = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "name": "stale-ghost-name",
            "uid": w_uid
        });
        let valid_ref = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "name": "real-w",
            "uid": w_uid
        });
        let refs = if stale_first {
            json!([stale_ref, valid_ref])
        } else {
            json!([valid_ref, stale_ref])
        };
        let _ = target
            .create_json(
                secrets,
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": "protected-sec",
                        "namespace": "default",
                        "ownerReferences": refs
                    },
                    "type": "Opaque"
                }),
            )
            .await;

        let mut cfg = fast_cfg();
        cfg.filter.exclude("v1/secrets");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("root-owner must be held despite stale branch for W");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "stale_first={stale_first}: {err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "root-owner")
                .await
                .is_some(),
            "stale_first={stale_first}: stale-name 404 branch suppressed valid path to W and deleted root-owner!"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R20 P0-10: In `guard_crd_contained_instances`, a `404` on the selected
/// collection endpoint must NEVER be treated as zero stored instances and
/// authorize CRD termination/finalization (`mark_terminating` / `guard_delete`).
#[tokio::test]
async fn r20_p0_10_contained_instance_list_404_never_authorizes_crd_finalization() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("p010.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.p010.example.io";
    let gvr = GroupVersionResource::new("p010.example.io", "v1", "widgets");
    let mut src_crd_body = build_crd_json(&def);
    set_nested(
        &mut src_crd_body,
        "metadata",
        "finalizers",
        json!(["example.io/keep"]),
    );
    let src_crd = source.create_json(crd_gvr_t(), None, &src_crd_body).await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let mut tgt_crd_body = with_source_uid(build_crd_json(&def), &uid_of(&src_crd));
    set_nested(
        &mut tgt_crd_body,
        "metadata",
        "finalizers",
        json!(["example.io/keep"]),
    );
    let _ = target.create_json(crd_gvr_t(), None, &tgt_crd_body).await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Target has a Widget owning an excluded Secret; source has NO Widgets,
    // and source marks its CRD terminating.
    let inst = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &cr_body("p010.example.io", "Widget", "w1", &json!({})),
    )
    .await;
    let _ = target
        .create_json(
            secrets,
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "held-sec",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "p010.example.io/v1",
                        "kind": "Widget",
                        "name": "w1",
                        "uid": uid_of(&inst)
                    }]
                },
                "type": "Opaque"
            }),
        )
        .await;
    source.delete(crd_gvr_t(), None, crd_name).await;
    wait_until(Duration::from_secs(10), || async {
        source
            .get_json(crd_gvr_t(), None, crd_name)
            .await
            .is_some_and(|c| is_terminating(&c))
    })
    .await;

    // Directly test `mark_terminating` when contained-instance LIST returns 404:
    // the live CRD still exists and holds `w1` owning excluded `held-sec`, so
    // `guard_crd_contained_instances` MUST NOT treat `404` as empty!
    let mut filter = DiscoveryFilter::default();
    filter.exclude("v1/secrets");
    let tgt = target_client(&tgt_proxy.url)
        .with_write_filter(filter)
        .with_exclusive_passive_target(true);
    let observed_crd = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD");
    tgt_proxy.add_fault("/apis/p010.example.io/v1/widgets", false, usize::MAX, 404);
    let err = tgt
        .mark_terminating(&obj_ref(crd_gvr_t(), None, crd_name), &observed_crd)
        .await
        .expect_err("contained-instance LIST 404 must NEVER authorize CRD mark_terminating");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::ExclusionConflict,
        "{err}"
    );
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("live CRD must survive");
    assert!(
        !is_terminating(&crd_now),
        "live CRD must NOT be marked terminating on contained-instance 404: {crd_now}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P0-11: A finalizer-removing `PUT` on a terminating target object that
/// owns an excluded Secret must run the cascade delete guard BEFORE sending
/// the `PUT` (so `ShouldDeleteDuringUpdate` cannot delete the owner).
#[tokio::test]
async fn r20_p0_11_finalizer_removing_put_runs_cascade_delete_guard() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let pods = GroupVersionResource::core_v1("pods");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Seed a terminating source Pod with `deletionTimestamp` set and empty
    // `finalizers` (as on a grace-period terminating Pod) directly into source
    // storage so the mirror replays a terminating Pod with `finalizers: []`.
    let src_pod = source
        .create_json(
            pods.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": "term-owner", "namespace": "default"},
                "spec": {
                    "terminationGracePeriodSeconds": 60,
                    "containers": [{"name": "c", "image": "busybox:1.36"}]
                }
            }),
        )
        .await;
    let src_pod_uid = uid_of(&src_pod);
    {
        let raw = source
            .admin
            .get(
                &RequestContext::default(),
                &obj_ref(pods.clone(), Some("default"), "term-owner"),
                &GetOptions::default(),
            )
            .await
            .expect("get source pod");
        let opts = rk_wire::DecodeOptions::default();
        let mut warnings = Vec::new();
        let mut pod: rk_api_core::Pod = rk_wire::decode(
            raw.body.as_slice(),
            rk_wire::WireFormat::Json,
            &opts,
            &mut warnings,
        )
        .expect("decode source pod");
        pod.metadata.deletion_timestamp = Some(rk_api_meta::Time::from_unix_seconds(1_767_225_600));
        pod.metadata.deletion_grace_period_seconds = Some(60);
        pod.metadata.finalizers.clear();
        pod.metadata.resource_version.clear();
        let mut buf = Vec::new();
        <rk_api_core::Pod as rk_apiserver::ApiKind>::encode_for_storage(&mut pod, &mut buf)
            .expect("encode source pod");
        let key = <rk_api_core::Pod as rk_apiserver::ApiKind>::DEF.key("default", "term-owner");
        let _ = source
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
            .expect("store terminating source pod");
    }
    assert!(
        is_terminating(
            &source
                .get_json(pods.clone(), Some("default"), "term-owner")
                .await
                .expect("src pod")
        ),
        "source pod must be terminating with empty finalizers"
    );

    // Target Pod: same source-uid, terminating with grace_period=0 and ONE
    // extra finalizer, owning an excluded Secret!
    let tgt_pod = target
        .create_json(
            pods.clone(),
            Some("default"),
            &with_source_uid(
                json!({
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {
                        "name": "term-owner",
                        "namespace": "default",
                        "finalizers": ["example.io/extra"]
                    },
                    "spec": {
                        "terminationGracePeriodSeconds": 60,
                        "containers": [{"name": "c", "image": "busybox:1.36"}]
                    }
                }),
                &src_pod_uid,
            ),
        )
        .await;
    let tgt_pod_uid = uid_of(&tgt_pod);
    let _ = target
        .admin
        .delete(
            &RequestContext::default(),
            &obj_ref(pods.clone(), Some("default"), "term-owner"),
            &DeleteOptions {
                grace_period_seconds: Some(0),
                ..DeleteOptions::default()
            },
        )
        .await
        .expect("mark target pod terminating");
    let _ = target
        .create_json(
            secrets,
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "owned-sec",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "Pod",
                        "name": "term-owner",
                        "uid": tgt_pod_uid
                    }]
                },
                "type": "Opaque"
            }),
        )
        .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("v1/secrets");
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect_err("finalizer-removing PUT on owner of excluded Secret must be held");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    let pod_now = try_get(&target, pods, Some("default"), "term-owner")
        .await
        .expect("finalizer-removing PUT bypassed delete guard and finalized Pod owning excluded Secret!");
    assert_eq!(uid_of(&pod_now), tgt_pod_uid);
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P1-12: `probe_namespace_lifecycle` must verify the `404` specifically
/// identifies the probe Namespace (rejecting generic route 404s), AND writes
/// into an excluded Namespace must require `ExclusivePassive` isolation in
/// addition to verified `NamespaceLifecycle`.
#[tokio::test]
async fn r20_p1_12_namespace_probe_verifies_status_and_requires_exclusive_isolation() {
    // Part 12a: Generic route 404 on dry-run probe must NOT count as NamespaceLifecycle.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await; // NO NamespaceLifecycle!
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "team").await;
        let _ = create_ns(&target, "team").await;
        let _ = create_cm(&source, "team", "cm1", json!({})).await;

        // Inject generic route 404 (no Namespace details!) on probe paths.
        for res_name in ["configmaps", "serviceaccounts", "secrets"] {
            lock(&tgt_proxy.state.write_faults).push(WriteFault {
                method: Method::POST,
                path: format!("/api/v1/namespaces/rk-shadow-mirror-ns-probe-absent/{res_name}"),
                remaining: usize::MAX,
                status: status_json(
                    404,
                    "NotFound",
                    "the server could not find the requested resource",
                ),
                hook: None,
            });
        }

        let mut cfg = fast_cfg();
        cfg.filter.exclude("v1/namespaces");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("generic route 404 must NOT satisfy NamespaceLifecycle probe");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("team"), "cm1").await.is_none(),
            "must not write into excluded Namespace when probe only saw a generic route 404"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 12b: Even with genuine NamespaceLifecycle, Unverified isolation must
    // hold writes into an excluded Namespace.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start_with_namespace_lifecycle().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "team").await;
        let _ = create_ns(&target, "team").await;
        let _ = create_cm(&source, "team", "cm1", json!({})).await;

        let mut cfg = fast_cfg();
        cfg.target_isolation = rk_shadow_mirror::TargetIsolation::Unverified;
        cfg.filter.exclude("v1/namespaces");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("Unverified isolation must hold writes targeting an excluded Namespace");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("team"), "cm1").await.is_none(),
            "must not write into excluded Namespace under Unverified isolation"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R20 P1-13: An absent `default/kubernetes` Service on the target must NOT
/// disable its restart invariants (`type == ClusterIP`, singleton
/// `clusterIPs`, first host of target Service CIDR).
#[tokio::test]
async fn r20_p1_13_absent_default_kubernetes_enforces_restart_invariants() {
    // Part 13a: Target lacks `default/kubernetes`, source has `NodePort` or
    // wrong-IP `default/kubernetes` -> preflight rejects BEFORE any write!
    for (label, svc_json) in [
        (
            "NodePort",
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "kubernetes", "namespace": "default"},
                "spec": {
                    "type": "NodePort",
                    "clusterIP": "10.96.0.1",
                    "clusterIPs": ["10.96.0.1"],
                    "ports": [{"name": "https", "port": 443, "targetPort": 6443, "nodePort": 30443}]
                }
            }),
        ),
        (
            "wrong primary IP",
            json!({
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "kubernetes", "namespace": "default"},
                "spec": {
                    "type": "ClusterIP",
                    "clusterIP": "10.96.0.5",
                    "clusterIPs": ["10.96.0.5"],
                    "ports": [{"name": "https", "port": 443, "targetPort": 6443}]
                }
            }),
        ),
    ] {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await; // no default/kubernetes created!
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let services = GroupVersionResource::core_v1("services");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = source
            .create_json(services.clone(), Some("default"), &svc_json)
            .await;

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, fast_cfg())
            .sync_once()
            .await
            .expect_err("absent target default/kubernetes must still reject invalid source shape");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{label}: {err}"
        );
        assert!(
            try_get(&target, services, Some("default"), "kubernetes")
                .await
                .is_none(),
            "{label}: invalid default/kubernetes must never be created"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 13b: Both source and target lack `default/kubernetes` at startup;
    // later source creates `default/kubernetes` -> must be held when no
    // authoritative target primary IP was established.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let services = GroupVersionResource::core_v1("services");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let handle = MirrorEngine::new(src, tgt, fast_cfg())
            .start()
            .await
            .expect("start");
        wait_until(Duration::from_secs(10), || async { handle.is_ready() }).await;

        let _ = source
            .create_json(
                services.clone(),
                Some("default"),
                &service_body("kubernetes", "10.96.0.5", 443),
            )
            .await;
        wait_until(Duration::from_secs(10), || async {
            handle.metrics().held_objects.get() >= 1
        })
        .await;
        assert!(
            try_get(&target, services, Some("default"), "kubernetes")
                .await
                .is_none(),
            "late default/kubernetes creation must be held when absent at preflight"
        );
        handle.shutdown().await;
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R20 P1-14: Termination `409` retries must reject same-UID finalizer removal
/// AND already-deleting body drift (restarting whole-object reconciliation
/// instead of deleting the object or returning `Ok(())`).
#[tokio::test]
async fn r20_p1_14_termination_conflict_body_or_finalizer_drift_restarts_reconciliation() {
    // Part 14a: Another writer removes the last finalizer right before
    // `mark_terminating` DELETE (causing 409). Retry must NOT delete the
    // object completely and return Ok(())!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = create_cm(
            &source,
            "default",
            "term-fin",
            json!({"finalizers": ["example.io/hold"]}),
        )
        .await;
        source
            .delete(cms.clone(), Some("default"), "term-fin")
            .await;

        let admin = target.admin.clone();
        let cms_h = cms.clone();
        tgt_proxy.before_next(
            Method::DELETE,
            "/api/v1/namespaces/default/configmaps/term-fin",
            Box::new(move || {
                Box::pin(async move {
                    let cur = admin
                        .get(
                            &RequestContext::default(),
                            &obj_ref(cms_h.clone(), Some("default"), "term-fin"),
                            &GetOptions::default(),
                        )
                        .await
                        .expect("get term-fin");
                    let mut v: Value = serde_json::from_slice(cur.body.as_slice()).unwrap();
                    set_nested(&mut v, "metadata", "finalizers", json!([]));
                    let _ = admin
                        .update(
                            &RequestContext::default(),
                            &obj_ref(cms_h, Some("default"), "term-fin"),
                            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("strip finalizer on target");
                })
            }),
        );

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await;
        assert_eq!(tgt_proxy.hooks_fired(), 1);
        let _ = outcome.expect("must restart whole-object reconciliation and converge");
        let now = try_get(&target, cms, Some("default"), "term-fin")
            .await
            .expect("term-fin must NOT have been completely deleted by retry!");
        assert!(is_terminating(&now), "must be terminating: {now}");
        assert_eq!(
            now.pointer("/metadata/finalizers"),
            Some(&json!(["example.io/hold"])),
            "finalizer must be restored: {now}"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 14b: Another writer mutates data AND marks target terminating right
    // before `mark_terminating` DELETE (causing 409 + already-deleting refresh).
    // Must restart reconciliation and fix the drifted data!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = source
            .create_json(
                cms.clone(),
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": "term-body",
                        "namespace": "default",
                        "finalizers": ["example.io/hold"]
                    },
                    "data": {"k": "expected"}
                }),
            )
            .await;
        source
            .delete(cms.clone(), Some("default"), "term-body")
            .await;

        let admin = target.admin.clone();
        let cms_h = cms.clone();
        tgt_proxy.before_next(
            Method::DELETE,
            "/api/v1/namespaces/default/configmaps/term-body",
            Box::new(move || {
                Box::pin(async move {
                    let cur = admin
                        .get(
                            &RequestContext::default(),
                            &obj_ref(cms_h.clone(), Some("default"), "term-body"),
                            &GetOptions::default(),
                        )
                        .await
                        .expect("get term-body");
                    let mut v: Value = serde_json::from_slice(cur.body.as_slice()).unwrap();
                    v["data"] = json!({"k": "DRIFTED"});
                    let _ = admin
                        .update(
                            &RequestContext::default(),
                            &obj_ref(cms_h.clone(), Some("default"), "term-body"),
                            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("drift data");
                    let _ = admin
                        .delete(
                            &RequestContext::default(),
                            &obj_ref(cms_h, Some("default"), "term-body"),
                            &DeleteOptions::default(),
                        )
                        .await
                        .expect("mark deleting");
                })
            }),
        );

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
            .sync_once()
            .await
            .expect("must restart reconciliation and fix drifted body");
        assert_eq!(tgt_proxy.hooks_fired(), 1);
        let now = try_get(&target, cms, Some("default"), "term-body")
            .await
            .expect("term-body");
        assert!(is_terminating(&now));
        assert_eq!(
            now.pointer("/data/k"),
            Some(&json!("expected")),
            "must not settle clean with drifted body on already-deleting refresh: {now}"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R20 P1-15: Staged Pod creation stage 2 (`sync_ephemeral_containers`) must
/// detect main-body drift (e.g. labels) across a `409` refresh and return
/// `TargetChanged` so `--once` never reports converged with label drift.
#[tokio::test]
async fn r20_p1_15_staged_pod_creation_detects_main_body_label_drift_after_409() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_container("pod-drift", "src-pod-drift", "Always", None, "dbg")
        .await;

    // Between stage-1 POST and stage-2 PUT /ephemeralcontainers, mutate target
    // Pod's labels (causing 409 on stage-2 PUT!).
    let tgt_admin = target.admin.clone();
    tgt_proxy.before_next(
        Method::PUT,
        "/api/v1/namespaces/default/pods/pod-drift/ephemeralcontainers",
        Box::new(move || {
            Box::pin(async move {
                let raw = tgt_admin
                    .get(
                        &RequestContext::default(),
                        &obj_ref(
                            GroupVersionResource::core_v1("pods"),
                            Some("default"),
                            "pod-drift",
                        ),
                        &GetOptions::default(),
                    )
                    .await
                    .expect("get newly created pod");
                let mut v: Value = serde_json::from_slice(raw.body.as_slice()).unwrap();
                set_nested(&mut v, "metadata", "labels", json!({"rogue": "DRIFTED"}));
                let _ = tgt_admin
                    .update(
                        &RequestContext::default(),
                        &obj_ref(
                            GroupVersionResource::core_v1("pods"),
                            Some("default"),
                            "pod-drift",
                        ),
                        EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                        &UpdateOptions::default(),
                    )
                    .await
                    .expect("mutate pod label");
            })
        }),
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let outcome = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await;
    assert_eq!(tgt_proxy.hooks_fired(), 1);
    let _ = outcome.expect("must restart reconciliation and converge labels + ephemeral container");
    let now = target
        .get_json(pods, Some("default"), "pod-drift")
        .await
        .expect("pod-drift");
    assert_eq!(
        now.pointer("/metadata/labels/rogue"),
        None,
        "drifted label must NOT survive staged Pod creation: {now}"
    );
    let report = verify_now(&src, &tgt).await;
    assert!(report.is_equal(), "must converge cleanly:\n{report}");
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R20 P1-16: Adaptive metadata LISTs in the owner guard must enforce object
/// caps, detect repeated continuation tokens, and convert scan/cap errors into
/// a hold on the affected object.
#[tokio::test]
async fn r20_p1_16_owner_guard_adaptive_list_caps_and_repeated_continue_token() {
    // Part 16a: max_objects_per_gvr cap exceeded during owner guard scan holds
    // the orphan delete instead of accumulating unboundedly.
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let secrets = GroupVersionResource::core_v1("secrets");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = create_cm(&target, "default", "capped-orphan", json!({})).await;
        for i in 0..4 {
            let _ = target
                .create_json(
                    secrets.clone(),
                    Some("default"),
                    &opaque_secret("default", &format!("sec-{i}"), None),
                )
                .await;
        }

        let mut cfg = fast_cfg();
        cfg.list_page_limit = 1;
        cfg.max_objects_per_gvr = 2;
        cfg.filter.exclude("v1/secrets");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("exceeding max_objects_per_gvr in owner guard must hold the delete");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "capped-orphan")
                .await
                .is_some(),
            "orphan ConfigMap must be held when protected collection scan exceeds object cap"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 16b: Repeated `continue` token must terminate immediately and hold
    // the affected delete (never infinite-loop).
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = create_cm(&target, "default", "stuck-token-orphan", json!({})).await;

        tgt_proxy.set_get_json_override(
            "/api/v1/namespaces/default/secrets",
            json!({
                "apiVersion": "meta.k8s.io/v1",
                "kind": "PartialObjectMetadataList",
                "metadata": {"resourceVersion": "10", "continue": "stuck-tok"},
                "items": []
            }),
        );

        let mut cfg = fast_cfg();
        cfg.filter.exclude("v1/secrets");
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = tokio::time::timeout(
            Duration::from_secs(10),
            MirrorEngine::new(src, tgt, cfg).sync_once(),
        )
        .await
        .expect("repeated continue token must NOT hang!")
        .expect_err("repeated continue token must hold the delete");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "stuck-token-orphan")
                .await
                .is_some(),
            "orphan ConfigMap must be held when protected collection returns repeated continue token"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R20 P2-2: When a parent CRD is held during Phase 1 (placing its child
/// collection in `pending.watchers`) and then repaired cleanly during
/// `retry_held_once`, `sync_once` must clear/re-evaluate `pending.watchers`
/// and return `Ok(SyncSummary)` instead of `Incomplete`.
#[tokio::test]
async fn r20_p2_02_sync_once_clears_pending_watchers_when_held_parent_repairs() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("p202.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.p202.example.io";
    let gvr = GroupVersionResource::new("p202.example.io", "v1", "widgets");
    let src_crd = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("p202.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    // Seed target with an existing matching-source-uid CRD with a drifted label
    // so Phase 1 issues a PUT on the CRD (and target already serves `widgets`
    // in Phase 3 discovery!).
    let mut tgt_crd = with_source_uid(build_crd_json(&def), &uid_of(&src_crd));
    set_nested(&mut tgt_crd, "metadata", "labels", json!({"ver": "old"}));
    let _ = target.create_json(crd_gvr_t(), None, &tgt_crd).await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Inject ONE transient 403 Forbidden on the CRD PUT so Phase 1 holds the
    // CRD (putting `widgets` in `pending.watchers`), and `retry_held_once`
    // repairs it cleanly!
    lock(&tgt_proxy.state.write_faults).push(WriteFault {
        method: Method::PUT,
        path: format!("{CRD_LIST_PATH}/{crd_name}"),
        remaining: 1,
        status: status_json(403, "Forbidden", "transient admission hold"),
        hook: None,
    });

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let summary = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("sync_once must clear pending.watchers after held parent CRD repairs cleanly");
    assert_eq!(tgt_proxy.write_fault_hits(), 1);
    assert_eq!(
        summary.metrics.synced_gvrs,
        i64::try_from(summary.synced_gvrs).expect("i64"),
        "metrics.synced_gvrs must match SyncSummary.synced_gvrs after parent CRD repair"
    );
    assert!(
        try_get(&target, gvr, Some("default"), "w1").await.is_some(),
        "repaired CRD's child widget must be mirrored"
    );
    assert_verify_equal(&src, &tgt, "P2-2 repaired parent CRD").await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// ===========================================================================
// Astra R20 -> R21 regression suite (P0-1 .. P1-10)
// ===========================================================================

/// R21 P0-1: Under `TargetIsolation::Unverified`, a terminating source CRD
/// whose child collection is EMPTY must STILL hold before issuing parent CRD
/// `DELETE` (`mark_terminating_res`), because server-side CRD finalization
/// could delete a child created concurrently after the final empty list.
#[tokio::test]
async fn r21_p0_01_terminating_crd_empty_children_holds_under_unverified_isolation() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r21p01.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r21p01.example.io";
    let mut src_crd_body = build_crd_json(&def);
    set_nested(
        &mut src_crd_body,
        "metadata",
        "finalizers",
        json!(["example.io/keep-terminating"]),
    );
    let src_crd = source.create_json(crd_gvr_t(), None, &src_crd_body).await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    // Mark source CRD terminating while child collection is EMPTY.
    source.delete(crd_gvr_t(), None, crd_name).await;
    let src_term = target_or_source_get(&source, crd_gvr_t(), None, crd_name).await;
    assert!(is_terminating(&src_term), "source CRD must be terminating");

    // Pre-seed target with the active matching CRD (still empty child collection).
    let tgt_crd = with_source_uid(src_crd_body.clone(), &uid_of(&src_crd));
    let _ = target.create_json(crd_gvr_t(), None, &tgt_crd).await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    let mut cfg = fast_cfg();
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::Unverified;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect_err("terminating CRD with empty children must hold under Unverified isolation");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    let crd_now = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD must still exist");
    assert!(
        !is_terminating(&crd_now),
        "target CRD must NOT be marked terminating under Unverified isolation: {crd_now}"
    );
    let crd_deletes: Vec<String> = tgt_proxy
        .non_get_requests()
        .into_iter()
        .filter(|r| r.starts_with("DELETE ") && r.contains(crd_name))
        .collect();
    assert!(
        crd_deletes.is_empty(),
        "no DELETE may hit target CRD under Unverified isolation: {crd_deletes:?}"
    );

    // Under ExclusivePassive, marking the terminating CRD succeeds cleanly.
    let mut exclusive_cfg = fast_cfg();
    exclusive_cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), exclusive_cfg)
        .sync_once()
        .await
        .expect("ExclusivePassive must allow terminating CRD replay");
    let crd_after = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD");
    assert!(
        is_terminating(&crd_after),
        "target CRD must be terminating under ExclusivePassive: {crd_after}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

async fn target_or_source_get(
    cluster: &TestCluster,
    gvr: GroupVersionResource,
    ns: Option<&str>,
    name: &str,
) -> Value {
    cluster
        .get_json(gvr, ns, name)
        .await
        .expect("object must exist")
}

/// R21 P0-2: If an aggregated API is replaced on target by a CRD serving the
/// same GVR while periodic reconciliation is disabled and no source CRD event
/// arrives, an active watcher must NOT keep writing children using its stale
/// non-CRD classification under `TargetIsolation::Unverified`.
#[tokio::test]
async fn r21_p0_02_active_watcher_reclassifies_when_target_aggregated_api_becomes_crd() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r21p02.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r21p02.example.io";
    let gvr = GroupVersionResource::new("r21p02.example.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Hide the CRD from `apiextensions.k8s.io/v1` on BOTH sides so both
    // clusters initially present `r21p02.example.io/v1/widgets` as a non-CRD
    // aggregated API collection.
    proxy.hide_crd(crd_name);
    tgt_proxy.hide_crd(crd_name);

    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r21p02.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    // R22 P0-2 holds replaceable aggregated routes fail-closed from the start
    // under `Unverified`; under `ExclusivePassive`, an active watcher for an
    // aggregated API still mirrors initially and MUST reclassify fail-closed
    // once target replaces it with a CRD.
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start with aggregated API");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Replace the aggregated API on target with a CRD (unhide target CRD)
    // while periodic reconciliation is disabled and NO source CRD event occurs.
    tgt_proxy.unhide_crd(crd_name);

    // Emit a live source watch event for `w2`.
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r21p02.example.io", "Widget", "w2", &json!({})),
    )
    .await;

    wait_until(Duration::from_secs(10), || async {
        handle.metrics().held_objects.get() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !handle.is_ready(),
        "mirror must NOT report ready once active watcher hits newly CRD-backed target collection"
    );
    assert!(
        try_get(&target, gvr, Some("default"), "w2").await.is_none(),
        "active watcher must NOT write w2 into newly CRD-backed target collection under Unverified isolation"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R21 P0-3: When `--once` orphan pruning discovers a live source child and
/// falls through to `converge_key`, `converge_key` must carry the parent
/// `TeardownPin` and validate it AFTER reading the fresh source child so a
/// child of replacement source CRD B can NEVER be written under target CRD A.
#[tokio::test]
async fn r21_p0_03_once_prune_retry_validates_parent_pin_after_fresh_source_read() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r21p03.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r21p03.example.io";
    let gvr = GroupVersionResource::new("r21p03.example.io", "v1", "widgets");
    let src_crd_a = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;

    // Seed target with matching CRD A and an orphan target widget `w1`.
    let tgt_crd_a = with_source_uid(build_crd_json(&def), &uid_of(&src_crd_a));
    let _ = target.create_json(crd_gvr_t(), None, &tgt_crd_a).await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let mut old_w1 = cr_body("r21p03.example.io", "Widget", "w1", &json!({}));
    set_nested(&mut old_w1, "spec", "target", json!("from-crd-A"));
    let _ = create_eventually(&target, gvr.clone(), Some("default"), &old_w1).await;

    // Right before `prune_candidate`'s source GET for `w1`, replace source CRD
    // A with source CRD B (new UID) and create child `w1` belonging to CRD B!
    let src_admin = source.admin.clone();
    let src_url = source.url.clone();
    let gvr_hook = gvr.clone();
    proxy.before_next(
        Method::GET,
        "/apis/r21p03.example.io/v1/namespaces/default/widgets/w1",
        Box::new(move || {
            Box::pin(async move {
                let ctx = RequestContext::default();
                let crd_ref = obj_ref(crd_gvr_t(), None, crd_name);
                let _ = src_admin
                    .delete(&ctx, &crd_ref, &DeleteOptions::default())
                    .await
                    .expect("delete source CRD A");
                // Wait until CRD A is completely gone on source.
                wait_until(Duration::from_secs(10), || {
                    let admin = src_admin.clone();
                    let r = crd_ref.clone();
                    async move {
                        admin
                            .get(&RequestContext::default(), &r, &GetOptions::default())
                            .await
                            .is_err()
                    }
                })
                .await;
                // Create replacement source CRD B with a fresh UID.
                let def_b = simple_crd("r21p03.example.io", "widgets", "widget", "Widget");
                let crd_b_body = build_crd_json(&def_b);
                let col = CollectionRef::cluster(crd_gvr_t());
                let _ = src_admin
                    .create(
                        &ctx,
                        &col,
                        EncodedBody::new(
                            ContentFormat::Json,
                            serde_json::to_vec(&crd_b_body).unwrap(),
                        ),
                        &CreateOptions::default(),
                    )
                    .await
                    .expect("create replacement source CRD B");
                let src_ro = ro_source(&src_url);
                wait_until(Duration::from_secs(10), || {
                    let s = src_ro.clone();
                    let r = crd_ref.clone();
                    async move {
                        s.get_json_optional(&r)
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|c| rk_shadow_mirror::crd_is_established(&c))
                    }
                })
                .await;
                // Create `w1` under replacement source CRD B.
                let mut new_w1 = cr_body("r21p03.example.io", "Widget", "w1", &json!({}));
                set_nested(&mut new_w1, "spec", "target", json!("from-crd-B"));
                let w_col = CollectionRef::namespaced(gvr_hook, "default");
                wait_until(Duration::from_secs(10), || {
                    let admin = src_admin.clone();
                    let col = w_col.clone();
                    let body = new_w1.clone();
                    async move {
                        admin
                            .create(
                                &RequestContext::default(),
                                &col,
                                EncodedBody::new(
                                    ContentFormat::Json,
                                    serde_json::to_vec(&body).unwrap(),
                                ),
                                &CreateOptions::default(),
                            )
                            .await
                            .is_ok()
                    }
                })
                .await;
            })
        }),
    );

    let mut cfg = fast_cfg();
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let res = MirrorEngine::new(src, tgt, cfg).sync_once().await;
    assert_eq!(proxy.hooks_fired(), 1);
    assert!(
        res.is_err(),
        "sync_once must detect parent CRD replacement during prune->converge_key retry and not settle clean"
    );
    let tgt_w1 = try_get(&target, gvr, Some("default"), "w1").await;
    assert_eq!(
        tgt_w1.as_ref().and_then(|v| v.pointer("/spec/target")),
        Some(&json!("from-crd-A")),
        "child of replacement source CRD B must NEVER be written under target CRD A: {tgt_w1:?}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;

    // Part 3b: Source CRD A is STILL live when `converge_key` begins (so its
    // pre-converge pin check passes!), and source CRD A is replaced by CRD B
    // right BEFORE `converge_key`'s fresh source child GET — proving the pin
    // MUST also be validated AFTER reading the fresh source child before write!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let def = simple_crd("r21p03b.example.io", "widgets", "widget", "Widget");
        let crd_name = "widgets.r21p03b.example.io";
        let gvr = GroupVersionResource::new("r21p03b.example.io", "v1", "widgets");
        let src_crd_a = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(&source, crd_name).await;

        let tgt_crd_a = with_source_uid(build_crd_json(&def), &uid_of(&src_crd_a));
        let _ = target.create_json(crd_gvr_t(), None, &tgt_crd_a).await;
        let _ = wait_crd_established_on(&target, crd_name).await;
        let mut old_w1 = cr_body("r21p03b.example.io", "Widget", "w1", &json!({}));
        set_nested(&mut old_w1, "spec", "target", json!("from-crd-A"));
        let _ = create_eventually(&target, gvr.clone(), Some("default"), &old_w1).await;

        // Hook #1 (prune_candidate source GET): create `w1` under source CRD A
        // so `prune_candidate` sees `SourcePresent` and enters `converge_key`
        // while source CRD A is STILL current!
        let src_admin_1 = source.admin.clone();
        let gvr_1 = gvr.clone();
        proxy.before_next(
            Method::GET,
            "/apis/r21p03b.example.io/v1/namespaces/default/widgets/w1",
            Box::new(move || {
                Box::pin(async move {
                    let mut live_a = cr_body("r21p03b.example.io", "Widget", "w1", &json!({}));
                    set_nested(&mut live_a, "spec", "target", json!("live-under-A"));
                    let col = CollectionRef::namespaced(gvr_1, "default");
                    let _ = src_admin_1
                        .create(
                            &RequestContext::default(),
                            &col,
                            EncodedBody::new(
                                ContentFormat::Json,
                                serde_json::to_vec(&live_a).unwrap(),
                            ),
                            &CreateOptions::default(),
                        )
                        .await
                        .expect("create w1 under source CRD A");
                })
            }),
        );

        // Hook #2 (converge_key's fresh source GET — AFTER pre-converge pin
        // check already passed!): replace source CRD A with CRD B and create
        // `w1` belonging to CRD B!
        let src_admin_2 = source.admin.clone();
        let src_url_2 = source.url.clone();
        let gvr_2 = gvr.clone();
        proxy.before_next(
            Method::GET,
            "/apis/r21p03b.example.io/v1/namespaces/default/widgets/w1",
            Box::new(move || {
                Box::pin(async move {
                    let ctx = RequestContext::default();
                    let w_ref = obj_ref(gvr_2.clone(), Some("default"), "w1");
                    let _ = src_admin_2
                        .delete(&ctx, &w_ref, &DeleteOptions::default())
                        .await
                        .expect("delete w1 under A");
                    let crd_ref = obj_ref(crd_gvr_t(), None, crd_name);
                    let _ = src_admin_2
                        .delete(&ctx, &crd_ref, &DeleteOptions::default())
                        .await
                        .expect("delete source CRD A");
                    wait_until(Duration::from_secs(10), || {
                        let admin = src_admin_2.clone();
                        let r = crd_ref.clone();
                        async move {
                            admin
                                .get(&RequestContext::default(), &r, &GetOptions::default())
                                .await
                                .is_err()
                        }
                    })
                    .await;
                    let def_b = simple_crd("r21p03b.example.io", "widgets", "widget", "Widget");
                    let crd_b_body = build_crd_json(&def_b);
                    let col = CollectionRef::cluster(crd_gvr_t());
                    let _ = src_admin_2
                        .create(
                            &ctx,
                            &col,
                            EncodedBody::new(
                                ContentFormat::Json,
                                serde_json::to_vec(&crd_b_body).unwrap(),
                            ),
                            &CreateOptions::default(),
                        )
                        .await
                        .expect("create replacement source CRD B");
                    let src_ro = ro_source(&src_url_2);
                    wait_until(Duration::from_secs(10), || {
                        let s = src_ro.clone();
                        let r = crd_ref.clone();
                        async move {
                            s.get_json_optional(&r)
                                .await
                                .ok()
                                .flatten()
                                .is_some_and(|c| rk_shadow_mirror::crd_is_established(&c))
                        }
                    })
                    .await;
                    let mut new_w1 = cr_body("r21p03b.example.io", "Widget", "w1", &json!({}));
                    set_nested(&mut new_w1, "spec", "target", json!("from-crd-B"));
                    let w_col = CollectionRef::namespaced(gvr_2, "default");
                    wait_until(Duration::from_secs(10), || {
                        let admin = src_admin_2.clone();
                        let col = w_col.clone();
                        let body = new_w1.clone();
                        async move {
                            admin
                                .create(
                                    &RequestContext::default(),
                                    &col,
                                    EncodedBody::new(
                                        ContentFormat::Json,
                                        serde_json::to_vec(&body).unwrap(),
                                    ),
                                    &CreateOptions::default(),
                                )
                                .await
                                .is_ok()
                        }
                    })
                    .await;
                })
            }),
        );

        let mut cfg = fast_cfg();
        cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let res = MirrorEngine::new(src, tgt, cfg).sync_once().await;
        assert_eq!(proxy.hooks_fired(), 2);
        assert!(
            res.is_err(),
            "sync_once must detect parent CRD replacement after converge_key fresh source read"
        );
        let tgt_w1 = try_get(&target, gvr, Some("default"), "w1").await;
        assert_eq!(
            tgt_w1.as_ref().and_then(|v| v.pointer("/spec/target")),
            Some(&json!("from-crd-A")),
            "child of replacement source CRD B must NEVER be written under target CRD A after converge_key read: {tgt_w1:?}"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R21 P0-4: If `r21p04.example.io/stable` initially resolves to unique plural
/// `stable` and a late CRD introduces `stable` as a served version, refresh
/// must re-evaluate from raw rules, detect ambiguity, and hold sibling writes.
#[tokio::test]
async fn r21_p0_04_resolved_two_part_rule_becomes_ambiguous_on_late_crd() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Initial topology: plural `stable` (version `v1`) and sibling `widgets` (version `v1`).
    let stable_def = simple_crd("r21p04.example.io", "stable", "stableitem", "StableItem");
    let widget_def = simple_crd("r21p04.example.io", "widgets", "widget", "Widget");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&stable_def))
        .await;
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&widget_def))
        .await;
    let _ = wait_crd_established_on(&source, "stable.r21p04.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r21p04.example.io").await;

    let widget_gvr = GroupVersionResource::new("r21p04.example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r21p04.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("r21p04.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("initial start resolves r21p04.example.io/stable to plural");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, widget_gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Late CRD introduces `stable` as a served version of `r21p04.example.io`!
    let gadget_def = CrdSpecDef {
        group: "r21p04.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadget_def))
        .await;
    let _ = wait_crd_established_on(&source, "gadgets.r21p04.example.io").await;

    // Wait until the ambiguity is detected and held (mirror becomes unready).
    wait_until(Duration::from_secs(10), || async {
        !handle.is_ready() && handle.metrics().held_objects.get() >= 1
    })
    .await;

    // Now write a sibling Widget `w2` on source: MUST NOT mirror while
    // `r21p04.example.io/stable` is ambiguous!
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r21p04.example.io", "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        try_get(&target, widget_gvr, Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must NOT be mirrored once r21p04.example.io/stable becomes ambiguous"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R21 P0-5: Protected-collection `404` on the preferred version must fall
/// back across alternate served versions (and Event aliases), and a
/// continuation-page `404` must NEVER be treated as empty (holding the owner
/// fail-closed).
#[tokio::test]
async fn r21_p0_05_protected_collection_404_fallback_and_continuation_404() {
    // Part 5a: Initial 404 on preferred version `v1` falls back to served
    // alternate version `v1beta1` and finds the excluded dependent!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let def = CrdSpecDef {
            group: "r21p05.example.io",
            plural: "guards",
            singular: "guard",
            kind: "Guard",
            scope: "Namespaced",
            versions: &[("v1", true), ("v1beta1", false)],
            has_status: false,
        };
        let crd_name = "guards.r21p05.example.io";
        let guard_v1 = GroupVersionResource::new("r21p05.example.io", "v1", "guards");
        let _ = target
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
        let _ = wait_crd_established_on(&target, crd_name).await;

        let owner = create_cm(&target, "default", "owner-cm-alt", json!({})).await;
        let owner_uid = uid_of(&owner);
        let mut dep = cr_body(
            "r21p05.example.io",
            "Guard",
            "dep-guard",
            &json!({
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "owner-cm-alt",
                    "uid": owner_uid
                }]
            }),
        );
        set_field(&mut dep, "apiVersion", json!("r21p05.example.io/v1"));
        let _ = create_eventually(&target, guard_v1, Some("default"), &dep).await;

        // Preferred version `v1` returns 404; `v1beta1` remains served!
        tgt_proxy.add_fault(
            "/apis/r21p05.example.io/v1/namespaces/default/guards",
            false,
            usize::MAX,
            404,
        );

        let mut cfg = fast_cfg();
        cfg.filter.exclude("r21p05.example.io/v1/guards");
        cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("initial 404 on v1 must fall back to v1beta1 and hold owner-cm-alt");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "owner-cm-alt")
                .await
                .is_some(),
            "owner-cm-alt must NOT be deleted when alternate served version holds its excluded dependent"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 5b: Continuation-page 404 on excluded `v1/secrets` must NEVER be
    // treated as empty — owner must be held fail-closed!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let secrets = GroupVersionResource::core_v1("secrets");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let owner = create_cm(&target, "default", "owner-cm-cont", json!({})).await;
        let owner_uid = uid_of(&owner);
        // Seed two Secrets so page 1 (`limit=1`) succeeds with a `continue`
        // token and page 2 (`?continue=...`) hits the injected 404!
        let s1 = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": "a-unowned", "namespace": "default"},
            "type": "Opaque"
        });
        let s2 = json!({
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {
                "name": "z-owned",
                "namespace": "default",
                "ownerReferences": [{
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "owner-cm-cont",
                    "uid": owner_uid
                }]
            },
            "type": "Opaque"
        });
        let _ = target
            .create_json(secrets.clone(), Some("default"), &s1)
            .await;
        let _ = target.create_json(secrets, Some("default"), &s2).await;

        tgt_proxy.add_continue_fault("/api/v1/namespaces/default/secrets", usize::MAX, 404);

        let mut cfg = fast_cfg();
        cfg.list_page_limit = 1;
        cfg.filter.exclude("v1/secrets");
        cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("continuation-page 404 must NEVER authorize deleting owner-cm-cont");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "owner-cm-cont")
                .await
                .is_some(),
            "owner-cm-cont must NOT be deleted after continuation-page 404"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 5c: When ALL served versions of an excluded collection return
    // initial 404 (zero complete scans), the owner must be held fail-closed!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = create_cm(&target, "default", "owner-cm-all404", json!({})).await;

        tgt_proxy.add_fault("/api/v1/namespaces/default/secrets", false, usize::MAX, 404);

        let mut cfg = fast_cfg();
        cfg.filter.exclude("v1/secrets");
        cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, cfg)
            .sync_once()
            .await
            .expect_err("all-versions initial 404 must hold owner fail-closed");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::Incomplete,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "owner-cm-all404")
                .await
                .is_some(),
            "owner-cm-all404 must NOT be deleted when no version yields a complete scan"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R21 P1-6: With `--exclude-gvr apps/v1/deployments --include-gvr apps`,
/// Deployments are effectively included by last-rule-wins, so an orphan
/// Namespace must prune cleanly on an exclusive passive target instead of
/// being held by the superseded exclusion.
#[tokio::test]
async fn r21_p1_06_superseded_exclusion_prunes_orphan_namespace_cleanly() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = create_ns(&target, "orphan-ns").await;

    let mut cfg = fast_cfg();
    cfg.filter.exclude("apps/v1/deployments");
    cfg.filter.include("apps");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src, tgt, cfg)
        .sync_once()
        .await
        .expect("superseded exclusion must not hold orphan Namespace pruning");
    assert!(
        try_get(
            &target,
            GroupVersionResource::core_v1("namespaces"),
            None,
            "orphan-ns"
        )
        .await
        .is_none(),
        "orphan-ns must be pruned when apps/v1/deployments exclusion is superseded by --include-gvr apps"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R21 P1-7: Bootstrap Service preflight must verify ANY candidate
/// `default/kubernetes` IP (including from `ServiceCIDR/kubernetes`) against
/// the actual allocator boundary (`ip` accepted AND `ip - 1` rejected with an
/// allocator-specific `422`, NOT a generic unrelated `422 Invalid`).
#[tokio::test]
async fn r21_p1_07_bootstrap_service_narrower_cidr_and_generic_422_rejected() {
    // Part 7a: Stored `ServiceCIDR/kubernetes` narrower than `--service-cidr`
    // (`10.96.1.0/24` inside `10.96.0.0/12`): `10.96.1.1` is allocatable, AND
    // `10.96.1.0` (`ip - 1`) is ALSO allocatable, so preflight must NOT certify
    // `10.96.1.1` as the server's `--service-cidr` primary IP!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await; // default --service-cidr 10.96.0.0/12
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let services = GroupVersionResource::core_v1("services");
        let service_cidrs = GroupVersionResource::new("networking.k8s.io", "v1", "servicecidrs");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;

        let narrower_cidr = json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "ServiceCIDR",
            "metadata": {"name": "kubernetes"},
            "spec": {"cidrs": ["10.96.1.0/24"]}
        });
        let _ = target
            .create_json(service_cidrs, None, &narrower_cidr)
            .await;
        let _ = source
            .create_json(
                services.clone(),
                Some("default"),
                &service_body("kubernetes", "10.96.1.1", 443),
            )
            .await;

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, fast_cfg())
            .sync_once()
            .await
            .expect_err(
                "narrower ServiceCIDR/kubernetes must NOT certify non-boundary IP 10.96.1.1",
            );
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{err}"
        );
        assert!(
            try_get(&target, services, Some("default"), "kubernetes")
                .await
                .is_none(),
            "default/kubernetes with wrong primary IP must never be created"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }

    // Part 7b: Generic unrelated `422 Invalid` on `ip - 1` (`10.96.0.4`) must
    // NOT be treated as allocator boundary evidence for `10.96.0.5`!
    {
        let source = TestCluster::start().await;
        let target = TestCluster::start().await;
        let proxy = SourceTripwireProxy::start(&source.url).await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let services = GroupVersionResource::core_v1("services");
        let _ = create_ns(&source, "default").await;
        let _ = create_ns(&target, "default").await;
        let _ = source
            .create_json(
                services.clone(),
                Some("default"),
                &service_body("kubernetes", "10.96.0.5", 443),
            )
            .await;

        // Inject a generic unrelated 422 Invalid (no `spec.clusterIP` range
        // cause) on dry-run probes carrying `10.96.0.4` (`ip - 1`).
        tgt_proxy.add_body_write_fault(
            Method::POST,
            "/api/v1/namespaces/default/services",
            "10.96.0.4",
            usize::MAX,
            status_json(422, "Invalid", "admission policy denied probe service"),
        );

        let src = ro_source(&proxy.url);
        let tgt = target_client(&tgt_proxy.url);
        let err = MirrorEngine::new(src, tgt, fast_cfg())
            .sync_once()
            .await
            .expect_err("generic unrelated 422 on ip - 1 must NOT certify 10.96.0.5");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
            "{err}"
        );
        assert!(
            try_get(&target, services, Some("default"), "kubernetes")
                .await
                .is_none(),
            "default/kubernetes must never be created on generic 422 boundary evidence"
        );
        proxy.shutdown().await;
        tgt_proxy.shutdown().await;
    }
}

/// R21 P1-8: When a finalizing `PUT` on a terminating target object returns
/// `200 OK` with the updated body while storage deletes the entry
/// (`ShouldDeleteDuringUpdate`), `update_existing_loop` must re-observe with
/// `GET` and return `TargetChanged` instead of reporting convergence and
/// recording the vanished UID.
#[tokio::test]
async fn r21_p1_08_finalizing_put_returning_200_on_vanished_target_never_converges() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&target, "default").await;

    // Create a terminating ConfigMap with one finalizer on target.
    let seeded = create_cm(
        &target,
        "default",
        "vanish-on-put",
        json!({
            "finalizers": ["example.io/hold"],
            "annotations": {"shadow-mirror.rustkube.io/source-uid": "src-uid-vanish"}
        }),
    )
    .await;
    target
        .delete(cms.clone(), Some("default"), "vanish-on-put")
        .await;
    let existing = target
        .get_json(cms.clone(), Some("default"), "vanish-on-put")
        .await
        .expect("terminating cm must exist before PUT");
    assert!(is_terminating(&existing));

    // Desired object removes the finalizer (simulating a terminating source
    // snapshot with empty finalizers). Real `rk-apiserver` executes
    // `ShouldDeleteDuringUpdate`, deletes storage, and returns `200 OK`!
    let mut desired = seeded;
    set_nested(&mut desired, "metadata", "finalizers", json!([]));
    set_nested(
        &mut desired,
        "metadata",
        "deletionTimestamp",
        json!("2026-01-01T00:00:00Z"),
    );

    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    let err = tgt
        .apply_object_pinned(
            &cm_resource(),
            &desired,
            rk_shadow_mirror::target::ApplyPin::Observed(&existing),
            &metrics,
        )
        .await
        .expect_err("finalizing PUT that deleted target storage must return TargetChanged, not Ok");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::TargetChanged,
        "{err}"
    );
    assert!(
        try_get(&target, cms, Some("default"), "vanish-on-put")
            .await
            .is_none(),
        "confirm storage actually deleted vanish-on-put on the 200 finalizing PUT"
    );
    tgt_proxy.shutdown().await;
}

/// R21 P1-9: Status-only drift during `mark_terminating_res` (`409` refresh OR
/// post-`DELETE` verification) on a resource with `/status` must NOT settle
/// with divergent status — it must restart reconciliation until status matches.
#[tokio::test]
async fn r21_p1_09_termination_status_only_drift_reconciled_before_settling() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let deps = GroupVersionResource::new("apps", "v1", "deployments");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let dep_body = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "term-status-dep",
            "namespace": "default",
            "finalizers": ["example.io/hold"]
        },
        "spec": {
            "replicas": 3,
            "selector": {"matchLabels": {"app": "demo"}},
            "template": {
                "metadata": {"labels": {"app": "demo"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
            }
        }
    });
    let created = source
        .create_json(deps.clone(), Some("default"), &dep_body)
        .await;
    let mut status_body = created;
    set_field(
        &mut status_body,
        "status",
        json!({"replicas": 3, "readyReplicas": 3}),
    );
    let _ = source
        .admin
        .update_subresource(
            &RequestContext::default(),
            &obj_ref(deps.clone(), Some("default"), "term-status-dep"),
            &Subresource::Status,
            EncodedBody::new(
                ContentFormat::Json,
                serde_json::to_vec(&status_body).unwrap(),
            ),
            &UpdateOptions::default(),
        )
        .await
        .expect("set source deployment status");
    source
        .delete(deps.clone(), Some("default"), "term-status-dep")
        .await;

    // Inject status-only drift right BEFORE the first mark-terminating DELETE
    // (causing a 409 whose refresh sees status.readyReplicas = 99 instead of 3).
    let admin = target.admin.clone();
    let deps_h = deps.clone();
    tgt_proxy.before_next(
        Method::DELETE,
        "/apis/apps/v1/namespaces/default/deployments/term-status-dep",
        Box::new(move || {
            Box::pin(async move {
                let raw = admin
                    .get(
                        &RequestContext::default(),
                        &obj_ref(deps_h.clone(), Some("default"), "term-status-dep"),
                        &GetOptions::default(),
                    )
                    .await
                    .expect("get target deployment");
                let mut v: Value = serde_json::from_slice(raw.body.as_slice()).unwrap();
                set_field(
                    &mut v,
                    "status",
                    json!({"replicas": 99, "readyReplicas": 99}),
                );
                let _ = admin
                    .update_subresource(
                        &RequestContext::default(),
                        &obj_ref(deps_h, Some("default"), "term-status-dep"),
                        &Subresource::Status,
                        EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&v).unwrap()),
                        &UpdateOptions::default(),
                    )
                    .await
                    .expect("inject status drift on target");
            })
        }),
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("sync_once must reconcile status drift during termination");
    assert_eq!(tgt_proxy.hooks_fired(), 1);
    let tgt_dep = target
        .get_json(deps, Some("default"), "term-status-dep")
        .await
        .expect("target deployment");
    assert!(is_terminating(&tgt_dep), "must be terminating: {tgt_dep}");
    assert_eq!(
        tgt_dep.pointer("/status/readyReplicas"),
        Some(&json!(3)),
        "status-only drift during termination must be reconciled back to 3: {tgt_dep}"
    );
    assert_verify_equal(&src, &tgt, "R21 P1-9 termination status drift").await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R21 P1-10: When target admission silently drops a requested ephemeral
/// container during staged Pod creation (`PUT /ephemeralcontainers` returns
/// `200 OK` without the container), `create_staged` must NOT declare the Pod
/// synced — it must hold it pending so `--once` returns `Incomplete`.
#[tokio::test]
async fn r21_p1_10_staged_pod_creation_holds_when_admission_drops_ephemeral_container() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers_dropping(&target);
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_container("eph-drop", "src-eph-drop", "Always", None, "dbg")
        .await;

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, fast_cfg())
        .sync_once()
        .await
        .expect_err("staged Pod creation must NOT settle when admission drops ephemeral container");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(
        err.to_string().contains("dbg"),
        "Incomplete error must name dropped ephemeral container `dbg`: {err}"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// ===========================================================================
// R22 Astra Review Regression Tests (6 P0 + 7 P1)
// ===========================================================================

/// R22 P0-1: Public `TargetClient::mark_terminating` on a CRD under default
/// (`Unverified`) isolation — even with the default filter and ZERO explicit
/// exclusions — MUST enforce the CRD `ExclusivePassive` check at the shared
/// target deletion boundary before sending `DELETE`.
#[tokio::test]
async fn r22_p0_01_public_mark_terminating_crd_blocked_under_unverified_isolation() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let def = simple_crd("r22p01.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r22p01.example.io";
    let mut crd_body = build_crd_json(&def);
    set_nested(
        &mut crd_body,
        "metadata",
        "finalizers",
        json!(["keep.r22.io/hold"]),
    );
    let created = target.create_json(crd_gvr_t(), None, &crd_body).await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let observed = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .unwrap_or(created);

    // Default `TargetClient` (Unverified isolation) + default filter (zero
    // explicit exclusions): calling `mark_terminating` directly on a CRD MUST
    // fail closed BEFORE sending DELETE!
    let unisolated = target_client(&tgt_proxy.url).with_write_filter(DiscoveryFilter::default());
    let crd_ref = obj_ref(crd_gvr_t(), None, crd_name);
    let err = unisolated
        .mark_terminating(&crd_ref, &observed)
        .await
        .expect_err("public mark_terminating on CRD under Unverified isolation must fail closed");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Blocked,
        "expected Blocked error for unisolated CRD mark_terminating: {err}"
    );
    assert!(
        tgt_proxy.non_get_requests().is_empty(),
        "must send zero write/DELETE requests when CRD isolation blocks: {:?}",
        tgt_proxy.non_get_requests()
    );
    let still_active = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD must still exist");
    assert!(
        !is_terminating(&still_active),
        "target CRD must remain non-terminating under Unverified isolation: {still_active}"
    );

    // Also verify bare `TargetClient` (no filter installed, still Unverified)
    // enforces the CRD isolation check too!
    let bare_unisolated = target_client(&tgt_proxy.url);
    let err_bare = bare_unisolated
        .mark_terminating(&crd_ref, &observed)
        .await
        .expect_err("bare TargetClient mark_terminating on CRD under Unverified must fail closed");
    assert_eq!(
        err_bare.kind(),
        rk_shadow_mirror::MirrorErrorKind::Blocked,
        "{err_bare}"
    );
    assert!(tgt_proxy.non_get_requests().is_empty());

    // With `ExclusivePassive` enabled, `mark_terminating` succeeds cleanly.
    let isolated = target_client(&tgt_proxy.url)
        .with_write_filter(DiscoveryFilter::default())
        .with_exclusive_passive_target(true);
    isolated
        .mark_terminating(&crd_ref, &observed)
        .await
        .expect("ExclusivePassive mark_terminating on CRD should succeed");
    let now_term = target
        .get_json(crd_gvr_t(), None, crd_name)
        .await
        .expect("target CRD still held by finalizer");
    assert!(is_terminating(&now_term), "CRD should now be terminating");
    tgt_proxy.shutdown().await;
}

/// R22 P0-2: Under `TargetIsolation::Unverified`, replaceable non-built-in
/// routes (such as aggregated APIs) MUST hold fail-closed rather than relying
/// on a client-side `404` CRD probe, while built-in core / `k8s.io` resources
/// continue mirroring cleanly under `Unverified` and `ExclusivePassive` allows
/// aggregated routes.
#[tokio::test]
async fn r22_p0_02_replaceable_non_builtin_route_holds_under_unverified_isolation() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r22p02.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r22p02.example.io";
    let gvr = GroupVersionResource::new("r22p02.example.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Hide the CRD on both sides so `r22p02.example.io/v1/widgets` looks like
    // a non-CRD aggregated API (CRD GET probe returns 404).
    proxy.hide_crd(crd_name);
    tgt_proxy.hide_crd(crd_name);

    // Seed: (1) replaceable aggregated object, (2) built-in core ConfigMap,
    // (3) built-in named-group Lease (`coordination.k8s.io/v1/leases`).
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r22p02.example.io", "Widget", "w1", &json!({})),
    )
    .await;
    let _ = create_cm(&source, "default", "builtin-cm", json!({})).await;
    let leases = GroupVersionResource::new("coordination.k8s.io", "v1", "leases");
    let _ = source
        .create_json(
            leases.clone(),
            Some("default"),
            &json!({
                "apiVersion": "coordination.k8s.io/v1",
                "kind": "Lease",
                "metadata": {"name": "builtin-lease", "namespace": "default"},
                "spec": {"holderIdentity": "node-a"}
            }),
        )
        .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::Unverified;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), cfg)
        .sync_once()
        .await
        .expect_err("replaceable aggregated route must hold fail-closed under Unverified");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );
    assert!(
        try_get(&target, gvr.clone(), Some("default"), "w1")
            .await
            .is_none(),
        "replaceable aggregated object w1 must NEVER be written under Unverified isolation"
    );
    assert!(
        try_get(
            &target,
            GroupVersionResource::core_v1("configmaps"),
            Some("default"),
            "builtin-cm"
        )
        .await
        .is_some(),
        "built-in core ConfigMap must mirror cleanly under Unverified isolation"
    );
    assert!(
        try_get(&target, leases.clone(), Some("default"), "builtin-lease")
            .await
            .is_some(),
        "built-in k8s.io Lease must mirror cleanly under Unverified isolation"
    );

    // Under `ExclusivePassive`, the aggregated route mirrors cleanly.
    let mut excl = fast_cfg();
    excl.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let _ = MirrorEngine::new(src, tgt, excl)
        .sync_once()
        .await
        .expect("ExclusivePassive must allow aggregated API route cleanly");
    assert!(
        try_get(&target, gvr, Some("default"), "w1").await.is_some(),
        "w1 should mirror under ExclusivePassive"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P0-3: When a late CRD arrives for a group with a two-part filter rule
/// (`--exclude-gvr g/stable`), `upsert_crd` MUST invalidate the group
/// (updating `TargetGate` fail-closed and stopping active sibling watchers)
/// BEFORE awaiting `mirror_crd`, and MUST still refresh the filter even if
/// target admission holds/rejects the late CRD!
#[tokio::test]
async fn r22_p0_03_held_late_crd_invalidates_group_and_blocks_sibling_writes() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let stable_def = simple_crd("r22p03.example.io", "stable", "stableitem", "StableItem");
    let widget_def = simple_crd("r22p03.example.io", "widgets", "widget", "Widget");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&stable_def))
        .await;
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&widget_def))
        .await;
    let _ = wait_crd_established_on(&source, "stable.r22p03.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r22p03.example.io").await;
    let widget_gvr = GroupVersionResource::new("r22p03.example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r22p03.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.filter.exclude("r22p03.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start with sibling widgets");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, widget_gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Target admission rejects/holds the incoming late CRD `gadgets` with `403
    // Forbidden` (which `rejected_write` holds as `Blocked`), while `gadgets`
    // serves version `stable` — making `--exclude-gvr r22p03.example.io/stable`
    // ambiguous across plural `stable` and version `stable`!
    tgt_proxy.add_write_fault(
        Method::POST,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        usize::MAX,
        status_json(403, "Forbidden", "admission policy held late CRD"),
        None,
    );

    let gadget_def = CrdSpecDef {
        group: "r22p03.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadget_def))
        .await;
    let _ = wait_crd_established_on(&source, "gadgets.r22p03.example.io").await;

    // Wait until the late CRD is held by admission.
    wait_until(Duration::from_secs(10), || async {
        !handle.is_ready() && handle.metrics().held_objects.get() >= 1
    })
    .await;

    // Attempt a sibling write `w2` on `r22p03.example.io/v1/widgets`: MUST NOT
    // mirror while the late CRD makes `r22p03.example.io/stable` exclude the group!
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r22p03.example.io", "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        try_get(&target, widget_gvr, Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must NOT mirror after held late CRD introduces excluded version `stable`"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P0-4: If `--exclude-gvr g/stable` resolves to whole group `g` and a
/// later filter refresh fails (reverting active rules to unresolved raw rules),
/// cascade owner protection MUST STILL protect `g/v1/widgets` so deleting a
/// core `ConfigMap` owning a `Widget` is HELD fail-closed!
#[tokio::test]
async fn r22_p0_04_filter_refresh_failure_preserves_cascade_protection_for_unresolved_group() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let stable_def = CrdSpecDef {
        group: "r22p04.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let widget_def = simple_crd("r22p04.example.io", "widgets", "widget", "Widget");
    for def in [&stable_def, &widget_def] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(def))
            .await;
        let _ = target
            .create_json(crd_gvr_t(), None, &build_crd_json(def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "gadgets.r22p04.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r22p04.example.io").await;
    let _ = wait_crd_established_on(&target, "gadgets.r22p04.example.io").await;
    let _ = wait_crd_established_on(&target, "widgets.r22p04.example.io").await;

    // Seed core ConfigMap `owner-cm` on both sides and excluded `Widget` on
    // target owned by `owner-cm`.
    let _ = create_cm(&source, "default", "owner-cm", json!({})).await;
    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.filter.exclude("r22p04.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start with resolved r22p04.example.io/stable");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, cms.clone(), Some("default"), "owner-cm")
                .await
                .is_some()
    })
    .await;

    let tgt_owner = target
        .get_json(cms.clone(), Some("default"), "owner-cm")
        .await
        .expect("mirrored owner-cm");
    let owner_uid = uid_of(&tgt_owner);
    let widget_gvr = GroupVersionResource::new("r22p04.example.io", "v1", "widgets");
    let mut dep = cr_body(
        "r22p04.example.io",
        "Widget",
        "owned-widget",
        &json!({
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": "owner-cm",
                "uid": owner_uid
            }]
        }),
    );
    set_field(&mut dep, "apiVersion", json!("r22p04.example.io/v1"));
    let _ = create_eventually(&target, widget_gvr, Some("default"), &dep).await;

    // Cause filter refresh to fail (503 on target `/apis`) when a new CRD
    // event arrives, reverting the active filter to unresolved raw rules!
    tgt_proxy.add_fault("/apis", false, usize::MAX, 503);
    let third_def = simple_crd("r22p04.example.io", "sprockets", "sprocket", "Sprocket");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&third_def))
        .await;
    let _ = wait_crd_established_on(&source, "sprockets.r22p04.example.io").await;

    wait_until(Duration::from_secs(10), || async {
        !handle.is_ready() && tgt_proxy.fault_hits() >= 1
    })
    .await;

    // Now delete core `owner-cm` on source! Even though the filter refresh
    // failed and reverted `r22p04.example.io/stable` to unresolved raw rules,
    // cascade owner-protection MUST still protect `r22p04.example.io/v1/widgets`
    // and HOLD `owner-cm`!
    source
        .delete(cms.clone(), Some("default"), "owner-cm")
        .await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        try_get(&target, cms, Some("default"), "owner-cm")
            .await
            .is_some(),
        "owner-cm owning excluded r22p04.example.io/v1/widgets must NEVER be deleted after filter refresh failure"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P0-5: When `/api` advertises `v1`, `v1/secrets` is excluded, and
/// fetching `/api/v1` returns `404` during owner-protection scanning,
/// `protected_collections` MUST fail closed (`ExclusionConflict`) and NEVER
/// silently skip `v1` and authorize owner deletion!
#[tokio::test]
async fn r22_p0_05_advertised_discovery_404_holds_owner_fail_closed() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let secrets = GroupVersionResource::core_v1("secrets");
    let _ = create_ns(&target, "default").await;

    let owner = create_cm(&target, "default", "owner-cm-disc404", json!({})).await;
    let owner_uid = uid_of(&owner);
    let _ = target
        .create_json(
            secrets,
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {
                    "name": "owned-secret",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "owner-cm-disc404",
                        "uid": owner_uid
                    }]
                },
                "type": "Opaque"
            }),
        )
        .await;

    // `/api` advertises `v1`, while `/api/v1` returns `404 NotFound`!
    tgt_proxy.add_fault("/api/v1", false, usize::MAX, 404);

    let mut filter = DiscoveryFilter::default();
    filter.exclude("v1/secrets");
    let tgt = target_client(&tgt_proxy.url)
        .with_write_filter(filter)
        .with_exclusive_passive_target(true);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();

    let err = tgt
        .delete_confirmed(
            &cm_resource(),
            Some("default"),
            "owner-cm-disc404",
            rk_shadow_mirror::DeletePin::Observed(&owner),
            &metrics,
        )
        .await
        .expect_err("advertised /api/v1 returning 404 must NEVER authorize deleting owner");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::ExclusionConflict,
        "expected ExclusionConflict when advertised /api/v1 returns 404: {err}"
    );
    assert!(
        try_get(&target, cms, Some("default"), "owner-cm-disc404")
            .await
            .is_some(),
        "owner-cm-disc404 must remain intact when /api/v1 discovery returned 404"
    );
    tgt_proxy.shutdown().await;
}

/// R22 P0-6: Any `PUT` against an ALREADY-terminating target object — even a
/// label-only `PUT` whose client payload keeps its finalizer — MUST run
/// `guard_delete` BEFORE the `PUT` (because mutating admission on target can
/// strip the last finalizer and finalize/delete the object!) AND re-observe
/// with `GET` afterwards!
#[tokio::test]
async fn r22_p0_06_terminating_owner_label_put_runs_delete_guard_and_reobserves() {
    // Part 6a: Terminating owner ConfigMap with an excluded Secret dependent;
    // label-only PUT retaining finalizer MUST hit `guard_delete` BEFORE PUT so
    // a mutating server stripping the finalizer can never delete the owner!
    {
        let target = TestCluster::start().await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let secrets = GroupVersionResource::core_v1("secrets");
        let _ = create_ns(&target, "default").await;

        let owner = create_cm(
            &target,
            "default",
            "term-owner-cm",
            json!({
                "finalizers": ["keep.r22.io/hold"],
                "labels": {"rev": "1"}
            }),
        )
        .await;
        let owner_uid = uid_of(&owner);
        target
            .delete(cms.clone(), Some("default"), "term-owner-cm")
            .await;
        let _ = target
            .create_json(
                secrets,
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": "protected-dep",
                        "namespace": "default",
                        "ownerReferences": [{
                            "apiVersion": "v1",
                            "kind": "ConfigMap",
                            "name": "term-owner-cm",
                            "uid": owner_uid
                        }]
                    },
                    "type": "Opaque"
                }),
            )
            .await;

        // Mutating target strips finalizers on ANY PUT to `term-owner-cm`!
        tgt_proxy.strip_put_finalizers_on("/api/v1/namespaces/default/configmaps/term-owner-cm");

        let mut filter = DiscoveryFilter::default();
        filter.exclude("v1/secrets");
        let tgt = target_client(&tgt_proxy.url)
            .with_write_filter(filter)
            .with_exclusive_passive_target(true);
        let metrics = rk_shadow_mirror::MirrorMetrics::new();

        // Desired payload mirrors a terminating source object, changing ONLY a
        // label while retaining the finalizer (`update_existing_loop` PUT path).
        let desired = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "term-owner-cm",
                "namespace": "default",
                "deletionTimestamp": "2026-01-01T00:00:00Z",
                "finalizers": ["keep.r22.io/hold"],
                "labels": {"rev": "2"}
            },
            "data": {"k": "v"}
        });
        let err = tgt
            .apply_object(&cm_resource(), &desired, true, &metrics)
            .await
            .expect_err("label-only PUT to terminating owner with excluded dependent must fail guard_delete");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::ExclusionConflict,
            "{err}"
        );
        assert!(
            tgt_proxy.non_get_requests().is_empty(),
            "guard_delete must block BEFORE any PUT is sent: {:?}",
            tgt_proxy.non_get_requests()
        );
        assert!(
            try_get(&target, cms, Some("default"), "term-owner-cm")
                .await
                .is_some(),
            "terminating owner must NOT be finalized/deleted by mutating admission"
        );
        tgt_proxy.shutdown().await;
    }

    // Part 6b: Without exclusions, when mutating admission strips the last
    // finalizer on a label-only PUT to a terminating object (so storage deletes
    // it while returning 200 OK), `apply_object` MUST re-observe via GET and
    // return `TargetChanged` instead of reporting convergence!
    {
        let target = TestCluster::start().await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let cms = GroupVersionResource::core_v1("configmaps");
        let _ = create_ns(&target, "default").await;

        let _ = create_cm(
            &target,
            "default",
            "term-mutated-cm",
            json!({
                "finalizers": ["keep.r22.io/hold"],
                "labels": {"rev": "1"}
            }),
        )
        .await;
        target
            .delete(cms.clone(), Some("default"), "term-mutated-cm")
            .await;

        tgt_proxy.strip_put_finalizers_on("/api/v1/namespaces/default/configmaps/term-mutated-cm");

        let tgt = target_client(&tgt_proxy.url).with_exclusive_passive_target(true);
        let metrics = rk_shadow_mirror::MirrorMetrics::new();
        let desired = json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {
                "name": "term-mutated-cm",
                "namespace": "default",
                "deletionTimestamp": "2026-01-01T00:00:00Z",
                "finalizers": ["keep.r22.io/hold"],
                "labels": {"rev": "2"}
            },
            "data": {"k": "v"}
        });
        let err = tgt
            .apply_object(&cm_resource(), &desired, true, &metrics)
            .await
            .expect_err(
                "label-only PUT that triggered server-side finalization must return TargetChanged",
            );
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::TargetChanged,
            "{err}"
        );
        assert!(
            try_get(&target, cms, Some("default"), "term-mutated-cm")
                .await
                .is_none(),
            "mutating server finalized and deleted term-mutated-cm"
        );
        tgt_proxy.shutdown().await;
    }
}

/// R22 P1-7: If target gains a CRD between Phase 3 classification and a
/// bootstrap worker's live probe (`reconcile_gvr_full` returning `Blocked`),
/// `sync_gvrs_bounded` MUST defer that newly classified CRD collection cleanly
/// without aborting unrelated sibling workers or failing bootstrap!
#[tokio::test]
async fn r22_p1_07_late_target_crd_during_bootstrap_defers_without_aborting_siblings() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r22p17.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r22p17.example.io";
    let widget_gvr = GroupVersionResource::new("r22p17.example.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Seed an unrelated ConfigMap and a widget.
    let _ = create_cm(&source, "default", "sibling-cm", json!({})).await;
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r22p17.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    // Hide the CRD on source (so it looks aggregated) and initially hide on
    // target during Phase 1 & Phase 3's target CRD LISTs, then unhide on target
    // right AFTER Phase 3's target CRD LIST completes (between Phase 3
    // classification and the worker's live CRD probe in `reconcile_gvr_full`!).
    proxy.hide_crd(crd_name);
    tgt_proxy.hide_crd(crd_name);
    tgt_proxy.after_next(
        Method::GET,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Box::new(|| Box::pin(async {})),
    );
    let tgt_state = Arc::clone(&tgt_proxy.state);
    tgt_proxy.after_next(
        Method::GET,
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions",
        Box::new(move || {
            Box::pin(async move {
                lock(&tgt_state.hidden_crd_names).retain(|n| n != crd_name);
            })
        }),
    );

    let mut cfg = fast_cfg();
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg).start().await.expect(
        "bootstrap must defer newly classified CRD collection instead of aborting siblings",
    );
    assert_eq!(tgt_proxy.hooks_fired(), 2);
    assert!(
        try_get(&target, cms, Some("default"), "sibling-cm")
            .await
            .is_some(),
        "unrelated sibling ConfigMap must finish syncing cleanly during bootstrap"
    );
    assert!(
        try_get(&target, widget_gvr, Some("default"), "w1")
            .await
            .is_none(),
        "newly classified CRD collection must be deferred without writing w1"
    );
    assert!(
        handle.metrics().pending_gvrs.get() >= 1 && !handle.is_ready(),
        "deferred CRD collection must stay pending until parent CRD converges"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P1-8: When a transient target CRD temporarily shadows an aggregated API
/// and is then removed (restoring the aggregated API), `custom_grs` MUST be
/// reconciled against live CRDs so mirroring recovers automatically without
/// restarting!
#[tokio::test]
async fn r22_p1_08_restoring_aggregated_api_clears_custom_grs_and_recovers() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r22p18.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r22p18.example.io";
    let gvr = GroupVersionResource::new("r22p18.example.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;

    // Present as aggregated API on both clusters initially.
    proxy.hide_crd(crd_name);
    tgt_proxy.hide_crd(crd_name);
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r22p18.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start aggregated API");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Transiently replace target aggregated API with a CRD -> `w2` is held and
    // `custom_grs` records `(r22p18.example.io, widgets)`.
    tgt_proxy.unhide_crd(crd_name);
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r22p18.example.io", "Widget", "w2", &json!({})),
    )
    .await;
    wait_until(Duration::from_secs(10), || async {
        !handle.is_ready() && handle.metrics().held_objects.get() >= 1
    })
    .await;
    assert!(
        try_get(&target, gvr.clone(), Some("default"), "w2")
            .await
            .is_none(),
        "w2 must be held while transient target CRD exists"
    );

    // Now remove the transient target CRD (restoring the aggregated API).
    tgt_proxy.hide_crd(crd_name);

    // Mirror MUST clear `custom_grs`, mirror `w2`, clear held objects, and
    // return to ready WITHOUT restarting!
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && handle.metrics().held_objects.get() == 0
            && try_get(&target, gvr.clone(), Some("default"), "w2")
                .await
                .is_some()
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P1-9: Persistent `403`/`503` on a watcher's live CRD probe or relist
/// MUST flip `/readyz` unready (`503`) throughout the outage and recover to
/// `200` once the outage clears and relist succeeds!
#[tokio::test]
async fn r22_p1_09_watcher_probe_or_relist_outage_flips_readyz_unready() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r22p19.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r22p19.example.io";
    let gvr = GroupVersionResource::new("r22p19.example.io", "v1", "widgets");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;
    let _ = target
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    proxy.hide_crd(crd_name);
    tgt_proxy.hide_crd(crd_name);

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    cfg.status_addr = Some("127.0.0.1:0".parse().expect("status addr"));
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start mirror with status server");
    let status_addr = handle.status_addr().expect("status addr bound");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
    })
    .await;

    // Inject persistent 503 on the watcher's live target CRD classification probe.
    tgt_proxy.add_fault(
        "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/widgets.r22p19.example.io",
        false,
        usize::MAX,
        503,
    );

    // Trigger a live event so the watcher hits the failing CRD probe + relist.
    let _ = create_eventually(
        &source,
        gvr.clone(),
        Some("default"),
        &cr_body("r22p19.example.io", "Widget", "w-outage", &json!({})),
    )
    .await;

    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.fault_hits() >= 2
            && !handle.is_ready()
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::SERVICE_UNAVAILABLE
    })
    .await;

    // Clear outage -> watcher relists cleanly, mirrors `w-outage`, and /readyz
    // flips back to 200 OK.
    tgt_proxy.clear_faults();
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
            && try_get(&target, gvr.clone(), Some("default"), "w-outage")
                .await
                .is_some()
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P1-10: Inside `converge_key`, when BOTH source and target reads return
/// `404` (both-absent branch), `parent.ensure()` MUST still run BEFORE
/// returning `Clean`, so `--once` cannot succeed without reconciling a
/// replacement source parent CRD!
#[tokio::test]
async fn r22_p1_10_converge_key_both_absent_verifies_parent_crd_pin() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r22p110.example.io", "widgets", "widget", "Widget");
    let crd_name = "widgets.r22p110.example.io";
    let gvr = GroupVersionResource::new("r22p110.example.io", "v1", "widgets");
    let src_crd_a = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, crd_name).await;

    // Seed target with matching CRD A and orphan widget `w1`.
    let tgt_crd_a = with_source_uid(build_crd_json(&def), &uid_of(&src_crd_a));
    let _ = target.create_json(crd_gvr_t(), None, &tgt_crd_a).await;
    let _ = wait_crd_established_on(&target, crd_name).await;
    let _ = create_eventually(
        &target,
        gvr.clone(),
        Some("default"),
        &cr_body("r22p110.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    // Hook #1 (on `prune_candidate`'s target GET of `w1`): delete `w1` on
    // target so `delete_confirmed` sees 404 (`Pruned::Gone` -> `Untouched`),
    // sending `--once` into `converge_key` while CRD A is still current!
    let tgt_admin = target.admin.clone();
    let gvr_1 = gvr.clone();
    tgt_proxy.before_next(
        Method::GET,
        "/apis/r22p110.example.io/v1/namespaces/default/widgets/w1",
        Box::new(move || {
            Box::pin(async move {
                let _ = tgt_admin
                    .delete(
                        &RequestContext::default(),
                        &obj_ref(gvr_1, Some("default"), "w1"),
                        &DeleteOptions::default(),
                    )
                    .await
                    .expect("delete target w1 before prune_candidate");
            })
        }),
    );

    // Hook #2 (on `converge_key`'s source GET of `w1`, which is the 2nd source
    // GET of `w1` after `prune_candidate`'s source GET): replace source CRD A
    // with source CRD B (new UID, NO `w1` child), so BOTH target and source
    // reads of `w1` inside `converge_key` return `404`!
    proxy.before_next(
        Method::GET,
        "/apis/r22p110.example.io/v1/namespaces/default/widgets/w1",
        Box::new(|| Box::pin(async {})),
    );
    let src_admin = source.admin.clone();
    let src_url = source.url.clone();
    proxy.before_next(
        Method::GET,
        "/apis/r22p110.example.io/v1/namespaces/default/widgets/w1",
        Box::new(move || {
            Box::pin(async move {
                let ctx = RequestContext::default();
                let crd_ref = obj_ref(crd_gvr_t(), None, crd_name);
                let _ = src_admin
                    .delete(&ctx, &crd_ref, &DeleteOptions::default())
                    .await
                    .expect("delete source CRD A");
                wait_until(Duration::from_secs(10), || {
                    let admin = src_admin.clone();
                    let r = crd_ref.clone();
                    async move {
                        admin
                            .get(&RequestContext::default(), &r, &GetOptions::default())
                            .await
                            .is_err()
                    }
                })
                .await;
                let def_b = simple_crd("r22p110.example.io", "widgets", "widget", "Widget");
                let crd_b = build_crd_json(&def_b);
                let _ = src_admin
                    .create(
                        &ctx,
                        &CollectionRef::cluster(crd_gvr_t()),
                        EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&crd_b).unwrap()),
                        &CreateOptions::default(),
                    )
                    .await
                    .expect("create replacement source CRD B");
                let src_ro = ro_source(&src_url);
                wait_until(Duration::from_secs(10), || {
                    let s = src_ro.clone();
                    let r = crd_ref.clone();
                    async move {
                        s.get_json_optional(&r)
                            .await
                            .ok()
                            .flatten()
                            .is_some_and(|c| rk_shadow_mirror::crd_is_established(&c))
                    }
                })
                .await;
            })
        }),
    );

    let mut cfg = fast_cfg();
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let res = MirrorEngine::new(src, tgt, cfg).sync_once().await;
    assert_eq!(tgt_proxy.hooks_fired(), 1);
    assert_eq!(proxy.hooks_fired(), 2);
    assert!(
        res.is_err(),
        "sync_once must NOT succeed when both-absent converge_key raced with source parent CRD replacement"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P1-11: With `--exclude-gvr g --include-gvr g/stable` and periodic
/// reconciliation disabled, when a late CRD serving version `stable` makes
/// `g/stable` cover the whole group `g`, `upsert_crd` MUST start watchers and
/// initial sync for ALL newly eligible siblings (e.g. existing `g/v1/widgets`)!
#[tokio::test]
async fn r22_p1_11_refreshed_two_part_inclusion_starts_newly_eligible_siblings() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Initial CRD `widgets` serves only `v1` -> excluded by `--exclude-gvr g`
    // while `--include-gvr g/stable` does not yet resolve to the whole group.
    let widget_def = simple_crd("r22p111.example.io", "widgets", "widget", "Widget");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&widget_def))
        .await;
    let _ = wait_crd_established_on(&source, "widgets.r22p111.example.io").await;
    let widget_gvr = GroupVersionResource::new("r22p111.example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r22p111.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.filter.exclude("r22p111.example.io");
    cfg.filter.include("r22p111.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start with excluded group and unresolved include");
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(crd_gvr_t(), None, "widgets.r22p111.example.io")
            .await
            .is_some()
    })
    .await;
    assert!(
        try_get(&target, widget_gvr.clone(), Some("default"), "w1")
            .await
            .is_none(),
        "w1 should initially be excluded before version `stable` exists"
    );

    // Late CRD `gadgets` introduces served version `stable`, resolving
    // `--include-gvr r22p111.example.io/stable` to whole-group inclusion!
    let gadget_def = CrdSpecDef {
        group: "r22p111.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadget_def))
        .await;
    let _ = wait_crd_established_on(&source, "gadgets.r22p111.example.io").await;

    // Existing sibling `w1` MUST be synced AND live `w2` MUST be watched even
    // with `reconcile_interval = None`!
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, widget_gvr.clone(), Some("default"), "w1")
            .await
            .is_some()
    })
    .await;
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r22p111.example.io", "Widget", "w2", &json!({})),
    )
    .await;
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, widget_gvr.clone(), Some("default"), "w2")
            .await
            .is_some()
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P1-12: A generic admission `422 Invalid` mentioning `spec.clusterIP` +
/// `"not within namespace policy"` MUST NOT be accepted as Service ClusterIP
/// allocator range boundary evidence!
#[tokio::test]
async fn r22_p1_12_cluster_ip_policy_422_rejected_as_allocator_boundary() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await; // default 10.96.0.0/12
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Source has `default/kubernetes` at non-boundary IP `10.96.0.5`.
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("kubernetes", "10.96.0.5", 443),
        )
        .await;

    // Inject an admission 422 on `ip - 1` (`10.96.0.4`) whose cause targets
    // `spec.clusterIP` with `"not within namespace policy"`.
    let policy_422 = json!({
        "apiVersion": "v1",
        "kind": "Status",
        "status": "Failure",
        "message": "Service \"probe\" is invalid: spec.clusterIP: not within namespace policy",
        "reason": "Invalid",
        "code": 422,
        "details": {
            "kind": "Service",
            "causes": [{
                "reason": "FieldValueInvalid",
                "field": "spec.clusterIP",
                "message": "not within namespace policy"
            }]
        }
    });
    tgt_proxy.add_body_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        "10.96.0.4",
        usize::MAX,
        policy_422,
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src, tgt, fast_cfg())
        .sync_once()
        .await
        .expect_err("`spec.clusterIP: not within namespace policy` must NOT certify 10.96.0.5");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
        "{err}"
    );
    assert!(
        try_get(&target, services, Some("default"), "kubernetes")
            .await
            .is_none(),
        "default/kubernetes must NOT be created on policy-422 boundary evidence"
    );
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R22 P1-13: When `PUT /status` returns `200 OK` while silently dropping a
/// requested status field, `update_status_loop` / `mark_terminating_res` MUST
/// detect the status divergence against the desired source status and hold
/// (never settling termination with divergent status)!
#[tokio::test]
async fn r22_p1_13_status_put_200_dropping_field_holds_and_never_settles_termination() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let deps = GroupVersionResource::new("apps", "v1", "deployments");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let dep = json!({
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "drop-status-dep",
            "namespace": "default",
            "finalizers": ["keep.r22.io/hold"]
        },
        "spec": {
            "replicas": 3,
            "selector": {"matchLabels": {"app": "drop-status"}},
            "template": {
                "metadata": {"labels": {"app": "drop-status"}},
                "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
            }
        }
    });
    let mut created = source
        .create_json(deps.clone(), Some("default"), &dep)
        .await;
    set_field(
        &mut created,
        "status",
        json!({"replicas": 3, "readyReplicas": 3}),
    );
    let _ = source
        .update_status_json(deps.clone(), Some("default"), "drop-status-dep", &created)
        .await;
    source
        .delete(deps.clone(), Some("default"), "drop-status-dep")
        .await;

    // Target proxy silently drops `status.readyReplicas` on PUT /status while
    // returning `200 OK`!
    tgt_proxy.drop_status_field_on(
        "/apis/apps/v1/namespaces/default/deployments/drop-status-dep/status",
        "readyReplicas",
    );

    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let err = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect_err("PUT /status returning 200 with dropped field must NOT settle termination");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::Incomplete,
        "{err}"
    );

    // Once target stops dropping `readyReplicas`, `--once` converges cleanly.
    tgt_proxy.clear_put_mutations();
    let _ = MirrorEngine::new(src.clone(), tgt.clone(), fast_cfg())
        .sync_once()
        .await
        .expect("once status drop clears, sync_once should converge");
    let tgt_dep = target
        .get_json(deps, Some("default"), "drop-status-dep")
        .await
        .expect("target deployment");
    assert!(is_terminating(&tgt_dep), "deployment must be terminating");
    assert_eq!(
        tgt_dep.pointer("/status/readyReplicas"),
        Some(&json!(3)),
        "readyReplicas must converge to 3: {tgt_dep}"
    );
    assert_verify_equal(&src, &tgt, "R22 P1-13 status drop recovery").await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R23 P0-1: A `/status` `PUT` against a terminating target object MUST run
/// `guard_delete` BEFORE sending `PUT /status` (blocking deletion of an owner
/// with a protected dependent) AND when permitted, MUST re-observe via `GET`
/// after a `200 OK` response (returning `TargetChanged` if the object vanished).
#[tokio::test]
async fn r23_p0_01_terminating_status_put_runs_delete_guard_and_reobserves() {
    let dep_res = rk_shadow_mirror::DiscoveredResource {
        gvr: GroupVersionResource::new("apps", "v1", "deployments"),
        kind: "Deployment".to_owned(),
        namespaced: true,
        has_status: true,
        has_finalize: false,
    };
    let deps = dep_res.gvr.clone();
    let make_dep = |name: &str| {
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {
                "name": name,
                "namespace": "default",
                "finalizers": ["keep.r23.io/hold"]
            },
            "spec": {
                "replicas": 2,
                "selector": {"matchLabels": {"app": name}},
                "template": {
                    "metadata": {"labels": {"app": name}},
                    "spec": {"containers": [{"name": "c", "image": "busybox:1.36"}]}
                }
            }
        })
    };

    // Part 1a: Terminating owner Deployment with an excluded Secret dependent;
    // status-only PUT MUST hit `guard_delete` BEFORE sending `PUT /status`.
    {
        let target = TestCluster::start().await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let secrets = GroupVersionResource::core_v1("secrets");
        let _ = create_ns(&target, "default").await;

        let mut owner = target
            .create_json(
                deps.clone(),
                Some("default"),
                &make_dep("term-status-owner"),
            )
            .await;
        let owner_uid = uid_of(&owner);
        set_field(
            &mut owner,
            "status",
            json!({"replicas": 2, "readyReplicas": 1}),
        );
        let _ = target
            .update_status_json(deps.clone(), Some("default"), "term-status-owner", &owner)
            .await;
        target
            .delete(deps.clone(), Some("default"), "term-status-owner")
            .await;
        let current = target
            .get_json(deps.clone(), Some("default"), "term-status-owner")
            .await
            .expect("terminating deployment");
        assert!(is_terminating(&current), "owner must be terminating");

        let _ = target
            .create_json(
                secrets,
                Some("default"),
                &json!({
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {
                        "name": "protected-status-dep",
                        "namespace": "default",
                        "ownerReferences": [{
                            "apiVersion": "apps/v1",
                            "kind": "Deployment",
                            "name": "term-status-owner",
                            "uid": owner_uid
                        }]
                    },
                    "type": "Opaque"
                }),
            )
            .await;

        let mut desired = current.clone();
        if let Some(meta) = desired.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.remove("resourceVersion");
            meta.remove("uid");
            meta.remove("creationTimestamp");
            meta.remove("generation");
            meta.remove("managedFields");
        }
        set_field(
            &mut desired,
            "status",
            json!({"replicas": 2, "readyReplicas": 2}),
        );

        let mut filter = DiscoveryFilter::default();
        filter.exclude("v1/secrets");
        let tgt = target_client(&tgt_proxy.url)
            .with_write_filter(filter)
            .with_exclusive_passive_target(true);
        let metrics = rk_shadow_mirror::MirrorMetrics::new();

        let err = tgt
            .apply_object(&dep_res, &desired, true, &metrics)
            .await
            .expect_err(
                "terminating PUT /status on owner with excluded dependent must fail guard_delete",
            );
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::ExclusionConflict,
            "{err}"
        );
        assert!(
            tgt_proxy.non_get_requests().is_empty(),
            "guard_delete must block BEFORE any PUT /status is sent: {:?}",
            tgt_proxy.non_get_requests()
        );
        tgt_proxy.shutdown().await;
    }

    // Part 1b: Without exclusions, if the terminating object vanishes right as
    // `PUT /status` returns `200 OK` (simulating server-side removal during
    // `/status` write), `update_status_loop` MUST re-observe via `GET` and
    // return `TargetChanged` instead of reporting convergence.
    {
        let target = TestCluster::start().await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&target, "default").await;

        let mut owner = target
            .create_json(
                deps.clone(),
                Some("default"),
                &make_dep("term-status-vanish"),
            )
            .await;
        set_field(
            &mut owner,
            "status",
            json!({"replicas": 2, "readyReplicas": 1}),
        );
        let _ = target
            .update_status_json(deps.clone(), Some("default"), "term-status-vanish", &owner)
            .await;
        target
            .delete(deps.clone(), Some("default"), "term-status-vanish")
            .await;
        let current = target
            .get_json(deps.clone(), Some("default"), "term-status-vanish")
            .await
            .expect("terminating deployment");

        let mut desired = current.clone();
        if let Some(meta) = desired.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.remove("resourceVersion");
            meta.remove("uid");
            meta.remove("creationTimestamp");
            meta.remove("generation");
            meta.remove("managedFields");
        }
        set_field(
            &mut desired,
            "status",
            json!({"replicas": 2, "readyReplicas": 2}),
        );

        let admin = target.admin.clone();
        let dep_gvr = deps.clone();
        tgt_proxy.after_next(
            Method::PUT,
            "/apis/apps/v1/namespaces/default/deployments/term-status-vanish/status",
            Box::new(move || {
                Box::pin(async move {
                    let ctx = RequestContext::default();
                    let r = obj_ref(dep_gvr, Some("default"), "term-status-vanish");
                    let raw = admin
                        .get(&ctx, &r, &GetOptions::default())
                        .await
                        .expect("get terminating dep");
                    let mut val: Value = serde_json::from_slice(raw.body.as_slice()).unwrap();
                    if let Some(meta) = val.get_mut("metadata").and_then(Value::as_object_mut) {
                        meta.insert("finalizers".to_owned(), json!([]));
                    }
                    let _ = admin
                        .update(
                            &ctx,
                            &r,
                            EncodedBody::new(
                                ContentFormat::Json,
                                serde_json::to_vec(&val).unwrap(),
                            ),
                            &UpdateOptions::default(),
                        )
                        .await
                        .expect("strip finalizer to remove terminating dep");
                })
            }),
        );

        let tgt = target_client(&tgt_proxy.url).with_exclusive_passive_target(true);
        let metrics = rk_shadow_mirror::MirrorMetrics::new();
        let err = tgt
            .apply_object(&dep_res, &desired, true, &metrics)
            .await
            .expect_err("PUT /status returning 200 on a vanished terminating object must return TargetChanged");
        assert_eq!(
            err.kind(),
            rk_shadow_mirror::MirrorErrorKind::TargetChanged,
            "{err}"
        );
        assert!(
            try_get(&target, deps.clone(), Some("default"), "term-status-vanish")
                .await
                .is_none(),
            "deployment was removed during status PUT"
        );
        tgt_proxy.shutdown().await;
    }

    // Part 1c: Permitted terminating `/status` PUT where the object stays
    // present MUST still issue a confirming `GET` after `PUT /status`.
    {
        let target = TestCluster::start().await;
        let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
        let _ = create_ns(&target, "default").await;

        let mut owner = target
            .create_json(deps.clone(), Some("default"), &make_dep("term-status-ok"))
            .await;
        set_field(
            &mut owner,
            "status",
            json!({"replicas": 2, "readyReplicas": 1}),
        );
        let _ = target
            .update_status_json(deps.clone(), Some("default"), "term-status-ok", &owner)
            .await;
        target
            .delete(deps.clone(), Some("default"), "term-status-ok")
            .await;
        let current = target
            .get_json(deps.clone(), Some("default"), "term-status-ok")
            .await
            .expect("terminating deployment");

        let mut desired = current.clone();
        if let Some(meta) = desired.get_mut("metadata").and_then(Value::as_object_mut) {
            meta.remove("resourceVersion");
            meta.remove("uid");
            meta.remove("creationTimestamp");
            meta.remove("generation");
            meta.remove("managedFields");
        }
        set_field(
            &mut desired,
            "status",
            json!({"replicas": 2, "readyReplicas": 2}),
        );

        let tgt = target_client(&tgt_proxy.url).with_exclusive_passive_target(true);
        let metrics = rk_shadow_mirror::MirrorMetrics::new();
        let _ = tgt
            .apply_object(&dep_res, &desired, true, &metrics)
            .await
            .expect("permitted terminating status PUT should succeed");
        let reqs = tgt_proxy.requests();
        let put_idx = reqs
            .iter()
            .position(|r| {
                r == "PUT /apis/apps/v1/namespaces/default/deployments/term-status-ok/status"
            })
            .expect("PUT /status recorded");
        assert!(
            reqs[put_idx + 1..]
                .iter()
                .any(|r| r == "GET /apis/apps/v1/namespaces/default/deployments/term-status-ok"),
            "must re-observe via GET after terminating PUT /status: {reqs:?}"
        );
        tgt_proxy.shutdown().await;
    }
}

/// R23 P0-2: After a CRD watch expires, `reconcile_crds_pass` MUST invalidate
/// affected two-part filter group(s) on `TargetGate` and stop active sibling
/// watchers BEFORE awaiting `mirror_crd`, and keep siblings blocked even if
/// `mirror_crd` stalls or fails!
#[tokio::test]
async fn r23_p0_02_crd_relist_invalidates_group_before_mirror_crd_and_blocks_siblings() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let stable_def = simple_crd("r23p02.example.io", "stable", "stableitem", "StableItem");
    let widget_def = simple_crd("r23p02.example.io", "widgets", "widget", "Widget");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&stable_def))
        .await;
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&widget_def))
        .await;
    let _ = wait_crd_established_on(&source, "stable.r23p02.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r23p02.example.io").await;
    let widget_gvr = GroupVersionResource::new("r23p02.example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r23p02.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.filter.exclude("r23p02.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start mirror with resolved resource exclusion");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, widget_gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Pause `mirror_crd`'s target CRD POST in flight AND make it fail with 503
    // once released — installed BEFORE the CRD watch expires so the very first
    // relist recovery pass stops inside `mirror_crd` before `reconcile_topology`.
    let post_entered = Arc::new(tokio::sync::Notify::new());
    let release_post = Arc::new(tokio::sync::Notify::new());
    let post_entered_hook = Arc::clone(&post_entered);
    let release_post_hook = Arc::clone(&release_post);
    tgt_proxy.add_write_fault(
        Method::POST,
        CRD_LIST_PATH,
        1,
        status_json(503, "ServiceUnavailable", "paused then failed CRD POST"),
        Some(Box::new(move || {
            Box::pin(async move {
                post_entered_hook.notify_one();
                release_post_hook.notified().await;
            })
        })),
    );
    // Keep subsequent retries failing with 503 too.
    tgt_proxy.add_write_fault(
        Method::POST,
        CRD_LIST_PATH,
        usize::MAX,
        status_json(503, "ServiceUnavailable", "persistent CRD POST failure"),
        None,
    );

    // Inject an in-stream `410 Expired` on the live CRD watch BEFORE creating
    // `gadgets`: creating `gadgets` wakes the CRD watch, which delivers `410`
    // instead of `ADDED gadgets`, forcing discovery strictly through
    // `reconcile_crds_pass` (relist recovery)!
    proxy.inject_in_stream_410(CRD_LIST_PATH);
    let gadget_def = CrdSpecDef {
        group: "r23p02.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadget_def))
        .await;
    let _ = wait_crd_established_on(&source, "gadgets.r23p02.example.io").await;

    tokio::time::timeout(Duration::from_secs(10), post_entered.notified())
        .await
        .expect("reconcile_crds_pass should reach mirror_crd POST");

    // WHILE `mirror_crd` is stalled in flight: sibling `w2` MUST NOT mirror!
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r23p02.example.io", "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        try_get(&target, widget_gvr.clone(), Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must NOT mirror while reconcile_crds_pass is awaiting slow mirror_crd"
    );

    // Release `mirror_crd` so it FAILS with 503 (preventing `reconcile_topology`
    // from running). Sibling `w3` MUST STILL NOT mirror!
    release_post.notify_one();
    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.write_fault_hits() >= 1 && !handle.is_ready()
    })
    .await;
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r23p02.example.io", "Widget", "w3", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        try_get(&target, widget_gvr.clone(), Some("default"), "w2")
            .await
            .is_none()
            && try_get(&target, widget_gvr, Some("default"), "w3")
                .await
                .is_none(),
        "sibling Widgets w2/w3 must remain blocked after mirror_crd failed during relist recovery"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R23 P0-3: With `--exclude-gvr g --include-gvr g/stable` and
/// `reconcile_interval: None`, deleting the last CRD serving version `stable`
/// MUST immediately invalidate the group, stop active sibling watchers, refresh
/// the `DiscoveryFilter`, and reconcile topology so siblings stop mirroring!
#[tokio::test]
async fn r23_p0_03_crd_delete_refreshes_two_part_inclusion_and_stops_siblings() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let widget_def = simple_crd("r23p03.example.io", "widgets", "widget", "Widget");
    let gadget_def = CrdSpecDef {
        group: "r23p03.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let mut gadget_crd = build_crd_json(&gadget_def);
    if let Some(meta) = gadget_crd
        .get_mut("metadata")
        .and_then(Value::as_object_mut)
    {
        meta.insert("finalizers".to_owned(), json!(["r23.example.io/hold"]));
    }
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&widget_def))
        .await;
    let _ = source.create_json(crd_gvr_t(), None, &gadget_crd).await;
    let _ = wait_crd_established_on(&source, "widgets.r23p03.example.io").await;
    let _ = wait_crd_established_on(&source, "gadgets.r23p03.example.io").await;

    let widget_gvr = GroupVersionResource::new("r23p03.example.io", "v1", "widgets");
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r23p03.example.io", "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.filter.exclude("r23p03.example.io");
    cfg.filter.include("r23p03.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start mirror with active whole-group inclusion");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, widget_gvr.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // First mark `gadgets` terminating (held by finalizer on both clusters),
    // then strip the finalizer on source so a clean `DELETED` event hits
    // `remove_crd` with no pending work and `reconcile_interval = None`.
    source
        .delete(crd_gvr_t(), None, "gadgets.r23p03.example.io")
        .await;
    wait_until(Duration::from_secs(10), || async {
        target
            .get_json(crd_gvr_t(), None, "gadgets.r23p03.example.io")
            .await
            .is_some_and(|c| is_terminating(&c))
            && handle.is_ready()
    })
    .await;
    let mut term_src = source
        .get_json(crd_gvr_t(), None, "gadgets.r23p03.example.io")
        .await
        .expect("terminating source gadgets CRD");
    if let Some(meta) = term_src.get_mut("metadata").and_then(Value::as_object_mut) {
        let kept: Vec<Value> = meta
            .get("finalizers")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter(|f| f.as_str() != Some("r23.example.io/hold"))
            .cloned()
            .collect();
        meta.insert("finalizers".to_owned(), Value::Array(kept));
    }
    let _ = source
        .admin
        .update(
            &RequestContext::default(),
            &obj_ref(crd_gvr_t(), None, "gadgets.r23p03.example.io"),
            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(&term_src).unwrap()),
            &UpdateOptions::default(),
        )
        .await
        .expect("strip hold finalizer on source gadgets CRD");
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, crd_gvr_t(), None, "gadgets.r23p03.example.io")
            .await
            .is_none()
            && handle.is_ready()
    })
    .await;

    // Sibling `widgets` MUST now be excluded and stopped even with
    // `reconcile_interval = None`: creating `w2` MUST NOT mirror to target!
    let _ = create_eventually(
        &source,
        widget_gvr.clone(),
        Some("default"),
        &cr_body("r23p03.example.io", "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        try_get(&target, widget_gvr, Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must NOT mirror after deleting the last CRD serving version `stable`"
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R23 P0-4: If a CRD event expands protection in ANOTHER group while a core
/// `ConfigMap`'s `guard_delete` cascade scan is in flight, the global
/// protection epoch check in `TargetGate` MUST abort the `ConfigMap` deletion
/// fail-closed before dispatching `DELETE`!
#[tokio::test]
async fn r23_p0_04_inflight_cascade_scan_aborts_when_other_group_protection_expands() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let stable_def = simple_crd("r23p04.example.io", "stable", "stableitem", "StableItem");
    let widget_def = simple_crd("r23p04.example.io", "widgets", "widget", "Widget");
    for def in [&stable_def, &widget_def] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "stable.r23p04.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r23p04.example.io").await;

    let _ = create_cm(&source, "default", "owner-cm-r23", json!({})).await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.filter.exclude("v1/secrets");
    cfg.filter.exclude("r23p04.example.io/stable");
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start mirror");
    let widget_gvr = GroupVersionResource::new("r23p04.example.io", "v1", "widgets");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && try_get(&target, cms.clone(), Some("default"), "owner-cm-r23")
                .await
                .is_some()
            && target
                .get_json(crd_gvr_t(), None, "widgets.r23p04.example.io")
                .await
                .is_some()
    })
    .await;

    // Seed a target `Widget` owned by `owner-cm-r23`. Under the initial filter,
    // `r23p04.example.io/stable` resolved to resource `stable` ONLY, so `widgets`
    // is NOT yet protected!
    let tgt_owner = target
        .get_json(cms.clone(), Some("default"), "owner-cm-r23")
        .await
        .expect("mirrored owner-cm-r23");
    let owner_uid = uid_of(&tgt_owner);
    let mut dep = cr_body(
        "r23p04.example.io",
        "Widget",
        "owned-widget-r23",
        &json!({
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": "owner-cm-r23",
                "uid": owner_uid
            }]
        }),
    );
    set_field(&mut dep, "apiVersion", json!("r23p04.example.io/v1"));
    let _ = create_eventually(&target, widget_gvr, Some("default"), &dep).await;

    // Pause `owner-cm-r23`'s in-flight `guard_delete` cascade scan right on its
    // `v1/secrets` list call!
    let scan_paused = Arc::new(tokio::sync::Notify::new());
    let resume_scan = Arc::new(tokio::sync::Notify::new());
    let scan_paused_hook = Arc::clone(&scan_paused);
    let resume_scan_hook = Arc::clone(&resume_scan);
    tgt_proxy.before_next(
        Method::GET,
        "/api/v1/namespaces/default/secrets",
        Box::new(move || {
            Box::pin(async move {
                scan_paused_hook.notify_one();
                resume_scan_hook.notified().await;
            })
        }),
    );

    // Delete `owner-cm-r23` on source to start its `guard_delete` scan.
    source
        .delete(cms.clone(), Some("default"), "owner-cm-r23")
        .await;
    tokio::time::timeout(Duration::from_secs(10), scan_paused.notified())
        .await
        .expect("guard_delete should pause on v1/secrets list");

    // WHILE `owner-cm-r23`'s scan is paused under the OLD filter snapshot,
    // introduce CRD `gadgets.r23p04.example.io` serving version `stable` —
    // expanding protection across `r23p04.example.io` (including `widgets`)!
    let gadget_def = CrdSpecDef {
        group: "r23p04.example.io",
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadget_def))
        .await;
    let _ = wait_crd_established_on(&source, "gadgets.r23p04.example.io").await;

    // Wait until the engine processes the CRD event (invalidating group &
    // advancing the global protection epoch).
    wait_until(Duration::from_secs(10), || async { !handle.is_ready() }).await;

    // Resume the paused cascade scan: `TargetGate` MUST reject the stale-epoch
    // `DELETE` fail-closed before sending it!
    resume_scan.notify_one();
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(
        try_get(&target, cms, Some("default"), "owner-cm-r23")
            .await
            .is_some(),
        "owner-cm-r23 must NOT be deleted after another group's protection expanded mid-scan"
    );
    assert!(
        !tgt_proxy
            .non_get_requests()
            .iter()
            .any(|r| r.starts_with("DELETE /api/v1/namespaces/default/configmaps/owner-cm-r23")),
        "TargetGate must refuse stale-epoch DELETE before sending it: {:?}",
        tgt_proxy.non_get_requests()
    );
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R23 P0-5: An unresolved two-part exclusion on `events.k8s.io` (e.g.
/// `events.k8s.io/stable`) MUST include core `""` in `protected_groups()` and
/// return `true` for core `v1/events` in `is_protected_for_cascade()`, so a
/// target serving Events ONLY via core `v1/events` holds an owner with a
/// protected Event dependent!
#[tokio::test]
async fn r23_p0_05_unresolved_events_k8s_io_exclusion_protects_core_v1_events_cascade() {
    let core_events = GroupVersionResource::core_v1("events");
    let named_events = GroupVersionResource::new("events.k8s.io", "v1", "events");

    // Unit-level invariants on `DiscoveryFilter`.
    let defaults = DiscoveryFilter::default();
    assert!(
        !defaults.protected_groups().contains("")
            && !defaults.is_protected_for_cascade(&core_events),
        "default filter must not treat core v1/events as explicitly protected"
    );

    let mut unresolved = DiscoveryFilter::default();
    unresolved.exclude("events.k8s.io/stable");
    assert!(
        unresolved.protected_groups().contains(""),
        "unresolved events.k8s.io/stable exclusion must include core \"\" in protected_groups: {:?}",
        unresolved.protected_groups()
    );
    assert!(
        unresolved.is_protected_for_cascade(&core_events),
        "unresolved events.k8s.io/stable exclusion must protect core v1/events in cascade"
    );
    assert!(
        unresolved.is_protected_for_cascade(&named_events),
        "unresolved events.k8s.io/stable exclusion must protect events.k8s.io/v1/events in cascade"
    );

    let mut core_excl = DiscoveryFilter::default();
    core_excl.exclude("v1/events");
    assert!(
        core_excl.protected_groups().contains("events.k8s.io")
            && core_excl.is_protected_for_cascade(&named_events),
        "core v1/events exclusion must symmetrically protect events.k8s.io/v1/events"
    );

    // End-to-end cascade delete against a target serving Events ONLY via core
    // `v1/events` (`/apis` advertises no `events.k8s.io` group).
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&target, "default").await;

    let owner = create_cm(&target, "default", "owner-cm-ev", json!({})).await;
    let owner_uid = uid_of(&owner);
    let _ = target
        .create_json(
            core_events.clone(),
            Some("default"),
            &json!({
                "apiVersion": "v1",
                "kind": "Event",
                "metadata": {
                    "name": "owned-core-event",
                    "namespace": "default",
                    "ownerReferences": [{
                        "apiVersion": "v1",
                        "kind": "ConfigMap",
                        "name": "owner-cm-ev",
                        "uid": owner_uid
                    }]
                },
                "involvedObject": {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "name": "owner-cm-ev",
                    "namespace": "default",
                    "uid": owner_uid
                },
                "reason": "Test",
                "message": "protected core event"
            }),
        )
        .await;

    // Make target advertise NO named API groups (Events served ONLY via core `v1/events`).
    tgt_proxy.set_get_json_override(
        "/apis",
        json!({"kind": "APIGroupList", "apiVersion": "v1", "groups": []}),
    );

    let tgt = target_client(&tgt_proxy.url)
        .with_write_filter(unresolved)
        .with_exclusive_passive_target(true);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    let err = tgt
        .delete_confirmed(
            &cm_resource(),
            Some("default"),
            "owner-cm-ev",
            rk_shadow_mirror::DeletePin::Observed(&owner),
            &metrics,
        )
        .await
        .expect_err(
            "unresolved events.k8s.io/stable exclusion must block deleting owner of core v1/events",
        );
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::ExclusionConflict,
        "{err}"
    );
    assert!(
        try_get(&target, cms, Some("default"), "owner-cm-ev")
            .await
            .is_some(),
        "owner-cm-ev must remain intact when core v1/events holds a dependent"
    );
    tgt_proxy.shutdown().await;
}

/// R23 P1-6a: When a data watcher receives an in-stream `410 Gone` (`RelistNow`)
/// and the replacement `LIST` stalls, `/readyz` MUST immediately flip to `503`
/// and stay `503` until BOTH the replacement `LIST` and the new watch stream
/// are actively established!
#[tokio::test]
async fn r23_p1_06a_data_410_relist_stall_flips_readyz_unready() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.status_addr = Some("127.0.0.1:0".parse().expect("status addr"));
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start mirror");
    let status_addr = handle.status_addr().expect("status addr bound");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
    })
    .await;

    // Stall the replacement non-watch LIST of `/api/v1/configmaps` for 2s, and
    // inject an in-stream `410 Expired` watch event on the live watch stream!
    proxy.pre_delay_next(
        Method::GET,
        "/api/v1/configmaps",
        false,
        Duration::from_secs(2),
    );
    proxy.inject_in_stream_410("/api/v1/configmaps");
    let _ = create_cm(&source, "default", "trigger-410-cm", json!({})).await;

    // Wait until the watcher has received the in-stream 410 and entered the
    // stalled replacement LIST.
    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_started() >= 1
    })
    .await;

    assert!(
        !handle.is_ready() && handle.metrics().unhealthy_watchers.get() >= 1,
        "data watcher must be marked unhealthy during 410 RelistNow stall (unhealthy={})",
        handle.metrics().unhealthy_watchers.get()
    );
    assert_eq!(
        http_get_text(&format!("http://{status_addr}/readyz"))
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE,
        "/readyz must return 503 while 410 replacement LIST is stalled"
    );

    // Once the replacement LIST finishes and the new watch stream opens,
    // `/readyz` recovers to `200 OK` and `trigger-410-cm` is mirrored.
    let cms = GroupVersionResource::core_v1("configmaps");
    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_done() >= 1
            && handle.is_ready()
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
            && try_get(&target, cms.clone(), Some("default"), "trigger-410-cm")
                .await
                .is_some()
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R23 P1-6b: After a healthy CRD watch closes, repeated CRD watch-open `503`
/// failures MUST keep `/readyz` at `503` throughout the entire watch outage —
/// even while intervening CRD `LIST`s succeed — and recover to `200` ONLY once
/// the CRD watch stream itself is re-established!
#[tokio::test]
async fn r23_p1_06b_crd_watch_503_outage_keeps_readyz_unready_despite_list() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let def = simple_crd("r23p16b.example.io", "widgets", "widget", "Widget");
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&def))
        .await;
    let _ = wait_crd_established_on(&source, "widgets.r23p16b.example.io").await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.watch_timeout_seconds = Some(1);
    cfg.status_addr = Some("127.0.0.1:0".parse().expect("status addr"));
    let src = ro_source(&proxy.url);
    let tgt = target_client(&tgt_proxy.url);
    let handle = MirrorEngine::new(src, tgt, cfg)
        .start()
        .await
        .expect("start mirror");
    let status_addr = handle.status_addr().expect("status addr bound");
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
    })
    .await;

    // Inject persistent `503` on CRD WATCH open ONLY (`watch=true`), while CRD
    // LIST (`watch=false`) continues to succeed with `200 OK`!
    proxy.add_fault(CRD_LIST_PATH, true, usize::MAX, 503);

    // Wait across multiple watch-open 503 attempts (with intervening successful
    // CRD LISTs between them).
    wait_until(Duration::from_secs(10), || async {
        proxy.fault_hits() >= 3
    })
    .await;

    for _ in 0..5 {
        assert!(
            !handle.is_ready() && handle.metrics().unhealthy_watchers.get() >= 1,
            "CRD watch 503 outage must keep unhealthy_watchers >= 1 despite successful LISTs"
        );
        assert_eq!(
            http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE,
            "/readyz must stay 503 throughout CRD watch outage despite intervening LISTs"
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
    }

    // Clear the CRD watch outage -> CRD watch stream re-establishes -> /readyz
    // flips back to `200 OK`.
    proxy.clear_faults();
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && handle.metrics().unhealthy_watchers.get() == 0
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R23 P1-7: Service ClusterIP allocator range evidence MUST require BOTH an
/// exact Kubernetes/RustKube valid-IPs-range diagnostic AND `probed_ip` as an
/// exact IP token (rejecting wrong IPs, CIDR base collisions, prefix substrings
/// like `10.96.0.1` vs `10.96.0.10`, and namespace-policy diagnostics mentioning
/// valid IPs).
#[tokio::test]
async fn r23_p1_07_allocator_range_message_requires_exact_probed_ip() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let tgt = target_client(&tgt_proxy.url);

    let make_422 = |cause_msg: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Status",
            "status": "Failure",
            "message": format!("Service \"probe\" is invalid: spec.clusterIP: {cause_msg}"),
            "reason": "Invalid",
            "code": 422,
            "details": {
                "kind": "Service",
                "causes": [{
                    "reason": "FieldValueInvalid",
                    "field": "spec.clusterIP",
                    "message": cause_msg
                }]
            }
        })
    };

    // 1a. Wrong IP with `"the range of valid ips is ..."` -> MUST be rejected (Err).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422(
            "failed to allocate IP 10.96.0.99: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
        ),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.4".parse().unwrap())
            .await
            .is_err(),
        "wrong IP with 'the range of valid ips is ...' must NOT be accepted as range evidence"
    );

    // 1b. CIDR network address (`10.96.0.0/12`) must NOT match `probed_ip = 10.96.0.0`
    // when the allocated IP in the message is a different IP (`10.96.0.99`).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422(
            "failed to allocate IP 10.96.0.99: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
        ),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.0".parse().unwrap())
            .await
            .is_err(),
        "CIDR base 10.96.0.0/12 must NOT match probed_ip 10.96.0.0 for a different IP's error"
    );

    // 2. Prefix IP `10.96.0.1` vs `10.96.0.10` -> MUST be rejected (Err).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422(
            "failed to allocate IP 10.96.0.10: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
        ),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.1".parse().unwrap())
            .await
            .is_err(),
        "prefix IP 10.96.0.1 must NOT match 10.96.0.10"
    );

    // 2b. Prefix IP `10.96.0.1` vs `10.96.0.10` WITHOUT `"failed to allocate IP"`
    // prefix (testing `contains_exact_ip_token` directly on `exact_bitmap_range`).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422(
            "Invalid value: \"10.96.0.10\": provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
        ),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.1".parse().unwrap())
            .await
            .is_err(),
        "prefix IP 10.96.0.1 must NOT match Invalid value \"10.96.0.10\""
    );

    // 3. Namespace-policy message mentioning valid IPs AND probed_ip -> MUST be rejected (Err).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422("namespace policy rejected 10.96.0.4: the range of valid IPs is 10.96.1.0/24"),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.4".parse().unwrap())
            .await
            .is_err(),
        "namespace-policy message mentioning valid IPs must NOT be accepted"
    );

    // 4a. Exact Kubernetes/RustKube bitmap allocator diagnostic matching `probed_ip` -> Ok(Some(_)).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422(
            "Invalid value: \"10.96.0.0\": failed to allocate IP 10.96.0.0: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
        ),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.0".parse().unwrap())
            .await
            .expect("exact bitmap allocator diagnostic should classify cleanly")
            .is_some(),
        "exact Kubernetes/RustKube allocator diagnostic matching probed_ip must return Ok(Some)"
    );

    // 4b. Exact Kubernetes ServiceCIDR allocator diagnostic matching `probed_ip` -> Ok(Some(_)).
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        make_422(
            "Invalid value: \"10.96.0.0\": failed to allocate IP 10.96.0.0: IP is not in any configured ServiceCIDR",
        ),
        None,
    );
    assert!(
        tgt.probe_service_cluster_ip("default", "10.96.0.0".parse().unwrap())
            .await
            .expect("exact ServiceCIDR allocator diagnostic should classify cleanly")
            .is_some(),
        "exact Kubernetes ServiceCIDR allocator diagnostic matching probed_ip must return Ok(Some)"
    );

    tgt_proxy.shutdown().await;
}

// R24 ----------------------------------------------------------------------

/// `true` once `proxy` saw a `DELETE` of target ConfigMap `default/<name>`.
fn deleted_cm(proxy: &SourceTripwireProxy, name: &str) -> bool {
    let needle = format!("DELETE /api/v1/namespaces/default/configmaps/{name}");
    proxy
        .non_get_requests()
        .iter()
        .any(|r| r.starts_with(&needle))
}

/// Pause hook: signals `entered`, then waits for `resume`.
fn pause_hook(entered: &Arc<tokio::sync::Notify>, resume: &Arc<tokio::sync::Notify>) -> DeleteHook {
    let (entered, resume) = (Arc::clone(entered), Arc::clone(resume));
    Box::new(move || {
        Box::pin(async move {
            entered.notify_one();
            resume.notified().await;
        })
    })
}

/// Seeds custom object `<plural>/<name>` (`group/v1`) on `cluster`, owned by
/// that cluster's ConfigMap `default/<owner>`.
async fn seed_target_dependent(
    target: &TestCluster,
    group: &str,
    plural: &str,
    kind: &str,
    name: &str,
    owner: &str,
) {
    let tgt_owner = target
        .get_json(
            GroupVersionResource::core_v1("configmaps"),
            Some("default"),
            owner,
        )
        .await
        .expect("mirrored owner ConfigMap");
    let mut dep = cr_body(
        group,
        kind,
        name,
        &json!({
            "ownerReferences": [{
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "name": owner,
                "uid": uid_of(&tgt_owner)
            }]
        }),
    );
    set_field(&mut dep, "apiVersion", json!(format!("{group}/v1")));
    let _ = create_eventually(
        target,
        GroupVersionResource::new(group, "v1", plural),
        Some("default"),
        &dep,
    )
    .await;
}

/// Deletes source ConfigMap `default/<name>` and proves (for 1.5 s, while the
/// caller's pause is still in effect) that the mirror never sends the target
/// `DELETE`: the owner of a dependent in a conservatively protected group is
/// held.
async fn assert_owner_delete_held(
    source: &TestCluster,
    target: &TestCluster,
    tgt_proxy: &SourceTripwireProxy,
    name: &str,
    why: &str,
) {
    let cms = GroupVersionResource::core_v1("configmaps");
    source.delete(cms.clone(), Some("default"), name).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !deleted_cm(tgt_proxy, name),
        "{why}: owner {name} must be held, never DELETEd: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        try_get(target, cms, Some("default"), name).await.is_some(),
        "{why}: target owner {name} must survive"
    );
}

/// Removes every finalizer of source CRD `name` (a terminating CRD then
/// vanishes with a clean `DELETED` event).
async fn strip_crd_finalizers(cluster: &TestCluster, name: &str) {
    let mut crd = cluster
        .get_json(crd_gvr_t(), None, name)
        .await
        .expect("terminating CRD");
    set_nested(&mut crd, "metadata", "finalizers", json!([]));
    let _ = cluster.update_json(crd_gvr_t(), None, name, &crd).await;
}

/// R24 P0-2: a CRD relist whose snapshot is STALE (it still lists source CRD
/// `gadgets` serving version `stable`, deleted on source before the pass ran)
/// must NEVER feed that snapshot into catalog / filter resolution — neither
/// before `mirror_crd` proves it stale nor on the stale exit while the next
/// LIST is pending. Live topology alone (target only serves `gadgets` at
/// `v1`) leaves `--include-gvr g/stable` unresolved, so group `g` stays
/// cascade-protected and an owner of a target `gadgets` dependent is held in
/// both windows.
#[tokio::test]
async fn r24_p0_02_stale_crd_relist_never_restores_vanished_two_part_inclusion() {
    const G: &str = "r24p02.example.io";
    const GADGETS: &str = "gadgets.r24p02.example.io";
    let gadgets_path = format!("{CRD_LIST_PATH}/{GADGETS}");
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Target-only legacy `gadgets` CRD serving `v1` (never `stable`).
    let _ = target
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "gadgets", "gadget", "Gadget")),
        )
        .await;
    let _ = wait_crd_established_on(&target, GADGETS).await;
    for owner in ["owner-a", "owner-b"] {
        let _ = create_cm(&source, "default", owner, json!({})).await;
    }

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    // Keep the control loop quiet: no held-retry relists during the test.
    cfg.retry_interval = Duration::from_secs(600);
    cfg.filter.exclude(G);
    cfg.filter.include(format!("{G}/stable"));
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    wait_until(Duration::from_secs(10), || async {
        try_get(&target, cms.clone(), Some("default"), "owner-a")
            .await
            .is_some()
            && try_get(&target, cms.clone(), Some("default"), "owner-b")
                .await
                .is_some()
            && proxy.requests().iter().any(|r| {
                r.starts_with(&format!("GET {CRD_LIST_PATH}?")) && r.contains("watch=true")
            })
            // R28 P0-1: the orphan `gadgets` CRD's (held) teardown runs in
            // the post-watch phase; let it settle before arming the hooks.
            && handle.metrics().held_objects.get() >= 1
    })
    .await;
    seed_target_dependent(&target, G, "gadgets", "Gadget", "dep-a", "owner-a").await;
    seed_target_dependent(&target, G, "gadgets", "Gadget", "dep-b", "owner-b").await;

    // Relist pass 1 gets a STALE snapshot: its LIST (still listing source
    // `gadgets` @ `stable`) is delivered only after `gadgets` was deleted.
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    proxy.delay_next_list(CRD_LIST_PATH, Duration::from_millis(2000));
    proxy.before_next(Method::GET, &gadgets_path, pause_hook(&entered, &resume));
    proxy.inject_in_stream_410(CRD_LIST_PATH);
    let stable_gadgets = CrdSpecDef {
        group: G,
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&stable_gadgets))
        .await;
    wait_until(Duration::from_secs(10), || async {
        proxy.delay_started() >= 1
    })
    .await;
    source.delete(crd_gvr_t(), None, GADGETS).await;
    wait_source_crd_gone(&source, GADGETS).await;
    assert_eq!(proxy.delay_done(), 0, "the delivered relist LIST is stale");

    // Window A: pass 1 is inside `mirror_crd`, re-checking the stale CRD on
    // source (the `GET` is paused): the stale snapshot was never merged.
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("relist pass reaches the stale CRD's source re-check");
    assert_owner_delete_held(&source, &target, &tgt_proxy, "owner-a", "pass 1 body").await;

    // Window B: after the stale exit, the SECOND source CRD LIST is held for
    // 4 s (the first one is the next pass's LIST, or — pre-fix — a refresh
    // that merged the stale snapshot).
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, false, Duration::ZERO);
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, false, Duration::from_secs(4));
    resume.notify_one();
    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_started() >= 2
    })
    .await;
    assert_owner_delete_held(&source, &target, &tgt_proxy, "owner-b", "stale exit").await;
    assert!(
        proxy.pre_delay_done() < 2,
        "window B must still be open during the check"
    );

    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R24 P0-3: `remove_crd` publishes the conservative (unresolved) filter for
/// the deleted CRD's two-part group on `TargetGate` BEFORE its first other
/// `.await`, and a failing source `GET` after the teardown never bypasses it.
///
/// Group A: the teardown is paused on its first target read (after the
/// sibling joins) — an owner deletion starting there is already held.
/// Group B: the target CRD is already gone, so the teardown resolves at once;
/// remove_crd's source `GET` then fails (`503`) and every following relist
/// fails too — the owner deletion is still held.
#[tokio::test]
async fn r24_p0_03_remove_crd_publishes_conservative_filter_before_first_await_and_on_get_error() {
    const GA: &str = "r24p03a.example.io";
    const GB: &str = "r24p03b.example.io";
    const GADGETS_A: &str = "gadgets.r24p03a.example.io";
    const GADGETS_B: &str = "gadgets.r24p03b.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let gadgets_a = CrdSpecDef {
        group: GA,
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let gadgets_b = CrdSpecDef {
        group: GB,
        ..gadgets_a
    };
    for (group, def) in [(GA, &gadgets_a), (GB, &gadgets_b)] {
        let _ = source
            .create_json(
                crd_gvr_t(),
                None,
                &build_crd_json(&simple_crd(group, "widgets", "widget", "Widget")),
            )
            .await;
        let mut held = build_crd_json(def);
        set_nested(
            &mut held,
            "metadata",
            "finalizers",
            json!(["r24.example.io/hold"]),
        );
        let _ = source.create_json(crd_gvr_t(), None, &held).await;
    }
    for name in [
        "widgets.r24p03a.example.io",
        "widgets.r24p03b.example.io",
        GADGETS_A,
        GADGETS_B,
    ] {
        let _ = wait_crd_established_on(&source, name).await;
    }
    for owner in ["owner-a", "owner-b"] {
        let _ = create_cm(&source, "default", owner, json!({})).await;
    }

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    for group in [GA, GB] {
        cfg.filter.exclude(group);
        cfg.filter.include(format!("{group}/stable"));
    }
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror with whole-group inclusions");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && try_get(&target, cms.clone(), Some("default"), "owner-a")
                .await
                .is_some()
            && try_get(&target, cms.clone(), Some("default"), "owner-b")
                .await
                .is_some()
            && target
                .get_json(crd_gvr_t(), None, "widgets.r24p03a.example.io")
                .await
                .is_some()
            && target
                .get_json(crd_gvr_t(), None, "widgets.r24p03b.example.io")
                .await
                .is_some()
    })
    .await;
    // Dependents mirrored from source (the active `widgets` writers would
    // prune target-only objects), owned by the mirrored owners.
    seed_target_dependent(&source, GA, "widgets", "Widget", "dep-a", "owner-a").await;
    seed_target_dependent(&source, GB, "widgets", "Widget", "dep-b", "owner-b").await;
    wait_until(Duration::from_secs(10), || async {
        for (group, name, owner) in [(GA, "dep-a", "owner-a"), (GB, "dep-b", "owner-b")] {
            let tgt_owner = target
                .get_json(cms.clone(), Some("default"), owner)
                .await
                .map(|o| uid_of(&o));
            let dep = target
                .get_json(
                    GroupVersionResource::new(group, "v1", "widgets"),
                    Some("default"),
                    name,
                )
                .await;
            let owned = dep.is_some_and(|d| {
                d.pointer("/metadata/ownerReferences/0/uid")
                    .and_then(Value::as_str)
                    .is_some_and(|u| Some(u.to_owned()) == tgt_owner)
            });
            if !owned {
                return false;
            }
        }
        true
    })
    .await;

    // Both `gadgets` CRDs terminate on source (held by finalizer) and on
    // target, so the later finalizer strip yields ONE clean `DELETED`.
    for name in [GADGETS_A, GADGETS_B] {
        source.delete(crd_gvr_t(), None, name).await;
    }
    wait_until(Duration::from_secs(15), || async {
        let mut all = handle.is_ready();
        for name in [GADGETS_A, GADGETS_B] {
            all = all
                && target
                    .get_json(crd_gvr_t(), None, name)
                    .await
                    .is_some_and(|c| is_terminating(&c));
        }
        all
    })
    .await;

    // Group A: pause `remove_crd`'s teardown on its first target read.
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    tgt_proxy.before_next(
        Method::GET,
        &format!("{CRD_LIST_PATH}/{GADGETS_A}"),
        pause_hook(&entered, &resume),
    );
    strip_crd_finalizers(&source, GADGETS_A).await;
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("remove_crd teardown reaches its first target read");
    assert_owner_delete_held(&source, &target, &tgt_proxy, "owner-a", "teardown window").await;
    resume.notify_one();
    // (Once gadgets A is gone, `GA/stable` is unresolved for good, so owner-a
    // stays held — the handle is never `ready` again; wait for the CRD only.)
    wait_until(Duration::from_secs(15), || async {
        target
            .get_json(crd_gvr_t(), None, GADGETS_A)
            .await
            .is_none()
    })
    .await;

    // Group B: the target CRD is already gone, and remove_crd's source `GET`
    // (the SECOND source read of the CRD: the missing-target eviction reads
    // it first) fails, as does every following CRD relist.
    let mut tgt_b = target
        .get_json(crd_gvr_t(), None, GADGETS_B)
        .await
        .expect("terminating target gadgets B");
    set_nested(&mut tgt_b, "metadata", "finalizers", json!([]));
    let _ = target
        .update_json(crd_gvr_t(), None, GADGETS_B, &tgt_b)
        .await;
    wait_source_crd_gone(&target, GADGETS_B).await;
    let st = Arc::clone(&proxy.state);
    let gadgets_b_path = format!("{CRD_LIST_PATH}/{GADGETS_B}");
    let fault_path = gadgets_b_path.clone();
    proxy.after_next(
        Method::GET,
        &gadgets_b_path,
        Box::new(move || {
            Box::pin(async move {
                let mut faults = lock(&st.faults);
                for path in [fault_path, CRD_LIST_PATH.to_owned()] {
                    faults.push(Fault {
                        path,
                        watch: false,
                        remaining: usize::MAX,
                        status: 503,
                    });
                }
            })
        }),
    );
    strip_crd_finalizers(&source, GADGETS_B).await;
    wait_until(Duration::from_secs(10), || async {
        proxy.fault_hits() >= 2
    })
    .await;
    assert_owner_delete_held(&source, &target, &tgt_proxy, "owner-b", "failed source GET").await;

    proxy.clear_faults();
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R24 P1-4: a terminating Pod's `PUT /ephemeralcontainers` answered `200`
/// with a CONFLICTING ephemeral container — while that `PUT` finalized the
/// Pod — is re-observed (`GET`) BEFORE any conflict classification: the Pod
/// is gone, so the result is `TargetChanged` and the replacement path never
/// `CREATE`s a Pod.
#[tokio::test]
async fn r24_p1_04_terminating_ephemeral_put_200_conflict_reobserves_before_replacement() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers_conflict_and_vanish(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&target, "default").await;

    let seeded = target
        .seed_pod_with_ephemeral_images(
            "eph-vanish",
            "tgt-uid-eph-vanish",
            "Always",
            Some("src-uid-eph-vanish"),
            &[],
        )
        .await;
    let mut held = seeded;
    set_nested(
        &mut held,
        "metadata",
        "finalizers",
        json!(["r24.example.io/hold"]),
    );
    let _ = target
        .update_json(pods.clone(), Some("default"), "eph-vanish", &held)
        .await;
    target
        .delete(pods.clone(), Some("default"), "eph-vanish")
        .await;
    let existing = target
        .get_json(pods.clone(), Some("default"), "eph-vanish")
        .await
        .expect("terminating pod");
    assert!(is_terminating(&existing), "{existing}");

    let mut desired = existing.clone();
    set_nested(
        &mut desired,
        "spec",
        "ephemeralContainers",
        json!([{"name": "dbg", "image": "busybox:1.36"}]),
    );
    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    let err = tgt
        .apply_object_pinned(
            &pod_resource(),
            &desired,
            rk_shadow_mirror::target::ApplyPin::Observed(&existing),
            &metrics,
        )
        .await
        .expect_err("a PUT that finalized the terminating Pod must never converge");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::TargetChanged,
        "{err}"
    );
    let writes = tgt_proxy.non_get_requests();
    assert!(
        writes
            .iter()
            .any(|r| r
                .starts_with("PUT /api/v1/namespaces/default/pods/eph-vanish/ephemeralcontainers")),
        "the /ephemeralcontainers PUT ran: {writes:?}"
    );
    assert!(
        !writes
            .iter()
            .any(|r| r.starts_with("POST ") || r.starts_with("DELETE ")),
        "no replacement DELETE / CREATE after the Pod vanished: {writes:?}"
    );
    assert!(
        try_get(&target, pods, Some("default"), "eph-vanish")
            .await
            .is_none(),
        "the PUT finalized the Pod"
    );
    tgt_proxy.shutdown().await;
}

/// R24 P1-6 / R26 P0-1: the INITIAL CRD watch open failing with `503` marks
/// the CRD watcher unhealthy immediately AND invalidates every two-part filter
/// group before sibling watchers start — `unhealthy_watchers >= 1`, `/readyz`
/// `503`, and ZERO sibling writes while the second open stalls even if a late
/// CRD makes `g/stable` ambiguous — and clears only once the CRD watch stream
/// is established and topology refreshes cleanly.
#[tokio::test]
async fn r24_p1_06_initial_crd_watch_503_marks_unhealthy_until_established() {
    const G: &str = "r24p16.example.io";
    const GADGETS: &str = "gadgets.r24p16.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    for def in [
        simple_crd(G, "stable", "stableitem", "StableItem"),
        simple_crd(G, "widgets", "widget", "Widget"),
    ] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "stable.r24p16.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r24p16.example.io").await;
    let widgets = GroupVersionResource::new(G, "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w1", &json!({})),
    )
    .await;

    // Open #1 (inside `start`) answers `503`; open #2 (control loop) stalls.
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, true, Duration::ZERO);
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, true, Duration::from_secs(3));
    proxy.add_fault(CRD_LIST_PATH, true, 1, 503);

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.status_addr = Some("127.0.0.1:0".parse().expect("status addr"));
    cfg.filter.exclude(format!("{G}/stable"));
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    let status_addr = handle.status_addr().expect("status addr bound");
    wait_until(Duration::from_secs(10), || async {
        proxy.fault_hits() >= 1 && proxy.pre_delay_started() >= 2
    })
    .await;

    let widget_posts = || {
        tgt_proxy
            .non_get_requests()
            .iter()
            .filter(|r| r.starts_with(&format!("POST /apis/{G}/v1/namespaces/default/widgets")))
            .count()
    };
    let posts_before = widget_posts();
    // While the second CRD watch open is stalled, create a CRD serving version
    // `stable` (making `G/stable` ambiguous) and a new sibling Widget `w2`.
    let gadgets = CrdSpecDef {
        group: G,
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadgets))
        .await;
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w2", &json!({})),
    )
    .await;
    for _ in 0..5 {
        assert!(
            handle.metrics().unhealthy_watchers.get() >= 1 && !handle.is_ready(),
            "initial CRD watch 503 must mark the CRD watcher unhealthy during the stalled reopen"
        );
        assert_eq!(
            http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0,
            StatusCode::SERVICE_UNAVAILABLE
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert_eq!(
        proxy.pre_delay_done(),
        1,
        "the second open was still stalled"
    );
    assert_eq!(
        widget_posts(),
        posts_before,
        "zero sibling Widget writes may occur during the stalled CRD watch reopen: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        try_get(&target, widgets, Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must not mirror under the stale filter during stalled reopen"
    );
    // Remove the ambiguous CRD so once the second watch opens, topology
    // resolves cleanly and readiness recovers to 200 OK.
    source.delete(crd_gvr_t(), None, GADGETS).await;
    wait_source_crd_gone(&source, GADGETS).await;
    wait_until(Duration::from_secs(10), || async {
        handle.is_ready()
            && handle.metrics().unhealthy_watchers.get() == 0
            && http_get_text(&format!("http://{status_addr}/readyz"))
                .await
                .0
                == StatusCode::OK
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R24 P1-7: allocator range evidence requires the EXACT upstream /
/// RustKube diagnostic structure ending in a valid CIDR, and an IPv6 probe
/// never matches a bracketed `[ip]:port` host or a longer address.
#[tokio::test]
async fn r24_p1_07_rejects_policy_range_and_bracketed_ipv6_port() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let tgt = target_client(&tgt_proxy.url);
    let make_422 = |cause_msg: &str| {
        json!({
            "apiVersion": "v1",
            "kind": "Status",
            "status": "Failure",
            "message": format!("Service \"probe\" is invalid: spec.clusterIP: {cause_msg}"),
            "reason": "Invalid",
            "code": 422,
            "details": {
                "kind": "Service",
                "causes": [{
                    "reason": "FieldValueInvalid",
                    "field": "spec.clusterIP",
                    "message": cause_msg
                }]
            }
        })
    };
    let probe = |ip: &'static str, msg: &str| {
        tgt_proxy.add_write_fault(
            Method::POST,
            "/api/v1/namespaces/default/services",
            1,
            make_422(msg),
            None,
        );
        let tgt = tgt.clone();
        async move {
            tgt.probe_service_cluster_ip("default", ip.parse().unwrap())
                .await
        }
    };

    let rejected = [
        // Astra (a): namespace-policy wording after `valid range`.
        (
            "10.96.0.1",
            "failed to allocate IP 10.96.0.1: provided IP is not in the valid range for namespace policy",
        ),
        // Astra (b): bracketed IPv6 `host:port`, with and without the anchor.
        (
            "fd00::1",
            "Invalid value: \"[fd00::1]:443\": provided IP is not in the valid range. The range of valid IPs is fd00::/108",
        ),
        (
            "fd00::1",
            "failed to allocate IP [fd00::1]:443: provided IP is not in the valid range. The range of valid IPs is fd00::/108",
        ),
        // A longer IPv6 address sharing the prefix.
        (
            "fd00::1",
            "failed to allocate IP fd00::1:2: provided IP is not in the valid range. The range of valid IPs is fd00::/108",
        ),
        // Trailing policy text after a valid CIDR; malformed / wrong-family CIDR.
        (
            "10.96.0.4",
            "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12 for namespace policy",
        ),
        (
            "10.96.0.4",
            "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/33",
        ),
        (
            "10.96.0.4",
            "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is fd00::/108",
        ),
        // Policy prefix before the allocator anchor.
        (
            "10.96.0.4",
            "namespace policy: failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
        ),
    ];
    for (ip, msg) in rejected {
        assert!(
            probe(ip, msg).await.is_err(),
            "must NOT be accepted as allocator range evidence for {ip}: {msg}"
        );
    }

    // R27 P1-6: the reported range must genuinely exclude the probed address.
    let accepted = [
        // RustKube `alloc.rs` (and older upstream) wording.
        (
            "fd00::1",
            "failed to allocate IP fd00::1: provided IP is not in the valid range. The range of valid IPs is fd01::/108",
        ),
        // Current upstream `ErrNotInRange` wording behind a field error.
        (
            "10.96.0.4",
            "Invalid value: \"10.96.0.4\": failed to allocate IP 10.96.0.4: the provided IP (10.96.0.4) is not in the valid range. The range of valid IPs is 10.112.0.0/12",
        ),
    ];
    for (ip, msg) in accepted {
        assert!(
            probe(ip, msg)
                .await
                .expect("exact allocator diagnostic classifies cleanly")
                .is_some(),
            "exact allocator diagnostic must be range evidence for {ip}: {msg}"
        );
    }
    tgt_proxy.shutdown().await;
}

// R25 ----------------------------------------------------------------------

/// `true` once the source proxy saw the live CRD watch opened.
fn crd_watch_opened(proxy: &SourceTripwireProxy) -> bool {
    proxy
        .requests()
        .iter()
        .any(|r| r.starts_with(&format!("GET {CRD_LIST_PATH}?")) && r.contains("watch=true"))
}

/// `true` once `proxy` saw a non-GET request whose request line starts with
/// `prefix` (e.g. `"POST /apis/g/v1/namespaces/default/widgets"`).
fn sent_write(proxy: &SourceTripwireProxy, prefix: &str) -> bool {
    proxy
        .non_get_requests()
        .iter()
        .any(|r| r.starts_with(prefix))
}

/// R25 P0-1: `--exclude-gvr g/stable` is resolved (plural `stable`). A
/// source CRD serving VERSION `stable` (making the rule ambiguous) appears
/// while the live CRD watch expires with `410`, and EVERY recovery CRD LIST
/// then fails with `503`. The broken CRD watch (and the relist pass, before
/// awaiting its LIST) invalidates the two-part group at once, so the sibling
/// Widget writer can never mirror `w2` under the obsolete resolved filter
/// while CRD recovery keeps failing.
#[tokio::test]
async fn r25_p0_01_crd_watch_410_with_failing_recovery_list_fails_group_closed() {
    const G: &str = "r25p01.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    for def in [
        simple_crd(G, "stable", "stableitem", "StableItem"),
        simple_crd(G, "widgets", "widget", "Widget"),
    ] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "stable.r25p01.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r25p01.example.io").await;
    let widgets = GroupVersionResource::new(G, "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.retry_interval = Duration::from_secs(600);
    cfg.filter.exclude(format!("{G}/stable"));
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror with a resolved resource exclusion");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && crd_watch_opened(&proxy)
            && try_get(&target, widgets.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Every recovery CRD LIST fails from now on, and the live CRD watch
    // expires (`410`) instead of delivering `ADDED gadgets`.
    proxy.add_fault(CRD_LIST_PATH, false, usize::MAX, 503);
    proxy.inject_in_stream_410(CRD_LIST_PATH);
    let gadgets = CrdSpecDef {
        group: G,
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadgets))
        .await;
    wait_until(Duration::from_secs(10), || async {
        proxy.injected_410_count() >= 1 && proxy.fault_hits() >= 2
    })
    .await;

    let widget_posts = || {
        tgt_proxy
            .non_get_requests()
            .iter()
            .filter(|r| r.starts_with(&format!("POST /apis/{G}/v1/namespaces/default/widgets")))
            .count()
    };
    let posts_before = widget_posts();
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        widget_posts(),
        posts_before,
        "no Widget may be written while CRD recovery fails: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        try_get(&target, widgets, Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must not mirror under the obsolete resolved filter"
    );

    proxy.clear_faults();
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R25 P0-2: `retry_pending`'s CRD LIST is delivered STALE — it still lists
/// source CRD `gadgets` serving `stable`, deleted on source before the
/// response was released — while the target serves `gadgets` only at `v1`.
/// Topology reconciliation resolves `--exclude-gvr g --include-gvr g/stable`
/// from LIVE state only, so the whole-group inclusion is never restored: the
/// target Gadget dependent stays protected and its core owner's deletion is
/// held (while the next retry LIST is held open for 4 s).
#[tokio::test]
async fn r25_p0_02_stale_retry_list_never_restores_vanished_two_part_inclusion() {
    const G: &str = "r25p02.example.io";
    const U: &str = "r25p02u.example.io";
    const GADGETS: &str = "gadgets.r25p02.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Target-only legacy `gadgets` CRD serving `v1` (never `stable`).
    let _ = target
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "gadgets", "gadget", "Gadget")),
        )
        .await;
    let _ = wait_crd_established_on(&target, GADGETS).await;
    let _ = create_cm(&source, "default", "owner-a", json!({})).await;
    // An unrelated source group whose discovery keeps failing: the pending
    // discovery failure keeps `retry_pending` running on every retry tick.
    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(U, "things", "thing", "Thing")),
        )
        .await;
    let _ = wait_crd_established_on(&source, "things.r25p02u.example.io").await;
    proxy.add_fault(&format!("/apis/{U}/v1"), false, usize::MAX, 503);

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.retry_interval = Duration::from_millis(200);
    // `retry_pending` lists CRDs with `limit=37`; the filter catalog with
    // `limit=500`.
    cfg.list_page_limit = 37;
    cfg.filter.exclude(G);
    cfg.filter.include(format!("{G}/stable"));
    cfg.target_isolation = rk_shadow_mirror::TargetIsolation::ExclusivePassive;
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    wait_until(Duration::from_secs(15), || async {
        crd_watch_opened(&proxy)
            && try_get(&target, cms.clone(), Some("default"), "owner-a")
                .await
                .is_some()
    })
    .await;
    seed_target_dependent(&target, G, "gadgets", "Gadget", "dep-a", "owner-a").await;

    // The control loop learns about source CRDs ONLY through retry LISTs.
    proxy.hold_watch(CRD_LIST_PATH);
    let stable_gadgets = CrdSpecDef {
        group: G,
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&stable_gadgets))
        .await;
    let _ = wait_crd_established_on(&source, GADGETS).await;
    proxy.delay_next_list_query(CRD_LIST_PATH, "limit=37", Duration::from_millis(2500));
    wait_until(Duration::from_secs(10), || async {
        proxy.delay_started() >= 1
    })
    .await;
    // The retry's own topology refresh reads the catalog LIST at once; the
    // NEXT retry LIST is held for 4 s (the window checked below).
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, false, Duration::ZERO);
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, false, Duration::from_secs(4));
    source.delete(crd_gvr_t(), None, GADGETS).await;
    wait_source_crd_gone(&source, GADGETS).await;
    assert_eq!(proxy.delay_done(), 0, "the delivered retry LIST is stale");

    wait_until(Duration::from_secs(15), || async {
        proxy.delay_done() >= 1 && proxy.pre_delay_started() >= 2
    })
    .await;
    assert_owner_delete_held(&source, &target, &tgt_proxy, "owner-a", "stale retry LIST").await;
    assert!(
        proxy.pre_delay_done() < 2,
        "the window must still be open during the check"
    );

    proxy.release_watch();
    proxy.clear_faults();
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// Adds label `r25=changed` to `<gvr>/default/<name>` on `cluster`.
async fn relabel(cluster: &TestCluster, gvr: GroupVersionResource, name: &str) {
    let mut obj = cluster
        .get_json(gvr.clone(), Some("default"), name)
        .await
        .expect("object to relabel");
    set_nested(&mut obj, "metadata", "labels", json!({"r25": "changed"}));
    let _ = cluster.update_json(gvr, Some("default"), name, &obj).await;
}

/// R25 P0-3: a live CRD upsert publishes its two-part group invalidation and
/// the global epoch bump as ONE fenced publication. A sibling `gizmos` PUT
/// (no epoch pin) issued while the upsert's publication waits behind an
/// in-flight `widgets` PUT is queued behind it and then fails closed — it is
/// never dispatched under the obsolete whole-group inclusion.
#[tokio::test]
async fn r25_p0_03_upsert_publishes_invalidation_and_epoch_atomically() {
    const G: &str = "r25p03.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let stable_def =
        |plural: &'static str, singular: &'static str, kind: &'static str| CrdSpecDef {
            group: G,
            plural,
            singular,
            kind,
            scope: "Namespaced",
            versions: &[("stable", true)],
            has_status: false,
        };
    for def in [
        stable_def("widgets", "widget", "Widget"),
        stable_def("gizmos", "gizmo", "Gizmo"),
    ] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "widgets.r25p03.example.io").await;
    let _ = wait_crd_established_on(&source, "gizmos.r25p03.example.io").await;
    let widgets = GroupVersionResource::new(G, "stable", "widgets");
    let gizmos = GroupVersionResource::new(G, "stable", "gizmos");
    let stable_cr = |kind: &str, name: &str| {
        let mut body = cr_body(G, kind, name, &json!({}));
        set_field(&mut body, "apiVersion", json!(format!("{G}/stable")));
        body
    };
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &stable_cr("Widget", "w1"),
    )
    .await;
    let _ = create_eventually(
        &source,
        gizmos.clone(),
        Some("default"),
        &stable_cr("Gizmo", "g1"),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.retry_interval = Duration::from_secs(600);
    cfg.filter.exclude(G);
    cfg.filter.include(format!("{G}/stable"));
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror with a whole-group inclusion");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && try_get(&target, widgets.clone(), Some("default"), "w1")
                .await
                .is_some()
            && try_get(&target, gizmos.clone(), Some("default"), "g1")
                .await
                .is_some()
    })
    .await;

    // 1. A `widgets` PUT is in flight (holding the dispatch fence's read
    //    guard), paused at the target.
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    tgt_proxy.before_next(
        Method::PUT,
        &format!("/apis/{G}/stable/namespaces/default/widgets/w1"),
        pause_hook(&entered, &resume),
    );
    relabel(&source, widgets.clone(), "w1").await;
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("the widgets PUT reaches the target");

    // 2. A CRD making `stable` ambiguous (plural `stable`) arrives: the
    //    upsert's first publication waits for the in-flight PUT.
    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "stable", "stableitem", "StableItem")),
        )
        .await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    // 3. A sibling `gizmos` PUT queues behind that pending publication.
    relabel(&source, gizmos.clone(), "g1").await;
    tokio::time::sleep(Duration::from_millis(800)).await;

    // 4. Release the in-flight PUT: the queued gizmos PUT must observe the
    //    invalidated group, never the obsolete inclusion.
    resume.notify_one();
    tokio::time::sleep(Duration::from_millis(2000)).await;
    assert!(
        !sent_write(
            &tgt_proxy,
            &format!("PUT /apis/{G}/stable/namespaces/default/gizmos/g1")
        ),
        "the queued sibling gizmos PUT ran between the epoch bump and the invalidation: {:?}",
        tgt_proxy.non_get_requests()
    );
    let tgt_g1 = target
        .get_json(gizmos, Some("default"), "g1")
        .await
        .expect("target gizmo");
    assert!(
        tgt_g1.pointer("/metadata/labels/r25").is_none(),
        "target gizmo must keep its pre-invalidation content: {tgt_g1}"
    );

    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R25 P1-5: a delayed CRD relist LIST still lists source CRD `gadgets`,
/// deleted on source before the response is released. With no target
/// `gadgets` CRD and no retained identity, the mirror re-verifies the CRD on
/// the live source before its `POST` and never resurrects it on target.
#[tokio::test]
async fn r25_p1_05_stale_relist_never_creates_a_vanished_crd_on_target() {
    const G: &str = "r25p15.example.io";
    const GADGETS: &str = "gadgets.r25p15.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.retry_interval = Duration::from_secs(600);
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready() && crd_watch_opened(&proxy)
    })
    .await;

    // The CRD watch expires instead of delivering `ADDED gadgets`; the
    // recovery relist's LIST (listing `gadgets`) is delivered late.
    proxy.delay_next_list(CRD_LIST_PATH, Duration::from_millis(3000));
    proxy.inject_in_stream_410(CRD_LIST_PATH);
    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "gadgets", "gadget", "Gadget")),
        )
        .await;
    wait_until(Duration::from_secs(10), || async {
        proxy.delay_started() >= 1
    })
    .await;
    source.delete(crd_gvr_t(), None, GADGETS).await;
    wait_source_crd_gone(&source, GADGETS).await;
    assert_eq!(proxy.delay_done(), 0, "the delivered relist LIST is stale");

    wait_until(Duration::from_secs(10), || async {
        proxy.delay_done() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(
        !sent_write(&tgt_proxy, &format!("POST {CRD_LIST_PATH}")),
        "a vanished source CRD must never be POSTed onto target: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        target.get_json(crd_gvr_t(), None, GADGETS).await.is_none(),
        "target must not hold a resurrected gadgets CRD"
    );

    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// Removes Pod `<ns>/<name>` straight from `pipeline`'s storage (a
/// finalizer-free terminating Pod finalizing).
fn finalize_pod_in_store(pipeline: &ApiPipeline<MvccCacher>, ns: &str, name: &str) {
    let key = <rk_api_core::Pod as rk_apiserver::ApiKind>::DEF.key(ns, name);
    let _ = pipeline
        .store()
        .txn_sync(rk_store_api::TxnRequest {
            key: Bytes::from(key),
            expect: rk_store_api::ExpectRev::Any,
            op: rk_store_api::WriteOp::Delete,
            return_flags: rk_store_api::TxnReturnFlags::default(),
        })
        .expect("finalize pod in store");
}

/// R25 P1-6: a terminating Pod's `PUT /ephemeralcontainers` stores a
/// CONFLICTING ephemeral container; the follow-up `GET` still observes the
/// Pod (so the conflict routes to replacement), but the Pod finalizes right
/// after that `GET`. The replacement's `DELETE` step then finds it gone
/// (`Ok(false)`) — the stale observation is void: `TargetChanged`, never a
/// re-`CREATE` of the Pod.
#[tokio::test]
async fn r25_p1_06_pod_vanishing_after_followup_get_is_never_recreated() {
    const POD: &str = "/api/v1/namespaces/default/pods/eph-gone";
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers_conflict_persist(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&target, "default").await;

    let seeded = target
        .seed_pod_with_ephemeral_images(
            "eph-gone",
            "tgt-uid-eph-gone",
            "Always",
            Some("src-uid-eph-gone"),
            &[],
        )
        .await;
    let mut held = seeded;
    set_nested(
        &mut held,
        "metadata",
        "finalizers",
        json!(["r25.example.io/hold"]),
    );
    let _ = target
        .update_json(pods.clone(), Some("default"), "eph-gone", &held)
        .await;
    target
        .delete(pods.clone(), Some("default"), "eph-gone")
        .await;
    let existing = target
        .get_json(pods.clone(), Some("default"), "eph-gone")
        .await
        .expect("terminating pod");
    assert!(is_terminating(&existing), "{existing}");

    // Once the `/ephemeralcontainers` PUT is in, the Pod finalizes right
    // AFTER the next (follow-up) GET was answered.
    let st = Arc::clone(&tgt_proxy.state);
    let pipeline = Arc::clone(&target.pipeline);
    tgt_proxy.before_next(
        Method::PUT,
        &format!("{POD}/ephemeralcontainers"),
        Box::new(move || {
            Box::pin(async move {
                let vanish: DeleteHook = Box::new(move || {
                    Box::pin(async move {
                        finalize_pod_in_store(&pipeline, "default", "eph-gone");
                    })
                });
                lock(&st.post_hooks).push((Method::GET, POD.to_owned(), vanish));
            })
        }),
    );

    let mut desired = existing.clone();
    set_nested(
        &mut desired,
        "spec",
        "ephemeralContainers",
        json!([{"name": "dbg", "image": "busybox:1.36"}]),
    );
    let tgt = target_client(&tgt_proxy.url);
    let metrics = rk_shadow_mirror::MirrorMetrics::new();
    let err = tgt
        .apply_object_pinned(
            &pod_resource(),
            &desired,
            rk_shadow_mirror::target::ApplyPin::Observed(&existing),
            &metrics,
        )
        .await
        .expect_err("a Pod that vanished before its replacement DELETE must never converge");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::TargetChanged,
        "{err}"
    );
    assert!(tgt_proxy.hooks_fired() >= 2, "both hooks ran");
    let writes = tgt_proxy.non_get_requests();
    assert!(
        writes
            .iter()
            .any(|r| r.starts_with(&format!("PUT {POD}/ephemeralcontainers"))),
        "the /ephemeralcontainers PUT ran: {writes:?}"
    );
    assert!(
        !writes.iter().any(|r| r.starts_with("POST ")),
        "the vanished Pod must never be re-CREATEd from the stale observation: {writes:?}"
    );
    assert!(
        try_get(&target, pods, Some("default"), "eph-gone")
            .await
            .is_none(),
        "the Pod stays gone"
    );
    tgt_proxy.shutdown().await;
}

/// A `422 Invalid` Status for a dry-run probe Service: `field` causes carrying
/// `cause_msg` (none when `field` is `None`, then `message` stands alone).
fn probe_422(message: &str, causes: &[(&str, &str)]) -> Value {
    let mut status = json!({
        "apiVersion": "v1",
        "kind": "Status",
        "status": "Failure",
        "message": message,
        "reason": "Invalid",
        "code": 422,
        "details": {"kind": "Service"}
    });
    if !causes.is_empty() {
        let list: Vec<Value> = causes
            .iter()
            .map(|(field, msg)| json!({"reason": "FieldValueInvalid", "field": field, "message": msg}))
            .collect();
        set_nested(&mut status, "details", "causes", Value::Array(list));
    }
    status
}

/// Probes `ip` against `tgt` behind a one-shot `422` (`status`).
async fn probe_with(
    tgt_proxy: &SourceTripwireProxy,
    tgt: &TargetClient,
    ip: &str,
    status: Value,
) -> Result<Option<String>, rk_shadow_mirror::MirrorError> {
    tgt_proxy.add_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        1,
        status,
        None,
    );
    tgt.probe_service_cluster_ip("default", ip.parse().expect("probe ip"))
        .await
}

/// R25 P1-7: allocator range evidence must START (index 0) with the exact
/// allocator / field-error prefix — optionally behind the exact
/// `Service "<name>" is invalid: ` Status head. Arbitrary leading policy text
/// ending in `spec.clusterIP: ` is rejected.
#[tokio::test]
async fn r25_p1_07_allocator_range_rejects_leading_policy_text() {
    // R27 P1-6: the reported range genuinely excludes the probed address.
    const RANGE: &str = "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.112.0.0/12";
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let tgt = target_client(&tgt_proxy.url);

    // Astra's exact case: leading policy text before the field path.
    let astra =
        format!("namespace policy for spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}");
    let rejected = [
        astra.clone(),
        format!("xspec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"),
        format!("policy spec.clusterIPs[0]: Invalid value: \"10.96.0.4\": {RANGE}"),
        format!("spec.clusterIP: {RANGE}"),
        format!("Invalid value: \"10.96.0.4\": policy: {RANGE}"),
        format!("Service \"probe\" is invalid: {RANGE}"),
        format!(
            "namespace policy: Service \"probe\" is invalid: spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"
        ),
        format!("Invalid value: \"10.96.0.40\": {RANGE}"),
    ];
    for msg in &rejected {
        assert!(
            probe_with(
                &tgt_proxy,
                &tgt,
                "10.96.0.4",
                probe_422(
                    &format!("Service \"probe\" is invalid: spec.clusterIP: {msg}"),
                    &[("spec.clusterIP", msg.as_str())]
                )
            )
            .await
            .is_err(),
            "cause must NOT be range evidence: {msg}"
        );
    }
    // Status message only (no causes): the head must be exact too.
    for message in [
        format!(
            "namespace policy for Service \"probe\" is invalid: spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"
        ),
        astra,
    ] {
        assert!(
            probe_with(&tgt_proxy, &tgt, "10.96.0.4", probe_422(&message, &[]))
                .await
                .is_err(),
            "status message must NOT be range evidence: {message}"
        );
    }

    let accepted_causes = [
        RANGE.to_owned(),
        format!("Invalid value: \"10.96.0.4\": {RANGE}"),
        format!("spec.clusterIP: Invalid value: \"10.96.0.4\": {RANGE}"),
        format!("spec.clusterIPs[0]: Invalid value: \"10.96.0.4\": {RANGE}"),
    ];
    for msg in &accepted_causes {
        assert!(
            probe_with(
                &tgt_proxy,
                &tgt,
                "10.96.0.4",
                probe_422(
                    "Service \"probe\" is invalid",
                    &[("spec.clusterIP", msg.as_str())]
                )
            )
            .await
            .expect("exact allocator diagnostic classifies cleanly")
            .is_some(),
            "exact allocator cause must be range evidence: {msg}"
        );
    }
    let exact_head = format!(
        "Service \"probe\" is invalid: spec.clusterIPs[0]: Invalid value: \"10.96.0.4\": {RANGE}"
    );
    assert!(
        probe_with(&tgt_proxy, &tgt, "10.96.0.4", probe_422(&exact_head, &[]))
            .await
            .expect("exact status message classifies cleanly")
            .is_some(),
        "exact status message must be range evidence: {exact_head}"
    );
    tgt_proxy.shutdown().await;
}

/// R25 P1-8: the "already allocated" acceptance (`Ok(None)`: the address is
/// inside the target's range) requires the exact allocator diagnostic for the
/// PROBED address. A diagnostic for another IP (`10.96.0.99` while probing
/// `10.96.0.4`), leading policy text, trailing text, or an additional
/// non-allocator cause is NOT evidence.
#[tokio::test]
async fn r25_p1_08_already_allocated_requires_the_exact_probed_ip() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let tgt = target_client(&tgt_proxy.url);
    let taken = |ip: &str| format!("failed to allocate IP {ip}: provided IP is already allocated");

    // Astra's exact case: `.99` reported while probing `.4`.
    let astra = format!("Invalid value: \"10.96.0.4\": {}", taken("10.96.0.99"));
    let rejected: Vec<(String, Vec<(&str, String)>)> = vec![
        (astra.clone(), vec![("spec.clusterIP", astra.clone())]),
        (
            taken("10.96.0.99"),
            vec![("spec.clusterIP", taken("10.96.0.99"))],
        ),
        (
            String::new(),
            vec![(
                "spec.clusterIP",
                format!("namespace policy: {}", taken("10.96.0.4")),
            )],
        ),
        (
            String::new(),
            vec![(
                "spec.clusterIP",
                format!("{} by namespace policy", taken("10.96.0.4")),
            )],
        ),
        (
            String::new(),
            vec![(
                "spec.clusterIP",
                format!("Invalid value: \"10.96.0.40\": {}", taken("10.96.0.40")),
            )],
        ),
        (
            String::new(),
            vec![
                ("spec.clusterIP", taken("10.96.0.4")),
                (
                    "metadata.labels",
                    "Invalid value: \"x\": namespace policy".to_owned(),
                ),
            ],
        ),
        (
            String::new(),
            vec![("spec.ports[0].nodePort", taken("10.96.0.4"))],
        ),
    ];
    for (head, causes) in &rejected {
        let causes: Vec<(&str, &str)> = causes.iter().map(|(f, m)| (*f, m.as_str())).collect();
        let message = if head.is_empty() {
            "Service \"probe\" is invalid".to_owned()
        } else {
            format!("Service \"probe\" is invalid: spec.clusterIP: {head}")
        };
        assert!(
            probe_with(&tgt_proxy, &tgt, "10.96.0.4", probe_422(&message, &causes))
                .await
                .is_err(),
            "must NOT certify 10.96.0.4 as accepted: {causes:?}"
        );
    }
    // Status message only: another address / leading policy text.
    for message in [
        format!("Service \"probe\" is invalid: spec.clusterIP: {astra}"),
        format!(
            "namespace policy for spec.clusterIP: Invalid value: \"10.96.0.4\": {}",
            taken("10.96.0.4")
        ),
    ] {
        assert!(
            probe_with(&tgt_proxy, &tgt, "10.96.0.4", probe_422(&message, &[]))
                .await
                .is_err(),
            "status message must NOT certify 10.96.0.4: {message}"
        );
    }

    let exact = format!("Invalid value: \"10.96.0.4\": {}", taken("10.96.0.4"));
    for causes in [
        vec![("spec.clusterIP", exact.as_str())],
        vec![("spec.clusterIPs[0]", exact.as_str())],
        vec![
            ("spec.clusterIP", exact.as_str()),
            ("spec.clusterIPs[0]", exact.as_str()),
        ],
    ] {
        assert!(
            probe_with(
                &tgt_proxy,
                &tgt,
                "10.96.0.4",
                probe_422("Service \"probe\" is invalid", &causes)
            )
            .await
            .expect("exact already-allocated diagnostic classifies cleanly")
            .is_none(),
            "exact already-allocated diagnostic certifies the probed address: {causes:?}"
        );
    }
    let exact_head = format!("Service \"probe\" is invalid: spec.clusterIP: {exact}");
    assert!(
        probe_with(&tgt_proxy, &tgt, "10.96.0.4", probe_422(&exact_head, &[]))
            .await
            .expect("exact status message classifies cleanly")
            .is_none(),
        "exact already-allocated status message certifies the probed address"
    );
    tgt_proxy.shutdown().await;
}

// R26 ----------------------------------------------------------------------

/// R26 P0-2: when `retry_pending` obtains a CRD list containing a two-part
/// group and the subsequent catalog read (`GET /apis`) stalls, conservative
/// invalidation is published BEFORE awaiting discovery so sibling writers
/// cannot dispatch any writes under the obsolete resolved filter during the
/// stall.
#[tokio::test]
async fn r26_p0_02_retry_pending_invalidates_touched_groups_before_stalled_catalog() {
    const G: &str = "r26p02.example.io";
    const U: &str = "r26p02u.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    for def in [
        simple_crd(G, "stable", "stableitem", "StableItem"),
        simple_crd(G, "widgets", "widget", "Widget"),
        simple_crd(U, "things", "thing", "Thing"),
    ] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "stable.r26p02.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r26p02.example.io").await;
    let _ = wait_crd_established_on(&source, "things.r26p02u.example.io").await;
    // Keep an unrelated discovery failure pending so `retry_pending` ticks.
    proxy.add_fault(&format!("/apis/{U}/v1"), false, usize::MAX, 503);

    let widgets = GroupVersionResource::new(G, "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w1", &json!({})),
    )
    .await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.retry_interval = Duration::from_millis(200);
    cfg.list_page_limit = 37;
    cfg.filter.exclude(format!("{G}/stable"));
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    wait_until(Duration::from_secs(15), || async {
        crd_watch_opened(&proxy)
            && try_get(&target, widgets.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // Hold the CRD watch so the control loop learns about `gadgets` ONLY via
    // `retry_pending`'s CRD LIST (`limit=37`).
    proxy.hold_watch(CRD_LIST_PATH);
    let gadgets = CrdSpecDef {
        group: G,
        plural: "gadgets",
        singular: "gadget",
        kind: "Gadget",
        scope: "Namespaced",
        versions: &[("stable", true)],
        has_status: false,
    };
    let _ = source
        .create_json(crd_gvr_t(), None, &build_crd_json(&gadgets))
        .await;
    let _ = wait_crd_established_on(&source, "gadgets.r26p02.example.io").await;

    // Catch the next `retry_pending` CRD LIST (after `gadgets` exists) and
    // stall the immediately following catalog read (`GET /apis`).
    proxy.delay_next_list_query(CRD_LIST_PATH, "limit=37", Duration::from_millis(80));
    wait_until(Duration::from_secs(10), || async {
        proxy.delay_started() >= 1
    })
    .await;
    let entered = Arc::new(tokio::sync::Notify::new());
    let resume = Arc::new(tokio::sync::Notify::new());
    proxy.before_next(Method::GET, "/apis", pause_hook(&entered, &resume));
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("catalog read entered stall right after retry CRD list");

    let widget_posts = || {
        tgt_proxy
            .non_get_requests()
            .iter()
            .filter(|r| r.starts_with(&format!("POST /apis/{G}/v1/namespaces/default/widgets")))
            .count()
    };
    let posts_before = widget_posts();
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        widget_posts(),
        posts_before,
        "zero target Widget writes may occur while catalog read is stalled after retry CRD list: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        try_get(&target, widgets, Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must not mirror during the stalled catalog read"
    );

    resume.notify_one();
    proxy.release_watch();
    proxy.clear_faults();
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R26 P1-3: on a CRD provenance retry (`attempt > 0`), if the source CRD is
/// deleted while the retry's target `GET` is stalled (and target returns
/// `404`), the mirror re-verifies the source UID immediately before `POST`
/// dispatch and issues ZERO CRD `POST`s.
#[tokio::test]
async fn r26_p1_03_stalled_retry_target_get_with_source_delete_never_posts_crd() {
    const G: &str = "r26p13.example.io";
    const GADGETS: &str = "gadgets.r26p13.example.io";
    let gadgets_path = format!("{CRD_LIST_PATH}/{GADGETS}");
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "gadgets", "gadget", "Gadget")),
        )
        .await;
    let _ = wait_crd_established_on(&source, GADGETS).await;

    let mut cfg = fast_cfg();
    cfg.reconcile_interval = None;
    cfg.retry_interval = Duration::from_secs(600);
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && crd_watch_opened(&proxy)
            && target.get_json(crd_gvr_t(), None, GADGETS).await.is_some()
    })
    .await;

    // Remove the target CRD directly so the next live source event hits
    // `attempt == 0` -> `evict_vanished_retained_crd` -> `continue` into
    // `attempt == 1` (retry) with ZERO POSTs on attempt 0.
    target.delete(crd_gvr_t(), None, GADGETS).await;
    wait_source_crd_gone(&target, GADGETS).await;

    let crd_posts = || {
        tgt_proxy
            .non_get_requests()
            .iter()
            .filter(|r| r.starts_with(&format!("POST {CRD_LIST_PATH}")))
            .count()
    };
    let posts_before = crd_posts();

    // Hook #1 (attempt 0 target GET): pass through (`404` triggers eviction + retry).
    tgt_proxy.before_next(Method::GET, &gadgets_path, Box::new(|| Box::pin(async {})));
    // Hook #2 (attempt 1 retry target GET — AFTER attempt 1's top-of-loop
    // `source_is_current` already succeeded!): stall and delete the source CRD
    // concurrently before target `GET` returns `404`.
    let src_admin = source.admin.clone();
    tgt_proxy.before_next(
        Method::GET,
        &gadgets_path,
        Box::new(move || {
            Box::pin(async move {
                let crd_ref = obj_ref(crd_gvr_t(), None, GADGETS);
                let _ = src_admin
                    .delete(
                        &RequestContext::default(),
                        &crd_ref,
                        &DeleteOptions::default(),
                    )
                    .await
                    .expect("delete source CRD during stalled retry target GET");
                wait_until(Duration::from_secs(10), || {
                    let admin = src_admin.clone();
                    let r = crd_ref.clone();
                    async move {
                        admin
                            .get(&RequestContext::default(), &r, &GetOptions::default())
                            .await
                            .is_err()
                    }
                })
                .await;
            })
        }),
    );

    // Trigger live CRD `MODIFIED` on `gadgets`.
    let mut src_crd = source
        .get_json(crd_gvr_t(), None, GADGETS)
        .await
        .expect("source gadgets CRD");
    set_nested(&mut src_crd, "metadata", "labels", json!({"r26": "retry"}));
    let _ = source
        .update_json(crd_gvr_t(), None, GADGETS, &src_crd)
        .await;

    wait_until(Duration::from_secs(10), || async {
        tgt_proxy.hooks_fired() >= 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(
        crd_posts(),
        posts_before,
        "zero CRD POSTs may follow a stalled retry target GET with concurrent source deletion: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        target.get_json(crd_gvr_t(), None, GADGETS).await.is_none(),
        "vanished source CRD must never be recreated on target"
    );

    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R26 P1-4 (engine-level): when BOTH source and target Pods finalize during
/// `replace_incarnation` (after `/ephemeralcontainers` conflict + follow-up
/// `GET`), `mirror_object`'s `TargetChanged` retry re-checks the live source
/// before creating from the absent target (`404`) and issues ZERO Pod `POST`s.
#[tokio::test]
async fn r26_p1_04_engine_never_recreates_pod_finalized_during_replacement() {
    const POD: &str = "/api/v1/namespaces/default/pods/eph-eng";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers_conflict_persist(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Seed a terminating source Pod carrying an ephemeral container, and a
    // matching terminating target Pod without it so `MirrorEngine` runs
    // `PUT /ephemeralcontainers` -> conflict -> follow-up GET -> replacement.
    let mut src_pod = source
        .seed_pod_with_ephemeral_images(
            "eph-eng",
            "src-uid-eph-eng",
            "Always",
            None,
            &[("dbg", "busybox:1.36")],
        )
        .await;
    set_nested(
        &mut src_pod,
        "metadata",
        "finalizers",
        json!(["r26.example.io/hold"]),
    );
    let _ = source
        .update_json(pods.clone(), Some("default"), "eph-eng", &src_pod)
        .await;
    source
        .delete(pods.clone(), Some("default"), "eph-eng")
        .await;
    let src_now = source
        .get_json(pods.clone(), Some("default"), "eph-eng")
        .await
        .expect("terminating source pod");
    assert!(is_terminating(&src_now), "{src_now}");
    assert_eq!(
        src_now
            .pointer("/spec/ephemeralContainers/0/name")
            .and_then(Value::as_str),
        Some("dbg"),
        "source pod retains its ephemeral container: {src_now}"
    );

    let mut tgt_pod = target
        .seed_pod_with_ephemeral_images(
            "eph-eng",
            "tgt-uid-eph-eng",
            "Always",
            Some("src-uid-eph-eng"),
            &[],
        )
        .await;
    set_nested(
        &mut tgt_pod,
        "metadata",
        "finalizers",
        json!(["r26.example.io/hold"]),
    );
    let _ = target
        .update_json(pods.clone(), Some("default"), "eph-eng", &tgt_pod)
        .await;
    target
        .delete(pods.clone(), Some("default"), "eph-eng")
        .await;

    // Once the engine's `/ephemeralcontainers` PUT runs, finalize BOTH Pods
    // right AFTER the follow-up GET returns (so `replace_incarnation` hits
    // `TargetChanged` and `mirror_object` retries into a 404 target).
    let st = Arc::clone(&tgt_proxy.state);
    let src_pipeline = Arc::clone(&source.pipeline);
    let tgt_pipeline = Arc::clone(&target.pipeline);
    tgt_proxy.before_next(
        Method::PUT,
        &format!("{POD}/ephemeralcontainers"),
        Box::new(move || {
            Box::pin(async move {
                let vanish: DeleteHook = Box::new(move || {
                    Box::pin(async move {
                        finalize_pod_in_store(&src_pipeline, "default", "eph-eng");
                        finalize_pod_in_store(&tgt_pipeline, "default", "eph-eng");
                    })
                });
                lock(&st.post_hooks).push((Method::GET, POD.to_owned(), vanish));
            })
        }),
    );

    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("engine sync_once completes cleanly when both Pods finalize");

    assert!(
        tgt_proxy.hooks_fired() >= 2,
        "both PUT and follow-up GET hooks must have fired"
    );
    let writes = tgt_proxy.non_get_requests();
    let put_idx = writes
        .iter()
        .position(|r| r.starts_with(&format!("PUT {POD}/ephemeralcontainers")))
        .unwrap_or_else(|| panic!("the /ephemeralcontainers PUT ran: {writes:?}"));
    assert!(
        !writes[put_idx + 1..]
            .iter()
            .any(|r| r.starts_with("POST /api/v1/namespaces/default/pods")),
        "zero Pod POSTs may follow /ephemeralcontainers when both Pods finalize during replace_incarnation: {writes:?}"
    );
    assert!(
        try_get(&target, pods, Some("default"), "eph-eng")
            .await
            .is_none(),
        "finalized Pod must never be recreated on target"
    );

    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R26 P1-5: structured field validation accepts ONLY exact `spec.clusterIP`
/// or `spec.clusterIPs[<digits>]` (rejecting suffixes like
/// `spec.clusterIPs[0].policy`), and message-only Statuses without causes
/// MUST explicitly name a ClusterIP field.
#[tokio::test]
async fn r26_p1_05_already_allocated_requires_exact_cluster_ip_field() {
    let target = TestCluster::start().await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&target, "default").await;
    let tgt = target_client(&tgt_proxy.url);
    const TAKEN: &str = "failed to allocate IP 10.96.0.4: provided IP is already allocated";
    const RANGE: &str = "failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12";

    // Structured causes with trailing suffix or malformed index -> rejected.
    for bad_field in [
        "spec.clusterIPs[0].policy",
        "spec.clusterIPs",
        "spec.clusterIPs[]",
        "spec.clusterIPs[0][1]",
        "spec.clusterIP.policy",
    ] {
        assert!(
            probe_with(
                &tgt_proxy,
                &tgt,
                "10.96.0.4",
                probe_422("Service \"probe\" is invalid", &[(bad_field, TAKEN)]),
            )
            .await
            .is_err(),
            "already-allocated must reject invalid field path {bad_field:?}"
        );
        assert!(
            probe_with(
                &tgt_proxy,
                &tgt,
                "10.96.0.4",
                probe_422("Service \"probe\" is invalid", &[(bad_field, RANGE)]),
            )
            .await
            .is_err(),
            "range rejection must reject invalid field path {bad_field:?}"
        );
    }

    // Message-only Status (no causes) without an explicit ClusterIP field -> rejected.
    for bare in [
        TAKEN.to_owned(),
        format!("Invalid value: \"10.96.0.4\": {TAKEN}"),
        format!("Service \"probe\" is invalid: {TAKEN}"),
        format!("spec.clusterIPs[0].policy: Invalid value: \"10.96.0.4\": {TAKEN}"),
    ] {
        assert!(
            probe_with(&tgt_proxy, &tgt, "10.96.0.4", probe_422(&bare, &[]))
                .await
                .is_err(),
            "message-only already-allocated without exact ClusterIP field must be rejected: {bare}"
        );
    }

    // Message-only Status WITH an explicit exact ClusterIP field -> accepted.
    assert!(
        probe_with(
            &tgt_proxy,
            &tgt,
            "10.96.0.4",
            probe_422(
                &format!("spec.clusterIPs[0]: Invalid value: \"10.96.0.4\": {TAKEN}"),
                &[],
            ),
        )
        .await
        .expect("explicit ClusterIP field message classifies cleanly")
        .is_none(),
        "explicit spec.clusterIPs[0] already-allocated message certifies 10.96.0.4"
    );
    tgt_proxy.shutdown().await;
}

/// R26 P1-6: a contradictory `422` reporting BOTH `"already allocated"` and
/// `"out of range"` for the same predecessor IP is rejected as inconclusive
/// and leaves `default/kubernetes`'s bootstrap address unverified.
#[tokio::test]
async fn r26_p1_06_contradictory_allocator_causes_leave_bootstrap_address_unverified() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await; // default 10.96.0.0/12; no default/kubernetes
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let services = GroupVersionResource::core_v1("services");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;

    // Source has `default/kubernetes` at non-boundary IP `10.96.0.5`.
    let _ = source
        .create_json(
            services.clone(),
            Some("default"),
            &service_body("kubernetes", "10.96.0.5", 443),
        )
        .await;

    let contradictory_422 = probe_422(
        "Service \"probe\" is invalid",
        &[
            (
                "spec.clusterIP",
                "Invalid value: \"10.96.0.4\": failed to allocate IP 10.96.0.4: provided IP is already allocated",
            ),
            (
                "spec.clusterIPs[0]",
                "Invalid value: \"10.96.0.4\": failed to allocate IP 10.96.0.4: provided IP is not in the valid range. The range of valid IPs is 10.96.0.0/12",
            ),
        ],
    );

    // Direct probe check: contradictory causes must be rejected (Err).
    let tgt = target_client(&tgt_proxy.url);
    assert!(
        probe_with(&tgt_proxy, &tgt, "10.96.0.4", contradictory_422.clone())
            .await
            .is_err(),
        "contradictory already-allocated + out-of-range 422 must be rejected as inconclusive"
    );

    // Preflight / engine check: predecessor probe (`10.96.0.4`) returning the
    // contradictory 422 must leave `default/kubernetes` unverified.
    tgt_proxy.add_body_write_fault(
        Method::POST,
        "/api/v1/namespaces/default/services",
        "10.96.0.4",
        usize::MAX,
        contradictory_422,
    );
    let err = MirrorEngine::new(ro_source(&proxy.url), tgt, fast_cfg())
        .sync_once()
        .await
        .expect_err("contradictory predecessor 422 must NOT certify 10.96.0.5");
    assert_eq!(
        err.kind(),
        rk_shadow_mirror::MirrorErrorKind::IncompatibleTarget,
        "{err}"
    );
    assert!(
        try_get(&target, services, Some("default"), "kubernetes")
            .await
            .is_none(),
        "default/kubernetes must remain uncreated when bootstrap address is unverified"
    );

    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// R27 ----------------------------------------------------------------------

/// R27 P0-1: bootstrap could not resolve the CRD phase
/// (`apiextensions.k8s.io/v1` discovery keeps failing); `retry_pending` then
/// recovers it while the first live CRD watch OPEN stalls (4 s). The
/// recovered topology is handed to the post-watch phase: no Widget writer
/// starts — and no Widget is written — before the CRD watch is open.
#[tokio::test]
async fn r27_p0_01_recovered_crd_phase_starts_no_child_writer_before_watch_opens() {
    const G: &str = "r27p01.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "widgets", "widget", "Widget")),
        )
        .await;
    let _ = wait_crd_established_on(&source, "widgets.r27p01.example.io").await;
    let widgets = GroupVersionResource::new(G, "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w1", &json!({})),
    )
    .await;

    proxy.add_fault("/apis/apiextensions.k8s.io/v1", false, usize::MAX, 503);
    let handle = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .start()
    .await
    .expect("start while CRD discovery fails");
    wait_until(Duration::from_secs(10), || async {
        proxy.fault_hits() >= 2
    })
    .await;
    assert!(
        !crd_watch_opened(&proxy),
        "no CRD watch while the CRD phase is unresolved"
    );

    // The first CRD watch open after the recovery stalls for 4 s.
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, true, Duration::from_secs(4));
    proxy.clear_faults();
    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_started() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        proxy.pre_delay_done(),
        0,
        "the window must still be open during the check"
    );
    assert!(
        !sent_write(
            &tgt_proxy,
            &format!("POST /apis/{G}/v1/namespaces/default/widgets")
        ),
        "no Widget write before the recovered CRD phase's watch is open: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        !handle.watched_resources().iter().any(|r| r.gvr.group == G),
        "no Widget writer may start before the CRD watch is open"
    );
    assert!(
        try_get(&target, widgets.clone(), Some("default"), "w1")
            .await
            .is_none()
    );

    // Once the CRD watch is open, the deferred topology starts the writer.
    wait_until(Duration::from_secs(20), || async {
        try_get(&target, widgets.clone(), Some("default"), "w1")
            .await
            .is_some()
    })
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R27 P0-2: the source CRD becomes terminating (its instance `held` keeps a
/// finalizer) while its target CRD is active and the live CRD watch is DOWN
/// (blackout: the stream is cut and every re-open answers `410`), so the
/// control loop relists again and again without a CRD watch. Those relists
/// defer the terminating-source-CRD work (instance sync, target CRD
/// termination, watcher spawn): the target CRD is never terminated before a
/// CRD watch is open again — and is terminated once one is.
#[tokio::test]
async fn r27_p0_02_relist_without_crd_watch_defers_terminating_source_crd_work() {
    const G: &str = "r27p02.example.io";
    const CRD: &str = "termas.r27p02.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(G, "termas", "terma", "TermA")),
        )
        .await;
    let _ = wait_crd_established_on(&source, CRD).await;
    let termas = GroupVersionResource::new(G, "v1", "termas");
    let _ = create_eventually(
        &source,
        termas.clone(),
        Some("default"),
        &cr_body(
            G,
            "TermA",
            "held",
            &json!({"finalizers": ["example.io/hold"]}),
        ),
    )
    .await;

    let handle = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .start()
    .await
    .expect("start mirror");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && crd_watch_opened(&proxy)
            && try_get(&target, termas.clone(), Some("default"), "held")
                .await
                .is_some()
    })
    .await;
    let tgt_crd = target
        .get_json(crd_gvr_t(), None, CRD)
        .await
        .expect("target CRD");
    assert!(!is_terminating(&tgt_crd), "{tgt_crd}");

    // Lose the CRD watch: the live stream is cut, every re-open is `410`.
    proxy.set_blackout("customresourcedefinitions?");
    wait_until(Duration::from_secs(10), || async {
        proxy.blackout_hits() >= 1
    })
    .await;
    source.delete(crd_gvr_t(), None, CRD).await;
    wait_until(Duration::from_secs(10), || async {
        source
            .get_json(crd_gvr_t(), None, CRD)
            .await
            .is_some_and(|c| is_terminating(&c))
    })
    .await;
    // Several relist + failed watch-open rounds see the terminating source CRD.
    let opens = proxy.injected_410_count();
    wait_until(Duration::from_secs(10), || async {
        proxy.injected_410_count() >= opens + 3
    })
    .await;
    assert!(
        !sent_write(&tgt_proxy, &format!("DELETE {CRD_LIST_PATH}/{CRD}")),
        "no target CRD termination while the CRD watch is down: {:?}",
        tgt_proxy.non_get_requests()
    );
    let tgt_now = target
        .get_json(crd_gvr_t(), None, CRD)
        .await
        .expect("target CRD");
    assert!(
        !is_terminating(&tgt_now),
        "the target CRD stays active while the CRD watch is down: {tgt_now}"
    );
    assert_eq!(uid_of(&tgt_now), uid_of(&tgt_crd));

    // A CRD watch opens again: the deferred work terminates the target CRD.
    proxy.clear_blackout();
    wait_until(Duration::from_secs(20), || async {
        target
            .get_json(crd_gvr_t(), None, CRD)
            .await
            .is_some_and(|c| is_terminating(&c))
    })
    .await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R27 P0-3: `--exclude-gvr g/stable` is resolved (plural `stable`). The live
/// CRD watch ends cleanly (server `timeoutSeconds`) and its re-open stalls
/// (4 s). The clean EOF invalidates the two-part group at once; it is
/// re-resolved only after the replacement watch is open: sibling Widget `w2`,
/// created during the stalled re-open, is never written before that — then
/// it is mirrored.
#[tokio::test]
async fn r27_p0_03_clean_crd_watch_eof_fails_two_part_group_closed_until_reopen() {
    const G: &str = "r27p03.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    for def in [
        simple_crd(G, "stable", "stableitem", "StableItem"),
        simple_crd(G, "widgets", "widget", "Widget"),
    ] {
        let _ = source
            .create_json(crd_gvr_t(), None, &build_crd_json(&def))
            .await;
    }
    let _ = wait_crd_established_on(&source, "stable.r27p03.example.io").await;
    let _ = wait_crd_established_on(&source, "widgets.r27p03.example.io").await;
    let widgets = GroupVersionResource::new(G, "v1", "widgets");
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w1", &json!({})),
    )
    .await;

    // `fast_cfg`: the CRD watch ends cleanly every second.
    let mut cfg = fast_cfg();
    cfg.filter.exclude(format!("{G}/stable"));
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror with a resolved resource exclusion");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && crd_watch_opened(&proxy)
            && try_get(&target, widgets.clone(), Some("default"), "w1")
                .await
                .is_some()
    })
    .await;

    // The re-open after the next clean EOF stalls for 4 s.
    proxy.pre_delay_next(Method::GET, CRD_LIST_PATH, true, Duration::from_secs(4));
    wait_until(Duration::from_secs(10), || async {
        proxy.pre_delay_started() >= 1
    })
    .await;
    let widget_posts = || {
        tgt_proxy
            .non_get_requests()
            .iter()
            .filter(|r| r.starts_with(&format!("POST /apis/{G}/v1/namespaces/default/widgets")))
            .count()
    };
    let posts_before = widget_posts();
    let _ = create_eventually(
        &source,
        widgets.clone(),
        Some("default"),
        &cr_body(G, "Widget", "w2", &json!({})),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        proxy.pre_delay_done(),
        0,
        "the window must still be open during the check"
    );
    assert_eq!(
        widget_posts(),
        posts_before,
        "no Widget write while the CRD watch re-open is stalled: {:?}",
        tgt_proxy.non_get_requests()
    );
    assert!(
        try_get(&target, widgets.clone(), Some("default"), "w2")
            .await
            .is_none(),
        "sibling Widget w2 must not mirror under the obsolete resolution"
    );

    // Re-resolved once the replacement watch is open: `w2` is mirrored.
    wait_until(Duration::from_secs(20), || async {
        try_get(&target, widgets.clone(), Some("default"), "w2")
            .await
            .is_some()
    })
    .await;
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R27 P1-1: a stale target Pod incarnation (annotated with an OLD source
/// uid) is replaced; its target `DELETE` succeeds and the source Pod
/// finalizes during that `DELETE`. `replace_incarnation` re-verifies the
/// source uid under the dispatch fence before `create_staged`: ZERO Pod
/// `POST`s, and the finalized Pod is never recreated on target.
#[tokio::test]
async fn r27_p1_01_replacement_never_recreates_pod_finalized_during_target_delete() {
    const POD: &str = "/api/v1/namespaces/default/pods/repl-pod";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    let pods = GroupVersionResource::core_v1("pods");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_images("repl-pod", "src-uid-repl-new", "Always", None, &[])
        .await;
    let _ = target
        .seed_pod_with_ephemeral_images(
            "repl-pod",
            "tgt-uid-repl-old",
            "Always",
            Some("src-uid-repl-old"),
            &[],
        )
        .await;

    // The source Pod finalizes while the replacement's target DELETE runs.
    let src_pipeline = Arc::clone(&source.pipeline);
    tgt_proxy.after_next(
        Method::DELETE,
        POD,
        Box::new(move || {
            Box::pin(async move {
                finalize_pod_in_store(&src_pipeline, "default", "repl-pod");
            })
        }),
    );

    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("sync_once completes cleanly when the source Pod finalizes");

    assert!(tgt_proxy.hooks_fired() >= 1, "the replacement DELETE ran");
    let writes = tgt_proxy.non_get_requests();
    let del_idx = writes
        .iter()
        .position(|r| r.starts_with(&format!("DELETE {POD}")))
        .unwrap_or_else(|| panic!("the replacement DELETE ran: {writes:?}"));
    assert!(
        !writes[del_idx + 1..]
            .iter()
            .any(|r| r.starts_with("POST /api/v1/namespaces/default/pods")),
        "zero Pod POSTs may follow a replacement DELETE during which the source Pod finalized: {writes:?}"
    );
    assert!(
        try_get(&target, pods, Some("default"), "repl-pod")
            .await
            .is_none(),
        "finalized Pod must never be recreated on target"
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R27 P1-3: `--once`. ConfigMap `dep-cm` is owned by Pod `eph-own` and is
/// mirrored with its owner reference translated to the target Pod's uid.
/// The Pod then needs replacement (`/ephemeralcontainers` conflict) and the
/// source Pod finalizes during the replacement `DELETE`. The both-absent
/// convergence evicts the finalized owner's cached mapping and routes the
/// dependent repair, so `--once` re-mirrors `dep-cm` without the dead target
/// owner uid before it finishes.
#[tokio::test]
async fn r27_p1_03_once_repairs_dependent_of_pod_finalized_during_replacement() {
    const POD: &str = "/api/v1/namespaces/default/pods/eph-own";
    const TGT_POD_UID: &str = "tgt-uid-eph-own";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    tgt_proxy.serve_ephemeral_containers_conflict_persist(&target);
    let pods = GroupVersionResource::core_v1("pods");
    let cms = GroupVersionResource::core_v1("configmaps");
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    let _ = source
        .seed_pod_with_ephemeral_images(
            "eph-own",
            "src-uid-eph-own",
            "Always",
            None,
            &[("dbg", "busybox:1.36")],
        )
        .await;
    let _ = target
        .seed_pod_with_ephemeral_images(
            "eph-own",
            TGT_POD_UID,
            "Always",
            Some("src-uid-eph-own"),
            &[],
        )
        .await;
    let _ = create_cm(
        &source,
        "default",
        "dep-cm",
        json!({"ownerReferences": [{
            "apiVersion": "v1",
            "kind": "Pod",
            "name": "eph-own",
            "uid": "src-uid-eph-own"
        }]}),
    )
    .await;

    // The dependent is mirrored (owner translated to the live target Pod)
    // BEFORE the replacement DELETE; the source Pod finalizes during it.
    let tgt_admin = target.admin.clone();
    tgt_proxy.before_next(
        Method::DELETE,
        POD,
        Box::new(move || {
            Box::pin(async move {
                let dep = obj_ref(
                    GroupVersionResource::core_v1("configmaps"),
                    Some("default"),
                    "dep-cm",
                );
                wait_until(Duration::from_secs(10), || {
                    let admin = tgt_admin.clone();
                    let dep = dep.clone();
                    async move {
                        admin
                            .get(&RequestContext::default(), &dep, &GetOptions::default())
                            .await
                            .is_ok()
                    }
                })
                .await;
            })
        }),
    );
    let src_pipeline = Arc::clone(&source.pipeline);
    tgt_proxy.after_next(
        Method::DELETE,
        POD,
        Box::new(move || {
            Box::pin(async move {
                finalize_pod_in_store(&src_pipeline, "default", "eph-own");
            })
        }),
    );

    let _ = MirrorEngine::new(
        ro_source(&proxy.url),
        target_client(&tgt_proxy.url),
        fast_cfg(),
    )
    .sync_once()
    .await
    .expect("--once completes cleanly when the owner Pod finalizes");

    assert!(
        tgt_proxy.hooks_fired() >= 2,
        "the replacement DELETE ran (both hooks fired)"
    );
    assert!(
        try_get(&target, pods, Some("default"), "eph-own")
            .await
            .is_none(),
        "finalized Pod must never be recreated on target"
    );
    let dep = target
        .get_json(cms, Some("default"), "dep-cm")
        .await
        .expect("the dependent stays mirrored");
    let owner_uids: Vec<&str> = dep
        .pointer("/metadata/ownerReferences")
        .and_then(Value::as_array)
        .map(|refs| {
            refs.iter()
                .filter_map(|r| r.get("uid").and_then(Value::as_str))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        !owner_uids.contains(&TGT_POD_UID),
        "--once must repair the dependent of the finalized owner (no dead target owner uid): {dep}"
    );
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

/// R27 P1-4: a two-part rule names group `g`, which has NO discovered
/// resources (the target advertises `g/v1`; reading it fails with `503`).
/// A CRD relist's post-watch topology pass records the failed filter refresh
/// and must keep it: the mirror stays unready and the retry timer stays
/// armed (the refresh is re-attempted) instead of the same pass clearing the
/// failure — until the catalog read succeeds again.
#[tokio::test]
async fn r27_p1_04_failed_post_watch_filter_refresh_keeps_readiness_and_retry() {
    const G: &str = "r27p14.example.io";
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let tgt_proxy = SourceTripwireProxy::start_passthrough(&target.url).await;
    const THINGS: &str = "things.r27p14u.example.io";
    let _ = create_ns(&source, "default").await;
    let _ = create_ns(&target, "default").await;
    // An unrelated CRD whose relabel produces the CRD watch frame below.
    let _ = source
        .create_json(
            crd_gvr_t(),
            None,
            &build_crd_json(&simple_crd(
                "r27p14u.example.io",
                "things",
                "thing",
                "Thing",
            )),
        )
        .await;
    let _ = wait_crd_established_on(&source, THINGS).await;

    // No clean CRD watch EOF during the test: only the forced relist runs.
    let mut cfg = fast_cfg();
    cfg.watch_timeout_seconds = Some(300);
    cfg.filter.exclude(format!("{G}/stable"));
    let handle = MirrorEngine::new(ro_source(&proxy.url), target_client(&tgt_proxy.url), cfg)
        .start()
        .await
        .expect("start mirror");
    wait_until(Duration::from_secs(15), || async {
        handle.is_ready()
            && crd_watch_opened(&proxy)
            && target.get_json(crd_gvr_t(), None, THINGS).await.is_some()
    })
    .await;

    // The target now advertises group `g` (no resources anywhere) whose
    // discovery read fails.
    let (status, apis) = http_get_text(&format!("{}/apis", target.url)).await;
    assert_eq!(status, StatusCode::OK, "{apis}");
    let mut apis: Value = serde_json::from_str(&apis).expect("APIGroupList");
    let gv = json!({"groupVersion": format!("{G}/v1"), "version": "v1"});
    apis.get_mut("groups")
        .and_then(Value::as_array_mut)
        .expect("groups")
        .push(json!({"name": G, "versions": [gv.clone()], "preferredVersion": gv}));
    tgt_proxy.set_get_json_override("/apis", apis);
    tgt_proxy.add_fault(&format!("/apis/{G}/v1"), false, usize::MAX, 503);

    // Force a CRD relist: the next CRD watch frame is an in-stream `410`.
    proxy.inject_in_stream_410(CRD_LIST_PATH);
    let mut things = source
        .get_json(crd_gvr_t(), None, THINGS)
        .await
        .expect("source CRD");
    set_nested(&mut things, "metadata", "labels", json!({"r27": "relist"}));
    let _ = source.update_json(crd_gvr_t(), None, THINGS, &things).await;
    wait_until(Duration::from_secs(15), || async {
        proxy.injected_410_count() >= 1 && tgt_proxy.fault_hits() >= 1
    })
    .await;
    let hits = tgt_proxy.fault_hits();
    let deadline = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < deadline {
        assert!(
            !handle.is_ready(),
            "a failed post-watch filter refresh keeps the mirror unready"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        tgt_proxy.fault_hits() > hits,
        "the retry timer stays armed: the filter refresh is re-attempted"
    );

    // The catalog read succeeds again: the retry clears the failure.
    tgt_proxy.clear_faults();
    tgt_proxy.set_get_json_override(
        &format!("/apis/{G}/v1"),
        json!({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": format!("{G}/v1"), "resources": []}),
    );
    wait_until(Duration::from_secs(15), || async { handle.is_ready() }).await;
    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    handle.shutdown().await;
    proxy.shutdown().await;
    tgt_proxy.shutdown().await;
}

// ---------------------------------------------------------------------------
// batch/v1 Jobs: source-uid-bound generated selectors replay with
// `spec.manualSelector: true` (live soak `422` at c26ee3fd)
// ---------------------------------------------------------------------------

/// `value` at JSON `pointer` (`null` when absent).
fn json_at(value: &Value, pointer: &str) -> Value {
    value.pointer(pointer).cloned().unwrap_or(Value::Null)
}

/// A CronJob-spawned Job (selector and template labels generated by the
/// SOURCE apiserver from the SOURCE uid, `manualSelector` unset) mirrors
/// onto a real `rk-apiserver` target without the `422` the target's
/// generated-selector check used to return, keeps its selector and template
/// labels verbatim, verifies with zero drift, is not rewritten by a
/// steady-state reconcile, and takes later spec and `/status` updates.
#[tokio::test]
async fn cronjob_spawned_job_mirrors_with_manual_selector_without_422_or_drift() {
    let source = TestCluster::start().await;
    let target = TestCluster::start().await;
    let proxy = SourceTripwireProxy::start(&source.url).await;
    let _ = create_ns(&source, "ops").await;
    let cj_gvr = GroupVersionResource::new("batch", "v1", "cronjobs");
    let job_gvr = GroupVersionResource::new("batch", "v1", "jobs");
    let name = "backup-29412345";
    let pod_template = json!({
        "metadata": {"labels": {"app": "backup"}},
        "spec": {
            "restartPolicy": "OnFailure",
            "containers": [{"name": "backup", "image": "busybox:1.36", "command": ["true"]}]
        }
    });
    let cron_job = source
        .create_json(
            cj_gvr,
            Some("ops"),
            &json!({
                "apiVersion": "batch/v1",
                "kind": "CronJob",
                "metadata": {"name": "backup", "namespace": "ops"},
                "spec": {
                    "schedule": "0 3 * * *",
                    "jobTemplate": {"spec": {"template": pod_template}}
                }
            }),
        )
        .await;
    // What the CronJob controller POSTs: no selector / manualSelector, so the
    // source apiserver generates both, bound to the SOURCE Job uid.
    let src_job = source
        .create_json(
            job_gvr.clone(),
            Some("ops"),
            &json!({
                "apiVersion": "batch/v1",
                "kind": "Job",
                "metadata": {
                    "name": name,
                    "namespace": "ops",
                    "labels": {"app": "backup"},
                    "annotations": {
                        "batch.kubernetes.io/cronjob-scheduled-timestamp": "2026-12-07T03:00:00Z"
                    },
                    "ownerReferences": [{
                        "apiVersion": "batch/v1",
                        "kind": "CronJob",
                        "name": "backup",
                        "uid": uid_of(&cron_job),
                        "controller": true,
                        "blockOwnerDeletion": true
                    }]
                },
                "spec": {"template": pod_template}
            }),
        )
        .await;
    let src_uid = uid_of(&src_job);
    let selector = json_at(&src_job, "/spec/selector");
    let labels = json_at(&src_job, "/spec/template/metadata/labels");
    let uid_key = "batch.kubernetes.io/controller-uid";
    let match_labels = json_at(&selector, "/matchLabels");
    assert_eq!(match_labels.get(uid_key), Some(&json!(src_uid)));
    for key in ["controller-uid", uid_key] {
        assert_eq!(labels.get(key), Some(&json!(src_uid)), "{key}");
    }
    assert_ne!(json_at(&src_job, "/spec/manualSelector"), json!(true));

    let src_ro = ro_source(&proxy.url);
    let tgt = target_client(&target.url);
    let engine = MirrorEngine::new(src_ro.clone(), tgt.clone(), fast_cfg());
    let _ = engine.sync_once().await.expect("first sync_once");
    let mirrored = target
        .get_json(job_gvr.clone(), Some("ops"), name)
        .await
        .expect("Job mirrored onto the target (no 422)");
    assert_ne!(uid_of(&mirrored), src_uid);
    assert_eq!(json_at(&mirrored, "/spec/manualSelector"), json!(true));
    assert_eq!(json_at(&mirrored, "/spec/selector"), selector);
    let mirrored_labels = json_at(&mirrored, "/spec/template/metadata/labels");
    assert_eq!(mirrored_labels, labels);
    assert_verify_equal(&src_ro, &tgt, "after Job create").await;

    // Steady state: source (manualSelector false) vs target (true) is no
    // drift, so a reconcile pass never rewrites the Job.
    let rv = json_at(&mirrored, "/metadata/resourceVersion");
    let _ = engine.sync_once().await.expect("steady-state sync_once");
    let steady = target
        .get_json(job_gvr.clone(), Some("ops"), name)
        .await
        .expect("Job still mirrored");
    assert_eq!(
        json_at(&steady, "/metadata/resourceVersion"),
        rv,
        "a steady-state reconcile rewrote the Job"
    );

    // Mutable spec update: replays the immutable selector / template and the
    // pinned manualSelector unchanged.
    let mut updated = src_job.clone();
    set_nested(&mut updated, "spec", "activeDeadlineSeconds", json!(600));
    let src_job = source
        .update_json(job_gvr.clone(), Some("ops"), name, &updated)
        .await;
    let _ = engine.sync_once().await.expect("spec-update sync_once");
    let mirrored = target
        .get_json(job_gvr.clone(), Some("ops"), name)
        .await
        .expect("Job after spec update");
    assert_eq!(
        json_at(&mirrored, "/spec/activeDeadlineSeconds"),
        json!(600)
    );
    assert_eq!(json_at(&mirrored, "/spec/manualSelector"), json!(true));
    assert_eq!(json_at(&mirrored, "/spec/selector"), selector);
    assert_verify_equal(&src_ro, &tgt, "after Job spec update").await;

    // `/status` update.
    let mut with_status = src_job.clone();
    let status = json!({"active": 1, "ready": 0, "startTime": "2026-12-07T03:00:01Z"});
    set_field(&mut with_status, "status", status);
    let _ = source
        .update_status_json(job_gvr.clone(), Some("ops"), name, &with_status)
        .await;
    let _ = engine.sync_once().await.expect("status sync_once");
    let mirrored = target
        .get_json(job_gvr, Some("ops"), name)
        .await
        .expect("Job after status update");
    assert_eq!(json_at(&mirrored, "/status/active"), json!(1));
    assert_eq!(json_at(&mirrored, "/spec/manualSelector"), json!(true));
    assert_verify_equal(&src_ro, &tgt, "after Job status update").await;

    assert_eq!(proxy.non_get_violations(), 0, "{:?}", proxy.violations());
    proxy.shutdown().await;
}

/// F-054 (policy 21, shipped binary): a `--source-qps` below
/// `MIN_SOURCE_QPS` (`1e-20`: an interval past `Duration::MAX`; `5e-324`: an
/// infinite one) is a usage error (exit 2, the range in the message), never a
/// pacer panic at startup; the floor itself parses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn f054_binary_refuses_source_qps_below_the_floor_without_panicking() {
    let bin = env!("CARGO_BIN_EXE_rk-shadow-mirror");
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("absent.kubeconfig");
    let run = |qps: &'static str| {
        let missing = missing.clone();
        async move {
            tokio::process::Command::new(bin)
                .arg("--source-kubeconfig")
                .arg(&missing)
                .arg("--target-kubeconfig")
                .arg(&missing)
                .args(["--source-qps", qps])
                .stdin(std::process::Stdio::null())
                .output()
                .await
                .expect("run rk-shadow-mirror")
        }
    };
    for qps in ["1e-20", "5e-324", "0.0009"] {
        let out = run(qps).await;
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{qps}: {stderr}");
        assert!(stderr.contains("--source-qps must be"), "{qps}: {stderr}");
        assert!(!stderr.contains("panicked"), "{qps}: {stderr}");
    }
    // The floor parses; the run then fails later on the absent kubeconfig
    // (not a usage error, not a panic).
    let out = run("0.001").await;
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "{stderr}");
    assert!(!stderr.contains("--source-qps must be"), "{stderr}");
    assert!(!stderr.contains("panicked"), "{stderr}");
}
