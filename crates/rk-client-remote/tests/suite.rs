//! Consolidated integration and contract test suite for `rk-client-remote`.
//!
//! Spins up a real local `hyper` 1.x + `tokio-rustls` (`ring`) HTTP/2 mTLS
//! Kubernetes mock server with certificates minted by `rk-authn::ClusterCa`.

#![forbid(unsafe_code)]
#![allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable
)]

use core::net::{IpAddr, Ipv4Addr, SocketAddr};
use core::time::Duration;
use std::collections::BTreeMap;
use std::fs;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use bytes::Bytes;
use http::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, ETAG, IF_NONE_MATCH,
    RETRY_AFTER, USER_AGENT,
};
use http::{HeaderMap, Method, Request, Response, StatusCode, Version};
use http_body_util::{BodyExt as _, Full};
use hyper::body::{Frame, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use rk_api_authentication::TokenRequest;
use rk_api_autoscaling::Scale;
use rk_api_core::{Binding, ObjectReference, Pod, PodList, PodSpec, PodStatus};
use rk_api_meta::{
    GroupResource, ListMeta, ObjectMeta, PartialObjectMetadata, Status, StatusCause, StatusDetails,
    TypeMeta,
};
use rk_api_policy::Eviction;
use rk_authn::{
    AdminKubeconfig, CaBootstrapConfig, ClusterCa, LeafCertSpec, SystemClock, parse_certificate,
};
use rk_client_api::{
    ClientError, ClientErrorKind, ClientWatchEvent, CollectionRef, ContentFormat, CreateOptions,
    DeleteCollectionOptions, DeleteCollectionResult, DeleteOptions, DeleteResult, EncodedBody,
    GetOptions, GroupVersionKind, GroupVersionResource, Identity, ListOptions, NamespaceScope,
    ObjectRef, PatchBody, PatchOptions, Preconditions, RequestContext, ResourceObject, RkClient,
    Subresource, TraceContext, TransportClient, UpdateOptions, WatchOptions, WatchStream,
};
use rk_client_remote::{
    AGGREGATED_DISCOVERY_ACCEPT, CaTrust, ClientAuth, ClientCertSource, ClientCertValidator,
    ConditionalResponse, INITIAL_EVENTS_END_ANNOTATION, RelistOptions, RemoteClient,
    RemoteClientConfig, TimeoutConfig, TokenSource, WirePreference, decode_kube_message,
    encode_kube_message, relist_and_watch, relist_and_watch_with_options, watch_or_relist,
};
use rk_wire::{
    EventType, write_json_event, write_json_event_raw, write_proto_event, write_proto_event_raw,
};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_rustls::TlsAcceptor;

// ============================================================================
// ResourceObject Adapters over real generated rk-api-* messages + rk-wire
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq)]
struct PodObj(Pod);

impl ResourceObject for PodObj {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("pods")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Pod")
    }
    fn is_namespaced() -> bool {
        true
    }
    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let mut p = self.0.clone();
        p.type_meta = Pod::type_meta();
        encode_kube_message(&p, format)
    }
    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_kube_message::<Pod>(body).map(Self)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct BindingObj(Binding);

impl ResourceObject for BindingObj {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("pods")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::core_v1("Binding")
    }
    fn is_namespaced() -> bool {
        true
    }
    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let mut b = self.0.clone();
        b.type_meta = Binding::type_meta();
        encode_kube_message(&b, format)
    }
    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_kube_message::<Binding>(body).map(Self)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct ScaleObj(Scale);

impl ResourceObject for ScaleObj {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::new("apps", "v1", "deployments")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new("autoscaling", "v1", "Scale")
    }
    fn is_namespaced() -> bool {
        true
    }
    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let mut s = self.0.clone();
        s.type_meta = TypeMeta::new("autoscaling/v1", "Scale");
        encode_kube_message(&s, format)
    }
    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_kube_message::<Scale>(body).map(Self)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct EvictionObj(Eviction);

impl ResourceObject for EvictionObj {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("pods")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new("policy", "v1", "Eviction")
    }
    fn is_namespaced() -> bool {
        true
    }
    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let mut e = self.0.clone();
        e.type_meta = TypeMeta::new("policy/v1", "Eviction");
        encode_kube_message(&e, format)
    }
    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_kube_message::<Eviction>(body).map(Self)
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct TokenRequestObj(TokenRequest);

impl ResourceObject for TokenRequestObj {
    fn gvr() -> GroupVersionResource {
        GroupVersionResource::core_v1("serviceaccounts")
    }
    fn gvk() -> GroupVersionKind {
        GroupVersionKind::new("authentication.k8s.io", "v1", "TokenRequest")
    }
    fn is_namespaced() -> bool {
        true
    }
    fn metadata(&self) -> &ObjectMeta {
        &self.0.metadata
    }
    fn metadata_mut(&mut self) -> &mut ObjectMeta {
        &mut self.0.metadata
    }
    fn encode(&self, format: ContentFormat) -> Result<EncodedBody, ClientError> {
        let mut t = self.0.clone();
        t.type_meta = TypeMeta::new("authentication.k8s.io/v1", "TokenRequest");
        encode_kube_message(&t, format)
    }
    fn decode(body: &EncodedBody) -> Result<Self, ClientError> {
        decode_kube_message::<TokenRequest>(body).map(Self)
    }
}

fn make_pod(ns: &str, name: &str, phase: &str, rv: &str) -> Pod {
    Pod {
        type_meta: Pod::type_meta(),
        metadata: ObjectMeta {
            namespace: ns.to_owned(),
            name: name.to_owned(),
            resource_version: rv.to_owned(),
            ..ObjectMeta::default()
        },
        spec: PodSpec {
            node_name: "node-1".to_owned(),
            ..PodSpec::default()
        },
        status: PodStatus {
            phase: phase.to_owned(),
            ..PodStatus::default()
        },
    }
}

// ============================================================================
// Real HTTP/2 + mTLS Mock Kubernetes API Server
// ============================================================================

#[derive(Clone, Debug)]
struct ObservedRequest {
    method: Method,
    path: String,
    query: String,
    version: Version,
    headers: HeaderMap,
    body: Bytes,
    peer_cert_cn: Option<String>,
}

type ServerBody = http_body_util::combinators::BoxBody<Bytes, std::io::Error>;

type HandlerFn = Arc<dyn Fn(ObservedRequest) -> Response<ServerBody> + Send + Sync>;

fn full_body(bytes: impl Into<Bytes>) -> ServerBody {
    Full::new(bytes.into())
        .map_err(|never| match never {})
        .boxed()
}

struct MpscByteStream {
    rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>,
}

impl futures_stream::Stream for MpscByteStream {
    type Item = Result<Frame<Bytes>, std::io::Error>;

    fn poll_next(
        mut self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Self::Item>> {
        self.rx.poll_recv(cx)
    }
}

mod futures_stream {
    pub(super) trait Stream {
        type Item;
        fn poll_next(
            self: core::pin::Pin<&mut Self>,
            cx: &mut core::task::Context<'_>,
        ) -> core::task::Poll<Option<Self::Item>>;
    }
}

struct StreamBodyWrapper(MpscByteStream);

impl http_body::Body for StreamBodyWrapper {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: core::pin::Pin<&mut Self>,
        cx: &mut core::task::Context<'_>,
    ) -> core::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        use futures_stream::Stream as _;
        core::pin::Pin::new(&mut self.get_mut().0).poll_next(cx)
    }
}

fn streaming_body(rx: mpsc::Receiver<Result<Frame<Bytes>, std::io::Error>>) -> ServerBody {
    StreamBodyWrapper(MpscByteStream { rx }).boxed()
}

type AsyncHandlerFn = Arc<
    dyn Fn(ObservedRequest) -> Pin<Box<dyn Future<Output = Response<ServerBody>> + Send>>
        + Send
        + Sync,
>;

struct MockK8sServer {
    addr: SocketAddr,
    ca: ClusterCa,
    recorded: Arc<Mutex<Vec<ObservedRequest>>>,
    connections: Arc<AtomicUsize>,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for MockK8sServer {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown.take() {
            let _res = tx.send(());
        }
    }
}

impl MockK8sServer {
    async fn start(handler: HandlerFn) -> Self {
        Self::start_with_san(
            handler,
            vec!["localhost".to_owned()],
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .await
    }

    async fn start_with_san(handler: HandlerFn, dns_names: Vec<String>, ips: Vec<IpAddr>) -> Self {
        let async_handler: AsyncHandlerFn = Arc::new(move |req| {
            let resp = handler(req);
            Box::pin(async move { resp })
        });
        Self::start_async_with_san(async_handler, dns_names, ips).await
    }

    async fn start_async(handler: AsyncHandlerFn) -> Self {
        Self::start_async_with_san(
            handler,
            vec!["localhost".to_owned()],
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )
        .await
    }

    async fn start_async_with_san(
        handler: AsyncHandlerFn,
        dns_names: Vec<String>,
        ips: Vec<IpAddr>,
    ) -> Self {
        let clock = SystemClock;
        let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).expect("generate CA");
        let server_spec = LeafCertSpec::server("kube-apiserver", dns_names, ips);
        let server_cert = ca
            .sign_leaf(&server_spec, &clock)
            .expect("sign server cert");

        let mut root_store = RootCertStore::empty();
        root_store
            .add(CertificateDer::from(ca.cert_der().to_vec()))
            .expect("add CA");
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let client_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::new(root_store),
            Arc::clone(&provider),
        )
        .allow_unauthenticated()
        .build()
        .expect("client verifier");

        let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("tls versions")
            .with_client_cert_verifier(client_verifier)
            .with_single_cert(
                vec![CertificateDer::from(server_cert.cert_der)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_cert.key_pkcs8_der.to_vec())),
            )
            .expect("server tls config");
        server_tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(server_tls));

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let recorded: Arc<Mutex<Vec<ObservedRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let recorded_srv = Arc::clone(&recorded);
        let connections = Arc::new(AtomicUsize::new(0));
        let connections_srv = Arc::clone(&connections);
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accept_res = listener.accept() => {
                        let Ok((tcp, _)) = accept_res else { break; };
                        let acceptor = acceptor.clone();
                        let handler = Arc::clone(&handler);
                        let recorded = Arc::clone(&recorded_srv);
                        let connections = Arc::clone(&connections_srv);
                        tokio::spawn(async move {
                            let Ok(tls) = acceptor.accept(tcp).await else { return; };
                            connections.fetch_add(1, Ordering::SeqCst);
                            let peer_cn = tls
                                .get_ref()
                                .1
                                .peer_certificates()
                                .and_then(|certs| certs.first())
                                .and_then(|der| parse_certificate(der.as_ref()).ok())
                                .and_then(|parsed| parsed.subject_cn);

                            let io = TokioIo::new(tls);
                            let svc = service_fn(move |req: Request<Incoming>| {
                                let handler = Arc::clone(&handler);
                                let recorded = Arc::clone(&recorded);
                                let peer_cn = peer_cn.clone();
                                async move {
                                    let (parts, body) = req.into_parts();
                                    let body_bytes = body
                                        .collect()
                                        .await
                                        .map(http_body_util::Collected::to_bytes)
                                        .unwrap_or_default();
                                    let obs = ObservedRequest {
                                        method: parts.method,
                                        path: parts.uri.path().to_owned(),
                                        query: parts.uri.query().unwrap_or("").to_owned(),
                                        version: parts.version,
                                        headers: parts.headers,
                                        body: body_bytes,
                                        peer_cert_cn: peer_cn,
                                    };
                                    recorded.lock().unwrap().push(obs.clone());
                                    Ok::<_, std::convert::Infallible>(handler(obs).await)
                                }
                            });
                            drop(
                                AutoServerBuilder::new(TokioExecutor::new())
                                    .serve_connection(io, svc)
                                    .await,
                            );
                        });
                    }
                }
            }
        });

        Self {
            addr,
            ca,
            recorded,
            connections,
            shutdown: Some(shutdown_tx),
        }
    }

    fn url(&self) -> String {
        format!("https://127.0.0.1:{}", self.addr.port())
    }

    fn recorded(&self) -> Vec<ObservedRequest> {
        self.recorded.lock().unwrap().clone()
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

fn negotiate_wire_format(headers: &HeaderMap) -> ContentFormat {
    let accept = headers
        .get(ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or(rk_client_api::MEDIA_TYPE_JSON);
    if accept.contains(rk_client_api::MEDIA_TYPE_PROTOBUF) {
        ContentFormat::Protobuf
    } else {
        ContentFormat::Json
    }
}

fn respond_msg<M: rk_api_meta::schema::Message>(
    status: StatusCode,
    format: ContentFormat,
    msg: &M,
) -> Response<ServerBody> {
    let encoded = encode_kube_message(msg, format).expect("encode response");
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, encoded.format.content_type())
        .body(full_body(encoded.bytes))
        .expect("build response")
}

fn respond_status(
    status_code: StatusCode,
    format: ContentFormat,
    status: &Status,
    retry_after: Option<u32>,
) -> Response<ServerBody> {
    let encoded = EncodedBody::from_status(status, format).expect("encode status");
    let mut builder = Response::builder()
        .status(status_code)
        .header(CONTENT_TYPE, encoded.format.content_type());
    if let Some(secs) = retry_after {
        builder = builder.header(RETRY_AFTER, secs.to_string());
    }
    builder
        .body(full_body(encoded.bytes))
        .expect("build status response")
}

// ============================================================================
// 1. Full CRUD + Pagination + All 4 Patch Types + Subresources (Protobuf & JSON)
// ============================================================================

async fn run_crud_and_subresources_suite(wire_pref: WirePreference) {
    let expected_fmt = wire_pref.preferred_content_format();
    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        assert_eq!(req.version, Version::HTTP_2, "expected HTTP/2 over TLS");
        let fmt = negotiate_wire_format(&req.headers);
        assert_eq!(fmt, expected_fmt);

        match (req.method.clone(), req.path.as_str()) {
            (Method::POST, "/api/v1/namespaces/default/pods") => {
                let ct = req.headers.get(CONTENT_TYPE).unwrap().to_str().unwrap();
                assert_eq!(ct, expected_fmt.content_type());
                let body_fmt = ContentFormat::from_content_type(ct).unwrap();
                let mut pod: Pod =
                    decode_kube_message(&EncodedBody::new(body_fmt, req.body)).unwrap();
                "10".clone_into(&mut pod.metadata.resource_version);
                respond_msg(StatusCode::CREATED, fmt, &pod)
            }
            (Method::GET, "/api/v1/namespaces/default/pods/web-0") => {
                let pod = make_pod("default", "web-0", "Pending", "10");
                respond_msg(StatusCode::OK, fmt, &pod)
            }
            (Method::GET, "/api/v1/namespaces/default/pods") => {
                let (items, cont, rem) = if req.query.contains("continue=page2") {
                    (
                        vec![make_pod("default", "web-1", "Running", "12")],
                        "",
                        None,
                    )
                } else {
                    (
                        vec![make_pod("default", "web-0", "Pending", "10")],
                        "page2",
                        Some(1),
                    )
                };
                let list = PodList {
                    type_meta: PodList::type_meta(),
                    metadata: ListMeta {
                        resource_version: "12".to_owned(),
                        continue_: cont.to_owned(),
                        remaining_item_count: rem,
                        ..ListMeta::default()
                    },
                    items: Some(items),
                };
                respond_msg(StatusCode::OK, fmt, &list)
            }
            (Method::PUT, "/api/v1/namespaces/default/pods/web-0") => {
                let ct = req.headers.get(CONTENT_TYPE).unwrap().to_str().unwrap();
                let body_fmt = ContentFormat::from_content_type(ct).unwrap();
                let mut pod: Pod =
                    decode_kube_message(&EncodedBody::new(body_fmt, req.body)).unwrap();
                "13".clone_into(&mut pod.metadata.resource_version);
                respond_msg(StatusCode::OK, fmt, &pod)
            }
            (Method::PATCH, "/api/v1/namespaces/default/pods/web-0") => {
                let ct = req.headers.get(CONTENT_TYPE).unwrap().to_str().unwrap();
                let pod = make_pod("default", "web-0", ct, "14");
                respond_msg(StatusCode::OK, fmt, &pod)
            }
            (Method::PUT, "/api/v1/namespaces/default/pods/web-0/status") => {
                let pod = make_pod("default", "web-0", "Running", "15");
                respond_msg(StatusCode::OK, fmt, &pod)
            }
            (Method::PATCH, "/api/v1/namespaces/default/pods/web-0/status") => {
                let pod = make_pod("default", "web-0", "Succeeded", "16");
                respond_msg(StatusCode::OK, fmt, &pod)
            }
            (Method::POST, "/api/v1/namespaces/default/pods/web-0/binding") => {
                let mut status = Status::ok();
                status.code = 201;
                "bound".clone_into(&mut status.message);
                respond_status(StatusCode::CREATED, fmt, &status, None)
            }
            (Method::POST, "/api/v1/namespaces/default/pods/web-0/eviction") => {
                let mut status = Status::ok();
                status.code = 201;
                "evicted".clone_into(&mut status.message);
                respond_status(StatusCode::CREATED, fmt, &status, None)
            }
            (Method::GET | Method::PUT, "/apis/apps/v1/namespaces/prod/deployments/api/scale") => {
                let mut scale = Scale {
                    type_meta: TypeMeta::new("autoscaling/v1", "Scale"),
                    ..Scale::default()
                };
                "api".clone_into(&mut scale.metadata.name);
                "prod".clone_into(&mut scale.metadata.namespace);
                scale.spec.replicas = 5;
                scale.status.replicas = 5;
                respond_msg(StatusCode::OK, fmt, &scale)
            }
            (Method::POST, "/api/v1/namespaces/prod/serviceaccounts/worker/token") => {
                let mut tr = TokenRequest {
                    type_meta: TypeMeta::new("authentication.k8s.io/v1", "TokenRequest"),
                    ..TokenRequest::default()
                };
                "bound-jwt-token".clone_into(&mut tr.status.token);
                respond_msg(StatusCode::CREATED, fmt, &tr)
            }
            (Method::DELETE, "/api/v1/namespaces/default/pods/web-0") => {
                let mut status = Status::ok();
                status.code = 200;
                "deleted".clone_into(&mut status.message);
                respond_status(StatusCode::OK, fmt, &status, None)
            }
            (Method::DELETE, "/api/v1/namespaces/default/pods/terminating-0") => {
                let pod = make_pod("default", "terminating-0", "Terminating", "17");
                respond_msg(StatusCode::OK, fmt, &pod)
            }
            (Method::DELETE, "/api/v1/namespaces/default/pods") => {
                let list = PodList {
                    type_meta: PodList::type_meta(),
                    metadata: ListMeta {
                        resource_version: "18".to_owned(),
                        ..ListMeta::default()
                    },
                    items: Some(vec![make_pod("default", "web-0", "Terminating", "18")]),
                };
                respond_msg(StatusCode::OK, fmt, &list)
            }
            other => panic!("unexpected request: {other:?}"),
        }
    });

    let server = MockK8sServer::start(handler).await;
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_wire_format(wire_pref);
    let remote = RemoteClient::from_config(cfg).expect("build remote client");
    // Exercise directly through `TransportClient::Remote`.
    let client: TransportClient<RemoteClient, RemoteClient> = TransportClient::Remote(remote);
    let ctx = RequestContext::new(Identity::kube_controller_manager());

    // CREATE
    let created = client
        .create_typed(
            &ctx,
            &PodObj(make_pod("default", "web-0", "Pending", "")),
            &CreateOptions {
                dry_run: vec!["All".to_owned()],
                field_manager: "rk-test".to_owned(),
                field_validation: "Strict".to_owned(),
                ..CreateOptions::default()
            },
        )
        .await
        .expect("create pod");
    assert_eq!(created.0.metadata.name, "web-0");
    assert_eq!(created.0.metadata.resource_version, "10");

    // GET
    let got: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "web-0",
            &GetOptions {
                resource_version: "10".to_owned(),
                ..GetOptions::default()
            },
        )
        .await
        .expect("get pod");
    assert_eq!(got.0.status.phase, "Pending");

    // LIST with pagination + selectors
    let page1 = client
        .list_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &ListOptions {
                label_selector: "app=web,tier!=db".to_owned(),
                field_selector: "spec.nodeName=node-1".to_owned(),
                limit: 1,
                ..ListOptions::default()
            },
        )
        .await
        .expect("list page 1");
    assert_eq!(page1.len(), 1);
    assert_eq!(page1.continue_token(), "page2");
    assert_eq!(page1.remaining_item_count(), Some(1));
    assert_eq!(page1.items.first().unwrap().0.metadata.name, "web-0");

    let page2 = client
        .list_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &ListOptions {
                continue_: page1.continue_token().to_owned(),
                limit: 1,
                ..ListOptions::default()
            },
        )
        .await
        .expect("list page 2");
    assert_eq!(page2.len(), 1);
    assert!(page2.continue_token().is_empty());
    assert_eq!(page2.items.first().unwrap().0.metadata.name, "web-1");

    // UPDATE
    let updated = client
        .update_typed(
            &ctx,
            &PodObj(make_pod("default", "web-0", "Pending", "10")),
            &UpdateOptions {
                field_manager: "rk-test".to_owned(),
                ..UpdateOptions::default()
            },
        )
        .await
        .expect("update pod");
    assert_eq!(updated.0.metadata.resource_version, "13");

    // PATCH — all 4 patch media types
    let patches = [
        (
            PatchBody::json_patch(r#"[{"op":"replace","path":"/metadata/labels/a","value":"b"}]"#),
            rk_client_api::MEDIA_TYPE_JSON_PATCH,
        ),
        (
            PatchBody::merge_patch(r#"{"metadata":{"labels":{"a":"b"}}}"#),
            rk_client_api::MEDIA_TYPE_MERGE_PATCH,
        ),
        (
            PatchBody::strategic_merge_patch(r#"{"metadata":{"labels":{"a":"b"}}}"#),
            rk_client_api::MEDIA_TYPE_STRATEGIC_MERGE_PATCH,
        ),
        (
            PatchBody::server_side_apply("apiVersion: v1\nkind: Pod\nmetadata:\n  name: web-0\n"),
            rk_client_api::MEDIA_TYPE_APPLY_YAML,
        ),
    ];
    for (patch_body, expected_ct) in patches {
        let patched: PodObj = client
            .patch_typed(
                &ctx,
                NamespaceScope::namespaced("default"),
                "web-0",
                patch_body,
                &PatchOptions {
                    field_manager: "ssa-mgr".to_owned(),
                    force: Some(true),
                    ..PatchOptions::default()
                },
            )
            .await
            .expect("patch pod");
        assert_eq!(patched.0.status.phase, expected_ct);
    }

    // Subresources: /status (update + patch), /binding, /eviction, /scale, /token
    let status_updated = client
        .update_status(
            &ctx,
            &PodObj(make_pod("default", "web-0", "Running", "14")),
            &UpdateOptions::default(),
        )
        .await
        .expect("update status");
    assert_eq!(status_updated.0.status.phase, "Running");

    let status_patched: PodObj = client
        .patch_status(
            &ctx,
            NamespaceScope::namespaced("default"),
            "web-0",
            PatchBody::merge_patch(r#"{"status":{"phase":"Succeeded"}}"#),
            &PatchOptions::default(),
        )
        .await
        .expect("patch status");
    assert_eq!(status_patched.0.status.phase, "Succeeded");

    let binding = BindingObj(Binding {
        type_meta: Binding::type_meta(),
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "web-0".to_owned(),
            ..ObjectMeta::default()
        },
        target: ObjectReference {
            kind: "Node".to_owned(),
            name: "node-1".to_owned(),
            ..ObjectReference::default()
        },
    });
    let bind_status = client
        .bind_pod(
            &ctx,
            "default",
            "web-0",
            &binding,
            &CreateOptions::default(),
        )
        .await
        .expect("bind pod");
    assert!(bind_status.is_success());

    let eviction = EvictionObj(Eviction {
        type_meta: TypeMeta::new("policy/v1", "Eviction"),
        metadata: ObjectMeta {
            namespace: "default".to_owned(),
            name: "web-0".to_owned(),
            ..ObjectMeta::default()
        },
        delete_options: None,
    });
    let evict_status = client
        .evict_pod(
            &ctx,
            "default",
            "web-0",
            &eviction,
            &CreateOptions::default(),
        )
        .await
        .expect("evict pod");
    assert!(evict_status.is_success());

    let deploy_ref = ObjectRef::namespaced(
        GroupVersionResource::new("apps", "v1", "deployments"),
        "prod",
        "api",
    );
    let mut scale_req = ScaleObj::default();
    scale_req.0.spec.replicas = 5;
    let scaled = client
        .update_subresource_typed(
            &ctx,
            &deploy_ref,
            &Subresource::Scale,
            &scale_req,
            &UpdateOptions::default(),
        )
        .await
        .expect("update scale");
    assert_eq!(scaled.0.spec.replicas, 5);

    let got_scale: ScaleObj = client
        .get_subresource_typed(
            &ctx,
            &deploy_ref,
            &Subresource::Scale,
            &GetOptions::default(),
        )
        .await
        .expect("get scale");
    assert_eq!(got_scale.0.status.replicas, 5);

    let token_resp: TokenRequestObj = client
        .create_token(
            &ctx,
            "prod",
            "worker",
            &TokenRequestObj::default(),
            &CreateOptions::default(),
        )
        .await
        .expect("create token");
    assert_eq!(token_resp.0.status.token, "bound-jwt-token");

    // DELETE returning Status (with gracePeriodSeconds, propagationPolicy, preconditions)
    let del_status = client
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "web-0",
            &DeleteOptions {
                grace_period_seconds: Some(30),
                propagation_policy: Some("Foreground".to_owned()),
                preconditions: Some(Box::new(Preconditions {
                    uid: Some("uid-1".to_owned()),
                    resource_version: Some("16".to_owned()),
                })),
                ..DeleteOptions::default()
            },
        )
        .await
        .expect("delete status");
    assert!(matches!(del_status, DeleteResult::Status(s) if s.is_success()));

    // DELETE returning terminating Object
    let del_obj = client
        .delete_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            "terminating-0",
            &DeleteOptions::default(),
        )
        .await
        .expect("delete object");
    match del_obj {
        DeleteResult::Object(p) => assert_eq!(p.0.status.phase, "Terminating"),
        DeleteResult::Status(s) => panic!("expected Object, got Status {s:?}"),
    }

    // DELETE COLLECTION returning List
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");
    let del_col = client
        .delete_collection(&ctx, &col, &DeleteCollectionOptions::default())
        .await
        .expect("delete collection");
    assert!(del_col.is_success());
    assert!(matches!(del_col, DeleteCollectionResult::List(l) if l.len() == 1));

    // Verify query parameters were RFC 3986 encoded cleanly on create & list.
    let calls = server.recorded();
    assert!(calls.first().unwrap().query.contains("dryRun=All"));
    assert!(
        calls
            .first()
            .unwrap()
            .query
            .contains("fieldManager=rk-test")
    );
    assert!(
        calls
            .get(2)
            .unwrap()
            .query
            .contains("labelSelector=app%3Dweb%2Ctier%21%3Ddb")
    );
}

#[tokio::test]
async fn crud_and_subresources_protobuf() {
    Box::pin(run_crud_and_subresources_suite(
        WirePreference::ProtobufPreferred,
    ))
    .await;
}

#[tokio::test]
async fn crud_and_subresources_json() {
    Box::pin(run_crud_and_subresources_suite(WirePreference::JsonOnly)).await;
}

// ============================================================================
// 2. Streaming Watch, KEP-3157 WatchList & 410 Gone Relist-and-Resume
// ============================================================================

async fn run_watchlist_and_stream_test(wire_pref: WirePreference) {
    let expected_fmt = wire_pref.preferred_content_format();
    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        assert_eq!(req.version, Version::HTTP_2);
        assert!(req.query.contains("watch=true"));
        assert!(req.query.contains("sendInitialEvents=true"));
        assert!(req.query.contains("allowWatchBookmarks=true"));
        assert!(req.query.contains("resourceVersionMatch=NotOlderThan"));

        let (tx, rx) = mpsc::channel(16);
        let fmt = negotiate_wire_format(&req.headers);
        assert_eq!(fmt, expected_fmt);

        tokio::spawn(async move {
            let mut stream_bytes = Vec::new();
            let pod1 = make_pod("default", "p1", "Running", "100");
            let mut bookmark_obj = PartialObjectMetadata {
                type_meta: Pod::type_meta(),
                metadata: ObjectMeta {
                    resource_version: "100".to_owned(),
                    annotations: Some(BTreeMap::from([(
                        INITIAL_EVENTS_END_ANNOTATION.to_owned(),
                        "true".to_owned(),
                    )])),
                    ..ObjectMeta::default()
                },
            };
            let pod1_mod = make_pod("default", "p1", "Succeeded", "101");
            let mut reg_bookmark = PartialObjectMetadata {
                type_meta: Pod::type_meta(),
                metadata: ObjectMeta {
                    resource_version: "102".to_owned(),
                    ..ObjectMeta::default()
                },
            };
            let expired = Status::expired("too old resource version: 102 (150)");
            let expired_encoded = EncodedBody::from_status(&expired, fmt).unwrap();

            match fmt {
                ContentFormat::Protobuf => {
                    // For protobuf bookmarks we encode a Pod with metadata annotations
                    // so the envelope carries kind="Pod" just like upstream kube-apiserver.
                    let mut bm_pod = Pod {
                        type_meta: Pod::type_meta(),
                        metadata: core::mem::take(&mut bookmark_obj.metadata),
                        ..Pod::default()
                    };
                    let mut reg_pod = Pod {
                        type_meta: Pod::type_meta(),
                        metadata: core::mem::take(&mut reg_bookmark.metadata),
                        ..Pod::default()
                    };
                    write_proto_event(EventType::Added, &pod1, &mut stream_bytes).unwrap();
                    write_proto_event(EventType::Bookmark, &bm_pod, &mut stream_bytes).unwrap();
                    write_proto_event(EventType::Modified, &pod1_mod, &mut stream_bytes).unwrap();
                    write_proto_event(EventType::Deleted, &pod1_mod, &mut stream_bytes).unwrap();
                    write_proto_event(EventType::Bookmark, &reg_pod, &mut stream_bytes).unwrap();
                    write_proto_event_raw(
                        EventType::Error,
                        expired_encoded.as_slice(),
                        &mut stream_bytes,
                    )
                    .unwrap();
                    let _ = (&mut bm_pod, &mut reg_pod);
                }
                ContentFormat::Json => {
                    write_json_event(EventType::Added, &pod1, &mut stream_bytes).unwrap();
                    write_json_event(EventType::Bookmark, &bookmark_obj, &mut stream_bytes)
                        .unwrap();
                    write_json_event(EventType::Modified, &pod1_mod, &mut stream_bytes).unwrap();
                    write_json_event(EventType::Deleted, &pod1_mod, &mut stream_bytes).unwrap();
                    write_json_event(EventType::Bookmark, &reg_bookmark, &mut stream_bytes)
                        .unwrap();
                    write_json_event_raw(
                        EventType::Error,
                        expired_encoded.as_slice(),
                        &mut stream_bytes,
                    );
                }
                ContentFormat::Cbor => unreachable!(),
            }

            // Deliver in arbitrary small chunks to test incremental framing across HTTP/2 DATA frames.
            for chunk in stream_bytes.chunks(17) {
                drop(
                    tx.send(Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                        .await,
                );
            }
        });

        let ct = match fmt {
            ContentFormat::Protobuf => "application/vnd.kubernetes.protobuf;stream=watch",
            ContentFormat::Json => "application/json;stream=watch",
            ContentFormat::Cbor => unreachable!(),
        };
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, ct)
            .body(streaming_body(rx))
            .unwrap()
    });

    let server = MockK8sServer::start(handler).await;
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_wire_format(wire_pref);
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_scheduler());

    let mut watch = client
        .watch_typed::<PodObj>(
            &ctx,
            NamespaceScope::namespaced("default"),
            &WatchOptions::watch_list(),
        )
        .await
        .expect("open watchlist");

    let ev1 = watch.next_event().await.unwrap().unwrap();
    assert_eq!(ev1.type_str(), "ADDED");
    assert_eq!(ev1.into_object().unwrap().0.metadata.name, "p1");

    let ev2 = watch.next_event().await.unwrap().unwrap();
    assert!(ev2.is_initial_events_end());
    assert!(matches!(
        ev2,
        ClientWatchEvent::Bookmark {
            ref resource_version,
            initial_events_end: true
        } if resource_version == "100"
    ));

    let ev3 = watch.next_event().await.unwrap().unwrap();
    assert_eq!(ev3.type_str(), "MODIFIED");
    assert_eq!(ev3.into_object().unwrap().0.status.phase, "Succeeded");

    let ev4 = watch.next_event().await.unwrap().unwrap();
    assert_eq!(ev4.type_str(), "DELETED");

    let ev5 = watch.next_event().await.unwrap().unwrap();
    assert!(!ev5.is_initial_events_end());
    assert!(matches!(
        ev5,
        ClientWatchEvent::Bookmark {
            ref resource_version,
            initial_events_end: false
        } if resource_version == "102"
    ));

    let ev6 = watch.next_event().await.unwrap().unwrap();
    match ev6 {
        ClientWatchEvent::Error(st) => {
            let err = ClientError::from_status(*st);
            assert!(err.is_gone());
            assert!(err.is_resource_expired());
        }
        other => panic!("expected ERROR event, got {other:?}"),
    }

    assert!(watch.next_event().await.is_none());
}

#[tokio::test]
async fn streaming_watchlist_and_bookmarks_protobuf() {
    Box::pin(run_watchlist_and_stream_test(
        WirePreference::ProtobufPreferred,
    ))
    .await;
}

#[tokio::test]
async fn streaming_watchlist_and_bookmarks_json() {
    Box::pin(run_watchlist_and_stream_test(WirePreference::JsonOnly)).await;
}

#[tokio::test]
async fn watch_410_gone_transparent_relist_and_resume() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            if req.query.contains("resourceVersion=1") {
                return respond_status(
                    StatusCode::GONE,
                    fmt,
                    &Status::expired("too old resource version: 1 (50)"),
                    None,
                );
            }
            assert!(req.query.contains("resourceVersion=50"));
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let pod = make_pod("default", "resumed-pod", "Running", "51");
                write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    "application/vnd.kubernetes.protobuf;stream=watch",
                )
                .body(streaming_body(rx))
                .unwrap();
        }
        // Relist request
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: "50".to_owned(),
                ..ListMeta::default()
            },
            items: Some(vec![make_pod("default", "existing-pod", "Running", "50")]),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });

    let server = MockK8sServer::start(handler).await;
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes());
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let mut resumed = watch_or_relist(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("1"),
    )
    .await
    .expect("relist and resume");

    let snapshot = resumed
        .relist_snapshot
        .expect("410 should have triggered relist");
    assert_eq!(snapshot.resource_version(), "50");
    assert_eq!(snapshot.len(), 1);
    assert_eq!(resumed.resource_version, "50");

    let ev = resumed.stream.next_event().await.unwrap().unwrap();
    let raw = ev.into_object().unwrap();
    let pod = PodObj::decode(&raw.body).unwrap();
    assert_eq!(pod.0.metadata.name, "resumed-pod");

    // Also exercise explicit `relist_and_watch` directly (e.g. after in-band ERROR 410).
    let mut second = relist_and_watch(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::new(),
    )
    .await
    .expect("explicit relist_and_watch");
    assert_eq!(second.resource_version, "50");
    let ev2 = second.stream.next_event().await.unwrap().unwrap();
    assert_eq!(ev2.type_str(), "ADDED");
}

#[tokio::test]
async fn watch_idle_timeout_distinct_from_unary_timeout() {
    let handler: HandlerFn = Arc::new(|_req: ObservedRequest| {
        let (tx, rx) = mpsc::channel(1);
        // Hold sender alive without sending frames so client hits watch_idle_timeout.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(tx);
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json;stream=watch")
            .body(streaming_body(rx))
            .unwrap()
    });

    let server = MockK8sServer::start(handler).await;
    let timeouts = TimeoutConfig {
        request_timeout: Duration::from_secs(5),
        watch_idle_timeout: Some(Duration::from_millis(80)),
        ..TimeoutConfig::default()
    };
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_timeouts(timeouts);
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let mut stream = client
        .watch(&ctx, &col, &WatchOptions::new())
        .await
        .expect("open watch");
    let err = stream
        .next_event()
        .await
        .expect("some error")
        .expect_err("expected idle timeout");
    assert_eq!(err.kind(), ClientErrorKind::Timeout);
    assert!(err.is_timeout());
}

// ============================================================================
// 3. Live Token-File Rotation & Live Client-Cert Rotation
// ============================================================================

#[tokio::test]
async fn live_token_file_atomic_rotation() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let auth = req
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let pod = make_pod("default", "tok-check", &auth, "1");
        respond_msg(StatusCode::OK, fmt, &pod)
    });
    let server = MockK8sServer::start(handler).await;

    let tmp = TempDir::new().unwrap();
    let token_path = tmp.path().join("token");
    fs::write(&token_path, "secret-token-v1\n").unwrap();

    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_bearer_token_file(&token_path, Duration::ZERO);
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());

    let p1: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "tok-check",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(p1.0.status.phase, "Bearer secret-token-v1");

    // Atomic rename with rotated token.
    let staged = tmp.path().join("token.tmp");
    fs::write(&staged, "secret-token-v2\n").unwrap();
    fs::rename(&staged, &token_path).unwrap();

    let p2: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "tok-check",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(p2.0.status.phase, "Bearer secret-token-v2");
}

#[tokio::test]
async fn live_client_cert_atomic_rotation() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        assert_eq!(req.version, Version::HTTP_2);
        let fmt = negotiate_wire_format(&req.headers);
        let cn = req.peer_cert_cn.unwrap_or_default();
        let pod = make_pod("default", "mtls-check", &cn, "1");
        respond_msg(StatusCode::OK, fmt, &pod)
    });
    let server = MockK8sServer::start(handler).await;
    let clock = SystemClock;

    let cert1 = server
        .ca
        .sign_leaf(
            &LeafCertSpec::client("system:node:worker-1", vec!["system:nodes".to_owned()]),
            &clock,
        )
        .unwrap();
    let cert2 = server
        .ca
        .sign_leaf(
            &LeafCertSpec::client("system:node:worker-2", vec!["system:nodes".to_owned()]),
            &clock,
        )
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let cert_path = tmp.path().join("client.crt");
    let key_path = tmp.path().join("client.key");
    fs::write(&cert_path, &cert1.cert_pem).unwrap();
    fs::write(&key_path, cert1.key_pem.as_bytes()).unwrap();

    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_client_cert_files(&cert_path, &key_path, Duration::ZERO);
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());

    let r1: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "mtls-check",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r1.0.status.phase, "system:node:worker-1");

    // Atomic rename of both cert and key files.
    let cert_tmp = tmp.path().join("client.crt.new");
    let key_tmp = tmp.path().join("client.key.new");
    fs::write(&cert_tmp, &cert2.cert_pem).unwrap();
    fs::write(&key_tmp, cert2.key_pem.as_bytes()).unwrap();
    fs::rename(&cert_tmp, &cert_path).unwrap();
    fs::rename(&key_tmp, &key_path).unwrap();

    let r2: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "mtls-check",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r2.0.status.phase, "system:node:worker-2");
}

/// Private credential files (`with_private_client_cert_files`) are
/// re-checked on EVERY reload: a credential swapped to a symlink, or made
/// group/world-readable, is refused (no request is sent with it), and a
/// restored private regular file works again.
#[cfg(unix)]
#[tokio::test]
async fn private_client_cert_reload_rejects_symlink_and_world_readable() {
    use std::os::unix::fs::PermissionsExt as _;

    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let cn = req.peer_cert_cn.unwrap_or_default();
        respond_msg(StatusCode::OK, fmt, &make_pod("default", "p", &cn, "1"))
    });
    let server = MockK8sServer::start(handler).await;
    let cert = server
        .ca
        .sign_leaf(
            &LeafCertSpec::client("system:node:w1", vec!["system:nodes".to_owned()]),
            &SystemClock,
        )
        .unwrap();
    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("kubelet-client.pem");
    let combined = format!("{}{}", cert.cert_pem, cert.key_pem.as_str());
    let write_private = |p: &std::path::Path| {
        fs::write(p, &combined).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
    };
    write_private(&path);

    // The initial load already refuses a world-readable file.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let cfg = || {
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_private_client_cert_files(&path, &path, Duration::ZERO)
    };
    assert!(RemoteClient::from_config(cfg()).is_err());
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let client = RemoteClient::from_config(cfg()).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let get = || async {
        client
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "p",
                &GetOptions::default(),
            )
            .await
    };
    assert_eq!(get().await.unwrap().0.status.phase, "system:node:w1");
    let before = server.recorded().len();

    // Made world-readable before a reload: refused.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let err = get().await.unwrap_err().to_string();
    assert!(err.contains("refusing"), "{err}");

    // Swapped (atomically) for a symlink to a perfectly private file: refused.
    let target = tmp.path().join("elsewhere.pem");
    write_private(&target);
    let link = tmp.path().join("link.tmp");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    fs::rename(&link, &path).unwrap();
    let err = get().await.unwrap_err().to_string();
    assert!(err.contains("refusing") && err.contains("symlink"), "{err}");
    assert_eq!(
        server.recorded().len(),
        before,
        "no request may be sent with a refused credential"
    );

    // A private regular file again: accepted.
    fs::remove_file(&path).unwrap();
    write_private(&path);
    assert_eq!(get().await.unwrap().0.status.phase, "system:node:w1");

    // The non-private variant keeps following symlinks (e.g. Secret mounts).
    let plain = tmp.path().join("plain.pem");
    std::os::unix::fs::symlink(&target, &plain).unwrap();
    let relaxed = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_client_cert_files(&plain, &plain, Duration::ZERO),
    )
    .unwrap();
    assert!(
        relaxed
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "p",
                &GetOptions::default(),
            )
            .await
            .is_ok()
    );
}

/// A [`ClientCertValidator`] runs on the initial load AND on EVERY reload of
/// rotated certificate files, on the exact bytes that would be presented: a
/// rotated pair for another identity (an admin `system:masters` pair deployed
/// by mistake, or another node's pair) is refused BEFORE a TLS pool is built
/// with it -- no request is sent -- and a passing rotation is installed again.
#[tokio::test]
async fn client_cert_validator_rejects_rotated_wrong_identity() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let cn = req.peer_cert_cn.unwrap_or_default();
        respond_msg(StatusCode::OK, fmt, &make_pod("default", "p", &cn, "1"))
    });
    let server = MockK8sServer::start(handler).await;
    let sign = |cn: &str, org: &str| {
        let c = server
            .ca
            .sign_leaf(
                &LeafCertSpec::client(cn, vec![org.to_owned()]),
                &SystemClock,
            )
            .unwrap();
        format!("{}{}", c.cert_pem, c.key_pem.as_str())
    };
    let node = sign("system:node:w1", "system:nodes");
    let admin = sign("kubernetes-admin", "system:masters");
    let other_node = sign("system:node:w2", "system:nodes");
    let node_rotated = sign("system:node:w1", "system:nodes");

    let tmp = TempDir::new().unwrap();
    let path = tmp.path().join("node.pem");
    let install = |pem: &str| {
        let staged = tmp.path().join("node.pem.new");
        fs::write(&staged, pem).unwrap();
        fs::rename(&staged, &path).unwrap();
    };
    let validator: ClientCertValidator = Arc::new(|raw: &[u8]| -> Result<(), String> {
        let pem = std::str::from_utf8(raw).map_err(|e| e.to_string())?;
        let ders = rk_authn::decode_pem_all(pem, "CERTIFICATE").map_err(|e| e.to_string())?;
        let leaf = ders.first().ok_or("no certificate")?;
        let cert = parse_certificate(leaf).map_err(|e| e.to_string())?;
        if cert.subject_cn.as_deref() == Some("system:node:w1")
            && cert.subject_orgs == ["system:nodes"]
        {
            Ok(())
        } else {
            Err(format!(
                "subject CN={:?} O={:?} is not system:node:w1",
                cert.subject_cn, cert.subject_orgs
            ))
        }
    });
    let cfg = || {
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_client_cert_files(&path, &path, Duration::ZERO)
            .with_client_cert_validator(Arc::clone(&validator))
    };

    // The initial load is validated too.
    install(admin.as_str());
    let err = RemoteClient::from_config(cfg()).unwrap_err().to_string();
    assert!(err.contains("rejected by validator"), "{err}");

    install(node.as_str());
    let client = RemoteClient::from_config(cfg()).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let get = || async {
        client
            .get_typed::<PodObj>(
                &ctx,
                NamespaceScope::namespaced("default"),
                "p",
                &GetOptions::default(),
            )
            .await
    };
    assert_eq!(get().await.unwrap().0.status.phase, "system:node:w1");
    let before = server.recorded().len();

    // Rotated to an admin pair, then to another node's pair: both refused on
    // reload, and nothing is sent with (or instead of) them -- fail closed.
    for (bad, what) in [
        (admin.as_str(), "admin"),
        (other_node.as_str(), "other node"),
    ] {
        install(bad);
        let err = get().await.unwrap_err().to_string();
        assert!(
            err.contains("refusing rotated client certificate"),
            "{what}: {err}"
        );
    }
    assert_eq!(
        server.recorded().len(),
        before,
        "no request may be sent after a refused rotation"
    );

    // A passing rotation for the same identity is installed again.
    install(node_rotated.as_str());
    assert_eq!(get().await.unwrap().0.status.phase, "system:node:w1");
    assert_eq!(server.recorded().len(), before + 1);
}

// ============================================================================
// 4. Impersonation Headers, Status Errors, Body Cap & TLS Verification
// ============================================================================

#[tokio::test]
async fn impersonation_audit_trace_and_status_error_mapping() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let gr = GroupResource::new("", "pods");
        match req.path.as_str() {
            "/api/v1/namespaces/default/pods/impersonate-ok" => {
                assert_eq!(
                    req.headers.get("impersonate-user").unwrap(),
                    "alice@example.com"
                );
                assert_eq!(req.headers.get("impersonate-uid").unwrap(), "uid-42");
                let groups: Vec<&str> = req
                    .headers
                    .get_all("impersonate-group")
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect();
                assert_eq!(groups, vec!["devs", "system:authenticated"]);
                let extra: Vec<&str> = req
                    .headers
                    .get_all("impersonate-extra-authentication.kubernetes.io%2fpod-name")
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect();
                assert_eq!(extra, vec!["runner-0"]);
                assert_eq!(req.headers.get("audit-id").unwrap(), "audit-99");
                assert_eq!(
                    req.headers.get("traceparent").unwrap(),
                    "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01"
                );
                assert_eq!(req.headers.get(USER_AGENT).unwrap(), "rk-scheduler/1.0");
                respond_msg(
                    StatusCode::OK,
                    fmt,
                    &make_pod("default", "impersonate-ok", "Running", "1"),
                )
            }
            "/api/v1/namespaces/default/pods/err-404" => respond_status(
                StatusCode::NOT_FOUND,
                fmt,
                &Status::not_found(gr, "err-404"),
                None,
            ),
            "/api/v1/namespaces/default/pods/err-409" => respond_status(
                StatusCode::CONFLICT,
                fmt,
                &Status::conflict(gr, "err-409", "optimistic lock"),
                None,
            ),
            "/api/v1/namespaces/default/pods/err-410" => {
                respond_status(StatusCode::GONE, fmt, &Status::expired("compacted"), None)
            }
            "/api/v1/namespaces/default/pods/err-401" => respond_status(
                StatusCode::UNAUTHORIZED,
                fmt,
                &Status::unauthorized("bad token"),
                None,
            ),
            "/api/v1/namespaces/default/pods/err-403" => respond_status(
                StatusCode::FORBIDDEN,
                fmt,
                &Status::forbidden(gr, "err-403", "rbac denied"),
                None,
            ),
            "/api/v1/namespaces/default/pods/err-422" => {
                let mut st = Status::bad_request("spec.containers: required");
                st.code = 422;
                st.reason = "Invalid".to_owned();
                st.details = Some(Box::new(StatusDetails {
                    name: "err-422".to_owned(),
                    kind: "Pod".to_owned(),
                    causes: vec![StatusCause {
                        reason: "FieldValueRequired".to_owned(),
                        message: "Required value".to_owned(),
                        field: "spec.containers".to_owned(),
                    }],
                    ..StatusDetails::default()
                }));
                respond_status(StatusCode::UNPROCESSABLE_ENTITY, fmt, &st, None)
            }
            "/api/v1/namespaces/default/pods/err-429" => respond_status(
                StatusCode::TOO_MANY_REQUESTS,
                fmt,
                &Status::too_many_requests("apf queue full", 5),
                Some(12),
            ),
            "/api/v1/namespaces/default/pods/err-cbor" => respond_status(
                StatusCode::CONFLICT,
                ContentFormat::Cbor,
                &Status::conflict(gr, "err-cbor", "cbor conflict"),
                None,
            ),
            "/api/v1/namespaces/default/pods/err-plain" => Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(CONTENT_TYPE, "text/plain")
                .body(full_body("upstream proxy unavailable"))
                .unwrap(),
            "/api/v1/namespaces/default/pods/too-large" => Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json")
                .body(full_body(vec![b'x'; 2048]))
                .unwrap(),
            other => panic!("unexpected path: {other}"),
        }
    });

    let server = MockK8sServer::start(handler).await;
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_max_response_bytes(1024);
    let client = RemoteClient::from_config(cfg).unwrap();

    let imp = Identity::new("alice@example.com")
        .with_uid("uid-42")
        .with_groups(vec!["devs".to_owned(), "system:authenticated".to_owned()])
        .with_extra(
            "authentication.kubernetes.io/pod-name",
            vec!["runner-0".to_owned()],
        );
    let ctx = RequestContext::new(Identity::kube_scheduler())
        .with_impersonate(imp)
        .with_audit_id("audit-99")
        .with_user_agent("rk-scheduler/1.0")
        .with_trace(TraceContext::new(
            "0123456789abcdef0123456789abcdef",
            "0123456789abcdef",
            true,
        ));

    let ok: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "impersonate-ok",
            &GetOptions::default(),
        )
        .await
        .expect("impersonate ok");
    assert_eq!(ok.0.metadata.name, "impersonate-ok");

    let plain_ctx = RequestContext::new(Identity::kube_scheduler());
    let get = |name: &'static str| {
        let client = client.clone();
        let plain_ctx = plain_ctx.clone();
        async move {
            client
                .get(
                    &plain_ctx,
                    &ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", name),
                    &GetOptions::default(),
                )
                .await
                .expect_err(name)
        }
    };

    assert!(get("err-404").await.is_not_found());
    assert!(get("err-409").await.is_conflict());
    let e410 = get("err-410").await;
    assert!(e410.is_gone() && e410.is_resource_expired());
    assert!(get("err-401").await.is_unauthorized());
    assert!(get("err-403").await.is_forbidden());
    let e422 = get("err-422").await;
    assert!(e422.is_invalid());
    assert_eq!(
        e422.status()
            .unwrap()
            .details
            .as_deref()
            .unwrap()
            .causes
            .len(),
        1
    );
    let e429 = get("err-429").await;
    assert!(e429.is_too_many_requests());
    assert_eq!(e429.retry_after_seconds(), Some(12));
    assert!(get("err-cbor").await.is_conflict());
    let e503 = get("err-plain").await;
    assert!(e503.is_service_unavailable());
    assert!(e503.message().contains("upstream proxy unavailable"));
    let oversized = get("too-large").await;
    assert_eq!(oversized.kind(), ClientErrorKind::Codec);
}

#[tokio::test]
async fn rejects_untrusted_server_cert_by_default() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "x", "Running", "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;

    // Default CaTrust::WebPkiRoots must reject the self-signed test CA.
    let strict_cfg = RemoteClientConfig::new(server.url()).unwrap();
    let strict = RemoteClient::from_config(strict_cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_scheduler());
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "x");
    let err = strict
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect_err("must reject untrusted CA");
    assert_eq!(err.kind(), ClientErrorKind::Transport);

    // Explicit opt-in InsecureSkipVerify connects cleanly.
    let insecure_cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_insecure_skip_tls_verify(true);
    let insecure = RemoteClient::from_config(insecure_cfg).unwrap();
    let obj = insecure
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect("explicit insecure opt-in");
    assert_eq!(obj.resource_version, "1");
}

// ============================================================================
// 5. Kubeconfig Loading (Inline Base64 + Relative Files + Multi-Context),
//    In-Cluster Discovery, and Debug Secret Redaction
// ============================================================================

#[tokio::test]
async fn kubeconfig_inline_and_relative_files_and_in_cluster() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let identity = req
            .peer_cert_cn
            .or_else(|| {
                req.headers
                    .get(AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "who", &identity, "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;
    let clock = SystemClock;

    // (a) Inline base64 kubeconfig generated by rk-authn::AdminKubeconfig
    let admin_kc = AdminKubeconfig::generate(&server.ca, &server.url(), &clock).unwrap();
    let yaml = admin_kc.to_yaml().unwrap();
    let inline_client = RemoteClient::from_kubeconfig_yaml(&yaml).expect("parse inline kubeconfig");
    let ctx = RequestContext::new(Identity::apiserver());
    let p: PodObj = inline_client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "who",
            &GetOptions::default(),
        )
        .await
        .expect("inline kubeconfig request");
    assert_eq!(p.0.status.phase, "rustkube-admin");

    // (b) Multi-context kubeconfig file with relative paths (CA, client cert/key, tokenFile)
    let tmp = TempDir::new().unwrap();
    let certs_dir = tmp.path().join("certs");
    fs::create_dir_all(&certs_dir).unwrap();
    fs::write(certs_dir.join("ca.crt"), server.ca.cert_pem()).unwrap();
    let leaf = server
        .ca
        .sign_leaf(
            &LeafCertSpec::client("rel-mtls-user", vec!["system:masters".to_owned()]),
            &clock,
        )
        .unwrap();
    fs::write(certs_dir.join("client.crt"), &leaf.cert_pem).unwrap();
    fs::write(certs_dir.join("client.key"), leaf.key_pem.as_bytes()).unwrap();
    fs::write(certs_dir.join("sa.token"), "rel-file-bearer-token\n").unwrap();

    let multi_yaml = format!(
        r#"apiVersion: v1
kind: Config
current-context: mtls-ctx
clusters:
- name: local
  cluster:
    server: "{server}"
    certificate-authority: certs/ca.crt
contexts:
- name: mtls-ctx
  context:
    cluster: local
    user: mtls-user
    namespace: kube-system
- name: token-ctx
  context:
    cluster: local
    user: token-user
users:
- name: mtls-user
  user:
    client-certificate: certs/client.crt
    client-key: certs/client.key
- name: token-user
  user:
    tokenFile: certs/sa.token
"#,
        server = server.url()
    );
    let kc_path = tmp.path().join("kubeconfig.yaml");
    fs::write(&kc_path, multi_yaml).unwrap();

    let cfg_mtls = RemoteClientConfig::from_kubeconfig_file(&kc_path).unwrap();
    assert_eq!(cfg_mtls.default_namespace.as_deref(), Some("kube-system"));
    let mtls_client = RemoteClient::from_config(cfg_mtls).unwrap();
    let r_mtls: PodObj = mtls_client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "who",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r_mtls.0.status.phase, "rel-mtls-user");

    let cfg_tok =
        RemoteClientConfig::from_kubeconfig_file_with_context(&kc_path, "token-ctx").unwrap();
    let tok_client = RemoteClient::from_config(cfg_tok).unwrap();
    let r_tok: PodObj = tok_client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "who",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r_tok.0.status.phase, "Bearer rel-file-bearer-token");

    // (c) In-cluster discovery via `in_cluster_from`
    let sa_dir = tmp.path().join("serviceaccount");
    fs::create_dir_all(&sa_dir).unwrap();
    fs::write(sa_dir.join("ca.crt"), server.ca.cert_pem()).unwrap();
    fs::write(sa_dir.join("token"), "in-cluster-sa-jwt\n").unwrap();
    fs::write(sa_dir.join("namespace"), "prod-ns\n").unwrap();

    let in_cluster_cfg =
        RemoteClientConfig::in_cluster_from("127.0.0.1", &server.addr.port().to_string(), &sa_dir)
            .expect("in_cluster_from");
    assert_eq!(in_cluster_cfg.default_namespace.as_deref(), Some("prod-ns"));
    let in_cluster_client = RemoteClient::from_config(in_cluster_cfg).unwrap();
    let r_ic: PodObj = in_cluster_client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "who",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(r_ic.0.status.phase, "Bearer in-cluster-sa-jwt");

    // IPv6 host bracketing in `in_cluster_from`
    let v6_cfg = RemoteClientConfig::in_cluster_from("fd00::1", "6443", &sa_dir).unwrap();
    assert_eq!(v6_cfg.server_url, "https://[fd00::1]:6443");
}

#[test]
fn debug_redacts_all_secrets() {
    let secret_tok = "eyJhbGciOiJFUzI1NiJ9.SUPER_SECRET_BEARER_TOKEN_12345";
    let secret_key =
        "-----BEGIN PRIVATE KEY-----\nSUPER_SECRET_KEY_MATERIAL_98765\n-----END PRIVATE KEY-----";

    let cfg = RemoteClientConfig::new("https://127.0.0.1:6443")
        .unwrap()
        .with_bearer_token(secret_tok)
        .with_client_cert_pem("CERT-DATA", secret_key);

    let cfg_dbg = format!("{cfg:?}");
    assert!(
        !cfg_dbg.contains("SUPER_SECRET_BEARER_TOKEN_12345"),
        "{cfg_dbg}"
    );
    assert!(
        !cfg_dbg.contains("SUPER_SECRET_KEY_MATERIAL_98765"),
        "{cfg_dbg}"
    );
    assert!(cfg_dbg.contains("[REDACTED]"), "{cfg_dbg}");

    let tok_src = TokenSource::Static(secret_tok.to_owned().into());
    let cert_src = ClientCertSource::InlinePem {
        cert_pem: b"cert".to_vec(),
        key_pem: secret_key.as_bytes().to_vec().into(),
    };
    let auth = ClientAuth::MtlsAndBearer {
        mtls: cert_src,
        bearer: tok_src,
    };
    let auth_dbg = format!("{auth:?}");
    assert!(!auth_dbg.contains("SUPER_SECRET"), "{auth_dbg}");
    assert!(auth_dbg.contains("[REDACTED]"), "{auth_dbg}");

    let client = RemoteClient::from_config(
        RemoteClientConfig::new("https://127.0.0.1:6443")
            .unwrap()
            .with_bearer_token(secret_tok)
            .with_insecure_skip_tls_verify(true),
    )
    .unwrap();
    let client_dbg = format!("{client:?}");
    assert!(!client_dbg.contains("SUPER_SECRET"), "{client_dbg}");
    assert!(client_dbg.contains("[REDACTED]"), "{client_dbg}");

    // Ensure insecure-skip-tls-verify + CA together in kubeconfig is rejected.
    let bad_kc = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
    insecure-skip-tls-verify: true
    certificate-authority: ca.crt
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {}
"#;
    let err = RemoteClientConfig::from_kubeconfig_yaml(bad_kc).unwrap_err();
    assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
    let _ = CaTrust::WebPkiRoots;
}

// ============================================================================
// 6. Security, TLS, Wire & Watch Polish Regression Tests (P1-1..P1-4, P2-1..P2-11)
// ============================================================================

#[tokio::test]
async fn p1_kubeconfig_standard_impersonation_sends_headers() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        assert_eq!(req.headers.get(AUTHORIZATION).unwrap(), "Bearer admin-tok");
        assert_eq!(req.headers.get("impersonate-user").unwrap(), "bob");
        assert_eq!(req.headers.get("impersonate-uid").unwrap(), "uid-77");
        let groups: Vec<&str> = req
            .headers
            .get_all("impersonate-group")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(groups, vec!["ops", "viewers"]);
        let extras: Vec<&str> = req
            .headers
            .get_all("impersonate-extra-scope%2fregion")
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(extras, vec!["us-east", "us-west"]);
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "imp-pod", "Running", "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;
    let tmp = TempDir::new().unwrap();
    let ca_path = tmp.path().join("ca.crt");
    fs::write(&ca_path, server.ca.cert_pem()).unwrap();

    let kc = format!(
        r#"apiVersion: v1
kind: Config
current-context: imp-ctx
clusters:
- name: cl
  cluster:
    server: "{server}"
    certificate-authority: ca.crt
contexts:
- name: imp-ctx
  context:
    cluster: cl
    user: admin-as-bob
users:
- name: admin-as-bob
  user:
    token: admin-tok
    as: bob
    as-uid: uid-77
    as-groups:
    - ops
    - viewers
    as-user-extra:
      scope/region:
      - us-east
      - us-west
"#,
        server = server.url()
    );
    let kc_path = tmp.path().join("kubeconfig.yaml");
    fs::write(&kc_path, kc).unwrap();

    let client = RemoteClient::from_kubeconfig_file(&kc_path).expect("build client");
    let ctx = RequestContext::new(Identity::apiserver());
    let pod: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "imp-pod",
            &GetOptions::default(),
        )
        .await
        .expect("impersonated get");
    assert_eq!(pod.0.metadata.name, "imp-pod");
}

#[test]
fn p1_forbids_cleartext_http_bearer_non_loopback_and_mtls() {
    let clock = SystemClock;
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();
    let leaf = ca
        .sign_leaf(&LeafCertSpec::client("alice", vec![]), &clock)
        .unwrap();

    // Non-loopback http:// + bearer token MUST be rejected by default.
    let err = RemoteClient::from_config(
        RemoteClientConfig::new("http://10.0.0.1:8080")
            .unwrap()
            .with_bearer_token("secret-token"),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

    let err_host = RemoteClient::from_config(
        RemoteClientConfig::new("http://apiserver.example.com:8080")
            .unwrap()
            .with_bearer_token("secret-token"),
    )
    .unwrap_err();
    assert_eq!(err_host.kind(), ClientErrorKind::InvalidArgument);

    // Explicit test-only opt-in allows non-loopback http:// + bearer token.
    RemoteClient::from_config(
        RemoteClientConfig::new("http://10.0.0.1:8080")
            .unwrap()
            .with_bearer_token("secret-token")
            .with_allow_insecure_http_bearer(true),
    )
    .expect("explicit opt-in allows non-loopback http bearer");

    // Loopback http:// (localhost, 127.0.0.1, [::1]) + bearer token is allowed.
    for loopback in [
        "http://127.0.0.1:8080",
        "http://localhost:8080",
        "http://[::1]:8080",
    ] {
        RemoteClient::from_config(
            RemoteClientConfig::new(loopback)
                .unwrap()
                .with_bearer_token("loopback-token"),
        )
        .expect("loopback http bearer allowed");
    }

    // mTLS over http:// is ALWAYS rejected (even on loopback and even with opt-in).
    let mtls_err = RemoteClient::from_config(
        RemoteClientConfig::new("http://127.0.0.1:8080")
            .unwrap()
            .with_client_cert_pem(leaf.cert_pem.as_bytes(), leaf.key_pem.as_bytes()),
    )
    .unwrap_err();
    assert_eq!(mtls_err.kind(), ClientErrorKind::InvalidArgument);

    let mtls_optin_err = RemoteClient::from_config(
        RemoteClientConfig::new("http://127.0.0.1:8080")
            .unwrap()
            .with_client_cert_pem(leaf.cert_pem.as_bytes(), leaf.key_pem.as_bytes())
            .with_bearer_token("tok")
            .with_allow_insecure_http_bearer(true),
    )
    .unwrap_err();
    assert_eq!(mtls_optin_err.kind(), ClientErrorKind::InvalidArgument);
}

#[tokio::test]
async fn p1_protobuf_list_many_tiny_items_hits_decode_budget() {
    use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};

    // Build a ~2.1 MiB typed protobuf PodList with DEFAULT_MAX_ELEMENTS + 1 tiny 2-byte items.
    // Well under DEFAULT_MAX_RESPONSE_BYTES (64 MiB), so only the cumulative decoded
    // element/memory budget stops heap amplification.
    let item_count = usize::try_from(rk_wire::json::DEFAULT_MAX_ELEMENTS).unwrap() + 1;
    let mut raw_body = Vec::with_capacity(item_count * 2);
    for _ in 0..item_count {
        raw_body.extend_from_slice(&[0x12, 0x00]); // tag 2 (items), len 0
    }
    let mut wire = Vec::with_capacity(raw_body.len() + 64);
    wire.extend_from_slice(&MAGIC);
    put_key(&mut wire, 1, WT_LEN);
    let tm = begin_nested(&mut wire);
    put_bytes(&mut wire, 1, b"v1");
    put_bytes(&mut wire, 2, b"PodList");
    end_nested(&mut wire, tm);
    put_bytes(&mut wire, 2, &raw_body);
    wire.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
    let wire_bytes = Bytes::from(wire);

    let handler: HandlerFn = Arc::new(move |_req: ObservedRequest| {
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, rk_client_api::MEDIA_TYPE_PROTOBUF)
            .body(full_body(wire_bytes.clone()))
            .unwrap()
    });
    let server = MockK8sServer::start(handler).await;
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes());
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let err = client
        .list(&ctx, &col, &ListOptions::default())
        .await
        .expect_err("oversized decoded protobuf list must be rejected");
    assert_eq!(err.kind(), ClientErrorKind::Codec);
    assert!(
        err.message().contains("budget exceeded"),
        "unexpected error: {}",
        err.message()
    );
}

#[tokio::test]
async fn p1_relist_and_watch_full_3_page_pagination_and_guards() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            assert!(
                req.query.contains("resourceVersion=77"),
                "watch must start at collection RV 77, got: {}",
                req.query
            );
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let pod = make_pod("default", "live-p5", "Running", "78");
                write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    "application/vnd.kubernetes.protobuf;stream=watch",
                )
                .body(streaming_body(rx))
                .unwrap();
        }

        // Enforce `limit=2` is preserved across all 3 pages.
        assert!(req.query.contains("limit=2"), "query: {}", req.query);
        let (items, cont, rv) = if req.query.contains("continue=page-2") {
            assert!(
                !req.query.contains("resourceVersion="),
                "continuation must not repeat resourceVersion: {}",
                req.query
            );
            (
                vec![
                    make_pod("default", "p2", "Running", "72"),
                    make_pod("default", "p3", "Running", "73"),
                ],
                "page-3",
                "77",
            )
        } else if req.query.contains("continue=page-3") {
            assert!(!req.query.contains("resourceVersion="));
            (vec![make_pod("default", "p4", "Running", "74")], "", "77")
        } else {
            (
                vec![
                    make_pod("default", "p0", "Running", "70"),
                    make_pod("default", "p1", "Running", "71"),
                ],
                "page-2",
                "77",
            )
        };
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: rv.to_owned(),
                continue_: cont.to_owned(),
                ..ListMeta::default()
            },
            items: Some(items),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });

    let server = MockK8sServer::start(handler).await;
    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes());
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let mut resumed = relist_and_watch(
        &client,
        &ctx,
        &col,
        &ListOptions {
            limit: 2,
            ..ListOptions::default()
        },
        &WatchOptions::new(),
    )
    .await
    .expect("3-page relist_and_watch");

    let snapshot = resumed.relist_snapshot.expect("snapshot");
    assert_eq!(snapshot.resource_version(), "77");
    assert!(snapshot.continue_token().is_empty());
    let names: Vec<String> = snapshot
        .items
        .iter()
        .map(|raw| PodObj::decode(&raw.body).unwrap().0.metadata.name)
        .collect();
    assert_eq!(names, vec!["p0", "p1", "p2", "p3", "p4"]);
    assert_eq!(resumed.resource_version, "77");

    let ev = resumed.stream.next_event().await.unwrap().unwrap();
    let live_pod = PodObj::decode(&ev.into_object().unwrap().body).unwrap();
    assert_eq!(live_pod.0.metadata.name, "live-p5");

    // Verify configured max_items cap rejects 5-item paginated relist when capped at 3.
    let cap_err = relist_and_watch_with_options(
        &client,
        &ctx,
        &col,
        &ListOptions {
            limit: 2,
            ..ListOptions::default()
        },
        &WatchOptions::new(),
        RelistOptions {
            max_items: Some(3),
            max_pages: Some(10),
        },
    )
    .await
    .expect_err("item cap must reject");
    assert_eq!(cap_err.kind(), ClientErrorKind::Codec);

    // Verify inconsistent collection RV across continuation pages is rejected.
    let bad_rv_handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let (cont, rv) = if req.query.contains("continue=p2") {
            ("", "88") // inconsistent RV!
        } else {
            ("p2", "77")
        };
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: rv.to_owned(),
                continue_: cont.to_owned(),
                ..ListMeta::default()
            },
            items: Some(vec![make_pod("default", "p0", "Running", rv)]),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });
    let bad_srv = MockK8sServer::start(bad_rv_handler).await;
    let bad_client = RemoteClient::from_config(
        RemoteClientConfig::new(bad_srv.url())
            .unwrap()
            .with_ca_pem(bad_srv.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let rv_err = relist_and_watch(
        &bad_client,
        &ctx,
        &col,
        &ListOptions {
            limit: 1,
            ..ListOptions::default()
        },
        &WatchOptions::new(),
    )
    .await
    .expect_err("inconsistent RV must fail");
    assert_eq!(rv_err.kind(), ClientErrorKind::Codec);
}

#[tokio::test]
async fn p2_watch_or_relist_recovers_inband_410_expired_and_preserves_first_event() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            if req.query.contains("resourceVersion=1") {
                // HTTP 200 OK with an IN-BAND `ERROR 410 Expired` watch frame!
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let expired = Status::expired("too old resource version: 1 (60)");
                    let encoded = EncodedBody::from_status(&expired, fmt).unwrap();
                    let mut buf = Vec::new();
                    write_proto_event_raw(EventType::Error, encoded.as_slice(), &mut buf).unwrap();
                    drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        "application/vnd.kubernetes.protobuf;stream=watch",
                    )
                    .body(streaming_body(rx))
                    .unwrap();
            }
            assert!(req.query.contains("resourceVersion=60"));
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let pod = make_pod("default", "after-inband-410", "Running", "61");
                write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    "application/vnd.kubernetes.protobuf;stream=watch",
                )
                .body(streaming_body(rx))
                .unwrap();
        }
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: "60".to_owned(),
                ..ListMeta::default()
            },
            items: Some(vec![make_pod("default", "snap-60", "Running", "60")]),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    // 1. In-band 410 Expired on HTTP 200 returns immediately without blocking and
    //    transparently relists + resumes when the stream is polled!
    let mut resumed = watch_or_relist(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("1"),
    )
    .await
    .expect("in-band 410 watch_or_relist returns immediately");
    assert!(
        resumed.relist_snapshot.is_none(),
        "HTTP 200 watch opens non-blockingly before in-band 410 arrives"
    );

    let ev_snap = resumed.stream.next_event().await.unwrap().unwrap();
    let snap_pod = PodObj::decode(&ev_snap.into_object().unwrap().body).unwrap();
    assert_eq!(snap_pod.0.metadata.name, "snap-60");
    assert_eq!(resumed.stream.relisted_resource_version(), Some("60"));

    let ev_end = resumed.stream.next_event().await.unwrap().unwrap();
    assert_eq!(
        ev_end,
        ClientWatchEvent::Bookmark {
            resource_version: "60".to_owned(),
            initial_events_end: true,
        }
    );

    let ev = resumed.stream.next_event().await.unwrap().unwrap();
    let pod = PodObj::decode(&ev.into_object().unwrap().body).unwrap();
    assert_eq!(pod.0.metadata.name, "after-inband-410");

    // 2. Non-410 immediate first event on a valid RV is preserved (never dropped).
    let mut healthy = watch_or_relist(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("60"),
    )
    .await
    .expect("healthy watch_or_relist");
    assert!(healthy.relist_snapshot.is_none());
    let first = healthy.stream.next_event().await.unwrap().unwrap();
    let first_pod = PodObj::decode(&first.into_object().unwrap().body).unwrap();
    assert_eq!(first_pod.0.metadata.name, "after-inband-410");
    assert_eq!(healthy.stream.relisted_resource_version(), None);
}

#[tokio::test]
async fn p2_kubeconfig_token_file_precedence_over_static_token() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let auth = req
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        respond_msg(StatusCode::OK, fmt, &make_pod("default", "tok", &auth, "1"))
    });
    let server = MockK8sServer::start(handler).await;
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("ca.crt"), server.ca.cert_pem()).unwrap();
    fs::write(tmp.path().join("live.token"), "token-from-file\n").unwrap();

    let kc = format!(
        r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: "{server}"
    certificate-authority: ca.crt
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user:
    token: static-stale-token
    tokenFile: live.token
"#,
        server = server.url()
    );
    let kc_path = tmp.path().join("kubeconfig.yaml");
    fs::write(&kc_path, kc).unwrap();

    let cfg = RemoteClientConfig::from_kubeconfig_file(&kc_path).unwrap();
    assert!(matches!(
        cfg.auth,
        ClientAuth::Bearer(TokenSource::File { .. })
    ));
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::apiserver());
    let pod: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "tok",
            &GetOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(pod.0.status.phase, "Bearer token-from-file");
}

#[tokio::test]
async fn p2_serialized_concurrent_token_and_mtls_refresh() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let cn = req.peer_cert_cn.unwrap_or_default();
        let auth = req
            .headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "conc", &format!("{cn}|{auth}"), "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;
    let clock = SystemClock;
    let cert1 = server
        .ca
        .sign_leaf(&LeafCertSpec::client("worker-v1", vec![]), &clock)
        .unwrap();
    let cert2 = server
        .ca
        .sign_leaf(&LeafCertSpec::client("worker-v2", vec![]), &clock)
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let tok_path = tmp.path().join("token");
    let cert_path = tmp.path().join("client.crt");
    let key_path = tmp.path().join("client.key");
    fs::write(&tok_path, "tok-v1\n").unwrap();
    fs::write(&cert_path, &cert1.cert_pem).unwrap();
    fs::write(&key_path, cert1.key_pem.as_bytes()).unwrap();

    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_bearer_token_file(&tok_path, Duration::ZERO)
        .with_client_cert_files(&cert_path, &key_path, Duration::ZERO);
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());

    // Rotate both token and mTLS cert atomically, then fan out 16 concurrent requests.
    fs::write(tmp.path().join("token.new"), "tok-v2\n").unwrap();
    fs::rename(tmp.path().join("token.new"), &tok_path).unwrap();
    fs::write(tmp.path().join("client.crt.new"), &cert2.cert_pem).unwrap();
    fs::write(tmp.path().join("client.key.new"), cert2.key_pem.as_bytes()).unwrap();
    fs::rename(tmp.path().join("client.crt.new"), &cert_path).unwrap();
    fs::rename(tmp.path().join("client.key.new"), &key_path).unwrap();

    let mut handles = Vec::with_capacity(16);
    for _ in 0..16 {
        let c = client.clone();
        let rctx = ctx.clone();
        handles.push(tokio::spawn(async move {
            c.get_typed::<PodObj>(
                &rctx,
                NamespaceScope::namespaced("default"),
                "conc",
                &GetOptions::default(),
            )
            .await
        }));
    }
    for h in handles {
        let pod = h.await.unwrap().expect("concurrent request succeeded");
        assert_eq!(pod.0.status.phase, "worker-v2|Bearer tok-v2");
    }
}

#[tokio::test]
async fn p2_single_overall_request_deadline_spans_headers_and_body() {
    let handler: AsyncHandlerFn = Arc::new(|_req: ObservedRequest| {
        Box::pin(async move {
            // Spend 100ms before sending headers, then 100ms before sending body (200ms total).
            tokio::time::sleep(Duration::from_millis(100)).await;
            let (tx, rx) = mpsc::channel(2);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let encoded = encode_kube_message(
                    &make_pod("default", "slow", "Running", "1"),
                    ContentFormat::Json,
                )
                .unwrap();
                drop(tx.send(Ok(Frame::data(encoded.bytes))).await);
            });
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, rk_client_api::MEDIA_TYPE_JSON)
                .body(streaming_body(rx))
                .unwrap()
        })
    });
    let server = MockK8sServer::start_async(handler).await;
    let timeouts = TimeoutConfig {
        request_timeout: Duration::from_millis(150),
        ..TimeoutConfig::default()
    };
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_timeouts(timeouts),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "slow");

    let start = Instant::now();
    let err = client
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect_err("must time out under single 150ms overall deadline");
    assert_eq!(err.kind(), ClientErrorKind::Timeout);
    assert!(
        start.elapsed() < Duration::from_millis(280),
        "elapsed {:?} exceeded single deadline budget",
        start.elapsed()
    );
}

#[tokio::test]
async fn p2_kubeconfig_tls_server_name_override() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "sni", "Running", "1"),
        )
    });
    // Server certificate ONLY has DNS SAN `apiserver.internal.example` (no 127.0.0.1!).
    let server = MockK8sServer::start_with_san(
        handler,
        vec!["apiserver.internal.example".to_owned()],
        vec![],
    )
    .await;
    let ctx = RequestContext::new(Identity::apiserver());
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "sni");

    // Without tls-server-name, connecting to 127.0.0.1 MUST fail certificate hostname verification.
    let without_sni = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let err = without_sni
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect_err("must fail without tls-server-name");
    assert_eq!(err.kind(), ClientErrorKind::Transport);

    // With kubeconfig `tls-server-name: apiserver.internal.example`, TLS succeeds.
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("ca.crt"), server.ca.cert_pem()).unwrap();
    let kc = format!(
        r#"apiVersion: v1
kind: Config
current-context: sni-ctx
clusters:
- name: cl
  cluster:
    server: "{server}"
    certificate-authority: ca.crt
    tls-server-name: apiserver.internal.example
contexts:
- name: sni-ctx
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {{}}
"#,
        server = server.url()
    );
    let kc_path = tmp.path().join("kubeconfig.yaml");
    fs::write(&kc_path, kc).unwrap();

    let with_sni = RemoteClient::from_kubeconfig_file(&kc_path).unwrap();
    let obj = with_sni
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect("tls-server-name override succeeds");
    assert_eq!(obj.resource_version, "1");
}

#[tokio::test]
async fn p2_pool_idle_timeout_evicts_idle_connections() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "pool", "Running", "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;
    let timeouts = TimeoutConfig {
        pool_idle_timeout: Duration::from_millis(40),
        http2_keep_alive_interval: None,
        ..TimeoutConfig::default()
    };
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_timeouts(timeouts),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::apiserver());
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "pool");

    client
        .get(&ctx, &target, &GetOptions::default())
        .await
        .unwrap();
    assert_eq!(server.connection_count(), 1);

    // Wait past pool_idle_timeout; because pool_timer(TokioTimer) is wired,
    // hyper-util evicts the idle connection and opens a fresh one.
    tokio::time::sleep(Duration::from_millis(120)).await;
    client
        .get(&ctx, &target, &GetOptions::default())
        .await
        .unwrap();
    assert!(
        server.connection_count() >= 2,
        "expected idle pool eviction to open a second connection, got {}",
        server.connection_count()
    );
}

#[tokio::test]
async fn p2_retry_after_http_date_header_on_429() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let status = Status::too_many_requests("throttled", 0);
        let encoded = EncodedBody::from_status(&status, fmt).unwrap();
        // Far-future valid RFC 7231 IMF-fixdate (always > current system clock).
        Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(CONTENT_TYPE, encoded.format.content_type())
            .header(RETRY_AFTER, "Wed, 01 Jan 2099 00:00:00 GMT")
            .body(full_body(encoded.bytes))
            .unwrap()
    });
    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::apiserver());
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "ra");

    let err = client
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect_err("429");
    assert!(err.is_too_many_requests());
    let delay = err
        .retry_after_seconds()
        .expect("HTTP-date Retry-After must produce positive delay");
    assert!(delay > 60, "expected large future delay, got {delay}");
}

#[test]
fn p2_bounded_file_reads_reject_oversized_credentials() {
    let tmp = TempDir::new().unwrap();

    // Oversized token file (> 64 KiB)
    let big_token = tmp.path().join("big.token");
    fs::write(&big_token, vec![b'a'; 64 * 1024 + 1]).unwrap();
    let err = RemoteClient::from_config(
        RemoteClientConfig::new("https://127.0.0.1:6443")
            .unwrap()
            .with_bearer_token_file(&big_token, Duration::from_secs(60)),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

    // Oversized CA bundle (> 512 KiB) via CaTrust::File
    let big_ca = tmp.path().join("big-ca.crt");
    fs::write(&big_ca, vec![b'b'; 512 * 1024 + 1]).unwrap();
    let ca_err = RemoteClient::from_config(
        RemoteClientConfig::new("https://127.0.0.1:6443")
            .unwrap()
            .with_ca_file(&big_ca),
    )
    .unwrap_err();
    assert_eq!(ca_err.kind(), ClientErrorKind::InvalidArgument);

    // Oversized in-cluster CA bundle
    let sa_dir = tmp.path().join("sa");
    fs::create_dir_all(&sa_dir).unwrap();
    fs::write(sa_dir.join("ca.crt"), vec![b'c'; 512 * 1024 + 1]).unwrap();
    fs::write(sa_dir.join("token"), "tok").unwrap();
    let ic_err = RemoteClientConfig::in_cluster_from("127.0.0.1", "6443", &sa_dir).unwrap_err();
    assert_eq!(ic_err.kind(), ClientErrorKind::InvalidArgument);
}

#[tokio::test]
async fn p2_with_insecure_skip_tls_verify_false_restores_webpki_roots() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "tls", "Running", "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;
    let ctx = RequestContext::new(Identity::apiserver());
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "tls");

    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_insecure_skip_tls_verify(true)
        .with_insecure_skip_tls_verify(false);
    assert!(matches!(cfg.ca_trust, CaTrust::WebPkiRoots));

    let client = RemoteClient::from_config(cfg).unwrap();
    let err = client
        .get(&ctx, &target, &GetOptions::default())
        .await
        .expect_err("restored WebPkiRoots must reject self-signed test CA");
    assert_eq!(err.kind(), ClientErrorKind::Transport);
}

#[test]
fn p2_rejects_partial_malformed_x509_ca_bundle() {
    let clock = SystemClock;
    let ca = ClusterCa::generate(&CaBootstrapConfig::default(), &clock).unwrap();

    // Valid PEM cert followed by a corrupt X.509 PEM block (valid base64, invalid ASN.1 DER).
    let mixed_pem = format!(
        "{}\n-----BEGIN CERTIFICATE-----\nbm90LWEtdmFsaWQteDUwOS1jZXJ0aWZpY2F0ZQ==\n-----END CERTIFICATE-----\n",
        ca.cert_pem()
    );
    let err = RemoteClient::from_config(
        RemoteClientConfig::new("https://127.0.0.1:6443")
            .unwrap()
            .with_ca_pem(mixed_pem.into_bytes()),
    )
    .unwrap_err();
    assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
}

#[tokio::test]
async fn r3_p1_rejects_explicit_empty_per_request_impersonation_even_with_kubeconfig_default() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        hits_c.fetch_add(1, Ordering::SeqCst);
        let fmt = negotiate_wire_format(&req.headers);
        let imp = req
            .headers
            .get("impersonate-user")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        respond_msg(StatusCode::OK, fmt, &make_pod("default", "p", &imp, "1"))
    });
    let server = MockK8sServer::start(handler).await;
    let tmp = TempDir::new().unwrap();
    fs::write(tmp.path().join("ca.crt"), server.ca.cert_pem()).unwrap();

    let kc = format!(
        r#"apiVersion: v1
kind: Config
current-context: imp-ctx
clusters:
- name: cl
  cluster:
    server: "{server}"
    certificate-authority: ca.crt
contexts:
- name: imp-ctx
  context:
    cluster: cl
    user: admin-as-bob
users:
- name: admin-as-bob
  user:
    token: super-admin-token
    as: bob
"#,
        server = server.url()
    );
    let kc_path = tmp.path().join("kubeconfig.yaml");
    fs::write(&kc_path, kc).unwrap();

    let client = RemoteClient::from_kubeconfig_file(&kc_path).unwrap();
    let target = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "p");

    // Explicit empty per-request impersonation MUST be rejected with InvalidArgument
    // (must NOT drop Impersonate-User and run as super-admin-token!).
    let empty_imp_ctx = RequestContext::new(Identity::kube_controller_manager())
        .with_impersonate(Identity::default());
    let err = client
        .get(&empty_imp_ctx, &target, &GetOptions::default())
        .await
        .expect_err("explicit empty impersonation must be rejected");
    assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "request with empty impersonation must never reach the server"
    );

    // Without per-request override, kubeconfig default impersonation `bob` applies cleanly.
    let default_ctx = RequestContext::new(Identity::kube_controller_manager());
    let pod: PodObj = client
        .get_typed(
            &default_ctx,
            NamespaceScope::namespaced("default"),
            "p",
            &GetOptions::default(),
        )
        .await
        .expect("default kubeconfig impersonation");
    assert_eq!(pod.0.status.phase, "bob");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn r3_p1_relist_and_watch_rejects_non_empty_initial_continue_token() {
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_c = Arc::clone(&hits);
    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        hits_c.fetch_add(1, Ordering::SeqCst);
        let fmt = negotiate_wire_format(&req.headers);
        respond_msg(
            StatusCode::OK,
            fmt,
            &PodList {
                type_meta: PodList::type_meta(),
                metadata: ListMeta {
                    resource_version: "10".to_owned(),
                    ..ListMeta::default()
                },
                items: Some(Vec::new()),
            },
        )
    });
    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");
    let bad_list_opts = ListOptions {
        continue_: "stale-page-2".to_owned(),
        ..ListOptions::default()
    };

    let err = relist_and_watch(&client, &ctx, &col, &bad_list_opts, &WatchOptions::new())
        .await
        .expect_err("relist_and_watch must reject non-empty initial continue token");
    assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

    let err2 = watch_or_relist(&client, &ctx, &col, &bad_list_opts, &WatchOptions::new())
        .await
        .expect_err("watch_or_relist must reject non-empty initial continue token");
    assert_eq!(err2.kind(), ClientErrorKind::InvalidArgument);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "invalid initial continue token must be rejected before issuing any HTTP request"
    );
}

#[tokio::test]
async fn r3_p2_watch_or_relist_recovers_delayed_350ms_inband_410_expired() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            if req.query.contains("resourceVersion=1") {
                // HTTP 200 OK with an IN-BAND `ERROR 410 Expired` delayed by 350 ms
                // (well past the old 250 ms hardcoded probe window!).
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    let expired = Status::expired("too old resource version: 1 (90)");
                    let encoded = EncodedBody::from_status(&expired, fmt).unwrap();
                    let mut buf = Vec::new();
                    write_proto_event_raw(EventType::Error, encoded.as_slice(), &mut buf).unwrap();
                    drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        "application/vnd.kubernetes.protobuf;stream=watch",
                    )
                    .body(streaming_body(rx))
                    .unwrap();
            }
            assert!(
                req.query.contains("resourceVersion=90"),
                "resumed watch must start at RV 90, got {}",
                req.query
            );
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let pod = make_pod("default", "after-delayed-410", "Running", "91");
                write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    "application/vnd.kubernetes.protobuf;stream=watch",
                )
                .body(streaming_body(rx))
                .unwrap();
        }
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: "90".to_owned(),
                ..ListMeta::default()
            },
            items: Some(vec![make_pod("default", "snap-90", "Running", "90")]),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let start = std::time::Instant::now();
    let mut resumed = watch_or_relist(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("1"),
    )
    .await
    .expect("HTTP 200 watch must return immediately without blocking for delayed 410");
    assert!(
        start.elapsed() < Duration::from_millis(200),
        "watch_or_relist must not block waiting for the 350ms delayed event (took {:?})",
        start.elapsed()
    );
    assert!(resumed.relist_snapshot.is_none());

    // Polling the stream transparently absorbs the 350ms delayed in-band 410,
    // emits the relisted snapshot item, emits the initial-events-end bookmark,
    // and continues on the resumed watch.
    let ev_snap = resumed.stream.next_event().await.unwrap().unwrap();
    let snap_pod = PodObj::decode(&ev_snap.into_object().unwrap().body).unwrap();
    assert_eq!(snap_pod.0.metadata.name, "snap-90");
    assert_eq!(resumed.stream.relisted_resource_version(), Some("90"));

    let ev_end = resumed.stream.next_event().await.unwrap().unwrap();
    assert_eq!(
        ev_end,
        ClientWatchEvent::Bookmark {
            resource_version: "90".to_owned(),
            initial_events_end: true,
        }
    );

    let ev = resumed.stream.next_event().await.unwrap().unwrap();
    let pod = PodObj::decode(&ev.into_object().unwrap().body).unwrap();
    assert_eq!(pod.0.metadata.name, "after-delayed-410");
}

#[tokio::test(flavor = "current_thread")]
async fn r3_p2_mtls_rotation_with_file_backed_ca_reloads_async() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        let cn = req.peer_cert_cn.unwrap_or_default();
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "ca-rot", &cn, "1"),
        )
    });
    let server = MockK8sServer::start(handler).await;
    let clock = SystemClock;
    let cert1 = server
        .ca
        .sign_leaf(&LeafCertSpec::client("async-ca-v1", vec![]), &clock)
        .unwrap();
    let cert2 = server
        .ca
        .sign_leaf(&LeafCertSpec::client("async-ca-v2", vec![]), &clock)
        .unwrap();

    let tmp = TempDir::new().unwrap();
    let ca_path = tmp.path().join("ca.crt");
    let cert_path = tmp.path().join("client.crt");
    let key_path = tmp.path().join("client.key");
    fs::write(&ca_path, server.ca.cert_pem()).unwrap();
    fs::write(&cert_path, &cert1.cert_pem).unwrap();
    fs::write(&key_path, cert1.key_pem.as_bytes()).unwrap();

    let cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_file(&ca_path)
        .with_client_cert_files(&cert_path, &key_path, Duration::ZERO);
    let client = RemoteClient::from_config(cfg).unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());

    let p1: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "ca-rot",
            &GetOptions::default(),
        )
        .await
        .expect("v1 request");
    assert_eq!(p1.0.status.phase, "async-ca-v1");

    // Rotate client cert/key on disk; active_http_client() reloads CaTrust::File via async I/O.
    fs::write(tmp.path().join("client.crt.new"), &cert2.cert_pem).unwrap();
    fs::write(tmp.path().join("client.key.new"), cert2.key_pem.as_bytes()).unwrap();
    fs::rename(tmp.path().join("client.crt.new"), &cert_path).unwrap();
    fs::rename(tmp.path().join("client.key.new"), &key_path).unwrap();

    let p2: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "ca-rot",
            &GetOptions::default(),
        )
        .await
        .expect("v2 request after async CA + mTLS rotation");
    assert_eq!(p2.0.status.phase, "async-ca-v2");
}

#[tokio::test]
async fn r3_p2_retry_after_zero_and_past_http_date_preserve_some_zero() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        // Body carries retryAfterSeconds = 30; Retry-After header must take precedence
        // even when it evaluates to 0 (literal "0" or past RFC 7231 HTTP-date).
        let status = Status::too_many_requests("throttled", 30);
        let encoded = EncodedBody::from_status(&status, fmt).unwrap();
        let mut resp = Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(CONTENT_TYPE, encoded.format.content_type());
        if req.path.ends_with("/ra-zero") {
            resp = resp.header(RETRY_AFTER, "0");
        } else if req.path.ends_with("/ra-past-date") {
            resp = resp.header(RETRY_AFTER, "Sun, 06 Nov 1994 08:49:37 GMT");
        } else if req.path.ends_with("/ra-pre-1970") {
            resp = resp.header(RETRY_AFTER, "Wed, 31 Dec 1969 23:59:59 GMT");
        } else if req.path.ends_with("/ra-invalid-date") {
            resp = resp.header(RETRY_AFTER, "Wed, 32 Dec 1969 23:59:59 GMT");
        }
        resp.body(full_body(encoded.bytes)).unwrap()
    });
    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::apiserver());

    let err_zero = client
        .get(
            &ctx,
            &ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "ra-zero"),
            &GetOptions::default(),
        )
        .await
        .expect_err("429 with Retry-After: 0");
    assert!(err_zero.is_too_many_requests());
    assert_eq!(err_zero.retry_after_seconds(), Some(0));

    let err_past = client
        .get(
            &ctx,
            &ObjectRef::namespaced(
                GroupVersionResource::core_v1("pods"),
                "default",
                "ra-past-date",
            ),
            &GetOptions::default(),
        )
        .await
        .expect_err("429 with past HTTP-date");
    assert!(err_past.is_too_many_requests());
    assert_eq!(err_past.retry_after_seconds(), Some(0));

    // Absent Retry-After header still falls back to StatusDetails.retryAfterSeconds = 30.
    let err_body = client
        .get(
            &ctx,
            &ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "default", "ra-body"),
            &GetOptions::default(),
        )
        .await
        .expect_err("429 without Retry-After header");
    assert!(err_body.is_too_many_requests());
    assert_eq!(err_body.retry_after_seconds(), Some(30));

    // Fix 7: Valid pre-1970 RFC 7231 HTTP-date evaluates to Some(0) and overrides retryAfterSeconds = 30.
    let err_pre_1970 = client
        .get(
            &ctx,
            &ObjectRef::namespaced(
                GroupVersionResource::core_v1("pods"),
                "default",
                "ra-pre-1970",
            ),
            &GetOptions::default(),
        )
        .await
        .expect_err("429 with pre-1970 HTTP-date");
    assert!(err_pre_1970.is_too_many_requests());
    assert_eq!(err_pre_1970.retry_after_seconds(), Some(0));

    // Invalid pre-1970 HTTP-date (day 32) is ignored and falls back to retryAfterSeconds = 30.
    let err_invalid_date = client
        .get(
            &ctx,
            &ObjectRef::namespaced(
                GroupVersionResource::core_v1("pods"),
                "default",
                "ra-invalid-date",
            ),
            &GetOptions::default(),
        )
        .await
        .expect_err("429 with invalid HTTP-date");
    assert!(err_invalid_date.is_too_many_requests());
    assert_eq!(err_invalid_date.retry_after_seconds(), Some(30));
}

#[tokio::test]
async fn r4_p2_watch_or_relist_returns_immediately_on_quiet_watch() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        assert!(req.query.contains("watch=true"));
        // Healthy quiet watch: opens HTTP 200 immediately and sends 0 events for >1s.
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1200)).await;
            let mut buf = Vec::new();
            let pod = make_pod("default", "quiet-pod", "Running", "101");
            write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
            drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                "application/vnd.kubernetes.protobuf;stream=watch",
            )
            .body(streaming_body(rx))
            .unwrap()
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let start = std::time::Instant::now();
    let mut resumed = rk_client_remote::watch_or_relist_with_options(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("100"),
        rk_client_remote::RelistOptions::default(),
    )
    .await
    .expect("quiet watch must open immediately");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "watch_or_relist_with_options blocked on quiet watch for {elapsed:?}"
    );
    assert!(resumed.relist_snapshot.is_none());
    assert_eq!(resumed.resource_version, "100");

    // Once the delayed first event eventually arrives, the stream yields it without relisting.
    let ev = resumed.stream.next_event().await.unwrap().unwrap();
    let pod = PodObj::decode(&ev.into_object().unwrap().body).unwrap();
    assert_eq!(pod.0.metadata.name, "quiet-pod");
    assert_eq!(resumed.stream.relisted_resource_version(), None);
}

#[tokio::test]
async fn r5_p1_inband_410_empty_relist_quiet_watch_immediately_emits_initial_events_end_bookmark() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            if req.query.contains("resourceVersion=1") {
                // Initial HTTP 200 watch emits in-band 410 Expired.
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let expired = Status::expired("too old resource version: 1 (42)");
                    let encoded = EncodedBody::from_status(&expired, fmt).unwrap();
                    let mut buf = Vec::new();
                    write_proto_event_raw(EventType::Error, encoded.as_slice(), &mut buf).unwrap();
                    drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        "application/vnd.kubernetes.protobuf;stream=watch",
                    )
                    .body(streaming_body(rx))
                    .unwrap();
            }
            assert!(
                req.query.contains("resourceVersion=42"),
                "resumed watch must start at relist RV 42, got {}",
                req.query
            );
            // Resumed watch stays completely quiet for 1.5s before yielding a live event.
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(1500)).await;
                let mut buf = Vec::new();
                let pod = make_pod("default", "later-live-43", "Running", "43");
                write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    "application/vnd.kubernetes.protobuf;stream=watch",
                )
                .body(streaming_body(rx))
                .unwrap();
        }
        // Relist returns an EMPTY snapshot (`0` items) at resourceVersion = "42".
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: "42".to_owned(),
                ..ListMeta::default()
            },
            items: Some(Vec::new()),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let mut resumed = watch_or_relist(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("1"),
    )
    .await
    .expect("watch_or_relist opens non-blockingly");

    // Polling RecoveringWatch MUST IMMEDIATELY emit the initial-events-end bookmark
    // carrying RV "42" without waiting for the 1.5s quiet resumed watch!
    let start = std::time::Instant::now();
    let ev = tokio::time::timeout(Duration::from_millis(500), resumed.stream.next_event())
        .await
        .expect(
            "initial-events-end bookmark must arrive immediately without waiting for quiet watch",
        )
        .unwrap()
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_millis(500),
        "bookmark took {:?}",
        start.elapsed()
    );
    assert!(ev.is_initial_events_end());
    assert_eq!(
        ev,
        ClientWatchEvent::Bookmark {
            resource_version: "42".to_owned(),
            initial_events_end: true,
        }
    );
    assert_eq!(resumed.stream.relisted_resource_version(), Some("42"));
}

#[tokio::test]
async fn r5_p1_inband_410_non_empty_relist_emits_items_then_bookmark_then_resumed() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            if req.query.contains("resourceVersion=5") {
                let (tx, rx) = mpsc::channel(4);
                tokio::spawn(async move {
                    let expired = Status::expired("too old resource version: 5 (77)");
                    let encoded = EncodedBody::from_status(&expired, fmt).unwrap();
                    let mut buf = Vec::new();
                    write_proto_event_raw(EventType::Error, encoded.as_slice(), &mut buf).unwrap();
                    drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
                });
                return Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        "application/vnd.kubernetes.protobuf;stream=watch",
                    )
                    .body(streaming_body(rx))
                    .unwrap();
            }
            assert!(
                req.query.contains("resourceVersion=77"),
                "resumed watch must start at relist RV 77, got {}",
                req.query
            );
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let pod = make_pod("default", "live-78", "Running", "78");
                write_proto_event(EventType::Modified, &pod, &mut buf).unwrap();
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    "application/vnd.kubernetes.protobuf;stream=watch",
                )
                .body(streaming_body(rx))
                .unwrap();
        }
        let list = PodList {
            type_meta: PodList::type_meta(),
            metadata: ListMeta {
                resource_version: "77".to_owned(),
                ..ListMeta::default()
            },
            items: Some(vec![
                make_pod("default", "snap-a", "Running", "70"),
                make_pod("default", "snap-b", "Pending", "75"),
            ]),
        };
        respond_msg(StatusCode::OK, fmt, &list)
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let mut resumed = watch_or_relist(
        &client,
        &ctx,
        &col,
        &ListOptions::default(),
        &WatchOptions::from_resource_version("5"),
    )
    .await
    .expect("watch_or_relist opens non-blockingly");

    // 1..N: Relisted snapshot items yielded as Added in order.
    let ev1 = resumed.stream.next_event().await.unwrap().unwrap();
    assert!(matches!(ev1, ClientWatchEvent::Added(_)));
    let p1 = PodObj::decode(&ev1.into_object().unwrap().body).unwrap();
    assert_eq!(p1.0.metadata.name, "snap-a");
    assert_eq!(resumed.stream.relisted_resource_version(), Some("77"));

    let ev2 = resumed.stream.next_event().await.unwrap().unwrap();
    assert!(matches!(ev2, ClientWatchEvent::Added(_)));
    let p2 = PodObj::decode(&ev2.into_object().unwrap().body).unwrap();
    assert_eq!(p2.0.metadata.name, "snap-b");

    // Demarcation bookmark with initial_events_end = true and relist_rv = "77".
    let ev3 = resumed.stream.next_event().await.unwrap().unwrap();
    assert!(ev3.is_initial_events_end());
    assert_eq!(
        ev3,
        ClientWatchEvent::Bookmark {
            resource_version: "77".to_owned(),
            initial_events_end: true,
        }
    );

    // Resumed watch events follow strictly after the bookmark.
    let ev4 = resumed.stream.next_event().await.unwrap().unwrap();
    assert!(matches!(ev4, ClientWatchEvent::Modified(_)));
    let p4 = PodObj::decode(&ev4.into_object().unwrap().body).unwrap();
    assert_eq!(p4.0.metadata.name, "live-78");
}

#[tokio::test]
async fn r7_p0_10_truncated_trailing_watch_frame_at_clean_eof_is_codec_error() {
    use rk_client_api::ClientErrorKind;

    // 1. Truncated JSON watch frame followed by clean HTTP EOF -> ClientErrorKind::Codec.
    let json_handler: HandlerFn = Arc::new(|_req: ObservedRequest| {
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let pod = make_pod("default", "ok-1", "Running", "1");
            let encoded = encode_kube_message(&pod, ContentFormat::Json).unwrap();
            let mut line = Vec::new();
            line.extend_from_slice(br#"{"type":"ADDED","object":"#);
            line.extend_from_slice(encoded.as_slice());
            line.extend_from_slice(b"}\n");
            buf.extend_from_slice(&line);
            // Append an incomplete trailing JSON frame and close cleanly.
            buf.extend_from_slice(br#"{"type":"MODIFIED","object":{"metadata":{"name":"trunc"#);
            drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "application/json;stream=watch")
            .body(streaming_body(rx))
            .unwrap()
    });
    let server = MockK8sServer::start(json_handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_wire_format(WirePreference::JsonOnly),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");
    let mut watch = client
        .watch(&ctx, &col, &WatchOptions::default())
        .await
        .expect("watch opens");
    let ev1 = watch
        .next_event()
        .await
        .unwrap()
        .expect("first valid JSON event");
    assert!(matches!(ev1, ClientWatchEvent::Added(_)));
    let err = watch
        .next_event()
        .await
        .expect("truncated trailing JSON frame must yield an error")
        .expect_err("must be Err");
    assert_eq!(
        err.kind(),
        ClientErrorKind::Codec,
        "truncated JSON frame at clean HTTP EOF must be Codec, not StreamClosed: {err}"
    );

    // 2. Truncated Protobuf watch frame followed by clean HTTP EOF -> ClientErrorKind::Codec.
    let proto_handler: HandlerFn = Arc::new(|_req: ObservedRequest| {
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let pod = make_pod("default", "ok-2", "Running", "2");
            write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
            // Append a length header claiming 50 bytes, but send only 5 bytes and close cleanly.
            buf.extend_from_slice(&50u32.to_be_bytes());
            buf.extend_from_slice(b"short");
            drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                "application/vnd.kubernetes.protobuf;stream=watch",
            )
            .body(streaming_body(rx))
            .unwrap()
    });
    let server_p = MockK8sServer::start(proto_handler).await;
    let client_p = RemoteClient::from_config(
        RemoteClientConfig::new(server_p.url())
            .unwrap()
            .with_ca_pem(server_p.ca.cert_pem().as_bytes())
            .with_wire_format(WirePreference::ProtobufPreferred),
    )
    .unwrap();
    let mut watch_p = client_p
        .watch(&ctx, &col, &WatchOptions::default())
        .await
        .expect("proto watch opens");
    let ev_p1 = watch_p
        .next_event()
        .await
        .unwrap()
        .expect("first valid proto event");
    assert!(matches!(ev_p1, ClientWatchEvent::Added(_)));
    let err_p = watch_p
        .next_event()
        .await
        .expect("truncated trailing proto frame must yield an error")
        .expect_err("must be Err");
    assert_eq!(
        err_p.kind(),
        ClientErrorKind::Codec,
        "truncated protobuf frame at clean HTTP EOF must be Codec, not StreamClosed: {err_p}"
    );

    // 3. Genuine mid-stream HTTP body transport error remains StreamClosed (resumable).
    let transport_handler: HandlerFn = Arc::new(|_req: ObservedRequest| {
        let (tx, rx) = mpsc::channel(4);
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let pod = make_pod("default", "ok-3", "Running", "3");
            write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
            drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(
                tx.send(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "simulated mid-stream reset",
                )))
                .await,
            );
        });
        Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                "application/vnd.kubernetes.protobuf;stream=watch",
            )
            .body(streaming_body(rx))
            .unwrap()
    });
    let server_t = MockK8sServer::start(transport_handler).await;
    let client_t = RemoteClient::from_config(
        RemoteClientConfig::new(server_t.url())
            .unwrap()
            .with_ca_pem(server_t.ca.cert_pem().as_bytes())
            .with_wire_format(WirePreference::ProtobufPreferred),
    )
    .unwrap();
    let mut watch_t = client_t
        .watch(&ctx, &col, &WatchOptions::default())
        .await
        .expect("transport watch opens");
    let ev_t1 = watch_t
        .next_event()
        .await
        .unwrap()
        .expect("first event before reset");
    assert!(matches!(ev_t1, ClientWatchEvent::Added(_)));
    let err_t = watch_t
        .next_event()
        .await
        .expect("transport error must surface")
        .expect_err("must be Err");
    assert_eq!(
        err_t.kind(),
        ClientErrorKind::StreamClosed,
        "mid-stream HTTP transport error must remain StreamClosed (resumable): {err_t}"
    );
}

#[tokio::test]
async fn conditional_get_etag_304_and_aggregated_discovery_negotiation() {
    let current_etag = Arc::new(Mutex::new("\"etag-v1\"".to_owned()));
    let current_body = Arc::new(Mutex::new(
        br#"{"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","metadata":{},"items":[]}"#
            .to_vec(),
    ));
    let observed_accepts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let observed_inms: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));

    let etag_h = Arc::clone(&current_etag);
    let body_h = Arc::clone(&current_body);
    let accepts_h = Arc::clone(&observed_accepts);
    let inms_h = Arc::clone(&observed_inms);
    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        let accept = req
            .headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        accepts_h.lock().unwrap().push(accept);
        let inm = req
            .headers
            .get(IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        inms_h.lock().unwrap().push(inm.clone());

        let tag = etag_h.lock().unwrap().clone();
        if inm.as_deref() == Some(tag.as_str()) {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(ETAG, tag)
                .body(full_body(Bytes::new()))
                .unwrap();
        }
        let body = body_h.lock().unwrap().clone();
        Response::builder()
            .status(StatusCode::OK)
            .header(
                CONTENT_TYPE,
                "application/json;g=apidiscovery.k8s.io;v=v2;as=APIGroupDiscoveryList",
            )
            .header(ETAG, tag)
            .body(full_body(Bytes::from(body)))
            .unwrap()
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    assert!(client.supports_watch_list());

    let ctx = RequestContext::new(Identity::kube_controller_manager());

    // 1. Initial Aggregated Discovery v2 GET returns 200 + ETag + full body.
    let first = client
        .get_aggregated_discovery(&ctx, "/apis", None)
        .await
        .expect("first discovery get");
    let etag1 = match first {
        ConditionalResponse::Modified { format, body, etag } => {
            assert_eq!(format, ContentFormat::Json);
            assert!(!body.is_empty());
            etag.expect("ETag returned")
        }
        other => panic!("expected Modified, got {other:?}"),
    };
    assert_eq!(etag1, "\"etag-v1\"");

    // 2. Conditional revalidation with matching ETag returns 304 Not Modified (0 body bytes).
    let second = client
        .get_aggregated_discovery(&ctx, "/apis", Some(&etag1))
        .await
        .expect("second conditional get");
    assert_eq!(
        second,
        ConditionalResponse::NotModified {
            etag: Some("\"etag-v1\"".to_owned()),
        }
    );

    // 3. Server changes ETag (e.g. CRD added): pooled connection reuses cleanly and gets 200 OK.
    *current_etag.lock().unwrap() = "\"etag-v2\"".to_owned();
    *current_body.lock().unwrap() =
        br#"{"kind":"APIGroupDiscoveryList","apiVersion":"apidiscovery.k8s.io/v2","metadata":{},"items":[{"metadata":{"name":"example.com"},"versions":[]}]}"#
            .to_vec();
    let third = client
        .get_aggregated_discovery(&ctx, "/apis", Some(&etag1))
        .await
        .expect("third conditional get");
    match third {
        ConditionalResponse::Modified { format, body, etag } => {
            assert_eq!(format, ContentFormat::Json);
            assert!(core::str::from_utf8(&body).unwrap().contains("example.com"));
            assert_eq!(etag.as_deref(), Some("\"etag-v2\""));
        }
        other => panic!("expected Modified after ETag change, got {other:?}"),
    }

    // Verify exact Aggregated Discovery v2 Accept header and If-None-Match progression.
    let accepts = observed_accepts.lock().unwrap().clone();
    assert_eq!(accepts.len(), 3);
    assert!(accepts.iter().all(|a| a == AGGREGATED_DISCOVERY_ACCEPT));
    let inms = observed_inms.lock().unwrap().clone();
    assert_eq!(
        inms,
        vec![
            None,
            Some("\"etag-v1\"".to_owned()),
            Some("\"etag-v1\"".to_owned()),
        ]
    );

    // 4. Invalid If-None-Match header rejected locally before hitting the network.
    let bad = client
        .get_path_conditional(&ctx, "/apis", None, Some("bad\r\nheader"))
        .await
        .unwrap_err();
    assert_eq!(bad.kind(), ClientErrorKind::InvalidArgument);
}

// ============================================================================
// PartialObjectMetadataList / PartialObjectMetadata list & watch tests
// ============================================================================

async fn run_metadata_list_and_watch_test(wire_pref: WirePreference) {
    let expected_list_accept = match wire_pref {
        WirePreference::ProtobufPreferred => {
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io,application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io;q=0.9,application/json;q=0.5"
        }
        WirePreference::JsonOnly => {
            "application/json;as=PartialObjectMetadataList;v=v1;g=meta.k8s.io,application/json;q=0.5"
        }
    };
    let expected_watch_accept = match wire_pref {
        WirePreference::ProtobufPreferred => {
            "application/vnd.kubernetes.protobuf;as=PartialObjectMetadata;v=v1;g=meta.k8s.io,application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io;q=0.9,application/json;q=0.5"
        }
        WirePreference::JsonOnly => {
            "application/json;as=PartialObjectMetadata;v=v1;g=meta.k8s.io,application/json;q=0.5"
        }
    };
    let fmt = wire_pref.preferred_content_format();

    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        let accept = req
            .headers
            .get(ACCEPT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if req.query.contains("watch=true") {
            assert_eq!(accept, expected_watch_accept);
            let (tx, rx) = mpsc::channel(8);
            tokio::spawn(async move {
                let mut stream_bytes = Vec::new();
                let mut p1 = make_pod("default", "meta-pod-1", "Running", "200");
                "uid-meta-1".clone_into(&mut p1.metadata.uid);
                let mut bm_end = Pod {
                    type_meta: Pod::type_meta(),
                    metadata: ObjectMeta {
                        resource_version: "200".to_owned(),
                        annotations: Some(BTreeMap::from([(
                            INITIAL_EVENTS_END_ANNOTATION.to_owned(),
                            "true".to_owned(),
                        )])),
                        ..ObjectMeta::default()
                    },
                    ..Pod::default()
                };
                let mut p1_mod = p1.clone();
                "201".clone_into(&mut p1_mod.metadata.resource_version);
                let mut bm_prog = Pod {
                    type_meta: Pod::type_meta(),
                    metadata: ObjectMeta {
                        resource_version: "202".to_owned(),
                        ..ObjectMeta::default()
                    },
                    ..Pod::default()
                };
                match fmt {
                    ContentFormat::Protobuf => {
                        for (ev, obj) in [
                            (EventType::Added, &p1),
                            (EventType::Bookmark, &bm_end),
                            (EventType::Modified, &p1_mod),
                            (EventType::Deleted, &p1_mod),
                            (EventType::Bookmark, &bm_prog),
                        ] {
                            let mut part = Vec::new();
                            rk_wire::encode_partial_protobuf(
                                obj,
                                rk_wire::MetaVersion::V1,
                                &mut part,
                            )
                            .unwrap();
                            write_proto_event_raw(ev, &part, &mut stream_bytes).unwrap();
                        }
                    }
                    ContentFormat::Json => {
                        for (ev, obj) in [
                            (EventType::Added, &p1),
                            (EventType::Bookmark, &bm_end),
                            (EventType::Modified, &p1_mod),
                            (EventType::Deleted, &p1_mod),
                            (EventType::Bookmark, &bm_prog),
                        ] {
                            let mut part = Vec::new();
                            rk_wire::encode_partial_json(obj, rk_wire::MetaVersion::V1, &mut part)
                                .unwrap();
                            if part.last() == Some(&b'\n') {
                                part.pop();
                            }
                            write_json_event_raw(ev, &part, &mut stream_bytes);
                        }
                    }
                    ContentFormat::Cbor => unreachable!(),
                }
                let _ = (&mut bm_end, &mut bm_prog);
                for chunk in stream_bytes.chunks(23) {
                    drop(
                        tx.send(Ok(Frame::data(Bytes::copy_from_slice(chunk))))
                            .await,
                    );
                }
            });
            let ct = match fmt {
                ContentFormat::Protobuf => "application/vnd.kubernetes.protobuf;stream=watch",
                ContentFormat::Json => "application/json;stream=watch",
                ContentFormat::Cbor => unreachable!(),
            };
            return Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, ct)
                .body(streaming_body(rx))
                .unwrap();
        }

        assert_eq!(accept, expected_list_accept);
        let mut p1 = make_pod("default", "meta-pod-1", "Running", "200");
        "uid-meta-1".clone_into(&mut p1.metadata.uid);
        let mut p2 = make_pod("default", "meta-pod-2", "Pending", "201");
        "uid-meta-2".clone_into(&mut p2.metadata.uid);
        let list = PodList {
            type_meta: TypeMeta::new("v1", "PodList"),
            metadata: ListMeta {
                resource_version: "205".to_owned(),
                ..ListMeta::default()
            },
            items: Some(vec![p1, p2]),
        };
        let mut body = Vec::new();
        let ct = match fmt {
            ContentFormat::Protobuf => {
                rk_wire::encode_partial_list_protobuf(&list, rk_wire::MetaVersion::V1, &mut body)
                    .unwrap();
                "application/vnd.kubernetes.protobuf"
            }
            ContentFormat::Json => {
                rk_wire::encode_partial_list_json(&list, rk_wire::MetaVersion::V1, &mut body)
                    .unwrap();
                "application/json"
            }
            ContentFormat::Cbor => unreachable!(),
        };
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, ct)
            .body(full_body(Bytes::from(body)))
            .unwrap()
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes())
            .with_wire_format(wire_pref),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    // 1. list_metadata via RkClient trait.
    let listed = RkClient::list_metadata(&client, &ctx, &col, &ListOptions::default())
        .await
        .expect("list_metadata");
    assert_eq!(listed.resource_version(), "205");
    assert_eq!(listed.items.len(), 2);
    assert_eq!(listed.items[0].body.format, fmt);
    assert_eq!(listed.items[0].resource_version, "200");
    let m0: PartialObjectMetadata =
        decode_kube_message(&listed.items[0].body).expect("decode item 0 partial");
    assert_eq!(m0.metadata.name, "meta-pod-1");
    assert_eq!(m0.metadata.uid, "uid-meta-1");
    let m1: PartialObjectMetadata =
        decode_kube_message(&listed.items[1].body).expect("decode item 1 partial");
    assert_eq!(m1.metadata.name, "meta-pod-2");
    assert_eq!(m1.metadata.uid, "uid-meta-2");

    // 2. watch_metadata via RkClient trait (ADDED, initial-events-end BOOKMARK, MODIFIED, DELETED, progress BOOKMARK).
    let mut watch = RkClient::watch_metadata(&client, &ctx, &col, &WatchOptions::watch_list())
        .await
        .expect("watch_metadata");
    let ev1 = watch.next_event().await.unwrap().expect("ev1");
    match ev1 {
        ClientWatchEvent::Added(raw) => {
            assert_eq!(raw.body.format, fmt);
            assert_eq!(raw.resource_version, "200");
            let m: PartialObjectMetadata = decode_kube_message(&raw.body).expect("decode added");
            assert_eq!(m.metadata.name, "meta-pod-1");
            assert_eq!(m.metadata.uid, "uid-meta-1");
        }
        other => panic!("expected Added, got {other:?}"),
    }
    let ev2 = watch.next_event().await.unwrap().expect("ev2");
    assert!(matches!(
        ev2,
        ClientWatchEvent::Bookmark {
            ref resource_version,
            initial_events_end: true
        } if resource_version == "200"
    ));
    let ev3 = watch.next_event().await.unwrap().expect("ev3");
    assert!(matches!(ev3, ClientWatchEvent::Modified(ref r) if r.resource_version == "201"));
    let ev4 = watch.next_event().await.unwrap().expect("ev4");
    assert!(matches!(ev4, ClientWatchEvent::Deleted(ref r) if r.resource_version == "201"));
    let ev5 = watch.next_event().await.unwrap().expect("ev5");
    assert!(matches!(
        ev5,
        ClientWatchEvent::Bookmark {
            ref resource_version,
            initial_events_end: false
        } if resource_version == "202"
    ));
    assert!(watch.next_event().await.is_none());
}

#[tokio::test]
async fn metadata_list_and_watch_protobuf() {
    Box::pin(run_metadata_list_and_watch_test(
        WirePreference::ProtobufPreferred,
    ))
    .await;
}

#[tokio::test]
async fn metadata_list_and_watch_json() {
    Box::pin(run_metadata_list_and_watch_test(WirePreference::JsonOnly)).await;
}

#[tokio::test]
async fn compression_advertises_accept_encoding_and_never_compresses_request_bodies() {
    type SeenHeaders = Vec<(String, Option<String>, Option<String>)>;
    let seen_headers: Arc<Mutex<SeenHeaders>> = Arc::new(Mutex::new(Vec::new()));
    let seen_clone = Arc::clone(&seen_headers);
    let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
        let ae = req
            .headers
            .get(ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let ce = req
            .headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        seen_clone
            .lock()
            .unwrap()
            .push((req.method.as_str().to_owned(), ae, ce));
        let fmt = negotiate_wire_format(&req.headers);
        if req.query.contains("watch=true") {
            let (tx, rx) = mpsc::channel(4);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let pod = make_pod("default", "w-hdr", "Running", "1");
                match fmt {
                    ContentFormat::Protobuf => {
                        write_proto_event(EventType::Added, &pod, &mut buf).unwrap();
                    }
                    ContentFormat::Json | ContentFormat::Cbor => {
                        write_json_event(EventType::Added, &pod, &mut buf).unwrap();
                    }
                }
                drop(tx.send(Ok(Frame::data(Bytes::from(buf)))).await);
            });
            return Response::builder()
                .status(StatusCode::OK)
                .header(
                    CONTENT_TYPE,
                    if fmt == ContentFormat::Protobuf {
                        "application/vnd.kubernetes.protobuf;stream=watch"
                    } else {
                        "application/json;stream=watch"
                    },
                )
                .body(streaming_body(rx))
                .unwrap();
        }
        respond_msg(
            StatusCode::OK,
            fmt,
            &make_pod("default", "echo-pod", "Running", "1"),
        )
    });

    let server = MockK8sServer::start(handler).await;
    let client = RemoteClient::from_config(
        RemoteClientConfig::new(server.url())
            .unwrap()
            .with_ca_pem(server.ca.cert_pem().as_bytes()),
    )
    .unwrap();
    let ctx = RequestContext::new(Identity::kube_controller_manager());
    let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

    let _: PodObj = client
        .get_typed(
            &ctx,
            NamespaceScope::namespaced("default"),
            "echo-pod",
            &GetOptions::default(),
        )
        .await
        .unwrap();

    let big_pod = PodObj(make_pod(
        "default",
        "created-pod",
        &"Running".repeat(500),
        "1",
    ));
    let _ = client
        .create_typed(&ctx, &big_pod, &CreateOptions::default())
        .await
        .unwrap();

    let mut w = client
        .watch(&ctx, &col, &WatchOptions::default())
        .await
        .unwrap();
    assert!(w.next_event().await.unwrap().is_ok());

    let log = seen_headers.lock().unwrap();
    assert_eq!(log.len(), 3);
    for (method, ae, ce) in log.iter() {
        assert_eq!(
            ae.as_deref(),
            Some("zstd, gzip"),
            "{method} must advertise Accept-Encoding: zstd, gzip"
        );
        assert!(
            ce.is_none(),
            "{method} must NOT compress outgoing request bodies by default (K8s compat)"
        );
    }
}

#[tokio::test]
async fn unary_zstd_and_gzip_success_error_and_zip_bomb_rejection() {
    use std::io::Write as _;

    for enc in ["zstd", "gzip"] {
        for pref in [WirePreference::JsonOnly, WirePreference::ProtobufPreferred] {
            let enc_owned = enc.to_owned();
            let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
                let fmt = negotiate_wire_format(&req.headers);
                let (status, raw) = if req.path.ends_with("/not-found") {
                    let st = Status::not_found(GroupResource::new("", "pods"), "not-found");
                    let body = EncodedBody::from_status(&st, fmt).unwrap();
                    (StatusCode::NOT_FOUND, body)
                } else if req.path.ends_with("/zip-bomb") {
                    let huge = vec![b'X'; 512 * 1024];
                    (StatusCode::OK, EncodedBody::new(fmt, huge))
                } else {
                    let pod = make_pod("default", "compressed-pod", &"Running-".repeat(200), "42");
                    let body = encode_kube_message(&pod, fmt).unwrap();
                    (StatusCode::OK, body)
                };
                let compressed = if enc_owned == "zstd" {
                    #[allow(clippy::disallowed_methods, reason = "test fixture")]
                    zstd::bulk::compress(raw.as_slice(), 3).unwrap()
                } else {
                    let mut g =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                    g.write_all(raw.as_slice()).unwrap();
                    g.finish().unwrap()
                };
                Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, raw.format.content_type())
                    .header(CONTENT_ENCODING, enc_owned.as_str())
                    .body(full_body(Bytes::from(compressed)))
                    .unwrap()
            });

            let server = MockK8sServer::start(handler).await;
            let mut cfg = RemoteClientConfig::new(server.url())
                .unwrap()
                .with_ca_pem(server.ca.cert_pem().as_bytes())
                .with_wire_format(pref);
            cfg.max_response_bytes = 64 * 1024;
            let client = RemoteClient::from_config(cfg).unwrap();
            let ctx = RequestContext::new(Identity::kube_controller_manager());

            // 1. Compressed 200 OK unary response round-trips cleanly.
            let got: PodObj = client
                .get_typed(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    "compressed-pod",
                    &GetOptions::default(),
                )
                .await
                .unwrap();
            assert_eq!(got.0.metadata.name, "compressed-pod");
            assert_eq!(got.0.metadata.resource_version, "42");
            assert_eq!(got.0.status.phase, "Running-".repeat(200));

            // 2. Compressed 404 NotFound Status error response decompresses cleanly.
            let err = client
                .get(
                    &ctx,
                    &ObjectRef::namespaced(
                        GroupVersionResource::core_v1("pods"),
                        "default",
                        "not-found",
                    ),
                    &GetOptions::default(),
                )
                .await
                .expect_err("expected 404");
            assert!(err.is_not_found(), "enc={enc} pref={pref:?}: {err}");

            // 3. Zip bomb (tiny compressed body -> 512 KiB > 64 KiB cap) is rejected cleanly.
            let bomb_err = client
                .get(
                    &ctx,
                    &ObjectRef::namespaced(
                        GroupVersionResource::core_v1("pods"),
                        "default",
                        "zip-bomb",
                    ),
                    &GetOptions::default(),
                )
                .await
                .expect_err("zip bomb must be rejected");
            assert_eq!(
                bomb_err.kind(),
                ClientErrorKind::Codec,
                "enc={enc} pref={pref:?}: {bomb_err}"
            );
        }
    }
}

#[tokio::test]
async fn streaming_watch_zstd_and_gzip_incremental_flush_split_chunks_and_bounds() {
    use std::io::Write as _;

    for enc in ["zstd", "gzip"] {
        for pref in [WirePreference::JsonOnly, WirePreference::ProtobufPreferred] {
            let enc_owned = enc.to_owned();
            let gate = Arc::new(tokio::sync::Notify::new());
            let gate_srv = Arc::clone(&gate);

            let handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
                let fmt = negotiate_wire_format(&req.headers);
                let enc_name = enc_owned.clone();
                let gate_task = Arc::clone(&gate_srv);
                let (tx, rx) = mpsc::channel(32);

                tokio::spawn(async move {
                    let encode_ev = |name: &str, rv: &str| {
                        let pod = make_pod("default", name, &"Running-state-".repeat(40), rv);
                        let mut raw = Vec::new();
                        match fmt {
                            ContentFormat::Protobuf => {
                                write_proto_event(EventType::Added, &pod, &mut raw).unwrap();
                            }
                            ContentFormat::Json | ContentFormat::Cbor => {
                                write_json_event(EventType::Added, &pod, &mut raw).unwrap();
                            }
                        }
                        raw
                    };

                    if enc_name == "zstd" {
                        let mut z = zstd::stream::write::Encoder::new(Vec::new(), 1).unwrap();
                        z.window_log(16).unwrap();

                        // Event 1: flush immediately, split into tiny 7-byte chunks!
                        z.write_all(&encode_ev("ev-1", "10")).unwrap();
                        z.flush().unwrap();
                        let c1 = std::mem::take(z.get_mut());
                        for piece in c1.chunks(7) {
                            drop(
                                tx.send(Ok(Frame::data(Bytes::copy_from_slice(piece))))
                                    .await,
                            );
                        }

                        // Wait until client proves it ALREADY decoded event 1 before event 2 or EOF!
                        gate_task.notified().await;

                        // Event 2 + clean zstd frame epilogue.
                        z.write_all(&encode_ev("ev-2", "11")).unwrap();
                        let c2 = z.finish().unwrap();
                        drop(tx.send(Ok(Frame::data(Bytes::from(c2)))).await);
                    } else {
                        let mut g =
                            flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());

                        // Event 1: Z_SYNC_FLUSH immediately, split into 3-byte chunks (splits 10-byte gzip header!).
                        g.write_all(&encode_ev("ev-1", "10")).unwrap();
                        g.flush().unwrap();
                        let c1 = std::mem::take(g.get_mut());
                        for piece in c1.chunks(3) {
                            drop(
                                tx.send(Ok(Frame::data(Bytes::copy_from_slice(piece))))
                                    .await,
                            );
                        }

                        // Wait until client proves it ALREADY decoded event 1 before event 2 or EOF!
                        gate_task.notified().await;

                        // Event 2 + clean gzip CRC32/ISIZE trailer.
                        g.write_all(&encode_ev("ev-2", "11")).unwrap();
                        let c2 = g.finish().unwrap();
                        drop(tx.send(Ok(Frame::data(Bytes::from(c2)))).await);
                    }
                });

                Response::builder()
                    .status(StatusCode::OK)
                    .header(
                        CONTENT_TYPE,
                        if fmt == ContentFormat::Protobuf {
                            "application/vnd.kubernetes.protobuf;stream=watch"
                        } else {
                            "application/json;stream=watch"
                        },
                    )
                    .header(CONTENT_ENCODING, enc_owned.as_str())
                    .body(streaming_body(rx))
                    .unwrap()
            });

            let server = MockK8sServer::start(handler).await;
            let client = RemoteClient::from_config(
                RemoteClientConfig::new(server.url())
                    .unwrap()
                    .with_ca_pem(server.ca.cert_pem().as_bytes())
                    .with_wire_format(pref),
            )
            .unwrap();
            let ctx = RequestContext::new(Identity::kube_controller_manager());
            let mut watch = client
                .watch_typed::<PodObj>(
                    &ctx,
                    NamespaceScope::namespaced("default"),
                    &WatchOptions::default(),
                )
                .await
                .unwrap();

            // Event 1 MUST arrive while server is blocked on `gate` (proves incremental decompression without EOF!).
            let ev1 = tokio::time::timeout(Duration::from_secs(3), watch.next_event())
                .await
                .expect("event 1 must arrive immediately without waiting for EOF")
                .unwrap()
                .unwrap();
            match ev1 {
                ClientWatchEvent::Added(p) => assert_eq!(p.0.metadata.name, "ev-1"),
                other => panic!("unexpected ev1 ({enc} {pref:?}): {other:?}"),
            }

            // Now release event 2 + EOF trailer.
            gate.notify_one();

            let ev2 = watch.next_event().await.unwrap().unwrap();
            match ev2 {
                ClientWatchEvent::Added(p) => assert_eq!(p.0.metadata.name, "ev-2"),
                other => panic!("unexpected ev2 ({enc} {pref:?}): {other:?}"),
            }
            assert!(
                watch.next_event().await.is_none(),
                "clean compressed watch EOF ({enc} {pref:?})"
            );
        }

        // Watch zip-bomb rejection + truncated stream rejection.
        let enc_bomb = enc.to_owned();
        let bomb_handler: HandlerFn = Arc::new(move |req: ObservedRequest| {
            let truncated = req.query.contains("resourceVersion=999");
            let payload = if truncated {
                // Valid start of compressed stream, abruptly truncated before epilogue/trailer.
                if enc_bomb == "zstd" {
                    #[allow(clippy::disallowed_methods, reason = "test fixture")]
                    let full =
                        zstd::bulk::compress(b"{\"type\":\"ADDED\",\"object\":{}}\n", 1).unwrap();
                    full[..full.len().saturating_sub(3)].to_vec()
                } else {
                    let mut g =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
                    g.write_all(b"{\"type\":\"ADDED\",\"object\":{}}\n")
                        .unwrap();
                    let full = g.finish().unwrap();
                    full[..full.len().saturating_sub(4)].to_vec()
                }
            } else {
                // Giant single incomplete JSON frame (512 KiB > 32 KiB max_watch_frame_bytes).
                let mut huge = b"{\"type\":\"ADDED\",\"object\":{\"data\":\"".to_vec();
                huge.extend(std::iter::repeat_n(b'Z', 512 * 1024));
                if enc_bomb == "zstd" {
                    #[allow(clippy::disallowed_methods, reason = "test fixture")]
                    zstd::bulk::compress(&huge, 3).unwrap()
                } else {
                    let mut g =
                        flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
                    g.write_all(&huge).unwrap();
                    g.finish().unwrap()
                }
            };
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/json;stream=watch")
                .header(CONTENT_ENCODING, enc_bomb.as_str())
                .body(full_body(Bytes::from(payload)))
                .unwrap()
        });

        let server_b = MockK8sServer::start(bomb_handler).await;
        let mut cfg_b = RemoteClientConfig::new(server_b.url())
            .unwrap()
            .with_ca_pem(server_b.ca.cert_pem().as_bytes())
            .with_wire_format(WirePreference::JsonOnly);
        cfg_b.max_watch_frame_bytes = 32 * 1024;
        let client_b = RemoteClient::from_config(cfg_b).unwrap();
        let ctx = RequestContext::new(Identity::kube_controller_manager());
        let col = CollectionRef::namespaced(GroupVersionResource::core_v1("pods"), "default");

        let mut bomb_watch = client_b
            .watch(&ctx, &col, &WatchOptions::default())
            .await
            .unwrap();
        let bomb_err = bomb_watch
            .next_event()
            .await
            .expect("zip bomb watch must error")
            .expect_err("must be Err");
        assert_eq!(
            bomb_err.kind(),
            ClientErrorKind::Codec,
            "{enc} watch zip bomb must fail with Codec: {bomb_err}"
        );

        let mut trunc_watch = client_b
            .watch(&ctx, &col, &WatchOptions::from_resource_version("999"))
            .await
            .unwrap();
        // Either the truncated first event or the EOF check must fail with Codec.
        let mut saw_err = None;
        while let Some(res) = trunc_watch.next_event().await {
            if let Err(e) = res {
                saw_err = Some(e);
                break;
            }
        }
        let trunc_err = saw_err.expect("truncated compressed watch stream must fail with Codec");
        assert_eq!(
            trunc_err.kind(),
            ClientErrorKind::Codec,
            "{enc} truncated watch must fail with Codec: {trunc_err}"
        );
    }
}

#[tokio::test]
async fn opt_in_outbound_request_zstd_compression() {
    let handler: HandlerFn = Arc::new(|req: ObservedRequest| {
        let ce = req
            .headers
            .get(CONTENT_ENCODING)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let decoded = if ce.as_deref() == Some("zstd") {
            zstd::stream::decode_all(req.body.as_ref()).expect("valid zstd request body")
        } else {
            req.body.to_vec()
        };
        let fmt = negotiate_wire_format(&req.headers);
        let req_fmt = req
            .headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map_or(fmt, |ct| {
                if ct.contains("protobuf") {
                    ContentFormat::Protobuf
                } else {
                    ContentFormat::Json
                }
            });
        let pod = PodObj::decode(&EncodedBody::new(req_fmt, decoded)).expect("valid pod body");
        let mut resp = make_pod(
            "default",
            &pod.0.metadata.name,
            ce.as_deref().unwrap_or("identity"),
            "7",
        );
        resp.metadata.annotations = pod.0.metadata.annotations;
        respond_msg(StatusCode::CREATED, fmt, &resp)
    });
    let server = MockK8sServer::start(handler).await;
    let ctx = RequestContext::new(Identity::kube_controller_manager());

    // Large repetitive payload (> 256 B) compresses well with zstd.
    let mut big_pod = make_pod("default", "big-zstd", "Pending", "");
    big_pod.metadata.annotations = Some(BTreeMap::from([(
        "blob".to_owned(),
        "compressible-payload-".repeat(40),
    )]));
    let big_obj = PodObj(big_pod);

    // Default config disables outbound Content-Encoding: zstd for stock K8s compatibility.
    let default_cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes());
    assert!(!default_cfg.request_zstd);
    let default_client = RemoteClient::from_config(default_cfg).unwrap();
    let created_default: PodObj = default_client
        .create_typed(&ctx, &big_obj, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created_default.0.status.phase, "identity");

    // Opt-in request_zstd compresses large outbound payloads and sets Content-Encoding: zstd.
    let zstd_cfg = RemoteClientConfig::new(server.url())
        .unwrap()
        .with_ca_pem(server.ca.cert_pem().as_bytes())
        .with_request_zstd(true);
    assert!(zstd_cfg.request_zstd);
    let zstd_client = RemoteClient::from_config(zstd_cfg).unwrap();
    let created_zstd: PodObj = zstd_client
        .create_typed(&ctx, &big_obj, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created_zstd.0.status.phase, "zstd");

    // Small payload (< 256 B) stays uncompressed even with request_zstd enabled.
    let small_obj = PodObj(make_pod("default", "tiny", "Pending", ""));
    let created_small: PodObj = zstd_client
        .create_typed(&ctx, &small_obj, &CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(created_small.0.status.phase, "identity");
}
