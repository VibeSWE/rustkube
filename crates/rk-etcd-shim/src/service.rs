//! `tonic` gRPC service adapters and dual HTTP/1.1 + HTTP/2 server listener.
//!
//! Serves all five etcd v3 gRPC services (`KV`, `Watch`, `Lease`, `Maintenance`,
//! `Cluster`) alongside HTTP `/health`, `/livez`, `/readyz`, and `/version`
//! endpoints on a single TCP listener.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use futures_core::Stream;
use http::{Request as HttpRequest, Response as HttpResponse, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder as AutoBuilder;
use rk_store_api::KvStore;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::server::{Grpc, NamedService, StreamingService, UnaryService};
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};
use tower_service::Service;

use crate::backend::{ETCD_SERVER_VERSION, ETCD_STORAGE_VERSION, EtcdBackend, ShimConfig};
use crate::proto::etcdserverpb::{
    AlarmRequest, AlarmResponse, CompactionRequest, CompactionResponse, DefragmentRequest,
    DefragmentResponse, DeleteRangeRequest, DeleteRangeResponse, HashKvRequest, HashKvResponse,
    HashRequest, HashResponse, LeaseGrantRequest, LeaseGrantResponse, LeaseKeepAliveRequest,
    LeaseKeepAliveResponse, LeaseLeasesRequest, LeaseLeasesResponse, LeaseRevokeRequest,
    LeaseRevokeResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, MemberListRequest,
    MemberListResponse, PutRequest, PutResponse, RangeRequest, RangeResponse, StatusRequest,
    StatusResponse, TxnRequest, TxnResponse, WatchRequest, WatchResponse,
};
use crate::watch::{WatchResponseStream, spawn_watch_stream};

/// Additional gRPC framing overhead added to `max_request_bytes` (matching etcd's 512 KiB).
const GRPC_OVERHEAD_BYTES: usize = 512 * 1024;
/// Bounded channel capacity for `LeaseKeepAlive` responses.
const KEEPALIVE_CHANNEL_CAPACITY: usize = 64;
/// Periodic interval for pruning lease history even when no leases are active.
const LEASE_HISTORY_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
/// Retry backoff when a lease expiry store commit hits a transient error.
const LEASE_EXPIRY_RETRY_BACKOFF: Duration = Duration::from_millis(50);

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// Minimal [`Stream`] wrapper around a Tokio [`mpsc::Receiver`].
#[derive(Debug)]
pub struct ReceiverStream<T> {
    inner: mpsc::Receiver<T>,
}

impl<T> ReceiverStream<T> {
    fn new(inner: mpsc::Receiver<T>) -> Self {
        Self { inner }
    }
}

impl<T> Stream for ReceiverStream<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.poll_recv(cx)
    }
}

fn new_grpc<T, U>(max_request_bytes: usize) -> Grpc<ProstCodec<T, U>>
where
    T: prost::Message + Default + 'static,
    U: prost::Message + Default + 'static,
{
    let max_decode = if max_request_bytes == 0 {
        usize::MAX
    } else {
        max_request_bytes.saturating_add(GRPC_OVERHEAD_BYTES)
    };
    Grpc::new(ProstCodec::<T, U>::default())
        .max_decoding_message_size(max_decode)
        .max_encoding_message_size(usize::MAX)
}

fn unimplemented_grpc() -> HttpResponse<BoxBody> {
    Status::unimplemented("method not implemented").into_http()
}

// ------------------------------------------------------------------ KV service

/// `tonic` gRPC service implementing `/etcdserverpb.KV/*`.
pub struct KvGrpcService<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> Clone for KvGrpcService<S> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
        }
    }
}

impl<S: KvStore> NamedService for KvGrpcService<S> {
    const NAME: &'static str = "etcdserverpb.KV";
}

macro_rules! unary_svc {
    ($name:ident, $req:ty, $resp:ty, $method:ident) => {
        struct $name<S: KvStore>(Arc<EtcdBackend<S>>);
        impl<S: KvStore> UnaryService<$req> for $name<S> {
            type Response = $resp;
            type Future = BoxFuture<Result<Response<$resp>, Status>>;
            fn call(&mut self, request: Request<$req>) -> Self::Future {
                let backend = Arc::clone(&self.0);
                Box::pin(async move {
                    backend
                        .$method(request.into_inner())
                        .await
                        .map(Response::new)
                        .map_err(|e| *e)
                })
            }
        }
    };
}

unary_svc!(RangeSvc, RangeRequest, RangeResponse, range);
unary_svc!(PutSvc, PutRequest, PutResponse, put);
unary_svc!(
    DeleteRangeSvc,
    DeleteRangeRequest,
    DeleteRangeResponse,
    delete_range
);
unary_svc!(TxnSvc, TxnRequest, TxnResponse, txn);
unary_svc!(CompactSvc, CompactionRequest, CompactionResponse, compact);

impl<S: KvStore> Service<HttpRequest<BoxBody>> for KvGrpcService<S> {
    type Response = HttpResponse<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<BoxBody>) -> Self::Future {
        let backend = Arc::clone(&self.backend);
        let max_bytes = backend.config().max_request_bytes;
        match req.uri().path() {
            "/etcdserverpb.KV/Range" => Box::pin(async move {
                let mut grpc = new_grpc::<RangeResponse, RangeRequest>(max_bytes);
                Ok(grpc.unary(RangeSvc(backend), req).await)
            }),
            "/etcdserverpb.KV/Put" => Box::pin(async move {
                let mut grpc = new_grpc::<PutResponse, PutRequest>(max_bytes);
                Ok(grpc.unary(PutSvc(backend), req).await)
            }),
            "/etcdserverpb.KV/DeleteRange" => Box::pin(async move {
                let mut grpc = new_grpc::<DeleteRangeResponse, DeleteRangeRequest>(max_bytes);
                Ok(grpc.unary(DeleteRangeSvc(backend), req).await)
            }),
            "/etcdserverpb.KV/Txn" => Box::pin(async move {
                let mut grpc = new_grpc::<TxnResponse, TxnRequest>(max_bytes);
                Ok(grpc.unary(TxnSvc(backend), req).await)
            }),
            "/etcdserverpb.KV/Compact" => Box::pin(async move {
                let mut grpc = new_grpc::<CompactionResponse, CompactionRequest>(max_bytes);
                Ok(grpc.unary(CompactSvc(backend), req).await)
            }),
            _ => Box::pin(async { Ok(unimplemented_grpc()) }),
        }
    }
}

// --------------------------------------------------------------- Watch service

/// `tonic` gRPC service implementing `/etcdserverpb.Watch/Watch`.
pub struct WatchGrpcService<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> Clone for WatchGrpcService<S> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
        }
    }
}

impl<S: KvStore> NamedService for WatchGrpcService<S> {
    const NAME: &'static str = "etcdserverpb.Watch";
}

struct WatchStreamSvc<S: KvStore>(Arc<EtcdBackend<S>>);

impl<S: KvStore> StreamingService<WatchRequest> for WatchStreamSvc<S> {
    type Response = WatchResponse;
    type ResponseStream = WatchResponseStream;
    type Future = BoxFuture<Result<Response<Self::ResponseStream>, Status>>;

    fn call(&mut self, request: Request<Streaming<WatchRequest>>) -> Self::Future {
        let backend = Arc::clone(&self.0);
        Box::pin(async move {
            let stream = spawn_watch_stream(backend, request.into_inner());
            Ok(Response::new(stream))
        })
    }
}

impl<S: KvStore> Service<HttpRequest<BoxBody>> for WatchGrpcService<S> {
    type Response = HttpResponse<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<BoxBody>) -> Self::Future {
        let backend = Arc::clone(&self.backend);
        let max_bytes = backend.config().max_request_bytes;
        match req.uri().path() {
            "/etcdserverpb.Watch/Watch" => Box::pin(async move {
                let mut grpc = new_grpc::<WatchResponse, WatchRequest>(max_bytes);
                Ok(grpc.streaming(WatchStreamSvc(backend), req).await)
            }),
            _ => Box::pin(async { Ok(unimplemented_grpc()) }),
        }
    }
}

// --------------------------------------------------------------- Lease service

/// `tonic` gRPC service implementing `/etcdserverpb.Lease/*`.
pub struct LeaseGrpcService<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> Clone for LeaseGrpcService<S> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
        }
    }
}

impl<S: KvStore> NamedService for LeaseGrpcService<S> {
    const NAME: &'static str = "etcdserverpb.Lease";
}

unary_svc!(
    LeaseGrantSvc,
    LeaseGrantRequest,
    LeaseGrantResponse,
    lease_grant
);
unary_svc!(
    LeaseRevokeSvc,
    LeaseRevokeRequest,
    LeaseRevokeResponse,
    lease_revoke
);
unary_svc!(
    LeaseTimeToLiveSvc,
    LeaseTimeToLiveRequest,
    LeaseTimeToLiveResponse,
    lease_time_to_live
);
unary_svc!(
    LeaseLeasesSvc,
    LeaseLeasesRequest,
    LeaseLeasesResponse,
    lease_leases
);

struct LeaseKeepAliveSvc<S: KvStore>(Arc<EtcdBackend<S>>);

impl<S: KvStore> StreamingService<LeaseKeepAliveRequest> for LeaseKeepAliveSvc<S> {
    type Response = LeaseKeepAliveResponse;
    type ResponseStream = ReceiverStream<Result<LeaseKeepAliveResponse, Status>>;
    type Future = BoxFuture<Result<Response<Self::ResponseStream>, Status>>;

    fn call(&mut self, request: Request<Streaming<LeaseKeepAliveRequest>>) -> Self::Future {
        let backend = Arc::clone(&self.0);
        Box::pin(async move {
            let mut inbound = request.into_inner();
            let (tx, rx) = mpsc::channel(KEEPALIVE_CHANNEL_CAPACITY);
            tokio::spawn(async move {
                loop {
                    let req = tokio::select! {
                        biased;
                        _ = tx.closed() => break,
                        msg = inbound.message() => match msg {
                            Ok(Some(req)) => req,
                            _ => break,
                        }
                    };
                    let ttl = backend.leases().keep_alive(req.id).unwrap_or(0);
                    let resp = LeaseKeepAliveResponse {
                        header: Some(backend.current_header()),
                        id: req.id,
                        ttl,
                    };
                    let sent = tokio::select! {
                        biased;
                        _ = tx.closed() => false,
                        res = tx.send(Ok(resp)) => res.is_ok(),
                    };
                    if !sent {
                        break;
                    }
                }
            });
            Ok(Response::new(ReceiverStream::new(rx)))
        })
    }
}

impl<S: KvStore> Service<HttpRequest<BoxBody>> for LeaseGrpcService<S> {
    type Response = HttpResponse<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<BoxBody>) -> Self::Future {
        let backend = Arc::clone(&self.backend);
        let max_bytes = backend.config().max_request_bytes;
        match req.uri().path() {
            "/etcdserverpb.Lease/LeaseGrant" => Box::pin(async move {
                let mut grpc = new_grpc::<LeaseGrantResponse, LeaseGrantRequest>(max_bytes);
                Ok(grpc.unary(LeaseGrantSvc(backend), req).await)
            }),
            "/etcdserverpb.Lease/LeaseRevoke" => Box::pin(async move {
                let mut grpc = new_grpc::<LeaseRevokeResponse, LeaseRevokeRequest>(max_bytes);
                Ok(grpc.unary(LeaseRevokeSvc(backend), req).await)
            }),
            "/etcdserverpb.Lease/LeaseKeepAlive" => Box::pin(async move {
                let mut grpc = new_grpc::<LeaseKeepAliveResponse, LeaseKeepAliveRequest>(max_bytes);
                Ok(grpc.streaming(LeaseKeepAliveSvc(backend), req).await)
            }),
            "/etcdserverpb.Lease/LeaseTimeToLive" => Box::pin(async move {
                let mut grpc =
                    new_grpc::<LeaseTimeToLiveResponse, LeaseTimeToLiveRequest>(max_bytes);
                Ok(grpc.unary(LeaseTimeToLiveSvc(backend), req).await)
            }),
            "/etcdserverpb.Lease/LeaseLeases" => Box::pin(async move {
                let mut grpc = new_grpc::<LeaseLeasesResponse, LeaseLeasesRequest>(max_bytes);
                Ok(grpc.unary(LeaseLeasesSvc(backend), req).await)
            }),
            _ => Box::pin(async { Ok(unimplemented_grpc()) }),
        }
    }
}

// --------------------------------------------------------- Maintenance service

/// `tonic` gRPC service implementing `/etcdserverpb.Maintenance/*`.
pub struct MaintenanceGrpcService<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> Clone for MaintenanceGrpcService<S> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
        }
    }
}

impl<S: KvStore> NamedService for MaintenanceGrpcService<S> {
    const NAME: &'static str = "etcdserverpb.Maintenance";
}

unary_svc!(AlarmSvc, AlarmRequest, AlarmResponse, alarm);
unary_svc!(StatusSvc, StatusRequest, StatusResponse, status);
unary_svc!(
    DefragmentSvc,
    DefragmentRequest,
    DefragmentResponse,
    defragment
);
unary_svc!(HashSvc, HashRequest, HashResponse, hash);
unary_svc!(HashKvSvc, HashKvRequest, HashKvResponse, hash_kv);

impl<S: KvStore> Service<HttpRequest<BoxBody>> for MaintenanceGrpcService<S> {
    type Response = HttpResponse<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<BoxBody>) -> Self::Future {
        let backend = Arc::clone(&self.backend);
        let max_bytes = backend.config().max_request_bytes;
        match req.uri().path() {
            "/etcdserverpb.Maintenance/Alarm" => Box::pin(async move {
                let mut grpc = new_grpc::<AlarmResponse, AlarmRequest>(max_bytes);
                Ok(grpc.unary(AlarmSvc(backend), req).await)
            }),
            "/etcdserverpb.Maintenance/Status" => Box::pin(async move {
                let mut grpc = new_grpc::<StatusResponse, StatusRequest>(max_bytes);
                Ok(grpc.unary(StatusSvc(backend), req).await)
            }),
            "/etcdserverpb.Maintenance/Defragment" => Box::pin(async move {
                let mut grpc = new_grpc::<DefragmentResponse, DefragmentRequest>(max_bytes);
                Ok(grpc.unary(DefragmentSvc(backend), req).await)
            }),
            "/etcdserverpb.Maintenance/Hash" => Box::pin(async move {
                let mut grpc = new_grpc::<HashResponse, HashRequest>(max_bytes);
                Ok(grpc.unary(HashSvc(backend), req).await)
            }),
            "/etcdserverpb.Maintenance/HashKV" => Box::pin(async move {
                let mut grpc = new_grpc::<HashKvResponse, HashKvRequest>(max_bytes);
                Ok(grpc.unary(HashKvSvc(backend), req).await)
            }),
            _ => Box::pin(async { Ok(unimplemented_grpc()) }),
        }
    }
}

// ------------------------------------------------------------- Cluster service

/// `tonic` gRPC service implementing `/etcdserverpb.Cluster/*`.
pub struct ClusterGrpcService<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> Clone for ClusterGrpcService<S> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
        }
    }
}

impl<S: KvStore> NamedService for ClusterGrpcService<S> {
    const NAME: &'static str = "etcdserverpb.Cluster";
}

unary_svc!(
    MemberListSvc,
    MemberListRequest,
    MemberListResponse,
    member_list
);

impl<S: KvStore> Service<HttpRequest<BoxBody>> for ClusterGrpcService<S> {
    type Response = HttpResponse<BoxBody>;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: HttpRequest<BoxBody>) -> Self::Future {
        let backend = Arc::clone(&self.backend);
        let max_bytes = backend.config().max_request_bytes;
        match req.uri().path() {
            "/etcdserverpb.Cluster/MemberList" => Box::pin(async move {
                let mut grpc = new_grpc::<MemberListResponse, MemberListRequest>(max_bytes);
                Ok(grpc.unary(MemberListSvc(backend), req).await)
            }),
            _ => Box::pin(async { Ok(unimplemented_grpc()) }),
        }
    }
}

// -------------------------------------------------------- Dual HTTP/gRPC server

/// Build a `tonic` [`Routes`] router serving all five etcd v3 services.
pub fn build_grpc_routes<S: KvStore>(backend: Arc<EtcdBackend<S>>) -> Routes {
    Routes::new(KvGrpcService {
        backend: Arc::clone(&backend),
    })
    .add_service(WatchGrpcService {
        backend: Arc::clone(&backend),
    })
    .add_service(LeaseGrpcService {
        backend: Arc::clone(&backend),
    })
    .add_service(MaintenanceGrpcService {
        backend: Arc::clone(&backend),
    })
    .add_service(ClusterGrpcService { backend })
    .prepare()
}

fn text_http_response(status: StatusCode, body: &'static str) -> HttpResponse<BoxBody> {
    let body = Full::new(Bytes::from_static(body.as_bytes()))
        .map_err(|never: Infallible| match never {})
        .boxed_unsync();
    HttpResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(body)
        .unwrap_or_else(|_| HttpResponse::new(tonic::body::empty_body()))
}

fn json_http_response(status: StatusCode, body: &'static str) -> HttpResponse<BoxBody> {
    let body = Full::new(Bytes::from_static(body.as_bytes()))
        .map_err(|never: Infallible| match never {})
        .boxed_unsync();
    HttpResponse::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json")
        .body(body)
        .unwrap_or_else(|_| HttpResponse::new(tonic::body::empty_body()))
}

fn is_grpc_request(req: &HttpRequest<Incoming>) -> bool {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/grpc"))
        || req.uri().path().starts_with("/etcdserverpb.")
}

async fn handle_http_or_grpc(
    mut routes: Routes,
    req: HttpRequest<Incoming>,
) -> Result<HttpResponse<BoxBody>, Infallible> {
    if !is_grpc_request(&req) {
        match req.uri().path() {
            "/health" => {
                return Ok(json_http_response(
                    StatusCode::OK,
                    r#"{"health":"true","reason":""}"#,
                ));
            }
            "/livez" | "/readyz" => {
                return Ok(text_http_response(StatusCode::OK, "ok\n"));
            }
            "/version" => {
                let payload = concat!(
                    r#"{"etcdserver":""#,
                    "3.7.3",
                    r#"","etcdcluster":""#,
                    "3.7.0",
                    r#"","storage":""#,
                    "3.7.0",
                    r#""}"#
                );
                debug_assert_eq!(ETCD_SERVER_VERSION, "3.7.3");
                debug_assert_eq!(ETCD_STORAGE_VERSION, "3.7.0");
                return Ok(json_http_response(StatusCode::OK, payload));
            }
            _ => {
                return Ok(json_http_response(
                    StatusCode::NOT_FOUND,
                    r#"{"error":"not found"}"#,
                ));
            }
        }
    }

    let (parts, body) = req.into_parts();
    let boxed = body
        .map_err(|e| Status::internal(e.to_string()))
        .boxed_unsync();
    let tonic_req = HttpRequest::from_parts(parts, boxed);
    Ok(routes
        .call(tonic_req)
        .await
        .unwrap_or_else(|e| Status::internal(e.to_string()).into_http()))
}

/// Handle to a running `rk-etcd-shim` TCP server and background lease expiry task.
#[derive(Debug)]
pub struct ServerHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    accept_task: JoinHandle<()>,
    expiry_task: JoinHandle<()>,
}

impl ServerHandle {
    /// Local socket address the server is listening on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// HTTP endpoint URL (e.g. `http://127.0.0.1:2379`).
    pub fn endpoint_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Initiate graceful shutdown and wait for server tasks to terminate.
    pub async fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            // Receiver may already have dropped if the accept loop exited early.
            #[allow(clippy::let_underscore_must_use)]
            let _ = tx.send(());
        }
        // Best-effort join during server shutdown.
        drop(self.accept_task.await);
        drop(self.expiry_task.await);
    }
}

/// Spawn the background lease expiry and historical lease pruning loop for `backend`.
pub fn spawn_lease_expiry<S: KvStore>(
    backend: Arc<EtcdBackend<S>>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let wakeup = Arc::clone(backend.leases().wakeup());
        loop {
            if *shutdown_rx.borrow() {
                return;
            }
            let now = Instant::now();
            let (_expired, had_error) = backend.expire_due_leases(now).await;

            let next_wake = if had_error {
                Instant::now() + LEASE_EXPIRY_RETRY_BACKOFF
            } else {
                let prune_wake = Instant::now() + LEASE_HISTORY_PRUNE_INTERVAL;
                match backend.leases().next_deadline() {
                    Some(deadline) => deadline.min(prune_wake),
                    None => prune_wake,
                }
            };

            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        return;
                    }
                }
                _ = tokio::time::sleep_until(next_wake) => {}
                _ = wakeup.notified() => {}
            }
        }
    })
}

/// Serve `store` over etcd v3 gRPC + HTTP `/health`/`/version` on `listener`.
///
/// Updates `config.advertise_client_urls` if empty to match `listener.local_addr()`.
pub fn serve_on_listener<S: KvStore>(
    store: Arc<S>,
    mut config: ShimConfig,
    listener: TcpListener,
) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
    let addr = listener.local_addr()?;
    if config.advertise_client_urls.is_empty() {
        config.advertise_client_urls = vec![format!("http://{addr}")];
    }

    let backend = Arc::new(EtcdBackend::new(store, config));
    let routes = build_grpc_routes(Arc::clone(&backend));

    let (shutdown_tx, mut shutdown_oneshot) = oneshot::channel::<()>();
    let (stop_tx, stop_rx) = watch::channel(false);

    let expiry_task = spawn_lease_expiry(Arc::clone(&backend), stop_rx.clone());

    let accept_task = tokio::spawn(async move {
        let mut conn_tasks: Vec<JoinHandle<()>> = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown_oneshot => {
                    // Receivers may already have been dropped during shutdown.
                    #[allow(clippy::let_underscore_must_use)]
                    let _ = stop_tx.send(true);
                    break;
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _peer)) => {
                            // Best-effort TCP_NODELAY; connection still functions if unsupported.
                            drop(stream.set_nodelay(true));
                            let io = TokioIo::new(stream);
                            let routes = routes.clone();
                            let mut conn_stop = stop_rx.clone();
                            conn_tasks.retain(|h| !h.is_finished());
                            // PERF-ALLOW(spawn-in-loop): TCP accept loop spawns one connection task per accepted socket
                            conn_tasks.push(tokio::spawn(async move {
                                let mut builder = AutoBuilder::new(TokioExecutor::new());
                                builder.http1().timer(TokioTimer::new());
                                builder
                                    .http2()
                                    .timer(TokioTimer::new())
                                    .max_concurrent_streams(4096)
                                    .initial_stream_window_size(1024 * 1024)
                                    .initial_connection_window_size(4 * 1024 * 1024)
                                    .keep_alive_interval(Some(Duration::from_secs(30)))
                                    .keep_alive_timeout(Duration::from_secs(20));

                                let svc = hyper::service::service_fn(move |req: HttpRequest<Incoming>| {
                                    handle_http_or_grpc(routes.clone(), req)
                                });
                                let conn = builder.serve_connection(io, svc);
                                tokio::pin!(conn);
                                tokio::select! {
                                    _ = &mut conn => {}
                                    _ = conn_stop.changed() => {
                                        conn.as_mut().graceful_shutdown();
                                        // Best-effort bounded drain on graceful server shutdown.
                                        drop(tokio::time::timeout(Duration::from_secs(2), conn).await);
                                    }
                                }
                            }));
                        }
                        Err(_) => {
                            // PERF-ALLOW(fast-polling-timer): transient TcpListener::accept error backoff, not a steady-state polling loop
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }
        for handle in conn_tasks {
            handle.abort();
        }
    });

    Ok((
        backend,
        ServerHandle {
            addr,
            shutdown_tx: Some(shutdown_tx),
            accept_task,
            expiry_task,
        },
    ))
}
