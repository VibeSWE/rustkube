//! `tonic` gRPC service adapters and dual HTTP/1.1 + HTTP/2 server listener.
//!
//! Serves all five etcd v3 gRPC services (`KV`, `Watch`, `Lease`, `Maintenance`,
//! `Cluster`) alongside HTTP `/health`, `/livez`, `/readyz`, and `/version`
//! endpoints on a single TCP listener.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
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
use tokio::net::{TcpListener, TcpStream};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::Instant;
use tonic::body::BoxBody;
use tonic::codec::ProstCodec;
use tonic::server::{Grpc, NamedService, ServerStreamingService, StreamingService, UnaryService};
use tonic::service::Routes;
use tonic::{Request, Response, Status, Streaming};
use tower_service::Service;

use crate::backend::{ETCD_SERVER_VERSION, ETCD_STORAGE_VERSION, EtcdBackend, ShimConfig};
use crate::ha::{FORWARDED_HEADER, HaClusterHook};
use crate::proto::etcdserverpb::{
    AlarmRequest, AlarmResponse, CompactionRequest, CompactionResponse, DefragmentRequest,
    DefragmentResponse, DeleteRangeRequest, DeleteRangeResponse, HashKvRequest, HashKvResponse,
    HashRequest, HashResponse, LeaseGrantRequest, LeaseGrantResponse, LeaseKeepAliveRequest,
    LeaseKeepAliveResponse, LeaseLeasesRequest, LeaseLeasesResponse, LeaseRevokeRequest,
    LeaseRevokeResponse, LeaseTimeToLiveRequest, LeaseTimeToLiveResponse, MemberListRequest,
    MemberListResponse, PutRequest, PutResponse, RangeRequest, RangeResponse, SnapshotRequest,
    SnapshotResponse, StatusRequest, StatusResponse, TxnRequest, TxnResponse, WatchRequest,
    WatchResponse,
};
use crate::proto::grpc_health_v1::{
    HealthCheckRequest, HealthCheckResponse, health_check_response::ServingStatus,
};
use crate::watch::{WatchResponseStream, spawn_watch_stream_with_opts};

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

macro_rules! unary_svc_forwarded {
    ($name:ident, $req:ty, $resp:ty, $method:ident) => {
        struct $name<S: KvStore>(Arc<EtcdBackend<S>>);
        impl<S: KvStore> UnaryService<$req> for $name<S> {
            type Response = $resp;
            type Future = BoxFuture<Result<Response<$resp>, Status>>;
            fn call(&mut self, request: Request<$req>) -> Self::Future {
                let backend = Arc::clone(&self.0);
                let forwarded = request.metadata().get(FORWARDED_HEADER).is_some();
                Box::pin(async move {
                    backend
                        .$method(request.into_inner(), forwarded)
                        .await
                        .map(Response::new)
                        .map_err(|e| *e)
                })
            }
        }
    };
}

unary_svc!(RangeSvc, RangeRequest, RangeResponse, range);
unary_svc_forwarded!(PutSvc, PutRequest, PutResponse, put_maybe_forwarded);
unary_svc_forwarded!(
    DeleteRangeSvc,
    DeleteRangeRequest,
    DeleteRangeResponse,
    delete_range_maybe_forwarded
);
unary_svc_forwarded!(TxnSvc, TxnRequest, TxnResponse, txn_maybe_forwarded);
unary_svc_forwarded!(
    CompactSvc,
    CompactionRequest,
    CompactionResponse,
    compact_maybe_forwarded
);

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
        let require_leader = request
            .metadata()
            .get("hasleader")
            .and_then(|v| v.to_str().ok())
            == Some("true");
        Box::pin(async move {
            let stream =
                spawn_watch_stream_with_opts(backend, request.into_inner(), require_leader);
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

unary_svc_forwarded!(
    LeaseGrantSvc,
    LeaseGrantRequest,
    LeaseGrantResponse,
    lease_grant_maybe_forwarded
);
unary_svc_forwarded!(
    LeaseRevokeSvc,
    LeaseRevokeRequest,
    LeaseRevokeResponse,
    lease_revoke_maybe_forwarded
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
            backend.reject_leases_in_ha().map_err(|s| *s)?;
            let mut inbound = request.into_inner();
            let (tx, rx) = mpsc::channel(KEEPALIVE_CHANNEL_CAPACITY);
            let shutdown = backend.shutdown_requested();
            tokio::spawn(async move {
                tokio::pin!(shutdown);
                loop {
                    let req = tokio::select! {
                        biased;
                        _ = tx.closed() => break,
                        // Server shutdown: end the response stream so the connection drains.
                        () = &mut shutdown => break,
                        msg = inbound.message() => match msg {
                            Ok(Some(req)) => req,
                            _ => break,
                        }
                    };
                    let ttl = backend.lease_keep_alive_once(req.id).await.unwrap_or(0);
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

struct SnapshotSvc<S: KvStore>(Arc<EtcdBackend<S>>);
impl<S: KvStore> ServerStreamingService<SnapshotRequest> for SnapshotSvc<S> {
    type Response = SnapshotResponse;
    type ResponseStream = crate::snapshot::SnapshotResponseStream;
    type Future = BoxFuture<Result<Response<Self::ResponseStream>, Status>>;

    fn call(&mut self, _request: Request<SnapshotRequest>) -> Self::Future {
        let backend = Arc::clone(&self.0);
        Box::pin(async move {
            let (header, data) = crate::snapshot::capture_snapshot_db(&backend)
                .await
                .map_err(|e| *e)?;
            let stream = crate::snapshot::SnapshotResponseStream::new(
                header,
                data,
                backend.shutdown_receiver(),
            );
            Ok(Response::new(stream))
        })
    }
}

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
            "/etcdserverpb.Maintenance/Snapshot" => Box::pin(async move {
                let mut grpc = new_grpc::<SnapshotResponse, SnapshotRequest>(max_bytes);
                Ok(grpc.server_streaming(SnapshotSvc(backend), req).await)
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

// ------------------------------------------------------------- Health service

/// `tonic` gRPC service implementing `/grpc.health.v1.Health/Check`.
pub struct HealthGrpcService<S: KvStore> {
    backend: Arc<EtcdBackend<S>>,
}

impl<S: KvStore> Clone for HealthGrpcService<S> {
    fn clone(&self) -> Self {
        Self {
            backend: Arc::clone(&self.backend),
        }
    }
}

impl<S: KvStore> NamedService for HealthGrpcService<S> {
    const NAME: &'static str = "grpc.health.v1.Health";
}

struct HealthCheckSvc<S: KvStore>(Arc<EtcdBackend<S>>);

impl<S: KvStore> UnaryService<HealthCheckRequest> for HealthCheckSvc<S> {
    type Response = HealthCheckResponse;
    type Future = BoxFuture<Result<Response<HealthCheckResponse>, Status>>;

    fn call(&mut self, _request: Request<HealthCheckRequest>) -> Self::Future {
        let backend = Arc::clone(&self.0);
        Box::pin(async move {
            if !backend.is_healthy() {
                return Ok(Response::new(HealthCheckResponse {
                    status: ServingStatus::NotServing as i32,
                }));
            }
            // In HA mode, briefly wait for a leader hint if a member just rejoined or
            // finished a network fault recovery, matching etcd's cluster health check.
            if let Some(cluster) = backend.cluster() {
                if cluster
                    .resolve_leader_node(Duration::from_secs(3))
                    .await
                    .is_none()
                {
                    return Ok(Response::new(HealthCheckResponse {
                        status: ServingStatus::NotServing as i32,
                    }));
                }
            }
            Ok(Response::new(HealthCheckResponse {
                status: ServingStatus::Serving as i32,
            }))
        })
    }
}

impl<S: KvStore> Service<HttpRequest<BoxBody>> for HealthGrpcService<S> {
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
            "/grpc.health.v1.Health/Check" => Box::pin(async move {
                let mut grpc = new_grpc::<HealthCheckResponse, HealthCheckRequest>(max_bytes);
                Ok(grpc.unary(HealthCheckSvc(backend), req).await)
            }),
            _ => Box::pin(async { Ok(unimplemented_grpc()) }),
        }
    }
}

// -------------------------------------------------------- Dual HTTP/gRPC server

/// Build a `tonic` [`Routes`] router serving all five etcd v3 services plus gRPC health.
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
    .add_service(ClusterGrpcService {
        backend: Arc::clone(&backend),
    })
    .add_service(HealthGrpcService { backend })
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
        || req.uri().path().starts_with("/grpc.health.v1.")
}

async fn handle_http_or_grpc(
    mut routes: Routes,
    metrics: Option<Arc<HaClusterHook>>,
    req: HttpRequest<Incoming>,
) -> Result<HttpResponse<BoxBody>, Infallible> {
    if !is_grpc_request(&req) {
        match req.uri().path() {
            "/metrics" => {
                let text = match metrics {
                    Some(cluster) => cluster.prometheus_metrics().await,
                    None => {
                        String::from("# rk-etcd-shim: replica metrics need --backend=raft-ha\n")
                    }
                };
                let body = Full::new(Bytes::from(text))
                    .map_err(|never: Infallible| match never {})
                    .boxed_unsync();
                return Ok(HttpResponse::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
                    .body(body)
                    .unwrap_or_else(|_| HttpResponse::new(tonic::body::empty_body())));
            }
            "/health" => {
                if let Some(cluster) = metrics {
                    match cluster.readiness_check().await {
                        Ok(()) => {
                            return Ok(json_http_response(
                                StatusCode::OK,
                                r#"{"health":"true","reason":""}"#,
                            ));
                        }
                        Err(reason) => {
                            let body = Full::new(Bytes::from(format!(
                                r#"{{"health":"false","reason":"{reason}"}}"#
                            )))
                            .map_err(|never: Infallible| match never {})
                            .boxed_unsync();
                            return Ok(HttpResponse::builder()
                                .status(StatusCode::SERVICE_UNAVAILABLE)
                                .header(header::CONTENT_TYPE, "application/json")
                                .body(body)
                                .unwrap_or_else(|_| HttpResponse::new(tonic::body::empty_body())));
                        }
                    }
                }
                return Ok(json_http_response(
                    StatusCode::OK,
                    r#"{"health":"true","reason":""}"#,
                ));
            }
            "/livez" => {
                if let Some(cluster) = metrics {
                    if !cluster.is_healthy() {
                        return Ok(text_http_response(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "replica closed\n",
                        ));
                    }
                }
                return Ok(text_http_response(StatusCode::OK, "ok\n"));
            }
            "/readyz" => {
                if let Some(cluster) = metrics {
                    if let Err(reason) = cluster.readiness_check().await {
                        let body = Full::new(Bytes::from(format!("{reason}\n")))
                            .map_err(|never: Infallible| match never {})
                            .boxed_unsync();
                        return Ok(HttpResponse::builder()
                            .status(StatusCode::SERVICE_UNAVAILABLE)
                            .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                            .body(body)
                            .unwrap_or_else(|_| HttpResponse::new(tonic::body::empty_body())));
                    }
                }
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

/// Where a running server listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerEndpoint {
    /// A TCP socket address.
    Tcp(SocketAddr),
    /// A Unix-domain socket path (etcd's `unix://<path>` client URL form).
    Unix(PathBuf),
}

/// Upper bound a graceful shutdown waits for in-flight connections (unary RPCs
/// finishing, watch / keep-alive streams ending) before aborting the stragglers.
pub const SHUTDOWN_DRAIN_DEADLINE: Duration = Duration::from_secs(5);

/// How long [`serve_on_unix_path`] probes an existing socket file for a live
/// listener before treating it as one (a stale socket refuses immediately).
#[cfg(unix)]
const LIVE_SOCKET_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Keeps a server's listening endpoint claimed after its accept loop stopped.
///
/// For a Unix-domain socket listener it owns both the socket *file* and the
/// exclusive `flock` on `<socket_path>.lock`: while the guard is alive no other
/// `rk-etcd-shim` can reclaim the path (even after the accept loop stops accepting
/// during graceful shutdown). Dropping the guard unlinks the socket while still
/// holding the lock — and only while the path still names the very socket this
/// server bound (same `(dev, ino)`), so an external replacement is never deleted —
/// then closes the socket and releases the lock. A TCP listener has nothing to
/// keep (the port is released with the socket).
#[derive(Debug, Default)]
#[must_use = "dropping the guard immediately removes a Unix socket file and releases its lock"]
pub struct ListenerGuard {
    // Held only for its `Drop` (unlinks the socket file under the lock, then unlocks).
    #[cfg(unix)]
    _unix_socket: Option<UnixSocketGuard>,
}

/// Unlinks the Unix socket file a server bound, iff it is still that socket, while
/// holding an exclusive `flock` on `<path>.lock`.
///
/// It owns both a duplicate of the listening socket's descriptor (pinning its path's
/// inode so a `(dev, ino)` match cannot collide with a recycled inode) and the
/// exclusive lockfile descriptor. The accept loop stops listening with
/// `shutdown(SHUT_RD)` ([`UnixAcceptor`]) so client connects are refused immediately
/// during shutdown, while `_lock` keeps competing `rk-etcd-shim` instances from
/// reclaiming the path until this guard drops (e.g. after `RaftStore::shutdown()`).
#[cfg(unix)]
#[derive(Debug)]
struct UnixSocketGuard {
    path: PathBuf,
    socket: PathIdentity,
    /// Dropped (closed) only after `Drop::drop` checked and unlinked the path.
    _bound: std::os::unix::net::UnixListener,
    /// Exclusive `flock` on `<path>.lock`. Declared last so `Drop::drop` unlinks
    /// `path` and closes `_bound` while still holding the lock; never unlinked so
    /// competing processes always serialize on the same inode.
    _lock: std::fs::File,
}

#[cfg(unix)]
impl UnixSocketGuard {
    /// Captures the identity of the socket file `bound` was just bound to at `path`,
    /// transferring ownership of its exclusive `flock` into the guard.
    fn capture(
        path: &Path,
        bound: std::os::unix::net::UnixListener,
        lock: std::fs::File,
    ) -> std::io::Result<Self> {
        let socket = PathIdentity::probe(path)?
            .filter(|id| id.is_socket)
            .ok_or_else(|| {
                std::io::Error::other(format!(
                    "Unix socket `{}` vanished right after bind",
                    path.display()
                ))
            })?;
        Ok(Self {
            path: path.to_path_buf(),
            socket,
            _bound: bound,
            _lock: lock,
        })
    }
}

#[cfg(unix)]
impl Drop for UnixSocketGuard {
    fn drop(&mut self) {
        // Best-effort: removes the file while still holding `_lock` and `_bound`,
        // only if it is still this very socket (same `(dev, ino)`). An external
        // replacement socket or file is left untouched. `_lock` is released only
        // after `drop` returns and `_bound` is closed.
        drop(self.socket.unlink_if_unchanged(&self.path));
    }
}

/// Handle to a running `rk-etcd-shim` server and background lease expiry task.
#[derive(Debug)]
pub struct ServerHandle {
    endpoint: ServerEndpoint,
    shutdown_tx: Option<oneshot::Sender<()>>,
    /// Hands the [`ListenerGuard`] back once draining finished (dropping the handle
    /// also stops the server; the guard then drops at the end of the drain).
    accept_task: JoinHandle<ListenerGuard>,
    expiry_task: JoinHandle<()>,
}

impl ServerHandle {
    /// Local TCP socket address the server is listening on (`None` for a
    /// Unix-domain socket listener).
    pub fn addr(&self) -> Option<SocketAddr> {
        match &self.endpoint {
            ServerEndpoint::Tcp(addr) => Some(*addr),
            ServerEndpoint::Unix(_) => None,
        }
    }

    /// Listening endpoint.
    pub fn endpoint(&self) -> &ServerEndpoint {
        &self.endpoint
    }

    /// Client URL (e.g. `http://127.0.0.1:2379` or `unix:///run/etcd.sock`).
    pub fn endpoint_url(&self) -> String {
        match &self.endpoint {
            ServerEndpoint::Tcp(addr) => format!("http://{addr}"),
            ServerEndpoint::Unix(path) => format!("unix://{}", path.display()),
        }
    }

    /// Graceful shutdown ([`Self::shutdown_retaining_listener`]), then releases the
    /// endpoint: a Unix-domain socket file is removed before this returns.
    pub async fn shutdown(self) {
        drop(self.shutdown_retaining_listener().await);
    }

    /// Graceful, bounded shutdown that keeps the endpoint claimed:
    ///
    /// 1. stops accepting: new connection attempts are refused from now on;
    /// 2. broadcasts shutdown ([`EtcdBackend::begin_shutdown`]): every watch and
    ///    lease keep-alive stream ends, and every connection is asked to finish its
    ///    in-flight requests and close;
    /// 3. waits for all connections up to [`SHUTDOWN_DRAIN_DEADLINE`], then aborts
    ///    the stragglers, and joins the lease expiry task.
    ///
    /// The returned [`ListenerGuard`] keeps a Unix socket file in place until it is
    /// dropped — e.g. only after a durable store finished flushing — so a restarted
    /// server cannot race a still-flushing predecessor for the same path.
    pub async fn shutdown_retaining_listener(mut self) -> ListenerGuard {
        if let Some(tx) = self.shutdown_tx.take() {
            // Receiver may already have dropped if the accept loop exited early.
            #[allow(clippy::let_underscore_must_use)]
            let _ = tx.send(());
        }
        // Best-effort join during server shutdown (a panicked accept loop already
        // dropped, i.e. released, its guard while unwinding).
        let guard = (&mut self.accept_task).await.unwrap_or_default();
        drop((&mut self.expiry_task).await);
        guard
    }
}

/// A listening socket the accept loop can serve connections from.
trait Acceptor: Send + 'static {
    /// Accepted connection type.
    type Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static;

    /// Accepts the next connection.
    fn accept_io(&self) -> impl Future<Output = std::io::Result<Self::Io>> + Send;

    /// Stops listening: new connection attempts are refused from now on.
    fn stop_accepting(self)
    where
        Self: Sized,
    {
        drop(self);
    }
}

impl Acceptor for TcpListener {
    type Io = TcpStream;

    async fn accept_io(&self) -> std::io::Result<TcpStream> {
        let (stream, _peer) = self.accept().await?;
        // Best-effort TCP_NODELAY; connection still functions if unsupported.
        drop(stream.set_nodelay(true));
        Ok(stream)
    }
}

/// Unix-domain listener whose socket is shared with a [`UnixSocketGuard`].
#[cfg(unix)]
struct UnixAcceptor(UnixListener);

#[cfg(unix)]
impl Acceptor for UnixAcceptor {
    type Io = UnixStream;

    async fn accept_io(&self) -> std::io::Result<UnixStream> {
        self.0.accept().await.map(|(stream, _peer)| stream)
    }

    fn stop_accepting(self) {
        // The guard's duplicate descriptor keeps the socket open (pinning its inode),
        // so closing ours alone would leave connects queueing in the backlog.
        // `shutdown(SHUT_RD)` on the listening socket makes every new `connect` fail
        // with `ECONNREFUSED` instead. `shutdown(2)` works on any socket descriptor;
        // std only exposes it on `UnixStream`, hence the descriptor conversion.
        if let Ok(listener) = self.0.into_std() {
            let socket = std::os::unix::net::UnixStream::from(std::os::fd::OwnedFd::from(listener));
            drop(socket.shutdown(std::net::Shutdown::Read));
        }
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
    Ok(spawn_server(
        store,
        config,
        listener,
        ServerEndpoint::Tcp(addr),
        ListenerGuard::default(),
    ))
}

/// Serve `store` on a Unix-domain socket bound at `path` (etcd's
/// `--listen-client-urls unix://<path>` form, used by the upstream Kubernetes
/// integration framework).
///
/// Serializes bind, stale-socket cleanup, and shutdown teardown across competing
/// servers via an exclusive non-blocking `flock` on sibling `<path>.lock` held inside
/// [`ListenerGuard`] from before stale-socket probing until the guard drops. While
/// another server holds the lock (running or flushing during shutdown), this fails
/// immediately with [`std::io::ErrorKind::AddrInUse`].
///
/// Even without a lock holder (e.g. an external process owns `path`), an existing
/// `path` is only ever replaced when it is a *stale* socket (connecting to it is
/// refused). A live socket fails with [`std::io::ErrorKind::AddrInUse`] and is left
/// untouched; anything that is not a socket (regular file, directory, symlink) fails
/// with [`std::io::ErrorKind::AlreadyExists`] and is never unlinked. The bound socket
/// file is removed again while still holding the lock once the server stops
/// ([`ServerHandle::shutdown`], or when the [`ListenerGuard`] of
/// [`ServerHandle::shutdown_retaining_listener`] drops), and only if `path` still
/// names that very socket.
///
/// Updates `config.advertise_client_urls` if empty to `unix://<path>`.
#[cfg(unix)]
pub async fn serve_on_unix_path<S: KvStore>(
    store: Arc<S>,
    mut config: ShimConfig,
    path: &Path,
) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
    // Refuse existing non-sockets up front so we do not create a sibling `.lock`
    // next to a regular file, directory, or symlink; re-checked under the lock.
    if PathIdentity::probe(path)?.is_some_and(|found| !found.is_socket) {
        return Err(non_socket_exists_error(path));
    }
    let lock = acquire_unix_socket_lock(path)?;
    claim_unix_socket_path(path).await?;
    let bound = std::os::unix::net::UnixListener::bind(path)?;
    let guard = UnixSocketGuard::capture(path, bound.try_clone()?, lock)?;
    bound.set_nonblocking(true)?;
    let listener = UnixAcceptor(UnixListener::from_std(bound)?);
    if config.advertise_client_urls.is_empty() {
        config.advertise_client_urls = vec![format!("unix://{}", path.display())];
    }
    Ok(spawn_server(
        store,
        config,
        listener,
        ServerEndpoint::Unix(path.to_path_buf()),
        ListenerGuard {
            _unix_socket: Some(guard),
        },
    ))
}

#[cfg(unix)]
fn socket_lock_path(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

#[cfg(unix)]
fn non_socket_exists_error(path: &Path) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        format!(
            "`{}` exists and is not a Unix socket; refusing to replace it",
            path.display()
        ),
    )
}

/// Acquires a non-blocking exclusive `flock(2)` on `<path>.lock`.
///
/// The lockfile is intentionally never unlinked so concurrent starters and a
/// shutting-down server always serialize on the same inode.
#[cfg(unix)]
fn acquire_unix_socket_lock(path: &Path) -> std::io::Result<std::fs::File> {
    use rustix::fs::{FlockOperation, Mode, OFlags};
    use std::io::{Error, ErrorKind};

    let lock_path = socket_lock_path(path);
    let fd = rustix::fs::open(
        &lock_path,
        OFlags::CREATE | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(Error::from)?;
    let file = std::fs::File::from(fd);
    match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(file),
        Err(rustix::io::Errno::WOULDBLOCK) => Err(Error::new(
            ErrorKind::AddrInUse,
            format!(
                "Unix socket `{}` is in use by another server (running or shutting down)",
                path.display()
            ),
        )),
        Err(e) => Err(Error::from(e)),
    }
}

/// Makes `path` free for a new Unix socket (called while holding `<path>.lock`):
/// absent is fine, a stale socket is unlinked, anything else (an external live
/// socket, a non-socket) is refused untouched.
#[cfg(unix)]
async fn claim_unix_socket_path(path: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let Some(found) = PathIdentity::probe(path)? else {
        return Ok(());
    };
    if !found.is_socket {
        return Err(non_socket_exists_error(path));
    }
    let in_use = || {
        Error::new(
            ErrorKind::AddrInUse,
            format!(
                "Unix socket `{}` is in use by a live listener",
                path.display()
            ),
        )
    };
    match tokio::time::timeout(LIVE_SOCKET_PROBE_TIMEOUT, UnixStream::connect(path)).await {
        // Accepted (or still pending in a full backlog): someone is serving on it.
        Ok(Ok(_)) | Err(_) => Err(in_use()),
        // Stale: unlink it, but only the very socket that was probed.
        Ok(Err(e)) if e.kind() == ErrorKind::ConnectionRefused => {
            if found.unlink_if_unchanged(path)? {
                Ok(())
            } else {
                Err(in_use())
            }
        }
        Ok(Err(e)) => Err(e),
    }
}

/// Identity of whatever `path` names (never following a symlink).
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PathIdentity {
    is_socket: bool,
    dev: u64,
    ino: u64,
}

#[cfg(unix)]
impl PathIdentity {
    /// `None` when nothing exists at `path` (one `lstat`, no I/O on the target).
    fn probe(path: &Path) -> std::io::Result<Option<Self>> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        match std::fs::symlink_metadata(path) {
            Ok(m) => Ok(Some(Self {
                is_socket: m.file_type().is_socket(),
                dev: m.dev(),
                ino: m.ino(),
            })),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Unlinks `path` iff it still names this very file (`Ok(true)`, also when it
    /// vanished meanwhile); `Ok(false)` when something else replaced it.
    fn unlink_if_unchanged(self, path: &Path) -> std::io::Result<bool> {
        match Self::probe(path)? {
            None => Ok(true),
            Some(now) if now == self => match std::fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(true),
            },
            Some(_replaced) => Ok(false),
        }
    }
}

/// Serves one accepted connection until it closes or the server stops; on stop the
/// connection is asked to finish in-flight requests and close (the accept loop
/// bounds the wait with [`SHUTDOWN_DRAIN_DEADLINE`]).
async fn serve_connection<Io>(
    io: Io,
    routes: Routes,
    metrics: Option<Arc<HaClusterHook>>,
    mut stop: watch::Receiver<bool>,
) where
    Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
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
        handle_http_or_grpc(routes.clone(), metrics.clone(), req)
    });
    let conn = builder.serve_connection(TokioIo::new(io), svc);
    tokio::pin!(conn);
    // `Err` only if the server dropped the sender: stopping as well.
    let stopped = async move { drop(stop.wait_for(|stop| *stop).await) };
    tokio::select! {
        _ = &mut conn => {}
        () = stopped => {
            conn.as_mut().graceful_shutdown();
            // Connection errors during the drain are irrelevant.
            drop(conn.await);
        }
    }
}

/// Serve etcd v3 gRPC + HTTP `/health` and `/version` on `listener` with an HA cluster hook.
pub fn serve_on_listener_with_cluster<S: KvStore>(
    store: Arc<S>,
    mut config: ShimConfig,
    cluster: Arc<HaClusterHook>,
    listener: TcpListener,
) -> std::io::Result<(Arc<EtcdBackend<S>>, ServerHandle)> {
    let local_addr = listener.local_addr()?;
    if config.advertise_client_urls.is_empty() {
        config.advertise_client_urls = vec![format!("http://{local_addr}")];
    }
    let backend = Arc::new(EtcdBackend::with_cluster(store, config, cluster));
    Ok(spawn_server_backend(
        backend,
        listener,
        ServerEndpoint::Tcp(local_addr),
        ListenerGuard::default(),
    ))
}

fn spawn_server<S: KvStore, L: Acceptor>(
    store: Arc<S>,
    config: ShimConfig,
    listener: L,
    endpoint: ServerEndpoint,
    listener_guard: ListenerGuard,
) -> (Arc<EtcdBackend<S>>, ServerHandle) {
    let backend = Arc::new(EtcdBackend::new(store, config));
    spawn_server_backend(backend, listener, endpoint, listener_guard)
}

fn spawn_server_backend<S: KvStore, L: Acceptor>(
    backend: Arc<EtcdBackend<S>>,
    listener: L,
    endpoint: ServerEndpoint,
    listener_guard: ListenerGuard,
) -> (Arc<EtcdBackend<S>>, ServerHandle) {
    let routes = build_grpc_routes(Arc::clone(&backend));
    let metrics = backend.cluster().cloned();

    let (shutdown_tx, mut shutdown_oneshot) = oneshot::channel::<()>();
    let (stop_tx, stop_rx) = watch::channel(false);

    let expiry_task = spawn_lease_expiry(Arc::clone(&backend), stop_rx.clone());

    let drain_backend = Arc::clone(&backend);
    let accept_task = tokio::spawn(async move {
        let mut conns: JoinSet<()> = JoinSet::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut shutdown_oneshot => break,
                // Reap finished connections so the set stays bounded.
                Some(_) = conns.join_next(), if !conns.is_empty() => {}
                accept_res = listener.accept_io() => {
                    match accept_res {
                        Ok(stream) => {
                            // PERF-ALLOW(spawn-in-loop): accept loop spawns one connection task per accepted socket
                            conns.spawn(serve_connection(
                                stream,
                                routes.clone(),
                                metrics.clone(),
                                stop_rx.clone(),
                            ));
                        }
                        Err(_) => {
                            // PERF-ALLOW(fast-polling-timer): transient accept error backoff, not a steady-state polling loop
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        }
                    }
                }
            }
        }
        // 1. Stop accepting: new connects are refused (a Unix socket *file* stays
        //    until its guard drops).
        listener.stop_accepting();
        // 2. Broadcast: end long-lived streams, ask every connection to close.
        drain_backend.begin_shutdown();
        stop_tx.send_replace(true);
        // 3. Bounded drain, then abort the stragglers.
        let drained = tokio::time::timeout(SHUTDOWN_DRAIN_DEADLINE, async {
            while conns.join_next().await.is_some() {}
        })
        .await;
        if drained.is_err() {
            conns.shutdown().await;
        }
        listener_guard
    });

    (
        backend,
        ServerHandle {
            endpoint,
            shutdown_tx: Some(shutdown_tx),
            accept_task,
            expiry_task,
        },
    )
}
