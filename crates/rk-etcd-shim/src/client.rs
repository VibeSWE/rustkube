//! Lightweight typed etcd v3 gRPC client built on `tonic::client::Grpc`.
//!
//! Primarily used by integration tests and Rust callers exercising `rk-etcd-shim`
//! over real HTTP/2 gRPC without external `etcdctl` dependencies.

use std::time::Duration;

use futures_core::Stream;
use http::uri::PathAndQuery;
use tonic::codec::ProstCodec;
use tonic::metadata::MetadataValue;
use tonic::transport::Channel;
use tonic::{IntoStreamingRequest, Request, Response, Status, Streaming};

use crate::error::ShimResult;
use crate::ha::FORWARDED_HEADER;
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
use crate::proto::grpc_health_v1::{HealthCheckRequest, HealthCheckResponse};

/// Typed etcd v3 gRPC client wrapping a [`tonic::transport::Channel`].
#[derive(Clone, Debug)]
pub struct EtcdClient {
    inner: tonic::client::Grpc<Channel>,
}

impl EtcdClient {
    /// Connect to an etcd v3 endpoint (e.g. `"http://127.0.0.1:2379"`).
    pub async fn connect(endpoint: impl Into<String>) -> Result<Self, tonic::transport::Error> {
        let ep = tonic::transport::Endpoint::from_shared(endpoint.into())?.tcp_nodelay(true);
        let channel = ep.connect().await?;
        Ok(Self {
            inner: tonic::client::Grpc::new(channel),
        })
    }

    /// Connect to an etcd v3 endpoint with an explicit connect timeout.
    pub async fn connect_with_timeout(
        endpoint: impl Into<String>,
        connect_timeout: Duration,
    ) -> Result<Self, tonic::transport::Error> {
        let ep = tonic::transport::Endpoint::from_shared(endpoint.into())?
            .tcp_nodelay(true)
            .connect_timeout(connect_timeout)
            .timeout(Duration::from_secs(5));
        let channel = ep.connect().await?;
        Ok(Self {
            inner: tonic::client::Grpc::new(channel),
        })
    }

    async fn unary<Req, Resp>(&mut self, path: &'static str, req: Req) -> ShimResult<Response<Resp>>
    where
        Req: prost::Message + Default + 'static,
        Resp: prost::Message + Default + 'static,
    {
        self.unary_inner(path, Request::new(req)).await
    }

    async fn unary_forwarded<Req, Resp>(
        &mut self,
        path: &'static str,
        req: Req,
    ) -> ShimResult<Response<Resp>>
    where
        Req: prost::Message + Default + 'static,
        Resp: prost::Message + Default + 'static,
    {
        let mut tonic_req = Request::new(req);
        tonic_req
            .metadata_mut()
            .insert(FORWARDED_HEADER, MetadataValue::from_static("1"));
        self.unary_inner(path, tonic_req).await
    }

    async fn unary_inner<Req, Resp>(
        &mut self,
        path: &'static str,
        req: Request<Req>,
    ) -> ShimResult<Response<Resp>>
    where
        Req: prost::Message + Default + 'static,
        Resp: prost::Message + Default + 'static,
    {
        self.inner.ready().await.map_err(|e| {
            Box::new(Status::unavailable(format!(
                "client channel not ready: {e}"
            )))
        })?;
        let codec = ProstCodec::<Req, Resp>::default();
        let path = PathAndQuery::from_static(path);
        self.inner.unary(req, path, codec).await.map_err(Box::new)
    }

    /// `/etcdserverpb.KV/Range`
    pub async fn range(&mut self, req: RangeRequest) -> ShimResult<RangeResponse> {
        self.unary("/etcdserverpb.KV/Range", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.KV/Put`
    pub async fn put(&mut self, req: PutRequest) -> ShimResult<PutResponse> {
        self.unary("/etcdserverpb.KV/Put", req)
            .await
            .map(Response::into_inner)
    }

    /// Forwarded `/etcdserverpb.KV/Put` (single-hop leader proxy).
    pub async fn put_forwarded(&mut self, req: PutRequest) -> ShimResult<PutResponse> {
        self.unary_forwarded("/etcdserverpb.KV/Put", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.KV/DeleteRange`
    pub async fn delete_range(
        &mut self,
        req: DeleteRangeRequest,
    ) -> ShimResult<DeleteRangeResponse> {
        self.unary("/etcdserverpb.KV/DeleteRange", req)
            .await
            .map(Response::into_inner)
    }

    /// Forwarded `/etcdserverpb.KV/DeleteRange` (single-hop leader proxy).
    pub async fn delete_range_forwarded(
        &mut self,
        req: DeleteRangeRequest,
    ) -> ShimResult<DeleteRangeResponse> {
        self.unary_forwarded("/etcdserverpb.KV/DeleteRange", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.KV/Txn`
    pub async fn txn(&mut self, req: TxnRequest) -> ShimResult<TxnResponse> {
        self.unary("/etcdserverpb.KV/Txn", req)
            .await
            .map(Response::into_inner)
    }

    /// Forwarded `/etcdserverpb.KV/Txn` (single-hop leader proxy).
    pub async fn txn_forwarded(&mut self, req: TxnRequest) -> ShimResult<TxnResponse> {
        self.unary_forwarded("/etcdserverpb.KV/Txn", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.KV/Compact`
    pub async fn compact(&mut self, req: CompactionRequest) -> ShimResult<CompactionResponse> {
        self.unary("/etcdserverpb.KV/Compact", req)
            .await
            .map(Response::into_inner)
    }

    /// Forwarded `/etcdserverpb.KV/Compact` (single-hop leader proxy).
    pub async fn compact_forwarded(
        &mut self,
        req: CompactionRequest,
    ) -> ShimResult<CompactionResponse> {
        self.unary_forwarded("/etcdserverpb.KV/Compact", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Watch/Watch`
    pub async fn watch<S>(&mut self, stream: S) -> ShimResult<Streaming<WatchResponse>>
    where
        S: Stream<Item = WatchRequest> + Send + 'static,
    {
        self.inner.ready().await.map_err(|e| {
            Box::new(Status::unavailable(format!(
                "client channel not ready: {e}"
            )))
        })?;
        let codec = ProstCodec::<WatchRequest, WatchResponse>::default();
        let path = PathAndQuery::from_static("/etcdserverpb.Watch/Watch");
        self.inner
            .streaming(stream.into_streaming_request(), path, codec)
            .await
            .map(Response::into_inner)
            .map_err(Box::new)
    }

    /// `/etcdserverpb.Lease/LeaseGrant`
    pub async fn lease_grant(&mut self, req: LeaseGrantRequest) -> ShimResult<LeaseGrantResponse> {
        self.unary("/etcdserverpb.Lease/LeaseGrant", req)
            .await
            .map(Response::into_inner)
    }

    /// Forwarded `/etcdserverpb.Lease/LeaseGrant` (single-hop leader proxy).
    pub async fn lease_grant_forwarded(
        &mut self,
        req: LeaseGrantRequest,
    ) -> ShimResult<LeaseGrantResponse> {
        self.unary_forwarded("/etcdserverpb.Lease/LeaseGrant", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Lease/LeaseRevoke`
    pub async fn lease_revoke(
        &mut self,
        req: LeaseRevokeRequest,
    ) -> ShimResult<LeaseRevokeResponse> {
        self.unary("/etcdserverpb.Lease/LeaseRevoke", req)
            .await
            .map(Response::into_inner)
    }

    /// Forwarded `/etcdserverpb.Lease/LeaseRevoke` (single-hop leader proxy).
    pub async fn lease_revoke_forwarded(
        &mut self,
        req: LeaseRevokeRequest,
    ) -> ShimResult<LeaseRevokeResponse> {
        self.unary_forwarded("/etcdserverpb.Lease/LeaseRevoke", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Lease/LeaseKeepAlive`
    pub async fn lease_keep_alive<S>(
        &mut self,
        stream: S,
    ) -> ShimResult<Streaming<LeaseKeepAliveResponse>>
    where
        S: Stream<Item = LeaseKeepAliveRequest> + Send + 'static,
    {
        self.inner.ready().await.map_err(|e| {
            Box::new(Status::unavailable(format!(
                "client channel not ready: {e}"
            )))
        })?;
        let codec = ProstCodec::<LeaseKeepAliveRequest, LeaseKeepAliveResponse>::default();
        let path = PathAndQuery::from_static("/etcdserverpb.Lease/LeaseKeepAlive");
        self.inner
            .streaming(stream.into_streaming_request(), path, codec)
            .await
            .map(Response::into_inner)
            .map_err(Box::new)
    }

    /// `/etcdserverpb.Lease/LeaseTimeToLive`
    pub async fn lease_time_to_live(
        &mut self,
        req: LeaseTimeToLiveRequest,
    ) -> ShimResult<LeaseTimeToLiveResponse> {
        self.unary("/etcdserverpb.Lease/LeaseTimeToLive", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Lease/LeaseLeases`
    pub async fn lease_leases(
        &mut self,
        req: LeaseLeasesRequest,
    ) -> ShimResult<LeaseLeasesResponse> {
        self.unary("/etcdserverpb.Lease/LeaseLeases", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Maintenance/Alarm`
    pub async fn alarm(&mut self, req: AlarmRequest) -> ShimResult<AlarmResponse> {
        self.unary("/etcdserverpb.Maintenance/Alarm", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Maintenance/Status`
    pub async fn status(&mut self, req: StatusRequest) -> ShimResult<StatusResponse> {
        self.unary("/etcdserverpb.Maintenance/Status", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Maintenance/Defragment`
    pub async fn defragment(&mut self, req: DefragmentRequest) -> ShimResult<DefragmentResponse> {
        self.unary("/etcdserverpb.Maintenance/Defragment", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Maintenance/Hash`
    pub async fn hash(&mut self, req: HashRequest) -> ShimResult<HashResponse> {
        self.unary("/etcdserverpb.Maintenance/Hash", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Maintenance/HashKV`
    pub async fn hash_kv(&mut self, req: HashKvRequest) -> ShimResult<HashKvResponse> {
        self.unary("/etcdserverpb.Maintenance/HashKV", req)
            .await
            .map(Response::into_inner)
    }

    /// `/etcdserverpb.Maintenance/Snapshot` (server-streaming raw bbolt DB chunks).
    pub async fn snapshot(
        &mut self,
        req: SnapshotRequest,
    ) -> ShimResult<Streaming<SnapshotResponse>> {
        self.inner.ready().await.map_err(|e| {
            Box::new(Status::unavailable(format!(
                "client channel not ready: {e}"
            )))
        })?;
        let codec = ProstCodec::<SnapshotRequest, SnapshotResponse>::default();
        let path = PathAndQuery::from_static("/etcdserverpb.Maintenance/Snapshot");
        self.inner
            .server_streaming(Request::new(req), path, codec)
            .await
            .map(Response::into_inner)
            .map_err(Box::new)
    }

    /// `/etcdserverpb.Cluster/MemberList`
    pub async fn member_list(&mut self, req: MemberListRequest) -> ShimResult<MemberListResponse> {
        self.unary("/etcdserverpb.Cluster/MemberList", req)
            .await
            .map(Response::into_inner)
    }

    /// `/grpc.health.v1.Health/Check`
    pub async fn health_check(
        &mut self,
        req: HealthCheckRequest,
    ) -> ShimResult<HealthCheckResponse> {
        self.unary("/grpc.health.v1.Health/Check", req)
            .await
            .map(Response::into_inner)
    }
}
