//! Streaming list RPCs (KEP-5825, `CRIListStreaming`: on by default since
//! Kubernetes v1.38). A list arrives as a stream of messages, so a node with
//! many containers is no longer bound by the gRPC message limit
//! ([`super::MAX_MESSAGE_BYTES`]). A runtime without the RPC answers
//! `Unimplemented`: the service then keeps to the unary RPCs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use http::uri::PathAndQuery;
use tonic::Code;
use tonic::codec::ProstCodec;

use super::{CriClient, received, unavailable};
use crate::error::CriError;

/// Whether each CRI service is still asked for streamed lists (upstream
/// `remoteRuntimeService.useStreaming` / `remoteImageService.useStreaming`).
#[derive(Debug)]
pub(super) struct StreamingLists {
    pub(super) runtime: AtomicBool,
    pub(super) image: AtomicBool,
}

impl Default for StreamingLists {
    fn default() -> Self {
        Self {
            runtime: AtomicBool::new(true),
            image: AtomicBool::new(true),
        }
    }
}

/// A list RPC: the method paths of its streaming and its unary form.
#[derive(Clone, Copy)]
pub(super) struct ListRpc {
    pub(super) stream: &'static str,
    pub(super) unary: &'static str,
}

impl CriClient {
    /// The items of a list: streamed while `streaming` holds, by the unary
    /// RPC once the runtime answered `Unimplemented`. One
    /// [`super::CriTimeouts::request`] covers both.
    ///
    /// `Req` and `Resp` serve both forms: upstream's streaming messages have
    /// the unary ones' only field (`filter`, the items) under the same tag.
    pub(super) async fn list<Req, Resp, T>(
        &self,
        streaming: &AtomicBool,
        rpc: ListRpc,
        req: Req,
        items: fn(Resp) -> Vec<T>,
    ) -> Result<Vec<T>, CriError>
    where
        Req: prost::Message + Clone + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
        T: Send,
    {
        let started = Instant::now();
        let deadline = self.timeouts.request;
        if streaming.load(Ordering::Relaxed) {
            match Box::pin(self.stream_list(rpc.stream, req.clone(), items, deadline)).await {
                Err(e) if e.code() == Code::Unimplemented => {
                    streaming.store(false, Ordering::Relaxed);
                }
                done => return done,
            }
        }
        let left = deadline.saturating_sub(started.elapsed());
        self.unary::<Req, Resp>(rpc.unary, req, left)
            .await
            .map(items)
    }

    /// Every item of one server-streaming list. A list the runtime did not
    /// finish with `OK` is an error, never a shorter list: the kubelet would
    /// take the missing containers for removed ones.
    async fn stream_list<Req, Resp, T>(
        &self,
        method: &'static str,
        req: Req,
        items: fn(Resp) -> Vec<T>,
        deadline: Duration,
    ) -> Result<Vec<T>, CriError>
    where
        Req: prost::Message + Send + Sync + 'static,
        Resp: prost::Message + Default + Send + Sync + 'static,
        T: Send,
    {
        let mut grpc = self.grpc.clone();
        let started = Instant::now();
        let failed = move |s: tonic::Status| received(method, &s, started, deadline);
        let call = Box::pin(async move {
            grpc.ready().await.map_err(|e| unavailable(method, &e))?;
            let mut request = tonic::Request::new(req);
            request.set_timeout(deadline);
            let response = grpc
                .server_streaming(
                    request,
                    PathAndQuery::from_static(method),
                    ProstCodec::<Req, Resp>::default(),
                )
                .await
                .map_err(failed)?;
            // An empty list may come as a trailers-only response, which has
            // its status in the headers.
            let mut finished = response.metadata().contains_key(GRPC_STATUS);
            let mut messages = response.into_inner();
            let mut all = Vec::new();
            while let Some(message) = messages.message().await.map_err(failed)? {
                all.extend(items(message));
            }
            if !finished {
                // `message` reports a non-`OK` status itself, but takes a
                // body without any status for a finished one.
                finished = messages
                    .trailers()
                    .await
                    .map_err(failed)?
                    .is_some_and(|t| t.contains_key(GRPC_STATUS));
            }
            if finished {
                Ok(all)
            } else {
                Err(CriError::new(
                    Code::Internal,
                    method,
                    "server closed the stream without sending trailers",
                ))
            }
        });
        tokio::time::timeout(deadline, call)
            .await
            .unwrap_or_else(|_elapsed| Err(CriError::timeout(method, deadline)))
    }
}

const GRPC_STATUS: &str = "grpc-status";
