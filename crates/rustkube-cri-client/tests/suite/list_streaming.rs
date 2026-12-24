//! `CRIListStreaming` (KEP-5825): the lists of a runtime that serves the
//! streaming RPCs, and of one that does not.
use core::pin::Pin;
use std::sync::Arc;

use rustkube_cri_client::proto::{
    ListContainersResponse, ListImagesResponse, ListPodSandboxResponse, PodSandbox, image_service,
    runtime_service,
};
use rustkube_cri_client::{CriClient, CriTimeouts};
use tokio_stream::Stream;
use tonic::body::BoxBody;
use tonic::codec::{Codec as _, EncodeBody, ProstCodec};
use tonic::server::{Grpc, ServerStreamingService};
use tonic::{Code, Status};

use super::{BUSYBOX_ID, BUSYBOX_TAG, BoxFuture, Mock, MockServer, fast_timeouts, method_name};

/// How the mock serves the streaming list RPCs.
pub(super) struct Streams {
    per_message: usize,
    end: End,
}

/// What follows the last message.
#[derive(Clone)]
enum End {
    Ok,
    Error(Status),
    /// `END_STREAM` without a `grpc-status`.
    Cut,
}

/// A list response whose items can be spread over several messages.
pub(super) trait Chunks: Sized {
    fn chunks(self, per_message: usize) -> Vec<Self>;
}

macro_rules! chunks {
    ($ty:ident, $field:ident) => {
        impl Chunks for $ty {
            fn chunks(self, per_message: usize) -> Vec<Self> {
                self.$field
                    .chunks(per_message)
                    .map(|c| Self { $field: c.to_vec() })
                    .collect()
            }
        }
    };
}

chunks!(ListPodSandboxResponse, items);
chunks!(ListContainersResponse, containers);
chunks!(ListImagesResponse, images);

type Messages<Resp> = Pin<Box<dyn Stream<Item = Result<Resp, Status>> + Send>>;

struct Streamed<Req, Resp> {
    mock: Arc<Mock>,
    streams: (usize, End),
    f: fn(&Mock, Req) -> Result<Resp, Status>,
}

impl<Req, Resp: Chunks + Send + 'static> Streamed<Req, Resp> {
    #[allow(clippy::result_large_err)]
    fn messages(&self, req: Req) -> Result<Messages<Resp>, Status> {
        let (per_message, end) = &self.streams;
        let mut out: Vec<Result<Resp, Status>> = (self.f)(&self.mock, req)?
            .chunks(*per_message)
            .into_iter()
            .map(Ok)
            .collect();
        if let End::Error(status) = end {
            out.push(Err(status.clone()));
        }
        Ok(Box::pin(tokio_stream::iter(out)))
    }
}

impl<Req: Send + 'static, Resp: Chunks + Send + 'static> ServerStreamingService<Req>
    for Streamed<Req, Resp>
{
    type Response = Resp;
    type ResponseStream = Messages<Resp>;
    type Future = BoxFuture<Result<tonic::Response<Messages<Resp>>, Status>>;

    fn call(&mut self, request: tonic::Request<Req>) -> Self::Future {
        let out = self
            .messages(request.into_inner())
            .map(tonic::Response::new);
        Box::pin(core::future::ready(out))
    }
}

/// The streaming list RPCs; the mock has no other method.
pub(super) async fn route(
    mock: Arc<Mock>,
    path: &str,
    req: http::Request<BoxBody>,
) -> http::Response<BoxBody> {
    match path {
        runtime_service::STREAM_POD_SANDBOXES => {
            serve(mock, path, Mock::list_pod_sandbox, req).await
        }
        runtime_service::STREAM_CONTAINERS => serve(mock, path, Mock::list_containers, req).await,
        image_service::STREAM_IMAGES => serve(mock, path, Mock::list_images, req).await,
        _ => Status::unimplemented(format!("unknown method {path}")).into_http(),
    }
}

/// Serves the streaming form of the list `f`, if the mock has it.
async fn serve<Req, Resp>(
    mock: Arc<Mock>,
    path: &str,
    f: fn(&Mock, Req) -> Result<Resp, Status>,
    req: http::Request<BoxBody>,
) -> http::Response<BoxBody>
where
    Req: prost::Message + Default + Send + 'static,
    Resp: prost::Message + Chunks + Send + 'static,
{
    mock.st().calls.push(method_name(path).to_owned());
    let streams = mock
        .st()
        .streams
        .as_ref()
        .map(|s| (s.per_message, s.end.clone()));
    let Some(streams) = streams else {
        return Status::unimplemented(format!("unknown method {path}")).into_http();
    };
    let cut = matches!(streams.1, End::Cut);
    let mut codec = ProstCodec::<Resp, Req>::default();
    let service = Streamed { mock, streams, f };
    if cut {
        // A client-role body carries messages and never trailers.
        let messages = service.messages(Req::default()).expect("list");
        let body = EncodeBody::new_client(codec.encoder(), messages, None, None);
        return http::Response::builder()
            .header("content-type", "application/grpc")
            .body(tonic::body::boxed(body))
            .expect("response");
    }
    Grpc::new(codec).server_streaming(service, req).await
}

fn seed_sandboxes(srv: &MockServer, n: usize, label_bytes: usize) {
    let mut st = srv.mock.st();
    for i in 0..n {
        let id = format!("sb-{i:03}");
        let sandbox = PodSandbox {
            id: id.clone(),
            labels: [("pad".to_owned(), "x".repeat(label_bytes))].into(),
            ..PodSandbox::default()
        };
        st.sandboxes.insert(id, sandbox);
    }
}

fn stream(srv: &MockServer, per_message: usize, end: End) {
    srv.mock.st().streams = Some(Streams { per_message, end });
}

fn client(srv: &MockServer, timeouts: CriTimeouts) -> CriClient {
    CriClient::connect(srv.endpoint(), timeouts).expect("connect")
}

#[tokio::test]
async fn streamed_lists_collect_every_message() {
    let mut srv = MockServer::start("stream").await;
    seed_sandboxes(&srv, 5, 1);
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    stream(&srv, 2, End::Ok);
    let client = client(&srv, fast_timeouts());

    let ids: Vec<String> = client
        .list_pod_sandbox(None)
        .await
        .expect("sandboxes")
        .into_iter()
        .map(|s| s.id)
        .collect();
    assert_eq!(ids, ["sb-000", "sb-001", "sb-002", "sb-003", "sb-004"]);
    assert_eq!(client.list_containers(None).await.expect("none").len(), 0);
    let images = client.list_images(Some(BUSYBOX_TAG)).await.expect("images");
    assert_eq!(images.len(), 1);
    for unary in ["ListPodSandbox", "ListContainers", "ListImages"] {
        assert_eq!(srv.mock.count(unary), 0, "{unary}");
    }
    srv.stop().await;
}

/// The reason for the streaming RPCs: more than the 16 MiB one message holds.
#[tokio::test]
async fn a_list_over_the_message_limit_arrives_whole() {
    let mut srv = MockServer::start("stream-big").await;
    seed_sandboxes(&srv, 40, 512 * 1024);
    stream(&srv, 4, End::Ok);
    let streamed = client(&srv, CriTimeouts::default());
    let all = streamed.list_pod_sandbox(None).await.expect("streamed");
    assert_eq!(all.len(), 40);

    srv.mock.st().streams = None;
    let unary = client(&srv, CriTimeouts::default());
    let err = unary.list_pod_sandbox(None).await.expect_err("too large");
    assert_eq!(err.code(), Code::OutOfRange, "{err}");
    srv.stop().await;
}

/// Upstream `streamContainersV1`: `Unimplemented` turns streaming off for the
/// service, not only for the call.
#[tokio::test]
async fn a_runtime_without_streaming_is_asked_once_per_service() {
    let mut srv = MockServer::start("stream-none").await;
    seed_sandboxes(&srv, 3, 1);
    srv.mock.add_image(BUSYBOX_TAG, BUSYBOX_ID);
    let client = client(&srv, fast_timeouts());

    for _ in 0..2 {
        assert_eq!(client.list_containers(None).await.expect("list").len(), 0);
        assert_eq!(client.list_pod_sandbox(None).await.expect("list").len(), 3);
        assert_eq!(client.list_images(None).await.expect("list").len(), 1);
    }
    assert_eq!(srv.mock.count("StreamContainers"), 1);
    assert_eq!(srv.mock.count("StreamPodSandboxes"), 0);
    assert_eq!(srv.mock.count("StreamImages"), 1);
    assert_eq!(srv.mock.count("ListContainers"), 2);
    assert_eq!(srv.mock.count("ListPodSandbox"), 2);
    assert_eq!(srv.mock.count("ListImages"), 2);
    srv.stop().await;
}

/// A list that did not end with `OK` never passes for a shorter one, and
/// does not turn streaming off.
#[tokio::test]
async fn an_unfinished_stream_is_an_error() {
    let mut srv = MockServer::start("stream-cut").await;
    seed_sandboxes(&srv, 5, 1);
    let client = client(&srv, fast_timeouts());

    stream(&srv, 2, End::Error(Status::unavailable("shutting down")));
    let err = client.list_pod_sandbox(None).await.expect_err("failed");
    assert_eq!(err.code(), Code::Unavailable, "{err}");

    stream(&srv, 2, End::Cut);
    let err = client.list_pod_sandbox(None).await.expect_err("cut");
    assert_eq!(err.code(), Code::Internal, "{err}");
    assert!(err.detail().contains("without sending trailers"), "{err}");

    stream(&srv, 2, End::Ok);
    assert_eq!(client.list_pod_sandbox(None).await.expect("ok").len(), 5);
    assert_eq!(srv.mock.count("ListPodSandbox"), 0);
    srv.stop().await;
}
