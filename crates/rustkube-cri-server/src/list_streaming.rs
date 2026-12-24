//! The streaming form of the list RPCs (KEP-5825, `CRIListStreaming`: on by
//! default since Kubernetes v1.38), for clients whose lists outgrow the
//! gRPC message limit. It answers with the items of the unary RPC, under
//! the same access policy.

use rk_csi_node::proto::Message as _;
use rk_csi_node::server::MessageStream;
use rk_csi_node::{Code, Status};
use rk_kubelet::runtime::{ImageService, PodRuntime};
use tokio::sync::mpsc;

use crate::handler::CriReadOnlyHandler;
use crate::proto;

/// Items per message.
const ITEMS_PER_MESSAGE: usize = 100;

/// `items` as a finished stream of messages made by `encode`.
fn stream<T>(items: Vec<T>, encode: fn(Vec<T>) -> Vec<u8>) -> MessageStream {
    // Room for every message: the sends below never wait.
    let messages = items.len().div_ceil(ITEMS_PER_MESSAGE);
    let (tx, rx) = mpsc::channel(messages.max(1));
    let mut items = items.into_iter();
    for _ in 0..messages {
        let batch = items.by_ref().take(ITEMS_PER_MESSAGE).collect();
        let _held = tx.try_send(Ok(encode(batch)));
    }
    rx
}

impl<R: PodRuntime, I: ImageService> CriReadOnlyHandler<R, I> {
    /// Opens the streaming list `method`. The items go under tag 1 in every
    /// `Stream*Response`, as in the unary response used to encode them.
    pub(crate) async fn stream_list(
        &self,
        method: &str,
        raw: &[u8],
    ) -> Result<MessageStream, Status> {
        match method {
            "/runtime.v1.RuntimeService/StreamPodSandboxes" => {
                Ok(stream(self.pod_sandbox_items(raw).await?, |items| {
                    proto::ListPodSandboxResponse { items }.encode_to_vec()
                }))
            }
            "/runtime.v1.RuntimeService/StreamContainers" => {
                Ok(stream(self.container_items(raw).await?, |containers| {
                    proto::ListContainersResponse { containers }.encode_to_vec()
                }))
            }
            "/runtime.v1.RuntimeService/StreamContainerStats" => {
                Ok(stream(self.container_stats_items(raw).await?, |stats| {
                    proto::ListContainerStatsResponse { stats }.encode_to_vec()
                }))
            }
            "/runtime.v1.RuntimeService/StreamPodSandboxStats" => {
                Ok(stream(self.pod_sandbox_stats_items(raw).await?, |stats| {
                    proto::ListPodSandboxStatsResponse { stats }.encode_to_vec()
                }))
            }
            "/runtime.v1.ImageService/StreamImages" => {
                Ok(stream(self.image_items(raw).await?, |images| {
                    proto::ListImagesResponse { images }.encode_to_vec()
                }))
            }
            _ => Err(Status::new(
                Code::Unimplemented,
                format!("CRI method {method} is not supported"),
            )),
        }
    }
}
