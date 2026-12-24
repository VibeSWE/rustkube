//! `CRIListStreaming` (KEP-5825): the streaming form of the list RPCs.
#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use rk_csi_node::grpc::UdsChannel;
use rk_csi_node::proto::Message;
use rk_csi_node::{Code, Status};
use rk_kubelet::fake::{FakeImages, FakeRuntime};
use rk_kubelet::runtime::{ContainerConfig, PodRuntime as _, SandboxConfig};
use rustkube_cri_client::{CriClient, CriEndpoint, CriTimeouts};
use rustkube_cri_server::{CriServerConfig, proto, serve_readonly};

const T: Duration = Duration::from_secs(20);
const IMAGE: &str = "docker.io/library/nginx:1.27";

/// Every message of the streaming `method`.
async fn collect<Req: Message, Resp: Message>(
    ch: &UdsChannel,
    method: &str,
    req: &Req,
) -> Result<Vec<Resp>, Status> {
    let mut stream = ch.server_streaming::<Req, Resp>(method, req, T).await?;
    let mut out = Vec::new();
    while let Some(m) = stream.message().await? {
        out.push(m);
    }
    Ok(out)
}

/// 201 sandboxes, the first with a container, and one image.
async fn seeded() -> (Arc<FakeRuntime>, Arc<FakeImages>) {
    let rt = Arc::new(FakeRuntime::default());
    for i in 0..201 {
        let sandbox = SandboxConfig {
            pod_uid: format!("uid-{i:03}"),
            name: format!("web-{i}"),
            namespace: "default".to_owned(),
            ..SandboxConfig::default()
        };
        rt.create_sandbox(&sandbox).await.expect("sandbox");
    }
    let container = ContainerConfig {
        id: "uid-000:app:0".to_owned(),
        pod_uid: "uid-000".to_owned(),
        name: "app".to_owned(),
        ..ContainerConfig::default()
    };
    rt.create_container(&container).await.expect("container");
    let images = Arc::new(FakeImages::default());
    images.preload(IMAGE);
    (rt, images)
}

#[tokio::test]
async fn streaming_lists_answer_like_the_unary_ones() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("cri.sock");
    let (rt, images) = seeded().await;
    let handle = serve_readonly(&CriServerConfig::new(sock.clone()), rt, images).expect("serve");
    let ch = UdsChannel::new(&sock);

    let req = proto::ListPodSandboxRequest::default();
    let mut unary: proto::ListPodSandboxResponse = ch
        .unary("/runtime.v1.RuntimeService/ListPodSandbox", &req, T)
        .await
        .expect("unary");
    let messages: Vec<proto::ListPodSandboxResponse> =
        collect(&ch, "/runtime.v1.RuntimeService/StreamPodSandboxes", &req)
            .await
            .expect("stream");
    let sizes: Vec<usize> = messages.iter().map(|m| m.items.len()).collect();
    assert_eq!(sizes, [100, 100, 1]);
    let mut streamed: Vec<_> = messages.into_iter().flat_map(|m| m.items).collect();
    // The fake lists in no particular order.
    streamed.sort_by(|a, b| a.id.cmp(&b.id));
    unary.items.sort_by(|a, b| a.id.cmp(&b.id));
    assert_eq!(streamed, unary.items);

    let stats: Vec<proto::ListPodSandboxStatsResponse> = collect(
        &ch,
        "/runtime.v1.RuntimeService/StreamPodSandboxStats",
        &proto::ListPodSandboxStatsRequest::default(),
    )
    .await
    .expect("sandbox stats");
    assert_eq!(stats.iter().map(|m| m.stats.len()).sum::<usize>(), 201);
    let stats: Vec<proto::ListContainerStatsResponse> = collect(
        &ch,
        "/runtime.v1.RuntimeService/StreamContainerStats",
        &proto::ListContainerStatsRequest::default(),
    )
    .await
    .expect("container stats");
    assert_eq!(stats.iter().map(|m| m.stats.len()).sum::<usize>(), 1);

    // Not served, unary or streaming: the client falls back.
    let err = collect::<_, proto::ListPodSandboxStatsResponse>(
        &ch,
        "/runtime.v1.RuntimeService/StreamPodSandboxMetrics",
        &proto::ListPodSandboxStatsRequest::default(),
    )
    .await
    .expect_err("metrics");
    assert_eq!(err.code(), Code::Unimplemented);

    // The kubelet's client, which prefers the streams.
    let endpoint = CriEndpoint::parse(&format!("cri:{}", sock.display())).expect("endpoint");
    let client = CriClient::connect(endpoint, CriTimeouts::default()).expect("connect");
    let sandboxes = client.list_pod_sandbox(None).await.expect("sandboxes");
    assert_eq!(sandboxes.len(), 201);
    let containers = client.list_containers(None).await.expect("containers");
    assert_eq!(containers.len(), 1);
    let filtered = client.list_images(Some(IMAGE)).await.expect("images");
    assert_eq!(filtered.len(), 1);
    let absent = client.list_images(Some("absent")).await.expect("images");
    assert_eq!(absent.len(), 0, "an empty stream is an empty list");
    handle.shutdown(Duration::from_secs(2)).await;
}
