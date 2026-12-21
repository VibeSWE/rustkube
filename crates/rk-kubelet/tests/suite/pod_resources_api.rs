//! End-to-end kubelet `PodResourcesLister` UDS gRPC integration test (`v1` and
//! `v1alpha1` `List`, `GetAllocatableResources`, `Get`, and `/metrics` counters).

use std::time::Duration;

use rk_api_core::core_v1 as v1;
use rk_api_meta::ObjectMeta;
use rk_csi_node::Code;
use rk_csi_node::grpc::UdsChannel;
use rk_kubelet::pod_resources_api::{
    AllocatableResourcesRequest, AllocatableResourcesResponse, GetPodResourcesRequest,
    GetPodResourcesResponse, ListPodResourcesRequest, ListPodResourcesResponse,
    POD_RESOURCES_V1_GET, POD_RESOURCES_V1_GET_ALLOCATABLE, POD_RESOURCES_V1_LIST,
    POD_RESOURCES_V1ALPHA1_LIST,
};

use crate::harness::{Harness, NODE, NS, config, container, wait_until};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn podresources_uds_lists_gets_allocatable_and_records_metrics() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let sock = tmp.path().join("pod-resources").join("kubelet.sock");

    let mut cfg = config();
    cfg.pod_resources_socket = Some(sock.clone());
    cfg.resources.memory_bytes = 4 * 1024 * 1024 * 1024;
    cfg.resources.reserved_memory_bytes = 512 * 1024 * 1024;
    let h = Harness::start_with(cfg).await;

    wait_until("podresources socket bound", Duration::from_secs(5), || {
        sock.exists()
    })
    .await;

    let pod = v1::Pod {
        metadata: ObjectMeta {
            name: "pr-pod".to_owned(),
            namespace: NS.to_owned(),
            ..ObjectMeta::default()
        },
        spec: v1::PodSpec {
            node_name: NODE.to_owned(),
            containers: Some(vec![container("worker")]),
            ..v1::PodSpec::default()
        },
        ..v1::Pod::default()
    };
    h.create_pod(&pod);
    wait_until("pr-pod running", Duration::from_secs(5), || {
        h.pod("pr-pod").is_some_and(|p| p.status.phase == "Running")
    })
    .await;

    let ch = UdsChannel::new(&sock);
    let timeout = Duration::from_secs(5);

    let list: ListPodResourcesResponse = ch
        .unary(POD_RESOURCES_V1_LIST, &ListPodResourcesRequest {}, timeout)
        .await
        .expect("v1 List");
    let found = list
        .pod_resources
        .iter()
        .find(|p| p.namespace == NS && p.name == "pr-pod")
        .expect("pr-pod in List");
    assert_eq!(found.containers.len(), 1);
    assert_eq!(found.containers[0].name, "worker");

    let v1a1: ListPodResourcesResponse = ch
        .unary(
            POD_RESOURCES_V1ALPHA1_LIST,
            &ListPodResourcesRequest {},
            timeout,
        )
        .await
        .expect("v1alpha1 List");
    assert!(
        v1a1.pod_resources
            .iter()
            .any(|p| p.namespace == NS && p.name == "pr-pod")
    );

    let alloc: AllocatableResourcesResponse = ch
        .unary(
            POD_RESOURCES_V1_GET_ALLOCATABLE,
            &AllocatableResourcesRequest {},
            timeout,
        )
        .await
        .expect("GetAllocatableResources");
    assert!(
        alloc
            .memory
            .iter()
            .any(|m| m.memory_type == "memory" && m.size == (4 * 1024 - 512) * 1024 * 1024),
        "expected allocatable memory, got {:?}",
        alloc.memory
    );

    let got: GetPodResourcesResponse = ch
        .unary(
            POD_RESOURCES_V1_GET,
            &GetPodResourcesRequest {
                pod_name: "pr-pod".to_owned(),
                pod_namespace: NS.to_owned(),
            },
            timeout,
        )
        .await
        .expect("Get");
    let pr = got.pod_resources.expect("pod_resources");
    assert_eq!(pr.name, "pr-pod");
    assert_eq!(pr.containers.len(), 1);

    let missing = ch
        .unary::<GetPodResourcesRequest, GetPodResourcesResponse>(
            POD_RESOURCES_V1_GET,
            &GetPodResourcesRequest {
                pod_name: "no-such-pod".to_owned(),
                pod_namespace: NS.to_owned(),
            },
            timeout,
        )
        .await
        .expect_err("missing pod must return NotFound");
    assert_eq!(missing.code(), Code::NotFound);

    // Verify Prometheus metrics are emitted on kubelet /metrics.
    let mut body = Vec::new();
    let mut enc = rk_metrics::MetricsEncoder::new();
    enc.encode_custom_to_io(&mut body, |w| rk_metrics::global().encode_kubelet(w))
        .expect("encode kubelet metrics");
    let text = String::from_utf8(body).expect("utf8");
    for metric in [
        "kubelet_pod_resources_endpoint_requests_total",
        "kubelet_pod_resources_endpoint_requests_list",
        "kubelet_pod_resources_endpoint_requests_get_allocatable",
        "kubelet_pod_resources_endpoint_requests_get",
        "kubelet_pod_resources_endpoint_errors_get",
    ] {
        assert!(text.contains(metric), "missing metric {metric} in:\n{text}");
    }

    h.kubelet.shutdown().await;
}
