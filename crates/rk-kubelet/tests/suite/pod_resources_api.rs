//! End-to-end kubelet `PodResourcesLister` UDS gRPC integration tests (`v1` and
//! `v1alpha1` `List`, `GetAllocatableResources`, `Get`, the version-labeled
//! `/metrics` counters, and socket setup / bind retry).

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
use rk_metrics::{PodResourcesApiVersion, PodResourcesCounter};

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

    // Counters are process-global: assert this test's deltas (no other test
    // in this binary calls the PodResources endpoints).
    let km = rk_metrics::global().kubelet();
    let families: [(&str, &PodResourcesCounter); 6] = [
        (
            "kubelet_pod_resources_endpoint_requests_total",
            &km.pod_resources_endpoint_requests_total,
        ),
        (
            "kubelet_pod_resources_endpoint_requests_list",
            &km.pod_resources_endpoint_requests_list,
        ),
        (
            "kubelet_pod_resources_endpoint_requests_get_allocatable",
            &km.pod_resources_endpoint_requests_get_allocatable,
        ),
        (
            "kubelet_pod_resources_endpoint_requests_get",
            &km.pod_resources_endpoint_requests_get,
        ),
        (
            "kubelet_pod_resources_endpoint_errors_get",
            &km.pod_resources_endpoint_errors_get,
        ),
        (
            "kubelet_pod_resources_endpoint_errors_list",
            &km.pod_resources_endpoint_errors_list,
        ),
    ];
    let versions = [PodResourcesApiVersion::V1, PodResourcesApiVersion::V1Alpha1];
    let before: Vec<[u64; 2]> = families
        .iter()
        .map(|(_, c)| versions.map(|v| c.get(v).get()))
        .collect();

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

    // Full Prometheus exposition samples: names, `server_api_version`
    // labels, and values. v1 = List + GetAllocatable + 2x Get; the v1alpha1
    // List only counts in `requests_total{v1alpha1}` (upstream).
    let deltas: [[u64; 2]; 6] = [[4, 1], [1, 0], [1, 0], [2, 0], [1, 0], [0, 0]];
    let mut body = Vec::new();
    let mut enc = rk_metrics::MetricsEncoder::new();
    enc.encode_custom_to_io(&mut body, |w| rk_metrics::global().encode_kubelet(w))
        .expect("encode kubelet metrics");
    let text = String::from_utf8(body).expect("utf8");
    for (((name, _), was), delta) in families.iter().zip(&before).zip(deltas) {
        for ((version, was), delta) in versions.iter().zip(was).zip(delta) {
            let want = was + delta;
            let label = version_label(*version);
            let line = format!("{name}{{server_api_version=\"{label}\"}} {want}");
            if want == 0 {
                assert!(
                    !text.contains(&format!("{name}{{server_api_version=\"{label}\"}}")),
                    "untouched series {name}/{label} exposed in:\n{text}"
                );
            } else {
                assert!(
                    text.lines().any(|l| l == line),
                    "missing sample {line:?} in:\n{text}"
                );
            }
        }
        // No unlabeled sample.
        assert!(
            !text.lines().any(|l| l.starts_with(&format!("{name} "))),
            "unlabeled {name} in:\n{text}"
        );
    }

    h.kubelet.shutdown().await;
}

fn version_label(v: PodResourcesApiVersion) -> &'static str {
    match v {
        PodResourcesApiVersion::V1 => "v1",
        PodResourcesApiVersion::V1Alpha1 => "v1alpha1",
    }
}

/// M7: a socket directory that cannot be created at startup (a file is in the
/// way) is reported and retried; once the obstruction is gone the endpoint
/// binds and accepts connections, without restarting the kubelet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn podresources_socket_setup_failures_are_retried_until_bound() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir = tmp.path().join("pod-resources");
    let sock = dir.join("kubelet.sock");
    std::fs::write(&dir, b"not a directory").expect("obstruct socket directory");

    let mut cfg = config();
    cfg.pod_resources_socket = Some(sock.clone());
    let h = Harness::start_with(cfg).await;

    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!sock.exists(), "socket bound despite the obstruction");

    std::fs::remove_file(&dir).expect("clear obstruction");
    wait_until(
        "podresources socket bound after retry",
        Duration::from_secs(10),
        || std::os::unix::net::UnixStream::connect(&sock).is_ok(),
    )
    .await;
    assert!(dir.is_dir());

    h.kubelet.shutdown().await;
}
