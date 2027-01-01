//! What the upstream isolated `NodeConformance` cases read over CRI: recorded
//! pod labels while no kubelet runs, all images, and container metrics.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rk_kubelet::fake::{FakeImages, FakeRuntime};
use rk_kubelet::runtime::{PodRuntime as _, SandboxConfig};
use rk_kubelet_streaming::cadvisor::{MetricDescription, MetricFamily, MetricSample};
use rustkube_cri_client::{CriClient, CriEndpoint, CriTimeouts, proto as cri};
use rustkube_cri_server::{CriServerConfig, MetricsSource, serve_readonly};

use super::assert_unimplemented;

fn client(sock: &std::path::Path) -> CriClient {
    let ep = CriEndpoint::parse(&format!("cri:{}", sock.display())).expect("endpoint");
    CriClient::connect(ep, CriTimeouts::default()).expect("connect")
}

async fn runtime() -> Arc<FakeRuntime> {
    let rt = Arc::new(FakeRuntime::default());
    rt.create_sandbox(&SandboxConfig {
        pod_uid: "uid-1".to_owned(),
        name: "web".to_owned(),
        namespace: "ns".to_owned(),
        labels: [("test".to_owned(), "reboot".to_owned())].into(),
        ..SandboxConfig::default()
    })
    .await
    .expect("sandbox");
    rt
}

/// `agent cri-service` has no pod store: it selects by the labels the runtime
/// recorded.
#[tokio::test]
async fn recorded_labels_and_every_image_without_a_kubelet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("cri.sock");
    let images = Arc::new(FakeImages::default());
    images.preload("registry.local/a:1");
    images.preload("registry.local/b:1");
    let handle = serve_readonly(&CriServerConfig::new(sock.clone()), runtime().await, images)
        .expect("serve");
    let client = client(&sock);
    let select = |value: &str| cri::PodSandboxFilter {
        label_selector: [("test".to_owned(), value.to_owned())].into(),
        ..Default::default()
    };
    let hits = client.list_pod_sandbox(Some(select("reboot"))).await;
    assert_eq!(hits.expect("list").len(), 1);
    let misses = client.list_pod_sandbox(Some(select("other"))).await;
    assert_eq!(misses.expect("list").len(), 0);
    assert_eq!(client.list_images(None).await.expect("images").len(), 2);

    // Without a source the metrics calls say so.
    assert_unimplemented("descriptors", client.list_metric_descriptors().await);
    assert_unimplemented("metrics", client.list_pod_sandbox_metrics().await);
    handle.shutdown(std::time::Duration::from_secs(2)).await;
}

#[tokio::test]
async fn metrics_are_grouped_by_sandbox_and_container() {
    let sample = |pod: &str, container: &str, id: &str, value: f64| MetricSample {
        labels: [
            ("container", container),
            ("name", id),
            ("namespace", "ns"),
            ("pod", pod),
        ]
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .to_vec(),
        value,
    };
    let families = vec![
        MetricFamily {
            name: "container_cpu_usage_seconds_total".to_owned(),
            help: "CPU.".to_owned(),
            counter: true,
            samples: vec![
                sample("web", "", "", 1.5),
                sample("web", "app", "uid-1:app:0", 0.25),
                // No such sandbox.
                sample("gone", "app", "uid-2:app:0", 9.0),
            ],
        },
        MetricFamily {
            name: "container_memory_working_set_bytes".to_owned(),
            help: "Memory.".to_owned(),
            counter: false,
            samples: vec![sample("web", "app", "uid-1:app:0", 4096.0)],
        },
    ];
    let described = |name: &str, label_keys: &[&str]| MetricDescription {
        name: name.to_owned(),
        help: "h".to_owned(),
        label_keys: label_keys.iter().map(|k| (*k).to_owned()).collect(),
    };
    let catalog = [
        described(
            "container_cpu_usage_seconds_total",
            &["container", "name", "namespace", "pod"],
        ),
        // Its own order, and a label no sample has.
        described(
            "container_memory_working_set_bytes",
            &["pod", "image", "container"],
        ),
        described("container_oom_events_total", &["pod"]),
    ];
    let dir = tempfile::tempdir().expect("tempdir");
    let sock = dir.path().join("cri.sock");
    let mut cfg = CriServerConfig::new(sock.clone());
    let collected = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&collected);
    cfg.metrics = Some(MetricsSource::new(catalog.into(), move || {
        // The first scrape finds an idle node.
        let idle = count.fetch_add(1, Ordering::Relaxed) == 0;
        core::future::ready(Ok(if idle { Vec::new() } else { families.clone() }))
    }));
    let handle =
        serve_readonly(&cfg, runtime().await, Arc::new(FakeImages::default())).expect("serve");
    let client = client(&sock);

    let descriptors = client.list_metric_descriptors().await.expect("descriptors");
    assert_eq!(descriptors.len(), 3);
    assert_eq!(descriptors[0].name, "container_cpu_usage_seconds_total");
    assert_eq!(
        descriptors[0].label_keys,
        ["container", "name", "namespace", "pod"]
    );
    assert_eq!(
        collected.load(Ordering::Relaxed),
        0,
        "describing the metrics measures nothing"
    );
    let idle = client.list_pod_sandbox_metrics().await.expect("metrics");
    assert!(idle.is_empty());
    let again = client.list_metric_descriptors().await.expect("descriptors");
    assert_eq!(again, descriptors, "the same on an idle node");

    let pods = client.list_pod_sandbox_metrics().await.expect("metrics");
    assert_eq!(pods.len(), 1);
    let web = &pods[0];
    assert_eq!(web.pod_sandbox_id, "uid-1");
    assert_eq!(web.metrics.len(), 1);
    assert_eq!(web.metrics[0].double_value.expect("double").value, 1.5);
    assert_eq!(web.container_metrics.len(), 1);
    let app = &web.container_metrics[0];
    assert_eq!(app.container_id, "uid-1:app:0");
    assert_eq!(app.metrics.len(), 2);
    assert_eq!(app.metrics[0].metric_type, 0, "counter");
    assert_eq!(app.metrics[1].metric_type, 1, "gauge");
    assert_eq!(app.metrics[1].value.expect("whole").value, 4096);
    assert_eq!(
        app.metrics[1].label_values,
        ["web", "", "app"],
        "in the order of the descriptor"
    );
    assert_eq!(collected.load(Ordering::Relaxed), 2, "once per scrape");
    handle.shutdown(std::time::Duration::from_secs(2)).await;
}
