use super::*;

fn assert_spec_matches_f64<const N: usize>(spec: &BucketSpec<N>) {
    for i in 0..N {
        let parsed: f64 = spec.le_labels[i]
            .parse()
            .expect("le label must parse as f64");
        #[allow(
            clippy::cast_sign_loss,
            clippy::cast_possible_truncation,
            reason = "histogram le labels are positive finite seconds"
        )]
        let expected_ns = (parsed * 1_000_000_000.0).round() as u64;
        assert_eq!(
            spec.bounds[i], expected_ns,
            "bucket[{i}] label {} != bound {} ns",
            spec.le_labels[i], spec.bounds[i]
        );
        if i > 0 {
            assert!(spec.bounds[i] > spec.bounds[i - 1]);
        }
    }
}

#[test]
fn etcd_ladder_is_upstream_plus_exact_commit_slo_bound() {
    let upstream: Vec<u64> = APISERVER_DURATION_BUCKETS.bounds.to_vec();
    let mut expected = upstream;
    expected.push(ETCD_COMMIT_SLO_BUCKET_NANOS);
    expected.sort_unstable();
    assert_eq!(ETCD_DURATION_BUCKETS.bounds.to_vec(), expected);
    let pos = ETCD_DURATION_BUCKETS
        .bounds
        .iter()
        .position(|&b| b == 250 * MS)
        .expect("exact 250 ms bound");
    assert_eq!(ETCD_DURATION_BUCKETS.le_labels.get(pos), Some(&"0.25"));
}

#[test]
fn all_canonical_bucket_specs_match_le_labels_and_lengths() {
    assert_eq!(APISERVER_DURATION_BUCKETS.bounds.len(), 23);
    assert_eq!(ETCD_DURATION_BUCKETS.bounds.len(), 24);
    assert_eq!(SCHEDULER_DURATION_BUCKETS.bounds.len(), 15);
    assert_eq!(PROMETHEUS_DEF_BUCKETS.bounds.len(), 11);
    assert_eq!(KUBELET_PLEG_RELIST_BUCKETS.bounds.len(), 11);
    assert_eq!(KUBELET_POD_START_BUCKETS.bounds.len(), 25);
    assert_eq!(PROXY_DURATION_BUCKETS.bounds.len(), 15);
    assert_eq!(WORKQUEUE_DURATION_BUCKETS.bounds.len(), 15);

    assert_spec_matches_f64(&APISERVER_DURATION_BUCKETS);
    assert_spec_matches_f64(&APISERVER_SLI_BUCKETS);
    assert_eq!(
        APISERVER_DURATION_BUCKETS.bounds.get(2..),
        Some(APISERVER_SLI_BUCKETS.bounds.as_slice())
    );
    assert_spec_matches_f64(&ETCD_DURATION_BUCKETS);
    assert_spec_matches_f64(&SCHEDULER_DURATION_BUCKETS);
    assert_spec_matches_f64(&PROMETHEUS_DEF_BUCKETS);
    assert_spec_matches_f64(&KUBELET_PLEG_RELIST_BUCKETS);
    assert_spec_matches_f64(&KUBELET_POD_START_BUCKETS);
    assert_spec_matches_f64(&PROXY_DURATION_BUCKETS);
    assert_spec_matches_f64(&WORKQUEUE_DURATION_BUCKETS);
}

#[test]
fn request_sli_excludes_wait_and_webhooks_and_omits_dry_runs() {
    let reg = MetricsRegistry::new();
    let api = reg.apiserver();
    let labels = ApiRequestLabels::new(
        ApiVerb::Update,
        "apps",
        "v1",
        "deployments",
        RequestScope::Resource,
    )
    .with_subresource("status");
    let elapsed = Duration::from_millis(950);
    api.record_request(labels, HttpCode::Ok, elapsed);
    api.observe_request_sli(labels.with_dry_run("All"), elapsed, Duration::ZERO);
    assert!(api.request_sli_duration_seconds.is_empty());
    api.observe_request_sli(labels, elapsed, Duration::from_millis(900));
    api.observe_request_sli(labels, elapsed, Duration::from_secs(1));
    let sli = api
        .request_sli_duration_seconds
        .get_by_labels([
            "PUT",
            "apps",
            "v1",
            "deployments",
            "status",
            "resource",
            "apiserver",
        ])
        .unwrap()
        .snapshot();
    assert_eq!((sli.count, sli.sum_fixed), (2, 50 * MS));
    assert_eq!(sli.cumulative_buckets.first(), Some(&2));
    let mut out = String::new();
    let text = crate::MetricsEncoder::new().encode_to_string(&reg, &mut out);
    let line = text
        .lines()
        .find(|l| l.starts_with("apiserver_request_sli_duration_seconds_count{"))
        .unwrap();
    assert!(!line.contains("dry_run") && line.ends_with(" 2"), "{line}");
    assert!(
        text.lines()
            .any(|l| l.starts_with("apiserver_request_duration_seconds_sum{")
                && l.ends_with(" 0.95"))
    );
    reg.reset();
    assert!(
        api.request_sli_duration_seconds
            .iter()
            .all(|(_, h)| h.is_empty())
    );
}

#[test]
fn watch_list_and_scheduler_measurements_have_bounded_labels_and_reset() {
    let reg = MetricsRegistry::new();
    let api = reg.apiserver();
    let watch = api
        .watch_list_latency("apps", "v1", "deployments", RequestScope::Namespace)
        .unwrap();
    let scheduler = reg.scheduler();
    let mut out = String::new();
    let mut encoder = crate::MetricsEncoder::new();
    let text = encoder.encode_to_string(&reg, &mut out);
    assert!(!text.contains(names::APISERVER_WATCH_LIST_DURATION_SECONDS));
    assert!(!text.contains(names::SCHEDULER_SCHEDULING_ALGORITHM_DURATION_SECONDS));

    watch.observe_duration(&APISERVER_WATCH_LIST_BUCKETS, Duration::from_secs(100));
    scheduler.observe_algorithm(Duration::from_millis(10));
    for attempts in (0..=15).chain([u32::MAX]) {
        scheduler.observe_pod_sli(attempts, Duration::from_secs(1));
    }
    scheduler.observe_bind("batch", true, Duration::from_micros(100));
    scheduler.observe_bind("batch", false, Duration::from_millis(200));
    assert_eq!(scheduler.pod_scheduling_sli_duration_seconds.len(), 15);
    assert_eq!(reg.total_cardinality_dropped(), 0);
    let text = encoder.encode_to_string(&reg, &mut out);
    for line in [
        r#"apiserver_watch_list_duration_seconds_bucket{group="apps",version="v1",resource="deployments",scope="namespace",le="90"} 0"#,
        r#"apiserver_watch_list_duration_seconds_bucket{group="apps",version="v1",resource="deployments",scope="namespace",le="120"} 1"#,
        "scheduler_scheduling_algorithm_duration_seconds_count 1",
        r#"scheduler_pod_scheduling_sli_duration_seconds_count{attempts="15+"} 2"#,
        r#"scheduler_framework_extension_point_duration_seconds_count{extension_point="Bind",status="Success",profile="batch"} 1"#,
        r#"scheduler_framework_extension_point_duration_seconds_count{extension_point="Bind",status="Error",profile="batch"} 1"#,
    ] {
        assert!(text.lines().any(|l| l == line), "missing {line}");
    }
    reg.reset();
    let text = encoder.encode_to_string(&reg, &mut out);
    for name in [
        names::APISERVER_WATCH_LIST_DURATION_SECONDS,
        names::SCHEDULER_SCHEDULING_ALGORITHM_DURATION_SECONDS,
        names::SCHEDULER_POD_SCHEDULING_SLI_DURATION_SECONDS,
        names::SCHEDULER_FRAMEWORK_EXTENSION_POINT_DURATION_SECONDS,
    ] {
        assert!(!text.contains(name), "{name} survived reset");
    }
}

#[test]
fn http_code_never_collapses_unknown_codes_to_other() {
    let mut buf = [0u8; 5];
    for (raw, expected) in [
        (0u16, "0"),
        (200, "200"),
        (202, "202"),
        (301, "301"),
        (405, "405"),
        (418, "418"),
        (502, "502"),
        (507, "507"),
        (599, "599"),
    ] {
        let code = HttpCode::from_u16(raw);
        assert_eq!(code.as_u16(), raw);
        assert_eq!(code.format_into(&mut buf), expected);
        assert_eq!(code.to_string(), expected);
        assert_ne!(code.format_into(&mut buf), "other");
    }
    assert_eq!(HttpCode::Ok, HttpCode::Code(200));
    assert_eq!(ApiVerb::Apply.as_str(), "APPLY");
}

#[test]
fn registry_reset_clears_resettable_collectors_and_leaves_scalar_gauges() {
    let reg = MetricsRegistry::new();
    let labels = ApiRequestLabels::new(ApiVerb::Get, "", "v1", "pods", RequestScope::Namespace);
    reg.apiserver()
        .record_request(labels, HttpCode::Ok, Duration::from_millis(5));
    reg.apiserver()
        .record_request(labels, HttpCode::Ok, Duration::from_millis(10));
    reg.apiserver()
        .inc_flowcontrol_rejected(FlowControlRejectReason::ConcurrencyLimit);
    reg.etcd().set_object_count("pods", 42);
    reg.etcd().db_total_size_in_bytes.set(8192);
    reg.kubelet().running_pods.set(7);
    reg.kubelet()
        .running_containers
        .set(ContainerState::Running, 11);

    assert_eq!(
        reg.apiserver()
            .request_total
            .get_by_labels([
                "GET",
                "",
                "",
                "v1",
                "pods",
                "",
                "namespace",
                "apiserver",
                "200"
            ])
            .unwrap()
            .get(),
        2
    );

    reg.reset();

    assert_eq!(
        reg.apiserver()
            .request_total
            .get_by_labels([
                "GET",
                "",
                "",
                "v1",
                "pods",
                "",
                "namespace",
                "apiserver",
                "200"
            ])
            .unwrap()
            .get(),
        0
    );
    assert!(
        reg.apiserver()
            .request_duration_seconds
            .iter()
            .all(|(_, h)| h.is_empty())
    );
    assert_eq!(
        reg.apiserver()
            .flowcontrol_rejected_total
            .get(FlowControlRejectReason::ConcurrencyLimit)
            .get(),
        0
    );
    assert_eq!(
        reg.etcd()
            .object_counts
            .get_by_labels(["pods"])
            .unwrap()
            .get(),
        0
    );
    assert_eq!(
        reg.kubelet()
            .running_containers
            .get(ContainerState::Running)
            .get(),
        0
    );
    // Scalar non-vec gauges are not ResettableCollector upstream.
    assert_eq!(reg.etcd().db_total_size_in_bytes.get(), 8192);
    assert_eq!(reg.kubelet().running_pods.get(), 7);
    // Uninitialized subsystems stay lazy after reset.
    assert!(reg.scheduler.get().is_none());
    assert!(reg.proxy.get().is_none());
}

/// M5: podresources counters carry the upstream `server_api_version` label,
/// emit only touched versions, and reset with the registry.
#[test]
fn pod_resources_counters_are_labeled_by_server_api_version() {
    let reg = MetricsRegistry::new();
    let mut enc = crate::MetricsEncoder::new();
    let mut buf = String::new();
    let before = enc.encode_to_string(&reg, &mut buf).to_owned();
    assert!(
        !before.contains("kubelet_pod_resources_endpoint"),
        "{before}"
    );

    let km = reg.kubelet();
    km.pod_resources_endpoint_requests_total
        .inc(PodResourcesApiVersion::V1);
    km.pod_resources_endpoint_requests_total
        .inc(PodResourcesApiVersion::V1);
    km.pod_resources_endpoint_requests_list
        .inc(PodResourcesApiVersion::V1);
    km.pod_resources_endpoint_requests_total
        .inc(PodResourcesApiVersion::V1Alpha1);
    km.pod_resources_endpoint_errors_get
        .inc(PodResourcesApiVersion::V1);

    let after = enc.encode_to_string(&reg, &mut buf).to_owned();
    for line in [
        "# TYPE kubelet_pod_resources_endpoint_requests_total counter",
        "kubelet_pod_resources_endpoint_requests_total{server_api_version=\"v1\"} 2",
        "kubelet_pod_resources_endpoint_requests_total{server_api_version=\"v1alpha1\"} 1",
        "kubelet_pod_resources_endpoint_requests_list{server_api_version=\"v1\"} 1",
        "kubelet_pod_resources_endpoint_errors_get{server_api_version=\"v1\"} 1",
    ] {
        assert!(
            after.lines().any(|l| l == line),
            "missing {line:?} in:\n{after}"
        );
    }
    // Untouched versions / families are not exposed.
    assert!(
        !after.contains(
            "kubelet_pod_resources_endpoint_requests_list{server_api_version=\"v1alpha1\"}"
        )
    );
    assert!(!after.contains("kubelet_pod_resources_endpoint_requests_get_allocatable"));
    // No unlabeled sample survives.
    assert!(
        !after
            .lines()
            .any(|l| l.starts_with("kubelet_pod_resources_endpoint_requests_total ")),
        "{after}"
    );

    reg.reset();
    assert_eq!(
        km.pod_resources_endpoint_requests_total
            .get(PodResourcesApiVersion::V1)
            .get(),
        0
    );
    let reset = enc.encode_to_string(&reg, &mut buf);
    assert!(!reset.contains("kubelet_pod_resources_endpoint"), "{reset}");
}

#[test]
fn wal_slow_persist_metrics_encode_count_and_max() {
    let reg = MetricsRegistry::new();
    let mut enc = crate::MetricsEncoder::new();
    let mut buf = String::new();
    // Before any slow persist, neither metric is emitted.
    let before = enc.encode_to_string(&reg, &mut buf).to_owned();
    assert!(!before.contains(names::RUSTKUBE_RAFT_WAL_SLOW_PERSIST_DURATION_SECONDS));
    assert!(!before.contains(names::RUSTKUBE_RAFT_WAL_SLOW_PERSIST_MAX_MILLISECONDS));

    reg.etcd().observe_wal_slow_persist(210);
    reg.etcd().observe_wal_slow_persist(450);
    reg.etcd().observe_wal_slow_persist(300);
    assert_eq!(reg.etcd().wal_slow_persist_max_ms.get(), 450);

    let after = enc.encode_to_string(&reg, &mut buf);
    assert!(after.contains("rustkube_raft_wal_slow_persist_duration_seconds_count 3"));
    assert!(after.contains("rustkube_raft_wal_slow_persist_duration_seconds_sum 0.96"));
    assert!(
        after.contains("rustkube_raft_wal_slow_persist_duration_seconds_bucket{le=\"0.25\"} 1")
    );
    assert!(after.contains("rustkube_raft_wal_slow_persist_duration_seconds_bucket{le=\"0.4\"} 2"));
    assert!(after.contains("rustkube_raft_wal_slow_persist_duration_seconds_bucket{le=\"0.6\"} 3"));
    assert!(
        after.contains("rustkube_raft_wal_slow_persist_duration_seconds_bucket{le=\"+Inf\"} 3")
    );
    assert!(after.contains("rustkube_raft_wal_slow_persist_max_milliseconds 450"));
}

#[test]
fn wal_slow_persist_concurrent_max_is_monotonic() {
    use std::sync::Arc;
    let reg = Arc::new(MetricsRegistry::new());
    let mut handles = Vec::new();
    for t in 0..4u64 {
        let r = Arc::clone(&reg);
        handles.push(std::thread::spawn(move || {
            for i in 0..50u64 {
                r.etcd().observe_wal_slow_persist(200 + t * 100 + i);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    assert_eq!(reg.etcd().wal_slow_persist_max_ms.get(), 549);
    let snap = reg
        .etcd()
        .wal_slow_persist_duration_seconds
        .snapshot()
        .unwrap();
    assert_eq!(snap.count, 200);
}

/// The families and label sets the upstream `MirrorPodWithGracePeriod` suite
/// reads: every combination is exposed, zeros included.
#[test]
fn pod_counts_expose_every_upstream_series() {
    let metrics = KubeletMetrics::new();
    let render = || {
        let mut body = Vec::new();
        crate::MetricsEncoder::new()
            .encode_custom_to_io(&mut body, |w| metrics.pod_counts.encode(w))
            .expect("encode");
        let text = String::from_utf8(body).expect("utf8");
        text.lines()
            .filter(|l| !l.starts_with('#'))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    };
    assert_eq!(render().len(), 2 + 2 + 1 + 15);
    assert!(render().iter().all(|l| l.ends_with(" 0")));

    let mut counts = PodCounts::default();
    counts.add(true, false, PodLifecycle::Sync);
    counts.add(true, true, PodLifecycle::Terminating);
    counts.add(false, false, PodLifecycle::Terminating);
    counts.add(false, false, PodLifecycle::Terminated);
    counts.mirror = 2;
    metrics.set_pod_counts(&counts);
    let nonzero: Vec<String> = render()
        .into_iter()
        .filter(|l| !l.ends_with(" 0"))
        .collect();
    assert_eq!(
        nonzero,
        [
            r#"kubelet_desired_pods{static=""} 2"#,
            r#"kubelet_desired_pods{static="true"} 1"#,
            r#"kubelet_active_pods{static=""} 1"#,
            r#"kubelet_active_pods{static="true"} 1"#,
            "kubelet_mirror_pods 2",
            r#"kubelet_working_pods{config="desired",lifecycle="terminating",static=""} 1"#,
            r#"kubelet_working_pods{config="desired",lifecycle="terminated",static=""} 1"#,
            r#"kubelet_working_pods{config="desired",lifecycle="sync",static="true"} 1"#,
            r#"kubelet_working_pods{config="orphan",lifecycle="terminating",static="true"} 1"#,
        ]
    );
    metrics.set_pod_counts(&PodCounts::default());
    assert!(render().iter().all(|l| l.ends_with(" 0")));
}
