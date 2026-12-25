//! Prometheus Text Exposition Format 0.0.4 & OpenMetrics 1.0.0 specification tests,
//! float formatting edge cases, and upstream Kubernetes v1.37 parity verification.

#![allow(clippy::cast_possible_truncation)]
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rk_metrics::{
    APISERVER_DURATION_BUCKETS, ApiRequestLabels, ApiVerb, BucketSpec, ContainerState,
    DEFAULT_SCHEDULER_PROFILE, ETCD_COMMIT_SLO_BUCKET_NANOS, ETCD_DURATION_BUCKETS, EtcdOp,
    FixedScale, FlowControlRejectReason, Format, Histogram, Histogram64, HistogramSnapshot,
    HttpCode, KUBELET_PLEG_RELIST_BUCKETS, KUBELET_POD_START_BUCKETS, LabeledTable, MetricType,
    MetricsEncoder, MetricsRegistry, OPENMETRICS_CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE,
    PROMETHEUS_DEF_BUCKETS, PROXY_DURATION_BUCKETS, PendingQueue, RequestKind, RequestScope,
    SCHEDULER_DURATION_BUCKETS, ScheduleResult, Subsystem, WORKQUEUE_DURATION_BUCKETS,
    is_valid_label_name, is_valid_metric_name, names,
};

type LabelSet = Vec<(String, String)>;

#[derive(Debug)]
struct ParsedSample {
    name: String,
    labels: LabelSet,
    value: String,
}

#[derive(Debug)]
struct ParsedDoc {
    helps: BTreeMap<String, String>,
    types: BTreeMap<String, String>,
    samples: Vec<ParsedSample>,
    has_eof: bool,
}

/// Validates HELP text escaping strictly (especially OpenMetrics 1.0.0 unescaped `"` check).
fn assert_valid_help_escaping(lineno: usize, help: &str, format: Format) {
    let mut chars = help.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let esc = chars
                .next()
                .unwrap_or_else(|| panic!("line {lineno}: dangling escape in HELP: {help}"));
            assert!(
                matches!(esc, '\\' | 'n' | '"'),
                "line {lineno}: invalid escape \\{esc} in HELP: {help}"
            );
        } else {
            assert_ne!(ch, '\n', "line {lineno}: unescaped newline in HELP: {help}");
            if format == Format::OpenMetrics100 {
                assert_ne!(
                    ch, '"',
                    "line {lineno}: unescaped '\"' in OpenMetrics HELP: {help}"
                );
            }
        }
    }
}

/// Strict Prometheus 0.0.4 / OpenMetrics 1.0.0 text exposition parser for test verification.
fn parse_exposition(text: &str, format: Format) -> ParsedDoc {
    let mut helps = BTreeMap::new();
    let mut types = BTreeMap::new();
    let mut samples = Vec::new();
    let mut has_eof = false;

    for (line_no, line) in text.lines().enumerate() {
        let lineno = line_no + 1;
        if line.is_empty() {
            assert_ne!(
                format,
                Format::OpenMetrics100,
                "line {lineno}: blank lines are forbidden in OpenMetrics 1.0.0"
            );
            continue;
        }
        assert!(
            !has_eof,
            "line {lineno}: unexpected content after # EOF: {line}"
        );
        if line == "# EOF" {
            assert_eq!(
                format,
                Format::OpenMetrics100,
                "line {lineno}: # EOF must not appear in Prometheus 0.0.4"
            );
            has_eof = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("# HELP ") {
            let (name, help) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("line {lineno}: malformed HELP: {line}"));
            assert!(
                is_valid_metric_name(name),
                "line {lineno}: invalid metric name in HELP: {name}"
            );
            assert_valid_help_escaping(lineno, help, format);
            assert!(
                helps.insert(name.to_owned(), help.to_owned()).is_none(),
                "line {lineno}: duplicate HELP for {name}"
            );
            continue;
        }
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let (name, mtype) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("line {lineno}: malformed TYPE: {line}"));
            assert!(
                is_valid_metric_name(name),
                "line {lineno}: invalid metric name in TYPE: {name}"
            );
            match format {
                Format::PrometheusText004 => {
                    assert!(
                        matches!(
                            mtype,
                            "counter" | "gauge" | "histogram" | "summary" | "untyped"
                        ),
                        "line {lineno}: invalid Prometheus 0.0.4 TYPE {mtype}"
                    );
                }
                Format::OpenMetrics100 => {
                    assert!(
                        matches!(
                            mtype,
                            "counter" | "gauge" | "histogram" | "summary" | "unknown"
                        ),
                        "line {lineno}: invalid OpenMetrics 1.0.0 TYPE {mtype}"
                    );
                    if mtype == "counter" {
                        assert!(
                            name == "_total" || !name.ends_with("_total"),
                            "line {lineno}: OpenMetrics counter family name must not end with _total: {name}"
                        );
                    }
                }
            }
            assert!(
                types.insert(name.to_owned(), mtype.to_owned()).is_none(),
                "line {lineno}: duplicate TYPE for {name}"
            );
            continue;
        }
        assert!(
            !line.starts_with('#'),
            "line {lineno}: unexpected comment line: {line}"
        );

        // Parse sample: metric_name[{k="v",...}] value
        let (metric_part, value_part) = if let Some(brace_open) = line.find('{') {
            let name = &line[..brace_open];
            let mut idx = brace_open + 1;
            let bytes = line.as_bytes();
            let mut in_quotes = false;
            let mut escaped = false;
            let mut brace_close = None;
            while idx < bytes.len() {
                let b = bytes[idx];
                if in_quotes {
                    if escaped {
                        escaped = false;
                    } else if b == b'\\' {
                        escaped = true;
                    } else if b == b'"' {
                        in_quotes = false;
                    }
                } else if b == b'"' {
                    in_quotes = true;
                } else if b == b'}' {
                    brace_close = Some(idx);
                    break;
                }
                idx += 1;
            }
            let close = brace_close
                .unwrap_or_else(|| panic!("line {lineno}: unclosed label braces: {line}"));
            let labels_raw = &line[brace_open + 1..close];
            let rest = &line[close + 1..];
            let val = rest
                .strip_prefix(' ')
                .unwrap_or_else(|| panic!("line {lineno}: expected space after }}: {line}"));
            ((name, Some(labels_raw)), val)
        } else {
            let (name, val) = line
                .split_once(' ')
                .unwrap_or_else(|| panic!("line {lineno}: missing space before value: {line}"));
            ((name, None), val)
        };

        let (name, labels_raw) = metric_part;
        assert!(
            is_valid_metric_name(name),
            "line {lineno}: invalid sample metric name: {name}"
        );

        let mut labels = Vec::new();
        if let Some(raw) = labels_raw {
            let mut rest = raw;
            while !rest.is_empty() {
                let eq = rest
                    .find('=')
                    .unwrap_or_else(|| panic!("line {lineno}: missing '=' in labels: {raw}"));
                let key = &rest[..eq];
                assert!(
                    is_valid_label_name(key),
                    "line {lineno}: invalid label name: {key}"
                );
                let after_eq = &rest[eq + 1..];
                let mut chars = after_eq.chars();
                assert_eq!(
                    chars.next(),
                    Some('"'),
                    "line {lineno}: label value must start with '\"': {raw}"
                );
                let mut unescaped = String::new();
                let mut consumed = 1usize;
                let mut closed = false;
                while let Some(ch) = chars.next() {
                    consumed += ch.len_utf8();
                    if ch == '\\' {
                        let esc = chars.next().unwrap_or_else(|| {
                            panic!("line {lineno}: dangling escape in label value: {raw}")
                        });
                        consumed += esc.len_utf8();
                        match esc {
                            '\\' => unescaped.push('\\'),
                            '"' => unescaped.push('"'),
                            'n' => unescaped.push('\n'),
                            other => panic!("line {lineno}: invalid escape \\{other} in {raw}"),
                        }
                    } else if ch == '"' {
                        closed = true;
                        break;
                    } else {
                        assert_ne!(
                            ch, '\n',
                            "line {lineno}: unescaped newline in label value: {raw}"
                        );
                        unescaped.push(ch);
                    }
                }
                assert!(closed, "line {lineno}: unclosed label string: {raw}");
                labels.push((key.to_owned(), unescaped));
                rest = &after_eq[consumed..];
                if let Some(next) = rest.strip_prefix(',') {
                    rest = next;
                } else {
                    assert!(
                        rest.is_empty(),
                        "line {lineno}: unexpected trailing label syntax: {rest}"
                    );
                }
            }
        }

        // Validate value syntax (Prometheus/OpenMetrics float/int/special token).
        assert_ne!(
            value_part, "-0",
            "line {lineno}: bare -0 should be normalized"
        );
        assert!(
            matches!(value_part, "NaN" | "+Inf" | "-Inf") || value_part.parse::<f64>().is_ok(),
            "line {lineno}: invalid metric value: {value_part}"
        );

        samples.push(ParsedSample {
            name: name.to_owned(),
            labels,
            value: value_part.to_owned(),
        });
    }

    if format == Format::OpenMetrics100 {
        assert!(has_eof, "OpenMetrics 1.0.0 must terminate with # EOF");
        assert!(
            text.ends_with("# EOF\n"),
            "OpenMetrics 1.0.0 must end with '# EOF\\n'"
        );
    } else {
        assert!(!has_eof, "Prometheus 0.0.4 must not emit # EOF");
    }

    // Verify every sample belongs to a declared family and follows OpenMetrics / Prometheus naming.
    let mut allowed_sample_names: BTreeSet<String> = BTreeSet::new();
    for (family, mtype) in &types {
        assert!(
            helps.contains_key(family),
            "metric family {family} missing # HELP"
        );
        match mtype.as_str() {
            "counter" => match format {
                Format::OpenMetrics100 => {
                    let expected = format!("{family}_total");
                    assert!(
                        samples.iter().any(|s| s.name == expected),
                        "OpenMetrics counter family {family} missing {expected} samples"
                    );
                    allowed_sample_names.insert(expected);
                }
                Format::PrometheusText004 => {
                    assert!(
                        samples.iter().any(|s| s.name == *family),
                        "Prometheus counter family {family} missing samples"
                    );
                    allowed_sample_names.insert(family.clone());
                }
            },
            "histogram" => {
                allowed_sample_names.insert(format!("{family}_bucket"));
                allowed_sample_names.insert(format!("{family}_sum"));
                allowed_sample_names.insert(format!("{family}_count"));
            }
            _ => {
                assert!(
                    samples.iter().any(|s| s.name == *family),
                    "metric family {family} ({mtype}) declared TYPE but emitted no samples"
                );
                allowed_sample_names.insert(family.clone());
            }
        }
    }
    for s in &samples {
        assert!(
            allowed_sample_names.contains(&s.name),
            "sample {} does not match any declared metric family under {format:?}",
            s.name
        );
    }

    // Verify histogram structural invariants across all histogram families.
    for (family, mtype) in &types {
        if mtype == "histogram" {
            let bucket_name = format!("{family}_bucket");
            let sum_name = format!("{family}_sum");
            let count_name = format!("{family}_count");

            let mut series_buckets: BTreeMap<LabelSet, Vec<(String, u64)>> = BTreeMap::new();
            let mut series_counts: BTreeMap<LabelSet, u64> = BTreeMap::new();
            let mut series_sums: BTreeSet<LabelSet> = BTreeSet::new();

            for s in &samples {
                if s.name == bucket_name {
                    let mut base = Vec::new();
                    let mut le = None;
                    for (k, v) in &s.labels {
                        if k == "le" {
                            le = Some(v.clone());
                        } else {
                            base.push((k.clone(), v.clone()));
                        }
                    }
                    let le = le.expect("histogram _bucket missing le label");
                    let count: u64 = s.value.parse().expect("bucket count must be u64");
                    series_buckets.entry(base).or_default().push((le, count));
                } else if s.name == count_name {
                    let count: u64 = s.value.parse().expect("_count must be u64");
                    series_counts.insert(s.labels.clone(), count);
                } else if s.name == sum_name {
                    series_sums.insert(s.labels.clone());
                }
            }

            assert!(
                !series_buckets.is_empty(),
                "histogram family {family} declared TYPE but emitted no buckets"
            );

            for (base_labels, buckets) in &series_buckets {
                let mut prev_bound = f64::NEG_INFINITY;
                let mut prev_count = 0u64;
                let last_idx = buckets.len() - 1;
                for (i, (le, count)) in buckets.iter().enumerate() {
                    assert!(
                        *count >= prev_count,
                        "{family}{base_labels:?}: non-monotonic bucket count at le={le}: {count} < {prev_count}"
                    );
                    prev_count = *count;
                    if i == last_idx {
                        assert_eq!(le, "+Inf", "{family}: final bucket must be +Inf");
                    } else {
                        let bound: f64 = le.parse().expect("finite le must parse as f64");
                        assert!(
                            bound > prev_bound,
                            "{family}: bucket bounds not strictly ascending: {bound} <= {prev_bound}"
                        );
                        prev_bound = bound;
                    }
                }
                let expected_count = *series_counts
                    .get(base_labels)
                    .unwrap_or_else(|| panic!("{family}{base_labels:?}: missing _count"));
                assert_eq!(
                    buckets[last_idx].1, expected_count,
                    "{family}{base_labels:?}: +Inf bucket != _count"
                );
                assert!(
                    series_sums.contains(base_labels),
                    "{family}{base_labels:?}: missing _sum"
                );
            }
        }
    }

    ParsedDoc {
        helps,
        types,
        samples,
        has_eof,
    }
}

#[test]
fn canonical_kubernetes_v137_metrics_all_subsystems_prometheus_and_openmetrics() {
    let reg = MetricsRegistry::new();

    // API Server (upstream labels + ApiVerb::Apply + non-standard HTTP status codes)
    let _inflight = reg.apiserver().track_inflight(RequestKind::ReadOnly);
    reg.apiserver().record_request(
        ApiRequestLabels::new(ApiVerb::List, "", "v1", "pods", RequestScope::Cluster),
        HttpCode::Ok,
        Duration::from_millis(12),
    );
    reg.apiserver().record_request(
        ApiRequestLabels::new(
            ApiVerb::Apply,
            "apps",
            "v1",
            "deployments",
            RequestScope::Resource,
        )
        .with_dry_run("All")
        .with_subresource("status"),
        HttpCode::from_u16(202),
        Duration::from_millis(45),
    );
    for raw_code in [405u16, 502, 507] {
        reg.apiserver().record_request(
            ApiRequestLabels::new(
                ApiVerb::Patch,
                "",
                "v1",
                "configmaps",
                RequestScope::Resource,
            ),
            HttpCode::from_u16(raw_code),
            Duration::from_millis(9),
        );
    }
    reg.apiserver().inc_watch_event("pods");
    let _ = reg
        .apiserver()
        .registered_watchers
        .get_or_register(["pods"], rk_metrics::Gauge::new)
        .map(|g| g.set(7));
    reg.apiserver()
        .inc_flowcontrol_rejected(FlowControlRejectReason::QueueFull);

    // Storage / etcd (modern upstream names + operation/group/resource labels)
    reg.etcd()
        .observe_request(EtcdOp::Txn, "", "pods", Duration::from_micros(850));
    reg.etcd().observe_request(
        EtcdOp::List,
        "apps",
        "deployments",
        Duration::from_millis(3),
    );
    reg.etcd().set_object_count("pods", 59);
    reg.etcd().set_db_size_bytes(4 * 1024 * 1024);

    // Scheduler (result + profile labels)
    reg.scheduler().observe_attempt(
        ScheduleResult::Scheduled,
        DEFAULT_SCHEDULER_PROFILE,
        Duration::from_micros(620),
    );
    reg.scheduler().observe_attempt(
        ScheduleResult::Unschedulable,
        "batch-scheduler",
        Duration::from_millis(2),
    );
    reg.scheduler().pending_pods(PendingQueue::Active).set(3);

    // Workqueue
    let wq = reg
        .workqueue()
        .register_queue("deployment")
        .expect("workqueue handle");
    reg.workqueue().set_depth(wq, 4);
    reg.workqueue().inc_adds(wq);
    reg.workqueue().inc_retries(wq);
    reg.workqueue()
        .observe_queue_duration(wq, Duration::from_millis(2));
    reg.workqueue()
        .observe_work_duration(wq, Duration::from_millis(8));

    // Kubelet
    reg.kubelet().observe_pleg_relist(Duration::from_millis(4));
    reg.kubelet().observe_pod_start(Duration::from_secs(3));
    reg.kubelet().running_pods.set(19);
    reg.kubelet()
        .running_containers
        .set(ContainerState::Running, 42);
    reg.kubelet().inc_runtime_operation("create_container");
    reg.kubelet().inc_runtime_operation_error("pull_image");

    // Proxy
    reg.proxy().observe_sync_rules(Duration::from_millis(5));
    reg.proxy()
        .observe_network_programming(Duration::from_millis(18));

    // RustKube self-telemetry
    reg.rustkube()
        .set_memory_bytes(Subsystem::Apiserver, 14 * 1024 * 1024);
    reg.rustkube()
        .set_memory_bytes(Subsystem::Kubelet, 2 * 1024 * 1024);

    // 1. Validate Prometheus 0.0.4 output.
    let mut enc = MetricsEncoder::new();
    assert_eq!(enc.content_type(), PROMETHEUS_CONTENT_TYPE);
    let mut out = String::new();
    let written = enc.encode_to_fmt(&reg, &mut out).expect("encode_to_fmt");
    assert_eq!(written, out.len());

    let doc = parse_exposition(&out, Format::PrometheusText004);
    assert!(!doc.has_eof);

    let expected_families = [
        (names::APISERVER_REQUEST_TOTAL, "counter"),
        (names::APISERVER_REQUEST_DURATION_SECONDS, "histogram"),
        (names::APISERVER_CURRENT_INFLIGHT_REQUESTS, "gauge"),
        (names::APISERVER_WATCH_EVENTS_TOTAL, "counter"),
        (names::APISERVER_REGISTERED_WATCHERS, "gauge"),
        (
            names::APISERVER_FLOWCONTROL_REJECTED_REQUESTS_TOTAL,
            "counter",
        ),
        (names::ETCD_REQUEST_DURATION_SECONDS, "histogram"),
        (names::APISERVER_STORAGE_OBJECTS, "gauge"),
        (names::APISERVER_STORAGE_DB_TOTAL_SIZE_IN_BYTES, "gauge"),
        (
            names::SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS,
            "histogram",
        ),
        (names::SCHEDULER_SCHEDULE_ATTEMPTS_TOTAL, "counter"),
        (names::SCHEDULER_PENDING_PODS, "gauge"),
        (names::WORKQUEUE_DEPTH, "gauge"),
        (names::WORKQUEUE_ADDS_TOTAL, "counter"),
        (names::WORKQUEUE_RETRIES_TOTAL, "counter"),
        (names::WORKQUEUE_QUEUE_DURATION_SECONDS, "histogram"),
        (names::WORKQUEUE_WORK_DURATION_SECONDS, "histogram"),
        (names::KUBELET_PLEG_RELIST_DURATION_SECONDS, "histogram"),
        (names::KUBELET_RUNNING_PODS, "gauge"),
        (names::KUBELET_RUNNING_CONTAINERS, "gauge"),
        (names::KUBELET_POD_START_DURATION_SECONDS, "histogram"),
        (names::KUBELET_RUNTIME_OPERATIONS_TOTAL, "counter"),
        (names::KUBELET_RUNTIME_OPERATIONS_ERRORS_TOTAL, "counter"),
        (names::KUBELET_STARTED_PODS_TOTAL, "counter"),
        (names::KUBELET_STARTED_PODS_ERRORS_TOTAL, "counter"),
        (names::KUBELET_STARTED_USER_NAMESPACED_PODS_TOTAL, "counter"),
        (
            names::KUBELET_STARTED_USER_NAMESPACED_PODS_ERRORS_TOTAL,
            "counter",
        ),
        (
            names::KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS,
            "histogram",
        ),
        (
            names::KUBEPROXY_NETWORK_PROGRAMMING_DURATION_SECONDS,
            "histogram",
        ),
        (names::RUSTKUBE_MEMORY_BYTES, "gauge"),
        (names::RUSTKUBE_MVCC_RING_FORCED_EVICTIONS_TOTAL, "counter"),
        (
            names::RUSTKUBE_MVCC_LEASE_CAPACITY_EVICTIONS_TOTAL,
            "counter",
        ),
        (names::RUSTKUBE_X509_CONN_CACHE_HITS_TOTAL, "counter"),
        (names::RUSTKUBE_X509_CONN_CACHE_MISSES_TOTAL, "counter"),
        (names::RUSTKUBE_METRICS_CARDINALITY_DROPPED_TOTAL, "counter"),
    ];

    for (name, ty) in expected_families {
        assert!(
            doc.helps.contains_key(name),
            "missing # HELP for canonical metric family: {name}"
        );
        assert_eq!(
            doc.types.get(name).map(String::as_str),
            Some(ty),
            "missing or mistyped canonical metric family: {name}"
        );
    }

    // Verify exact upstream labels on apiserver_request_total, including APPLY & 202/405/502/507.
    let apply_sample = doc
        .samples
        .iter()
        .find(|s| {
            s.name == names::APISERVER_REQUEST_TOTAL
                && s.labels.iter().any(|(k, v)| k == "verb" && v == "APPLY")
        })
        .expect("APPLY sample missing");
    assert_eq!(
        apply_sample.labels,
        vec![
            ("verb".into(), "APPLY".into()),
            ("dry_run".into(), "All".into()),
            ("group".into(), "apps".into()),
            ("version".into(), "v1".into()),
            ("resource".into(), "deployments".into()),
            ("subresource".into(), "status".into()),
            ("scope".into(), "resource".into()),
            ("component".into(), "apiserver".into()),
            ("code".into(), "202".into()),
        ]
    );
    for code_str in ["202", "405", "502", "507"] {
        assert!(
            doc.samples.iter().any(|s| {
                s.name == names::APISERVER_REQUEST_TOTAL
                    && s.labels.iter().any(|(k, v)| k == "code" && v == code_str)
            }),
            "missing exact HTTP status code {code_str}"
        );
    }
    assert!(
        !out.contains("code=\"other\""),
        "unknown HTTP codes must never collapse to code=\"other\""
    );

    // Verify exact bucket counts for every upstream histogram ladder.
    assert_eq!(
        count_le_buckets(&doc, names::APISERVER_REQUEST_DURATION_SECONDS, 0),
        APISERVER_DURATION_BUCKETS.bounds.len() + 1
    );
    assert_eq!(
        count_le_buckets(&doc, names::ETCD_REQUEST_DURATION_SECONDS, 0),
        ETCD_DURATION_BUCKETS.bounds.len() + 1
    );
    assert_eq!(
        count_le_buckets(
            &doc,
            names::SCHEDULER_SCHEDULING_ATTEMPT_DURATION_SECONDS,
            0
        ),
        SCHEDULER_DURATION_BUCKETS.bounds.len() + 1
    );
    assert_eq!(
        count_le_buckets(&doc, names::KUBELET_PLEG_RELIST_DURATION_SECONDS, 0),
        KUBELET_PLEG_RELIST_BUCKETS.bounds.len() + 1
    );
    assert_eq!(
        count_le_buckets(&doc, names::KUBELET_POD_START_DURATION_SECONDS, 0),
        KUBELET_POD_START_BUCKETS.bounds.len() + 1
    );
    assert_eq!(
        count_le_buckets(&doc, names::KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS, 0),
        PROXY_DURATION_BUCKETS.bounds.len() + 1
    );

    // Verify exact in-flight guard value (ReadOnly=1, Mutating=0).
    let readonly_inflight = doc
        .samples
        .iter()
        .find(|s| {
            s.name == names::APISERVER_CURRENT_INFLIGHT_REQUESTS
                && s.labels == vec![("request_kind".into(), "readOnly".into())]
        })
        .expect("readOnly inflight sample");
    assert_eq!(readonly_inflight.value, "1");

    // 2. Validate strict OpenMetrics 1.0.0 output.
    let mut om_enc = MetricsEncoder::new().with_format(Format::OpenMetrics100);
    assert_eq!(om_enc.content_type(), OPENMETRICS_CONTENT_TYPE);
    let mut om_out = String::new();
    let _ = om_enc.encode_to_string(&reg, &mut om_out);
    let om_doc = parse_exposition(&om_out, Format::OpenMetrics100);
    assert!(om_doc.has_eof);

    // In OpenMetrics 1.0.0, every counter family header MUST strip `_total`,
    // while sample lines MUST keep `_total`.
    for (name, ty) in expected_families {
        let expected_header = if ty == "counter" {
            name.strip_suffix("_total").unwrap_or(name)
        } else {
            name
        };
        assert!(
            om_doc.helps.contains_key(expected_header),
            "OpenMetrics missing # HELP for family {expected_header}"
        );
        assert_eq!(
            om_doc.types.get(expected_header).map(String::as_str),
            Some(ty),
            "OpenMetrics missing/mistyped # TYPE for family {expected_header}"
        );
        if ty == "counter" {
            assert!(
                !om_doc.types.contains_key(name),
                "OpenMetrics must strip _total on # TYPE for counter {name}"
            );
            assert!(
                om_doc.samples.iter().any(|s| s.name == name),
                "OpenMetrics counter sample must keep _total: {name}"
            );
        }
    }
}

fn count_le_buckets(doc: &ParsedDoc, family: &str, series_index: usize) -> usize {
    let bucket_name = format!("{family}_bucket");
    let mut by_series: BTreeMap<LabelSet, usize> = BTreeMap::new();
    for s in &doc.samples {
        if s.name == bucket_name {
            let base: LabelSet = s
                .labels
                .iter()
                .filter(|(k, _)| k != "le")
                .cloned()
                .collect();
            *by_series.entry(base).or_default() += 1;
        }
    }
    *by_series
        .values()
        .nth(series_index)
        .expect("expected histogram series")
}

#[test]
fn lazy_subsystems_emit_nothing_until_initialized() {
    let reg = MetricsRegistry::new();
    let mut enc = MetricsEncoder::new();
    let mut out = String::new();
    let _ = enc.encode_to_string(&reg, &mut out);
    assert!(out.is_empty(), "empty registry should emit 0 bytes");

    // Touch only kubelet (simulating a worker-only agent node).
    reg.kubelet().running_pods.set(5);
    let _ = enc.encode_to_string(&reg, &mut out);
    let doc = parse_exposition(&out, Format::PrometheusText004);
    assert!(doc.types.contains_key(names::KUBELET_RUNNING_PODS));
    assert!(!doc.types.contains_key(names::APISERVER_REQUEST_TOTAL));
    assert!(!doc.types.contains_key(names::SCHEDULER_PENDING_PODS));
    assert!(
        !doc.types
            .contains_key(names::APISERVER_STORAGE_DB_TOTAL_SIZE_IN_BYTES)
    );
}

#[test]
fn streaming_escapes_match_buffered_output_at_utf8_boundaries() {
    let text = "λ\\雪\n\"🔥\"\\\n".repeat(20);
    for format in [Format::PrometheusText004, Format::OpenMetrics100] {
        let render = |capacity| {
            let mut out = String::new();
            MetricsEncoder::with_capacity(capacity)
                .with_format(format)
                .encode_custom_to_fmt(&mut out, |w| {
                    w.write_header("example", &text, MetricType::Gauge)?;
                    w.write_gauge_sample("example", &[("label", &text)], 1)
                })
                .expect("custom encode");
            out
        };
        assert_eq!(render(64), render(4096));
    }
}

#[test]
fn network_policy_metrics_appear_once_the_enforcer_reports() {
    let reg = MetricsRegistry::new();
    let mut enc = MetricsEncoder::new();
    let mut out = String::new();
    // The proxy group alone (native enforcement off) exports neither family.
    reg.proxy().observe_sync_rules(Duration::from_millis(2));
    let _ = enc.encode_to_string(&reg, &mut out);
    let doc = parse_exposition(&out, Format::PrometheusText004);
    assert!(
        !doc.types
            .contains_key(names::RUSTKUBE_NETWORK_POLICY_DEGRADED)
    );
    assert!(
        !doc.types
            .contains_key(names::RUSTKUBE_NETWORK_POLICY_SYNC_DURATION_SECONDS)
    );
    assert!(
        !doc.types
            .contains_key(names::RUSTKUBE_NETWORK_POLICY_PROGRAM_DURATION_SECONDS)
    );

    reg.proxy().set_network_policy_degraded(true);
    reg.proxy()
        .observe_network_policy_sync(Duration::from_millis(3));
    reg.proxy()
        .observe_network_policy_program(Duration::from_millis(9));
    let _ = enc.encode_to_string(&reg, &mut out);
    let doc = parse_exposition(&out, Format::PrometheusText004);
    assert_eq!(
        doc.types
            .get(names::RUSTKUBE_NETWORK_POLICY_DEGRADED)
            .map(String::as_str),
        Some("gauge")
    );
    assert_eq!(
        doc.types
            .get(names::RUSTKUBE_NETWORK_POLICY_SYNC_DURATION_SECONDS)
            .map(String::as_str),
        Some("histogram")
    );
    assert!(
        out.contains("\nrustkube_network_policy_degraded 1\n"),
        "{out}"
    );
    assert!(
        out.contains("rustkube_network_policy_sync_duration_seconds_bucket{le=\"0.004\"} 1"),
        "{out}"
    );
    assert!(
        out.contains("rustkube_network_policy_program_duration_seconds_bucket{le=\"0.016\"} 1"),
        "{out}"
    );
    reg.proxy().set_network_policy_degraded(false);
    let _ = enc.encode_to_string(&reg, &mut out);
    assert!(
        out.contains("\nrustkube_network_policy_degraded 0\n"),
        "{out}"
    );
}

#[test]
fn label_and_help_escaping_and_extreme_floats() {
    let extreme_cases: &[(&str, f64)] = &[
        ("e100", 1e100),
        ("e_neg100", 1e-100),
        ("max", f64::MAX),
        ("min", f64::MIN),
        ("min_pos", f64::MIN_POSITIVE),
        ("subnormal", f64::from_bits(1)),
        ("pi", 3.25),
    ];

    for format in [Format::PrometheusText004, Format::OpenMetrics100] {
        let mut enc = MetricsEncoder::new().with_format(format);
        let mut out = String::new();
        let _ = enc
            .encode_custom_to_fmt(&mut out, |w| {
                w.write_header(
                    "custom_escape_test",
                    "Help with \"quotes\", \\backslash and\nnewline",
                    MetricType::Gauge,
                )?;
                w.write_gauge_sample(
                    "custom_escape_test",
                    &[("path", "a\\b\"c\nd"), ("utf8", "k8s-λ-pod")],
                    i64::MIN,
                )?;
                w.write_header(
                    "custom_floats",
                    "Special & extreme floats",
                    MetricType::Gauge,
                )?;
                w.write_float_gauge_sample("custom_floats", &[("kind", "nan")], f64::NAN)?;
                w.write_float_gauge_sample("custom_floats", &[("kind", "pos_inf")], f64::INFINITY)?;
                w.write_float_gauge_sample(
                    "custom_floats",
                    &[("kind", "neg_inf")],
                    f64::NEG_INFINITY,
                )?;
                w.write_float_gauge_sample("custom_floats", &[("kind", "neg_zero")], -0.0)?;
                w.write_float_gauge_sample("custom_floats", &[("kind", "pos_zero")], 0.0)?;
                for &(kind, val) in extreme_cases {
                    w.write_float_gauge_sample("custom_floats", &[("kind", kind)], val)?;
                }
                // Counter without _total suffix in custom emit should also satisfy OpenMetrics.
                w.write_header(
                    "custom_events_total",
                    "Counter with _total",
                    MetricType::Counter,
                )?;
                w.write_counter_sample("custom_events_total", &[], 42)?;
                w.write_header(
                    "custom_bare_counter",
                    "Counter without _total",
                    MetricType::Counter,
                )?;
                w.write_counter_sample("custom_bare_counter", &[], 7)?;
                w.write_header("_total", "Bare _total family", MetricType::Counter)?;
                w.write_counter_sample("_total", &[], 3)?;
                Ok(())
            })
            .expect("custom encode");

        if format == Format::OpenMetrics100 {
            assert!(out.contains(
                "# HELP custom_escape_test Help with \\\"quotes\\\", \\\\backslash and\\nnewline\n"
            ));
            assert!(out.contains("# TYPE _total counter\n_total_total 3\n"));
        } else {
            assert!(out.contains(
                "# HELP custom_escape_test Help with \"quotes\", \\\\backslash and\\nnewline\n"
            ));
        }
        assert!(out.contains("path=\"a\\\\b\\\"c\\nd\""));
        assert!(out.contains(&format!(" {}", i64::MIN)));
        assert!(out.contains("custom_floats{kind=\"nan\"} NaN\n"));
        assert!(out.contains("custom_floats{kind=\"pos_inf\"} +Inf\n"));
        assert!(out.contains("custom_floats{kind=\"neg_inf\"} -Inf\n"));
        assert!(out.contains("custom_floats{kind=\"neg_zero\"} -0.0\n"));
        assert!(out.contains("custom_floats{kind=\"pos_zero\"} 0\n"));

        let doc = parse_exposition(&out, format);
        let escaped_sample = doc
            .samples
            .iter()
            .find(|s| s.name == "custom_escape_test")
            .expect("escaped sample");
        assert_eq!(
            escaped_sample.labels[0],
            ("path".into(), "a\\b\"c\nd".into())
        );
        assert_eq!(
            escaped_sample.labels[1],
            ("utf8".into(), "k8s-λ-pod".into())
        );

        // Every extreme finite float must round-trip accurately (never silently truncated!).
        for &(kind, expected) in extreme_cases {
            let sample = doc
                .samples
                .iter()
                .find(|s| {
                    s.name == "custom_floats"
                        && s.labels.iter().any(|(k, v)| k == "kind" && v == kind)
                })
                .unwrap_or_else(|| panic!("missing float sample {kind}"));
            let parsed: f64 = sample
                .value
                .parse()
                .unwrap_or_else(|e| panic!("failed to parse {kind} ({}): {e}", sample.value));
            assert_eq!(
                parsed.to_bits(),
                expected.to_bits(),
                "float {kind} did not round-trip accurately: formatted as {}",
                sample.value
            );
        }
    }
}

/// `etcd_request_duration_seconds` carries an exact `le="0.25"` bucket so the shadow-soak
/// "p95 commit <= 250 ms" gate counts commits instead of interpolating across `0.2..0.4`.
#[test]
fn etcd_commit_histogram_emits_exact_250ms_bucket() {
    const R: &str = "configmaps";
    assert_eq!(ETCD_COMMIT_SLO_BUCKET_NANOS, 250_000_000);
    assert!(ETCD_DURATION_BUCKETS.le_labels.contains(&"0.25"));
    let reg = MetricsRegistry::new();
    let etcd = reg.etcd();
    let ms = Duration::from_millis;
    for _ in 0..94 {
        etcd.observe_request(EtcdOp::Create, "", R, ms(100));
    }
    for _ in 0..6 {
        etcd.observe_request(EtcdOp::Create, "", R, ms(390));
    }
    // `le` is inclusive: exactly 250 ms lands in the 0.25 bucket, 250 ms + 1 ns does not.
    etcd.observe_request(EtcdOp::Update, "", R, ms(250));
    let just_over = Duration::from_nanos(250_000_001);
    etcd.observe_request(EtcdOp::Update, "", R, just_over);
    let mut enc = MetricsEncoder::new();
    let mut out = String::new();
    let _ = enc.encode_to_string(&reg, &mut out);
    let _doc = parse_exposition(&out, Format::PrometheusText004);
    let bucket = |op: &str, le: &str| -> Option<u64> {
        let prefix = format!(
            "etcd_request_duration_seconds_bucket{{operation=\"{op}\",group=\"\",resource=\"{R}\",le=\"{le}\"}} "
        );
        let line = out.lines().find(|l| l.starts_with(prefix.as_str()))?;
        line.get(prefix.len()..)?.trim().parse().ok()
    };
    // 94 of 100 creates are within 250 ms: the true p95 (390 ms) is visibly above 250 ms.
    assert_eq!(bucket("create", "0.2"), Some(94), "{out}");
    assert_eq!(bucket("create", "0.25"), Some(94), "{out}");
    assert_eq!(bucket("create", "0.4"), Some(100), "{out}");
    assert_eq!(bucket("update", "0.2"), Some(0), "{out}");
    assert_eq!(bucket("update", "0.25"), Some(1), "{out}");
    assert_eq!(bucket("update", "0.4"), Some(2), "{out}");
}

#[test]
fn histogram_bucket_boundaries_and_exact_nanosecond_sum() {
    const SPEC: BucketSpec<3> = BucketSpec::new_nanos(
        [1_000_000, 10_000_000, 100_000_000],
        ["0.001", "0.01", "0.1"],
    );
    let hist: Histogram<3> = Histogram::new();

    // Inclusive upper bound check: 1ms lands in le="0.001", 1ms+1ns lands in le="0.01".
    hist.observe_duration(&SPEC, Duration::from_nanos(1_000_000));
    hist.observe_duration(&SPEC, Duration::from_nanos(1_000_001));
    hist.observe_duration(&SPEC, Duration::from_millis(10));
    hist.observe_duration(&SPEC, Duration::from_millis(100));
    hist.observe_duration(&SPEC, Duration::from_millis(250));
    // NaN is ignored.
    hist.observe_secs(&SPEC, f64::NAN);

    let snap = hist.snapshot();
    assert_eq!(snap.cumulative_buckets, [1, 3, 4]);
    assert_eq!(snap.count, 5);
    // Sum = 1_000_000 + 1_000_001 + 10_000_000 + 100_000_000 + 250_000_000 = 362_000_001 ns
    assert_eq!(snap.sum_fixed, 362_000_001);

    let mut enc = MetricsEncoder::new();
    let mut out = String::new();
    let _ = enc
        .encode_custom_to_fmt(&mut out, |w| {
            w.write_header(
                "test_dur_seconds",
                "Exact duration test",
                MetricType::Histogram,
            )?;
            w.write_histogram_sample("test_dur_seconds", &[], &SPEC, &snap)
        })
        .expect("encode");

    assert!(out.contains("test_dur_seconds_bucket{le=\"0.001\"} 1\n"));
    assert!(out.contains("test_dur_seconds_bucket{le=\"0.01\"} 3\n"));
    assert!(out.contains("test_dur_seconds_bucket{le=\"0.1\"} 4\n"));
    assert!(out.contains("test_dur_seconds_bucket{le=\"+Inf\"} 5\n"));
    assert!(out.contains("test_dur_seconds_sum 0.362000001\n"));
    assert!(out.contains("test_dur_seconds_count 5\n"));

    let _doc = parse_exposition(&out, Format::PrometheusText004);
}

#[test]
fn labeled_table_cardinality_cap_and_name_validators() {
    let table: LabeledTable<rk_metrics::Counter, 1> = LabeledTable::new(["resource"], 3);
    let id0 = table
        .register_static(["pods"], rk_metrics::Counter::new)
        .expect("slot 0");
    let id0_dup = table
        .register(["pods"], rk_metrics::Counter::new)
        .expect("dedup slot 0");
    assert_eq!(id0, id0_dup);

    let _ = table
        .register(["services"], rk_metrics::Counter::new)
        .expect("slot 1");
    let _ = table
        .register(["nodes"], rk_metrics::Counter::new)
        .expect("slot 2");
    assert_eq!(table.len(), 3);
    assert_eq!(table.dropped_count(), 0);

    // 4th distinct label exceeds capacity and is cleanly dropped on a single lock-free scan.
    assert!(
        table
            .register(["secrets"], rk_metrics::Counter::new)
            .is_none()
    );
    assert!(
        table
            .get_or_register(["events"], rk_metrics::Counter::new)
            .is_none()
    );
    assert_eq!(table.len(), 3);
    assert_eq!(table.dropped_count(), 2);

    // Validators.
    assert!(is_valid_metric_name(
        names::APISERVER_REQUEST_DURATION_SECONDS
    ));
    assert!(is_valid_metric_name("job:http_requests:rate5m"));
    assert!(!is_valid_metric_name(""));
    assert!(!is_valid_metric_name("1invalid"));
    assert!(!is_valid_metric_name("bad-dash"));

    assert!(is_valid_label_name("verb"));
    assert!(is_valid_label_name("request_kind"));
    assert!(!is_valid_label_name(""));
    assert!(!is_valid_label_name("__name__"));
    assert!(!is_valid_label_name("1label"));

    // Verify upstream 23-bucket API server spec length.
    assert_eq!(APISERVER_DURATION_BUCKETS.bounds.len(), 23);
}

/// FNV-1a 64-bit digest of rendered exposition bytes.
fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

/// `0, 1, 9, 10, 11, 99, 100, 101`, `10^k - 1, 10^k, 10^k + 1` for `k = 1..=19`, then
/// `2^32`, `2^53 + 1`, `u64::MAX - 1` and `u64::MAX`.
fn golden_counter_values() -> Vec<u64> {
    let mut values = vec![0u64, 1, 9, 10, 11, 99, 100, 101];
    for k in 1..=19u32 {
        let p = 10u64.pow(k);
        values.extend([p - 1, p, p + 1]);
    }
    values.extend([1u64 << 32, (1u64 << 53) + 1, u64::MAX - 1, u64::MAX]);
    values
}

/// Label escaping cases: none, backslash, quote, newline, empty, unicode, and a
/// caller-supplied `le` label (histograms then also append their own `le`).
const GOLDEN_LABEL_SETS: [&[(&str, &str)]; 7] = [
    &[],
    &[("path", "C:\\dir\\file\\")],
    &[("quote", "say \"hi\"")],
    &[("newline", "line1\nline2\n")],
    &[("empty", "")],
    &[("unicode", "k8s-λ-Ünïcødé-日本-🚀")],
    &[("le", "0.5"), ("mixed", "a\\\"b\n\"")],
];

/// Renders every golden input through the public custom-emit API in `format`.
fn render_golden(
    enc: &mut MetricsEncoder,
    format: Format,
    table: &LabeledTable<rk_metrics::Counter, 2>,
) -> String {
    const UNITS: BucketSpec<3> = BucketSpec::new_units([1, 10, 100], ["1", "10", "100"]);
    const NANOS: BucketSpec<3> = BucketSpec::new_nanos(
        [1_000_000, 250_000_000, 1_000_000_000],
        ["0.001", "0.25", "1"],
    );
    let counters = golden_counter_values();
    let nanos_sums = [0u64, 1, 999_999_999, 1_000_000_000, 1_000_000_001, u64::MAX];
    let mut out = String::new();
    enc.set_format(format);
    let _bytes = enc
        .encode_custom_to_fmt(&mut out, |w| {
            w.write_header(
                "golden_events_total",
                "Help with \\backslash, \"quote\" and\nnewline",
                MetricType::Counter,
            )?;
            for &value in &counters {
                w.write_counter_sample("golden_events_total", &[], value)?;
            }
            for labels in GOLDEN_LABEL_SETS {
                w.write_counter_sample("golden_events_total", labels, 42)?;
            }
            w.write_header("golden_bare", "Counter without suffix", MetricType::Counter)?;
            w.write_counter_sample("golden_bare", &[("unit", "x")], 7)?;

            w.write_header("golden_level", "Signed gauge", MetricType::Gauge)?;
            for value in [i64::MIN, -100, -10, -1, 0, i64::MAX] {
                w.write_gauge_sample("golden_level", &[("sign", "s")], value)?;
            }

            w.write_header("golden_bytes", "Units histogram", MetricType::Histogram)?;
            let units_snap = HistogramSnapshot {
                cumulative_buckets: [1, 2, 3],
                count: 4,
                sum_fixed: u64::MAX,
            };
            for labels in GOLDEN_LABEL_SETS {
                w.write_histogram_sample("golden_bytes", labels, &UNITS, &units_snap)?;
            }

            w.write_header(
                "golden_duration_seconds",
                "Nanosecond histogram",
                MetricType::Histogram,
            )?;
            for (case, sum) in (0u64..).zip(nanos_sums) {
                let snap = HistogramSnapshot {
                    cumulative_buckets: [case, case * 2, case * 3],
                    count: case * 4 + 1,
                    sum_fixed: sum,
                };
                let case_label = case.to_string();
                w.write_histogram_sample(
                    "golden_duration_seconds",
                    &[("case", case_label.as_str())],
                    &NANOS,
                    &snap,
                )?;
            }
            for labels in GOLDEN_LABEL_SETS {
                let snap = HistogramSnapshot {
                    cumulative_buckets: [0, 0, 0],
                    count: 0,
                    sum_fixed: 0,
                };
                w.write_histogram_sample("golden_duration_seconds", labels, &NANOS, &snap)?;
            }

            w.write_header(
                "golden_table_total",
                "LabeledTable series",
                MetricType::Counter,
            )?;
            for (values, counter) in table.iter() {
                w.write_counter_sample(
                    "golden_table_total",
                    &[("resource", &*values[0]), ("verb", &*values[1])],
                    counter.get(),
                )?;
            }
            Ok(())
        })
        .expect("String sink is infallible");
    out
}

/// Byte-exact exposition golden for both formats, pinned from the pre-batching encoder at
/// 58aa88ae. Uses only API that exists there, so it runs unchanged against old and new src.
#[test]
#[ignore = "golden pending pin"]
fn exposition_golden_digest_matches_pre_batching_encoder() {
    let table: LabeledTable<rk_metrics::Counter, 2> = LabeledTable::new(["resource", "verb"], 128);
    let verbs = [
        "get", "list", "watch", "create", "update", "patch", "delete",
    ];
    for i in 0..70u64 {
        let resource = format!("resource-{i}");
        let verb = verbs[(i % 7) as usize];
        if i % 2 == 0 {
            let _id = table
                .register([resource.as_str(), verb], rk_metrics::Counter::new)
                .expect("table capacity 128");
        }
        table
            .get_or_register([resource.as_str(), verb], rk_metrics::Counter::new)
            .expect("table capacity 128")
            .inc_by(i * 1_000_003 + 17);
    }
    assert_eq!(table.len(), 70);

    let mut enc = MetricsEncoder::new();
    let mut small = MetricsEncoder::with_capacity(64);
    let mut text = String::new();
    for format in [Format::PrometheusText004, Format::OpenMetrics100] {
        let rendered = render_golden(&mut enc, format, &table);
        // Flushing through a 64-byte scratch buffer must not change a single byte.
        assert_eq!(render_golden(&mut small, format, &table), rendered);
        text.push_str(&rendered);
    }
    let digest = fnv1a64(text.as_bytes());
    const GOLDEN: u64 = 0; // owner pins from 58aa88ae
    assert_eq!(
        digest,
        GOLDEN,
        "exposition golden digest {digest:#018x} over {} bytes",
        text.len()
    );
}

/// Exact decimal seconds for integer nanoseconds, trailing fractional zeros trimmed.
fn nanos_as_secs_reference(nanos: u64) -> String {
    let (secs, frac) = (nanos / 1_000_000_000, nanos % 1_000_000_000);
    if frac == 0 {
        secs.to_string()
    } else {
        format!("{secs}.{frac:09}").trim_end_matches('0').to_owned()
    }
}

/// Fixture-free: integer and nanosecond sample values render exactly like `std` formatting.
#[test]
fn integer_and_nanosecond_rendering_matches_std_formatting() {
    use std::fmt::Write as _;

    let mut unsigned: Vec<u64> = (0..=100_000).collect();
    for k in 1..=19u32 {
        let p = 10u64.pow(k);
        unsigned.extend([p - 1, p, p + 1]);
    }
    unsigned.push(u64::MAX);
    let signed: Vec<i64> = (-100_000..=100_000)
        .chain([i64::MIN, i64::MIN + 1, i64::MAX])
        .collect();
    let mut nanos: Vec<u64> = (0..=2_000).collect();
    for k in 1..=19u32 {
        let p = 10u64.pow(k);
        nanos.extend([p - 1, p, p + 1, p / 2 * 3]);
    }
    nanos.push(u64::MAX);

    const ONE: BucketSpec<1> = BucketSpec::new_nanos([1_000_000_000], ["1"]);
    for format in [Format::PrometheusText004, Format::OpenMetrics100] {
        let mut enc = MetricsEncoder::new().with_format(format);
        let mut out = String::new();
        let _bytes = enc
            .encode_custom_to_fmt(&mut out, |w| {
                for &v in &unsigned {
                    w.write_counter_sample("u_total", &[], v)?;
                }
                for &v in &signed {
                    w.write_gauge_sample("i", &[], v)?;
                }
                for &sum in &nanos {
                    let snap = HistogramSnapshot {
                        cumulative_buckets: [0],
                        count: 0,
                        sum_fixed: sum,
                    };
                    w.write_histogram_sample("s", &[], &ONE, &snap)?;
                }
                Ok(())
            })
            .expect("String sink is infallible");

        let mut expected = String::with_capacity(out.len());
        for &v in &unsigned {
            writeln!(expected, "u_total {v}").expect("String write");
        }
        for &v in &signed {
            writeln!(expected, "i {v}").expect("String write");
        }
        for &sum in &nanos {
            writeln!(expected, "s_bucket{{le=\"1\"}} 0").expect("String write");
            writeln!(expected, "s_bucket{{le=\"+Inf\"}} 0").expect("String write");
            writeln!(expected, "s_sum {}", nanos_as_secs_reference(sum)).expect("String write");
            writeln!(expected, "s_count 0").expect("String write");
        }
        if format == Format::OpenMetrics100 {
            expected.push_str("# EOF\n");
        }
        assert!(
            out == expected,
            "integer/nanosecond rendering diverged from std ({format:?})"
        );
    }
}

/// Pre-hybrid `BucketSpec::bucket_index`, kept as the reference: a linear count of the
/// bounds strictly below `value`.
fn bucket_index_linear_reference(bounds: &[u64], value: u64) -> usize {
    bounds
        .iter()
        .fold(0usize, |idx, &bound| idx + usize::from(value > bound))
}

/// Asserts `spec.bucket_index` equals the linear reference on, just below, just above
/// and between every bound, at both `u64` extremes, and on 8192 xorshift values.
fn assert_bucket_index_matches_linear<const N: usize>(spec: &BucketSpec<N>) {
    let mut probes = vec![0u64, 1, 2, u64::MAX - 1, u64::MAX];
    let mut prev = 0u64;
    for &bound in &spec.bounds {
        probes.extend([
            bound.wrapping_sub(1),
            bound,
            bound.wrapping_add(1),
            prev + (bound - prev) / 2,
        ]);
        prev = bound;
    }
    let span = spec.bounds.last().copied().unwrap_or(0).saturating_add(2);
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..4096 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        probes.extend([x, x % span]);
    }
    for value in probes {
        assert_eq!(
            spec.bucket_index(value),
            bucket_index_linear_reference(&spec.bounds, value),
            "N={N} value={value}"
        );
    }
}

/// Dense from 0, sparse, and packed against `u64::MAX` ascending ladders of `N` bounds.
fn assert_synthetic_ladders_match_linear<const N: usize>() {
    let spec = |bounds: [u64; N]| BucketSpec {
        bounds,
        le_labels: [""; N],
        scale: FixedScale::Units,
    };
    let dense: [u64; N] = std::array::from_fn(|i| i as u64);
    let sparse: [u64; N] = std::array::from_fn(|i| (i as u64 + 1) * 1_000);
    let top: [u64; N] = std::array::from_fn(|i| u64::MAX - N.saturating_sub(i + 1) as u64);
    for bounds in [dense, sparse, top] {
        assert_bucket_index_matches_linear(&spec(bounds));
    }
}

/// Bucket that `observe_secs` records into (`None` when the observation is ignored).
fn observed_secs_bucket<const N: usize>(spec: &BucketSpec<N>, secs: f64) -> Option<usize> {
    let hist: Histogram64<N> = Histogram64::new();
    hist.observe_secs(spec, secs);
    let snap = hist.snapshot();
    if snap.count == 0 {
        return None;
    }
    Some(
        snap.cumulative_buckets
            .iter()
            .position(|&c| c > 0)
            .unwrap_or(N),
    )
}

/// The `observe_secs` f64 -> bucket mapping over the linear reference.
fn reference_secs_bucket<const N: usize>(spec: &BucketSpec<N>, secs: f64) -> Option<usize> {
    const MAX_OBSERVABLE_SECS: f64 = (u64::MAX as f64) / 1_000_000_000.0;
    if secs.is_nan() {
        return None;
    }
    if secs <= 0.0 {
        return Some(bucket_index_linear_reference(&spec.bounds, 0));
    }
    if !secs.is_finite() || secs >= MAX_OBSERVABLE_SECS {
        return Some(N);
    }
    let ns = (secs * 1_000_000_000.0).round();
    if ns >= u64::MAX as f64 {
        return Some(N);
    }
    #[allow(clippy::cast_sign_loss, reason = "secs > 0.0 and finite checked above")]
    Some(bucket_index_linear_reference(&spec.bounds, ns as u64))
}

/// NaN, +-inf, signed zero, sub-nanosecond, on-bound, +-1 ns and huge f64 observations.
fn assert_observe_secs_matches_linear<const N: usize>(spec: &BucketSpec<N>) {
    let mut inputs = vec![
        f64::NAN,
        -f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        -0.0,
        0.0,
        -1.0,
        f64::MIN_POSITIVE,
        4e-10,
        5e-10,
        6e-10,
        1e9,
        1.8e10,
        1.9e10,
        f64::MAX,
    ];
    for &bound in &spec.bounds {
        for ns in [bound.saturating_sub(1), bound, bound.saturating_add(1)] {
            inputs.push(ns as f64 / 1e9);
        }
    }
    for secs in inputs {
        assert_eq!(
            observed_secs_bucket(spec, secs),
            reference_secs_bucket(spec, secs),
            "N={N} secs={secs:e}"
        );
    }
}

/// The hybrid linear/binary-search `bucket_index` is identical to the pre-hybrid linear
/// scan for every probed `u64` and `f64` input, on both sides of the strategy cutover.
#[test]
fn bucket_index_matches_linear_reference_for_every_input() {
    assert_synthetic_ladders_match_linear::<0>();
    assert_synthetic_ladders_match_linear::<1>();
    assert_synthetic_ladders_match_linear::<2>();
    assert_synthetic_ladders_match_linear::<3>();
    assert_synthetic_ladders_match_linear::<5>();
    assert_synthetic_ladders_match_linear::<13>();
    assert_synthetic_ladders_match_linear::<14>();
    assert_synthetic_ladders_match_linear::<15>();
    assert_synthetic_ladders_match_linear::<16>();
    assert_synthetic_ladders_match_linear::<17>();
    assert_synthetic_ladders_match_linear::<23>();
    assert_synthetic_ladders_match_linear::<30>();
    assert_synthetic_ladders_match_linear::<31>();
    assert_synthetic_ladders_match_linear::<32>();
    assert_synthetic_ladders_match_linear::<33>();
    assert_synthetic_ladders_match_linear::<60>();
    assert_synthetic_ladders_match_linear::<64>();

    assert_bucket_index_matches_linear(&PROMETHEUS_DEF_BUCKETS);
    assert_bucket_index_matches_linear(&KUBELET_PLEG_RELIST_BUCKETS);
    assert_bucket_index_matches_linear(&SCHEDULER_DURATION_BUCKETS);
    assert_bucket_index_matches_linear(&PROXY_DURATION_BUCKETS);
    assert_bucket_index_matches_linear(&WORKQUEUE_DURATION_BUCKETS);
    assert_bucket_index_matches_linear(&APISERVER_DURATION_BUCKETS);
    assert_bucket_index_matches_linear(&ETCD_DURATION_BUCKETS);
    assert_bucket_index_matches_linear(&KUBELET_POD_START_BUCKETS);

    assert_observe_secs_matches_linear(&PROMETHEUS_DEF_BUCKETS);
    assert_observe_secs_matches_linear(&SCHEDULER_DURATION_BUCKETS);
    assert_observe_secs_matches_linear(&APISERVER_DURATION_BUCKETS);
    assert_observe_secs_matches_linear(&KUBELET_POD_START_BUCKETS);
}
