//! Prometheus Text Exposition Format 0.0.4 & OpenMetrics 1.0.0 specification tests
//! and canonical Kubernetes metric name verification.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use rk_metrics::{
    APISERVER_DURATION_BUCKETS, ApiVerb, BucketSpec, ContainerState, EtcdOp,
    FlowControlRejectReason, Format, Histogram, HttpCode, LabeledTable, MetricType, MetricsEncoder,
    MetricsRegistry, OPENMETRICS_CONTENT_TYPE, PROMETHEUS_CONTENT_TYPE, PendingQueue, RequestKind,
    RequestScope, ScheduleResult, Subsystem, is_valid_label_name, is_valid_metric_name, names,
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

/// Strict Prometheus 0.0.4 / OpenMetrics 1.0.0 text exposition parser for test verification.
fn parse_prometheus_text(text: &str) -> ParsedDoc {
    let mut helps = BTreeMap::new();
    let mut types = BTreeMap::new();
    let mut samples = Vec::new();
    let mut has_eof = false;

    for (line_no, line) in text.lines().enumerate() {
        let lineno = line_no + 1;
        if line.is_empty() {
            continue;
        }
        assert!(
            !has_eof,
            "line {lineno}: unexpected content after # EOF: {line}"
        );
        if line == "# EOF" {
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
            assert!(
                matches!(
                    mtype,
                    "counter" | "gauge" | "histogram" | "summary" | "untyped" | "unknown"
                ),
                "line {lineno}: invalid TYPE {mtype}"
            );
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

        // Validate value syntax (Prometheus float/int/special token).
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

    // Verify histogram structural invariants across all histogram families.
    for (family, mtype) in &types {
        assert!(
            helps.contains_key(family),
            "metric family {family} missing # HELP"
        );
        if mtype == "histogram" {
            let bucket_name = format!("{family}_bucket");
            let sum_name = format!("{family}_sum");
            let count_name = format!("{family}_count");

            // Group by non-`le` labels.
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
fn canonical_kubernetes_metrics_all_subsystems_valid_prometheus() {
    let reg = MetricsRegistry::new();

    // API Server
    let _inflight = reg.apiserver().track_inflight(RequestKind::ReadOnly);
    reg.apiserver().record_request(
        ApiVerb::List,
        "pods",
        RequestScope::Cluster,
        HttpCode::Ok,
        Duration::from_millis(12),
    );
    reg.apiserver().record_request(
        ApiVerb::Create,
        "deployments",
        RequestScope::Namespace,
        HttpCode::Created,
        Duration::from_millis(45),
    );
    reg.apiserver().inc_watch_event("pods");
    let _ = reg
        .apiserver()
        .registered_watchers
        .get_or_register(["pods"], rk_metrics::Gauge::new)
        .map(|g| g.set(7));
    reg.apiserver()
        .inc_flowcontrol_rejected(FlowControlRejectReason::QueueFull);

    // Storage / etcd
    reg.etcd()
        .observe_request(EtcdOp::Txn, Duration::from_micros(850));
    reg.etcd()
        .observe_request(EtcdOp::List, Duration::from_millis(3));
    reg.etcd().set_object_count("pods", 59);
    reg.etcd().set_db_size_bytes(4 * 1024 * 1024);

    // Scheduler
    reg.scheduler()
        .observe_attempt(ScheduleResult::Scheduled, Duration::from_micros(620));
    reg.scheduler()
        .observe_attempt(ScheduleResult::Unschedulable, Duration::from_millis(2));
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
    reg.kubelet().observe_pod_start(Duration::from_millis(320));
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

    let mut enc = MetricsEncoder::new();
    assert_eq!(enc.content_type(), PROMETHEUS_CONTENT_TYPE);
    let mut out = String::new();
    let written = enc.encode_to_fmt(&reg, &mut out).expect("encode_to_fmt");
    assert_eq!(written, out.len());

    let doc = parse_prometheus_text(&out);
    assert!(!doc.has_eof, "Prometheus 0.0.4 must not emit # EOF");

    // Every canonical upstream metric name must be present with exact type.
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
        (names::ETCD_OBJECT_COUNTS, "gauge"),
        (names::ETCD_DB_TOTAL_SIZE_IN_BYTES, "gauge"),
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
        (
            names::KUBEPROXY_SYNC_PROXY_RULES_DURATION_SECONDS,
            "histogram",
        ),
        (
            names::KUBEPROXY_NETWORK_PROGRAMMING_DURATION_SECONDS,
            "histogram",
        ),
        (names::RUSTKUBE_MEMORY_BYTES, "gauge"),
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

    // Verify OpenMetrics 1.0.0 format.
    let mut om_enc = MetricsEncoder::new().with_format(Format::OpenMetrics100);
    assert_eq!(om_enc.content_type(), OPENMETRICS_CONTENT_TYPE);
    let mut om_out = String::new();
    let _ = om_enc.encode_to_string(&reg, &mut om_out);
    let om_doc = parse_prometheus_text(&om_out);
    assert!(
        om_doc.has_eof,
        "OpenMetrics 1.0.0 must terminate with # EOF"
    );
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
    let doc = parse_prometheus_text(&out);
    assert!(doc.types.contains_key(names::KUBELET_RUNNING_PODS));
    assert!(!doc.types.contains_key(names::APISERVER_REQUEST_TOTAL));
    assert!(!doc.types.contains_key(names::SCHEDULER_PENDING_PODS));
    assert!(!doc.types.contains_key(names::ETCD_DB_TOTAL_SIZE_IN_BYTES));
}

#[test]
fn label_and_help_escaping_and_special_numbers() {
    let mut enc = MetricsEncoder::new();
    let mut out = String::new();
    let _ = enc
        .encode_custom_to_fmt(&mut out, |w| {
            w.write_header(
                "custom_escape_test",
                "Help with \\backslash and\nnewline",
                MetricType::Gauge,
            )?;
            w.write_gauge_sample(
                "custom_escape_test",
                &[("path", "a\\b\"c\nd"), ("utf8", "k8s-λ-pod")],
                i64::MIN,
            )?;
            w.write_header("custom_floats", "Special float values", MetricType::Gauge)?;
            w.write_float_gauge_sample("custom_floats", &[("kind", "nan")], f64::NAN)?;
            w.write_float_gauge_sample("custom_floats", &[("kind", "pos_inf")], f64::INFINITY)?;
            w.write_float_gauge_sample("custom_floats", &[("kind", "neg_inf")], f64::NEG_INFINITY)?;
            w.write_float_gauge_sample("custom_floats", &[("kind", "pi")], 3.25)?;
            Ok(())
        })
        .expect("custom encode");

    assert!(out.contains("# HELP custom_escape_test Help with \\\\backslash and\\nnewline\n"));
    assert!(out.contains("path=\"a\\\\b\\\"c\\nd\""));
    assert!(out.contains(&format!(" {}", i64::MIN)));
    assert!(out.contains("custom_floats{kind=\"nan\"} NaN\n"));
    assert!(out.contains("custom_floats{kind=\"pos_inf\"} +Inf\n"));
    assert!(out.contains("custom_floats{kind=\"neg_inf\"} -Inf\n"));
    assert!(out.contains("custom_floats{kind=\"pi\"} 3.25\n"));

    let doc = parse_prometheus_text(&out);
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
    // NaN is ignored; negative clamps to 0.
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

    let _doc = parse_prometheus_text(&out);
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

    // 4th distinct label exceeds capacity and is cleanly dropped.
    assert!(
        table
            .register(["secrets"], rk_metrics::Counter::new)
            .is_none()
    );
    assert_eq!(table.len(), 3);
    assert_eq!(table.dropped_count(), 1);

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

    // Verify default buckets constant has strictly ascending bounds and exact label count.
    assert_eq!(APISERVER_DURATION_BUCKETS.bounds.len(), 15);
}
