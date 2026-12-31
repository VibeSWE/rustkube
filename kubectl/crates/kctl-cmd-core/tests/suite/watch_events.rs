//! Watch event envelopes and negotiated table responses.

use super::*;

#[tokio::test]
async fn get_output_watch_events_validation_without_watch() {
    let ctx = CommandContext::offline("default");
    for bad in [
        GetArgs {
            resources: vec!["pods".to_owned()],
            output_watch_events: true,
            ..GetArgs::default()
        },
        GetArgs {
            raw: Some("/api/v1".to_owned()),
            output_watch_events: true,
            ..GetArgs::default()
        },
    ] {
        let err = run_get(&ctx, &bad, &mut Vec::new())
            .await
            .expect_err("--output-watch-events without watch must fail");
        assert_eq!(err.kind(), CmdErrorKind::Usage);
        assert!(
            err.to_string().contains(
                "--output-watch-events option can only be used with --watch or --watch-only"
            ),
            "{err}"
        );
    }

    // --raw with --watch and --output-watch-events still reports the --raw exclusivity error.
    let err = run_get(
        &ctx,
        &GetArgs {
            raw: Some("/api/v1".to_owned()),
            watch: true,
            output_watch_events: true,
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--raw with --watch --output-watch-events must fail");
    assert!(
        err.to_string()
            .contains("--raw may not be specified with other flags"),
        "{err}"
    );
}

#[tokio::test]
async fn get_output_watch_events_list_and_named_formats() {
    let parse_ev = |line: &str| {
        parse_json(line.as_bytes(), ParseLimits::default()).expect("valid compact json line")
    };
    let str_at = |doc: &DynDoc, path: &[&str]| -> Option<String> {
        let mut node = doc.root();
        for key in path {
            node = doc.get_field(node, key)?;
        }
        doc.as_str(node).map(str::to_owned)
    };

    let pod_a_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"u1","managedFields":[{"manager":"initial"}],"resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_a_10_no_gvk = r#"{"metadata":{"name":"pod-a","namespace":"default","uid":"u1","managedFields":[{"manager":"initial"}],"resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_b_10_no_gvk = r#"{"metadata":{"name":"pod-b","namespace":"other","uid":"u2","resourceVersion":"10"},"status":{"phase":"Running"}}"#;
    let pod_a_11 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"u1","managedFields":[{"manager":"stream"}],"resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_c_12 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-c","namespace":"default","uid":"u3","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;

    let table_list = format!(
        r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{{"resourceVersion":"10"}},"columnDefinitions":[{{"name":"Name","type":"string","format":"name","description":"","priority":0}},{{"name":"Status","type":"string","format":"","description":"","priority":0}}],"rows":[{{"cells":["pod-a","Pending"],"object":{pod_a_10}}}]}}"#
    );
    let table_empty = r#"{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{"resourceVersion":"10"},"columnDefinitions":[{"name":"Name","type":"string","format":"name","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}],"rows":[]}"#;

    let watch_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let watch_body_srv = Arc::clone(&watch_body);
    let (ctx, requests, handle) = start_watch_status_mock(move |target, accept| {
        if target_has_query_param(target, "watch=true") {
            return (200, watch_body_srv.lock().unwrap().clone());
        }
        let is_table = accept.contains("as=Table");
        if target.starts_with("/api/v1/namespaces/empty/pods") {
            if is_table {
                return (200, table_empty.to_owned());
            }
            return (
                200,
                r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"10"},"items":[]}"#
                    .to_owned(),
            );
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            if is_table {
                return (200, table_list.clone());
            }
            return (200, pod_a_10.to_owned());
        }
        if target.starts_with("/api/v1/pods") || target.starts_with("/api/v1/namespaces/default/pods") {
            if is_table {
                return (200, table_list.clone());
            }
            return (
                200,
                format!(
                    r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"10"}},"items":[{pod_a_10_no_gvk},{pod_b_10_no_gvk}]}}"#
                ),
            );
        }
        (404, r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_owned())
    })
    .await;

    // 1. Collection list --watch --output-watch-events -o json emits compact WatchEvent lines,
    // injects apiVersion/kind on initial list items, hands off RV=10, and streams subsequent events.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n{{\"type\":\"DELETED\",\"object\":{pod_c_12}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("list --watch --output-watch-events -o json");
    let json_text = text_of(&out);
    let lines: Vec<&str> = json_text.lines().collect();
    assert_eq!(
        lines.len(),
        4,
        "expected 4 compact watch event lines: {lines:?}"
    );
    assert!(
        lines[0].contains(r#""managedFields":[{"manager":"initial"}]"#),
        "{lines:?}"
    );
    assert!(
        lines[2].contains(r#""managedFields":[{"manager":"stream"}]"#),
        "{lines:?}"
    );
    let events: Vec<DynDoc> = lines.iter().map(|line| parse_ev(line)).collect();
    assert_eq!(str_at(&events[0], &["type"]).as_deref(), Some("ADDED"));
    assert_eq!(
        str_at(&events[0], &["object", "apiVersion"]).as_deref(),
        Some("v1")
    );
    assert_eq!(
        str_at(&events[0], &["object", "kind"]).as_deref(),
        Some("Pod")
    );
    assert_eq!(
        str_at(&events[0], &["object", "metadata", "name"]).as_deref(),
        Some("pod-a")
    );
    assert_eq!(str_at(&events[1], &["type"]).as_deref(), Some("ADDED"));
    assert_eq!(
        str_at(&events[1], &["object", "metadata", "name"]).as_deref(),
        Some("pod-b")
    );
    assert_eq!(str_at(&events[2], &["type"]).as_deref(), Some("MODIFIED"));
    assert_eq!(
        str_at(&events[2], &["object", "metadata", "resourceVersion"]).as_deref(),
        Some("11")
    );
    assert_eq!(str_at(&events[3], &["type"]).as_deref(), Some("DELETED"));
    assert_eq!(
        str_at(&events[3], &["object", "metadata", "name"]).as_deref(),
        Some("pod-c")
    );
    assert!(
        lines[0].starts_with(r#"{"type":"ADDED","object":{"#),
        "{}",
        lines[0]
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=10")
        }),
        "expected RV=10 handoff: {log:?}"
    );

    // 2. Empty initial list with --watch --output-watch-events -o json emits no List envelope.
    *watch_body.lock().unwrap() = format!("{{\"type\":\"ADDED\",\"object\":{pod_c_12}}}\n");
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty".to_owned()),
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("empty list --watch --output-watch-events -o json");
    let json_text = text_of(&out);
    let lines: Vec<&str> = json_text.lines().collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let ev = parse_ev(lines[0]);
    assert_eq!(str_at(&ev, &["type"]).as_deref(), Some("ADDED"));
    assert_eq!(
        str_at(&ev, &["object", "metadata", "name"]).as_deref(),
        Some("pod-c")
    );

    // 3. Collection list --watch --output-watch-events -o jsonpath evaluates per WatchEvent.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n{{\"type\":\"DELETED\",\"object\":{pod_c_12}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::JsonPath(
                    "{.type}:{.object.kind}:{.object.metadata.name}\n".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("list --watch --output-watch-events -o jsonpath");
    assert_eq!(
        text_of(&out),
        "ADDED:Pod:pod-a\nADDED:Pod:pod-b\nMODIFIED:Pod:pod-a\nDELETED:Pod:pod-c\n"
    );

    // 4. Collection list --watch --output-watch-events -o jsonpath-as-json emits per-event arrays.
    *watch_body.lock().unwrap() = format!("{{\"type\":\"DELETED\",\"object\":{pod_c_12}}}\n");
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty".to_owned()),
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::JsonPathAsJson("{.type}".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("list --watch --output-watch-events -o jsonpath-as-json");
    let arr_doc = parse_ev(text_of(&out).trim());
    let arr = arr_doc.array(arr_doc.root()).expect("json array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr_doc.as_str(arr[0]), Some("DELETED"));

    // 5. YAML separates watch event documents with `---`, custom-columns prints headers once,
    // go-template reads `.type`/`.object`, and `-o name` unwraps watch events.
    *watch_body.lock().unwrap() = format!("{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n");
    let mut yaml_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::Yaml,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut yaml_out,
    )
    .await
    .expect("named --watch --output-watch-events -o yaml");
    let yaml_text = text_of(&yaml_out);
    assert!(yaml_text.contains("type: ADDED"), "{yaml_text}");
    assert!(yaml_text.contains("\n---\n"), "{yaml_text}");
    assert!(yaml_text.contains("type: MODIFIED"), "{yaml_text}");

    let mut cc_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::CustomColumns(
                    "TYPE:.type,NAME:.object.metadata.name".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut cc_out,
    )
    .await
    .expect("named --watch --output-watch-events -o custom-columns");
    let cc_text = text_of(&cc_out);
    let cc_lines: Vec<&str> = cc_text.lines().collect();
    assert_eq!(cc_lines.len(), 3, "header once + 2 events: {cc_lines:?}");
    assert!(
        cc_lines[0].contains("TYPE") && cc_lines[0].contains("NAME"),
        "{cc_lines:?}"
    );
    assert!(
        cc_lines[1].contains("ADDED") && cc_lines[1].contains("pod-a"),
        "{cc_lines:?}"
    );
    assert!(
        cc_lines[2].contains("MODIFIED") && cc_lines[2].contains("pod-a"),
        "{cc_lines:?}"
    );

    let mut gt_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::GoTemplate(
                    "{{.type}} {{.object.metadata.name}}\n".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut gt_out,
    )
    .await
    .expect("named --watch --output-watch-events -o go-template");
    assert_eq!(text_of(&gt_out), "ADDED pod-a\nMODIFIED pod-a\n");

    let mut name_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut name_out,
    )
    .await
    .expect("named --watch --output-watch-events -o name");
    assert_eq!(text_of(&name_out), "pod/pod-a\npod/pod-a\n");

    // 6. Named --watch --output-watch-events deduplicates the synthetic initial ADDED (same RV/UID)
    // while keeping the initial ADDED and emitting subsequent MODIFIED/DELETED.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_a_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n{{\"type\":\"DELETED\",\"object\":{pod_a_11}}}\n"
    );
    let mut named_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::JsonPath(
                    "{.type}:{.object.metadata.resourceVersion}:{.object.status.phase}\n"
                        .to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut named_out,
    )
    .await
    .expect("named --watch --output-watch-events dedup");
    assert_eq!(
        text_of(&named_out),
        "ADDED:10:Pending\nMODIFIED:11:Running\nDELETED:11:Running\n"
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "fieldSelector=metadata.name%3Dpod-a")
                && target_has_query_param(url, "resourceVersion=0")
        }),
        "named watch must preserve resourceVersion=0 startup: {log:?}"
    );

    // 7. Named --watch-only --output-watch-events performs initial GET with suppressed output,
    // starts watch at RV=0, deduplicates synthetic ADDED, and emits MODIFIED + DELETED.
    let mut wo_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch_only: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut wo_out,
    )
    .await
    .expect("named --watch-only --output-watch-events -o json");
    let wo_text = text_of(&wo_out);
    let wo_lines: Vec<&str> = wo_text.lines().collect();
    assert_eq!(wo_lines.len(), 2, "{wo_lines:?}");
    let wo_types: Vec<String> = wo_lines
        .iter()
        .map(|line| {
            let doc = parse_ev(line);
            str_at(&doc, &["type"]).expect("type string")
        })
        .collect();
    assert_eq!(wo_types, vec!["MODIFIED", "DELETED"]);
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(
        log.len(),
        2,
        "named --watch-only must perform initial GET then watch: {log:?}"
    );
    assert_eq!(
        log[0], "/api/v1/namespaces/default/pods/pod-a",
        "expected initial named GET: {log:?}"
    );
    assert!(
        target_has_query_param(&log[1], "watch=true")
            && target_has_query_param(&log[1], "fieldSelector=metadata.name%3Dpod-a")
            && target_has_query_param(&log[1], "resourceVersion=0"),
        "unexpected named --watch-only URL: {log:?}"
    );

    // 8. Table output with -A --watch --output-watch-events puts EVENT before NAMESPACE,
    // prints headers once, and formats DELETED as a table row rather than `pod/x deleted`.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n{{\"type\":\"DELETED\",\"object\":{pod_c_12}}}\n"
    );
    let mut tbl_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            all_namespaces: true,
            watch: true,
            output_watch_events: true,
            ..GetArgs::default()
        },
        &mut tbl_out,
    )
    .await
    .expect("table -A --watch --output-watch-events");
    let tbl_text = text_of(&tbl_out);
    let tbl_lines: Vec<&str> = tbl_text.lines().collect();
    assert_eq!(
        tbl_lines.len(),
        4,
        "header + 1 initial + 2 watch rows: {tbl_lines:?}"
    );
    let hdr_cols: Vec<&str> = tbl_lines[0].split_whitespace().collect();
    assert_eq!(
        &hdr_cols[..3],
        &["EVENT", "NAMESPACE", "NAME"],
        "{tbl_lines:?}"
    );
    assert!(
        tbl_lines[1].starts_with("ADDED") && tbl_lines[1].contains("pod-a"),
        "{tbl_lines:?}"
    );
    assert!(
        tbl_lines[2].starts_with("MODIFIED") && tbl_lines[2].contains("pod-a"),
        "{tbl_lines:?}"
    );
    assert!(
        tbl_lines[3].starts_with("DELETED")
            && tbl_lines[3].contains("pod-c")
            && !tbl_lines[3].contains("deleted"),
        "{tbl_lines:?}"
    );

    // 9. Empty initial table delays header until first watch event arrives.
    *watch_body.lock().unwrap() = format!("{{\"type\":\"ADDED\",\"object\":{pod_c_12}}}\n");
    let mut empty_tbl_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty".to_owned()),
            watch: true,
            output_watch_events: true,
            ..GetArgs::default()
        },
        &mut empty_tbl_out,
    )
    .await
    .expect("empty table --watch --output-watch-events");
    let empty_tbl_text = text_of(&empty_tbl_out);
    let empty_tbl_lines: Vec<&str> = empty_tbl_text.lines().collect();
    assert_eq!(empty_tbl_lines.len(), 2, "{empty_tbl_lines:?}");
    assert!(
        empty_tbl_lines[0].starts_with("EVENT"),
        "{empty_tbl_lines:?}"
    );
    assert!(
        empty_tbl_lines[1].starts_with("ADDED") && empty_tbl_lines[1].contains("pod-c"),
        "{empty_tbl_lines:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn get_watch_server_table_compatibility_and_fallbacks() {
    let cols_std = r#"[{"name":"Name","type":"string","format":"name","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0},{"name":"Node","type":"string","format":"","description":"","priority":1}]"#;
    let cols_changed = r#"[{"name":"Name","type":"string","format":"name","description":"","priority":0},{"name":"Ready","type":"string","format":"","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}]"#;

    let pod_obj = |name: &str, ns: &str, uid: &str, rv: Option<&str>, phase: &str| -> String {
        match rv {
            Some(rv) => format!(
                r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"{ns}","uid":"{uid}","managedFields":[{{"manager":"mgr"}}],"resourceVersion":"{rv}"}},"status":{{"phase":"{phase}"}}}}"#
            ),
            None => format!(
                r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"{ns}"}},"status":{{"phase":"{phase}"}}}}"#
            ),
        }
    };

    let make_table = |rv: Option<&str>, cols: Option<&str>, rows: &str| -> String {
        let meta = match rv {
            Some(rv) => format!(r#"{{"resourceVersion":"{rv}"}}"#),
            None => "{}".to_owned(),
        };
        match cols {
            Some(cols) => format!(
                r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{meta},"columnDefinitions":{cols},"rows":[{rows}]}}"#
            ),
            None => format!(
                r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{meta},"rows":[{rows}]}}"#
            ),
        }
    };

    let row3 = |name: &str, status: &str, node: &str, obj: &str| -> String {
        format!(r#"{{"cells":["{name}","{status}","{node}"],"object":{obj}}}"#)
    };
    let row3_ready = |name: &str, ready: &str, status: &str, obj: &str| -> String {
        format!(r#"{{"cells":["{name}","{ready}","{status}"],"object":{obj}}}"#)
    };

    let pod_a_10 = pod_obj("pod-a", "default", "u1", Some("10"), "Pending");
    let pod_a_11 = pod_obj("pod-a", "default", "u1", Some("11"), "Running");
    let pod_a_12 = pod_obj("pod-a", "default", "u1", Some("12"), "Terminating");
    let pod_a_10_recreated = pod_obj("pod-a", "default", "u2", Some("10"), "Pending");
    let pod_b_13 = pod_obj("pod-b", "other", "u3", Some("13"), "Running");
    let pod_b_14 = pod_obj("pod-b", "other", "u3", Some("14"), "Completed");
    let pod_nov_pending = pod_obj("pod-nov", "default", "", None, "Pending");
    let pod_nov_running = pod_obj("pod-nov", "default", "", None, "Running");
    let bookmark_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"","namespace":"default","resourceVersion":"10"}}"#;

    let initial_table = make_table(
        Some("42"),
        Some(cols_std),
        &row3("pod-a", "Pending", "node-1", &pod_a_10),
    );
    let empty_table = make_table(Some("50"), Some(cols_std), "");
    let named_nov_table = make_table(
        None,
        Some(cols_std),
        &row3("pod-nov", "Pending", "node-1", &pod_nov_pending),
    );

    let watch_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let watch_406_table: Arc<Mutex<bool>> = Arc::new(Mutex::new(false));
    let logged_headers: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind table watch mock");
    let addr = listener.local_addr().expect("table watch mock addr");
    let watch_body_srv = Arc::clone(&watch_body);
    let watch_406_srv = Arc::clone(&watch_406_table);
    let headers_srv = Arc::clone(&logged_headers);
    let initial_table_srv = initial_table.clone();
    let empty_table_srv = empty_table.clone();
    let named_nov_table_srv = named_nov_table.clone();
    let pod_a_10_srv = pod_a_10.clone();

    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let watch_body_conn = Arc::clone(&watch_body_srv);
            let watch_406_conn = Arc::clone(&watch_406_srv);
            let headers_conn = Arc::clone(&headers_srv);
            let initial_table_conn = initial_table_srv.clone();
            let empty_table_conn = empty_table_srv.clone();
            let named_nov_table_conn = named_nov_table_srv.clone();
            let pod_a_10_conn = pod_a_10_srv.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let watch_body_req = Arc::clone(&watch_body_conn);
                    let watch_406_req = Arc::clone(&watch_406_conn);
                    let headers_req = Arc::clone(&headers_conn);
                    let initial_table_req = initial_table_conn.clone();
                    let empty_table_req = empty_table_conn.clone();
                    let named_nov_table_req = named_nov_table_conn.clone();
                    let pod_a_10_req = pod_a_10_conn.clone();
                    async move {
                        let target = req
                            .uri()
                            .path_and_query()
                            .map_or_else(|| req.uri().to_string(), |pq| pq.as_str().to_owned());
                        let accept = req
                            .headers()
                            .get("accept")
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("")
                            .to_owned();
                        headers_req
                            .lock()
                            .unwrap()
                            .push((target.clone(), accept.clone()));
                        let is_table = accept.contains("as=Table");
                        let (status, body) = if target_has_query_param(&target, "watch=true") {
                            if is_table && *watch_406_req.lock().unwrap() {
                                (
                                    406,
                                    r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotAcceptable","code":406}"#
                                        .to_owned(),
                                )
                            } else {
                                (200, watch_body_req.lock().unwrap().clone())
                            }
                        } else if target.starts_with("/api/v1/namespaces/empty/pods") {
                            (200, empty_table_req)
                        } else if target.starts_with("/api/v1/namespaces/default/pods/pod-nov") {
                            (200, named_nov_table_req)
                        } else if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
                            if is_table {
                                (200, initial_table_req)
                            } else {
                                (200, pod_a_10_req)
                            }
                        } else if is_table {
                            (200, initial_table_req)
                        } else {
                            (
                                200,
                                format!(
                                    r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"42"}},"items":[{pod_a_10_req}]}}"#
                                ),
                            )
                        };
                        Ok::<_, Infallible>(json_response(status, body))
                    }
                });
                let _result = AutoServerBuilder::new(TokioExecutor::new())
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let client = kctl_client::KubeClient::from_config(
        kctl_client::ResolvedClientConfig {
            server: format!("http://{addr}"),
            namespace: "default".to_owned(),
            ..Default::default()
        },
        kctl_client::ClientOptions::default(),
    )
    .expect("table watch mock client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    );

    // 1. Collection --watch: requests Table accept, hands off RV=42, retains columns when server
    // omits headers, suppresses repeated headers for identical/omitted schemas, prints DELETED
    // Table rows instead of `pod/x deleted`, and re-prints headers when columnDefinitions change.
    let ev_mod_no_cols = make_table(None, None, &row3("pod-a", "Running", "node-1", &pod_a_11));
    let ev_del_same_cols = make_table(
        None,
        Some(cols_std),
        &row3("pod-a", "Terminating", "node-1", &pod_a_12),
    );
    let ev_add_new_cols = make_table(
        None,
        Some(cols_changed),
        &row3_ready("pod-b", "1/1", "Running", &pod_b_13),
    );
    let ev_mod_new_no_cols = make_table(
        None,
        None,
        &row3_ready("pod-b", "0/1", "Completed", &pod_b_14),
    );
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{ev_mod_no_cols}}}\n{{\"type\":\"DELETED\",\"object\":{ev_del_same_cols}}}\n{{\"type\":\"ADDED\",\"object\":{ev_add_new_cols}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_mod_new_no_cols}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection table --watch");
    let out_text = text_of(&out);
    let lines: Vec<&str> = out_text.lines().collect();
    assert_eq!(
        lines.len(),
        7,
        "expected initial header + 3 rows + changed header + 2 rows: {lines:?}"
    );
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS"]
    );
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Pending"]
    );
    assert_eq!(
        lines[2].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Running"]
    );
    assert_eq!(
        lines[3].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Terminating"]
    );
    assert_eq!(
        lines[4].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "READY", "STATUS"]
    );
    assert_eq!(
        lines[5].split_whitespace().collect::<Vec<_>>(),
        ["pod-b", "1/1", "Running"]
    );
    assert_eq!(
        lines[6].split_whitespace().collect::<Vec<_>>(),
        ["pod-b", "0/1", "Completed"]
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert!(
        reqs.iter().any(|(url, accept)| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=42")
                && accept.contains("as=Table")
        }),
        "watch must request Table accept and preserve RV=42: {reqs:?}"
    );

    // 2. -o wide retains priority>0 columns (NODE) when server omits headers on watch events.
    *watch_body.lock().unwrap() =
        format!("{{\"type\":\"MODIFIED\",\"object\":{ev_mod_no_cols}}}\n");
    let mut wide_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Wide,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut wide_out,
    )
    .await
    .expect("collection table -o wide --watch");
    let wide_text = text_of(&wide_out);
    let wide_lines: Vec<&str> = wide_text.lines().collect();
    assert_eq!(wide_lines.len(), 3, "{wide_lines:?}");
    assert_eq!(
        wide_lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS", "NODE"]
    );
    assert_eq!(
        wide_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Pending", "node-1"]
    );
    assert_eq!(
        wide_lines[2].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Running", "node-1"]
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert!(
        reqs.iter()
            .any(|(url, accept)| target_has_query_param(url, "watch=true")
                && accept.contains("as=Table")),
        "wide watch must request Table accept: {reqs:?}"
    );

    // 3. Empty initial Table retains columnDefinitions for header-omitting watch events,
    // delays header until first row arrives, and preserves RV=50 handoff.
    let ev_late_1 = make_table(None, None, &row3("pod-a", "Running", "node-1", &pod_a_11));
    let ev_late_2 = make_table(
        None,
        None,
        &row3("pod-a", "Terminating", "node-1", &pod_a_12),
    );
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{ev_late_1}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_late_2}}}\n"
    );
    let mut empty_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty".to_owned()),
            watch: true,
            ..GetArgs::default()
        },
        &mut empty_out,
    )
    .await
    .expect("empty initial table --watch");
    let empty_text = text_of(&empty_out);
    let empty_lines: Vec<&str> = empty_text.lines().collect();
    assert_eq!(empty_lines.len(), 3, "{empty_lines:?}");
    assert_eq!(
        empty_lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS"]
    );
    assert_eq!(
        empty_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Running"]
    );
    assert_eq!(
        empty_lines[2].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Terminating"]
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert!(
        reqs.iter().any(|(url, accept)| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=50")
                && accept.contains("as=Table")
        }),
        "empty initial table watch must hand off RV=50 with Table accept: {reqs:?}"
    );

    // 4. --watch-only with server Table events (--output-watch-events -A):
    // performs initial Table list with output suppressed, hands off RV=42 with Table accept,
    // prints header once, and retains omitted columns.
    let ev_wo_first = make_table(
        None,
        Some(cols_std),
        &row3("pod-a", "Pending", "node-1", &pod_a_10),
    );
    let ev_wo_second = make_table(None, None, &row3("pod-b", "Running", "node-2", &pod_b_13));
    let ev_wo_third = make_table(
        None,
        None,
        &row3("pod-b", "Terminating", "node-2", &pod_b_14),
    );
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{ev_wo_first}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_wo_second}}}\n{{\"type\":\"DELETED\",\"object\":{ev_wo_third}}}\n"
    );
    let mut wo_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            all_namespaces: true,
            watch_only: true,
            output_watch_events: true,
            ..GetArgs::default()
        },
        &mut wo_out,
    )
    .await
    .expect("--watch-only --output-watch-events -A table");
    let wo_text = text_of(&wo_out);
    let wo_lines: Vec<&str> = wo_text.lines().collect();
    assert_eq!(wo_lines.len(), 4, "{wo_lines:?}");
    assert_eq!(
        wo_lines[0].split_whitespace().collect::<Vec<_>>(),
        ["EVENT", "NAMESPACE", "NAME", "STATUS"]
    );
    assert_eq!(
        wo_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["ADDED", "default", "pod-a", "Pending"]
    );
    assert_eq!(
        wo_lines[2].split_whitespace().collect::<Vec<_>>(),
        ["MODIFIED", "other", "pod-b", "Running"]
    );
    assert_eq!(
        wo_lines[3].split_whitespace().collect::<Vec<_>>(),
        ["DELETED", "other", "pod-b", "Terminating"]
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert_eq!(
        reqs.len(),
        2,
        "--watch-only must perform initial Table list then watch: {reqs:?}"
    );
    assert!(
        !target_has_query_param(&reqs[0].0, "watch=true") && reqs[0].1.contains("as=Table"),
        "--watch-only initial list must request Table accept: {reqs:?}"
    );
    assert!(
        target_has_query_param(&reqs[1].0, "watch=true")
            && target_has_query_param(&reqs[1].0, "resourceVersion=42")
            && reqs[1].1.contains("as=Table"),
        "--watch-only must send Table accept with RV=42: {reqs:?}"
    );

    // 5. Named --watch & --watch --output-watch-events with server Table events:
    // dedups synthetic ADDED matching Table.rows[0].object (uid + rv), ignores leading BOOKMARK,
    // does not suppress newer RV or recreated UID, and handles unversioned Table dedup.
    let ev_tbl_added_10 = make_table(
        None,
        Some(cols_std),
        &row3("pod-a", "Pending", "node-1", &pod_a_10),
    );
    let ev_tbl_added_11 = make_table(None, None, &row3("pod-a", "Running", "node-1", &pod_a_11));
    let ev_tbl_added_u2 = make_table(
        None,
        None,
        &row3("pod-a", "Pending", "node-1", &pod_a_10_recreated),
    );
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{bookmark_10}}}\n{{\"type\":\"ADDED\",\"object\":{ev_tbl_added_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_mod_no_cols}}}\n"
    );
    let mut named_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            ..GetArgs::default()
        },
        &mut named_out,
    )
    .await
    .expect("named table --watch dedup");
    let named_text = text_of(&named_out);
    let named_lines: Vec<&str> = named_text.lines().collect();
    assert_eq!(named_lines.len(), 3, "{named_lines:?}");
    assert_eq!(
        named_lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS"]
    );
    assert_eq!(
        named_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Pending"]
    );
    assert_eq!(
        named_lines[2].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Running"]
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert!(
        reqs.iter().any(|(url, accept)| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=0")
                && target_has_query_param(url, "fieldSelector=metadata.name%3Dpod-a")
                && accept.contains("as=Table")
        }),
        "named table watch must use RV=0 and Table accept: {reqs:?}"
    );

    // Named --watch --output-watch-events with Table watch events
    let mut named_owe_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output_watch_events: true,
            ..GetArgs::default()
        },
        &mut named_owe_out,
    )
    .await
    .expect("named table --watch --output-watch-events dedup");
    let named_owe_text = text_of(&named_owe_out);
    let named_owe_lines: Vec<&str> = named_owe_text.lines().collect();
    assert_eq!(named_owe_lines.len(), 3, "{named_owe_lines:?}");
    assert_eq!(
        named_owe_lines[0].split_whitespace().collect::<Vec<_>>(),
        ["EVENT", "NAME", "STATUS"]
    );
    assert_eq!(
        named_owe_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["ADDED", "pod-a", "Pending"]
    );
    assert_eq!(
        named_owe_lines[2].split_whitespace().collect::<Vec<_>>(),
        ["MODIFIED", "pod-a", "Running"]
    );
    logged_headers.lock().unwrap().clear();

    // Newer RV or different UID on first Table ADDED is NOT suppressed.
    for (label, ev, expected_status) in [
        ("newer RV Table ADDED", &ev_tbl_added_11, "Running"),
        ("recreated UID Table ADDED", &ev_tbl_added_u2, "Pending"),
    ] {
        *watch_body.lock().unwrap() = format!("{{\"type\":\"ADDED\",\"object\":{ev}}}\n");
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods/pod-a".to_owned()],
                watch: true,
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect(label);
        let out_text = text_of(&out);
        let lines: Vec<&str> = out_text.lines().collect();
        assert_eq!(lines.len(), 3, "{label}: {lines:?}");
        assert_eq!(
            lines[2].split_whitespace().collect::<Vec<_>>(),
            ["pod-a", expected_status],
            "{label}"
        );
    }

    // Unversioned named Table dedups identical ADDED (even without columnDefinitions)
    // and preserves changed ADDED.
    let ev_nov_same = make_table(
        None,
        None,
        &row3("pod-nov", "Pending", "node-1", &pod_nov_pending),
    );
    let ev_nov_changed = make_table(
        None,
        None,
        &row3("pod-nov", "Running", "node-1", &pod_nov_running),
    );
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{ev_nov_same}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_nov_changed}}}\n"
    );
    let mut nov_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-nov".to_owned()],
            watch: true,
            ..GetArgs::default()
        },
        &mut nov_out,
    )
    .await
    .expect("unversioned named table dedup");
    let nov_text = text_of(&nov_out);
    let nov_lines: Vec<&str> = nov_text.lines().collect();
    assert_eq!(nov_lines.len(), 3, "{nov_lines:?}");
    assert_eq!(
        nov_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-nov", "Pending"]
    );
    assert_eq!(
        nov_lines[2].split_whitespace().collect::<Vec<_>>(),
        ["pod-nov", "Running"]
    );

    // 6. Non-Table fallbacks: --server-print=false sends plain JSON accept and avoids repeated
    // headers; 406 on Table watch falls back to JSON cleanly; -o json --output-watch-events keeps
    // JSON accept and preserves managedFields on nested WatchEvent objects.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n{{\"type\":\"DELETED\",\"object\":{pod_a_12}}}\n"
    );
    logged_headers.lock().unwrap().clear();
    let mut no_sp_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            server_print: false,
            ..GetArgs::default()
        },
        &mut no_sp_out,
    )
    .await
    .expect("--server-print=false --watch");
    let no_sp_text = text_of(&no_sp_out);
    let no_sp_lines: Vec<&str> = no_sp_text.lines().collect();
    assert_eq!(
        no_sp_lines,
        vec!["NAME", "pod-a", "pod-a", "pod-a"],
        "non-table watch must print NAME header once: {no_sp_lines:?}"
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert!(
        reqs.iter()
            .filter(|(url, _)| target_has_query_param(url, "watch=true"))
            .all(|(_, accept)| accept == "application/json"),
        "--server-print=false watch must send plain JSON accept: {reqs:?}"
    );

    // 406 fallback on Table watch retries with application/json and avoids repeated headers.
    *watch_406_table.lock().unwrap() = true;
    let mut fb_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            ..GetArgs::default()
        },
        &mut fb_out,
    )
    .await
    .expect("406 watch fallback");
    *watch_406_table.lock().unwrap() = false;
    let fb_text = text_of(&fb_out);
    let fb_lines: Vec<&str> = fb_text.lines().collect();
    assert_eq!(
        fb_lines.len(),
        4,
        "1 header + 3 rows after 406 fallback: {fb_lines:?}"
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    let watch_accepts: Vec<&str> = reqs
        .iter()
        .filter(|(url, _)| target_has_query_param(url, "watch=true"))
        .map(|(_, accept)| accept.as_str())
        .collect();
    assert_eq!(
        watch_accepts.len(),
        2,
        "expected Table attempt + JSON retry: {watch_accepts:?}"
    );
    assert!(watch_accepts[0].contains("as=Table"));
    assert_eq!(watch_accepts[1], "application/json");

    // Non-table format (-o json --output-watch-events) keeps JSON accept and managedFields.
    *watch_body.lock().unwrap() = format!("{{\"type\":\"MODIFIED\",\"object\":{pod_a_11}}}\n");
    let mut json_owe_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut json_owe_out,
    )
    .await
    .expect("-o json --watch --output-watch-events");
    let json_text = text_of(&json_owe_out);
    let json_lines: Vec<&str> = json_text.lines().collect();
    assert_eq!(json_lines.len(), 2, "{json_lines:?}");
    assert!(
        json_lines
            .iter()
            .all(|line| line.contains(r#""managedFields":[{"manager":"mgr"}]"#)),
        "nested WatchEvent managedFields must be preserved: {json_lines:?}"
    );
    let reqs = std::mem::take(&mut *logged_headers.lock().unwrap());
    assert!(
        reqs.iter()
            .filter(|(url, _)| target_has_query_param(url, "watch=true"))
            .all(|(_, accept)| accept == "application/json"),
        "-o json watch must send plain JSON accept: {reqs:?}"
    );

    handle.abort();
}
