//! Kind prefixes and label columns in server-side tables.

use super::*;

#[tokio::test]
async fn get_show_kind_requires_visible_name_format_column() {
    let pod_obj = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"nginx","namespace":"default","labels":{"app":"web","tier":"frontend"}}}"#;
    let partial_meta = r#"{"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadata","metadata":{"name":"nginx","namespace":"default","labels":{"app":"web","tier":"frontend"}}}"#;
    let make_table = |cols: &str, cells: &str| {
        format!(
            r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{{"resourceVersion":"10"}},"columnDefinitions":{cols},"rows":[{{"cells":{cells},"object":{partial_meta}}}]}}"#
        )
    };
    let table_name_no_fmt = make_table(
        r#"[{"name":"Name","type":"string","format":"","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}]"#,
        r#"["nginx","Running"]"#,
    );
    let table_id_no_fmt = make_table(
        r#"[{"name":"Id","type":"string","format":"","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}]"#,
        r#"["nginx","Running"]"#,
    );
    let table_upper_fmt = make_table(
        r#"[{"name":"Name","type":"string","format":"NAME","description":"","priority":0}]"#,
        r#"["nginx"]"#,
    );
    let table_prio1_name = make_table(
        r#"[{"name":"Status","type":"string","format":"","description":"","priority":0},{"name":"Name","type":"string","format":"name","description":"","priority":1}]"#,
        r#"["Running","nginx"]"#,
    );
    let watch_id_event = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{}}}\n",
        make_table(
            r#"[{"name":"Id","type":"string","format":"","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}]"#,
            r#"["nginx","Succeeded"]"#,
        )
    );
    let pod_list = format!(
        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"10"}},"items":[{pod_obj}]}}"#
    );

    let (ctx, _requests, handle) = start_watch_status_mock(move |target, accept| {
        let is_table = accept.contains("as=Table");
        if target_has_query_param(target, "watch=true") {
            return (200, watch_id_event.clone());
        }
        if !is_table {
            return if target.contains("/pods/nginx") {
                (200, pod_obj.to_owned())
            } else {
                (200, pod_list.clone())
            };
        }
        if target.starts_with("/api/v1/namespaces/ns-name-no-fmt/pods") {
            (200, table_name_no_fmt.clone())
        } else if target.starts_with("/api/v1/namespaces/ns-id-no-fmt/pods") {
            (200, table_id_no_fmt.clone())
        } else if target.starts_with("/api/v1/namespaces/ns-upper-fmt/pods") {
            (200, table_upper_fmt.clone())
        } else if target.starts_with("/api/v1/namespaces/ns-prio1-name/pods") {
            (200, table_prio1_name.clone())
        } else {
            (
                404,
                r#"{"kind":"Status","status":"Failure","code":404}"#.to_owned(),
            )
        }
    })
    .await;

    // 1. Server-side Table without `format: "name"` (both fast-path list and named get):
    //    --show-kind must not prefix Name/Id/upper-case format columns, while -L and --show-labels work.
    for (ns, names, expected_header, expected_first_col) in [
        ("ns-name-no-fmt", vec![], "NAME", "nginx"),
        ("ns-name-no-fmt", vec!["nginx".to_owned()], "NAME", "nginx"),
        ("ns-id-no-fmt", vec![], "ID", "nginx"),
        ("ns-upper-fmt", vec![], "NAME", "nginx"),
    ] {
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                names: names.clone(),
                namespace: Some(ns.to_owned()),
                output: OutputOptions {
                    show_kind: true,
                    show_labels: true,
                    label_columns: vec!["app".to_owned()],
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("ns={ns} names={names:?}: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "ns={ns} names={names:?}\n{text}");
        assert!(lines[0].starts_with(expected_header), "ns={ns}\n{text}");
        assert!(
            lines[0].contains("APP") && lines[0].ends_with("LABELS"),
            "ns={ns}\n{text}"
        );
        assert!(
            lines[1].starts_with(expected_first_col) && !lines[1].contains("pod/"),
            "ns={ns} must not prefix without format=name:\n{text}"
        );
        assert!(
            lines[1].contains("web") && lines[1].ends_with("app=web,tier=frontend"),
            "ns={ns} labels missing:\n{text}"
        );
    }

    // 2. priority=1 column with `format: "name"` is hidden in default output (must not fall back
    //    to prefixing STATUS) and becomes prefixed under `-o wide`.
    let mut default_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-prio1-name".to_owned()),
            output: OutputOptions {
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut default_out,
    )
    .await
    .expect("prio1 default");
    assert_eq!(text_of(&default_out), "STATUS\nRunning\n");

    let mut wide_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-prio1-name".to_owned()),
            output: OutputOptions {
                format: OutputFormat::Wide,
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut wide_out,
    )
    .await
    .expect("prio1 wide");
    assert_eq!(text_of(&wide_out), "STATUS    NAME\nRunning   pod/nginx\n");

    // 3. Watch and --output-watch-events on server-side Table without `format: "name"`:
    //    must not prefix ID or corrupt the prepended EVENT column as `pod/ADDED`.
    let mut watch_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-id-no-fmt".to_owned()),
            watch: true,
            output: OutputOptions {
                show_kind: true,
                show_labels: true,
                label_columns: vec!["app".to_owned()],
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut watch_out,
    )
    .await
    .expect("watch without format=name");
    let watch_text = text_of(&watch_out);
    assert!(
        !watch_text.contains("pod/"),
        "watch must not prefix without format=name:\n{watch_text}"
    );
    assert!(
        watch_text.contains("Running") && watch_text.contains("Succeeded"),
        "{watch_text}"
    );

    let mut events_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-id-no-fmt".to_owned()),
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                show_kind: true,
                show_labels: true,
                label_columns: vec!["app".to_owned()],
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut events_out,
    )
    .await
    .expect("watch --output-watch-events without format=name");
    let events_text = text_of(&events_out);
    let event_lines: Vec<&str> = events_text.lines().collect();
    assert_eq!(event_lines.len(), 3, "{events_text}");
    assert!(event_lines[0].starts_with("EVENT"), "{events_text}");
    assert!(event_lines[1].starts_with("ADDED"), "{events_text}");
    assert!(event_lines[2].starts_with("MODIFIED"), "{events_text}");
    assert!(
        !events_text.contains("pod/"),
        "--output-watch-events must not prefix EVENT or ID:\n{events_text}"
    );
    assert!(
        event_lines[1].ends_with("app=web,tier=frontend")
            && event_lines[2].ends_with("app=web,tier=frontend"),
        "{events_text}"
    );

    // 4. Ordinary resource response (--server-print=false) synthesizes a `format: "name"` column,
    //    so --show-kind, -L, and --show-labels all remain active.
    let mut plain_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-id-no-fmt".to_owned()),
            server_print: false,
            output: OutputOptions {
                show_kind: true,
                show_labels: true,
                label_columns: vec!["app".to_owned()],
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut plain_out,
    )
    .await
    .expect("ordinary resource --show-kind");
    let plain_text = text_of(&plain_out);
    assert_eq!(
        plain_text,
        "NAME        APP   LABELS\npod/nginx   web   app=web,tier=frontend\n"
    );

    handle.abort();
}

#[tokio::test]
async fn get_show_kind_non_first_and_multiple_name_format_columns() {
    let partial_meta = r#"{"apiVersion":"meta.k8s.io/v1","kind":"PartialObjectMetadata","metadata":{"name":"pod-a","namespace":"default"}}"#;
    let make_table = |rv: &str, cols: Option<&str>, cells: &str| match cols {
        Some(defs) => format!(
            r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{{"resourceVersion":"{rv}"}},"columnDefinitions":{defs},"rows":[{{"cells":{cells},"object":{partial_meta}}}]}}"#
        ),
        None => format!(
            r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{{"resourceVersion":"{rv}"}},"rows":[{{"cells":{cells},"object":{partial_meta}}}]}}"#
        ),
    };

    // Col 0 is named "Name" with format:"", col 1 has format:"NAME", col 2 has type:"integer"
    // format:"name", col 3 has type:"string" format:"name", col 4 also has type:"string" format:"name".
    let cols_non_first_multi = r#"[{"name":"Name","type":"string","format":"","description":"","priority":0},{"name":"Upper","type":"string","format":"NAME","description":"","priority":0},{"name":"IntName","type":"integer","format":"name","description":"","priority":0},{"name":"First","type":"string","format":"name","description":"","priority":0},{"name":"Second","type":"string","format":"name","description":"","priority":0}]"#;
    let table_non_first_multi = make_table(
        "10",
        Some(cols_non_first_multi),
        r#"["col0","u",42,"one","two"]"#,
    );
    let watch_omitted_cols = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{}}}\n",
        make_table("11", None, r#"["col1","v",43,"three","four"]"#)
    );

    // Hidden priority:1 format:"name" before visible priority:0 format:"name".
    let table_hidden_then_visible = make_table(
        "10",
        Some(
            r#"[{"name":"Status","type":"string","format":"","description":"","priority":0},{"name":"HiddenName","type":"string","format":"name","description":"","priority":1},{"name":"VisibleName","type":"string","format":"name","description":"","priority":0}]"#,
        ),
        r#"["Running","hid","vis"]"#,
    );

    // format:"name" with omitted/empty type must not be prefixed.
    let table_empty_type = make_table(
        "10",
        Some(
            r#"[{"name":"Name","type":"","format":"name","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}]"#,
        ),
        r#"["pod-a","Running"]"#,
    );

    let (ctx, _requests, handle) = start_watch_status_mock(move |target, _accept| {
        if target_has_query_param(target, "watch=true") {
            return (200, watch_omitted_cols.clone());
        }
        if target.starts_with("/api/v1/namespaces/ns-non-first-multi/pods")
            || target.starts_with("/api/v1/pods")
        {
            (200, table_non_first_multi.clone())
        } else if target.starts_with("/api/v1/namespaces/ns-hidden-first/pods") {
            (200, table_hidden_then_visible.clone())
        } else if target.starts_with("/api/v1/namespaces/ns-empty-type/pods") {
            (200, table_empty_type.clone())
        } else {
            (
                404,
                r#"{"kind":"Status","status":"Failure","code":404}"#.to_owned(),
            )
        }
    })
    .await;

    // 1. Fast-path list and named get on non-first + multiple format:"name" columns:
    //    must prefix ONLY First (the first type:"string", format:"name" column).
    for names in [vec![], vec!["pod-a".to_owned()]] {
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                names: names.clone(),
                namespace: Some("ns-non-first-multi".to_owned()),
                output: OutputOptions {
                    show_kind: true,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("names={names:?}: {e}"));
        assert_eq!(
            text_of(&out),
            "NAME   UPPER   INTNAME   FIRST     SECOND\n\
             col0   u       42        pod/one   two\n",
            "names={names:?}"
        );
    }

    // 2. -A (all-namespaces) prepends NAMESPACE without shifting the prefix target.
    let mut all_ns_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            all_namespaces: true,
            output: OutputOptions {
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut all_ns_out,
    )
    .await
    .expect("all-namespaces non-first multi");
    assert_eq!(
        text_of(&all_ns_out),
        "NAMESPACE   NAME   UPPER   INTNAME   FIRST     SECOND\n\
         default     col0   u       42        pod/one   two\n"
    );

    // 3. --watch and --watch --output-watch-events with header-omitting watch frames:
    //    retains columnDefinitions and prefixes ONLY First on both initial and watch rows.
    let mut watch_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-non-first-multi".to_owned()),
            watch: true,
            output: OutputOptions {
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut watch_out,
    )
    .await
    .expect("watch non-first multi");
    assert_eq!(
        text_of(&watch_out),
        "NAME   UPPER   INTNAME   FIRST     SECOND\n\
         col0   u       42        pod/one   two\n\
         col1   v   43   pod/three   four\n"
    );

    let mut events_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-non-first-multi".to_owned()),
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut events_out,
    )
    .await
    .expect("watch --output-watch-events non-first multi");
    let events_text = text_of(&events_out);
    let event_lines: Vec<&str> = events_text.lines().collect();
    assert_eq!(event_lines.len(), 3, "{events_text}");
    assert_eq!(
        event_lines[0].split_whitespace().collect::<Vec<_>>(),
        vec!["EVENT", "NAME", "UPPER", "INTNAME", "FIRST", "SECOND"]
    );
    assert_eq!(
        event_lines[1].split_whitespace().collect::<Vec<_>>(),
        vec!["ADDED", "col0", "u", "42", "pod/one", "two"]
    );
    assert_eq!(
        event_lines[2].split_whitespace().collect::<Vec<_>>(),
        vec!["MODIFIED", "col1", "v", "43", "pod/three", "four"]
    );

    // 4. Hidden priority:1 format:"name" before visible priority:0 format:"name":
    //    default prefixes neither; -o wide prefixes only HiddenName.
    let mut hidden_default = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-hidden-first".to_owned()),
            output: OutputOptions {
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut hidden_default,
    )
    .await
    .expect("hidden first default");
    assert_eq!(
        text_of(&hidden_default),
        "STATUS    VISIBLENAME\nRunning   vis\n"
    );

    let mut hidden_wide = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-hidden-first".to_owned()),
            output: OutputOptions {
                format: OutputFormat::Wide,
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut hidden_wide,
    )
    .await
    .expect("hidden first wide");
    assert_eq!(
        text_of(&hidden_wide),
        "STATUS    HIDDENNAME   VISIBLENAME\nRunning   pod/hid      vis\n"
    );

    // 5. Empty type on format:"name" column must not prefix.
    let mut empty_type_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("ns-empty-type".to_owned()),
            output: OutputOptions {
                show_kind: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut empty_type_out,
    )
    .await
    .expect("empty type");
    assert_eq!(
        text_of(&empty_type_out),
        "NAME    STATUS\npod-a   Running\n"
    );

    handle.abort();
}

#[tokio::test]
async fn get_watch_table_show_labels_and_label_columns_parity() {
    let initial_table = r#"{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{"resourceVersion":"10"},"columnDefinitions":[{"name":"Name","type":"string","format":"name","priority":0},{"name":"Status","type":"string","format":"","priority":0}],"rows":[{"cells":["pod-a","Running"],"object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","labels":{"app":"web","app.kubernetes.io/name":"nginx","empty":""}}}},{"cells":["pod-b","Pending"],"object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default"}}},{"cells":["pod-c","Failed"],"object":null}]}"#;
    let watch_stream = concat!(
        r#"{"type":"MODIFIED","object":{"apiVersion":"meta.k8s.io/v1","kind":"Table","columnDefinitions":[],"rows":[{"cells":["pod-b","Running"],"object":{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default","labels":{"app":"api","app.kubernetes.io/name":"svc"}}}}]}}"#,
        "\n",
        r#"{"type":"ADDED","object":{"apiVersion":"meta.k8s.io/v1","kind":"Table","columnDefinitions":[],"rows":[{"cells":["pod-d","Unknown"],"object":null}]}}"#,
        "\n",
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind label watch mock");
    let addr = listener.local_addr().expect("label watch mock addr");
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| async move {
                    let target = req
                        .uri()
                        .path_and_query()
                        .map_or_else(|| req.uri().to_string(), |pq| pq.as_str().to_owned());
                    let body = if target_has_query_param(&target, "watch=true") {
                        watch_stream.to_owned()
                    } else {
                        initial_table.to_owned()
                    };
                    Ok::<_, Infallible>(json_response(200, body))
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
    .expect("label watch mock client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    );

    let label_columns = vec![
        "app".to_owned(),
        "app.kubernetes.io/name".to_owned(),
        "missing".to_owned(),
    ];

    // 1. --watch with header-omitting server Table events, -L prefixes, missing labels, null object.
    let mut watch_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output: OutputOptions {
                show_labels: true,
                label_columns: label_columns.clone(),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut watch_out,
    )
    .await
    .expect("get --watch -L --show-labels");
    let watch_text = text_of(&watch_out);
    let lines: Vec<&str> = watch_text.lines().collect();
    assert_eq!(lines.len(), 6, "{watch_text}");
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS", "APP", "NAME", "MISSING", "LABELS"]
    );
    assert!(
        lines[1].ends_with("app.kubernetes.io/name=nginx,app=web,empty="),
        "{watch_text}"
    );
    assert!(lines[2].ends_with("<none>"), "{watch_text}");
    assert_eq!(
        lines[3].split_whitespace().collect::<Vec<_>>(),
        ["pod-c", "Failed"]
    );
    assert!(
        lines[4].contains("api")
            && lines[4].contains("svc")
            && lines[4].ends_with("app.kubernetes.io/name=svc,app=api"),
        "{watch_text}"
    );
    assert_eq!(
        lines[5].split_whitespace().collect::<Vec<_>>(),
        ["pod-d", "Unknown"]
    );

    // 2. --watch --output-watch-events keeps EVENT prefix + -L + LABELS header once and parity on rows.
    let mut ev_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                show_labels: true,
                label_columns,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut ev_out,
    )
    .await
    .expect("get --watch --output-watch-events -L --show-labels");
    let ev_text = text_of(&ev_out);
    let ev_lines: Vec<&str> = ev_text.lines().collect();
    assert_eq!(ev_lines.len(), 6, "{ev_text}");
    assert_eq!(
        ev_lines[0].split_whitespace().collect::<Vec<_>>(),
        [
            "EVENT", "NAME", "STATUS", "APP", "NAME", "MISSING", "LABELS"
        ]
    );
    assert!(
        ev_lines[1].starts_with("ADDED")
            && ev_lines[1].ends_with("app.kubernetes.io/name=nginx,app=web,empty="),
        "{ev_text}"
    );
    assert!(
        ev_lines[2].starts_with("ADDED") && ev_lines[2].ends_with("<none>"),
        "{ev_text}"
    );
    assert_eq!(
        ev_lines[3].split_whitespace().collect::<Vec<_>>(),
        ["ADDED", "pod-c", "Failed"]
    );
    assert!(
        ev_lines[4].starts_with("MODIFIED")
            && ev_lines[4].ends_with("app.kubernetes.io/name=svc,app=api"),
        "{ev_text}"
    );
    assert_eq!(
        ev_lines[5].split_whitespace().collect::<Vec<_>>(),
        ["ADDED", "pod-d", "Unknown"]
    );

    handle.abort();
}
