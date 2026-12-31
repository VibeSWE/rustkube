//! Initial responses and watch-only stream startup.

use super::*;

#[tokio::test]
async fn get_watch_only_startup_parity_collection_named_and_table() {
    let cols_std = r#"[{"name":"Name","type":"string","format":"name","description":"","priority":0},{"name":"Status","type":"string","format":"","description":"","priority":0}]"#;
    let pod_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-1","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_11 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-1","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_12 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-1","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;
    let pod_10_recreated = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-2","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_b_20 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default","uid":"uid-3","resourceVersion":"20"},"status":{"phase":"Running"}}"#;
    let pod_nov_pending = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-nov","namespace":"default"},"status":{"phase":"Pending"}}"#;
    let pod_nov_running = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-nov","namespace":"default"},"status":{"phase":"Running"}}"#;
    let bookmark_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"","namespace":"default","resourceVersion":"10"}}"#;
    let not_found_body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"pods \"missing\" not found","reason":"NotFound","code":404}"#;

    let make_table = |rv: Option<&str>, cont: Option<&str>, cols: Option<&str>, rows: &str| {
        let meta = match (rv, cont) {
            (Some(rv), Some(tok)) => {
                format!(r#"{{"resourceVersion":"{rv}","continue":"{tok}"}}"#)
            }
            (Some(rv), None) => format!(r#"{{"resourceVersion":"{rv}"}}"#),
            (None, Some(tok)) => format!(r#"{{"continue":"{tok}"}}"#),
            (None, None) => "{}".to_owned(),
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
    let row2 = |name: &str, status: &str, obj: &str| {
        format!(r#"{{"cells":["{name}","{status}"],"object":{obj}}}"#)
    };

    let watch_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let watch_body_srv = Arc::clone(&watch_body);
    let table_list_42 = make_table(
        Some("42"),
        None,
        Some(cols_std),
        &row2("pod-a", "Pending", pod_10),
    );
    let table_empty_50 = make_table(Some("50"), None, Some(cols_std), "");
    let table_paged_1 = make_table(
        Some("60"),
        Some("tok1"),
        Some(cols_std),
        &row2("pod-a", "Pending", pod_10),
    );
    let table_paged_2_same = make_table(
        Some("60"),
        None,
        Some(cols_std),
        &row2("pod-b", "Running", pod_b_20),
    );
    let table_paged_2_diff = make_table(
        Some("61"),
        None,
        Some(cols_std),
        &row2("pod-b", "Running", pod_b_20),
    );
    let table_named_10 = make_table(
        Some("10"),
        None,
        Some(cols_std),
        &row2("pod-a", "Pending", pod_10),
    );
    let table_named_nov = make_table(
        None,
        None,
        Some(cols_std),
        &row2("pod-nov", "Pending", pod_nov_pending),
    );

    let (ctx, requests, handle) = start_watch_status_mock(move |target, accept| {
        let is_table = accept.contains("as=Table");
        if target_has_query_param(target, "watch=true") {
            return (200, watch_body_srv.lock().unwrap().clone());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/missing") {
            return (404, not_found_body.to_owned());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-nov") {
            return if is_table {
                (200, table_named_nov.clone())
            } else {
                (200, pod_nov_pending.to_owned())
            };
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            return if is_table {
                (200, table_named_10.clone())
            } else {
                (200, pod_10.to_owned())
            };
        }
        let is_page2 = target_has_query_param(target, "continue=tok1");
        if target.starts_with("/api/v1/namespaces/empty/pods") {
            return if is_table {
                (200, table_empty_50.clone())
            } else {
                (
                    200,
                    r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"50"},"items":[]}"#.to_owned(),
                )
            };
        }
        if target.starts_with("/api/v1/namespaces/paged-same/pods") {
            return if is_table {
                (
                    200,
                    if is_page2 {
                        table_paged_2_same.clone()
                    } else {
                        table_paged_1.clone()
                    },
                )
            } else if is_page2 {
                (
                    200,
                    format!(
                        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"60"}},"items":[{pod_b_20}]}}"#
                    ),
                )
            } else {
                (
                    200,
                    format!(
                        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"60","continue":"tok1"}},"items":[{pod_10}]}}"#
                    ),
                )
            };
        }
        if target.starts_with("/api/v1/namespaces/paged-diff/pods") {
            return if is_table {
                (
                    200,
                    if is_page2 {
                        table_paged_2_diff.clone()
                    } else {
                        table_paged_1.clone()
                    },
                )
            } else if is_page2 {
                (
                    200,
                    format!(
                        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"61"}},"items":[{pod_b_20}]}}"#
                    ),
                )
            } else {
                (
                    200,
                    format!(
                        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"60","continue":"tok1"}},"items":[{pod_10}]}}"#
                    ),
                )
            };
        }
        if is_table {
            (200, table_list_42.clone())
        } else {
            (
                200,
                format!(
                    r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"42"}},"items":[{pod_10}]}}"#
                ),
            )
        }
    })
    .await;

    let jp_output = OutputOptions {
        format: OutputFormat::JsonPath("{.metadata.resourceVersion}:{.status.phase}\n".to_owned()),
        ..OutputOptions::default()
    };

    // 1. Collection --watch-only Table: empty watch produces empty stdout (no stray header),
    //    and non-empty header-omitting watch uses columns retained from suppressed initial Table.
    *watch_body.lock().unwrap() = String::new();
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection table --watch-only empty watch");
    assert!(
        out.is_empty(),
        "empty watch must emit nothing: {}",
        text_of(&out)
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.len() == 2
            && !target_has_query_param(&log[0], "watch=true")
            && target_has_query_param(&log[1], "watch=true")
            && target_has_query_param(&log[1], "resourceVersion=42"),
        "collection table --watch-only must hand off RV=42: {log:?}"
    );

    let ev_tbl_mod_no_cols = make_table(None, None, None, &row2("pod-a", "Running", pod_11));
    let ev_tbl_mod2_no_cols = make_table(None, None, None, &row2("pod-a", "Succeeded", pod_12));
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"MODIFIED\",\"object\":{ev_tbl_mod_no_cols}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_tbl_mod2_no_cols}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection table --watch-only retains omitted cols");
    let out_text = text_of(&out);
    let lines: Vec<&str> = out_text.lines().collect();
    assert_eq!(lines.len(), 3, "header + 2 watch rows: {lines:?}");
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS"]
    );
    assert_eq!(
        lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Running"]
    );
    assert_eq!(
        lines[2].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Succeeded"]
    );
    let _ = std::mem::take(&mut *requests.lock().unwrap());

    // 2. Collection --watch-only paginated RV handoff: consistent RV forwarded, diverging omitted,
    //    and empty initial list still hands off RV=50.
    *watch_body.lock().unwrap() = String::new();
    for format in [OutputFormat::Default, OutputFormat::Name] {
        let mut empty_out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                namespace: Some("empty".to_owned()),
                watch_only: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut empty_out,
        )
        .await
        .expect("empty collection --watch-only");
        assert!(empty_out.is_empty());
        let log = std::mem::take(&mut *requests.lock().unwrap());
        assert!(
            log.iter().any(|u| target_has_query_param(u, "watch=true")
                && target_has_query_param(u, "resourceVersion=50")),
            "empty list --watch-only must hand off RV=50: {log:?}"
        );

        let mut same_out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                namespace: Some("paged-same".to_owned()),
                chunk_size: Some(1),
                watch_only: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut same_out,
        )
        .await
        .expect("paginated consistent --watch-only");
        assert!(same_out.is_empty());
        let log = std::mem::take(&mut *requests.lock().unwrap());
        assert!(
            log.iter().any(|u| target_has_query_param(u, "watch=true")
                && target_has_query_param(u, "resourceVersion=60")),
            "consistent paginated --watch-only must hand off RV=60: {log:?}"
        );

        let mut diff_out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                namespace: Some("paged-diff".to_owned()),
                chunk_size: Some(1),
                watch_only: true,
                output: OutputOptions {
                    format,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut diff_out,
        )
        .await
        .expect("paginated diverging --watch-only");
        assert!(diff_out.is_empty());
        let log = std::mem::take(&mut *requests.lock().unwrap());
        let watch_urls: Vec<&String> = log
            .iter()
            .filter(|u| target_has_query_param(u, "watch=true"))
            .collect();
        assert_eq!(watch_urls.len(), 1, "{log:?}");
        assert!(
            !watch_urls[0].contains("resourceVersion="),
            "diverging paginated --watch-only must omit RV: {watch_urls:?}"
        );
    }

    // 3. Combined --watch + --watch-only suppresses initial output and hands off RV=42.
    *watch_body.lock().unwrap() = format!("{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n");
    let mut both_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut both_out,
    )
    .await
    .expect("--watch --watch-only");
    assert_eq!(text_of(&both_out), "11:Running\n");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|u| target_has_query_param(u, "watch=true")
            && target_has_query_param(u, "resourceVersion=42")),
        "--watch --watch-only must hand off RV=42: {log:?}"
    );

    // 4. Named --watch-only: leading BOOKMARK does not break synthetic ADDED dedup,
    //    and genuine first updates (MODIFIED, DELETED, newer ADDED, recreated UID, unversioned change)
    //    are preserved.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{bookmark_10}}}\n{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("named --watch-only bookmark before synthetic ADDED");
    assert_eq!(text_of(&out), "11:Running\n");
    let _ = std::mem::take(&mut *requests.lock().unwrap());

    for (label, stream, expected) in [
        (
            "first event MODIFIED",
            format!(
                "{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_12}}}\n"
            ),
            "11:Running\n12:Succeeded\n",
        ),
        (
            "first event DELETED",
            format!("{{\"type\":\"DELETED\",\"object\":{pod_10}}}\n"),
            "10:Pending\n",
        ),
        (
            "first event ADDED newer RV",
            format!("{{\"type\":\"ADDED\",\"object\":{pod_11}}}\n"),
            "11:Running\n",
        ),
        (
            "first event ADDED recreated UID",
            format!("{{\"type\":\"ADDED\",\"object\":{pod_10_recreated}}}\n"),
            "10:Pending\n",
        ),
    ] {
        *watch_body.lock().unwrap() = stream;
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods/pod-a".to_owned()],
                watch_only: true,
                output: jp_output.clone(),
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect(label);
        assert_eq!(text_of(&out), expected, "{label}");
        let _ = std::mem::take(&mut *requests.lock().unwrap());
    }

    // Unversioned named --watch-only deduplicates identical ADDED and preserves changed ADDED.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_nov_pending}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_nov_running}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-nov".to_owned()],
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("unversioned named --watch-only dedup");
    assert_eq!(text_of(&out), ":Running\n");
    let _ = std::mem::take(&mut *requests.lock().unwrap());

    *watch_body.lock().unwrap() = format!("{{\"type\":\"ADDED\",\"object\":{pod_nov_running}}}\n");
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-nov".to_owned()],
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("unversioned named --watch-only preserves changed ADDED");
    assert_eq!(text_of(&out), ":Running\n");
    let _ = std::mem::take(&mut *requests.lock().unwrap());

    // 5. Named Table --watch-only: suppresses initial Table, ignores leading BOOKMARK,
    //    dedups synthetic Table ADDED, and renders header + row using retained columns on MODIFIED.
    let ev_tbl_added_no_cols = make_table(None, None, None, &row2("pod-a", "Pending", pod_10));
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{bookmark_10}}}\n{{\"type\":\"ADDED\",\"object\":{ev_tbl_added_no_cols}}}\n{{\"type\":\"MODIFIED\",\"object\":{ev_tbl_mod_no_cols}}}\n"
    );
    let mut tbl_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch_only: true,
            ..GetArgs::default()
        },
        &mut tbl_out,
    )
    .await
    .expect("named table --watch-only");
    let tbl_text = text_of(&tbl_out);
    let tbl_lines: Vec<&str> = tbl_text.lines().collect();
    assert_eq!(
        tbl_lines.len(),
        2,
        "header + MODIFIED row only: {tbl_lines:?}"
    );
    assert_eq!(
        tbl_lines[0].split_whitespace().collect::<Vec<_>>(),
        ["NAME", "STATUS"]
    );
    assert_eq!(
        tbl_lines[1].split_whitespace().collect::<Vec<_>>(),
        ["pod-a", "Running"]
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected initial GET + watch: {log:?}");
    assert!(
        target_has_query_param(&log[1], "watch=true")
            && target_has_query_param(&log[1], "resourceVersion=0")
            && target_has_query_param(&log[1], "fieldSelector=metadata.name%3Dpod-a"),
        "unexpected named table --watch-only URL: {log:?}"
    );

    // 6. Named 404 with --watch-only fails without opening watch; --ignore-not-found exits cleanly.
    let err = run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/missing".to_owned()],
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("named missing --watch-only must fail");
    assert!(err.to_string().contains("not found"), "{err}");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().all(|u| !target_has_query_param(u, "watch=true")),
        "named missing --watch-only must not open watch: {log:?}"
    );

    let mut ignored_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/missing".to_owned()],
            watch_only: true,
            ignore_not_found: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut ignored_out,
    )
    .await
    .expect("named missing --watch-only --ignore-not-found");
    assert!(ignored_out.is_empty());
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 1, "expected only initial GET: {log:?}");
    assert!(
        log.iter().all(|u| !target_has_query_param(u, "watch=true")),
        "named missing --watch-only --ignore-not-found must not open watch: {log:?}"
    );

    // 7. File-source (-f) named --watch-only matches initial GET, RV=0, dedup, and 404 handling.
    let tmp = TempDir::new("get-watch-only-source");
    let pod_file = tmp.path().join("pod.yaml");
    fs::write(
        &pod_file,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n",
    )
    .expect("write pod.yaml");
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{bookmark_10}}}\n{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n"
    );
    let mut src_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            filename: Some(pod_file),
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut src_out,
    )
    .await
    .expect("get -f pod.yaml --watch-only");
    assert_eq!(text_of(&src_out), "11:Running\n");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected initial GET + watch for -f: {log:?}");
    assert!(
        target_has_query_param(&log[1], "watch=true")
            && target_has_query_param(&log[1], "resourceVersion=0")
            && target_has_query_param(&log[1], "fieldSelector=metadata.name%3Dpod-a"),
        "unexpected -f --watch-only watch URL: {log:?}"
    );

    let missing_file = tmp.path().join("missing.yaml");
    fs::write(
        &missing_file,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: missing\n",
    )
    .expect("write missing.yaml");
    let err = run_get(
        &ctx,
        &GetArgs {
            filename: Some(missing_file.clone()),
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("-f missing --watch-only must fail");
    assert!(err.to_string().contains("not found"), "{err}");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().all(|u| !target_has_query_param(u, "watch=true")),
        "-f missing --watch-only must not open watch: {log:?}"
    );

    let mut src_missing_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            filename: Some(missing_file),
            watch_only: true,
            ignore_not_found: true,
            output: jp_output,
            ..GetArgs::default()
        },
        &mut src_missing_out,
    )
    .await
    .expect("-f missing --watch-only --ignore-not-found");
    assert!(src_missing_out.is_empty());
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(
        log.len(),
        1,
        "expected only initial GET for -f missing: {log:?}"
    );
    assert!(
        log.iter().all(|u| !target_has_query_param(u, "watch=true")),
        "-f missing --watch-only --ignore-not-found must not open watch: {log:?}"
    );

    handle.abort();
}
