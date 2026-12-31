//! List-to-watch resource versions and deduplication of initial events.

use super::*;

async fn start_watch_rv_mock(
    handler: impl Fn(&str, &str) -> String + Send + Sync + 'static,
) -> (
    CommandContext,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind watch rv mock");
    let addr = listener.local_addr().expect("watch rv mock addr");
    let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let requests_clone = Arc::clone(&requests);
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let requests_conn = Arc::clone(&requests_clone);
            let handler_conn = Arc::clone(&handler);
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let requests_req = Arc::clone(&requests_conn);
                    let handler_req = Arc::clone(&handler_conn);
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
                        requests_req.lock().unwrap().push(target.clone());
                        let body = handler_req(&target, &accept);
                        Ok::<_, Infallible>(json_response(200, body))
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
    .expect("watch rv mock client");
    let ctx = CommandContext::from_client_and_mapper(
        Some(client),
        kctl_discovery::RestMapper::builtin_offline(),
        "default",
    );
    (ctx, requests, handle)
}

#[tokio::test]
async fn get_watch_collection_hands_off_list_resource_version() {
    let pod_a = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"}}"#;
    let (ctx, requests, handle) = start_watch_rv_mock(move |target, _| {
        if target_has_query_param(target, "watch=true") {
            return String::new();
        }
        if target.starts_with("/api/v1/namespaces/empty/pods") {
            return r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"99"},"items":[]}"#.to_owned();
        }
        format!(
            r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"42"}},"items":[{pod_a}]}}"#
        )
    })
    .await;

    // 1. Single-page JSON list (-o name)
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("get pods -o name --watch");
    assert_eq!(text_of(&out).trim(), "pod/pod-a");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=42")
        }),
        "expected resourceVersion=42 on watch request: {log:?}"
    );

    // 2. Empty JSON list (-o name) still hands off list resourceVersion
    let mut empty_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty".to_owned()),
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut empty_out,
    )
    .await
    .expect("get empty pods -o name --watch");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=99")
        }),
        "expected resourceVersion=99 on empty list watch request: {log:?}"
    );

    // 3. JSONPath fast path (no sort-by) and JSONPath with sort-by
    for sort_by in [None, Some(".metadata.name".to_owned())] {
        let mut jp_out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                sort_by,
                output: OutputOptions {
                    format: OutputFormat::JsonPath("{.items[*].metadata.name}".to_owned()),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut jp_out,
        )
        .await
        .expect("get pods -o jsonpath --watch");
        assert_eq!(text_of(&jp_out), "pod-a");
        let log = std::mem::take(&mut *requests.lock().unwrap());
        assert!(
            log.iter().any(|url| {
                target_has_query_param(url, "watch=true")
                    && target_has_query_param(url, "resourceVersion=42")
            }),
            "expected resourceVersion=42 on jsonpath watch request: {log:?}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn get_watch_paginated_list_resource_version_handoff() {
    let pod_a = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"}}"#;
    let pod_b = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default","resourceVersion":"11"}}"#;
    let (ctx, requests, handle) = start_watch_rv_mock(move |target, _| {
        if target_has_query_param(target, "watch=true") {
            return String::new();
        }
        let is_page2 = target_has_query_param(target, "continue=tok1");
        if target.starts_with("/api/v1/namespaces/diff/pods") {
            if is_page2 {
                return format!(
                    r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"43"}},"items":[{pod_b}]}}"#
                );
            }
            return format!(
                r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"42","continue":"tok1"}},"items":[{pod_a}]}}"#
            );
        }
        if is_page2 {
            format!(
                r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"42"}},"items":[{pod_b}]}}"#
            )
        } else {
            format!(
                r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"42","continue":"tok1"}},"items":[{pod_a}]}}"#
            )
        }
    })
    .await;

    // 1. Consistent RV across paginated list (-o name and -o jsonpath)
    for format in [
        OutputFormat::Name,
        OutputFormat::JsonPath("{.items[*].metadata.name}".to_owned()),
    ] {
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                chunk_size: Some(1),
                watch: true,
                output: OutputOptions {
                    format,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect("paginated consistent rv watch");
        let log = std::mem::take(&mut *requests.lock().unwrap());
        assert!(
            log.iter()
                .any(|url| target_has_query_param(url, "continue=tok1")),
            "expected multi-page list: {log:?}"
        );
        assert!(
            log.iter().any(|url| {
                target_has_query_param(url, "watch=true")
                    && target_has_query_param(url, "resourceVersion=42")
                    && !url.contains("limit=")
                    && !url.contains("continue=")
            }),
            "expected consistent paginated resourceVersion=42 on watch: {log:?}"
        );
    }

    // 2. Diverging RV across paginated list omits resourceVersion (matching upstream cli-runtime)
    let mut diff_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("diff".to_owned()),
            chunk_size: Some(1),
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut diff_out,
    )
    .await
    .expect("paginated diverging rv watch");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    let watch_urls: Vec<&String> = log
        .iter()
        .filter(|url| target_has_query_param(url, "watch=true"))
        .collect();
    assert_eq!(watch_urls.len(), 1, "{log:?}");
    assert!(
        !watch_urls[0].contains("resourceVersion="),
        "diverging page RVs must omit resourceVersion on watch: {watch_urls:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn get_watch_server_table_resource_version_handoff() {
    let table_page = |rv: &str, cont: Option<&str>, row_name: Option<&str>| {
        let meta = match cont {
            Some(tok) => format!(r#"{{"resourceVersion":"{rv}","continue":"{tok}"}}"#),
            None => format!(r#"{{"resourceVersion":"{rv}"}}"#),
        };
        let rows = match row_name {
            Some(name) => format!(
                r#"[{{"cells":["{name}"],"object":{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"default","resourceVersion":"10"}}}}}}]"#
            ),
            None => "[]".to_owned(),
        };
        format!(
            r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{meta},"columnDefinitions":[{{"name":"Name","type":"string","format":"name","description":"","priority":0}}],"rows":{rows}}}"#
        )
    };
    let (ctx, requests, handle) = start_watch_rv_mock(move |target, _| {
        if target_has_query_param(target, "watch=true") {
            return String::new();
        }
        let is_page2 = target_has_query_param(target, "continue=tok1");
        if target.starts_with("/api/v1/namespaces/empty/pods") {
            return table_page("56", None, None);
        }
        if target.starts_with("/api/v1/namespaces/paged-same/pods") {
            return if is_page2 {
                table_page("55", None, Some("pod-b"))
            } else {
                table_page("55", Some("tok1"), Some("pod-a"))
            };
        }
        if target.starts_with("/api/v1/namespaces/paged-diff/pods") {
            return if is_page2 {
                table_page("56", None, Some("pod-b"))
            } else {
                table_page("55", Some("tok1"), Some("pod-a"))
            };
        }
        if target.starts_with("/api/v1/namespaces/sorted/pods") {
            return table_page("57", None, Some("pod-a"));
        }
        table_page("55", None, Some("pod-a"))
    })
    .await;

    // 1. Single-page Table (fast path)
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
    .expect("single-page table --watch");
    assert!(text_of(&out).contains("pod-a"));
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=55")
        }),
        "expected resourceVersion=55 on table watch: {log:?}"
    );

    // 2. Empty-rows Table (fast path)
    let mut empty_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty".to_owned()),
            ignore_not_found: true,
            watch: true,
            ..GetArgs::default()
        },
        &mut empty_out,
    )
    .await
    .expect("empty table --watch");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=56")
        }),
        "expected resourceVersion=56 on empty table watch: {log:?}"
    );

    // 3. Paginated Table with consistent RV
    let mut paged_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("paged-same".to_owned()),
            chunk_size: Some(1),
            watch: true,
            ..GetArgs::default()
        },
        &mut paged_out,
    )
    .await
    .expect("paginated consistent table --watch");
    let rendered = text_of(&paged_out);
    assert!(rendered.contains("pod-a") && rendered.contains("pod-b"));
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=55")
        }),
        "expected consistent paginated table resourceVersion=55 on watch: {log:?}"
    );

    // 4. Paginated Table with diverging RV omits resourceVersion
    let mut diff_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("paged-diff".to_owned()),
            chunk_size: Some(1),
            watch: true,
            ..GetArgs::default()
        },
        &mut diff_out,
    )
    .await
    .expect("paginated diverging table --watch");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    let watch_urls: Vec<&String> = log
        .iter()
        .filter(|url| target_has_query_param(url, "watch=true"))
        .collect();
    assert_eq!(watch_urls.len(), 1, "{log:?}");
    assert!(
        !watch_urls[0].contains("resourceVersion="),
        "diverging table page RVs must omit resourceVersion on watch: {watch_urls:?}"
    );

    // 5. Server Table with --sort-by (fetch_table_list path)
    let mut sorted_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("sorted".to_owned()),
            sort_by: Some(".metadata.name".to_owned()),
            watch: true,
            ..GetArgs::default()
        },
        &mut sorted_out,
    )
    .await
    .expect("sorted table --watch");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "resourceVersion=57")
        }),
        "expected resourceVersion=57 on sorted table watch: {log:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn get_watch_named_and_watch_only_preserve_startup_behavior() {
    let pod_a = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"}}"#;
    let (ctx, requests, handle) = start_watch_rv_mock(move |target, _| {
        if target_has_query_param(target, "watch=true") {
            return String::new();
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            return pod_a.to_owned();
        }
        format!(
            r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"77"}},"items":[{pod_a}]}}"#
        )
    })
    .await;

    // 1. Named --watch starts at resourceVersion=0 (not the object's resourceVersion)
    let mut named_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut named_out,
    )
    .await
    .expect("named pod --watch");
    assert_eq!(text_of(&named_out).trim(), "pod/pod-a");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    let watch_urls: Vec<&String> = log
        .iter()
        .filter(|url| target_has_query_param(url, "watch=true"))
        .collect();
    assert_eq!(watch_urls.len(), 1, "{log:?}");
    assert!(
        target_has_query_param(watch_urls[0], "fieldSelector=metadata.name%3Dpod-a"),
        "named watch must preserve name fieldSelector: {watch_urls:?}"
    );
    assert!(
        target_has_query_param(watch_urls[0], "resourceVersion=0"),
        "named watch must start from resourceVersion=0: {watch_urls:?}"
    );
    assert!(
        !target_has_query_param(watch_urls[0], "resourceVersion=10"),
        "named watch must not reuse object resourceVersion: {watch_urls:?}"
    );

    // 2. Collection --watch-only performs initial list with suppressed output and hands off RV=77
    let mut wo_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut wo_out,
    )
    .await
    .expect("collection --watch-only");
    assert!(
        wo_out.is_empty(),
        "collection --watch-only must suppress initial list output: {}",
        text_of(&wo_out)
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(
        log.len(),
        2,
        "collection --watch-only must perform initial list then watch: {log:?}"
    );
    assert!(
        !target_has_query_param(&log[0], "watch=true"),
        "first request must be initial list: {log:?}"
    );
    assert!(
        target_has_query_param(&log[1], "watch=true")
            && target_has_query_param(&log[1], "resourceVersion=77"),
        "--watch-only must hand off list resourceVersion=77: {log:?}"
    );

    handle.abort();
}

#[tokio::test]
async fn get_watch_named_startup_dedups_synthetic_added_without_suppressing_changes() {
    let pod_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-1","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_11 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-1","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_12 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-1","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;
    let pod_10_recreated = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","uid":"uid-2","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let bookmark_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"","namespace":"default","resourceVersion":"10"}}"#;
    let pod_nov_pending = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-nov","namespace":"default"},"status":{"phase":"Pending"}}"#;
    let pod_nov_running = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-nov","namespace":"default"},"status":{"phase":"Running"}}"#;
    let table_10 = format!(
        r#"{{"apiVersion":"meta.k8s.io/v1","kind":"Table","metadata":{{"resourceVersion":"10"}},"columnDefinitions":[{{"name":"Name","type":"string","format":"name","description":"","priority":0}},{{"name":"Status","type":"string","format":"","description":"","priority":0}}],"rows":[{{"cells":["pod-a","Pending"],"object":{pod_10}}}]}}"#
    );

    let watch_body: Arc<Mutex<String>> = Arc::new(Mutex::new(String::new()));
    let watch_body_srv = Arc::clone(&watch_body);
    let (ctx, requests, handle) = start_watch_status_mock(move |target, accept| {
        if target_has_query_param(target, "watch=true") {
            return (200, watch_body_srv.lock().unwrap().clone());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-nov") {
            return (200, pod_nov_pending.to_owned());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            if accept.contains("as=Table") {
                return (200, table_10.clone());
            }
            return (200, pod_10.to_owned());
        }
        (404, r#"{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}"#.to_owned())
    })
    .await;

    let jp_output = OutputOptions {
        format: OutputFormat::JsonPath("{.metadata.resourceVersion}:{.status.phase}\n".to_owned()),
        ..OutputOptions::default()
    };

    // 1. First synthetic ADDED (same RV/uid) is suppressed; subsequent MODIFIED and DELETED print.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n{{\"type\":\"DELETED\",\"object\":{pod_12}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("named watch synthetic ADDED dedup");
    assert_eq!(text_of(&out), "10:Pending\n11:Running\n12:Succeeded\n");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "fieldSelector=metadata.name%3Dpod-a")
                && target_has_query_param(url, "resourceVersion=0")
        }),
        "expected resourceVersion=0 on named watch: {log:?}"
    );

    // 2. Leading BOOKMARK must not consume synthetic ADDED dedup.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"BOOKMARK\",\"object\":{bookmark_10}}}\n{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("named watch bookmark before synthetic ADDED");
    assert_eq!(text_of(&out), "10:Pending\n11:Running\n");

    // 3. Only the first synthetic ADDED can be suppressed; a second ADDED prints.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("named watch suppresses at most one ADDED");
    assert_eq!(text_of(&out), "10:Pending\n10:Pending\n");

    // 4. First event with a newer RV (ADDED or MODIFIED) or DELETED or recreated UID is NOT suppressed.
    for (label, stream, expected) in [
        (
            "ADDED with newer RV",
            format!("{{\"type\":\"ADDED\",\"object\":{pod_11}}}\n"),
            "10:Pending\n11:Running\n",
        ),
        (
            "MODIFIED as first event",
            format!("{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n"),
            "10:Pending\n11:Running\n",
        ),
        (
            "DELETED as first event",
            format!("{{\"type\":\"DELETED\",\"object\":{pod_10}}}\n"),
            "10:Pending\n10:Pending\n",
        ),
        (
            "ADDED with different uid",
            format!("{{\"type\":\"ADDED\",\"object\":{pod_10_recreated}}}\n"),
            "10:Pending\n10:Pending\n",
        ),
    ] {
        *watch_body.lock().unwrap() = stream;
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods/pod-a".to_owned()],
                watch: true,
                output: jp_output.clone(),
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect(label);
        assert_eq!(text_of(&out), expected, "case: {label}");
    }

    // 5. Server-side Table initial GET still suppresses matching synthetic ADDED and prints MODIFIED.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n"
    );
    let mut table_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            ..GetArgs::default()
        },
        &mut table_out,
    )
    .await
    .expect("named table --watch");
    let table_text = text_of(&table_out);
    assert_eq!(
        table_text.matches("Pending").count(),
        1,
        "initial Pending row must not be duplicated by synthetic ADDED:\n{table_text}"
    );
    assert_eq!(
        table_text.matches("pod-a").count(),
        2,
        "expected initial Table row + one MODIFIED event (no duplicate synthetic ADDED):\n{table_text}"
    );

    // 6. Unversioned objects deduplicate identical ADDED and preserve changed ADDED.
    *watch_body.lock().unwrap() = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_nov_pending}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_nov_running}}}\n"
    );
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-nov".to_owned()],
            watch: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("unversioned named watch dedup");
    assert_eq!(text_of(&out), ":Pending\n:Running\n");

    *watch_body.lock().unwrap() = format!("{{\"type\":\"ADDED\",\"object\":{pod_nov_running}}}\n");
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-nov".to_owned()],
            watch: true,
            output: jp_output,
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("unversioned named watch preserves changed ADDED");
    assert_eq!(text_of(&out), ":Pending\n:Running\n");

    handle.abort();
}

#[tokio::test]
async fn get_watch_named_watch_only_and_not_found_startup_parity() {
    let pod_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_11 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let watch_stream = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_10}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_11}}}\n"
    );
    let not_found_body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"pods \"missing\" not found","reason":"NotFound","code":404}"#;

    let (ctx, requests, handle) = start_watch_status_mock(move |target, _| {
        if target_has_query_param(target, "watch=true") {
            return (200, watch_stream.clone());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            return (200, pod_10.to_owned());
        }
        (404, not_found_body.to_owned())
    })
    .await;

    let jp_output = OutputOptions {
        format: OutputFormat::JsonPath("{.metadata.resourceVersion}:{.status.phase}\n".to_owned()),
        ..OutputOptions::default()
    };

    // 1. Named --watch-only performs initial GET with suppressed output, starts watch at RV=0,
    //    dedups the synthetic initial ADDED, and emits subsequent updates.
    let mut wo_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch_only: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut wo_out,
    )
    .await
    .expect("named --watch-only");
    assert_eq!(text_of(&wo_out), "11:Running\n");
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

    // 2. Named not-found with --watch fails before opening a watch stream.
    let mut err_out = Vec::new();
    let err = run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/missing".to_owned()],
            watch: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut err_out,
    )
    .await
    .expect_err("named missing --watch must fail");
    assert!(err.to_string().contains("not found"), "{err}");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter()
            .all(|url| !target_has_query_param(url, "watch=true")),
        "named missing --watch must not open a watch stream: {log:?}"
    );

    // 3. Named not-found with --watch --ignore-not-found succeeds silently and does NOT open watch.
    let mut ignored_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/missing".to_owned()],
            watch: true,
            ignore_not_found: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut ignored_out,
    )
    .await
    .expect("named missing --watch --ignore-not-found");
    assert!(
        ignored_out.is_empty(),
        "expected no output: {}",
        text_of(&ignored_out)
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 1, "expected only initial GET: {log:?}");
    assert!(
        log.iter()
            .all(|url| !target_has_query_param(url, "watch=true")),
        "named missing --watch --ignore-not-found must not open watch: {log:?}"
    );

    // 4. File-source (`-f`) named --watch matches resourceVersion=0 + synthetic ADDED dedup,
    //    and `-f` missing with --ignore-not-found does not open a watch stream.
    let tmp = TempDir::new("get-watch-named-source");
    let pod_file = tmp.path().join("pod.yaml");
    fs::write(
        &pod_file,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n",
    )
    .expect("write pod.yaml");
    let mut src_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            filename: Some(pod_file),
            watch: true,
            output: jp_output.clone(),
            ..GetArgs::default()
        },
        &mut src_out,
    )
    .await
    .expect("get -f pod.yaml --watch");
    assert_eq!(text_of(&src_out), "10:Pending\n11:Running\n");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter().any(|url| {
            target_has_query_param(url, "watch=true")
                && target_has_query_param(url, "fieldSelector=metadata.name%3Dpod-a")
                && target_has_query_param(url, "resourceVersion=0")
        }),
        "expected resourceVersion=0 on -f named watch: {log:?}"
    );

    let missing_file = tmp.path().join("missing.yaml");
    fs::write(
        &missing_file,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: missing\n",
    )
    .expect("write missing.yaml");
    let mut src_missing_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            filename: Some(missing_file),
            watch: true,
            ignore_not_found: true,
            output: jp_output,
            ..GetArgs::default()
        },
        &mut src_missing_out,
    )
    .await
    .expect("get -f missing.yaml --watch --ignore-not-found");
    assert!(src_missing_out.is_empty());
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert!(
        log.iter()
            .all(|url| !target_has_query_param(url, "watch=true")),
        "-f missing --watch --ignore-not-found must not open watch: {log:?}"
    );

    handle.abort();
}
