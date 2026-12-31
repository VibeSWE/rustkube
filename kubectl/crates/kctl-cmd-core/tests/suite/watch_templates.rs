//! Template lifetime and custom column headers across stream events.

use super::*;

#[tokio::test]
async fn get_watch_only_invalid_template_fails_before_empty_watch_stream() {
    let pod_10 = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let empty_list =
        r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"10"},"items":[]}"#;
    let non_empty_list = format!(
        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"10"}},"items":[{pod_10}]}}"#
    );
    let not_found_body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"pods \"missing\" not found","reason":"NotFound","code":404}"#;

    let list_body = Arc::new(Mutex::new(empty_list.to_owned()));
    let list_body_srv = Arc::clone(&list_body);

    let (ctx, requests, handle) = start_watch_status_mock(move |target, _accept| {
        if target_has_query_param(target, "watch=true") {
            return (200, String::new());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/missing") {
            return (404, not_found_body.to_owned());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            return (200, pod_10.to_owned());
        }
        if target.starts_with("/api/v1/namespaces/default/pods") {
            return (200, list_body_srv.lock().unwrap().clone());
        }
        (404, not_found_body.to_owned())
    })
    .await;

    let tmp = TempDir::new("get-watch-only-invalid-template");
    let bad_jp_file = tmp.path().join("bad.jp");
    fs::write(&bad_jp_file, "{.metadata.name").expect("write bad.jp");
    let bad_gt_file = tmp.path().join("bad.gt");
    fs::write(&bad_gt_file, "{{.metadata.name").expect("write bad.gt");
    let bad_cc_file = tmp.path().join("bad.cc");
    fs::write(&bad_cc_file, "NAME\n{.metadata.name\n").expect("write bad.cc");
    let missing_file = tmp.path().join("does-not-exist");
    let pod_file = tmp.path().join("pod.yaml");
    fs::write(
        &pod_file,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n",
    )
    .expect("write pod.yaml");

    let invalid_formats = [
        (
            "jsonpath",
            OutputFormat::JsonPath("{.metadata.name".to_owned()),
        ),
        (
            "jsonpath-as-json",
            OutputFormat::JsonPathAsJson("{.metadata.name".to_owned()),
        ),
        ("jsonpath-file", OutputFormat::JsonPathFile(bad_jp_file)),
        (
            "missing-jsonpath-file",
            OutputFormat::JsonPathFile(missing_file.clone()),
        ),
        (
            "go-template",
            OutputFormat::GoTemplate("{{.metadata.name".to_owned()),
        ),
        (
            "go-template-file",
            OutputFormat::GoTemplateFile(bad_gt_file),
        ),
        (
            "missing-go-template-file",
            OutputFormat::GoTemplateFile(missing_file.clone()),
        ),
        (
            "custom-columns",
            OutputFormat::CustomColumns("NAME:{.metadata.name".to_owned()),
        ),
        (
            "custom-columns-file",
            OutputFormat::CustomColumnsFile(bad_cc_file),
        ),
        (
            "missing-custom-columns-file",
            OutputFormat::CustomColumnsFile(missing_file),
        ),
    ];

    // 1. Collection --watch-only with invalid template/query/columns fails before opening watch.
    for (label, format) in &invalid_formats {
        let mut out = Vec::new();
        let err = run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_err();
        assert!(!err.to_string().is_empty(), "{label}: empty error");
        assert!(
            out.is_empty(),
            "{label}: unexpected stdout: {}",
            text_of(&out)
        );
        let log = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(log.len(), 1, "{label}: expected only initial list: {log:?}");
        assert!(
            log.iter().all(|u| !target_has_query_param(u, "watch=true")),
            "{label}: must not open watch stream: {log:?}"
        );
    }

    // 2. Named --watch-only, -f --watch-only, --watch-only --output-watch-events, and empty-list
    //    --watch --output-watch-events all fail before opening watch on invalid jsonpath/go-template.
    let core_invalid = [
        (
            "jsonpath",
            OutputFormat::JsonPath("{.metadata.name".to_owned()),
        ),
        (
            "go-template",
            OutputFormat::GoTemplate("{{.metadata.name".to_owned()),
        ),
    ];
    for (label, format) in &core_invalid {
        let output = OutputOptions {
            format: format.clone(),
            ..OutputOptions::default()
        };
        let cases = [
            (
                "named --watch-only",
                GetArgs {
                    resources: vec!["pods/pod-a".to_owned()],
                    watch_only: true,
                    output: output.clone(),
                    ..GetArgs::default()
                },
            ),
            (
                "-f --watch-only",
                GetArgs {
                    filename: Some(pod_file.clone()),
                    watch_only: true,
                    output: output.clone(),
                    ..GetArgs::default()
                },
            ),
            (
                "collection --watch-only --output-watch-events",
                GetArgs {
                    resources: vec!["pods".to_owned()],
                    watch_only: true,
                    output_watch_events: true,
                    output: output.clone(),
                    ..GetArgs::default()
                },
            ),
            (
                "collection --watch --output-watch-events empty list",
                GetArgs {
                    resources: vec!["pods".to_owned()],
                    watch: true,
                    output_watch_events: true,
                    output: output.clone(),
                    ..GetArgs::default()
                },
            ),
        ];
        for (case_name, args) in cases {
            let mut out = Vec::new();
            let err = run_get(&ctx, &args, &mut out).await.unwrap_err();
            assert!(
                !err.to_string().is_empty(),
                "{case_name} {label}: empty error"
            );
            assert!(out.is_empty(), "{case_name} {label}: unexpected stdout");
            let log = std::mem::take(&mut *requests.lock().unwrap());
            assert_eq!(
                log.len(),
                1,
                "{case_name} {label}: expected 1 request: {log:?}"
            );
            assert!(
                log.iter().all(|u| !target_has_query_param(u, "watch=true")),
                "{case_name} {label}: must not open watch: {log:?}"
            );
        }
    }

    // 3. Named missing --watch-only with invalid jsonpath preserves NotFound / --ignore-not-found
    //    precedence matching upstream kubectl.
    let bad_jp = OutputOptions {
        format: OutputFormat::JsonPath("{.metadata.name".to_owned()),
        ..OutputOptions::default()
    };
    let err = run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/missing".to_owned()],
            watch_only: true,
            output: bad_jp.clone(),
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("named missing --watch-only must fail with NotFound");
    assert!(err.to_string().contains("not found"), "{err}");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 1, "expected only initial GET: {log:?}");

    let mut ignored_out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/missing".to_owned()],
            watch_only: true,
            ignore_not_found: true,
            output: bad_jp,
            ..GetArgs::default()
        },
        &mut ignored_out,
    )
    .await
    .expect("named missing --watch-only --ignore-not-found exits cleanly");
    assert!(ignored_out.is_empty());
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 1, "expected only initial GET: {log:?}");

    // 4. Control: valid templates with missing keys (allow_missing_template_keys=false) still
    //    succeed on an empty watch stream even when the suppressed initial list is non-empty.
    *list_body.lock().unwrap() = non_empty_list;
    for (label, format) in [
        (
            "jsonpath",
            OutputFormat::JsonPath("{.metadata.nope}".to_owned()),
        ),
        (
            "go-template",
            OutputFormat::GoTemplate("{{.metadata.nope}}".to_owned()),
        ),
    ] {
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output: OutputOptions {
                    format,
                    allow_missing_template_keys: false,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|err| panic!("valid {label} on empty watch stream must succeed: {err}"));
        assert!(out.is_empty(), "{label}: expected empty stdout");
        let log = std::mem::take(&mut *requests.lock().unwrap());
        assert_eq!(log.len(), 2, "{label}: expected list + watch: {log:?}");
        assert!(
            target_has_query_param(&log[1], "watch=true")
                && target_has_query_param(&log[1], "resourceVersion=10"),
            "{label}: unexpected watch URL: {log:?}"
        );
    }

    handle.abort();
}

#[tokio::test]
async fn get_watch_template_file_read_once_when_changed_or_deleted_after_stream_starts() {
    let pod_a_pending = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_a_running = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_a_done = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;
    let pod_b = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_c = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-c","namespace":"default","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;
    let list_body = format!(
        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"10"}},"items":[{pod_a_pending}]}}"#
    );
    let collection_watch_body = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_b}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_c}}}\n"
    );
    let named_watch_body = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_a_pending}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_a_running}}}\n{{\"type\":\"DELETED\",\"object\":{pod_a_done}}}\n"
    );

    enum OnWatchStart {
        Overwrite(PathBuf, String),
        Remove(PathBuf),
    }

    let hook: Arc<Mutex<Option<OnWatchStart>>> = Arc::new(Mutex::new(None));
    let hook_srv = Arc::clone(&hook);
    let list_body_srv = list_body.clone();
    let collection_watch_srv = collection_watch_body.clone();
    let named_watch_srv = named_watch_body.clone();

    let (ctx, requests, handle) = start_watch_status_mock(move |target, _accept| {
        if target_has_query_param(target, "watch=true") {
            if let Some(action) = hook_srv.lock().unwrap().take() {
                match action {
                    OnWatchStart::Overwrite(path, content) => {
                        fs::write(path, content).expect("overwrite template file on watch start");
                    }
                    OnWatchStart::Remove(path) => {
                        fs::remove_file(path).expect("remove template file on watch start");
                    }
                }
            }
            if target_has_query_param(target, "fieldSelector=metadata.name%3Dpod-a") {
                return (200, named_watch_srv.clone());
            }
            return (200, collection_watch_srv.clone());
        }
        if target.starts_with("/api/v1/namespaces/default/pods/pod-a") {
            return (200, pod_a_pending.to_owned());
        }
        if target.starts_with("/api/v1/namespaces/default/pods") {
            return (200, list_body_srv.clone());
        }
        (404, String::new())
    })
    .await;

    let tmp = TempDir::new("get-watch-template-file-once");
    let pod_file = tmp.path().join("pod.yaml");
    fs::write(
        &pod_file,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n",
    )
    .expect("write pod.yaml");

    // 1. Named --watch with jsonpath-file overwritten after watch stream starts.
    let jp_named = tmp.path().join("named.jp");
    fs::write(&jp_named, "{.metadata.name}:{.status.phase}{\"\\n\"}").expect("write named.jp");
    *hook.lock().unwrap() = Some(OnWatchStart::Overwrite(
        jp_named.clone(),
        "CHANGED\n".to_owned(),
    ));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output: OutputOptions {
                format: OutputFormat::JsonPathFile(jp_named.clone()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("named --watch jsonpath-file");
    assert_eq!(
        text_of(&out),
        "pod-a:Pending\npod-a:Running\npod-a:Succeeded\n"
    );
    assert_eq!(
        fs::read_to_string(&jp_named).expect("read mutated named.jp"),
        "CHANGED\n"
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected get + watch: {log:?}");

    // 2. Collection --watch-only with jsonpath-file deleted after watch stream starts.
    let jp_deleted = tmp.path().join("deleted.jp");
    fs::write(&jp_deleted, "{.metadata.name}{\"\\n\"}").expect("write deleted.jp");
    *hook.lock().unwrap() = Some(OnWatchStart::Remove(jp_deleted.clone()));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output: OutputOptions {
                format: OutputFormat::JsonPathFile(jp_deleted.clone()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection --watch-only jsonpath-file");
    assert_eq!(text_of(&out), "pod-b\npod-c\n");
    assert!(!jp_deleted.exists(), "deleted.jp should be removed");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected list + watch: {log:?}");

    // 3. Collection --watch --output-watch-events with go-template-file corrupted after stream starts.
    let gt_changed = tmp.path().join("changed.gt");
    fs::write(
        &gt_changed,
        "{{.type}}:{{.object.metadata.name}}{{\"\\n\"}}",
    )
    .expect("write changed.gt");
    *hook.lock().unwrap() = Some(OnWatchStart::Overwrite(
        gt_changed.clone(),
        "{{.broken".to_owned(),
    ));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::GoTemplateFile(gt_changed.clone()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection --watch --output-watch-events go-template-file");
    assert_eq!(text_of(&out), "ADDED:pod-a\nADDED:pod-b\nMODIFIED:pod-c\n");
    assert_eq!(
        fs::read_to_string(&gt_changed).expect("read corrupted changed.gt"),
        "{{.broken"
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected list + watch: {log:?}");

    // 4. Collection --watch-only --output-watch-events with go-template-file deleted after stream starts.
    let gt_deleted = tmp.path().join("deleted.gt");
    fs::write(
        &gt_deleted,
        "{{.type}}:{{.object.metadata.name}}{{\"\\n\"}}",
    )
    .expect("write deleted.gt");
    *hook.lock().unwrap() = Some(OnWatchStart::Remove(gt_deleted.clone()));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::GoTemplateFile(gt_deleted.clone()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection --watch-only --output-watch-events go-template-file");
    assert_eq!(text_of(&out), "ADDED:pod-b\nMODIFIED:pod-c\n");
    assert!(!gt_deleted.exists(), "deleted.gt should be removed");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected list + watch: {log:?}");

    // 5. -f --watch with go-template-file deleted after stream starts.
    let gt_file_src = tmp.path().join("file-src.gt");
    fs::write(
        &gt_file_src,
        "{{.metadata.name}}={{.status.phase}}{{\"\\n\"}}",
    )
    .expect("write file-src.gt");
    *hook.lock().unwrap() = Some(OnWatchStart::Remove(gt_file_src.clone()));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            filename: Some(pod_file),
            watch: true,
            output: OutputOptions {
                format: OutputFormat::GoTemplateFile(gt_file_src.clone()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("-f --watch go-template-file");
    assert_eq!(
        text_of(&out),
        "pod-a=Pending\npod-a=Running\npod-a=Succeeded\n"
    );
    assert!(!gt_file_src.exists(), "file-src.gt should be removed");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected get + watch: {log:?}");

    // 6. Collection --watch-only with custom-columns-file (comments + multiline) deleted after stream starts.
    let cc_deleted = tmp.path().join("deleted.cc");
    fs::write(
        &cc_deleted,
        "# pod columns\nNAME:.metadata.name\nPHASE:.status.phase # phase\n",
    )
    .expect("write deleted.cc");
    *hook.lock().unwrap() = Some(OnWatchStart::Remove(cc_deleted.clone()));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output: OutputOptions {
                format: OutputFormat::CustomColumnsFile(cc_deleted.clone()),
                no_headers: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection --watch-only custom-columns-file deleted");
    assert_eq!(text_of(&out), "pod-b   Running\npod-c   Succeeded\n");
    assert!(!cc_deleted.exists(), "deleted.cc should be removed");
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected list + watch: {log:?}");

    // 7. Collection --watch-only with custom-columns-file corrupted after stream starts.
    let cc_corrupted = tmp.path().join("corrupted.cc");
    fs::write(
        &cc_corrupted,
        "# pod columns\nNAME:.metadata.name\nPHASE:.status.phase\n",
    )
    .expect("write corrupted.cc");
    *hook.lock().unwrap() = Some(OnWatchStart::Overwrite(
        cc_corrupted.clone(),
        "BROKEN_NO_COLON\n".to_owned(),
    ));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output: OutputOptions {
                format: OutputFormat::CustomColumnsFile(cc_corrupted.clone()),
                no_headers: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection --watch-only custom-columns-file corrupted");
    assert_eq!(text_of(&out), "pod-b   Running\npod-c   Succeeded\n");
    assert_eq!(
        fs::read_to_string(&cc_corrupted).expect("read corrupted.cc"),
        "BROKEN_NO_COLON\n"
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected list + watch: {log:?}");

    // 8. Collection --watch-only --output-watch-events with custom-columns-file deleted after stream starts.
    let cc_events_deleted = tmp.path().join("events-deleted.cc");
    fs::write(
        &cc_events_deleted,
        "# watch events\nTYPE:.type\nNAME:.object.metadata.name\n",
    )
    .expect("write events-deleted.cc");
    *hook.lock().unwrap() = Some(OnWatchStart::Remove(cc_events_deleted.clone()));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            watch_only: true,
            output_watch_events: true,
            output: OutputOptions {
                format: OutputFormat::CustomColumnsFile(cc_events_deleted.clone()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("collection --watch-only --output-watch-events custom-columns-file deleted");
    assert_eq!(
        text_of(&out),
        "TYPE    NAME\nADDED   pod-b\nMODIFIED   pod-c\n"
    );
    assert!(
        !cc_events_deleted.exists(),
        "events-deleted.cc should be removed"
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected list + watch: {log:?}");

    // 9. Named --watch with custom-columns-file overwritten after stream starts.
    let cc_named = tmp.path().join("named.cc");
    fs::write(&cc_named, "NAME:.metadata.name\nPHASE:.status.phase\n").expect("write named.cc");
    *hook.lock().unwrap() = Some(OnWatchStart::Overwrite(
        cc_named.clone(),
        "OTHER:.metadata.namespace\n".to_owned(),
    ));
    let mut out = Vec::new();
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods/pod-a".to_owned()],
            watch: true,
            output: OutputOptions {
                format: OutputFormat::CustomColumnsFile(cc_named.clone()),
                no_headers: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("named --watch custom-columns-file overwritten");
    assert_eq!(
        text_of(&out),
        "pod-a   Pending\npod-a   Running\npod-a   Succeeded\n"
    );
    assert_eq!(
        fs::read_to_string(&cc_named).expect("read overwritten named.cc"),
        "OTHER:.metadata.namespace\n"
    );
    let log = std::mem::take(&mut *requests.lock().unwrap());
    assert_eq!(log.len(), 2, "expected get + watch: {log:?}");

    handle.abort();
}

#[tokio::test]
async fn get_watch_custom_columns_headers_once() {
    let pod_a_pending = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"10"},"status":{"phase":"Pending"}}"#;
    let pod_a_running = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_a_done = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-a","namespace":"default","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;
    let pod_b = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-b","namespace":"default","resourceVersion":"11"},"status":{"phase":"Running"}}"#;
    let pod_c = r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-c","namespace":"default","resourceVersion":"12"},"status":{"phase":"Succeeded"}}"#;

    let non_empty_list = format!(
        r#"{{"apiVersion":"v1","kind":"PodList","metadata":{{"resourceVersion":"10"}},"items":[{pod_a_pending}]}}"#
    );
    let empty_list =
        r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"10"},"items":[]}"#
            .to_owned();
    let collection_watch_body = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_b}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_c}}}\n"
    );
    let named_watch_body = format!(
        "{{\"type\":\"ADDED\",\"object\":{pod_a_pending}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_a_running}}}\n{{\"type\":\"MODIFIED\",\"object\":{pod_a_done}}}\n"
    );

    let list_body = Arc::new(Mutex::new(non_empty_list.clone()));
    let watch_body = Arc::new(Mutex::new(collection_watch_body.clone()));
    let list_srv = Arc::clone(&list_body);
    let watch_srv = Arc::clone(&watch_body);
    let named_watch_srv = named_watch_body.clone();
    let pod_a_srv = pod_a_pending.to_owned();

    let (ctx, _requests, handle) = start_watch_status_mock(move |target, _accept| {
        if target_has_query_param(target, "watch=true") {
            if target.contains("fieldSelector=metadata.name%3Dpod-a") {
                return (200, named_watch_srv.clone());
            }
            return (200, watch_srv.lock().unwrap().clone());
        }
        if target.contains("/pods/pod-a") {
            return (200, pod_a_srv.clone());
        }
        (200, list_srv.lock().unwrap().clone())
    })
    .await;

    let tmp = TempDir::new("get-watch-custom-columns-headers");
    let cc_file = tmp.path().join("pods.cc");
    fs::write(&cc_file, "NAME:.metadata.name\nPHASE:.status.phase\n").expect("write pods.cc");
    let cc_events_file = tmp.path().join("events.cc");
    fs::write(
        &cc_events_file,
        "TYPE:.type\nNAME:.object.metadata.name\nPHASE:.object.status.phase\n",
    )
    .expect("write events.cc");
    let manifest = tmp.path().join("pod-a.yaml");
    fs::write(
        &manifest,
        "apiVersion: v1\nkind: Pod\nmetadata:\n  name: pod-a\n  namespace: default\n",
    )
    .expect("write pod-a.yaml");

    let pod_formats = [
        (
            "custom-columns",
            OutputFormat::CustomColumns("NAME:.metadata.name,PHASE:.status.phase".to_owned()),
        ),
        (
            "custom-columns-file",
            OutputFormat::CustomColumnsFile(cc_file.clone()),
        ),
    ];
    let event_formats = [
        (
            "custom-columns",
            OutputFormat::CustomColumns(
                "TYPE:.type,NAME:.object.metadata.name,PHASE:.object.status.phase".to_owned(),
            ),
        ),
        (
            "custom-columns-file",
            OutputFormat::CustomColumnsFile(cc_events_file.clone()),
        ),
    ];

    for (label, format) in &pod_formats {
        // 1. Collection --watch (non-empty initial list + 2 watch events): header printed once.
        *list_body.lock().unwrap() = non_empty_list.clone();
        *watch_body.lock().unwrap() = collection_watch_body.clone();
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} collection --watch: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{label} collection --watch: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("NAME") && l.contains("PHASE"))
                .count(),
            1,
            "{label} collection --watch header must appear once: {lines:?}"
        );
        assert!(
            lines[0].contains("NAME") && lines[0].contains("PHASE"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("pod-a") && lines[1].contains("Pending"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("pod-b") && lines[2].contains("Running"),
            "{lines:?}"
        );
        assert!(
            lines[3].contains("pod-c") && lines[3].contains("Succeeded"),
            "{lines:?}"
        );

        // 2. Collection --watch --no-headers: no headers anywhere.
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output: OutputOptions {
                    format: format.clone(),
                    no_headers: true,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} collection --watch --no-headers: {e}"));
        assert_eq!(
            text_of(&out),
            "pod-a   Pending\npod-b   Running\npod-c   Succeeded\n",
            "{label} collection --watch --no-headers"
        );

        // 3. Collection --watch with empty initial list + 2 watch events: header printed once on first event.
        *list_body.lock().unwrap() = empty_list.clone();
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} collection --watch empty initial: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{label} empty initial --watch: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("NAME") && l.contains("PHASE"))
                .count(),
            1,
            "{label} empty initial --watch header must appear once: {lines:?}"
        );
        assert!(
            lines[0].contains("NAME") && lines[0].contains("PHASE"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("pod-b") && lines[1].contains("Running"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("pod-c") && lines[2].contains("Succeeded"),
            "{lines:?}"
        );

        // 4. Collection --watch with empty initial list + empty watch stream: no output.
        *watch_body.lock().unwrap() = String::new();
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} empty initial + empty stream: {e}"));
        assert!(
            out.is_empty(),
            "{label} expected empty output, got {:?}",
            text_of(&out)
        );

        // 5. Collection --watch-only + 2 watch events: header printed once on first event.
        *list_body.lock().unwrap() = non_empty_list.clone();
        *watch_body.lock().unwrap() = collection_watch_body.clone();
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} collection --watch-only: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{label} collection --watch-only: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("NAME") && l.contains("PHASE"))
                .count(),
            1,
            "{label} collection --watch-only header must appear once: {lines:?}"
        );
        assert!(
            lines[0].contains("NAME") && lines[0].contains("PHASE"),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("pod-b") && lines[1].contains("Running"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("pod-c") && lines[2].contains("Succeeded"),
            "{lines:?}"
        );

        // 6. Collection --watch-only --no-headers: no headers anywhere.
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output: OutputOptions {
                    format: format.clone(),
                    no_headers: true,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} collection --watch-only --no-headers: {e}"));
        assert_eq!(
            text_of(&out),
            "pod-b   Running\npod-c   Succeeded\n",
            "{label} collection --watch-only --no-headers"
        );

        // 7. Named --watch (initial object + deduplicated ADDED + 2 MODIFIED events): header once.
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods/pod-a".to_owned()],
                watch: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} named --watch: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{label} named --watch: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("NAME") && l.contains("PHASE"))
                .count(),
            1,
            "{label} named --watch header must appear once: {lines:?}"
        );
        assert!(
            lines[1].contains("pod-a") && lines[1].contains("Pending"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("pod-a") && lines[2].contains("Running"),
            "{lines:?}"
        );
        assert!(
            lines[3].contains("pod-a") && lines[3].contains("Succeeded"),
            "{lines:?}"
        );

        // 8. Named --watch-only (deduplicated ADDED + 2 MODIFIED events): header once on first emitted event.
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods/pod-a".to_owned()],
                watch_only: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} named --watch-only: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 3, "{label} named --watch-only: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("NAME") && l.contains("PHASE"))
                .count(),
            1,
            "{label} named --watch-only header must appear once: {lines:?}"
        );
        assert!(
            lines[1].contains("pod-a") && lines[1].contains("Running"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("pod-a") && lines[2].contains("Succeeded"),
            "{lines:?}"
        );

        // 9. -f --watch: header printed once across initial object and watch events.
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                filename: Some(manifest.clone()),
                watch: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} -f --watch: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4, "{label} -f --watch: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("NAME") && l.contains("PHASE"))
                .count(),
            1,
            "{label} -f --watch header must appear once: {lines:?}"
        );
    }

    // 10. --output-watch-events with --watch, --watch-only, empty initial list, and --no-headers.
    for (label, format) in &event_formats {
        *list_body.lock().unwrap() = non_empty_list.clone();
        *watch_body.lock().unwrap() = collection_watch_body.clone();
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output_watch_events: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} --watch --output-watch-events: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            4,
            "{label} --watch --output-watch-events: {lines:?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("TYPE") && l.contains("NAME"))
                .count(),
            1,
            "{label} --watch --output-watch-events header once: {lines:?}"
        );
        assert!(
            lines[1].contains("ADDED") && lines[1].contains("pod-a"),
            "{lines:?}"
        );
        assert!(
            lines[2].contains("ADDED") && lines[2].contains("pod-b"),
            "{lines:?}"
        );
        assert!(
            lines[3].contains("MODIFIED") && lines[3].contains("pod-c"),
            "{lines:?}"
        );

        // --watch --output-watch-events --no-headers
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch: true,
                output_watch_events: true,
                output: OutputOptions {
                    format: format.clone(),
                    no_headers: true,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} --watch --output-watch-events --no-headers: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "{label} --watch --output-watch-events --no-headers: {lines:?}"
        );
        assert!(!text.contains("TYPE"), "{label} unexpected header: {text}");

        // --watch-only --output-watch-events (with and without --no-headers)
        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output_watch_events: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} --watch-only --output-watch-events: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            3,
            "{label} --watch-only --output-watch-events: {lines:?}"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("TYPE") && l.contains("NAME"))
                .count(),
            1,
            "{label} --watch-only --output-watch-events header once: {lines:?}"
        );

        let mut out = Vec::new();
        run_get(
            &ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                watch_only: true,
                output_watch_events: true,
                output: OutputOptions {
                    format: format.clone(),
                    no_headers: true,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .unwrap_or_else(|e| panic!("{label} --watch-only --output-watch-events --no-headers: {e}"));
        let text = text_of(&out);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "{label} --watch-only --output-watch-events --no-headers: {lines:?}"
        );
        assert!(!text.contains("TYPE"), "{label} unexpected header: {text}");
    }

    handle.abort();
}
