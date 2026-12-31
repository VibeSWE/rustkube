//! Discovery, list pagination, and column selection.

use super::*;

#[tokio::test]
async fn api_resources_verbs_categories_sort_by_and_wide_categories() {
    let ctx = CommandContext::offline("default");

    let mut cat_out = Vec::new();
    run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            categories: vec!["all".to_owned()],
            output: ApiResourcesFormat::Name,
            ..ApiResourcesArgs::default()
        },
        &mut cat_out,
    )
    .expect("api-resources --categories=all");
    let cat_text = text_of(&cat_out);
    let cat_lines: Vec<&str> = cat_text.lines().collect();
    assert!(cat_lines.contains(&"pods"), "{cat_lines:?}");
    assert!(cat_lines.contains(&"deployments.apps"), "{cat_lines:?}");
    assert!(!cat_lines.contains(&"configmaps"), "{cat_lines:?}");
    assert!(!cat_lines.contains(&"nodes"), "{cat_lines:?}");

    let mut verbs_out = Vec::new();
    run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            verbs: vec!["list".to_owned(), "watch".to_owned()],
            output: ApiResourcesFormat::Name,
            ..ApiResourcesArgs::default()
        },
        &mut verbs_out,
    )
    .expect("api-resources --verbs=list,watch");
    assert!(text_of(&verbs_out).lines().any(|line| line == "pods"));

    let mut missing_verb_out = Vec::new();
    run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            verbs: vec!["list".to_owned(), "nonexistent-verb".to_owned()],
            output: ApiResourcesFormat::Name,
            ..ApiResourcesArgs::default()
        },
        &mut missing_verb_out,
    )
    .expect("api-resources AND semantics for --verbs");
    assert!(text_of(&missing_verb_out).is_empty());

    let mut sorted_name_out = Vec::new();
    run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            sort_by: Some("name".to_owned()),
            no_headers: true,
            ..ApiResourcesArgs::default()
        },
        &mut sorted_name_out,
    )
    .expect("api-resources --sort-by=name");
    let sorted_name_text = text_of(&sorted_name_out);
    let sorted_names: Vec<&str> = sorted_name_text
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    assert!(sorted_names.len() > 5);
    assert!(
        sorted_names.windows(2).all(|pair| pair[0] <= pair[1]),
        "expected name order: {sorted_names:?}"
    );

    let mut sorted_kind_out = Vec::new();
    run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            sort_by: Some("kind".to_owned()),
            no_headers: true,
            ..ApiResourcesArgs::default()
        },
        &mut sorted_kind_out,
    )
    .expect("api-resources --sort-by=kind");
    let sorted_kind_text = text_of(&sorted_kind_out);
    let sorted_kinds: Vec<&str> = sorted_kind_text
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        .collect();
    assert!(sorted_kinds.len() > 5);
    assert!(
        sorted_kinds.windows(2).all(|pair| pair[0] <= pair[1]),
        "expected kind order: {sorted_kinds:?}"
    );

    let sort_err = run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            sort_by: Some("group".to_owned()),
            ..ApiResourcesArgs::default()
        },
        &mut Vec::new(),
    )
    .expect_err("invalid --sort-by must fail");
    assert_eq!(sort_err.kind(), CmdErrorKind::Usage);
    assert!(
        sort_err
            .to_string()
            .contains("--sort-by accepts only name or kind"),
        "{sort_err}"
    );

    let mut wide_out = Vec::new();
    run_api_resources(
        &ctx,
        &ApiResourcesArgs {
            categories: vec!["all".to_owned()],
            output: ApiResourcesFormat::Wide,
            ..ApiResourcesArgs::default()
        },
        &mut wide_out,
    )
    .expect("api-resources -o wide");
    let wide_text = text_of(&wide_out);
    let header = wide_text.lines().next().unwrap_or("");
    assert!(
        header.contains("VERBS") && header.contains("CATEGORIES"),
        "{wide_text}"
    );
    assert!(
        wide_text
            .lines()
            .any(|line| line.starts_with("pods ") && line.ends_with("all")),
        "{wide_text}"
    );
}

#[tokio::test]
async fn get_label_columns_jsonpath_file_and_managed_fields_omission() {
    let env = setup_env().await;
    env.server.seed_object(
        "",
        "v1",
        "pods",
        Some("default"),
        "pod-mf",
        r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"pod-mf","namespace":"default","labels":{"app":"web","app.kubernetes.io/name":"nginx","empty":"","tier":"frontend"},"managedFields":[{"manager":"kctl-test","operation":"Update","apiVersion":"v1"}]},"spec":{"nodeName":"node-1"},"status":{"phase":"Running"}}"#,
    );

    // Default (--show-managed-fields=false) omits managedFields in JSON and YAML only.
    for format in [OutputFormat::Json, OutputFormat::Yaml] {
        let mut out = Vec::new();
        run_get(
            &env.ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                names: vec!["pod-mf".to_owned()],
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect("get default json/yaml");
        assert!(
            !text_of(&out).contains("managedFields"),
            "default get {format:?} must omit managedFields: {}",
            text_of(&out)
        );
    }

    for format in [OutputFormat::Json, OutputFormat::Yaml] {
        let mut out = Vec::new();
        run_get(
            &env.ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                names: vec!["pod-mf".to_owned()],
                show_managed_fields: true,
                output: OutputOptions {
                    format: format.clone(),
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect("get --show-managed-fields json/yaml");
        assert!(
            text_of(&out).contains("managedFields"),
            "get --show-managed-fields {format:?} must include managedFields: {}",
            text_of(&out)
        );
    }

    // Template/query printers keep managedFields even when --show-managed-fields is false
    // (matching upstream kubectl where OmitManagedFieldsPrinter wraps JSON/YAML only).
    let mut jp_default = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath(
                    "{.items[0].metadata.managedFields[*].manager}".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jp_default,
    )
    .await
    .expect("get -o jsonpath default keeps managedFields");
    assert_eq!(text_of(&jp_default), "kctl-test");

    let mut jp_as_json_mf = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: vec!["pod-mf".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPathAsJson(
                    "{.metadata.managedFields[*].manager}".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jp_as_json_mf,
    )
    .await
    .expect("get -o jsonpath-as-json default keeps managedFields");
    assert!(text_of(&jp_as_json_mf).contains("\"kctl-test\""));

    let mut cc_mf = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: vec!["pod-mf".to_owned()],
            output: OutputOptions {
                format: OutputFormat::CustomColumns(
                    "MGR:.metadata.managedFields[0].manager".to_owned(),
                ),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut cc_mf,
    )
    .await
    .expect("get -o custom-columns default keeps managedFields");
    assert!(text_of(&cc_mf).contains("kctl-test"));

    // JSONPath --allow-missing-template-keys=false parity (fast path, jsonpath-as-json,
    // literal+missing, nested missing, present empty string, empty list).
    let missing_with_literal = run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: vec!["pod-mf".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath("name={.metadata.nope.bar}".to_owned()),
                allow_missing_template_keys: false,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("literal + missing key must fail when allow_missing_template_keys=false");
    assert_eq!(missing_with_literal.to_string(), "nope is not found");

    let missing_as_json = run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: vec!["pod-mf".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPathAsJson("{.metadata.nope}".to_owned()),
                allow_missing_template_keys: false,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("jsonpath-as-json must enforce allow_missing_template_keys=false");
    assert_eq!(missing_as_json.to_string(), "nope is not found");

    let mut empty_val_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: vec!["pod-mf".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.metadata.labels.empty}".to_owned()),
                allow_missing_template_keys: false,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut empty_val_out,
    )
    .await
    .expect("present empty label must succeed with allow_missing_template_keys=false");
    assert_eq!(text_of(&empty_val_out), "");

    let mut empty_list_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            namespace: Some("empty-ns".to_owned()),
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.items[*].metadata.name}".to_owned()),
                allow_missing_template_keys: false,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut empty_list_out,
    )
    .await
    .expect("empty list wildcard must succeed with allow_missing_template_keys=false");
    assert_eq!(text_of(&empty_list_out), "");

    // JSONPath object output encodes compact JSON, matching kubectl.
    let mut jp_obj_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            names: vec!["pod-mf".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.metadata.labels}".to_owned()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jp_obj_out,
    )
    .await
    .expect("get -o jsonpath object value");
    assert_eq!(
        text_of(&jp_obj_out),
        r#"{"app":"web","app.kubernetes.io/name":"nginx","empty":"","tier":"frontend"}"#
    );

    // -o jsonpath-file=<path>
    let tmp = TempDir::new("get-jsonpath-file");
    let jp_file = tmp.path().join("expr.txt");
    fs::write(&jp_file, "{.items[*].metadata.name}").expect("write jsonpath file");
    let mut jpf_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::JsonPathFile(jp_file),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jpf_out,
    )
    .await
    .expect("get -o jsonpath-file");
    assert_eq!(text_of(&jpf_out), "pod-mf");

    // -L / --label-columns on both server-print fast path and client-side table synthesis,
    // including domain-prefixed labels whose column header uses only the suffix after `/`.
    for server_print in [true, false] {
        let mut table_out = Vec::new();
        run_get(
            &env.ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                server_print,
                output: OutputOptions {
                    label_columns: vec![
                        "app".to_owned(),
                        "app.kubernetes.io/name".to_owned(),
                        "tier".to_owned(),
                        "missing".to_owned(),
                    ],
                    show_labels: true,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut table_out,
        )
        .await
        .expect("get -L");
        let table_text = text_of(&table_out);
        let lines: Vec<&str> = table_text.lines().collect();
        assert_eq!(lines.len(), 2, "server_print={server_print}\n{table_text}");
        let headers: Vec<&str> = lines[0].split_whitespace().collect();
        assert!(
            headers.ends_with(&["APP", "NAME", "TIER", "MISSING", "LABELS"]),
            "server_print={server_print} headers={headers:?}"
        );
        assert!(
            lines[1].contains("web")
                && lines[1].contains("nginx")
                && lines[1].contains("frontend")
                && lines[1].ends_with("app.kubernetes.io/name=nginx,app=web,empty=,tier=frontend"),
            "server_print={server_print}\n{table_text}"
        );
    }

    // Validation: --label-columns rejects custom-columns*, --show-labels rejects non-table.
    let cc_err = run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::CustomColumns("NAME:.metadata.name".to_owned()),
                label_columns: vec!["app".to_owned()],
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("-L with custom-columns must fail");
    assert!(
        cc_err
            .to_string()
            .contains("--label-columns option cannot be used with custom-columns="),
        "{cc_err}"
    );

    let sl_err = run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".to_owned()],
            output: OutputOptions {
                format: OutputFormat::Json,
                show_labels: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--show-labels with json must fail");
    assert!(
        sl_err
            .to_string()
            .contains("--show-labels option cannot be used with json printer"),
        "{sl_err}"
    );
}

#[tokio::test]
async fn get_sort_by_label_columns_mixed_namespaces_and_table_parity() {
    let env = setup_env().await;
    let seed = |ns, name, labels: &str, prio: &str| {
        let body = format!(
            r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"{ns}"{labels}}}{prio}}}"#
        );
        env.server
            .seed_object("", "v1", "pods", Some(ns), name, &body);
    };
    seed(
        "ns-b",
        "pod-empty",
        r#","labels":{"tier":""}"#,
        r#","spec":{"priority":30}"#,
    );
    seed(
        "ns-b",
        "pod-b",
        r#","labels":{"app.kubernetes.io/name":"beta","tier":"b"}"#,
        r#","spec":{"priority":20}"#,
    );
    seed("ns-c", "pod-missing", "", "");
    seed(
        "ns-a",
        "pod-a",
        r#","labels":{"app.kubernetes.io/name":"alpha","tier":"a"}"#,
        r#","spec":{"priority":10}"#,
    );

    let ctx = &env.ctx;
    let run = |args: GetArgs| async move {
        let mut out = Vec::new();
        run_get(ctx, &args, &mut out).await.expect("run_get");
        text_of(&out)
    };
    let mut base = GetArgs {
        resources: vec!["pods".into()],
        ..GetArgs::default()
    };

    // Mixed namespaces + missing/empty labels + -L + --show-labels + --sort-by on server & synthesized tables.
    for server_print in [true, false] {
        let mut args = base.clone();
        args.all_namespaces = true;
        args.server_print = server_print;
        args.output.label_columns = vec![
            "app.kubernetes.io/name".into(),
            "tier".into(),
            "missing".into(),
        ];
        args.output.show_labels = true;
        args.output.sort_by = Some(".metadata.labels.tier".into());
        let text = run(args).await;
        let lines: Vec<&str> = text.lines().collect();
        let headers: Vec<&str> = lines[0].split_whitespace().collect();
        assert_eq!(headers.first().copied(), Some("NAMESPACE"));
        assert!(headers.ends_with(&["NAME", "TIER", "MISSING", "LABELS"]));
        let pairs: Vec<(&str, &str)> = lines[1..]
            .iter()
            .map(|l| {
                let mut c = l.split_whitespace();
                (c.next().unwrap_or(""), c.next().unwrap_or(""))
            })
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("ns-c", "pod-missing"),
                ("ns-b", "pod-empty"),
                ("ns-a", "pod-a"),
                ("ns-b", "pod-b")
            ],
            "server_print={server_print}\n{text}"
        );
        assert!(
            lines[1].ends_with("<none>") && lines[2].ends_with("tier="),
            "{text}"
        );
        assert!(
            lines[3].contains("alpha") && lines[3].ends_with("app.kubernetes.io/name=alpha,tier=a")
        );
    }

    // Named GET with --sort-by sends includeObject=Object and sorts by .spec.priority.
    let mut named = base.clone();
    named.names = vec!["pod-empty".into(), "pod-b".into()];
    named.namespace = Some("ns-b".into());
    named.sort_by = Some(".spec.priority".into());
    let named_text = run(named).await;
    assert!(
        named_text.find("pod-b").unwrap() < named_text.find("pod-empty").unwrap(),
        "{named_text}"
    );
    let reqs = env.server.request_header_log();
    assert!(
        reqs.iter()
            .any(|(_, t, ..)| t.starts_with("/api/v1/pods?") && t.contains("includeObject=Object"))
    );
    assert!(reqs.iter().any(
        |(_, t, ..)| t.starts_with("/api/v1/namespaces/ns-b/pods/pod-b?")
            && t.contains("includeObject=Object")
    ));

    // -o name honors --sort-by; single-item -o json stays a Pod; --show-kind prefixes synthesized tables.
    let mut by_name = base.clone();
    by_name.all_namespaces = true;
    by_name.sort_by = Some(".spec.priority".into());
    by_name.output.format = OutputFormat::Name;
    assert_eq!(
        run(by_name).await,
        "pod/pod-missing\npod/pod-a\npod/pod-b\npod/pod-empty\n"
    );

    let mut single = base.clone();
    single.names = vec!["pod-a".into()];
    single.namespace = Some("ns-a".into());
    single.sort_by = Some(".metadata.name".into());
    single.output.format = OutputFormat::Json;
    let single_doc = parse_json(run(single).await.as_bytes(), ParseLimits::default()).unwrap();
    assert_eq!(
        single_doc
            .get_field(single_doc.root(), "kind")
            .and_then(|id| single_doc.as_str(id)),
        Some("Pod")
    );

    base.namespace = Some("ns-a".into());
    base.server_print = false;
    base.output.show_kind = true;
    assert!(run(base).await.contains("pod/pod-a"));

    // synthesize_sorted_table still sorts docs whose metadata is non-object.
    let raw_docs = vec![
        parse_json(
            br#"{"metadata":"bad","spec":{"p":2}}"#,
            ParseLimits::default(),
        )
        .unwrap(),
        parse_json(
            br#"{"metadata":{"name":"ok"},"spec":{"p":1}}"#,
            ParseLimits::default(),
        )
        .unwrap(),
    ];
    let mut synth_out = Vec::new();
    let synth_opts = OutputOptions {
        sort_by: Some(".spec.p".into()),
        ..OutputOptions::default()
    };
    render_output_list(
        &raw_docs,
        None,
        "pod",
        false,
        true,
        &synth_opts,
        &mut synth_out,
    )
    .unwrap();
    assert_eq!(text_of(&synth_out).lines().nth(1), Some("ok"));
}

#[tokio::test]
async fn get_sort_by_server_table_null_labels_empty_quantity_and_pages() {
    let env = setup_env().await;
    for (name, body) in [
        (
            "p-10",
            r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p-10","namespace":"default","labels":{"n":"10"}}}"#,
        ),
        (
            "p-null",
            r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p-null","namespace":"default","labels":{"n":null}}}"#,
        ),
        (
            "p-empty",
            r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p-empty","namespace":"default","labels":{"n":""}}}"#,
        ),
        (
            "p-2",
            r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p-2","namespace":"default","labels":{"n":"2"}}}"#,
        ),
        (
            "p-absent",
            r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p-absent","namespace":"default"}}"#,
        ),
    ] {
        env.server
            .seed_object("", "v1", "pods", Some("default"), name, body);
    }
    env.server.set_forced_page_size(Some(2));
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".into()],
            sort_by: Some(".metadata.labels.n".into()),
            output: OutputOptions {
                label_columns: vec!["n".into()],
                show_labels: true,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("server table sort-by with null/empty/quantity across pages");
    env.server.set_forced_page_size(None);

    let text = text_of(&out);
    let names: Vec<&str> = text
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    // Absent and null sort before empty string, which sorts before numeric quantities ("2" < "10").
    let empty_pos = names.iter().position(|&n| n == "p-empty").expect("p-empty");
    let two_pos = names.iter().position(|&n| n == "p-2").expect("p-2");
    let ten_pos = names.iter().position(|&n| n == "p-10").expect("p-10");
    assert_eq!(names.len(), 5, "{text}");
    assert_eq!((empty_pos, two_pos, ten_pos), (2, 3, 4), "{text}");
    assert!(
        names[..2].contains(&"p-absent") && names[..2].contains(&"p-null"),
        "{text}"
    );
    assert!(
        text.lines()
            .any(|l| l.starts_with("p-null") && l.ends_with("n=")),
        "{text}"
    );
}

#[tokio::test]
async fn get_sort_by_disables_pagination_and_follows_server_continue() {
    let env = setup_env().await;
    for (name, prio) in [("pod-c", 30), ("pod-a", 10), ("pod-b", 20)] {
        let body = format!(
            r#"{{"apiVersion":"v1","kind":"Pod","metadata":{{"name":"{name}","namespace":"default"}},"spec":{{"priority":{prio}}}}}"#
        );
        env.server
            .seed_object("", "v1", "pods", Some("default"), name, &body);
    }
    env.server.seed_object(
        "",
        "v1",
        "services",
        Some("default"),
        "svc-a",
        r#"{"apiVersion":"v1","kind":"Service","metadata":{"name":"svc-a","namespace":"default"}}"#,
    );

    let formats = [
        ("table", OutputFormat::Default, true),
        ("wide", OutputFormat::Wide, true),
        ("client-table", OutputFormat::Default, false),
        ("json", OutputFormat::Json, true),
        ("name", OutputFormat::Name, true),
        (
            "jsonpath",
            OutputFormat::JsonPath("{.items[*].metadata.name}".into()),
            true,
        ),
    ];

    // --sort-by must omit limit even with default chunk-size and explicit --chunk-size=2.
    for (label, format, server_print) in formats {
        for chunk_size in [None, Some(2)] {
            env.server.clear_log();
            let mut out = Vec::new();
            run_get(
                &env.ctx,
                &GetArgs {
                    resources: vec!["pods".into()],
                    chunk_size,
                    sort_by: Some(".spec.priority".into()),
                    server_print,
                    output: OutputOptions {
                        format: format.clone(),
                        ..OutputOptions::default()
                    },
                    ..GetArgs::default()
                },
                &mut out,
            )
            .await
            .unwrap_or_else(|err| panic!("{label} chunk={chunk_size:?}: {err}"));
            let pod_reqs: Vec<String> = env
                .server
                .request_log()
                .into_iter()
                .filter(|(m, t)| m == "GET" && t.starts_with("/api/v1/namespaces/default/pods"))
                .map(|(_, t)| t)
                .collect();
            assert!(!pod_reqs.is_empty(), "{label} missing request");
            for target in &pod_reqs {
                assert!(
                    !target.contains("limit="),
                    "{label} chunk={chunk_size:?} --sort-by must omit limit: {target}"
                );
            }
            let text = text_of(&out);
            let pos_a = text
                .find("pod-a")
                .unwrap_or_else(|| panic!("{label}: {text}"));
            let pos_b = text
                .find("pod-b")
                .unwrap_or_else(|| panic!("{label}: {text}"));
            let pos_c = text
                .find("pod-c")
                .unwrap_or_else(|| panic!("{label}: {text}"));
            assert!(pos_a < pos_b && pos_b < pos_c, "{label} unsorted: {text}");
        }
    }

    // Multi-resource collection with --sort-by also omits limit on every resource.
    env.server.clear_log();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods,services".into()],
            chunk_size: Some(2),
            sort_by: Some(".metadata.name".into()),
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("multi-resource sort-by");
    let multi_reqs: Vec<String> = env
        .server
        .request_log()
        .into_iter()
        .filter(|(m, t)| {
            m == "GET"
                && (t.starts_with("/api/v1/namespaces/default/pods")
                    || t.starts_with("/api/v1/namespaces/default/services"))
        })
        .map(|(_, t)| t)
        .collect();
    assert_eq!(multi_reqs.len(), 2, "{multi_reqs:?}");
    for target in &multi_reqs {
        assert!(
            !target.contains("limit=") && target_has_query_param(target, "includeObject=Object"),
            "multi-resource sort-by must omit limit and includeObject=Object: {target}"
        );
    }

    // Empty --sort-by="" keeps pagination enabled (limit=500 by default).
    env.server.clear_log();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".into()],
            sort_by: Some(String::new()),
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("empty sort-by keeps limit=500");
    assert!(env.server.request_log().iter().any(|(m, t)| {
        m == "GET"
            && t.starts_with("/api/v1/namespaces/default/pods")
            && target_has_query_param(t, "limit=500")
    }));

    // Even when --sort-by omits limit, server-supplied continue tokens are still followed.
    env.server.set_forced_page_size(Some(1));
    env.server.clear_log();
    let mut out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".into()],
            chunk_size: Some(2),
            sort_by: Some(".spec.priority".into()),
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut out,
    )
    .await
    .expect("sort-by follows server continue");
    assert_eq!(text_of(&out), "pod/pod-a\npod/pod-b\npod/pod-c\n");
    let paged_reqs: Vec<String> = env
        .server
        .request_log()
        .into_iter()
        .filter(|(m, t)| m == "GET" && t.starts_with("/api/v1/namespaces/default/pods"))
        .map(|(_, t)| t)
        .collect();
    assert_eq!(
        paged_reqs,
        vec![
            "/api/v1/namespaces/default/pods",
            "/api/v1/namespaces/default/pods?continue=offset%3A1",
            "/api/v1/namespaces/default/pods?continue=offset%3A2",
        ]
    );
    env.server.set_forced_page_size(None);

    // --watch with --sort-by keeps limit on initial list and omits limit on watch.
    env.server.clear_log();
    let ctx = env.ctx.with_request_timeout_secs(Some(1));
    run_get(
        &ctx,
        &GetArgs {
            resources: vec!["pods".into()],
            chunk_size: Some(2),
            sort_by: Some(".metadata.name".into()),
            watch: true,
            output: OutputOptions {
                format: OutputFormat::Name,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect("watch + sort-by");
    let log = env.server.request_log();
    assert!(
        log.iter().any(|(m, t)| {
            m == "GET"
                && t.starts_with("/api/v1/namespaces/default/pods")
                && !target_has_query_param(t, "watch=true")
                && target_has_query_param(t, "limit=2")
        }),
        "watch + sort-by initial list must keep limit=2: {log:?}"
    );
    assert!(
        log.iter().any(|(m, t)| {
            m == "GET"
                && t.starts_with("/api/v1/namespaces/default/pods")
                && target_has_query_param(t, "watch=true")
                && !t.contains("limit=")
        }),
        "watch request must omit limit: {log:?}"
    );
}

#[tokio::test]
async fn get_pagination_continue_multi_page_and_raw_flag_validation() {
    let env = setup_env().await;
    for name in ["pod-1", "pod-2", "pod-3"] {
        env.server.seed_object(
            "",
            "v1",
            "pods",
            Some("default"),
            name,
            &pod_json(name, "web", "Running", "node-1", 0, true),
        );
    }

    // Table pagination with empty first page backfills columnDefinitions and merges all pages.
    env.server.set_empty_first_table_page(true);
    env.server.clear_log();
    let mut table_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".into()],
            chunk_size: Some(2),
            ..GetArgs::default()
        },
        &mut table_out,
    )
    .await
    .expect("paginated table with empty first page");
    env.server.set_empty_first_table_page(false);
    let table_text = text_of(&table_out);
    assert!(
        table_text.contains("NAME")
            && table_text.contains("pod-1")
            && table_text.contains("pod-2")
            && table_text.contains("pod-3"),
        "{table_text}"
    );
    let table_reqs: Vec<String> = env
        .server
        .request_log()
        .into_iter()
        .filter(|(m, t)| m == "GET" && t.starts_with("/api/v1/namespaces/default/pods"))
        .map(|(_, t)| t)
        .collect();
    assert_eq!(
        table_reqs,
        vec![
            "/api/v1/namespaces/default/pods?limit=2",
            "/api/v1/namespaces/default/pods?continue=offset%3A0&limit=2",
            "/api/v1/namespaces/default/pods?continue=offset%3A2&limit=2",
        ]
    );

    // JsonPath fast path follows continue across multiple pages with chunk-size=2.
    env.server.clear_log();
    let mut jp_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            resources: vec!["pods".into()],
            chunk_size: Some(2),
            output: OutputOptions {
                format: OutputFormat::JsonPath("{.items[*].metadata.name}".into()),
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut jp_out,
    )
    .await
    .expect("paginated jsonpath");
    assert_eq!(text_of(&jp_out), "pod-1 pod-2 pod-3");
    let jp_reqs: Vec<String> = env
        .server
        .request_log()
        .into_iter()
        .filter(|(m, t)| m == "GET" && t.starts_with("/api/v1/namespaces/default/pods"))
        .map(|(_, t)| t)
        .collect();
    assert_eq!(
        jp_reqs,
        vec![
            "/api/v1/namespaces/default/pods?limit=2",
            "/api/v1/namespaces/default/pods?continue=offset%3A2&limit=2",
        ]
    );

    // --raw validation matches upstream kubectl.
    let raw_with_args = run_get(
        &env.ctx,
        &GetArgs {
            raw: Some("/api/v1".into()),
            resources: vec!["pods".into()],
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--raw with positional args must fail");
    assert!(
        raw_with_args
            .to_string()
            .contains("arguments may not be passed when --raw is specified"),
        "{raw_with_args}"
    );

    let raw_with_output = run_get(
        &env.ctx,
        &GetArgs {
            raw: Some("/api/v1".into()),
            output: OutputOptions {
                format: OutputFormat::Json,
                ..OutputOptions::default()
            },
            ..GetArgs::default()
        },
        &mut Vec::new(),
    )
    .await
    .expect_err("--raw with -o must fail");
    assert!(
        raw_with_output
            .to_string()
            .contains("--raw and --output are mutually exclusive"),
        "{raw_with_output}"
    );

    for bad_raw in [
        GetArgs {
            raw: Some("/api/v1".into()),
            watch: true,
            ..GetArgs::default()
        },
        GetArgs {
            raw: Some("/api/v1".into()),
            watch_only: true,
            ..GetArgs::default()
        },
        GetArgs {
            raw: Some("/api/v1".into()),
            selector: Some("app=web".into()),
            ..GetArgs::default()
        },
    ] {
        let err = run_get(&env.ctx, &bad_raw, &mut Vec::new())
            .await
            .expect_err("--raw with filter/watch must fail");
        assert!(
            err.to_string()
                .contains("--raw may not be specified with other flags"),
            "{err}"
        );
    }

    // --raw allows --chunk-size and --sort-by without mutating the raw URI.
    env.server.clear_log();
    let mut raw_out = Vec::new();
    run_get(
        &env.ctx,
        &GetArgs {
            raw: Some("/api/v1".into()),
            chunk_size: Some(2),
            sort_by: Some(".metadata.name".into()),
            ..GetArgs::default()
        },
        &mut raw_out,
    )
    .await
    .expect("--raw ignores chunk-size and sort-by");
    assert_eq!(text_of(&raw_out), CORE_API_RESOURCES_JSON);
    assert!(
        env.server
            .request_log()
            .iter()
            .any(|(m, t)| m == "GET" && t == "/api/v1")
    );
}

#[tokio::test]
async fn jsonpath_typed_list_uses_kubectl_collection_metadata_and_object_format() {
    let env = setup_env().await;
    env.server.set_raw_list_response(
        "pods",
        r#"{"apiVersion":"v1","kind":"PodList","metadata":{"resourceVersion":"75"},"items":[{"metadata":{"name":"p"},"spec":{"nodeName":"n"}}]}"#,
    );
    for (format, expected) in [
        (
            OutputFormat::JsonPath("{.metadata}".into()),
            r#"{"resourceVersion":""}"#,
        ),
        (OutputFormat::JsonPath("{.kind}".into()), "List"),
        (
            OutputFormat::JsonPath("{.items[0]}".into()),
            r#"{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"nodeName":"n"}}"#,
        ),
        (
            OutputFormat::JsonPathAsJson("{.items[0].spec}".into()),
            "[\n    {\n        \"nodeName\": \"n\"\n    }\n]\n",
        ),
    ] {
        let mut out = Vec::new();
        run_get(
            &env.ctx,
            &GetArgs {
                resources: vec!["pods".to_owned()],
                output: OutputOptions {
                    format,
                    ..OutputOptions::default()
                },
                ..GetArgs::default()
            },
            &mut out,
        )
        .await
        .expect("list pods");
        assert_eq!(text_of(&out), expected);
    }
}
