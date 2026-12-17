//! # `rk-client-remote` — Tier 1 Remote Kubernetes HTTP/2 mTLS Client
//!
//! Implements the `RkClient::Remote` transport (Track 10 §2.2 / ADR-005 /
//! ADR-012) speaking native Kubernetes `k8s\0` Protobuf and JSON over `rk-wire`
//! with `hyper` 1.x + `tokio-rustls` (`ring`).
//!
//! * [`config`]: [`RemoteClientConfig`], kubeconfig YAML/file loading (inline
//!   base64 and relative file paths, multi-context), and in-cluster
//!   ServiceAccount discovery.
//! * [`auth`]: Live-reloading bearer token files (`Zeroizing`), impersonation
//!   headers (`Impersonate-User`/`Uid`/`Group`/`Extra-*`), `Audit-ID`, and
//!   W3C `traceparent`.
//! * [`tls`]: Pure-Rust PEM/DER certificate loading, `rustls` (`ring`) ALPN
//!   `h2`/`http/1.1` connector, and live mTLS client-certificate rotation.
//! * [`url`]: Exact Kubernetes REST path and RFC 3986 query builders.
//! * [`codec`]: Bounded response reading, Kubernetes `Status` error mapping
//!   (including `Retry-After` and `410 Expired`), `*List`/`Delete` decoders,
//!   and `rk-wire` message helpers.
//! * [`watch`]: Streaming [`RemoteWatch`] over `ProtoWatchDecoder` and
//!   `JsonWatchDecoder`, KEP-3157 WatchList bookmarks, and `410 Gone`
//!   relist-and-resume helpers.
//! * [`transport`]: Pooled HTTP/2 [`RemoteClient`] implementing
//!   [`rk_client_api::RkClient`].

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_possible_wrap,
    )
)]

pub mod auth;
pub mod codec;
pub mod config;
pub mod tls;
pub mod transport;
pub mod url;
pub mod watch;

pub use codec::{INITIAL_EVENTS_END_ANNOTATION, decode_kube_message, encode_kube_message};
pub use config::{
    CaTrust, ClientAuth, ClientCertSource, ClientCertValidator, DEFAULT_CERT_RELOAD_INTERVAL,
    DEFAULT_MAX_RESPONSE_BYTES, DEFAULT_MAX_WATCH_FRAME_BYTES, DEFAULT_SERVICE_ACCOUNT_DIR,
    DEFAULT_TOKEN_RELOAD_INTERVAL, DEFAULT_USER_AGENT, RemoteClientConfig, TimeoutConfig,
    TokenSource, WirePreference,
};
pub use transport::{
    AGGREGATED_DISCOVERY_ACCEPT, ConditionalResponse, RawByteStream, RemoteClient,
};
pub use watch::{
    DEFAULT_MAX_RELIST_ITEMS, DEFAULT_MAX_RELIST_PAGES, PeekedWatch, RecoveringWatch,
    RelistOptions, RemoteWatch, ResumedWatch, relist_and_watch, relist_and_watch_with_options,
    watch_or_relist, watch_or_relist_with_options,
};

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::too_many_lines)]
mod tests {
    use rk_client_api::{
        ClientErrorKind, CollectionRef, CreateOptions, DeleteCollectionOptions, DeleteOptions,
        GetOptions, GroupVersionResource, ListOptions, ObjectRef, PatchOptions,
        ResourceVersionMatch, Subresource, UpdateOptions, WatchOptions,
    };

    use crate::config::RemoteClientConfig;
    use crate::url::{
        build_create_uri, build_delete_collection_uri, build_delete_uri, build_get_uri,
        build_list_uri, build_patch_uri, build_raw_path_uri, build_update_uri, build_watch_uri,
    };

    #[test]
    fn url_and_query_construction_core_named_subresource_and_prefix() {
        let base = "https://api.example.com:6443/k8s";

        let pod_ref = ObjectRef::namespaced(GroupVersionResource::core_v1("pods"), "ns-1", "web-0");
        let get_uri = build_get_uri(
            base,
            &pod_ref,
            None,
            &GetOptions {
                resource_version: "42".to_owned(),
                ..GetOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            get_uri.to_string(),
            "https://api.example.com:6443/k8s/api/v1/namespaces/ns-1/pods/web-0?resourceVersion=42"
        );

        let sub_uri = build_get_uri(
            base,
            &pod_ref,
            Some(&Subresource::Status),
            &GetOptions::default(),
        )
        .unwrap();
        assert_eq!(
            sub_uri.to_string(),
            "https://api.example.com:6443/k8s/api/v1/namespaces/ns-1/pods/web-0/status"
        );

        let deploy_col = CollectionRef::namespaced(
            GroupVersionResource::new("apps", "v1", "deployments"),
            "prod",
        );
        let list_uri = build_list_uri(
            base,
            &deploy_col,
            &ListOptions {
                label_selector: "app in (web,api)".to_owned(),
                field_selector: "metadata.name=api".to_owned(),
                resource_version: "100".to_owned(),
                resource_version_match: "NotOlderThan".to_owned(),
                limit: 50,
                continue_: "abc/def+1=".to_owned(),
                ..ListOptions::default()
            },
        )
        .unwrap();
        let ls = list_uri.to_string();
        assert!(ls.starts_with(
            "https://api.example.com:6443/k8s/apis/apps/v1/namespaces/prod/deployments?"
        ));
        assert!(ls.contains("labelSelector=app%20in%20%28web%2Capi%29"));
        assert!(ls.contains("fieldSelector=metadata.name%3Dapi"));
        assert!(ls.contains("resourceVersion=100"));
        assert!(ls.contains("resourceVersionMatch=NotOlderThan"));
        assert!(ls.contains("limit=50"));
        assert!(ls.contains("continue=abc%2Fdef%2B1%3D"));

        let watch_uri = build_watch_uri(
            base,
            &deploy_col,
            &WatchOptions::watch_list().with_timeout_seconds(60),
        )
        .unwrap();
        let ws = watch_uri.to_string();
        assert!(ws.contains("watch=true"));
        assert!(ws.contains("allowWatchBookmarks=true"));
        assert!(ws.contains("sendInitialEvents=true"));
        assert!(ws.contains("resourceVersionMatch=NotOlderThan"));
        assert!(ws.contains("timeoutSeconds=60"));

        // Invalid WatchOptions (Exact on watch) must be rejected before hitting the network.
        let bad_watch = build_watch_uri(
            base,
            &deploy_col,
            &WatchOptions::new().with_resource_version_match(ResourceVersionMatch::Exact),
        )
        .unwrap_err();
        assert_eq!(bad_watch.kind(), ClientErrorKind::InvalidArgument);

        let create_uri = build_create_uri(
            base,
            "/api/v1/namespaces/ns-1/pods",
            &CreateOptions {
                dry_run: vec!["All".to_owned()],
                field_manager: "ctl".to_owned(),
                field_validation: "Strict".to_owned(),
                ..CreateOptions::default()
            },
        )
        .unwrap();
        assert!(
            create_uri
                .to_string()
                .contains("dryRun=All&fieldManager=ctl&fieldValidation=Strict")
        );

        let update_uri = build_update_uri(
            base,
            &pod_ref,
            None,
            &UpdateOptions {
                field_manager: "mgr".to_owned(),
                ..UpdateOptions::default()
            },
        )
        .unwrap();
        assert!(update_uri.to_string().ends_with("?fieldManager=mgr"));

        let patch_uri = build_patch_uri(
            base,
            &pod_ref,
            Some(&Subresource::Scale),
            &PatchOptions {
                force: Some(true),
                field_manager: "ssa".to_owned(),
                ..PatchOptions::default()
            },
        )
        .unwrap();
        assert!(
            patch_uri
                .to_string()
                .ends_with("/scale?force=true&fieldManager=ssa")
        );

        let del_uri = build_delete_uri(
            base,
            &pod_ref,
            &DeleteOptions {
                grace_period_seconds: Some(0),
                propagation_policy: Some("Background".to_owned()),
                ..DeleteOptions::default()
            },
        )
        .unwrap();
        assert!(
            del_uri
                .to_string()
                .contains("gracePeriodSeconds=0&propagationPolicy=Background")
        );

        let del_col_uri = build_delete_collection_uri(
            base,
            &deploy_col,
            &DeleteCollectionOptions::new(
                ListOptions {
                    label_selector: "env=dev".to_owned(),
                    ..ListOptions::default()
                },
                DeleteOptions {
                    propagation_policy: Some("Foreground".to_owned()),
                    ..DeleteOptions::default()
                },
            ),
        )
        .unwrap();
        assert!(
            del_col_uri
                .to_string()
                .contains("labelSelector=env%3Ddev&propagationPolicy=Foreground")
        );

        let raw_apis = build_raw_path_uri(base, "/apis/apps/v1").unwrap();
        assert_eq!(
            raw_apis.to_string(),
            "https://api.example.com:6443/k8s/apis/apps/v1"
        );
        assert_eq!(
            build_raw_path_uri(base, "apis").unwrap_err().kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            build_raw_path_uri(base, "/apis/../secrets")
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );
        assert_eq!(
            build_raw_path_uri(base, "/apis?watch=true")
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );
    }

    #[test]
    fn kubeconfig_parses_impersonation_and_rejects_partial_mtls() {
        let kc = r#"apiVersion: v1
kind: Config
current-context: imp
clusters:
- name: c1
  cluster:
    server: https://127.0.0.1:6443
    insecure-skip-tls-verify: true
contexts:
- name: imp
  context:
    cluster: c1
    user: u1
users:
- name: u1
  user:
    token: tok-123
    as: bob
    as-uid: uid-9
    as-groups:
      - ops
      - viewers
    as-user-extra:
      scope/region:
        - us-east
        - us-west
"#;
        let cfg = RemoteClientConfig::from_kubeconfig_yaml(kc).unwrap();
        let imp = cfg.default_impersonate.expect("impersonate");
        assert_eq!(imp.username, "bob");
        assert_eq!(imp.uid, "uid-9");
        assert_eq!(imp.groups, vec!["ops", "viewers"]);
        assert_eq!(
            imp.extra.get("scope/region"),
            Some(&vec!["us-east".to_owned(), "us-west".to_owned()])
        );

        let partial_mtls = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user:
    client-certificate: only-cert.crt
"#;
        let err = RemoteClientConfig::from_kubeconfig_yaml(partial_mtls).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
    }

    #[test]
    fn retry_after_parses_zero_seconds_and_imf_fixdate() {
        use std::time::{Duration, UNIX_EPOCH};

        use crate::codec::parse_retry_after_value;

        let now = UNIX_EPOCH + Duration::from_secs(784_111_777); // Sun, 06 Nov 1994 08:49:37 GMT
        assert_eq!(parse_retry_after_value("0", now), Some(0));
        assert_eq!(parse_retry_after_value("  42 ", now), Some(42));
        // Exact match -> 0s
        assert_eq!(
            parse_retry_after_value("Sun, 06 Nov 1994 08:49:37 GMT", now),
            Some(0)
        );
        // 45 seconds in the future -> 45s
        assert_eq!(
            parse_retry_after_value("Sun, 06 Nov 1994 08:50:22 GMT", now),
            Some(45)
        );
        // Past HTTP-date -> clamped to 0s
        assert_eq!(
            parse_retry_after_value("Sun, 06 Nov 1994 08:40:00 GMT", now),
            Some(0)
        );
        // Leap day valid vs non-leap day invalid
        let leap_ref = UNIX_EPOCH + Duration::from_secs(1_709_208_000); // 2024-02-29 12:00:00 GMT
        assert_eq!(
            parse_retry_after_value("Thu, 29 Feb 2024 12:00:10 GMT", leap_ref),
            Some(10)
        );
        assert_eq!(
            parse_retry_after_value("Wed, 29 Feb 2023 12:00:00 GMT", leap_ref),
            None
        );
        // Invalid values rejected
        assert_eq!(parse_retry_after_value("-5", now), None);
        assert_eq!(parse_retry_after_value("+5", now), None);
        assert_eq!(parse_retry_after_value("not-a-date", now), None);
        assert_eq!(parse_retry_after_value("", now), None);
    }

    #[test]
    fn protobuf_list_enforces_cumulative_decode_budget_and_typemeta_cap() {
        use rk_client_api::ContentFormat;
        use rk_wire::json::DecodeOptions;
        use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};
        use rk_wire::url::FieldValidation;

        use crate::codec::decode_list_response_with_options;

        // Build a typed protobuf PodList with 64 tiny empty items (`[0x12, 0x00]`).
        let mut raw_body = Vec::new();
        for _ in 0..64 {
            put_bytes(&mut raw_body, 2, &[]);
        }
        let mut payload = Vec::new();
        payload.extend_from_slice(&MAGIC);
        put_key(&mut payload, 1, WT_LEN);
        let tm = begin_nested(&mut payload);
        put_bytes(&mut payload, 1, b"v1");
        put_bytes(&mut payload, 2, b"PodList");
        end_nested(&mut payload, tm);
        put_bytes(&mut payload, 2, &raw_body);
        payload.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);

        // Element budget exceeded
        let mut elem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        elem_opts.max_elements = 16;
        let err = decode_list_response_with_options(ContentFormat::Protobuf, &payload, &elem_opts)
            .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-element"),
            "{}",
            err.message()
        );

        // Memory budget exceeded
        let mut mem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        mem_opts.max_decoded_bytes = 512;
        let err = decode_list_response_with_options(ContentFormat::Protobuf, &payload, &mem_opts)
            .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // Oversized shared TypeMeta rejected before per-item replication
        let mut big_tm_payload = Vec::new();
        big_tm_payload.extend_from_slice(&MAGIC);
        put_key(&mut big_tm_payload, 1, WT_LEN);
        let tm2 = begin_nested(&mut big_tm_payload);
        put_bytes(&mut big_tm_payload, 1, &vec![b'a'; 512]);
        put_bytes(&mut big_tm_payload, 2, b"PodList");
        end_nested(&mut big_tm_payload, tm2);
        put_bytes(&mut big_tm_payload, 2, &raw_body);
        big_tm_payload.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);

        let default_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        let err = decode_list_response_with_options(
            ContentFormat::Protobuf,
            &big_tm_payload,
            &default_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(err.message().contains("TypeMeta"), "{}", err.message());
    }

    #[test]
    fn kubeconfig_rejects_anchors_aliases_unrecognized_user_and_sanitizes_urls() {
        // YAML anchor on user mapping must fail closed instead of falling back to anonymous.
        let anchored = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: &base_user
    token: secret-tok
"#;
        assert_eq!(
            RemoteClientConfig::from_kubeconfig_yaml(anchored)
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );

        // YAML alias on user mapping must fail closed.
        let aliased = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: *base_user
"#;
        assert_eq!(
            RemoteClientConfig::from_kubeconfig_yaml(aliased)
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );

        // Inline non-empty flow mapping on user must fail closed.
        let flow = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {token: secret-tok}
"#;
        // Valid flow-style inline YAML mapping (`user: {token: ...}`) is accepted (matches kubectl);
        // malformed/unclosed flow syntax is still refused as InvalidArgument.
        let parsed_flow = RemoteClientConfig::from_kubeconfig_yaml(flow).expect("valid flow user");
        assert!(matches!(parsed_flow.auth, crate::ClientAuth::Bearer(_)));
        let bad_flow = flow.replace("{token: secret-tok}", "{token: secret-tok");
        assert_eq!(
            RemoteClientConfig::from_kubeconfig_yaml(&bad_flow)
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );

        // Unrecognized/unsupported user auth field (e.g. exec) must fail closed.
        let exec_kc = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: aws
"#;
        assert_eq!(
            RemoteClientConfig::from_kubeconfig_yaml(exec_kc)
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );

        // Non-standard impersonation key must fail closed rather than silently dropping impersonation.
        let wrong_imp = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user:
    token: tok-1
    impersonate: bob
"#;
        assert_eq!(
            RemoteClientConfig::from_kubeconfig_yaml(wrong_imp)
                .unwrap_err()
                .kind(),
            ClientErrorKind::InvalidArgument
        );

        // Server URL with userinfo or query string must be rejected and sanitized in errors & Debug.
        let err = RemoteClientConfig::new("https://admin:SUPERSECRET@127.0.0.1:6443").unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
        assert!(!err.message().contains("SUPERSECRET"), "{}", err.message());
        assert!(!err.message().contains("admin"), "{}", err.message());

        let q_err =
            RemoteClientConfig::new("https://127.0.0.1:6443/?token=QUERYSECRET").unwrap_err();
        assert_eq!(q_err.kind(), ClientErrorKind::InvalidArgument);
        assert!(
            !q_err.message().contains("QUERYSECRET"),
            "{}",
            q_err.message()
        );

        let mut cfg = RemoteClientConfig::new("https://127.0.0.1:6443").unwrap();
        cfg.server_url = "https://u:DBGSECRET@127.0.0.1:6443/?tok=DBGQUERY".to_owned();
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("DBGSECRET"), "{dbg}");
        assert!(!dbg.contains("DBGQUERY"), "{dbg}");

        // with_insecure_skip_tls_verify(false) resets InsecureSkipVerify to WebPkiRoots.
        let reset_cfg = RemoteClientConfig::new("https://127.0.0.1:6443")
            .unwrap()
            .with_insecure_skip_tls_verify(true)
            .with_insecure_skip_tls_verify(false);
        assert!(matches!(reset_cfg.ca_trust, crate::CaTrust::WebPkiRoots));
    }

    #[test]
    fn r3_p1_list_decode_budgets_generic_v1_list_listmeta_and_combined_typemeta() {
        use rk_api_meta::{List, ListMeta, RawExtension, TypeMeta};
        use rk_client_api::ContentFormat;
        use rk_wire::json::DecodeOptions;
        use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};
        use rk_wire::url::FieldValidation;
        use rk_wire::{encode_json, encode_protobuf};

        use crate::codec::decode_list_response_with_options;

        // (a) Itemless generic protobuf v1.List with huge `continue` string exceeds max_decoded_bytes.
        let itemless_list = List {
            type_meta: TypeMeta::new("v1", "List"),
            metadata: ListMeta {
                resource_version: "10".to_owned(),
                continue_: "c".repeat(2048),
                ..ListMeta::default()
            },
            items: Some(Vec::new()),
        };
        let mut pb_itemless = Vec::new();
        encode_protobuf(&itemless_list, &mut pb_itemless).unwrap();

        let mut mem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        mem_opts.max_decoded_bytes = 512;
        let err =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_itemless, &mem_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // Same itemless huge `continue` in JSON also exceeds max_decoded_bytes.
        let mut json_itemless = Vec::new();
        encode_json(&itemless_list, &mut json_itemless).unwrap();
        let err = decode_list_response_with_options(ContentFormat::Json, &json_itemless, &mem_opts)
            .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // Generic protobuf v1.List with many RawExtension items obeys max_elements & max_decoded_bytes.
        let many_items_list = List {
            type_meta: TypeMeta::new("v1", "List"),
            metadata: ListMeta {
                resource_version: "11".to_owned(),
                ..ListMeta::default()
            },
            items: Some(
                (0..20)
                    .map(|i| {
                        RawExtension::new(
                            format!(r#"{{"metadata":{{"name":"p{i}","resourceVersion":"11"}}}}"#)
                                .into_bytes(),
                        )
                    })
                    .collect(),
            ),
        };
        let mut pb_many = Vec::new();
        encode_protobuf(&many_items_list, &mut pb_many).unwrap();

        let mut elem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        elem_opts.max_elements = 5;
        let err = decode_list_response_with_options(ContentFormat::Protobuf, &pb_many, &elem_opts)
            .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-element"),
            "{}",
            err.message()
        );

        let err = decode_list_response_with_options(ContentFormat::Protobuf, &pb_many, &mem_opts)
            .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // (b) Combined TypeMeta > 256 bytes (each field individually <= 256 bytes: 140 + 140 = 280).
        let mut combined_tm = Vec::new();
        combined_tm.extend_from_slice(&MAGIC);
        put_key(&mut combined_tm, 1, WT_LEN);
        let tm = begin_nested(&mut combined_tm);
        put_bytes(&mut combined_tm, 1, &[b'v'; 140]);
        put_bytes(&mut combined_tm, 2, &[b'K'; 140]);
        end_nested(&mut combined_tm, tm);
        put_bytes(&mut combined_tm, 2, &[]);
        combined_tm.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);

        let default_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        let err =
            decode_list_response_with_options(ContentFormat::Protobuf, &combined_tm, &default_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(err.message().contains("TypeMeta"), "{}", err.message());
    }

    #[test]
    fn r3_p1_kubeconfig_unquotes_yaml_keys_and_rejects_unknown_cluster_keys() {
        // Double-quoted (including escape sequences) and single-quoted YAML keys must set CA & SNI
        // instead of silently falling back to WebPkiRoots.
        let quoted_kc = r#"apiVersion: v1
kind: Config
"current-context": "q-ctx"
'clusters':
- "name": cl
  "cluster":
    "server": "https://127.0.0.1:6443"
    "certificate\x2dauthority": "certs/private-ca.crt"
    'tls-server-name': 'apiserver.internal.example'
contexts:
- name: q-ctx
  context:
    'cluster': cl
    "user": u
users:
- name: u
  user:
    "token": "tok-quoted"
"#;
        let cfg = RemoteClientConfig::from_kubeconfig_yaml(quoted_kc).unwrap();
        match &cfg.ca_trust {
            crate::CaTrust::File(p) => assert_eq!(p, std::path::Path::new("certs/private-ca.crt")),
            other => panic!("expected CaTrust::File, got {other:?}"),
        }
        assert_eq!(
            cfg.tls_server_name.as_deref(),
            Some("apiserver.internal.example")
        );

        // Plain double-quoted `"certificate-authority"` also sets CaTrust::File.
        let plain_quoted_kc = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
    "certificate-authority": /etc/k8s/ca.crt
    'tls-server-name': kube.local
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {}
"#;
        let cfg2 = RemoteClientConfig::from_kubeconfig_yaml(plain_quoted_kc).unwrap();
        match &cfg2.ca_trust {
            crate::CaTrust::File(p) => assert_eq!(p, std::path::Path::new("/etc/k8s/ca.crt")),
            other => panic!("expected CaTrust::File, got {other:?}"),
        }
        assert_eq!(cfg2.tls_server_name.as_deref(), Some("kube.local"));

        // Unrecognized key under `cluster:` (e.g. typo or unsupported `proxy-url`) must fail closed.
        let typo_cluster = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
    cert-authority: /etc/k8s/ca.crt
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {}
"#;
        let err = RemoteClientConfig::from_kubeconfig_yaml(typo_cluster).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
        assert!(
            err.message().contains("cert-authority"),
            "{}",
            err.message()
        );

        let proxy_cluster = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
    proxy-url: http://proxy.internal:8080
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {}
"#;
        let err = RemoteClientConfig::from_kubeconfig_yaml(proxy_cluster).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
        assert!(err.message().contains("proxy-url"), "{}", err.message());

        // Empty default impersonation identity must be rejected at RemoteClient::from_config.
        let bad_imp_cfg = RemoteClientConfig::new("https://127.0.0.1:6443")
            .unwrap()
            .with_default_impersonate(rk_client_api::Identity::default());
        let err = crate::RemoteClient::from_config(bad_imp_cfg).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
    }

    #[test]
    fn r4_p1_json_list_typemeta_limit_and_listmeta_shard_info_and_duplicate_capacity_budget() {
        use rk_api_meta::{List, ListMeta, ShardInfo, TypeMeta};
        use rk_client_api::ContentFormat;
        use rk_wire::encode_json;
        use rk_wire::json::DecodeOptions;
        use rk_wire::url::FieldValidation;

        use crate::codec::decode_list_response_with_options;

        let default_opts = DecodeOptions::with_validation(FieldValidation::Ignore);

        // Fix 1: 257-byte combined JSON TypeMeta (`apiVersion` 253 + `kind` 4) rejected.
        let too_long_tm = List {
            type_meta: TypeMeta::new(&"v".repeat(253), "List"),
            metadata: ListMeta::default(),
            items: Some(Vec::new()),
        };
        let mut json_too_long = Vec::new();
        encode_json(&too_long_tm, &mut json_too_long).unwrap();
        let err =
            decode_list_response_with_options(ContentFormat::Json, &json_too_long, &default_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(err.message().contains("TypeMeta"), "{}", err.message());

        // Exact 256-byte combined JSON TypeMeta is accepted.
        let exact_tm = List {
            type_meta: TypeMeta::new(&"v".repeat(252), "List"),
            metadata: ListMeta::default(),
            items: Some(Vec::new()),
        };
        let mut json_exact = Vec::new();
        encode_json(&exact_tm, &mut json_exact).unwrap();
        let ok = decode_list_response_with_options(ContentFormat::Json, &json_exact, &default_opts)
            .expect("256-byte JSON TypeMeta must succeed");
        assert!(ok.is_empty());

        // Fix 2a: JSON ListMeta with large `shardInfo.selector` exceeds `max_decoded_bytes`.
        let mut mem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        mem_opts.max_decoded_bytes = 512;
        let big_shard_list = List {
            type_meta: TypeMeta::new("v1", "List"),
            metadata: ListMeta {
                resource_version: "10".to_owned(),
                shard_info: Some(Box::new(ShardInfo {
                    selector: "s".repeat(2048),
                })),
                ..ListMeta::default()
            },
            items: Some(Vec::new()),
        };
        let mut json_big_shard = Vec::new();
        encode_json(&big_shard_list, &mut json_big_shard).unwrap();
        let err =
            decode_list_response_with_options(ContentFormat::Json, &json_big_shard, &mem_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // Fix 2b: Duplicate-key JSON ListMeta where a large first value is overwritten by a
        // short second value still exceeds `max_decoded_bytes` due to retained String capacity.
        let dup_continue = format!(
            r#"{{"apiVersion":"v1","kind":"List","metadata":{{"continue":"{}","continue":"x"}},"items":[]}}"#,
            "c".repeat(2048)
        );
        let err = decode_list_response_with_options(
            ContentFormat::Json,
            dup_continue.as_bytes(),
            &mem_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        let dup_shard = format!(
            r#"{{"apiVersion":"v1","kind":"List","metadata":{{"shardInfo":{{"selector":"{}","selector":"x"}}}},"items":[]}}"#,
            "s".repeat(2048)
        );
        let err =
            decode_list_response_with_options(ContentFormat::Json, dup_shard.as_bytes(), &mem_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );
    }

    #[test]
    fn r4_p1_kubeconfig_empty_as_impersonation_and_p2_yaml_plain_key_delimiter() {
        // Fix 3: Explicit `as: ""` with no groups/UID/extras produces `Some(Identity { username: "" })`
        // and fails closed in `RemoteClient::from_config` rather than falling back to base creds.
        let empty_as_kc = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user:
    token: base-token
    as: ""
"#;
        let cfg = RemoteClientConfig::from_kubeconfig_yaml(empty_as_kc).unwrap();
        let imp = cfg
            .default_impersonate
            .as_ref()
            .expect("explicit empty `as` must preserve Some(Identity) rather than None");
        assert!(imp.username.is_empty());
        let err = crate::RemoteClient::from_config(cfg).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

        // Single-quoted `as: ''` also fails closed.
        let single_empty_as = empty_as_kc.replace(r#"as: """#, "as: ''");
        let err = crate::RemoteClient::from_kubeconfig_yaml(&single_empty_as).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);

        // Absent `as` still yields `default_impersonate == None` and succeeds.
        let no_as_kc = empty_as_kc.replace("    as: \"\"\n", "");
        let ok_cfg = RemoteClientConfig::from_kubeconfig_yaml(&no_as_kc).unwrap();
        assert!(ok_cfg.default_impersonate.is_none());
        assert!(crate::RemoteClient::from_config(ok_cfg).is_ok());

        // Fix 5: Unquoted plain key with interior colon (`tls-server-name:alias: example.com`)
        // must NOT split at the first colon; it must parse key `"tls-server-name:alias"` and
        // fail closed as an unknown cluster field.
        let colon_key_kc = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
    tls-server-name:alias: example.com
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user: {}
"#;
        let err = RemoteClientConfig::from_kubeconfig_yaml(colon_key_kc).unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::InvalidArgument);
        assert!(
            err.message().contains("tls-server-name:alias"),
            "{}",
            err.message()
        );

        // Valid plain key containing `:` in `as-user-extra` still parses cleanly.
        let extra_colon_kc = r#"apiVersion: v1
kind: Config
current-context: c
clusters:
- name: cl
  cluster:
    server: https://127.0.0.1:6443
contexts:
- name: c
  context:
    cluster: cl
    user: u
users:
- name: u
  user:
    as: alice
    as-user-extra:
      example.com:8080/role: [admin]
"#;
        let extra_cfg = RemoteClientConfig::from_kubeconfig_yaml(extra_colon_kc).unwrap();
        assert_eq!(
            extra_cfg
                .default_impersonate
                .as_ref()
                .and_then(|i| i.extra.get("example.com:8080/role")),
            Some(&vec!["admin".to_owned()])
        );
    }

    #[test]
    fn r4_p2_protobuf_list_meta_shard_info_empty_overwrite_and_required_api_version() {
        use rk_api_meta::{ListMeta, ShardInfo};
        use rk_client_api::ContentFormat;
        use rk_wire::json::DecodeOptions;
        use rk_wire::protobuf::{
            MAGIC, WT_LEN, begin_nested, encode_protobuf_body, end_nested, put_bytes, put_key,
        };
        use rk_wire::url::FieldValidation;

        use crate::codec::decode_list_response_with_options;

        let default_opts = DecodeOptions::with_validation(FieldValidation::Ignore);

        let wrap_pb_list = |api_version: &[u8], kind: &[u8], raw_body: &[u8]| -> Vec<u8> {
            let mut out = Vec::new();
            out.extend_from_slice(&MAGIC);
            put_key(&mut out, 1, WT_LEN);
            let tm = begin_nested(&mut out);
            put_bytes(&mut out, 1, api_version);
            put_bytes(&mut out, 2, kind);
            end_nested(&mut out, tm);
            put_bytes(&mut out, 2, raw_body);
            out.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
            out
        };

        // 1. Preserve `shard_info` in protobuf ListMeta and charge it against ListDecodeBudget.
        let mut meta_with_shard = Vec::new();
        encode_protobuf_body(
            &ListMeta {
                self_link: "/api/v1/pods".to_owned(),
                resource_version: "42".to_owned(),
                continue_: "tok-1".to_owned(),
                remaining_item_count: Some(7),
                shard_info: Some(Box::new(ShardInfo {
                    selector: "shard=alpha".to_owned(),
                })),
            },
            &mut meta_with_shard,
        )
        .unwrap();
        let mut body_shard = Vec::new();
        put_bytes(&mut body_shard, 1, &meta_with_shard);
        let pb_shard = wrap_pb_list(b"v1", b"List", &body_shard);
        let res =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_shard, &default_opts)
                .expect("protobuf List with shard_info");
        assert_eq!(
            res.metadata
                .shard_info
                .as_deref()
                .map(|s| s.selector.as_str()),
            Some("shard=alpha")
        );

        // Large protobuf `shard_info.selector` exceeds `max_decoded_bytes`.
        let mut big_shard_meta = Vec::new();
        encode_protobuf_body(
            &ListMeta {
                resource_version: "42".to_owned(),
                shard_info: Some(Box::new(ShardInfo {
                    selector: "s".repeat(1024),
                })),
                ..ListMeta::default()
            },
            &mut big_shard_meta,
        )
        .unwrap();
        let mut body_big_shard = Vec::new();
        put_bytes(&mut body_big_shard, 1, &big_shard_meta);
        let pb_big_shard = wrap_pb_list(b"v1", b"List", &body_big_shard);
        let mut mem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        mem_opts.max_decoded_bytes = 512;
        let err =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_big_shard, &mem_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // 2. Explicit empty overwrite across repeated protobuf `ListMeta` blocks clears earlier
        // non-empty `self_link` / `resource_version` / `continue_` while preserving omitted fields.
        let mut meta2_explicit_empty = Vec::new();
        put_bytes(&mut meta2_explicit_empty, 1, b""); // explicit empty self_link
        put_bytes(&mut meta2_explicit_empty, 2, b""); // explicit empty resource_version
        put_bytes(&mut meta2_explicit_empty, 3, b""); // explicit empty continue_
        let mut body_merged = Vec::new();
        put_bytes(&mut body_merged, 1, &meta_with_shard);
        put_bytes(&mut body_merged, 1, &meta2_explicit_empty);
        let pb_merged = wrap_pb_list(b"v1", b"List", &body_merged);
        let merged =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_merged, &default_opts)
                .expect("merged protobuf ListMeta");
        assert_eq!(merged.metadata.self_link, "");
        assert_eq!(merged.metadata.resource_version, "");
        assert_eq!(merged.metadata.continue_, "");
        assert_eq!(merged.metadata.remaining_item_count, Some(7));
        assert_eq!(
            merged
                .metadata
                .shard_info
                .as_deref()
                .map(|s| s.selector.as_str()),
            Some("shard=alpha")
        );

        // Explicit empty `shard_info.selector` overwrites earlier selector.
        let mut empty_shard_inner = Vec::new();
        put_bytes(&mut empty_shard_inner, 1, b"");
        let mut meta3_clear_shard = Vec::new();
        put_bytes(&mut meta3_clear_shard, 5, &empty_shard_inner);
        put_bytes(&mut body_merged, 1, &meta3_clear_shard);
        let pb_merged_clear = wrap_pb_list(b"v1", b"List", &body_merged);
        let cleared = decode_list_response_with_options(
            ContentFormat::Protobuf,
            &pb_merged_clear,
            &default_opts,
        )
        .expect("merged protobuf ListMeta with cleared shard selector");
        assert_eq!(
            cleared
                .metadata
                .shard_info
                .as_deref()
                .map(|s| s.selector.as_str()),
            Some("")
        );

        // 3. Generic protobuf `v1.List` with empty `apiVersion` is rejected.
        let pb_no_av = wrap_pb_list(b"", b"List", &body_shard);
        let err =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_no_av, &default_opts)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(err.message().contains("Version"), "{}", err.message());
    }

    #[test]
    fn r4_p2_pre_1970_imf_fixdate_parses_as_some_zero_and_rejects_invalid() {
        use std::time::{Duration, UNIX_EPOCH};

        use crate::codec::parse_retry_after_value;

        let now = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        assert_eq!(
            parse_retry_after_value("Wed, 31 Dec 1969 23:59:59 GMT", now),
            Some(0)
        );
        assert_eq!(
            parse_retry_after_value("Mon, 01 Jan 0001 00:00:00 GMT", now),
            Some(0)
        );
        assert_eq!(
            parse_retry_after_value("Thu, 29 Feb 1968 12:00:00 GMT", now),
            Some(0)
        );
        // Syntactically or calendrically invalid pre-1970 dates still return None.
        assert_eq!(
            parse_retry_after_value("Mon, 01 Jan 0000 00:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_value("Wed, 32 Dec 1969 23:59:59 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_value("Sat, 29 Feb 1969 12:00:00 GMT", now),
            None
        );
        assert_eq!(
            parse_retry_after_value("Wed, 31 Foo 1969 23:59:59 GMT", now),
            None
        );
    }

    #[test]
    fn r5_p1_json_list_enforces_budget_during_decode_before_duplicate_null_overwrite() {
        use rk_client_api::ContentFormat;
        use rk_wire::json::DecodeOptions;
        use rk_wire::url::FieldValidation;

        use crate::codec::decode_list_response_with_options;

        let mut mem_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        mem_opts.max_decoded_bytes = 512;

        // Exact P1 Finding 2 reproducer: huge `shardInfo.selector` overwritten by duplicate
        // `"shardInfo": null` under permissive validation MUST fail during decode before
        // exceeding `max_decoded_bytes`.
        let null_overwrite = format!(
            r#"{{"apiVersion":"v1","kind":"List","metadata":{{"shardInfo":{{"selector":"{}"}},"shardInfo":null}},"items":[]}}"#,
            "s".repeat(2048)
        );
        let err = decode_list_response_with_options(
            ContentFormat::Json,
            null_overwrite.as_bytes(),
            &mem_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("budget exceeded") && err.message().contains("decoded-memory"),
            "{}",
            err.message()
        );

        // Duplicate `"shardInfo"` object overwriting oversized selector with a tiny object also fails.
        let obj_overwrite = format!(
            r#"{{"apiVersion":"v1","kind":"List","metadata":{{"shardInfo":{{"selector":"{}"}},"shardInfo":{{"selector":"x"}}}},"items":[]}}"#,
            "s".repeat(2048)
        );
        let err = decode_list_response_with_options(
            ContentFormat::Json,
            obj_overwrite.as_bytes(),
            &mem_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("budget exceeded"),
            "{}",
            err.message()
        );

        // Duplicate `"items"` array where a huge first array is replaced by `"items": []` also fails.
        let items_overwrite = format!(
            r#"{{"apiVersion":"v1","kind":"List","metadata":{{}},"items":[{{"metadata":{{"name":"{}"}}}}],"items":[]}}"#,
            "p".repeat(2048)
        );
        let err = decode_list_response_with_options(
            ContentFormat::Json,
            items_overwrite.as_bytes(),
            &mem_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("budget exceeded"),
            "{}",
            err.message()
        );

        // Oversized `apiVersion` overwritten by `"apiVersion": "v1"` still fails immediately.
        let tm_overwrite = format!(
            r#"{{"apiVersion":"{}","apiVersion":"v1","kind":"List","metadata":{{}},"items":[]}}"#,
            "v".repeat(512)
        );
        let default_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        let err = decode_list_response_with_options(
            ContentFormat::Json,
            tm_overwrite.as_bytes(),
            &default_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(err.message().contains("TypeMeta"), "{}", err.message());

        // Within-budget duplicate `"shardInfo": null` preserves Go `encoding/json` null-reset semantics.
        let small_null_overwrite = br#"{"apiVersion":"v1","kind":"List","metadata":{"resourceVersion":"7","shardInfo":{"selector":"ok"},"shardInfo":null},"items":[]}"#;
        let ok =
            decode_list_response_with_options(ContentFormat::Json, small_null_overwrite, &mem_opts)
                .expect("within-budget duplicate shardInfo null must succeed under Ignore");
        assert_eq!(ok.resource_version(), "7");
        assert!(ok.metadata.shard_info.is_none());

        // Strict validation rejects duplicate `"shardInfo"` even when within budget.
        let strict_opts = DecodeOptions::with_validation(FieldValidation::Strict);
        let err = decode_list_response_with_options(
            ContentFormat::Json,
            small_null_overwrite,
            &strict_opts,
        )
        .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(err.message().contains("duplicate"), "{}", err.message());
    }

    #[test]
    fn r6_json_item_rv_direct_scan_preserves_rv_at_max_elements_1_and_charges_before_alloc() {
        use rk_api_meta::ListMeta;
        use rk_client_api::{ContentFormat, RawObject};
        use rk_wire::json::DecodeOptions;
        use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};
        use rk_wire::url::FieldValidation;

        use crate::codec::decode_list_response_with_options;

        let build_generic_pb_list = |items: &[&[u8]]| -> Vec<u8> {
            let mut raw_body = Vec::new();
            for item in items {
                let mut ext = Vec::new();
                put_bytes(&mut ext, 1, item);
                put_bytes(&mut raw_body, 2, &ext);
            }
            let mut pb = Vec::new();
            pb.extend_from_slice(&MAGIC);
            put_key(&mut pb, 1, WT_LEN);
            let tm = begin_nested(&mut pb);
            put_bytes(&mut pb, 1, b"v1");
            put_bytes(&mut pb, 2, b"List");
            end_nested(&mut pb, tm);
            put_bytes(&mut pb, 2, &raw_body);
            pb.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
            pb
        };

        // 1. With max_elements = 1 and no collection metadata, decoding a 1-item JSON List
        //    must succeed AND preserve `item.resource_version == "123"` (no nested element charge).
        let item_json = br#"{"metadata":{"name":"a","resourceVersion":"123"}}"#;
        let list_json = br#"{"apiVersion":"v1","kind":"List","items":[{"metadata":{"name":"a","resourceVersion":"123"}}]}"#;
        let mut elem1_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        elem1_opts.max_elements = 1;
        let list = decode_list_response_with_options(ContentFormat::Json, list_json, &elem1_opts)
            .expect("1-item JSON List with max_elements=1 must succeed");
        assert_eq!(list.items.len(), 1);
        assert_eq!(list.items[0].resource_version, "123");
        assert_eq!(list.items[0].body.as_slice(), item_json);
        assert_eq!(list.items.capacity(), 1);

        // Duplicate `"metadata"` / `"resourceVersion"` fields: last string value wins,
        // while `"resourceVersion": null` / `"metadata": null` preserves the prior value.
        let dup_rv_list = br#"{"apiVersion":"v1","kind":"List","items":[{"metadata":{"resourceVersion":"1","resourceVersion":"2"},"meta\u0064ata":{"name":"a","resource\u0056ersion":"3","resourceVersion":null},"metadata":null}]}"#;
        let dup = decode_list_response_with_options(ContentFormat::Json, dup_rv_list, &elem1_opts)
            .expect("duplicate metadata/resourceVersion must decode");
        assert_eq!(dup.items.len(), 1);
        assert_eq!(dup.items[0].resource_version, "3");

        // Generic protobuf v1.List wrapping a JSON RawExtension item also preserves rv at max_elements = 1.
        let pb_list = build_generic_pb_list(&[item_json]);
        let pb_ok =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_list, &elem1_opts)
                .expect("1-item protobuf v1.List with max_elements=1 must succeed");
        assert_eq!(pb_ok.items.len(), 1);
        assert_eq!(pb_ok.items[0].resource_version, "123");

        // 2. Item `resourceVersion` string alone pushes total memory over `max_decoded_bytes`:
        //    must fail with decoded-memory budget error (never silently swallowed into `""`)
        //    BEFORE allocating the `resourceVersion` String.
        let rv_str = "r".repeat(120);
        let rv_item = format!(r#"{{"metadata":{{"name":"a","resourceVersion":"{rv_str}"}}}}"#);
        let rv_list = format!(r#"{{"apiVersion":"v1","kind":"List","items":[{rv_item}]}}"#);
        let exact_bytes = core::mem::size_of::<ListMeta>()
            + "v1".len()
            + "List".len()
            + core::mem::size_of::<RawObject>()
            + rv_item.len()
            + rv_str.len();

        // One byte short of `rv_str.len()` must fail with a decoded-memory budget error.
        let mut tight_fail = DecodeOptions::with_validation(FieldValidation::Ignore);
        tight_fail.max_elements = 1;
        tight_fail.max_decoded_bytes = u32::try_from(exact_bytes - 1).unwrap();
        let err =
            decode_list_response_with_options(ContentFormat::Json, rv_list.as_bytes(), &tight_fail)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory") && err.message().contains("budget exceeded"),
            "{}",
            err.message()
        );

        // At exact budget, decoding succeeds and preserves the full `rv_str`.
        let mut tight_ok = tight_fail;
        tight_ok.max_decoded_bytes = u32::try_from(exact_bytes).unwrap();
        let ok =
            decode_list_response_with_options(ContentFormat::Json, rv_list.as_bytes(), &tight_ok)
                .expect("exact-fit budget must succeed");
        assert_eq!(ok.items.len(), 1);
        assert_eq!(ok.items[0].resource_version, rv_str);

        // Same rv-only budget rejection on generic protobuf v1.List containing a JSON item.
        let pb_rv = build_generic_pb_list(&[rv_item.as_bytes()]);
        let pb_exact = core::mem::size_of::<RawObject>() + rv_item.len() + rv_str.len();
        let mut pb_tight_fail = DecodeOptions::with_validation(FieldValidation::Ignore);
        pb_tight_fail.max_elements = 1;
        pb_tight_fail.max_decoded_bytes = u32::try_from(pb_exact - 1).unwrap();
        let err =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_rv, &pb_tight_fail)
                .unwrap_err();
        assert_eq!(err.kind(), ClientErrorKind::Codec);
        assert!(
            err.message().contains("decoded-memory") && err.message().contains("budget exceeded"),
            "{}",
            err.message()
        );
        let mut pb_tight_ok = pb_tight_fail;
        pb_tight_ok.max_decoded_bytes = u32::try_from(pb_exact).unwrap();
        let pb_rv_ok =
            decode_list_response_with_options(ContentFormat::Protobuf, &pb_rv, &pb_tight_ok)
                .expect("exact-fit protobuf v1.List budget must succeed");
        assert_eq!(pb_rv_ok.items.len(), 1);
        assert_eq!(pb_rv_ok.items[0].resource_version, rv_str);
    }

    #[test]
    fn r6_list_items_vec_capacity_growth_strictly_bounded_by_max_decoded_bytes() {
        use rk_api_meta::ListMeta;
        use rk_client_api::{ContentFormat, RawObject};
        use rk_wire::json::DecodeOptions;
        use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};
        use rk_wire::url::FieldValidation;

        use crate::codec::{decode_list_response_with_options, wrap_protobuf_envelope};

        let slot = core::mem::size_of::<RawObject>();

        // Helper asserting the strict capacity + item-bytes invariant on every successful decode.
        let assert_capacity_invariant = |items: &[RawObject], cap: usize, max_bytes: usize| {
            let total_item_bytes: usize = items
                .iter()
                .map(|it| it.body.len() + it.resource_version.capacity())
                .sum();
            assert!(
                cap * slot + total_item_bytes <= max_bytes,
                "items.capacity() ({cap}) * size_of::<RawObject>() ({slot}) + total_item_bytes ({total_item_bytes}) = {} > max_decoded_bytes ({max_bytes})",
                cap * slot + total_item_bytes
            );
        };

        // 1. JSON List across geometric growth boundaries (4->5 and 8->9 items).
        //    Standard `Vec::push` would double 4->8 and 8->16 and overshoot `max_decoded_bytes`.
        for count in [1_usize, 4, 5, 8, 9] {
            let item = r#"{"metadata":{"name":"p","resourceVersion":"7"}}"#;
            let items_str = vec![item; count].join(",");
            let body = format!(r#"{{"apiVersion":"v1","kind":"List","items":[{items_str}]}}"#);
            let exact = core::mem::size_of::<ListMeta>()
                + "v1".len()
                + "List".len()
                + count * (slot + item.len() + "7".len());

            // Exact budget for `count` items must succeed with `capacity() == count` (never doubled).
            let mut opts = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts.max_decoded_bytes = u32::try_from(exact).unwrap();
            let list =
                decode_list_response_with_options(ContentFormat::Json, body.as_bytes(), &opts)
                    .unwrap_or_else(|e| panic!("JSON count={count} exact={exact} failed: {e}"));
            assert_eq!(list.items.len(), count);
            assert_eq!(list.items.capacity(), count);
            assert_capacity_invariant(&list.items, list.items.capacity(), exact);

            // Slightly above exact budget (not enough for another full slot) still obeys invariant.
            let mut opts_slack = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts_slack.max_decoded_bytes = u32::try_from(exact + slot - 1).unwrap();
            let list_slack = decode_list_response_with_options(
                ContentFormat::Json,
                body.as_bytes(),
                &opts_slack,
            )
            .unwrap();
            assert_eq!(list_slack.items.len(), count);
            assert_capacity_invariant(
                &list_slack.items,
                list_slack.items.capacity(),
                exact + slot - 1,
            );

            // One byte below exact budget must be rejected cleanly.
            let mut opts_fail = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts_fail.max_decoded_bytes = u32::try_from(exact - 1).unwrap();
            let err =
                decode_list_response_with_options(ContentFormat::Json, body.as_bytes(), &opts_fail)
                    .unwrap_err();
            assert_eq!(err.kind(), ClientErrorKind::Codec);
            assert!(
                err.message().contains("decoded-memory")
                    && err.message().contains("budget exceeded"),
                "{}",
                err.message()
            );
        }

        // 2. Protobuf generic `v1.List` across 5 and 9 items (growth boundaries 4->5, 8->9).
        for count in [5_usize, 9] {
            let item = br#"{"metadata":{"name":"p","resourceVersion":"7"}}"#;
            let mut raw_body = Vec::new();
            for _ in 0..count {
                let mut ext = Vec::new();
                put_bytes(&mut ext, 1, item);
                put_bytes(&mut raw_body, 2, &ext);
            }
            let mut pb = Vec::new();
            pb.extend_from_slice(&MAGIC);
            put_key(&mut pb, 1, WT_LEN);
            let tm = begin_nested(&mut pb);
            put_bytes(&mut pb, 1, b"v1");
            put_bytes(&mut pb, 2, b"List");
            end_nested(&mut pb, tm);
            put_bytes(&mut pb, 2, &raw_body);
            pb.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
            let exact = count * (slot + item.len() + "7".len());

            let mut opts = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts.max_decoded_bytes = u32::try_from(exact).unwrap();
            let list = decode_list_response_with_options(ContentFormat::Protobuf, &pb, &opts)
                .unwrap_or_else(|e| panic!("PB generic count={count} exact={exact} failed: {e}"));
            assert_eq!(list.items.len(), count);
            assert_eq!(list.items.capacity(), count);
            assert_capacity_invariant(&list.items, list.items.capacity(), exact);

            let mut opts_fail = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts_fail.max_decoded_bytes = u32::try_from(exact - 1).unwrap();
            let err = decode_list_response_with_options(ContentFormat::Protobuf, &pb, &opts_fail)
                .unwrap_err();
            assert_eq!(err.kind(), ClientErrorKind::Codec);
            assert!(
                err.message().contains("decoded-memory")
                    && err.message().contains("budget exceeded"),
                "{}",
                err.message()
            );
        }

        // 3. Protobuf typed `PodList` across 5 and 9 items (growth boundaries 4->5, 8->9).
        for count in [5_usize, 9] {
            let mut raw_body = Vec::new();
            for _ in 0..count {
                put_bytes(&mut raw_body, 2, &[]);
            }
            let mut pb = Vec::new();
            pb.extend_from_slice(&MAGIC);
            put_key(&mut pb, 1, WT_LEN);
            let tm = begin_nested(&mut pb);
            put_bytes(&mut pb, 1, b"v1");
            put_bytes(&mut pb, 2, b"PodList");
            end_nested(&mut pb, tm);
            put_bytes(&mut pb, 2, &raw_body);
            pb.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);

            let env_len = wrap_protobuf_envelope("v1", "Pod", &[]).len();
            let exact = count * (slot + env_len);

            let mut opts = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts.max_decoded_bytes = u32::try_from(exact).unwrap();
            let list = decode_list_response_with_options(ContentFormat::Protobuf, &pb, &opts)
                .unwrap_or_else(|e| panic!("PB typed count={count} exact={exact} failed: {e}"));
            assert_eq!(list.items.len(), count);
            assert_eq!(list.items.capacity(), count);
            assert_capacity_invariant(&list.items, list.items.capacity(), exact);

            let mut opts_fail = DecodeOptions::with_validation(FieldValidation::Ignore);
            opts_fail.max_decoded_bytes = u32::try_from(exact - 1).unwrap();
            let err = decode_list_response_with_options(ContentFormat::Protobuf, &pb, &opts_fail)
                .unwrap_err();
            assert_eq!(err.kind(), ClientErrorKind::Codec);
            assert!(
                err.message().contains("decoded-memory")
                    && err.message().contains("budget exceeded"),
                "{}",
                err.message()
            );
        }
    }

    #[test]
    fn r7_short_key_from_decodes_escaped_keys_on_stack_and_rejects_oversized() {
        use rk_client_api::ContentFormat;
        use rk_wire::json::DecodeOptions;
        use rk_wire::url::FieldValidation;

        use crate::codec::{ShortKey, decode_list_response_with_options, short_key_from};

        let esc_meta = br#""\u006d\u0065\u0074\u0061\u0064\u0061\u0074\u0061""#;
        let meta_key = short_key_from(esc_meta, 0, esc_meta.len(), 8)
            .expect("escaped metadata must decode on stack");
        assert_eq!(meta_key.as_str(), Some("metadata"));

        let esc_rv = br#""\u0072\u0065\u0073\u006f\u0075\u0072\u0063\u0065\u0056\u0065\u0072\u0073\u0069\u006f\u006e""#;
        let rv_key = short_key_from(esc_rv, 0, esc_rv.len(), 15)
            .expect("escaped resourceVersion must decode on stack");
        assert_eq!(rv_key.as_str(), Some("resourceVersion"));

        // Exact 32-byte decoded key succeeds; 33-byte decoded key returns None.
        let exact32 = br#""\u0061aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#;
        let k32 = short_key_from(exact32, 0, exact32.len(), 32)
            .expect("32-byte escaped key must fit in ShortKey");
        assert_eq!(k32.as_bytes().len(), 32);
        let over33 = br#""\u0061aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa""#;
        assert!(short_key_from(over33, 0, over33.len(), 33).is_none());
        // Even if a caller passes a smaller `decoded_len` hint, decoding past 32 bytes returns None.
        assert!(short_key_from(over33, 0, over33.len(), 32).is_none());

        // Surrogate pair and standard short escapes decode accurately on the stack.
        let mixed = br#""a\"\\\t\uD83D\uDE00""#;
        let mixed_key =
            short_key_from(mixed, 0, mixed.len(), 8).expect("mixed escapes must decode on stack");
        assert_eq!(mixed_key.as_str(), Some("a\"\\\t\u{1F600}"));
        assert_eq!(
            ShortKey::as_bytes(&mixed_key),
            "a\"\\\t\u{1F600}".as_bytes()
        );

        // Full JSON List with fully escaped top-level and nested keys decodes accurately.
        let escaped_list = br#"{"\u0061\u0070\u0069\u0056\u0065\u0072\u0073\u0069\u006f\u006e":"v1","kind":"List","\u006d\u0065\u0074\u0061\u0064\u0061\u0074\u0061":{"\u0072\u0065\u0073\u006f\u0075\u0072\u0063\u0065\u0056\u0065\u0072\u0073\u0069\u006f\u006e":"list-rv-7"},"items":[{"\u006d\u0065\u0074\u0061\u0064\u0061\u0074\u0061":{"name":"p1","\u0072\u0065\u0073\u006f\u0075\u0072\u0063\u0065\u0056\u0065\u0072\u0073\u0069\u006f\u006e":"item-rv-9"}}]}"#;
        let opts = DecodeOptions::with_validation(FieldValidation::Strict);
        let decoded = decode_list_response_with_options(ContentFormat::Json, escaped_list, &opts)
            .expect("JSON List with escaped keys must decode under Strict validation");
        assert_eq!(decoded.resource_version(), "list-rv-7");
        assert_eq!(decoded.items.len(), 1);
        assert_eq!(decoded.items[0].resource_version, "item-rv-9");
    }

    #[test]
    fn r7_reclaim_speculative_vec_slack_allows_exact_fit_2_item_lists_across_all_decoders() {
        use rk_api_meta::ListMeta;
        use rk_client_api::{ContentFormat, RawObject};
        use rk_wire::json::DecodeOptions;
        use rk_wire::protobuf::{MAGIC, WT_LEN, begin_nested, end_nested, put_bytes, put_key};
        use rk_wire::url::FieldValidation;

        use crate::codec::{decode_list_response_with_options, wrap_protobuf_envelope};

        let slot = core::mem::size_of::<RawObject>();
        // Choose payload2 large enough (> 4 * slot) so item 1 triggers speculative Vec growth to 4 slots.
        let pad = "x".repeat(slot.saturating_mul(6));

        let assert_exact_and_one_over =
            |label: &str,
             fmt: ContentFormat,
             body: &[u8],
             exact: usize,
             expected_rv1: &str,
             expected_rv2: &str| {
                let mut ok_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
                ok_opts.max_elements = 10;
                ok_opts.max_decoded_bytes = u32::try_from(exact).unwrap();

                let list = decode_list_response_with_options(fmt, body, &ok_opts)
                    .unwrap_or_else(|e| panic!("{label}: exact-fit ({exact} B) must succeed: {e}"));
                assert_eq!(list.items.len(), 2, "{label}: expected 2 items");
                assert_eq!(
                    list.items.capacity(),
                    2,
                    "{label}: reclaimed Vec must hold exact 2-slot capacity"
                );
                assert_eq!(list.items[0].resource_version, expected_rv1);
                assert_eq!(list.items[1].resource_version, expected_rv2);
                let item_bytes: usize = list
                    .items
                    .iter()
                    .map(|it| it.body.len() + it.resource_version.capacity())
                    .sum();
                assert!(
                    list.items.capacity() * slot + item_bytes <= exact,
                    "{label}: capacity invariant violated"
                );

                let mut fail_opts = ok_opts;
                fail_opts.max_decoded_bytes = u32::try_from(exact - 1).unwrap();
                let err = decode_list_response_with_options(fmt, body, &fail_opts).unwrap_err();
                assert_eq!(err.kind(), ClientErrorKind::Codec, "{label}");
                assert!(
                    err.message().contains("decoded-memory")
                        && err.message().contains("budget exceeded"),
                    "{label}: unexpected error: {}",
                    err.message()
                );
            };

        // 1. JSON `*List`: tiny item 1 + exact-fit large item 2.
        let json_item1 = r#"{"metadata":{"name":"a","resourceVersion":"1"}}"#;
        let json_item2 = format!(r#"{{"metadata":{{"name":"{pad}","resourceVersion":"2"}}}}"#);
        let json_body =
            format!(r#"{{"apiVersion":"v1","kind":"List","items":[{json_item1},{json_item2}]}}"#);
        let json_exact = core::mem::size_of::<ListMeta>()
            + "v1".len()
            + "List".len()
            + 2 * slot
            + json_item1.len()
            + "1".len()
            + json_item2.len()
            + "2".len();
        assert_exact_and_one_over(
            "JSON *List",
            ContentFormat::Json,
            json_body.as_bytes(),
            json_exact,
            "1",
            "2",
        );

        // 1b. JSON `*List` with `"metadata"` appearing AFTER `"items"` also reclaims Vec slack.
        let meta_rv = "m".repeat(slot.saturating_mul(6));
        let json_after_body = format!(
            r#"{{"apiVersion":"v1","kind":"List","items":[{json_item1}],"metadata":{{"resourceVersion":"{meta_rv}"}}}}"#
        );
        let json_after_exact = core::mem::size_of::<ListMeta>()
            + "v1".len()
            + "List".len()
            + slot
            + json_item1.len()
            + "1".len()
            + meta_rv.len();
        let mut after_opts = DecodeOptions::with_validation(FieldValidation::Ignore);
        after_opts.max_elements = 10;
        after_opts.max_decoded_bytes = u32::try_from(json_after_exact).unwrap();
        let after_ok = decode_list_response_with_options(
            ContentFormat::Json,
            json_after_body.as_bytes(),
            &after_opts,
        )
        .expect("JSON metadata after items must reclaim Vec slack on exact fit");
        assert_eq!(after_ok.items.len(), 1);
        assert_eq!(after_ok.items.capacity(), 1);
        assert_eq!(after_ok.resource_version(), meta_rv);
        let mut after_fail = after_opts;
        after_fail.max_decoded_bytes = u32::try_from(json_after_exact - 1).unwrap();
        assert_eq!(
            decode_list_response_with_options(
                ContentFormat::Json,
                json_after_body.as_bytes(),
                &after_fail
            )
            .unwrap_err()
            .kind(),
            ClientErrorKind::Codec
        );

        // 2. Protobuf generic `v1.List`: tiny item 1 + exact-fit large item 2.
        let mut pb_gen_raw = Vec::new();
        for item in [json_item1.as_bytes(), json_item2.as_bytes()] {
            let mut ext = Vec::new();
            put_bytes(&mut ext, 1, item);
            put_bytes(&mut pb_gen_raw, 2, &ext);
        }
        let mut pb_gen = Vec::new();
        pb_gen.extend_from_slice(&MAGIC);
        put_key(&mut pb_gen, 1, WT_LEN);
        let tm = begin_nested(&mut pb_gen);
        put_bytes(&mut pb_gen, 1, b"v1");
        put_bytes(&mut pb_gen, 2, b"List");
        end_nested(&mut pb_gen, tm);
        put_bytes(&mut pb_gen, 2, &pb_gen_raw);
        pb_gen.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
        let pb_gen_exact = 2 * slot + json_item1.len() + "1".len() + json_item2.len() + "2".len();
        assert_exact_and_one_over(
            "Protobuf generic v1.List",
            ContentFormat::Protobuf,
            &pb_gen,
            pb_gen_exact,
            "1",
            "2",
        );

        // 3. Protobuf typed `PodList`: tiny item 1 + exact-fit large item 2.
        let build_bare_pod = |name: &str, rv: &str| -> Vec<u8> {
            let mut meta = Vec::new();
            put_bytes(&mut meta, 1, name.as_bytes());
            put_bytes(&mut meta, 6, rv.as_bytes());
            let mut pod = Vec::new();
            put_bytes(&mut pod, 1, &meta);
            pod
        };
        let pod1 = build_bare_pod("a", "1");
        let pod2 = build_bare_pod(&pad, "2");
        let mut pb_typed_raw = Vec::new();
        put_bytes(&mut pb_typed_raw, 2, &pod1);
        put_bytes(&mut pb_typed_raw, 2, &pod2);
        let mut pb_typed = Vec::new();
        pb_typed.extend_from_slice(&MAGIC);
        put_key(&mut pb_typed, 1, WT_LEN);
        let tm2 = begin_nested(&mut pb_typed);
        put_bytes(&mut pb_typed, 1, b"v1");
        put_bytes(&mut pb_typed, 2, b"PodList");
        end_nested(&mut pb_typed, tm2);
        put_bytes(&mut pb_typed, 2, &pb_typed_raw);
        pb_typed.extend_from_slice(&[0x1a, 0x00, 0x22, 0x00]);
        let env1_len = wrap_protobuf_envelope("v1", "Pod", &pod1).len();
        let env2_len = wrap_protobuf_envelope("v1", "Pod", &pod2).len();
        let pb_typed_exact = 2 * slot + env1_len + "1".len() + env2_len + "2".len();
        assert_exact_and_one_over(
            "Protobuf typed PodList",
            ContentFormat::Protobuf,
            &pb_typed,
            pb_typed_exact,
            "1",
            "2",
        );
    }
}
