use std::sync::Arc;

use proptest::prelude::*;
use rk_client_api::Identity;

use super::*;

fn clean_segment() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9_-]{1,12}"
}

fn clean_path() -> impl Strategy<Value = String> {
    prop::collection::vec(clean_segment(), 1..=4).prop_map(|segs| format!("/{}", segs.join("/")))
}

proptest! {
    #[test]
    fn anonymous_path_never_panics_and_empty_always_allows(path in ".*") {
        prop_assert!(is_anonymous_path_allowed(&path, &[]));
    }

    #[test]
    fn anonymous_path_rejects_traversal_and_encoded_delimiters(
        prefix in clean_path(),
        bad in prop_oneof![
            Just(".."),
            Just("."),
            Just("%2e"),
            Just("%2E"),
            Just("%2f"),
            Just("%2F"),
            Just("%5c"),
            Just("%5C"),
            Just("\\"),
            Just("\0"),
            Just("a//b"),
        ],
        suffix in clean_segment(),
        use_root in any::<bool>(),
    ) {
        let conds = if use_root { vec!["/".to_owned()] } else { vec![prefix.clone()] };
        let candidate = format!("{prefix}/{bad}/{suffix}");
        prop_assert!(
            !is_anonymous_path_allowed(&candidate, &conds),
            "candidate={candidate:?} conds={conds:?}"
        );
    }

    #[test]
    fn anonymous_path_blocks_sibling_prefix_bypass(
        base in clean_path(),
        extra in "[a-zA-Z0-9_-]{1,8}",
        trailing in any::<bool>(),
    ) {
        let cond = if trailing { format!("{base}/") } else { base.clone() };
        let sibling = format!("{base}{extra}");
        prop_assert!(!is_anonymous_path_allowed(&sibling, &[cond]));
    }

    #[test]
    fn anonymous_path_allows_exact_and_clean_children_regardless_of_trailing_slash(
        base in clean_path(),
        child in clean_segment(),
        trailing in any::<bool>(),
    ) {
        let cond = if trailing { format!("{base}/") } else { base.clone() };
        let child_path = format!("{base}/{child}");
        prop_assert!(is_anonymous_path_allowed(&base, std::slice::from_ref(&cond)));
        prop_assert!(is_anonymous_path_allowed(&child_path, &[cond]));
    }

    #[test]
    fn anonymous_path_rejects_relative_and_arbitrary_when_conditions_non_empty(
        rel in "[a-zA-Z0-9_.-][a-zA-Z0-9_./-]{0,20}",
        cond in clean_path(),
    ) {
        prop_assert!(!is_anonymous_path_allowed(&rel, &[cond]));
    }

    #[test]
    fn validate_condition_path_rejects_invalid_and_accepts_clean(
        clean in clean_path(),
        bad in prop_oneof![
            Just("".to_owned()),
            Just("relative/path".to_owned()),
            Just("/healthz?verbose".to_owned()),
            Just("/healthz#frag".to_owned()),
            Just("/healthz with space".to_owned()),
            Just("/healthz/../secret".to_owned()),
            Just("//healthz".to_owned()),
            Just("/healthz\n".to_owned()),
            Just("/healthz\\x".to_owned()),
            Just("/healthz/%2e%2e".to_owned()),
        ],
    ) {
        prop_assert!(validate_anonymous_condition_path(&clean).is_ok());
        prop_assert!(validate_anonymous_condition_path("/").is_ok());
        prop_assert!(validate_anonymous_condition_path(&bad).is_err(), "bad={bad:?}");
    }

    #[test]
    fn guard_anonymous_never_blocks_authenticated_users(
        username in "[a-zA-Z0-9:_.-]{1,32}".prop_filter("not anonymous", |u| u != rk_client_api::USER_ANONYMOUS),
        path in ".*",
        cond in clean_path(),
    ) {
        let id = Arc::new(Identity::new(username));
        let conds = [cond];
        prop_assert!(guard_anonymous(Arc::clone(&id), &path, Some(&conds)).is_ok());
    }

    #[test]
    fn guard_anonymous_matches_predicate_for_anonymous_user(
        path in ".*",
        cond in clean_path(),
    ) {
        let id = Arc::new(Identity::anonymous());
        let conds = [cond];
        let allowed = is_anonymous_path_allowed(&path, &conds);
        let guarded = guard_anonymous(id, &path, Some(&conds)).is_ok();
        prop_assert_eq!(allowed, guarded);
    }

    #[test]
    fn audit_event_list_round_trips_arbitrary_json_items(
        items in prop::collection::vec(
            ("[a-z0-9-]{1,12}", "[a-zA-Z0-9 _/\"\\\\]{0,24}", 100u16..600u16),
            1..=40,
        )
    ) {
        let values: Vec<serde_json::Value> = items
            .into_iter()
            .map(|(id, msg, code)| {
                serde_json::json!({
                    "kind": "Event",
                    "apiVersion": "audit.k8s.io/v1",
                    "auditID": id,
                    "responseStatus": { "code": code, "message": msg },
                })
            })
            .collect();
        let encoded: Vec<String> = values.iter().map(serde_json::Value::to_string).collect();
        let list_str = format_audit_event_list(&encoded);
        let parsed: serde_json::Value = serde_json::from_str(&list_str).unwrap();
        prop_assert_eq!(&parsed["kind"], "EventList");
        prop_assert_eq!(&parsed["apiVersion"], "audit.k8s.io/v1");
        prop_assert_eq!(parsed["items"].as_array().unwrap(), &values);
    }

    #[test]
    fn parse_kubeconfig_never_panics_on_arbitrary_input(raw in ".{0,256}") {
        let _ = WebhookEndpoint::parse_kubeconfig(&raw);
    }

    #[test]
    fn parse_kubeconfig_redacts_secrets_in_debug_and_errors(
        token in "SECRET-[a-zA-Z0-9]{16,32}",
        bad_scheme in prop_oneof!["ftp", "file", "gopher", "ws", "wss"],
    ) {
        let yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: http://127.0.0.1:8080/hook\nusers:\n- name: u\n  user:\n    token: {token}\n"
        );
        let ep = WebhookEndpoint::parse_kubeconfig(&yaml).unwrap();
        let dbg = format!("{ep:?}");
        prop_assert!(!dbg.contains(&token), "Debug leaked bearer token");

        let bad_yaml = format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: c\n  cluster:\n    server: {bad_scheme}://127.0.0.1:8080/hook\nusers:\n- name: u\n  user:\n    token: {token}\n"
        );
        let err = WebhookEndpoint::parse_kubeconfig(&bad_yaml)
            .unwrap_err()
            .to_string();
        prop_assert!(!err.contains(&token), "Error leaked bearer token");
    }

    #[test]
    fn parse_kubeconfig_rejects_invalid_base64_ca(
        garbage in "[!@#$%^&*()_\\-]{4,24}",
    ) {
        let json = serde_json::json!({
            "apiVersion": "v1",
            "kind": "Config",
            "clusters": [{
                "name": "c",
                "cluster": {
                    "server": "https://127.0.0.1:8443/hook",
                    "certificate-authority-data": garbage,
                }
            }]
        })
        .to_string();
        prop_assert!(WebhookEndpoint::parse_kubeconfig(&json).is_err());
    }
}
