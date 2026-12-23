//! Golden kubeconfig merge, relative paths, base64, secrets, proxy, and exec plugin tests.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cognitive_complexity,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use kctl_dyndoc::{ParseLimits, parse_json};
use kctl_kubeconfig::{
    ClusterConfig, ContextConfig, EXEC_API_VERSION_V1, EXEC_API_VERSION_V1BETA1, ExecAuth,
    ExecConfig, ExecEnvVar, KubeConfig, Overrides, ProxyScheme, REDACTED_VALUE, SecretBytes,
    SecretString, UserConfig, decode_base64, encode_base64, in_cluster_config_from,
    load_from_paths, load_with_explicit, no_proxy_matches, parse_kubeconfig_yaml, parse_rfc3339,
    resolve_context, resolve_context_with_auth, resolve_proxy_with_env, serialize_kubeconfig_yaml,
    serialize_kubeconfig_yaml_redacted, set_cluster, set_context, set_credentials, use_context,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "kctl-kubeconfig-{prefix}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        if fs::remove_dir_all(&self.0).is_err() {
            // Best-effort cleanup in tests.
        }
    }
}

fn write_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    #[cfg(unix)]
    {
        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(&path, permissions).unwrap();
    }
    path
}

#[test]
fn golden_merge_matches_expected_json() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/golden/kubeconfig");
    let merged = load_from_paths([dir.join("a.yaml"), dir.join("b.yaml")]).unwrap();
    assert_eq!(merged.current_context.as_deref(), Some("ctx-a"));

    let shared = merged.clusters.get("shared").unwrap();
    assert_eq!(shared.server, "https://shared-a.golden.invalid:6443");
    assert_eq!(
        shared
            .certificate_authority_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"FAKE-TEST-ONLY-CA"
    );
    assert_eq!(
        merged
            .users
            .get("shared-user")
            .unwrap()
            .token
            .as_ref()
            .unwrap()
            .expose_secret(),
        "FAKE-TEST-ONLY-TOKEN-A"
    );
    let ctx_b = merged.contexts.get("ctx-b").unwrap();
    assert_eq!(ctx_b.cluster, "cluster-b");
    assert_eq!(ctx_b.user, "user-b");
    assert_eq!(ctx_b.namespace, None);
    assert_eq!(
        merged
            .contexts
            .get("shared-ctx")
            .unwrap()
            .namespace
            .as_deref(),
        Some("a-namespace")
    );

    let expected_text = fs::read_to_string(dir.join("expected_merged.json")).unwrap();
    let expected = parse_json(expected_text.as_bytes(), ParseLimits::default()).unwrap();
    let actual = merged.to_dyn_doc(false).unwrap();
    assert!(
        actual.doc_eq(&expected),
        "merged kubeconfig document must match expected_merged.json exactly"
    );

    let yaml = serialize_kubeconfig_yaml(&merged, false).unwrap();
    let reparsed = parse_kubeconfig_yaml(&yaml).unwrap();
    assert!(reparsed.to_dyn_doc(false).unwrap().doc_eq(&expected));

    // Missing files are skipped while remaining paths still merge first-file-wins.
    let missing = dir.join("does-not-exist.yaml");
    let fallback = load_from_paths([missing, dir.join("a.yaml")]).unwrap();
    assert_eq!(fallback.current_context.as_deref(), Some("ctx-a"));
    assert_eq!(fallback.clusters.len(), 2);
    assert_eq!(fallback.users.len(), 2);
    assert_eq!(fallback.contexts.len(), 2);

    // Resolve current context and overrides.
    let resolved = resolve_context(&merged, &Overrides::default()).unwrap();
    assert_eq!(resolved.server, "https://a.golden.invalid:6443");
    assert_eq!(resolved.namespace, "default");
    assert!(resolved.insecure_skip_tls_verify);
    assert_eq!(
        resolved.token.as_ref().unwrap().expose_secret(),
        "FAKE-TEST-ONLY-TOKEN-A-SECONDARY"
    );
    let overridden = resolve_context(
        &merged,
        &Overrides {
            context: Some("ctx-b".to_owned()),
            namespace: Some("ops".to_owned()),
            server: Some("https://override.invalid:6443".to_owned()),
            token: Some(SecretString::new("override-token")),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(overridden.server, "https://override.invalid:6443");
    assert_eq!(overridden.namespace, "ops");
    assert_eq!(
        overridden.token.as_ref().unwrap().expose_secret(),
        "override-token"
    );
    assert_eq!(
        overridden
            .certificate_authority_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"FAKE-TEST-ONLY-CA"
    );
}

#[test]
fn overrides_impersonate_uid_replaces_user_uid() {
    let mut config = KubeConfig::default();
    config.clusters.insert(
        "c".to_owned(),
        ClusterConfig {
            server: "https://example.invalid:6443".to_owned(),
            ..Default::default()
        },
    );
    config.users.insert(
        "u".to_owned(),
        UserConfig {
            impersonate: Some("as-user".to_owned()),
            impersonate_uid: Some("uid-old".to_owned()),
            ..Default::default()
        },
    );
    config.contexts.insert(
        "ctx".to_owned(),
        ContextConfig {
            cluster: "c".to_owned(),
            user: "u".to_owned(),
            namespace: None,
        },
    );
    config.current_context = Some("ctx".to_owned());

    let resolved = resolve_context(
        &config,
        &Overrides {
            impersonate_uid: Some("uid-42".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(resolved.impersonate_uid.as_deref(), Some("uid-42"));

    let unresolved_override = resolve_context(
        &config,
        &Overrides {
            impersonate_uid: Some(String::new()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        unresolved_override.impersonate_uid.as_deref(),
        Some("uid-old")
    );
}

#[test]
fn explicit_kubeconfig_missing_file_and_invalid_api_version_errors() {
    let tmp = TempDir::new("explicit-errors");
    let missing = tmp.path().join("missing");
    let missing_error = load_with_explicit(Some(&missing)).unwrap_err();
    assert_eq!(
        missing_error.kind(),
        kctl_kubeconfig::KubeconfigErrorKind::Io
    );
    assert!(
        missing_error
            .to_string()
            .contains(&format!("{}: no such file or directory", missing.display())),
        "unexpected error: {missing_error}"
    );

    let invalid_path = tmp.path().join("newconfig.yaml");
    fs::write(&invalid_path, "apiVersion: v-1\nkind: Config\n").unwrap();
    let explicit_error = load_with_explicit(Some(&invalid_path)).unwrap_err();
    let rendered = explicit_error.to_string();
    assert!(rendered.contains("error loading config file"), "{rendered}");
    assert!(
        rendered.contains(&invalid_path.display().to_string()),
        "{rendered}"
    );

    let paths_error = load_from_paths([&invalid_path]).unwrap_err();
    let rendered = paths_error.to_string();
    assert!(rendered.contains("error loading config file"), "{rendered}");
    assert!(
        rendered.contains(&invalid_path.display().to_string()),
        "{rendered}"
    );

    let yaml_error = parse_kubeconfig_yaml("apiVersion: v-1\nkind: Config\n").unwrap_err();
    assert!(
        yaml_error.to_string().contains("error loading config file"),
        "{yaml_error}"
    );
}

#[test]
fn resolve_context_missing_entities_match_upstream_wording() {
    let yaml = "\
apiVersion: v1
kind: Config
current-context: ctx
clusters:
- name: c
  cluster:
    server: https://example.invalid:6443
users:
- name: u
  user:
    token: test-token
contexts:
- name: ctx
  context:
    cluster: c
    user: u
";
    let config = parse_kubeconfig_yaml(yaml).unwrap();

    let missing_context = resolve_context(
        &config,
        &Overrides {
            context: Some("missing-context".to_owned()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(
        missing_context.kind(),
        kctl_kubeconfig::KubeconfigErrorKind::MissingContext
    );
    assert_eq!(
        missing_context.detail(),
        "context was not found for specified context: missing-context"
    );

    let missing_cluster = resolve_context(
        &config,
        &Overrides {
            cluster: Some("missing-cluster".to_owned()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(
        missing_cluster.kind(),
        kctl_kubeconfig::KubeconfigErrorKind::MissingCluster
    );
    assert_eq!(
        missing_cluster.detail(),
        "no server found for cluster \"missing-cluster\""
    );

    let missing_user = resolve_context(
        &config,
        &Overrides {
            user: Some("missing-user".to_owned()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(
        missing_user.kind(),
        kctl_kubeconfig::KubeconfigErrorKind::MissingUser
    );
    assert_eq!(
        missing_user.detail(),
        "auth info \"missing-user\" does not exist"
    );
}

#[test]
fn user_override_bypasses_missing_context_user() {
    let yaml = "\
apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test-cluster
  cluster:
    server: https://example.invalid:6443
users:
- name: admin-as-userb
  user:
    token: admin-token
    as: userb
    as-uid: abc123
contexts:
- name: test
  context:
    cluster: test-cluster
    user: test-admin
";
    let config = parse_kubeconfig_yaml(yaml).unwrap();
    assert!(!config.users.contains_key("test-admin"));

    let resolved = resolve_context(
        &config,
        &Overrides {
            user: Some("admin-as-userb".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(resolved.user_name.as_deref(), Some("admin-as-userb"));
    assert_eq!(
        resolved.token.as_ref().unwrap().expose_secret(),
        "admin-token"
    );
    assert_eq!(resolved.impersonate.as_deref(), Some("userb"));
    assert_eq!(resolved.impersonate_uid.as_deref(), Some("abc123"));
}

#[test]
fn duplicate_users_block_replaces_earlier_block() {
    let yaml = "\
apiVersion: v1
kind: Config
current-context: test
clusters:
- name: test-cluster
  cluster:
    server: https://example.invalid:6443
users:
- name: test-admin
  user:
    token: test-admin-token
- name: admin-as-userb
  user:
    token: admin-token
    as: userb
    as-uid: abc123
users:
- name: admin-as-userb
  user:
    token: admin-token
    as: userb
    as-uid: abc123
- name: as-uid-without-as
  user:
    token: admin-token
    as-uid: abc123
contexts:
- name: test
  context:
    cluster: test-cluster
    user: test-admin
";
    let config = parse_kubeconfig_yaml(yaml).unwrap();
    assert!(!config.users.contains_key("test-admin"));

    let uid_without_as = resolve_context(
        &config,
        &Overrides {
            user: Some("as-uid-without-as".to_owned()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        uid_without_as
            .to_string()
            .contains("without impersonating a user"),
        "unexpected error: {uid_without_as}"
    );
}

#[test]
fn as_uid_override_without_impersonation_errors() {
    let yaml = "\
apiVersion: v1
kind: Config
current-context: ctx
clusters:
- name: c
  cluster:
    server: https://example.invalid:6443
users:
- name: u
  user:
    token: test-token
contexts:
- name: ctx
  context:
    cluster: c
    user: u
";
    let config = parse_kubeconfig_yaml(yaml).unwrap();
    let error = resolve_context(
        &config,
        &Overrides {
            impersonate_uid: Some("abc123".to_owned()),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(
        error.to_string().contains("without impersonating a user"),
        "unexpected error: {error}"
    );
}

#[test]
fn as_user_extra_loads_overrides_and_round_trips() {
    let yaml = "\
apiVersion: v1
kind: Config
current-context: ctx
clusters:
- name: c
  cluster:
    server: https://example.invalid:6443
users:
- name: u
  user:
    as-user-extra:
      foo: bar
      scopes.authorization.openshift.io:
      - user:full
      - user:info
      single: value
contexts:
- name: ctx
  context:
    cluster: c
    user: u
";
    let config = parse_kubeconfig_yaml(yaml).unwrap();
    let user = config.users.get("u").unwrap();
    assert_eq!(user.impersonate_user_extra.len(), 4);
    assert!(
        user.impersonate_user_extra
            .contains(&("foo".to_owned(), "bar".to_owned()))
    );
    assert!(user.impersonate_user_extra.contains(&(
        "scopes.authorization.openshift.io".to_owned(),
        "user:full".to_owned()
    )));
    assert!(user.impersonate_user_extra.contains(&(
        "scopes.authorization.openshift.io".to_owned(),
        "user:info".to_owned()
    )));
    assert!(
        user.impersonate_user_extra
            .contains(&("single".to_owned(), "value".to_owned()))
    );

    let resolved = resolve_context(&config, &Overrides::default()).unwrap();
    assert_eq!(resolved.impersonate_user_extra, user.impersonate_user_extra);

    let override_extra = vec![
        ("baz".to_owned(), "one".to_owned()),
        ("baz".to_owned(), "two".to_owned()),
        (
            "scopes.authorization.openshift.io".to_owned(),
            "override".to_owned(),
        ),
    ];
    let overridden = resolve_context(
        &config,
        &Overrides {
            impersonate_user_extra: override_extra.clone(),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(overridden.impersonate_user_extra, override_extra);

    let mut mutated = config.clone();
    mutated.users.get_mut("u").unwrap().impersonate_user_extra = vec![
        ("foo".to_owned(), "one".to_owned()),
        ("foo".to_owned(), "two".to_owned()),
        (
            "scopes.authorization.openshift.io".to_owned(),
            "user:full".to_owned(),
        ),
    ];
    let serialized = serialize_kubeconfig_yaml(&mutated, false).unwrap();
    assert!(serialized.contains("as-user-extra"));
    let reparsed = parse_kubeconfig_yaml(&serialized).unwrap();
    let reparsed_user = reparsed.users.get("u").unwrap();
    assert_eq!(
        reparsed_user.impersonate_user_extra,
        vec![
            ("foo".to_owned(), "one".to_owned()),
            ("foo".to_owned(), "two".to_owned()),
            (
                "scopes.authorization.openshift.io".to_owned(),
                "user:full".to_owned()
            ),
        ]
    );
}

#[test]
fn relative_path_resolution_and_base64_decoding() {
    let tmp = TempDir::new("relative");
    fs::write(tmp.path().join("ca.crt"), b"FAKE-CA").unwrap();
    fs::write(tmp.path().join("client.crt"), b"CERT-PEM").unwrap();
    fs::write(tmp.path().join("client.key"), b"KEY-PEM").unwrap();
    fs::write(tmp.path().join("token.txt"), b"TOKEN-VALUE\n").unwrap();
    let config_path = tmp.path().join("config");
    let yaml = "\
apiVersion: v1
kind: Config
current-context: test
clusters:
- name: c
  cluster:
    server: https://example.invalid:6443
    certificate-authority: ca.crt
    certificate-authority-data: RkFLRS1URVNULU9OTFktQ0E=
- name: cfile
  cluster:
    server: https://file.invalid:6443
    certificate-authority: ca.crt
users:
- name: u
  user:
    tokenFile: token.txt
    client-certificate: client.crt
    client-key: client.key
contexts:
- name: test
  context:
    cluster: c
    user: u
    namespace: ns1
- name: file
  context:
    cluster: cfile
    user: u
";
    fs::write(&config_path, yaml).unwrap();
    let config = load_from_paths([&config_path]).unwrap();
    let cluster = config.clusters.get("c").unwrap();
    assert_eq!(
        Path::new(cluster.certificate_authority.as_deref().unwrap()),
        tmp.path().join("ca.crt")
    );
    assert_eq!(
        cluster
            .certificate_authority_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"FAKE-TEST-ONLY-CA"
    );
    let user = config.users.get("u").unwrap();
    assert_eq!(
        Path::new(user.token_file.as_deref().unwrap()),
        tmp.path().join("token.txt")
    );

    let resolved = resolve_context(&config, &Overrides::default()).unwrap();
    assert_eq!(resolved.server, "https://example.invalid:6443");
    assert_eq!(resolved.namespace, "ns1");
    assert_eq!(
        resolved
            .certificate_authority_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"FAKE-TEST-ONLY-CA"
    );
    assert_eq!(
        resolved
            .client_certificate_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"CERT-PEM"
    );
    assert_eq!(
        resolved.client_key_data.as_ref().unwrap().expose_secret(),
        b"KEY-PEM"
    );
    assert_eq!(
        resolved.token.as_ref().unwrap().expose_secret(),
        "TOKEN-VALUE"
    );
    assert_eq!(
        Path::new(resolved.client_certificate_path.as_deref().unwrap()),
        tmp.path().join("client.crt")
    );

    let file_resolved = resolve_context(
        &config,
        &Overrides {
            context: Some("file".to_owned()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(
        file_resolved
            .certificate_authority_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"FAKE-CA"
    );
    assert_eq!(file_resolved.namespace, "default");
}

#[test]
fn base64_roundtrip_and_validation() {
    assert_eq!(
        decode_base64("RkFLRS1URVNULU9OTFktQ0E=").unwrap(),
        b"FAKE-TEST-ONLY-CA"
    );
    assert_eq!(
        decode_base64(" RkFL RS1U RVNU LU9O TFkt Q0E= \n").unwrap(),
        b"FAKE-TEST-ONLY-CA"
    );
    assert_eq!(decode_base64("").unwrap(), Vec::<u8>::new());
    assert_eq!(decode_base64("Zm9v").unwrap(), b"foo");
    assert_eq!(decode_base64("Zm8=").unwrap(), b"fo");
    assert_eq!(decode_base64("Zg==").unwrap(), b"f");
    assert!(decode_base64("Zg=").is_err());
    assert!(decode_base64("A").is_err());
    assert!(decode_base64("*").is_err());
    assert!(decode_base64("AA=A").is_err());
    assert!(decode_base64("AB=A").is_err());

    let samples: &[&[u8]] = &[
        b"",
        b"a",
        b"ab",
        b"abc",
        b"hello world",
        &[0x00, 0xff, 0xfe, 0x01],
    ];
    for sample in samples {
        let encoded = encode_base64(sample);
        assert_eq!(decode_base64(&encoded).unwrap(), *sample);
    }
}

#[test]
fn secret_redaction_and_serialization_modes() {
    let secret = SecretString::new("super-secret-token");
    assert_eq!(format!("{secret:?}"), "[REDACTED]");
    assert_eq!(format!("{secret}"), "[REDACTED]");
    assert_eq!(secret.expose_secret(), "super-secret-token");
    let secret_bytes = SecretBytes::from_slice(b"super-secret-key");
    assert_eq!(format!("{secret_bytes:?}"), "[REDACTED]");
    assert_eq!(format!("{secret_bytes}"), "[REDACTED]");
    assert_eq!(secret_bytes.expose_secret(), b"super-secret-key");

    let mut config = KubeConfig::default();
    set_cluster(
        &mut config,
        "c",
        ClusterConfig {
            server: "https://example.invalid:6443".to_owned(),
            certificate_authority_data: Some(SecretBytes::from_slice(b"FAKE-CA")),
            ..Default::default()
        },
    );
    set_credentials(
        &mut config,
        "u",
        UserConfig {
            token: Some(SecretString::new("TOPSECRET")),
            password: Some(SecretString::new("PW_SECRET")),
            client_key_data: Some(SecretBytes::from_slice(b"PRIVATE_KEY_BYTES")),
            exec: Some(ExecConfig {
                api_version: EXEC_API_VERSION_V1.to_owned(),
                command: "plugin".to_owned(),
                env: vec![ExecEnvVar {
                    name: "ENV_SECRET".to_owned(),
                    value: "ENV_SECRET_VALUE".to_owned(),
                }],
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    set_context(
        &mut config,
        "ctx",
        ContextConfig {
            cluster: "c".to_owned(),
            user: "u".to_owned(),
            namespace: None,
        },
    );
    use_context(&mut config, "ctx").unwrap();
    assert_eq!(
        use_context(&mut config, "missing").unwrap_err().kind(),
        kctl_kubeconfig::KubeconfigErrorKind::MissingContext
    );

    let full = serialize_kubeconfig_yaml(&config, false).unwrap();
    assert!(full.contains("TOPSECRET"));
    assert!(full.contains("PW_SECRET"));
    assert!(full.contains("ENV_SECRET_VALUE"));
    assert!(full.contains(&encode_base64(b"PRIVATE_KEY_BYTES")));

    let redacted = serialize_kubeconfig_yaml_redacted(&config).unwrap();
    assert!(!redacted.contains("TOPSECRET"));
    assert!(!redacted.contains("PW_SECRET"));
    assert!(!redacted.contains("ENV_SECRET_VALUE"));
    assert!(!redacted.contains("PRIVATE_KEY_BYTES"));
    assert!(!redacted.contains(&encode_base64(b"PRIVATE_KEY_BYTES")));
    assert!(!redacted.contains(&encode_base64(b"FAKE-CA")));
    assert!(redacted.contains(REDACTED_VALUE));

    let debug = format!("{config:?}");
    assert!(!debug.contains("TOPSECRET"));
    assert!(!debug.contains("PW_SECRET"));
    assert!(!debug.contains("PRIVATE_KEY_BYTES"));
}

#[test]
fn no_proxy_matching_and_proxy_resolution() {
    assert!(no_proxy_matches(
        "api.example.com",
        Some(443),
        ".example.com"
    ));
    assert!(!no_proxy_matches("example.com", Some(443), ".example.com"));
    assert!(no_proxy_matches("example.com", Some(443), "example.com"));
    // Upstream Go httpproxy semantics: bare domain matches apex and subdomains.
    assert!(no_proxy_matches(
        "api.example.com",
        Some(443),
        "example.com"
    ));
    assert!(no_proxy_matches(
        "kubernetes.default.svc.cluster.local",
        Some(443),
        "cluster.local"
    ));
    assert!(!no_proxy_matches(
        "notexample.com",
        Some(443),
        "example.com"
    ));
    assert!(no_proxy_matches("anything.invalid", Some(80), "*"));
    assert!(no_proxy_matches("10.1.2.3", Some(443), "10.0.0.0/8"));
    assert!(!no_proxy_matches("11.1.2.3", Some(443), "10.0.0.0/8"));
    assert!(no_proxy_matches("fd00::1", Some(443), "fd00::/8"));
    assert!(no_proxy_matches("::1", Some(443), "[::1]"));
    assert!(no_proxy_matches(
        "api.example.com",
        Some(8443),
        ".example.com:8443"
    ));
    assert!(!no_proxy_matches(
        "api.example.com",
        Some(443),
        ".example.com:8443"
    ));
    assert!(no_proxy_matches(
        "foo.bar.example.com",
        None,
        "*.example.com"
    ));
    assert!(no_proxy_matches("localhost", None, "localhost"));
    // CVE-2025-22870: IPv6 zone IDs must not match DNS wildcard/suffix NO_PROXY rules.
    assert!(!no_proxy_matches(
        "[::1%25.example.com]",
        Some(443),
        "*.example.com"
    ));
    assert!(!no_proxy_matches(
        "::1%eth0.example.com",
        Some(443),
        ".example.com"
    ));

    // RFC 3339 far-future & Go zero timestamps must not overflow u64 nanoseconds.
    let far_future = parse_rfc3339("9999-12-31T23:59:59.123456789Z")
        .expect("far-future 9999 timestamp must parse");
    assert!(far_future > UNIX_EPOCH);
    let go_zero =
        parse_rfc3339("0001-01-01T00:00:00Z").expect("Go zero metav1.Time timestamp must parse");
    assert!(go_zero < UNIX_EPOCH);

    let mut env = BTreeMap::new();
    env.insert(
        "HTTPS_PROXY".to_owned(),
        "http://proxy.local:8080".to_owned(),
    );
    env.insert(
        "HTTP_PROXY".to_owned(),
        "http://http-proxy.local:3128".to_owned(),
    );
    env.insert(
        "NO_PROXY".to_owned(),
        "skip.example.com,.internal.example.com".to_owned(),
    );
    let lookup = |name: &str| env.get(name).cloned();

    let https_cluster = ClusterConfig {
        server: "https://api.example.com:6443".to_owned(),
        ..Default::default()
    };
    let proxy = resolve_proxy_with_env(&https_cluster, lookup)
        .unwrap()
        .unwrap();
    assert_eq!(proxy.scheme, ProxyScheme::Http);
    assert_eq!(proxy.host, "proxy.local");
    assert_eq!(proxy.port, 8080);

    let http_cluster = ClusterConfig {
        server: "http://api.example.com".to_owned(),
        ..Default::default()
    };
    let proxy = resolve_proxy_with_env(&http_cluster, lookup)
        .unwrap()
        .unwrap();
    assert_eq!(proxy.host, "http-proxy.local");
    assert_eq!(proxy.port, 3128);

    let skipped = ClusterConfig {
        server: "https://skip.example.com:6443".to_owned(),
        ..Default::default()
    };
    assert!(resolve_proxy_with_env(&skipped, lookup).unwrap().is_none());

    let suffix_skipped = ClusterConfig {
        server: "https://svc.internal.example.com".to_owned(),
        ..Default::default()
    };
    assert!(
        resolve_proxy_with_env(&suffix_skipped, lookup)
            .unwrap()
            .is_none()
    );

    let localhost = ClusterConfig {
        server: "https://localhost:6443".to_owned(),
        ..Default::default()
    };
    assert!(
        resolve_proxy_with_env(&localhost, lookup)
            .unwrap()
            .is_none()
    );

    let mut all_env = BTreeMap::new();
    all_env.insert("ALL_PROXY".to_owned(), "socks5://all.local:1080".to_owned());
    let all_lookup = |name: &str| all_env.get(name).cloned();
    let proxy = resolve_proxy_with_env(&https_cluster, all_lookup)
        .unwrap()
        .unwrap();
    assert_eq!(proxy.scheme, ProxyScheme::Socks5);
    assert_eq!(proxy.host, "all.local");
    assert_eq!(proxy.port, 1080);

    let cluster_proxy = ClusterConfig {
        server: "https://api.example.com".to_owned(),
        proxy_url: Some("socks5://user:pass@127.0.0.1:1080".to_owned()),
        ..Default::default()
    };
    let proxy = resolve_proxy_with_env(&cluster_proxy, |_| Some("http://ignored:3128".to_owned()))
        .unwrap()
        .unwrap();
    assert_eq!(proxy.scheme, ProxyScheme::Socks5);
    assert_eq!(proxy.host, "127.0.0.1");
    assert_eq!(proxy.port, 1080);
    assert_eq!(proxy.username.as_deref(), Some("user"));
    assert_eq!(proxy.password.as_ref().unwrap().expose_secret(), "pass");
    assert_eq!(proxy.to_string(), "socks5://127.0.0.1:1080");
    assert_eq!(proxy.full_url(), "socks5://user:pass@127.0.0.1:1080");
    let proxy_debug = format!("{proxy:?}");
    assert!(proxy_debug.contains("[REDACTED]"));
    assert!(!proxy_debug.contains("\"pass\""));

    let bad_proxy = ClusterConfig {
        server: "https://api.example.com".to_owned(),
        proxy_url: Some("ftp://bad.local:21".to_owned()),
        ..Default::default()
    };
    assert_eq!(
        resolve_proxy_with_env(&bad_proxy, lookup)
            .unwrap_err()
            .kind(),
        kctl_kubeconfig::KubeconfigErrorKind::InvalidProxyUrl
    );
}

#[test]
fn rfc3339_parsing_and_in_cluster_config() {
    let epoch = parse_rfc3339("2000-01-01T00:00:00Z").unwrap();
    assert_eq!(
        epoch.duration_since(UNIX_EPOCH).unwrap().as_secs(),
        946_684_800
    );
    assert_eq!(parse_rfc3339("2000-01-01T02:00:00+02:00").unwrap(), epoch);
    assert_eq!(
        parse_rfc3339("1970-01-01T00:00:00.5Z")
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap(),
        Duration::from_millis(500)
    );
    assert!(parse_rfc3339("not-a-time").is_err());
    assert!(parse_rfc3339("2024-02-30T00:00:00Z").is_err());

    let tmp = TempDir::new("in-cluster");
    let sa = tmp.path().join("sa");
    fs::create_dir_all(&sa).unwrap();
    fs::write(sa.join("token"), b" in-cluster-token \n").unwrap();
    fs::write(sa.join("ca.crt"), b"IN-CLUSTER-CA").unwrap();
    fs::write(sa.join("namespace"), b"kube-system\n").unwrap();
    let resolved = in_cluster_config_from(&sa, "10.0.0.1", "443").unwrap();
    assert_eq!(resolved.server, "https://10.0.0.1:443");
    assert_eq!(resolved.namespace, "kube-system");
    assert_eq!(
        resolved.token.as_ref().unwrap().expose_secret(),
        "in-cluster-token"
    );
    assert_eq!(
        resolved
            .certificate_authority_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"IN-CLUSTER-CA"
    );
    let ipv6 = in_cluster_config_from(&sa, "fd00::1", "6443").unwrap();
    assert_eq!(ipv6.server, "https://[fd00::1]:6443");
}

#[test]
fn exec_credential_plugin_v1_and_v1beta1_with_expiration_refresh() {
    let script_body = "\
#!/bin/sh
set -eu
printf '%s' \"$KUBERNETES_EXEC_INFO\" > \"$EXEC_INFO_FILE\"
n=0
if [ -f \"$COUNTER_FILE\" ]; then
  n=$(cat \"$COUNTER_FILE\")
fi
n=$((n + 1))
printf '%s' \"$n\" > \"$COUNTER_FILE\"
api=\"$PLUGIN_API_VERSION\"
case \"$n\" in
  1) token=\"expired-token\"; exp=\"2000-01-01T00:00:00Z\" ;;
  2) token=\"fresh-token\"; exp=\"2099-01-01T00:00:00Z\" ;;
  *) token=\"unexpected-token\"; exp=\"2099-01-01T00:00:00Z\" ;;
esac
printf '{\"apiVersion\":\"%s\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"%s\",\"expirationTimestamp\":\"%s\"}}\\n' \"$api\" \"$token\" \"$exp\"
";
    for api_version in [EXEC_API_VERSION_V1, EXEC_API_VERSION_V1BETA1] {
        let tmp = TempDir::new("exec");
        let script = write_script(tmp.path(), "plugin.sh", script_body);
        let counter = tmp.path().join("counter");
        let info_file = tmp.path().join("exec-info.json");
        let exec = ExecConfig {
            api_version: api_version.to_owned(),
            command: script.to_string_lossy().into_owned(),
            args: Vec::new(),
            env: vec![
                ExecEnvVar {
                    name: "PLUGIN_API_VERSION".to_owned(),
                    value: api_version.to_owned(),
                },
                ExecEnvVar {
                    name: "COUNTER_FILE".to_owned(),
                    value: counter.to_string_lossy().into_owned(),
                },
                ExecEnvVar {
                    name: "EXEC_INFO_FILE".to_owned(),
                    value: info_file.to_string_lossy().into_owned(),
                },
            ],
            interactive_mode: Some("Never".to_owned()),
            provide_cluster_info: Some(true),
            ..Default::default()
        };
        let cluster = ClusterConfig {
            server: "https://exec.example.invalid:6443".to_owned(),
            insecure_skip_tls_verify: Some(true),
            ..Default::default()
        };
        let mut auth = ExecAuth::new();
        let first = auth.credential(&exec, Some(&cluster)).unwrap();
        assert_eq!(
            first.token.as_ref().unwrap().expose_secret(),
            "expired-token"
        );
        assert_eq!(
            first.expiration_timestamp.as_deref(),
            Some("2000-01-01T00:00:00Z")
        );
        assert!(first.expires_at.is_some());

        let second = auth.credential(&exec, Some(&cluster)).unwrap();
        assert_eq!(
            second.token.as_ref().unwrap().expose_secret(),
            "fresh-token"
        );
        assert_eq!(
            second.expiration_timestamp.as_deref(),
            Some("2099-01-01T00:00:00Z")
        );

        let third = auth.credential(&exec, Some(&cluster)).unwrap();
        assert_eq!(third.token.as_ref().unwrap().expose_secret(), "fresh-token");
        assert_eq!(fs::read_to_string(&counter).unwrap().trim(), "2");
        assert_eq!(auth.len(), 1);

        let info_text = fs::read_to_string(&info_file).unwrap();
        let info_doc = parse_json(info_text.as_bytes(), ParseLimits::default()).unwrap();
        let root = info_doc.root();
        assert_eq!(
            info_doc
                .get_field(root, "apiVersion")
                .and_then(|id| info_doc.as_str(id)),
            Some(api_version)
        );
        assert_eq!(
            info_doc
                .get_field(root, "kind")
                .and_then(|id| info_doc.as_str(id)),
            Some("ExecCredential")
        );
        let spec = info_doc.get_field(root, "spec").unwrap();
        assert_eq!(
            info_doc
                .get_field(spec, "interactive")
                .and_then(|id| info_doc.as_bool(id)),
            Some(false)
        );
        let cluster_node = info_doc.get_field(spec, "cluster").unwrap();
        assert_eq!(
            info_doc
                .get_field(cluster_node, "server")
                .and_then(|id| info_doc.as_str(id)),
            Some("https://exec.example.invalid:6443")
        );
        assert_eq!(
            info_doc
                .get_field(cluster_node, "insecure-skip-tls-verify")
                .and_then(|id| info_doc.as_bool(id)),
            Some(true)
        );

        // resolve_context_with_auth fetches the exec credential for a fresh cache/counter.
        let fresh_counter = tmp.path().join("counter-resolved");
        let mut resolved_exec = exec.clone();
        for var in &mut resolved_exec.env {
            if var.name == "COUNTER_FILE" {
                var.value = fresh_counter.to_string_lossy().into_owned();
            }
        }
        let mut config = KubeConfig::default();
        config.clusters.insert("c".to_owned(), cluster.clone());
        config.users.insert(
            "u".to_owned(),
            UserConfig {
                exec: Some(resolved_exec),
                ..Default::default()
            },
        );
        config.contexts.insert(
            "ctx".to_owned(),
            ContextConfig {
                cluster: "c".to_owned(),
                user: "u".to_owned(),
                namespace: Some("exec-ns".to_owned()),
            },
        );
        config.current_context = Some("ctx".to_owned());
        let mut resolve_auth = ExecAuth::new();
        let resolved =
            resolve_context_with_auth(&config, &Overrides::default(), &mut resolve_auth).unwrap();
        assert_eq!(
            resolved.token.as_ref().unwrap().expose_secret(),
            "expired-token"
        );
        assert_eq!(resolved.namespace, "exec-ns");
        assert!(resolved.exec_credential.is_some());
    }
}

#[test]
fn exec_plugin_client_certificates_and_failure_redaction() {
    let tmp = TempDir::new("exec-certs");
    let cert_b64 = encode_base64(b"FAKE-CERT");
    let key_b64 = encode_base64(b"FAKE-KEY");
    let cert_script_body = format!(
        "#!/bin/sh\nprintf '{{\"apiVersion\":\"{EXEC_API_VERSION_V1BETA1}\",\"kind\":\"ExecCredential\",\"status\":{{\"clientCertificateData\":\"{cert_b64}\",\"clientKeyData\":\"{key_b64}\",\"expirationTimestamp\":\"2099-01-01T00:00:00Z\"}}}}\\n'\n"
    );
    let cert_script = write_script(tmp.path(), "cert-plugin.sh", &cert_script_body);
    let cert_exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
        command: cert_script.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let mut auth = ExecAuth::new();
    let credential = auth.credential(&cert_exec, None).unwrap();
    assert!(credential.token.is_none());
    assert_eq!(
        credential
            .client_certificate_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"FAKE-CERT"
    );
    assert_eq!(
        credential.client_key_data.as_ref().unwrap().expose_secret(),
        b"FAKE-KEY"
    );

    let fail_body = "#!/bin/sh\nprintf '%s\\n' 'super-secret-stdout-token'\nprintf '%s\\n' 'super-secret-stderr' >&2\nexit 3\n";
    let fail_script = write_script(tmp.path(), "fail-plugin.sh", fail_body);
    let fail_exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1.to_owned(),
        command: fail_script.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let error = auth.credential(&fail_exec, None).unwrap_err();
    assert_eq!(
        error.kind(),
        kctl_kubeconfig::KubeconfigErrorKind::ExecPluginFailed
    );
    let rendered = format!("{error} {error:?} {}", error.detail());
    assert!(!rendered.contains("super-secret-stdout-token"));
    assert!(!rendered.contains("super-secret-stderr"));

    // Upstream client-go ExecCredentialStatus.ClientCertificateData / ClientKeyData
    // carry raw PEM-encoded text directly (not base64-wrapped).
    let pem_cert = "-----BEGIN CERTIFICATE-----\\nMIIBFAKE\\n-----END CERTIFICATE-----\\n";
    let pem_key = "-----BEGIN PRIVATE KEY-----\\nMIIEVAKE\\n-----END PRIVATE KEY-----\\n";
    let pem_script_body = format!(
        "#!/bin/sh\nprintf '%s\\n' '{{\"apiVersion\":\"{EXEC_API_VERSION_V1}\",\"kind\":\"ExecCredential\",\"status\":{{\"clientCertificateData\":\"{pem_cert}\",\"clientKeyData\":\"{pem_key}\",\"expirationTimestamp\":\"2099-01-01T00:00:00Z\"}}}}'\n"
    );
    let pem_script = write_script(tmp.path(), "pem-cert-plugin.sh", &pem_script_body);
    let pem_exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1.to_owned(),
        command: pem_script.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let pem_cred = auth.credential(&pem_exec, None).unwrap();
    assert_eq!(
        pem_cred
            .client_certificate_data
            .as_ref()
            .unwrap()
            .expose_secret(),
        b"-----BEGIN CERTIFICATE-----\nMIIBFAKE\n-----END CERTIFICATE-----\n"
    );
    assert_eq!(
        pem_cred.client_key_data.as_ref().unwrap().expose_secret(),
        b"-----BEGIN PRIVATE KEY-----\nMIIEVAKE\n-----END PRIVATE KEY-----\n"
    );
}

#[test]
fn token_override_skips_exec_plugin_and_clears_exec() {
    let tmp = TempDir::new("token-override-exec");
    let marker = tmp.path().join("exec-ran");
    let script = write_script(
        tmp.path(),
        "failing-plugin.sh",
        &format!(
            "#!/bin/sh\nprintf ran > '{}'\nprintf 'not json\\n'\nexit 1\n",
            marker.display()
        ),
    );
    let exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
        command: script.to_string_lossy().into_owned(),
        args: Vec::new(),
        env: Vec::new(),
        interactive_mode: Some("Never".to_owned()),
        provide_cluster_info: None,
        ..Default::default()
    };
    let mut config = KubeConfig::default();
    config.clusters.insert(
        "c".to_owned(),
        ClusterConfig {
            server: "https://example.invalid:6443".to_owned(),
            ..Default::default()
        },
    );
    config.users.insert(
        "u".to_owned(),
        UserConfig {
            exec: Some(exec),
            ..Default::default()
        },
    );
    config.contexts.insert(
        "ctx".to_owned(),
        ContextConfig {
            cluster: "c".to_owned(),
            user: "u".to_owned(),
            namespace: None,
        },
    );
    config.current_context = Some("ctx".to_owned());

    let overrides = Overrides {
        token: Some(SecretString::new("override-token")),
        ..Default::default()
    };
    let resolved_plain = resolve_context(&config, &overrides).unwrap();
    assert!(resolved_plain.exec.is_none());
    assert_eq!(
        resolved_plain.token.as_ref().unwrap().expose_secret(),
        "override-token"
    );

    let mut auth = ExecAuth::new();
    let resolved = resolve_context_with_auth(&config, &overrides, &mut auth).unwrap();
    assert!(resolved.exec.is_none());
    assert!(resolved.exec_credential.is_none());
    assert_eq!(
        resolved.token.as_ref().unwrap().expose_secret(),
        "override-token"
    );
    assert!(auth.is_empty());
    assert!(!marker.exists(), "exec plugin must not be invoked");
}

/// Upstream `DirectClientConfig.ClientConfig` reads the user's login only when the server is
/// reached over TLS, and impersonation always.
#[test]
fn credentials_are_resolved_only_for_a_tls_server() {
    let tmp = TempDir::new("tls-only-login");
    let marker = tmp.path().join("exec-ran");
    let script = write_script(
        tmp.path(),
        "plugin.sh",
        &format!(
            "#!/bin/sh\nprintf ran > '{}'\nprintf '{{\"apiVersion\":\"{EXEC_API_VERSION_V1}\",\"kind\":\"ExecCredential\",\"status\":{{\"token\":\"t\"}}}}'\n",
            marker.display()
        ),
    );
    let token_file = tmp.path().join("token");
    fs::write(&token_file, "file-token").unwrap();
    let secret = || Some(SecretBytes::new(b"pem".to_vec()));
    let logins = [
        UserConfig {
            token: Some(SecretString::new("t")),
            ..UserConfig::default()
        },
        UserConfig {
            token_file: Some(token_file.to_string_lossy().into_owned()),
            ..UserConfig::default()
        },
        UserConfig {
            username: Some("admin".to_owned()),
            password: Some(SecretString::new("p")),
            ..UserConfig::default()
        },
        UserConfig {
            client_certificate_data: secret(),
            client_key_data: secret(),
            ..UserConfig::default()
        },
        UserConfig {
            exec: Some(ExecConfig {
                api_version: EXEC_API_VERSION_V1.to_owned(),
                command: script.to_string_lossy().into_owned(),
                interactive_mode: Some("Never".to_owned()),
                ..ExecConfig::default()
            }),
            ..UserConfig::default()
        },
    ];
    let flags = Overrides {
        token: Some(SecretString::new("flag")),
        username: Some("flag".to_owned()),
        password: Some("flag".to_owned()),
        client_certificate: Some(token_file.to_string_lossy().into_owned()),
        client_key: Some(token_file.to_string_lossy().into_owned()),
        ..Overrides::default()
    };
    for (server, tls) in [
        ("http://127.0.0.1:1", false),
        ("HTTP://127.0.0.1:1", false),
        (" http://127.0.0.1:1", false),
        ("https.example:1", false),
        ("https://127.0.0.1:1", true),
        ("HTTPS://127.0.0.1:1", true),
    ] {
        for login in &logins {
            for overrides in [&Overrides::default(), &flags] {
                let mut config = KubeConfig::default();
                config.users.insert(
                    "u".to_owned(),
                    UserConfig {
                        impersonate: Some("someone".to_owned()),
                        impersonate_uid: Some("7".to_owned()),
                        impersonate_groups: vec!["g".to_owned()],
                        impersonate_user_extra: vec![("k".to_owned(), "v".to_owned())],
                        ..login.clone()
                    },
                );
                let overrides = Overrides {
                    server: Some(server.to_owned()),
                    user: Some("u".to_owned()),
                    ..overrides.clone()
                };
                let resolved =
                    resolve_context_with_auth(&config, &overrides, &mut ExecAuth::new()).unwrap();
                let has_login = resolved.token.is_some()
                    || resolved.username.is_some()
                    || resolved.password.is_some()
                    || resolved.client_certificate_data.is_some()
                    || resolved.client_certificate_path.is_some()
                    || resolved.client_key_data.is_some()
                    || resolved.client_key_path.is_some()
                    || resolved.exec.is_some()
                    || resolved.exec_credential.is_some();
                assert_eq!(has_login, tls, "{server} {login:?}");
                assert_eq!(resolved.impersonate.as_deref(), Some("someone"));
                assert_eq!(resolved.impersonate_uid.as_deref(), Some("7"));
                assert_eq!(resolved.impersonate_groups, ["g"]);
                assert_eq!(resolved.impersonate_user_extra.len(), 1);
            }
        }
        assert_eq!(marker.exists(), tls, "exec plugin and {server}");
    }
}

#[test]
fn static_kubeconfig_credentials_take_precedence_over_exec() {
    let tmp = TempDir::new("static-over-exec");
    let marker = tmp.path().join("exec-ran");
    let script = write_script(
        tmp.path(),
        "failing-plugin.sh",
        &format!(
            "#!/bin/sh\nprintf ran > '{}'\nprintf 'not json\\n'\nexit 1\n",
            marker.display()
        ),
    );
    let mut config = KubeConfig::default();
    config.clusters.insert(
        "c".to_owned(),
        ClusterConfig {
            server: "https://example.invalid:6443".to_owned(),
            ..Default::default()
        },
    );
    config.users.insert(
        "u".to_owned(),
        UserConfig {
            client_certificate_data: Some(SecretBytes::from_slice(b"FAKE-CERT")),
            client_key_data: Some(SecretBytes::from_slice(b"FAKE-KEY")),
            exec: Some(ExecConfig {
                api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
                command: script.to_string_lossy().into_owned(),
                interactive_mode: Some("Never".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    config.contexts.insert(
        "ctx".to_owned(),
        ContextConfig {
            cluster: "c".to_owned(),
            user: "u".to_owned(),
            namespace: None,
        },
    );
    config.current_context = Some("ctx".to_owned());
    let mut auth = ExecAuth::new();
    let resolved = resolve_context_with_auth(&config, &Overrides::default(), &mut auth).unwrap();
    assert!(resolved.exec.is_none());
    assert!(resolved.exec_credential.is_none());
    assert!(!marker.exists(), "exec plugin must not be invoked");
}

#[test]
fn exec_v1_requires_interactive_mode_and_bad_output_reports_json_parse_error() {
    let v1_missing = "\
apiVersion: v1
kind: Config
current-context: test
clusters:
- name: c
  cluster:
    server: https://example.invalid:6443
contexts:
- name: test
  context:
    cluster: c
    user: missing_interactive_token_user
users:
- name: missing_interactive_token_user
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: echo
      args:
        - '{\"apiVersion\":\"client.authentication.k8s.io/v1\",\"status\":{\"token\":\"admin-token\"}}'
";
    let error = parse_kubeconfig_yaml(v1_missing).unwrap_err();
    assert!(
        error.detail().contains(
            "interactiveMode must be specified for missing_interactive_token_user to use exec authentication plugin"
        ),
        "{}",
        error.detail()
    );
    let v1beta1_missing = v1_missing.replace(
        "client.authentication.k8s.io/v1",
        "client.authentication.k8s.io/v1beta1",
    );
    assert!(parse_kubeconfig_yaml(&v1beta1_missing).is_ok());

    let tmp = TempDir::new("exec-bad-output");
    let script = write_script(
        tmp.path(),
        "bad-output.sh",
        "#!/bin/sh\nprintf 'not json\\n'\n",
    );
    let exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
        command: script.to_string_lossy().into_owned(),
        interactive_mode: Some("Never".to_owned()),
        ..Default::default()
    };
    let mut auth = ExecAuth::new();
    let error = auth.credential(&exec, None).unwrap_err();
    assert!(
        error.detail().contains("json parse error"),
        "{}",
        error.detail()
    );
}

#[test]
fn username_password_and_client_certificate_overrides_skip_exec_plugin() {
    let tmp = TempDir::new("auth-overrides");
    let marker = tmp.path().join("exec-ran");
    let script = write_script(
        tmp.path(),
        "failing-plugin.sh",
        &format!(
            "#!/bin/sh\nprintf ran > '{}'\nprintf 'not json\\n'\nexit 1\n",
            marker.display()
        ),
    );
    let cert = tmp.path().join("client.crt");
    let key = tmp.path().join("client.key");
    fs::write(&cert, b"FAKE-CERT").unwrap();
    fs::write(&key, b"FAKE-KEY").unwrap();
    let mut config = KubeConfig::default();
    config.clusters.insert(
        "c".to_owned(),
        ClusterConfig {
            server: "https://example.invalid:6443".to_owned(),
            ..Default::default()
        },
    );
    config.users.insert(
        "u".to_owned(),
        UserConfig {
            exec: Some(ExecConfig {
                api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
                command: script.to_string_lossy().into_owned(),
                interactive_mode: Some("Never".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        },
    );
    config.contexts.insert(
        "ctx".to_owned(),
        ContextConfig {
            cluster: "c".to_owned(),
            user: "u".to_owned(),
            namespace: None,
        },
    );
    config.current_context = Some("ctx".to_owned());

    let mut auth = ExecAuth::new();
    let resolved = resolve_context_with_auth(
        &config,
        &Overrides {
            username: Some("alice".to_owned()),
            password: Some("s3cret".to_owned()),
            ..Default::default()
        },
        &mut auth,
    )
    .unwrap();
    assert!(resolved.exec.is_none());
    assert!(resolved.exec_credential.is_none());
    assert_eq!(resolved.username.as_deref(), Some("alice"));
    assert_eq!(
        resolved.password.as_ref().unwrap().expose_secret(),
        "s3cret"
    );
    assert!(!marker.exists(), "exec plugin must not be invoked");

    let resolved = resolve_context_with_auth(
        &config,
        &Overrides {
            client_certificate: Some(cert.to_string_lossy().into_owned()),
            client_key: Some(key.to_string_lossy().into_owned()),
            ..Default::default()
        },
        &mut auth,
    )
    .unwrap();
    assert!(resolved.exec.is_none());
    assert!(resolved.exec_credential.is_none());
    assert!(resolved.client_certificate_path.is_some());
    assert!(resolved.client_key_path.is_some());
    assert!(!marker.exists(), "exec plugin must not be invoked");
}

#[test]
fn exec_interactive_modes_honor_stdin_unavailable_reason() {
    let tmp = TempDir::new("exec-stdin");
    let info_file = tmp.path().join("exec-info.json");
    let script = write_script(
        tmp.path(),
        "plugin.sh",
        &format!(
            "#!/bin/sh\nprintf '%s' \"$KUBERNETES_EXEC_INFO\" > \"{}\"\nprintf '{{\"apiVersion\":\"client.authentication.k8s.io/v1beta1\",\"kind\":\"ExecCredential\",\"status\":{{\"token\":\"abc\"}}}}\\n'\n",
            info_file.display()
        ),
    );
    let base_exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
        command: script.to_string_lossy().into_owned(),
        interactive_mode: Some("IfAvailable".to_owned()),
        stdin_unavailable_reason: Some("used by stdin resource manifest reader".to_owned()),
        ..Default::default()
    };
    let mut auth = ExecAuth::new();
    let credential = auth.credential(&base_exec, None).unwrap();
    assert_eq!(credential.token.as_ref().unwrap().expose_secret(), "abc");
    let info = parse_json(&fs::read(&info_file).unwrap(), ParseLimits::default()).unwrap();
    let spec = info.get_field(info.root(), "spec").unwrap();
    let interactive = info.get_field(spec, "interactive").unwrap();
    assert_eq!(info.as_bool(interactive), Some(false));

    let always_exec = ExecConfig {
        interactive_mode: Some("Always".to_owned()),
        ..base_exec
    };
    let error = auth.credential(&always_exec, None).unwrap_err();
    assert!(
        error
            .detail()
            .contains("used by stdin resource manifest reader"),
        "{}",
        error.detail()
    );
}

#[test]
fn exec_plugin_policy_deny_allowlist_and_misconfiguration_errors() {
    let tmp = TempDir::new("exec-policy");
    let script = write_script(
        tmp.path(),
        "plugin.sh",
        "#!/bin/sh\nprintf '{\"apiVersion\":\"client.authentication.k8s.io/v1beta1\",\"kind\":\"ExecCredential\",\"status\":{\"token\":\"abc\"}}\\n'\n",
    );
    let command = script.to_string_lossy().into_owned();
    let base_exec = ExecConfig {
        api_version: EXEC_API_VERSION_V1BETA1.to_owned(),
        command: command.clone(),
        interactive_mode: Some("Never".to_owned()),
        ..Default::default()
    };
    let mut auth = ExecAuth::new();

    let denied = ExecConfig {
        plugin_policy: Some("DenyAll".to_owned()),
        ..base_exec.clone()
    };
    let error = auth.credential(&denied, None).unwrap_err();
    assert!(error.detail().contains("DenyAll"), "{}", error.detail());

    let allowed = ExecConfig {
        plugin_policy: Some("Allowlist".to_owned()),
        plugin_allowlist: vec![command.clone()],
        ..base_exec.clone()
    };
    assert!(auth.credential(&allowed, None).is_ok());

    let not_allowed = ExecConfig {
        plugin_policy: Some("Allowlist".to_owned()),
        plugin_allowlist: vec!["definitely-not-this-plugin".to_owned()],
        ..base_exec.clone()
    };
    let error = auth.credential(&not_allowed, None).unwrap_err();
    assert!(
        error
            .detail()
            .contains("is not permitted by the credential plugin allowlist"),
        "{}",
        error.detail()
    );

    let allow_all = ExecConfig {
        plugin_policy: Some("AllowAll".to_owned()),
        ..base_exec.clone()
    };
    assert!(auth.credential(&allow_all, None).is_ok());

    let unset_policy = ExecConfig {
        plugin_policy: None,
        plugin_allowlist: Vec::new(),
        ..base_exec.clone()
    };
    assert!(auth.credential(&unset_policy, None).is_ok());

    let misconfigured = ExecConfig {
        plugin_policy: Some("AllowAll".to_owned()),
        plugin_allowlist: vec![command],
        ..base_exec
    };
    let error = auth.credential(&misconfigured, None).unwrap_err();
    assert!(
        error
            .detail()
            .contains("misconfigured credential plugin allowlist"),
        "{}",
        error.detail()
    );
}
