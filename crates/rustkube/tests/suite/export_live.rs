//! Reverse export (`migrate export-snapshot`) of data written through the
//! shipped `rustkube-server-single` (policy 21 negative tests for the rc1
//! export findings): a real server accepts the objects over its HTTPS API,
//! is stopped, its data dir is saved with `ctl snapshot save`, and the
//! export CLI must carry the acknowledged objects into the K3s etcd snapshot.
//!
//! * F-044: a user-created `APIService` (remote backend + `caBundle`) keeps
//!   its UID, backend and CA; only automanaged local registrations are
//!   skipped.
//! * F-047: a live default-TTL Event is exported bound to an etcd lease of
//!   its TTL instead of aborting the whole export.
//! * F-048: every exported resource uses the first matching target
//!   `EncryptionConfiguration` rule; a protected ConfigMap never leaks.
//! * F-101: a ConfigMap-only target configuration stays authoritative:
//!   ConfigMaps are encrypted, unmatched Secrets keep the upstream default
//!   identity transformer, and no override can drop the config.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{
    APIService, ClusterRole, ClusterRoleBinding, ConfigMap, Role, RoleBinding, StorageClass,
};
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, DeleteOptions, EncodedBody, GroupVersionResource,
    Identity, NamespaceScope, ObjectRef, RequestContext, RkClient,
};
use rk_client_remote::RemoteClient;
use rk_wire::{DecodeOptions, FieldValidation};
use rustkube::migrate::bolt;
use rustkube_server_single::{ServerConfig, SingleNodeServer};
use serde_json::Value;

use super::{SAVE_FLAGS, cli, s, test_dir};

const APISERVICES: &str = "/registry/apiregistration.k8s.io/apiservices/";
/// `base64(CA)`, the `caBundle` of the F-044 `APIService`.
const CA_B64: &str =
    "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkYwNDQtRVhQT1JULUNBCi0tLS0tRU5EIENFUlRJRklDQVRFLS0tLS0K";

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

/// Decodes a create response (JSON or protobuf, whichever the client got).
fn decode_api_service(body: &EncodedBody) -> APIService {
    if body.bytes.starts_with(b"k8s\0") {
        rk_wire::decode_protobuf(&body.bytes, &storage_opts()).unwrap()
    } else {
        let mut w = Vec::new();
        rk_wire::decode_json(&body.bytes, &storage_opts(), &mut w).unwrap()
    }
}

/// Starts the shipped server on `root/server`, runs `f` against an admin
/// client, then stops the server cleanly. Returns the server data dir.
fn with_server<T>(root: &Path, f: impl AsyncFnOnce(&RemoteClient) -> T) -> (PathBuf, T) {
    with_publisher_mode(root, Publishers::Default, f)
}

#[derive(Clone, Copy)]
enum Publishers {
    Default,
    Enabled,
    Disabled,
}

fn with_publisher_mode<T>(
    root: &Path,
    publish: Publishers,
    f: impl AsyncFnOnce(&RemoteClient) -> T,
) -> (PathBuf, T) {
    let data_dir = root.join("server");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let mut config = ServerConfig::for_tests(&data_dir);
        "export-live".clone_into(&mut config.node_name);
        if matches!(publish, Publishers::Enabled) {
            config.enable_controllers = true;
            config.agent_join = Some(rustkube_server_single::AgentJoin::default());
            config.startup_timeout = std::time::Duration::from_secs(45);
        }
        if matches!(publish, Publishers::Disabled) {
            config.enable_aggregation = false;
        }
        let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
        let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
        if matches!(publish, Publishers::Enabled) {
            use rk_apiserver::pipeline::publication::PREFIX;
            use std::time::Duration;
            let deadline = tokio::time::timeout(Duration::from_secs(40), async {
                let mut tick = tokio::time::interval(Duration::from_millis(100));
                loop {
                    tick.tick().await;
                    let snapshot = server.store().mvcc().snapshot();
                    let complete = [
                        "kube-system/rustkube-node-config",
                        "kube-system/extension-apiserver-authentication",
                        "default/kube-root-ca.crt",
                        "kube-system/kube-root-ca.crt",
                    ]
                    .iter()
                    .all(|k| snapshot.get(format!("{PREFIX}{k}").as_bytes()).is_some());
                    let converged = snapshot
                        .get(b"/registry/clusterroles/view")
                        .and_then(|e| {
                            ClusterRole::decode_from_storage(&e.value, &storage_opts()).ok()
                        })
                        .is_some_and(|role| role.rules.as_ref().is_some_and(|r| !r.is_empty()));
                    if complete && converged {
                        break;
                    }
                }
            })
            .await;
            assert!(
                deadline.is_ok(),
                "publishers and aggregate view must converge"
            );
        }
        let out = f(&admin).await;
        drop(admin);
        Box::pin(server.shutdown()).await.unwrap();
        out
    });
    drop(rt);
    (data_dir, out)
}

async fn create_json(admin: &RemoteClient, gvr: GroupVersionResource, body: &Value) -> EncodedBody {
    let ns = body["metadata"]["namespace"]
        .as_str()
        .map_or(NamespaceScope::Cluster, |n| {
            NamespaceScope::Namespaced(n.to_owned())
        });
    let raw = admin
        .create(
            &RequestContext::new(Identity::default()),
            &CollectionRef::new(gvr, ns),
            EncodedBody::new(ContentFormat::Json, serde_json::to_vec(body).unwrap()),
            &CreateOptions::default(),
        )
        .await
        .unwrap();
    raw.body
}

/// `ctl snapshot save` of a stopped server data dir.
fn save(root: &Path, data_dir: &Path) -> PathBuf {
    let rksnap = root.join("server.rksnap");
    let o = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(data_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(o.code, 0, "save stdout={} stderr={}", o.stdout, o.stderr);
    rksnap
}

/// F-044 (Astra rc1 #4, P0): an `APIService` a user registered through the
/// shipped server is present in a strict export with the same UID, backend
/// (`spec.service`) and CA (`spec.caBundle`); the automanaged local
/// built-in registrations are skipped individually (K3s re-registers them).
#[test]
fn shipped_server_user_api_service_survives_strict_export() {
    let root = test_dir("export-live-apiservice");
    let ca = b"-----BEGIN CERTIFICATE-----\nF044-EXPORT-CA\n-----END CERTIFICATE-----\n";
    let apiservice = serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": "v1alpha1.wardle.example.com", "labels": { "team": "f044" } },
        "spec": {
            "group": "wardle.example.com", "version": "v1alpha1",
            "service": { "namespace": "wardle", "name": "wardle-api", "port": 8443 },
            "caBundle": CA_B64,
            "groupPriorityMinimum": 1000, "versionPriority": 15
        }
    });
    let (data_dir, created) = with_server(&root, async |admin: &RemoteClient| {
        let body = create_json(
            admin,
            GroupVersionResource::new("apiregistration.k8s.io", "v1", "apiservices"),
            &apiservice,
        )
        .await;
        decode_api_service(&body)
    });
    assert!(!created.metadata.uid.is_empty());
    let rksnap = save(&root, &data_dir);

    let out = root.join("k3s.db");
    let exp = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(
        exp.code, 0,
        "export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    let ver = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);

    let etcd = bolt::read_etcd(&std::fs::read(&out).unwrap()).unwrap();
    let key = format!("{APISERVICES}v1alpha1.wardle.example.com");
    let kv = etcd
        .kvs
        .iter()
        .find(|kv| kv.key == key.as_bytes())
        .unwrap_or_else(|| panic!("user APIService missing from the export: {}", exp.stdout));
    let got = APIService::decode_from_storage(&kv.value, &storage_opts()).unwrap();
    assert_eq!(got.metadata.uid, created.metadata.uid);
    assert_eq!(
        got.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("team"))
            .map(String::as_str),
        Some("f044")
    );
    let svc = got.spec.service.as_ref().expect("backend kept");
    assert_eq!(
        (svc.namespace.as_str(), svc.name.as_str(), svc.port),
        ("wardle", "wardle-api", Some(8443))
    );
    assert_eq!(got.spec.ca_bundle.as_deref(), Some(&ca[..]));
    assert!(!got.spec.insecure_skip_tls_verify);
    assert_eq!(
        (got.spec.group_priority_minimum, got.spec.version_priority),
        (1000, 15)
    );
    // The automanaged local built-ins are not exported (K3s re-registers
    // them), so no exported APIService is a local automanaged one.
    for kv in etcd
        .kvs
        .iter()
        .filter(|kv| kv.key.starts_with(APISERVICES.as_bytes()))
    {
        let a = APIService::decode_from_storage(&kv.value, &storage_opts()).unwrap();
        let managed = a
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("kube-aggregator.kubernetes.io/automanaged"));
        assert!(
            managed.is_none() || a.spec.service.is_some(),
            "automanaged local APIService `{}` exported",
            a.metadata.name
        );
    }
}

/// F-047 (Astra rc1 #7): a default-TTL core Event written through the
/// shipped server no longer aborts the export; it is exported bound to an
/// etcd lease carrying its TTL (K3s etcd semantics), next to an unrelated
/// durable marker.
#[test]
fn shipped_server_live_event_exports_with_its_ttl_lease() {
    let root = test_dir("export-live-event");
    let marker = serde_json::json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": { "name": "f047-marker", "namespace": "default" },
        "data": { "marker": "F047-DURABLE" }
    });
    let event = serde_json::json!({
        "apiVersion": "v1", "kind": "Event",
        "metadata": { "name": "f047-event", "namespace": "default" },
        "involvedObject": { "kind": "ConfigMap", "namespace": "default", "name": "f047-marker" },
        "reason": "F047", "message": "default-TTL Event", "type": "Normal"
    });
    let (data_dir, ()) = with_server(&root, async |admin: &RemoteClient| {
        let v1 = |r: &str| GroupVersionResource::new("", "v1", r);
        create_json(admin, v1("configmaps"), &marker).await;
        create_json(admin, v1("events"), &event).await;
    });
    let rksnap = save(&root, &data_dir);

    let out = root.join("k3s.db");
    let exp = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(
        exp.code, 0,
        "export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    let j: Value = serde_json::from_str(&exp.stdout).unwrap();
    assert!(j["leased_events"].as_u64().unwrap() >= 1, "{j}");
    let ver = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);

    let bytes = std::fs::read(&out).unwrap();
    let etcd = bolt::read_etcd(&bytes).unwrap();
    let leases = bolt::read_etcd_leases(&bytes).unwrap();
    let find = |k: &str| etcd.kvs.iter().find(|kv| kv.key == k.as_bytes());
    let cm = find("/registry/configmaps/default/f047-marker").expect("marker exported");
    assert_eq!(cm.lease, 0);
    assert!(
        cm.value
            .windows(b"F047-DURABLE".len())
            .any(|w| w == b"F047-DURABLE")
    );
    let ev = find("/registry/events/default/f047-event").expect("live Event exported");
    assert_ne!(ev.lease, 0, "the Event is lease-bound");
    assert_eq!(leases.get(&ev.lease), Some(&3600), "default event TTL");
    // Only Events are lease-bound.
    for kv in etcd.kvs.iter().filter(|kv| kv.lease != 0) {
        assert!(kv.key.starts_with(b"/registry/events/"));
    }
}

fn write_enc_config(path: &Path, rules: &Value) {
    std::fs::write(
        path,
        serde_json::to_vec(&serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": rules
        }))
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// F-048 (Astra rc1 #8): a ConfigMap marker written through the shipped
/// server is never exported in plaintext when the target's FIRST matching
/// rule for it (the core wildcard `*.`, after unrelated group wildcards incl.
/// the `*.secrets` decoy) is AES-CBC; Secrets resolve to the same rule.
/// Configurations the target would refuse (a rule masked by `*.`) or this
/// tool cannot honour (`kms` on any rule) are refused before anything is
/// written.
#[test]
fn shipped_server_configmap_marker_encrypted_by_first_matching_rule() {
    const MARKER: &str = "F048-PROTECTED-CONFIGMAP-MARKER";
    const B64_32: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let root = test_dir("export-live-encryption");
    let cm = serde_json::json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": { "name": "f048-protected", "namespace": "default" },
        "data": { "marker": MARKER }
    });
    let secret = serde_json::json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": { "name": "f048-secret", "namespace": "default" },
        "data": { "token": "RjA0OC1TRUNSRVQ=" }
    });
    let (data_dir, ()) = with_server(&root, async |admin: &RemoteClient| {
        let v1 = |r: &str| GroupVersionResource::new("", "v1", r);
        create_json(admin, v1("configmaps"), &cm).await;
        create_json(admin, v1("secrets"), &secret).await;
    });
    let rksnap = save(&root, &data_dir);
    let export = |cfg: &Path, out: &Path| {
        cli(&[
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(out),
            "--k3s-encryption-config",
            s(cfg),
            "-o",
            "json",
        ])
    };

    let cfg = root.join("encryption-config.json");
    write_enc_config(
        &cfg,
        &serde_json::json!([
            { "resources": ["*.apps", "*.secrets"],
              "providers": [{ "secretbox": { "keys": [{ "name": "sb", "secret": B64_32 }] } }] },
            { "resources": ["*."],
              "providers": [{ "aescbc": { "keys": [{ "name": "cbc", "secret": B64_32 }] } },
                            { "identity": {} }] }
        ]),
    );
    let out = root.join("k3s.db");
    let exp = export(&cfg, &out);
    assert_eq!(
        exp.code, 0,
        "export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    let ej: Value = serde_json::from_str(&exp.stdout).unwrap();
    assert_eq!(ej["secrets_encryption_mode"], "aescbc:v1:cbc");
    assert_eq!(ej["secrets_target_source"], "encryption-config-rule");
    let ver = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);
    let bytes = std::fs::read(&out).unwrap();
    assert!(
        !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
        "protected ConfigMap marker present in the raw export"
    );
    let etcd = bolt::read_etcd(&bytes).unwrap();
    let value = |k: &str| {
        etcd.kvs
            .iter()
            .find(|kv| kv.key == k.as_bytes())
            .unwrap_or_else(|| panic!("`{k}` missing from the export"))
            .value
            .clone()
    };
    assert!(
        value("/registry/configmaps/default/f048-protected").starts_with(b"k8s:enc:aescbc:v1:cbc:")
    );
    assert!(value("/registry/secrets/default/f048-secret").starts_with(b"k8s:enc:aescbc:v1:cbc:"));
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join("k3s.db.manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["encrypted_prefixes"]["/registry/configmaps/"],
        "k8s:enc:aescbc:v1:cbc:"
    );

    // Refused before anything is written: `secrets` masked by an earlier
    // `*.` (exit 3), and a `kms` write provider on an unrelated rule (exit 5).
    for (name, rules, code) in [
        (
            "masked",
            serde_json::json!([
                { "resources": ["*."], "providers": [{ "identity": {} }] },
                { "resources": ["secrets"],
                  "providers": [{ "aescbc": { "keys": [{ "name": "cbc", "secret": B64_32 }] } }] }
            ]),
            3,
        ),
        (
            "kms",
            serde_json::json!([
                { "resources": ["configmaps"],
                  "providers": [{ "kms": { "apiVersion": "v2", "name": "x", "endpoint": "unix:///k.sock" } }] },
                { "resources": ["secrets"], "providers": [{ "identity": {} }] }
            ]),
            5,
        ),
    ] {
        let cfg = root.join(format!("{name}.json"));
        write_enc_config(&cfg, &rules);
        let out = root.join(format!("{name}.db"));
        let r = export(&cfg, &out);
        assert_eq!(
            r.code, code,
            "{name}: stdout={} stderr={}",
            r.stdout, r.stderr
        );
        assert!(!out.exists(), "{name}: nothing written");
        assert!(!root.join(format!("{name}.db.manifest.json")).exists());
    }
}

/// F-101 (Astra rc2 #4): a target configuration that encrypts only
/// ConfigMaps (AES-CBC) and leaves Secrets at the default identity
/// transformer is honoured as a whole through the shipped CLI:
///
/// * (a) export succeeds; the ConfigMap is the `k8s:enc:aescbc:v1:cbc:`
///   envelope and its marker is absent from the raw database; the Secret is
///   plaintext `k8s\0` protobuf (identity), as K3s stores it under that
///   config; `verify-export` passes;
/// * (b) an independent AES-CBC reader with the config's key recovers the
///   original ConfigMap;
/// * (c) the config plus `--target-provider`/`--target-key-file` is a usage
///   error (exit 2) naming the config as the sole authority; nothing written;
/// * the Secrets target source is reported (`secrets_target_source`, plus a
///   stderr note), and a Secret-covering config still encrypts Secrets
///   (`shipped_server_configmap_marker_encrypted_by_first_matching_rule`).
#[test]
fn shipped_server_configmap_only_config_keeps_target_policy() {
    const MARKER: &str = "F101-CONFIGMAP-ONLY-MARKER";
    const SECRET: &str = "F101-IDENTITY-SECRET";
    const SECRET_B64: &str = "RjEwMS1JREVOVElUWS1TRUNSRVQ="; // base64(SECRET)
    const B64_32: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    const KEY: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
    const CM_KEY: &str = "/registry/configmaps/default/f101-protected";
    const SECRET_KEY: &str = "/registry/secrets/default/f101-secret";
    let root = test_dir("export-live-cm-only");
    let cm = serde_json::json!({
        "apiVersion": "v1", "kind": "ConfigMap",
        "metadata": { "name": "f101-protected", "namespace": "default" },
        "data": { "marker": MARKER }
    });
    let secret = serde_json::json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": { "name": "f101-secret", "namespace": "default" },
        "data": { "token": SECRET_B64 }
    });
    let (data_dir, ()) = with_server(&root, async |admin: &RemoteClient| {
        let v1 = |r: &str| GroupVersionResource::new("", "v1", r);
        create_json(admin, v1("configmaps"), &cm).await;
        create_json(admin, v1("secrets"), &secret).await;
    });
    let rksnap = save(&root, &data_dir);
    let cfg = root.join("cm-only.json");
    write_enc_config(
        &cfg,
        &serde_json::json!([
            { "resources": ["configmaps"],
              "providers": [{ "aescbc": { "keys": [{ "name": "cbc", "secret": B64_32 }] } },
                            { "identity": {} }] }
        ]),
    );
    let export = |out: &Path, extra: &[&str]| {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(out),
            "--k3s-encryption-config",
            s(&cfg),
            "-o",
            "json",
        ];
        args.extend_from_slice(extra);
        cli(&args)
    };

    // (a) Export succeeds with the config alone.
    let out = root.join("k3s.db");
    let exp = export(&out, &[]);
    assert_eq!(
        exp.code, 0,
        "export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    let ej: Value = serde_json::from_str(&exp.stdout).unwrap();
    assert_eq!(ej["secrets_encryption_mode"], "identity");
    assert_eq!(
        ej["secrets_target_source"],
        "encryption-config-default-identity"
    );
    assert!(
        exp.stderr
            .contains("no --k3s-encryption-config rule selects `secrets`"),
        "stderr={}",
        exp.stderr
    );
    let ver = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);
    let vj: Value = serde_json::from_str(&ver.stdout).unwrap();
    assert!(vj["secret_count"].as_u64().unwrap() >= 1, "{}", ver.stdout);
    let bytes = std::fs::read(&out).unwrap();
    assert!(
        !bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()),
        "ConfigMap marker present in plaintext in the raw export"
    );
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(root.join("k3s.db.manifest.json")).unwrap()).unwrap();
    assert_eq!(
        manifest["encrypted_prefixes"]["/registry/configmaps/"],
        "k8s:enc:aescbc:v1:cbc:"
    );
    assert!(manifest["secrets_expected_prefix"].is_null());
    let etcd = bolt::read_etcd(&bytes).unwrap();
    let value = |k: &str| {
        etcd.kvs
            .iter()
            .find(|kv| kv.key == k.as_bytes())
            .unwrap_or_else(|| panic!("`{k}` missing from the export"))
            .value
            .clone()
    };
    let has = |hay: &[u8], needle: &str| hay.windows(needle.len()).any(|w| w == needle.as_bytes());
    let sec = value(SECRET_KEY);
    assert!(
        sec.starts_with(b"k8s\0"),
        "Secret must be identity protobuf"
    );
    assert!(has(&sec, SECRET), "identity Secret readable as plaintext");

    // (b) The ConfigMap decrypts with the config's key to the original.
    let cm_val = value(CM_KEY);
    let body = cm_val
        .strip_prefix(b"k8s:enc:aescbc:v1:cbc:".as_slice())
        .expect("ConfigMap carries the aescbc envelope");
    let plain =
        super::export_snapshot::independent_cbc_decrypt(KEY, &body[..16], &body[16..], &root);
    assert!(plain.starts_with(b"k8s\0"));
    assert!(has(&plain, MARKER), "decrypted ConfigMap holds the marker");
    assert!(has(&plain, "f101-protected"));

    // (c) A second Secrets source next to the authoritative config is a
    // usage error, and nothing is written.
    let key_file = root.join("cbc.key");
    std::fs::write(&key_file, B64_32).unwrap();
    std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    for (name, extra) in [
        ("identity", vec!["--target-provider", "identity"]),
        (
            "aescbc",
            vec![
                "--target-provider",
                "aescbc",
                "--target-key-file",
                s(&key_file),
            ],
        ),
        ("key-only", vec!["--target-key-file", s(&key_file)]),
    ] {
        let o = root.join(format!("conflict-{name}.db"));
        let r = export(&o, &extra);
        assert_eq!(r.code, 2, "{name}: stdout={} stderr={}", r.stdout, r.stderr);
        let msg = format!("{}{}", r.stdout, r.stderr);
        assert!(msg.contains("pass only the config"), "{name}: {msg}");
        assert!(!o.exists(), "{name}: nothing written");
        assert!(
            !root
                .join(format!("conflict-{name}.db.manifest.json"))
                .exists()
        );
    }
}

const CR: &str = "/registry/clusterroles/";
const CRB: &str = "/registry/clusterrolebindings/";
const RB: &str = "/registry/rolebindings/";
const AUTH_CM: &str = "/registry/configmaps/kube-system/extension-apiserver-authentication";

fn pb<K: ApiKind>(mut obj: K) -> Vec<u8> {
    obj.meta_mut().resource_version.clear();
    obj.stamp_type_meta();
    let mut out = Vec::new();
    obj.encode_for_storage(&mut out).unwrap();
    out
}

/// The RBAC keys (and the trust ConfigMap) of an exported etcd snapshot,
/// decoded to comparable form (`resourceVersion` cleared).
fn exported_rbac(out: &Path) -> std::collections::BTreeMap<String, String> {
    let src = bolt::read_etcd(&std::fs::read(out).unwrap()).unwrap();
    let mut m = std::collections::BTreeMap::new();
    for kv in &src.kvs {
        let key = String::from_utf8(kv.key.clone()).unwrap();
        let shown = if key.starts_with(CR) {
            norm::<ClusterRole>(&kv.value)
        } else if key.starts_with(CRB) {
            norm::<ClusterRoleBinding>(&kv.value)
        } else if key.starts_with(RB) {
            norm::<RoleBinding>(&kv.value)
        } else if key.starts_with("/registry/roles/") {
            norm::<Role>(&kv.value)
        } else if key == AUTH_CM {
            norm::<ConfigMap>(&kv.value)
        } else {
            continue;
        };
        m.insert(key, shown);
    }
    m
}

fn norm<K: ApiKind + std::fmt::Debug>(raw: &[u8]) -> String {
    let mut o = K::decode_from_storage(raw, &storage_opts()).unwrap();
    o.meta_mut().resource_version.clear();
    format!("{o:?}")
}

/// RBAC rollback fixture: imports a K3s keyspace whose RBAC is synthesized
/// from RustKube's own bootstrap source, reshaped the way K3s differs
/// (`system:node` with a combined rule of its own and one of RustKube's
/// missing, `admin` with K3s's aggregation result, a K3s-only role and
/// binding, the trust ConfigMap with K3s's front-proxy CA); serves it with
/// the shipped server, whose bootstrap adds its control-plane grants and
/// rewrites what it owns, and creates the user's window objects through
/// the API. Its bootstrap also creates the `local-csi` StorageClass, and the
/// window adds `kube-system/rustkube-node-config` as a server with joined
/// workers publishes it, and `kube-root-ca.crt` with RustKube's cluster CA
/// in two namespaces as its root-CA publisher writes them (the suite's
/// server runs no controllers). With `operator`, the baseline already holds
/// that ConfigMap and a `kube-root-ca.crt` with K3s's CA, and the operator
/// replaces `local-csi` with a class of their own during the window
/// instead. Returns the root, the server data dir and the baseline.
#[allow(clippy::too_many_lines)]
fn rbac_residue_fixture(tag: &str, operator: bool) -> (PathBuf, PathBuf, Vec<(String, Vec<u8>)>) {
    use rustkube_server_single::authz::bootstrap_cluster_roles;

    use super::import_snapshot::{etcd_snapshot, put};

    let root = test_dir(tag);
    let roles = bootstrap_cluster_roles();
    let role = |name: &str| {
        roles
            .iter()
            .find(|r| r.metadata.name == name)
            .cloned()
            .unwrap_or_else(|| panic!("RustKube bootstraps {name}"))
    };
    // `system:node` as K3s holds it: one of RustKube's rules missing, one
    // rule of its own (a combined rule RustKube's default splits).
    let mut node = role("system:node");
    "74000000-0000-4000-8000-000000000004".clone_into(&mut node.metadata.uid);
    let rules = node.rules.get_or_insert_with(Vec::new);
    let mut k3s_rule = rules.pop().unwrap();
    k3s_rule.resources.push("k3s-combined".to_owned());
    rules.push(k3s_rule);
    // An aggregated role with K3s's own aggregation result.
    let mut admin = role("admin");
    "74000000-0000-4000-8000-000000000005".clone_into(&mut admin.metadata.uid);
    assert!(admin.aggregation_rule.is_some());
    admin.rules.get_or_insert_with(Vec::new).truncate(1);
    // K3s-only objects RustKube does not own.
    let mut helper = ClusterRole::default();
    "k3s-only-helper".clone_into(&mut helper.metadata.name);
    "74000000-0000-4000-8000-000000000001".clone_into(&mut helper.metadata.uid);
    helper.rules.clone_from(&node.rules);
    let mut helper_b = ClusterRoleBinding::default();
    "k3s-only-helper".clone_into(&mut helper_b.metadata.name);
    "74000000-0000-4000-8000-000000000002".clone_into(&mut helper_b.metadata.uid);
    "rbac.authorization.k8s.io".clone_into(&mut helper_b.role_ref.api_group);
    "ClusterRole".clone_into(&mut helper_b.role_ref.kind);
    "k3s-only-helper".clone_into(&mut helper_b.role_ref.name);
    let mut auth = ConfigMap::default();
    "extension-apiserver-authentication".clone_into(&mut auth.metadata.name);
    "kube-system".clone_into(&mut auth.metadata.namespace);
    "74000000-0000-4000-8000-000000000003".clone_into(&mut auth.metadata.uid);
    auth.data = Some(
        [(
            "requestheader-client-ca-file".to_owned(),
            "K3S-FRONT-PROXY-CA".to_owned(),
        )]
        .into_iter()
        .collect(),
    );
    let mut baseline = vec![
        (format!("{CR}system:node"), pb(node)),
        (format!("{CR}admin"), pb(admin)),
        (format!("{CR}k3s-only-helper"), pb(helper)),
        (format!("{CRB}k3s-only-helper"), pb(helper_b)),
        (AUTH_CM.to_owned(), pb(auth)),
    ];
    if operator {
        let mut cm = node_config_map();
        "74000000-0000-4000-8000-000000000006".clone_into(&mut cm.metadata.uid);
        baseline.push((NODE_CM.to_owned(), pb(cm)));
        let mut ca = root_ca_map("kube-public", K3S_CA_PEM);
        "74000000-0000-4000-8000-000000000007".clone_into(&mut ca.metadata.uid);
        baseline.push((K3S_ROOT_CA.to_owned(), pb(ca)));
    }
    let history: Vec<_> = baseline
        .iter()
        .zip(5u64..)
        .map(|((k, v), rev)| put(rev, k, v.clone()))
        .collect();
    let snap = root.join("k3s.db");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(&snap, etcd_snapshot(&history)).unwrap();
    let o = cli(&[
        "migrate",
        "import-snapshot",
        s(&snap),
        "--data-dir",
        s(&root.join("server")),
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{o:?}");

    let users = [
        (
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            serde_json::json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "window-user-role"},
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]}),
        ),
        (
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            serde_json::json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRole",
                "metadata": {"name": "system:window-user-lookalike"},
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["list"]}]}),
        ),
        (
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "rolebindings"),
            serde_json::json!({"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
                "metadata": {"name": "window-user-rb", "namespace": "default"},
                "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole",
                    "name": "window-user-role"},
                "subjects": [{"kind": "User", "apiGroup": "rbac.authorization.k8s.io",
                    "name": "window-user"}]}),
        ),
    ];
    let mode = if operator {
        Publishers::Default
    } else {
        Publishers::Enabled
    };
    let (data_dir, ()) = with_publisher_mode(&root, mode, async |admin: &RemoteClient| {
        for (gvr, body) in &users {
            create_json(admin, gvr.clone(), body).await;
        }
        let sc = GroupVersionResource::new("storage.k8s.io", "v1", "storageclasses");
        if operator {
            let target = ObjectRef::new(sc.clone(), NamespaceScope::Cluster, "local-csi");
            let ctx = RequestContext::new(Identity::default());
            admin
                .delete(&ctx, &target, &DeleteOptions::default())
                .await
                .expect("bootstrap created the local-csi StorageClass");
            let body = serde_json::json!({"apiVersion": "storage.k8s.io/v1",
                "kind": "StorageClass", "metadata": {"name": "local-csi"},
                "provisioner": "example.com/nfs"});
            create_json(admin, sc, &body).await;
        }
    });

    (root, data_dir, baseline)
}

const SC_LOCAL_CSI: &str = "/registry/storageclasses/local-csi";
const K3S_ROOT_CA: &str = "/registry/configmaps/kube-public/kube-root-ca.crt";
const K3S_CA_PEM: &str =
    "-----BEGIN CERTIFICATE-----\nSzNTLUNMVVNURVItQ0E=\n-----END CERTIFICATE-----\n";

/// `kube-root-ca.crt` of `ns` as a root-CA publisher writes it.
fn root_ca_map(ns: &str, pem: &str) -> ConfigMap {
    let mut cm = ConfigMap::default();
    use rk_controller_manager::rootca::{DESCRIPTION, DESCRIPTION_ANNOTATION};
    cm.metadata.annotations =
        Some([(DESCRIPTION_ANNOTATION.to_owned(), DESCRIPTION.to_owned())].into());
    "kube-root-ca.crt".clone_into(&mut cm.metadata.name);
    ns.clone_into(&mut cm.metadata.namespace);
    cm.data = Some([("ca.crt".to_owned(), pem.to_owned())].into());
    cm.stamp_type_meta();
    cm
}
const NODE_CM: &str = "/registry/configmaps/kube-system/rustkube-node-config";

/// `kube-system/rustkube-node-config` as the server publishes it for joined
/// workers (`rustkube_server_single::node_config`).
fn node_config_map() -> ConfigMap {
    let mut cm = rustkube_server_single::node_config::NodeClusterConfig::from_server(
        &ServerConfig::for_tests("unused"),
    )
    .unwrap()
    .object()
    .0;
    cm.stamp_type_meta();
    cm
}

/// The stored value of `key` in an exported etcd snapshot.
fn exported_value(out: &Path, key: &str) -> Option<Vec<u8>> {
    let src = bolt::read_etcd(&std::fs::read(out).unwrap()).unwrap();
    src.kvs
        .iter()
        .find(|kv| kv.key == key.as_bytes())
        .map(|kv| kv.value.clone())
}

/// `(kind, name)` of every `residue_dropped` entry of an export's JSON.
fn residue_dropped(o: &super::Out) -> Vec<(String, String)> {
    let v: Value = serde_json::from_str(&o.stdout).unwrap();
    v["residue_dropped"]
        .as_array()
        .unwrap_or_else(|| panic!("no residue_dropped: {}", o.stdout))
        .iter()
        .map(|d| {
            (
                d["kind"].as_str().unwrap().to_owned(),
                d["name"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// Opens the store of a data dir the shipped server wrote in [`with_server`],
/// with the WAL geometry of that same test configuration (the server's, not
/// the suite's small-segment default).
fn open_served_store(data_dir: &Path) -> rk_raft_store::RaftStore {
    let tuning = ServerConfig::for_tests(data_dir).wal;
    let store_dir = data_dir.join("store");
    let cfg = rk_wal::LinuxStoreConfig {
        dir: store_dir.join("wal"),
        geometry: rk_wal::Geometry {
            segment_len: tuning.segment_bytes,
            slots: tuning.slots,
        },
        ..super::wal()
    };
    rk_raft_store::RaftStore::open_linux(
        cfg,
        store_dir.join("checkpoints"),
        rk_raft_store::RaftConfig::default(),
    )
    .unwrap()
    .0
}

/// Saves the stopped server and exports it (`-o json`).
fn rbac_export(root: &Path, data_dir: &Path, tag: &str) -> (super::Out, PathBuf) {
    let rksnap = save(root, data_dir);
    let out = root.join(format!("{tag}.db"));
    let o = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    (o, out)
}

/// ROLLBACK-RBAC-RESIDUE: the rollback export of an imported, served
/// cluster holds exactly the import baseline's RBAC (byte-for-byte as
/// decoded) plus the user's window objects, and the baseline's trust
/// ConfigMap: RustKube's own grants are left out, and what its bootstrap
/// rewrote goes back as imported. Before the fix every RustKube grant and
/// rewrite went back to K3s, which never removes them.
#[test]
fn rollback_export_returns_rbac_to_the_import_baseline_plus_user_objects() {
    super::in_own_process(
        "export_live::rollback_export_returns_rbac_to_the_import_baseline_plus_user_objects_alone",
    );
}

#[test]
#[ignore = "run in its own process by rollback_export_returns_rbac_to_the_import_baseline_plus_user_objects"]
fn rollback_export_returns_rbac_to_the_import_baseline_plus_user_objects_alone() {
    let (root, data_dir, baseline) = rbac_residue_fixture("export-live-rbac-residue", false);
    let (ok, out) = rbac_export(&root, &data_dir, "rollback");
    assert_eq!(ok.code, 0, "{ok:?}");
    // ROLLBACK-RESIDUE-STORAGECLASS / -NODECONFIG: RustKube's class and its
    // agent settings are left out and reported; K3s's default class stays.
    // Both checked before failing, so a leak names every id at once.
    let leaked: Vec<&str> = [
        SC_LOCAL_CSI,
        NODE_CM,
        "/registry/configmaps/default/kube-root-ca.crt",
        "/registry/configmaps/kube-system/kube-root-ca.crt",
    ]
    .into_iter()
    .filter(|k| exported_value(&out, k).is_some())
    .collect();
    assert!(
        leaked.is_empty(),
        "RustKube residue exported to K3s: {leaked:?}"
    );
    assert!(exported_value(&out, "/registry/storageclasses/local-path").is_some());
    let dropped = residue_dropped(&ok);
    for want in [
        ("StorageClass", "local-csi"),
        ("ConfigMap", "kube-system/rustkube-node-config"),
        ("ConfigMap", "default/kube-root-ca.crt"),
        ("ConfigMap", "kube-system/kube-root-ca.crt"),
    ] {
        assert!(
            dropped
                .iter()
                .any(|(k, n)| (k.as_str(), n.as_str()) == want),
            "{want:?} reported dropped: {dropped:?}"
        );
    }
    let got = exported_rbac(&out);
    let mut want: std::collections::BTreeMap<String, String> = baseline
        .iter()
        .map(|(k, v)| {
            let shown = if k.starts_with(CRB) {
                norm::<ClusterRoleBinding>(v)
            } else if k == AUTH_CM {
                norm::<ConfigMap>(v)
            } else {
                norm::<ClusterRole>(v)
            };
            (k.clone(), shown)
        })
        .collect();
    let user_keys = [
        format!("{CR}window-user-role"),
        format!("{CR}system:window-user-lookalike"),
        format!("{RB}default/window-user-rb"),
    ];
    for k in &user_keys {
        let v = got
            .get(k)
            .unwrap_or_else(|| panic!("user object {k} is exported: {:?}", got.keys()));
        want.insert(k.clone(), v.clone());
    }
    let extra: Vec<&String> = got.keys().filter(|k| !want.contains_key(*k)).collect();
    let missing: Vec<&String> = want.keys().filter(|k| !got.contains_key(*k)).collect();
    assert!(
        extra.is_empty() && missing.is_empty(),
        "exported RBAC must be the baseline plus the user's objects: \
         {} extra {extra:?}, missing {missing:?}",
        extra.len()
    );
    for (k, v) in &want {
        assert_eq!(&got[k], v, "{k} differs from the import baseline");
    }
}

/// ROLLBACK-RBAC-RESIDUE: a user edit during the window to a built-in role
/// RustKube's bootstrap also rewrites (a rule RustKube's default does not
/// hold) is refused with exit 6, naming the object, the field and the way
/// out; nothing is written. Before the fix the edit went to K3s silently.
#[test]
fn rollback_export_refuses_a_user_edit_to_a_built_in_role() {
    super::in_own_process(
        "export_live::rollback_export_refuses_a_user_edit_to_a_built_in_role_alone",
    );
}

#[test]
#[ignore = "run in its own process by rollback_export_refuses_a_user_edit_to_a_built_in_role"]
fn rollback_export_refuses_a_user_edit_to_a_built_in_role_alone() {
    let (root, data_dir, _) = rbac_residue_fixture("export-live-rbac-edit", false);
    // A user edit to a built-in role during the window: refused, naming it.
    let st = open_served_store(&data_dir);
    let key = format!("{CR}system:node");
    let live = st
        .mvcc()
        .snapshot()
        .iter_prefix(key.as_bytes())
        .find(|e| e.key[..] == *key.as_bytes())
        .map(|e| e.value.to_vec())
        .unwrap();
    let mut edited = ClusterRole::decode_from_storage(&live, &storage_opts()).unwrap();
    let mut user_rule = edited
        .rules
        .as_ref()
        .and_then(|r| r.first())
        .cloned()
        .unwrap();
    user_rule.resources = vec!["window-user-granted".to_owned()];
    edited.rules.get_or_insert_with(Vec::new).push(user_rule);
    super::export_snapshot::put(&st, &key, pb(edited));
    st.shutdown();
    let (refused, out) = rbac_export(&root, &data_dir, "edited");
    assert_eq!(refused.code, 6, "{refused:?}");
    for want in [
        "ClusterRole/system:node",
        "`rules`",
        "Revert the edit or delete the object",
    ] {
        assert!(refused.stdout.contains(want), "{want}: {}", refused.stdout);
    }
    assert!(!out.exists(), "nothing written");
}

/// ROLLBACK-RESIDUE-STORAGECLASS / -NODECONFIG: a residue name the export
/// does not own goes back as stored: an operator's `local-csi` class with
/// another provisioner (made during the window), and a labelled
/// `rustkube-node-config` the import baseline already held.
#[test]
fn rollback_export_keeps_an_operator_class_and_a_baselined_node_config() {
    super::in_own_process(
        "export_live::rollback_export_keeps_an_operator_class_and_a_baselined_node_config_alone",
    );
}

#[test]
#[ignore = "run in its own process by rollback_export_keeps_an_operator_class_and_a_baselined_node_config"]
fn rollback_export_keeps_an_operator_class_and_a_baselined_node_config_alone() {
    let (root, data_dir, baseline) = rbac_residue_fixture("export-live-residue-kept", true);
    let (ok, out) = rbac_export(&root, &data_dir, "kept");
    assert_eq!(ok.code, 0, "{ok:?}");
    let sc = exported_value(&out, SC_LOCAL_CSI).expect("the operator's class is exported");
    let sc = StorageClass::decode_from_storage(&sc, &storage_opts()).unwrap();
    assert_eq!(sc.provisioner, "example.com/nfs");
    let base_cm = baseline
        .iter()
        .find(|(k, _)| k == NODE_CM)
        .map(|(_, v)| norm::<ConfigMap>(v));
    let got_cm = exported_value(&out, NODE_CM).map(|v| norm::<ConfigMap>(&v));
    assert_eq!(
        got_cm, base_cm,
        "the baselined node-config goes back as imported"
    );
    // ROLLBACK-RESIDUE-KUBE-ROOT-CA: a copy with K3s's own CA goes back.
    let base_ca = baseline
        .iter()
        .find(|(k, _)| k == K3S_ROOT_CA)
        .map(|(_, v)| norm::<ConfigMap>(v));
    let got_ca = exported_value(&out, K3S_ROOT_CA).map(|v| norm::<ConfigMap>(&v));
    assert_eq!(got_ca, base_ca, "a foreign-CA kube-root-ca.crt is kept");
    let dropped = residue_dropped(&ok);
    assert!(
        !dropped.iter().any(|(k, _)| k == "StorageClass")
            && !dropped
                .iter()
                .any(|(_, n)| n.ends_with("rustkube-node-config")),
        "{dropped:?}"
    );
}

#[test]
fn native_baseline_requires_fresh_directory_and_survives_restart() {
    use rustkube::migrate::import_baseline::BASELINE_COMPLETE_KEY;

    let marker = |dir: &Path| {
        let store = open_served_store(dir);
        let value = store
            .mvcc()
            .snapshot()
            .get(BASELINE_COMPLETE_KEY.as_bytes())
            .map(|e| (e.value.clone(), e.create_rev, e.mod_rev));
        store.shutdown();
        value
    };
    let root = test_dir("fresh-native-history");
    let (dir, ()) = with_server(&root, async |_| {});
    let first = marker(&dir).unwrap();
    assert_eq!(first.0.as_ref(), b"rustkube.io/import-baseline/v2/0");
    assert_eq!(first.1.get(), rk_store_api::INITIAL_REVISION + 1);
    assert_eq!(first.1, first.2);
    with_server(&root, async |_| {});
    assert_eq!(marker(&dir), Some(first));

    // Interrupted between directory claim and record commit. No inference
    // on retry, before or after the first successful bootstrap.
    let interrupted = test_dir("interrupted-native-history");
    std::fs::create_dir_all(interrupted.join("server/store")).unwrap();
    let (dir, ()) = with_server(&interrupted, async |_| {});
    assert!(marker(&dir).is_none());
    with_server(&interrupted, async |_| {});
    assert!(marker(&dir).is_none());
    let (refused, out) = rbac_export(&interrupted, &dir, "missing-history");
    assert_eq!(refused.code, 6, "{refused:?}");
    assert!(refused.stdout.contains("baseline"), "{refused:?}");
    assert!(!out.exists());
}

#[test]
fn disabled_publishers_and_later_repair_cannot_claim_operator_maps() {
    super::in_own_process(
        "export_live::disabled_publishers_and_later_repair_cannot_claim_operator_maps_alone",
    );
}

#[test]
#[ignore = "run in its own process by disabled_publishers_and_later_repair_cannot_claim_operator_maps"]
fn disabled_publishers_and_later_repair_cannot_claim_operator_maps_alone() {
    let root = test_dir("disabled-publication");
    let (dir, ()) = with_publisher_mode(&root, Publishers::Disabled, async |admin| {
        let cms = GroupVersionResource::new("", "v1", "configmaps");
        let mut node = node_config_map();
        node.data
            .as_mut()
            .unwrap()
            .insert("clusterDomain".to_owned(), "operator.example".to_owned());
        for cm in [node, root_ca_map("default", K3S_CA_PEM)] {
            let mut raw = Vec::new();
            rk_wire::encode_json(&cm, &mut raw).unwrap();
            let body: Value = serde_json::from_slice(&raw).unwrap();
            create_json(admin, cms.clone(), &body).await;
        }
        let body = serde_json::json!({"apiVersion":"v1","kind":"ConfigMap",
            "metadata":{"name":"extension-apiserver-authentication","namespace":"kube-system"},
            "data":{"requestheader-allowed-names":"[\"operator\"]"}});
        create_json(admin, cms, &body).await;
    });
    let check = |tag| {
        let (refused, out) = rbac_export(&test_dir(tag), &dir, tag);
        assert_eq!(refused.code, 6, "{refused:?}");
        for key in [
            NODE_CM,
            AUTH_CM,
            "/registry/configmaps/default/kube-root-ca.crt",
        ] {
            assert!(refused.stdout.contains(key), "{refused:?}");
        }
        assert!(!out.exists());
    };
    check("disabled");
    // A later real repair starts from the operator's object. That is not a
    // publisher create, even if the current object is otherwise disposable.
    with_publisher_mode(&root, Publishers::Enabled, async |_| {});
    check("republished");
}

fn with_node_server<T>(
    root: &Path,
    node_name: &str,
    disable_agent: bool,
    f: impl AsyncFnOnce(&RemoteClient) -> T,
) -> (PathBuf, T) {
    let data_dir = root.join("server");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let mut config = ServerConfig::for_tests(&data_dir);
        node_name.clone_into(&mut config.node_name);
        config.disable_agent = disable_agent;
        let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
        let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
        let out = f(&admin).await;
        drop(admin);
        Box::pin(server.shutdown()).await.unwrap();
        out
    });
    drop(rt);
    (data_dir, out)
}

fn system_node_binding_baseline(
    subjects: Vec<rustkube_server_single::control_plane_rbac::Subject>,
) -> ClusterRoleBinding {
    let mut b = rustkube_server_single::control_plane_rbac::control_plane_rbac()
        .cluster_role_bindings
        .remove("system:node")
        .unwrap();
    "74000000-0000-4000-8000-000000000011".clone_into(&mut b.metadata.uid);
    b.subjects = subjects;
    b
}

fn import_k3s_entries(root: &Path, entries: &[(&str, Vec<u8>)]) {
    use super::import_snapshot::{etcd_snapshot, put};
    let history: Vec<_> = entries
        .iter()
        .zip(5u64..)
        .map(|((k, v), rev)| put(rev, k, v.clone()))
        .collect();
    let snap = root.join("k3s.db");
    std::fs::create_dir_all(root).unwrap();
    std::fs::write(&snap, etcd_snapshot(&history)).unwrap();
    let o = cli(&[
        "migrate",
        "import-snapshot",
        s(&snap),
        "--data-dir",
        s(&root.join("server")),
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(o.code, 0, "{o:?}");
}

async fn update_obj_via_api<K: ApiKind>(
    admin: &RemoteClient,
    gvr: GroupVersionResource,
    scope: NamespaceScope,
    name: &str,
    mutate: impl FnOnce(&mut K),
) -> K {
    use rk_client_api::{GetOptions, UpdateOptions};
    let target = ObjectRef::new(gvr, scope, name);
    let ctx = RequestContext::new(Identity::default());
    let raw = admin
        .get(&ctx, &target, &GetOptions::default())
        .await
        .unwrap();
    let mut obj: K = if raw.body.bytes.starts_with(b"k8s\0") {
        rk_wire::decode_protobuf(&raw.body.bytes, &storage_opts()).unwrap()
    } else {
        let mut w = Vec::new();
        rk_wire::decode_json(&raw.body.bytes, &storage_opts(), &mut w).unwrap()
    };
    mutate(&mut obj);
    let mut encoded = Vec::new();
    rk_wire::encode_json(&obj, &mut encoded).unwrap();
    let updated = admin
        .update(
            &ctx,
            &target,
            EncodedBody::new(ContentFormat::Json, encoded),
            &UpdateOptions::default(),
        )
        .await
        .unwrap();
    if updated.body.bytes.starts_with(b"k8s\0") {
        rk_wire::decode_protobuf(&updated.body.bytes, &storage_opts()).unwrap()
    } else {
        let mut w = Vec::new();
        rk_wire::decode_json(&updated.body.bytes, &storage_opts(), &mut w).unwrap()
    }
}

async fn replace_system_node_subjects_via_api(
    admin: &RemoteClient,
    subjects: Vec<rustkube_server_single::control_plane_rbac::Subject>,
) {
    let gvr = GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterrolebindings");
    update_obj_via_api::<ClusterRoleBinding>(
        admin,
        gvr,
        NamespaceScope::Cluster,
        "system:node",
        |crb| crb.subjects = subjects,
    )
    .await;
}

#[test]
fn system_node_binding_operator_replacement_is_refused() {
    super::in_own_process("export_live::system_node_binding_operator_replacement_is_refused_alone");
}

#[test]
#[ignore = "run in its own process by system_node_binding_operator_replacement_is_refused"]
fn system_node_binding_operator_replacement_is_refused_alone() {
    use rk_apiserver::pipeline::publication::NODE_BINDING_KEY;
    use rustkube_server_single::control_plane_rbac::Subject;

    let key = format!("{CRB}system:node");
    let group = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "Group".to_owned(),
        name: "system:nodes".to_owned(),
        namespace: String::new(),
    };
    let node_b = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "User".to_owned(),
        name: "system:node:node-b".to_owned(),
        namespace: String::new(),
    };
    let base = system_node_binding_baseline(vec![group.clone()]);

    // Legitimate ordinary roundtrip across restarts and node-name change:
    // restores baseline [Group system:nodes] + UID and never exports receipt.
    let ok_root = test_dir("s6-r3-node-legitimate-roundtrip");
    import_k3s_entries(&ok_root, &[(&key, pb(base.clone()))]);
    let (data_dir, ()) = with_node_server(&ok_root, "node-a", false, async |_| {});
    with_node_server(&ok_root, "node-a", false, async |_| {});
    with_node_server(&ok_root, "node-b", false, async |_| {});
    let (ok, out) = rbac_export(&ok_root, &data_dir, "legitimate");
    assert_eq!(ok.code, 0, "legitimate roundtrip must succeed: {ok:?}");
    let restored_raw = exported_value(&out, &key).expect("system:node binding exported");
    let restored = ClusterRoleBinding::decode_from_storage(&restored_raw, &storage_opts()).unwrap();
    assert_eq!(restored.metadata.uid, base.metadata.uid);
    assert_eq!(restored.subjects, vec![group.clone()]);
    assert!(exported_value(&out, NODE_BINDING_KEY).is_none());

    // API replacement after bootstrap added node-a must refuse.
    let root = test_dir("s6-r3-node-replace-api");
    import_k3s_entries(&root, &[(&key, pb(base.clone()))]);
    let (data_dir, ()) = with_node_server(&root, "node-a", false, async |admin| {
        replace_system_node_subjects_via_api(admin, vec![group.clone(), node_b.clone()]).await;
    });
    let (refused, out) = rbac_export(&root, &data_dir, "replace-api");
    assert_eq!(refused.code, 6, "API replacement must refuse: {refused:?}");
    assert!(
        refused.stdout.contains("ClusterRoleBinding/system:node"),
        "{refused:?}"
    );
    assert!(!out.exists());

    // Offline stopped-store replacement after bootstrap added node-a must refuse.
    let root = test_dir("s6-r3-node-replace-store");
    import_k3s_entries(&root, &[(&key, pb(base))]);
    let (data_dir, ()) = with_node_server(&root, "node-a", false, async |_| {});
    let st = open_served_store(&data_dir);
    let raw = st
        .mvcc()
        .snapshot()
        .get(key.as_bytes())
        .unwrap()
        .value
        .to_vec();
    let mut live = ClusterRoleBinding::decode_from_storage(&raw, &storage_opts()).unwrap();
    live.subjects = vec![group, node_b];
    super::export_snapshot::put(&st, &key, pb(live));
    st.shutdown();
    let (refused, out) = rbac_export(&root, &data_dir, "replace-store");
    assert_eq!(
        refused.code, 6,
        "store replacement must refuse: {refused:?}"
    );
    assert!(
        refused.stdout.contains("ClusterRoleBinding/system:node"),
        "{refused:?}"
    );
    assert!(!out.exists());
}

#[test]
fn system_node_binding_disable_agent_operator_add_is_refused() {
    super::in_own_process(
        "export_live::system_node_binding_disable_agent_operator_add_is_refused_alone",
    );
}

#[test]
#[ignore = "run in its own process by system_node_binding_disable_agent_operator_add_is_refused"]
fn system_node_binding_disable_agent_operator_add_is_refused_alone() {
    use rustkube_server_single::control_plane_rbac::Subject;

    let key = format!("{CRB}system:node");
    let group = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "Group".to_owned(),
        name: "system:nodes".to_owned(),
        namespace: String::new(),
    };
    let node_b = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "User".to_owned(),
        name: "system:node:node-b".to_owned(),
        namespace: String::new(),
    };
    let base = system_node_binding_baseline(vec![group.clone()]);

    // Imported baseline with --disable-agent: operator adds node-b -> refuse.
    let root = test_dir("s6-r3-disable-agent-imported");
    import_k3s_entries(&root, &[(&key, pb(base))]);
    let (data_dir, ()) = with_node_server(&root, "node-a", true, async |admin| {
        replace_system_node_subjects_via_api(admin, vec![group, node_b.clone()]).await;
    });
    let (refused, out) = rbac_export(&root, &data_dir, "disable-agent-imported");
    assert_eq!(
        refused.code, 6,
        "disable-agent imported add must refuse: {refused:?}"
    );
    assert!(!out.exists());

    // Generated binding with --disable-agent: no-edit export drops cleanly.
    let ok_root = test_dir("s6-r3-disable-agent-generated-ok");
    let (data_dir, ()) = with_node_server(&ok_root, "node-a", true, async |_| {});
    let (ok, out) = rbac_export(&ok_root, &data_dir, "disable-agent-generated-ok");
    assert_eq!(
        ok.code, 0,
        "disable-agent generated no-edit must drop: {ok:?}"
    );
    assert!(exported_value(&out, &key).is_none());

    // Generated binding with --disable-agent: operator adds node-b -> refuse.
    let root = test_dir("s6-r3-disable-agent-generated");
    let (data_dir, ()) = with_node_server(&root, "node-a", true, async |admin| {
        replace_system_node_subjects_via_api(admin, vec![node_b]).await;
    });
    let (refused, out) = rbac_export(&root, &data_dir, "disable-agent-generated");
    assert_eq!(
        refused.code, 6,
        "disable-agent generated add must refuse: {refused:?}"
    );
    assert!(!out.exists());
}

#[test]
fn system_node_binding_writer_reorder_restores_baseline() {
    super::in_own_process(
        "export_live::system_node_binding_writer_reorder_restores_baseline_alone",
    );
}

#[test]
#[ignore = "run in its own process by system_node_binding_writer_reorder_restores_baseline"]
fn system_node_binding_writer_reorder_restores_baseline_alone() {
    use rustkube_server_single::control_plane_rbac::Subject;

    let key = format!("{CRB}system:node");
    let node_a = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "User".to_owned(),
        name: "system:node:node-a".to_owned(),
        namespace: String::new(),
    };
    let ops = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "Group".to_owned(),
        name: "ops".to_owned(),
        namespace: String::new(),
    };
    let base = system_node_binding_baseline(vec![node_a.clone(), ops.clone()]);
    let root = test_dir("s6-r3-writer-reorder");
    import_k3s_entries(&root, &[(&key, pb(base.clone()))]);
    let (data_dir, ()) = with_node_server(&root, "node-a", false, async |_| {});
    let (ok, out) = rbac_export(&root, &data_dir, "writer-reorder");
    assert_eq!(ok.code, 0, "writer reorder must restore baseline: {ok:?}");
    let got_raw = exported_value(&out, &key).expect("system:node binding exported");
    let got = ClusterRoleBinding::decode_from_storage(&got_raw, &storage_opts()).unwrap();
    assert_eq!(got.metadata.uid, base.metadata.uid);
    assert_eq!(got.subjects, vec![node_a, ops]);
}

/// ROLLBACK-S6-R3-COVERAGE-01: real in-process node-config, root-CA,
/// extension-trust and system:node publishers update imported baselined
/// objects; export restores baseline data/UIDs while preserving unrelated
/// operator metadata/binaryData with no duplicate keys or objects.
#[test]
fn baselined_configmaps_restored_after_real_publishers_preserve_operator_fields() {
    super::in_own_process(
        "export_live::baselined_configmaps_restored_after_real_publishers_preserve_operator_fields_alone",
    );
}

struct BaselinedPublishersFixture {
    node: ConfigMap,
    public_ca: ConfigMap,
    default_ca: ConfigMap,
    auth: ConfigMap,
    binding: ClusterRoleBinding,
}

fn baselined_publishers_fixture(root: &Path) -> BaselinedPublishersFixture {
    use rustkube_server_single::control_plane_rbac::Subject;

    let default_root_ca = "/registry/configmaps/default/kube-root-ca.crt";
    let node_binding_key = format!("{CRB}system:node");

    let mut node = ConfigMap::default();
    "kube-system".clone_into(&mut node.metadata.namespace);
    "rustkube-node-config".clone_into(&mut node.metadata.name);
    "74000000-0000-4000-8000-000000000021".clone_into(&mut node.metadata.uid);
    node.metadata.labels =
        Some([("example.org/baseline".to_owned(), "node-keep".to_owned())].into());
    node.data = Some([("operator-key".to_owned(), "baseline-value".to_owned())].into());
    node.binary_data = Some([("seed.bin".to_owned(), Some(vec![1, 2, 3, 4]))].into());

    let mut public_ca = ConfigMap::default();
    "kube-public".clone_into(&mut public_ca.metadata.namespace);
    "kube-root-ca.crt".clone_into(&mut public_ca.metadata.name);
    "74000000-0000-4000-8000-000000000022".clone_into(&mut public_ca.metadata.uid);
    public_ca.metadata.annotations =
        Some([("example.org/ca-owner".to_owned(), "k3s".to_owned())].into());
    public_ca.data = Some(
        [
            ("ca.crt".to_owned(), K3S_CA_PEM.to_owned()),
            ("custom-key".to_owned(), "keep-from-base".to_owned()),
        ]
        .into(),
    );
    public_ca.binary_data = Some([("base.bin".to_owned(), Some(vec![9, 8]))].into());

    let mut default_ca = ConfigMap::default();
    "default".clone_into(&mut default_ca.metadata.namespace);
    "kube-root-ca.crt".clone_into(&mut default_ca.metadata.name);
    "74000000-0000-4000-8000-000000000023".clone_into(&mut default_ca.metadata.uid);
    default_ca.metadata.labels = Some([("example.org/ns".to_owned(), "default".to_owned())].into());
    default_ca.data = Some([("ca.crt".to_owned(), K3S_CA_PEM.to_owned())].into());

    let mut auth = ConfigMap::default();
    "kube-system".clone_into(&mut auth.metadata.namespace);
    "extension-apiserver-authentication".clone_into(&mut auth.metadata.name);
    "74000000-0000-4000-8000-000000000024".clone_into(&mut auth.metadata.uid);
    auth.data = Some(
        [
            (
                "requestheader-client-ca-file".to_owned(),
                "K3S-FRONT-PROXY-CA".to_owned(),
            ),
            ("custom-auth".to_owned(), "base".to_owned()),
        ]
        .into(),
    );

    let group = Subject {
        api_group: "rbac.authorization.k8s.io".to_owned(),
        kind: "Group".to_owned(),
        name: "system:nodes".to_owned(),
        namespace: String::new(),
    };
    let binding = system_node_binding_baseline(vec![group]);

    import_k3s_entries(
        root,
        &[
            (NODE_CM, pb(node.clone())),
            (K3S_ROOT_CA, pb(public_ca.clone())),
            (default_root_ca, pb(default_ca.clone())),
            (AUTH_CM, pb(auth.clone())),
            (&node_binding_key, pb(binding.clone())),
        ],
    );
    BaselinedPublishersFixture {
        node,
        public_ca,
        default_ca,
        auth,
        binding,
    }
}

fn run_real_publishers_and_window_edits(data_dir: &Path, fixture: &BaselinedPublishersFixture) {
    use rk_apiserver::pipeline::publication::{NODE_BINDING_KEY, PREFIX};
    use rustkube_server_single::node_config::LABEL as NODE_LABEL;
    use std::collections::BTreeMap;
    use std::time::Duration;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut config = ServerConfig::for_tests(data_dir);
        "export-live".clone_into(&mut config.node_name);
        config.enable_controllers = true;
        config.agent_join = Some(rustkube_server_single::AgentJoin::default());
        config.startup_timeout = Duration::from_secs(45);
        let server = Box::pin(SingleNodeServer::start(config)).await.unwrap();
        let deadline = tokio::time::timeout(Duration::from_secs(40), async {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tick.tick().await;
                let snapshot = server.store().mvcc().snapshot();
                let cm_ready = [
                    "kube-system/rustkube-node-config",
                    "kube-system/extension-apiserver-authentication",
                    "default/kube-root-ca.crt",
                    "kube-public/kube-root-ca.crt",
                    "kube-system/kube-root-ca.crt",
                ]
                .iter()
                .all(|k| snapshot.get(format!("{PREFIX}{k}").as_bytes()).is_some());
                if cm_ready && snapshot.get(NODE_BINDING_KEY.as_bytes()).is_some() {
                    break;
                }
            }
        })
        .await;
        assert!(deadline.is_ok(), "all real publishers must commit receipts");

        let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
        let cms = GroupVersionResource::new("", "v1", "configmaps");

        // Confirm node-config publisher actually overwrote data/label/binaryData on same UID,
        // then add an unrelated operator window annotation.
        let updated_node = update_obj_via_api::<ConfigMap>(
            &admin,
            cms.clone(),
            NamespaceScope::Namespaced("kube-system".to_owned()),
            "rustkube-node-config",
            |cm| {
                assert_eq!(cm.metadata.uid, fixture.node.metadata.uid);
                assert_eq!(
                    cm.metadata
                        .labels
                        .as_ref()
                        .and_then(|l| l.get(NODE_LABEL.0))
                        .map(String::as_str),
                    Some(NODE_LABEL.1)
                );
                assert!(cm.binary_data.is_none());
                cm.metadata
                    .annotations
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.org/window".to_owned(), "node-keep".to_owned());
            },
        )
        .await;
        assert_eq!(updated_node.metadata.uid, fixture.node.metadata.uid);

        // Confirm root-CA publisher actually overwrote ca.crt on kube-public UID,
        // then add an unrelated operator window label and binaryData key.
        let updated_ca = update_obj_via_api::<ConfigMap>(
            &admin,
            cms,
            NamespaceScope::Namespaced("kube-public".to_owned()),
            "kube-root-ca.crt",
            |cm| {
                assert_eq!(cm.metadata.uid, fixture.public_ca.metadata.uid);
                assert_ne!(
                    cm.data
                        .as_ref()
                        .and_then(|d| d.get("ca.crt"))
                        .map(String::as_str),
                    Some(K3S_CA_PEM)
                );
                cm.metadata
                    .labels
                    .get_or_insert_with(BTreeMap::new)
                    .insert("example.org/window".to_owned(), "ca-keep".to_owned());
                cm.binary_data
                    .get_or_insert_with(BTreeMap::new)
                    .insert("window.bin".to_owned(), Some(vec![7, 6]));
            },
        )
        .await;
        assert_eq!(updated_ca.metadata.uid, fixture.public_ca.metadata.uid);

        drop(admin);
        Box::pin(server.shutdown()).await.unwrap();
    });
    drop(rt);
}

#[test]
#[ignore = "run in its own process by baselined_configmaps_restored_after_real_publishers_preserve_operator_fields"]
fn baselined_configmaps_restored_after_real_publishers_preserve_operator_fields_alone() {
    use std::collections::BTreeSet;

    let root = test_dir("s6-r3-baselined-real-publishers");
    let default_root_ca = "/registry/configmaps/default/kube-root-ca.crt";
    let node_binding_key = format!("{CRB}system:node");
    let fixture = baselined_publishers_fixture(&root);
    let data_dir = root.join("server");
    run_real_publishers_and_window_edits(&data_dir, &fixture);

    let (ok, out) = rbac_export(&root, &data_dir, "baselined-real-publishers");
    assert_eq!(
        ok.code, 0,
        "real publisher updates on baselined maps must restore cleanly: {ok:?}"
    );

    let etcd = bolt::read_etcd(&std::fs::read(&out).unwrap()).unwrap();
    let unique: BTreeSet<&[u8]> = etcd.kvs.iter().map(|kv| kv.key.as_slice()).collect();
    assert_eq!(
        unique.len(),
        etcd.kvs.len(),
        "exported snapshot must not contain duplicate keys"
    );
    assert!(
        etcd.kvs
            .iter()
            .all(|kv| !kv.key.starts_with(b"/registry/rustkube.internal/")),
        "private records must never reach exported snapshot"
    );

    let got_node = ConfigMap::decode_from_storage(
        &exported_value(&out, NODE_CM).expect("node-config exported"),
        &storage_opts(),
    )
    .unwrap();
    assert_eq!(got_node.metadata.uid, fixture.node.metadata.uid);
    assert_eq!(got_node.data, fixture.node.data);
    assert_eq!(got_node.binary_data, fixture.node.binary_data);
    assert_eq!(got_node.metadata.labels, fixture.node.metadata.labels);
    assert_eq!(
        got_node
            .metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("example.org/window"))
            .map(String::as_str),
        Some("node-keep")
    );

    let got_public_ca = ConfigMap::decode_from_storage(
        &exported_value(&out, K3S_ROOT_CA).expect("kube-public root-ca exported"),
        &storage_opts(),
    )
    .unwrap();
    assert_eq!(got_public_ca.metadata.uid, fixture.public_ca.metadata.uid);
    assert_eq!(got_public_ca.data, fixture.public_ca.data);
    assert_eq!(
        got_public_ca.metadata.annotations,
        fixture.public_ca.metadata.annotations
    );
    assert_eq!(
        got_public_ca
            .metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("example.org/window"))
            .map(String::as_str),
        Some("ca-keep")
    );
    let got_bin = got_public_ca.binary_data.expect("binaryData preserved");
    assert_eq!(got_bin.get("base.bin"), Some(&Some(vec![9, 8])));
    assert_eq!(got_bin.get("window.bin"), Some(&Some(vec![7, 6])));

    let got_default_ca = ConfigMap::decode_from_storage(
        &exported_value(&out, default_root_ca).expect("default root-ca exported"),
        &storage_opts(),
    )
    .unwrap();
    assert_eq!(got_default_ca.metadata.uid, fixture.default_ca.metadata.uid);
    assert_eq!(got_default_ca.data, fixture.default_ca.data);
    assert_eq!(
        got_default_ca.metadata.labels,
        fixture.default_ca.metadata.labels
    );

    let got_auth = ConfigMap::decode_from_storage(
        &exported_value(&out, AUTH_CM).expect("extension-auth exported"),
        &storage_opts(),
    )
    .unwrap();
    assert_eq!(got_auth.metadata.uid, fixture.auth.metadata.uid);
    assert_eq!(got_auth.data, fixture.auth.data);

    let got_binding = ClusterRoleBinding::decode_from_storage(
        &exported_value(&out, &node_binding_key).expect("system:node binding exported"),
        &storage_opts(),
    )
    .unwrap();
    assert_eq!(got_binding.metadata.uid, fixture.binding.metadata.uid);
    assert_eq!(got_binding.subjects, fixture.binding.subjects);
    assert!(
        exported_value(&out, "/registry/configmaps/kube-system/kube-root-ca.crt").is_none(),
        "generated kube-system/kube-root-ca.crt must be dropped"
    );
}
