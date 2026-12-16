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
use rk_apiserver::kind::types::APIService;
use rk_client_api::{
    CollectionRef, ContentFormat, CreateOptions, EncodedBody, GroupVersionResource, Identity,
    NamespaceScope, RequestContext, RkClient,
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
    let data_dir = root.join("server");
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let out = rt.block_on(async {
        let mut config = ServerConfig::for_tests(&data_dir);
        config.node_name = "export-live".to_owned();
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

/// Wave 5 Issue 3: faithful K3s rollback with server-private provenance.
///
/// Rehearses the full synthetic K3s -> `migrate import-snapshot` -> live
/// RustKube server (controllers + aggregation + local CSI + agent-join) ->
/// post-import writes & edits -> `ctl snapshot save` -> `migrate export-snapshot
/// --k3s-bootstrap-from` -> `verify-export` round-trip and verifies:
///
/// * Untouched RustKube-created bootstrap/migration `ClusterRole`s,
///   `ClusterRoleBinding`s (`system:rk-*`, etc.), `StorageClass/local-csi`, and
///   `ConfigMap/kube-system/rustkube-node-config` are omitted via provenance.
/// * Untouched RustKube-modified pre-existing K3s objects (`ClusterRole/system:node`,
///   `system:controller:{resource-claim-controller,service-account-controller,
///   storage-version-migrator-controller}`, and
///   `ConfigMap/kube-system/extension-apiserver-authentication`) are faithfully
///   reverted to their exact pre-import K3s content.
/// * Legitimate post-import writes and edits survive intact, with NO
///   indiscriminate name filtering: a new user ConfigMap, an operator-created
///   `ClusterRole/system:rk-custom-operator-role`, an operator edit to
///   `ClusterRole/system:controller:node-controller`, and a Retain `local-path`
///   PV all survive verbatim in the exported K3s snapshot.
#[test]
fn k3s_rollback_with_provenance_omits_rustkube_artifacts_and_preserves_operator_edits() {
    use std::collections::BTreeMap;

    use rk_api_core::{
        ConfigMap, HostPathVolumeSource, Namespace, PersistentVolume, PersistentVolumeSource,
        PersistentVolumeSpec,
    };
    use rk_api_meta::{ObjectMeta, TypeMeta};
    use rk_apiserver::kind::types::{ClusterRole, ClusterRoleBinding, StorageClass};
    use rk_client_api::{GetOptions, ObjectRef, UpdateOptions};
    use rustkube::migrate::export_bolt::{ExportKv, write_etcd_snapshot};
    use rustkube_server_single::config::AgentJoin;

    let root = test_dir("export-live-k3s-rollback-provenance");

    fn pb_bytes<T: ApiKind>(mut obj: T) -> Vec<u8> {
        let mut out = Vec::new();
        obj.encode_for_storage(&mut out).unwrap();
        out
    }

    let mk_ns = |name: &str, uid: &str| Namespace {
        type_meta: Namespace::type_meta(),
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: uid.to_owned(),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    };
    let mk_role = |name: &str, uid: &str, rules: Value| -> ClusterRole {
        let raw = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": name, "uid": uid},
            "rules": rules,
        }))
        .unwrap();
        let mut w = Vec::new();
        rk_wire::decode_json(&raw, &storage_opts(), &mut w).unwrap()
    };

    // Synthetic pre-cutover K3s v1.37 snapshot fixtures.
    let k3s_system_node = mk_role(
        "system:node",
        "uid-k3s-system-node",
        serde_json::json!([
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list", "watch"]},
            {"apiGroups": ["storage.k8s.io"], "resources": ["volumeattachments"], "verbs": ["get"]},
        ]),
    );
    let k3s_node_ctrl = mk_role(
        "system:controller:node-controller",
        "uid-k3s-node-ctrl",
        serde_json::json!([
            {"apiGroups": [""], "resources": ["nodes"], "verbs": ["get", "list", "watch"]},
        ]),
    );
    let k3s_rc_ctrl = mk_role(
        "system:controller:resource-claim-controller",
        "uid-k3s-rc-ctrl",
        serde_json::json!([
            {"apiGroups": ["resource.k8s.io"], "resources": ["resourceclaims"], "verbs": ["get", "list"]},
        ]),
    );
    let k3s_sa_ctrl = mk_role(
        "system:controller:service-account-controller",
        "uid-k3s-sa-ctrl",
        serde_json::json!([
            {"apiGroups": [""], "resources": ["serviceaccounts"], "verbs": ["create"]},
        ]),
    );
    let k3s_svm_ctrl = mk_role(
        "system:controller:storage-version-migrator-controller",
        "uid-k3s-svm-ctrl",
        serde_json::json!([
            {"apiGroups": ["storagemigration.k8s.io"], "resources": ["storageversionmigrations"], "verbs": ["get", "list"]},
        ]),
    );
    let k3s_user_role = mk_role(
        "k3s-user-role",
        "uid-k3s-user-role",
        serde_json::json!([
            {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]},
        ]),
    );
    let k3s_admin_role = mk_role("admin", "uid-k3s-admin", serde_json::json!([]));
    let k3s_edit_role = mk_role("edit", "uid-k3s-edit", serde_json::json!([]));
    let k3s_view_role = mk_role("view", "uid-k3s-view", serde_json::json!([]));
    let k3s_user_binding: ClusterRoleBinding = {
        let raw = serde_json::to_vec(&serde_json::json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRoleBinding",
            "metadata": {"name": "k3s-user-binding", "uid": "uid-k3s-user-binding"},
            "roleRef": {
                "apiGroup": "rbac.authorization.k8s.io",
                "kind": "ClusterRole",
                "name": "k3s-user-role"
            },
            "subjects": [{
                "kind": "User",
                "apiGroup": "rbac.authorization.k8s.io",
                "name": "alice"
            }]
        }))
        .unwrap();
        let mut w = Vec::new();
        rk_wire::decode_json(&raw, &storage_opts(), &mut w).unwrap()
    };
    let k3s_local_path = StorageClass {
        type_meta: TypeMeta {
            api_version: "storage.k8s.io/v1".to_owned(),
            kind: "StorageClass".to_owned(),
        },
        metadata: ObjectMeta {
            name: "local-path".to_owned(),
            uid: "uid-k3s-local-path".to_owned(),
            annotations: Some(BTreeMap::from([(
                "storageclass.kubernetes.io/is-default-class".to_owned(),
                "true".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        provisioner: "rancher.io/local-path".to_owned(),
        reclaim_policy: Some("Delete".to_owned()),
        volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
        allow_volume_expansion: Some(false),
        ..StorageClass::default()
    };
    let k3s_ext_auth = ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "extension-apiserver-authentication".to_owned(),
            namespace: "kube-system".to_owned(),
            uid: "uid-k3s-ext-auth".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([
            (
                "client-ca-file".to_owned(),
                "K3S-ORIGINAL-CLIENT-CA".to_owned(),
            ),
            (
                "requestheader-client-ca-file".to_owned(),
                "K3S-ORIGINAL-FRONT-PROXY-CA".to_owned(),
            ),
            (
                "requestheader-allowed-names".to_owned(),
                "[\"system:auth-proxy\"]".to_owned(),
            ),
        ])),
        ..ConfigMap::default()
    };
    let k3s_preexisting_cm = ConfigMap {
        type_meta: ConfigMap::type_meta(),
        metadata: ObjectMeta {
            name: "k3s-preexisting".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-k3s-cm".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("from".to_owned(), "k3s".to_owned())])),
        ..ConfigMap::default()
    };
    let k3s_retain_pv = PersistentVolume {
        type_meta: PersistentVolume::type_meta(),
        metadata: ObjectMeta {
            name: "pv-retain-1".to_owned(),
            uid: "uid-pv-retain-1".to_owned(),
            annotations: Some(BTreeMap::from([(
                "pv.kubernetes.io/provisioned-by".to_owned(),
                "rancher.io/local-path".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            storage_class_name: "local-path".to_owned(),
            persistent_volume_reclaim_policy: "Retain".to_owned(),
            persistent_volume_source: PersistentVolumeSource {
                host_path: Some(Box::new(HostPathVolumeSource {
                    path: "/var/lib/rancher/k3s/storage/pvc-retain-1".to_owned(),
                    type_: None,
                })),
                ..PersistentVolumeSource::default()
            },
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };

    let mut rev = 1u64;
    let mut kv = |key: &str, value: Vec<u8>| {
        rev += 1;
        ExportKv {
            key: key.as_bytes().to_vec(),
            value,
            create_rev: rev,
            mod_rev: rev,
            version: 1,
            lease: 0,
        }
    };
    let k3s_kvs = vec![
        kv(
            "/bootstrap/abcdef0123456789",
            b"k3s-bootstrap-blob".to_vec(),
        ),
        kv(
            "/registry/namespaces/default",
            pb_bytes(mk_ns("default", "uid-ns-default")),
        ),
        kv(
            "/registry/namespaces/kube-system",
            pb_bytes(mk_ns("kube-system", "uid-ns-kube-system")),
        ),
        kv(
            "/registry/namespaces/kube-public",
            pb_bytes(mk_ns("kube-public", "uid-ns-kube-public")),
        ),
        kv(
            "/registry/namespaces/kube-node-lease",
            pb_bytes(mk_ns("kube-node-lease", "uid-ns-kube-node-lease")),
        ),
        kv(
            "/registry/clusterroles/system:node",
            pb_bytes(k3s_system_node.clone()),
        ),
        kv(
            "/registry/clusterroles/system:controller:node-controller",
            pb_bytes(k3s_node_ctrl.clone()),
        ),
        kv(
            "/registry/clusterroles/system:controller:resource-claim-controller",
            pb_bytes(k3s_rc_ctrl.clone()),
        ),
        kv(
            "/registry/clusterroles/system:controller:service-account-controller",
            pb_bytes(k3s_sa_ctrl.clone()),
        ),
        kv(
            "/registry/clusterroles/system:controller:storage-version-migrator-controller",
            pb_bytes(k3s_svm_ctrl.clone()),
        ),
        kv(
            "/registry/clusterroles/k3s-user-role",
            pb_bytes(k3s_user_role.clone()),
        ),
        kv("/registry/clusterroles/admin", pb_bytes(k3s_admin_role)),
        kv("/registry/clusterroles/edit", pb_bytes(k3s_edit_role)),
        kv("/registry/clusterroles/view", pb_bytes(k3s_view_role)),
        kv(
            "/registry/clusterrolebindings/k3s-user-binding",
            pb_bytes(k3s_user_binding.clone()),
        ),
        kv(
            "/registry/storageclasses/local-path",
            pb_bytes(k3s_local_path.clone()),
        ),
        kv(
            "/registry/configmaps/kube-system/extension-apiserver-authentication",
            pb_bytes(k3s_ext_auth.clone()),
        ),
        kv(
            "/registry/configmaps/default/k3s-preexisting",
            pb_bytes(k3s_preexisting_cm.clone()),
        ),
        kv(
            "/registry/persistentvolumes/pv-retain-1",
            pb_bytes(k3s_retain_pv.clone()),
        ),
    ];
    let k3s_snap = root.join("k3s-orig.db");
    let (k3s_bytes, _) = write_etcd_snapshot(&k3s_kvs, &[], rev + 1, 0).unwrap();
    std::fs::write(&k3s_snap, &k3s_bytes).unwrap();

    // 1. Import K3s snapshot into a fresh RustKube data dir.
    let data_dir = root.join("rk-imported");
    let imp = cli(&[
        "migrate",
        "import-snapshot",
        s(&k3s_snap),
        "--data-dir",
        s(&data_dir),
        "--unsafe-allow-volatile",
    ]);
    assert_eq!(
        imp.code, 0,
        "import stdout={} stderr={}",
        imp.stdout, imp.stderr
    );

    // 2. Boot a live RustKube server on the imported data dir (controllers on,
    //    aggregation on, local CSI on, agent-join on, metrics-api off, coredns off)
    //    and perform legitimate post-import writes & edits.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let mut cfg = ServerConfig::for_tests(&data_dir);
        cfg.node_name = "rollback-node".to_owned();
        cfg.disable_agent = true;
        cfg.enable_controllers = true;
        cfg.enable_aggregation = true;
        cfg.enable_metrics_api = false;
        cfg.coredns = false;
        cfg.local_csi = true;
        cfg.agent_join = Some(AgentJoin::default());
        let server = Box::pin(SingleNodeServer::start(cfg)).await.unwrap();
        let admin = RemoteClient::from_kubeconfig_file(server.kubeconfig_path()).unwrap();
        let req_ctx = RequestContext::new(Identity::default());

        // Confirm RustKube actually created its runtime objects while live.
        let rk_sc = admin
            .get(
                &req_ctx,
                &ObjectRef::new(
                    GroupVersionResource::new("storage.k8s.io", "v1", "storageclasses"),
                    NamespaceScope::Cluster,
                    "local-csi",
                ),
                &GetOptions::default(),
            )
            .await;
        assert!(
            rk_sc.is_ok(),
            "local-csi must exist while running on RustKube"
        );

        let rk_nc = admin
            .get(
                &req_ctx,
                &ObjectRef::new(
                    GroupVersionResource::new("", "v1", "configmaps"),
                    NamespaceScope::Namespaced("kube-system".to_owned()),
                    "rustkube-node-config",
                ),
                &GetOptions::default(),
            )
            .await;
        assert!(
            rk_nc.is_ok(),
            "rustkube-node-config must exist while running on RustKube"
        );

        // (a) Legitimate post-import user ConfigMap write.
        let post_cm = serde_json::json!({
            "apiVersion": "v1",
            "kind": "ConfigMap",
            "metadata": {"name": "post-import-write", "namespace": "default"},
            "data": {"k": "survived"}
        });
        create_json(
            &admin,
            GroupVersionResource::new("", "v1", "configmaps"),
            &post_cm,
        )
        .await;

        // (b) Operator-created ClusterRole carrying the `system:rk-*` prefix
        //     (proves rollback does NOT filter indiscriminately by name).
        let custom_rk_role = serde_json::json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "ClusterRole",
            "metadata": {"name": "system:rk-custom-operator-role"},
            "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"]}]
        });
        create_json(
            &admin,
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            &custom_rk_role,
        )
        .await;

        // (c) Legitimate post-import operator edit to a RustKube-modified
        //     ClusterRole (`system:controller:node-controller`).
        let cr_ref = ObjectRef::new(
            GroupVersionResource::new("rbac.authorization.k8s.io", "v1", "clusterroles"),
            NamespaceScope::Cluster,
            "system:controller:node-controller",
        );
        let raw_nc_role = admin
            .get(&req_ctx, &cr_ref, &GetOptions::default())
            .await
            .unwrap();
        let mut nc_val: Value = if raw_nc_role.body.bytes.starts_with(b"k8s\0") {
            let role: ClusterRole =
                rk_wire::decode_protobuf(&raw_nc_role.body.bytes, &storage_opts()).unwrap();
            let mut j = Vec::new();
            rk_wire::encode_json(&role, &mut j).unwrap();
            serde_json::from_slice(&j).unwrap()
        } else {
            serde_json::from_slice(&raw_nc_role.body.bytes).unwrap()
        };
        nc_val["rules"]
            .as_array_mut()
            .unwrap()
            .push(serde_json::json!({
                "apiGroups": ["custom.example.com"],
                "resources": ["widgets"],
                "verbs": ["get"]
            }));
        let updated_bytes = serde_json::to_vec(&nc_val).unwrap();
        admin
            .update(
                &req_ctx,
                &cr_ref,
                EncodedBody::new(ContentFormat::Json, updated_bytes),
                &UpdateOptions::default(),
            )
            .await
            .unwrap();

        drop(admin);
        Box::pin(server.shutdown()).await.unwrap();
    });
    drop(rt);

    // 3. Save snapshot, export back to K3s with `--k3s-bootstrap-from`, verify.
    let rksnap = save(&root, &data_dir);
    let out = root.join("k3s-rollback.db");
    let exp = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out),
        "--k3s-bootstrap-from",
        s(&k3s_snap),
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
    let ej: Value = serde_json::from_str(&exp.stdout).unwrap();
    assert!(
        ej["provenance_skipped"].as_u64().unwrap() >= 10,
        "expected RustKube-created roles/bindings/sc/cm skipped via provenance: {ej}"
    );
    assert!(
        ej["provenance_reverted"].as_u64().unwrap() >= 5,
        "expected untouched RustKube-modified roles + ext-auth reverted via provenance: {ej}"
    );

    let ver = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);

    // 4. Inspect exported K3s snapshot and verify faithful rollback.
    let back = bolt::read_etcd(&std::fs::read(&out).unwrap()).unwrap();
    let by_key: BTreeMap<String, Vec<u8>> = back
        .kvs
        .into_iter()
        .map(|kv| (String::from_utf8(kv.key).unwrap(), kv.value))
        .collect();

    // ClusterRoles: ONLY the original 6 K3s roles + the operator-created
    // `system:rk-custom-operator-role`! ZERO untouched RustKube bootstrap roles.
    let exported_roles: Vec<String> = by_key
        .keys()
        .filter(|k| k.starts_with("/registry/clusterroles/"))
        .cloned()
        .collect();
    assert_eq!(
        exported_roles,
        vec![
            "/registry/clusterroles/admin",
            "/registry/clusterroles/edit",
            "/registry/clusterroles/k3s-user-role",
            "/registry/clusterroles/system:controller:node-controller",
            "/registry/clusterroles/system:controller:resource-claim-controller",
            "/registry/clusterroles/system:controller:service-account-controller",
            "/registry/clusterroles/system:controller:storage-version-migrator-controller",
            "/registry/clusterroles/system:node",
            "/registry/clusterroles/system:rk-custom-operator-role",
            "/registry/clusterroles/view",
        ],
        "unexpected ClusterRoles leaked into K3s rollback: {exported_roles:?}"
    );

    // ClusterRoleBindings: ONLY the original K3s binding! ZERO RustKube bindings.
    let exported_bindings: Vec<String> = by_key
        .keys()
        .filter(|k| k.starts_with("/registry/clusterrolebindings/"))
        .cloned()
        .collect();
    assert_eq!(
        exported_bindings,
        vec!["/registry/clusterrolebindings/k3s-user-binding"],
        "unexpected ClusterRoleBindings leaked into K3s rollback: {exported_bindings:?}"
    );

    // StorageClasses: ONLY K3s `local-path`! Untouched `local-csi` omitted.
    let exported_scs: Vec<String> = by_key
        .keys()
        .filter(|k| k.starts_with("/registry/storageclasses/"))
        .cloned()
        .collect();
    assert_eq!(
        exported_scs,
        vec!["/registry/storageclasses/local-path"],
        "unexpected StorageClasses leaked into K3s rollback: {exported_scs:?}"
    );

    // `kube-system/rustkube-node-config` omitted.
    assert!(
        !by_key.contains_key("/registry/configmaps/kube-system/rustkube-node-config"),
        "untouched rustkube-node-config must not leak into K3s rollback"
    );

    // Untouched RustKube-modified ClusterRoles match original K3s rules exactly.
    let decode_role = |k: &str| {
        ClusterRole::decode_from_storage(by_key.get(k).unwrap(), &storage_opts()).unwrap()
    };
    assert_eq!(
        decode_role("/registry/clusterroles/system:node").rules,
        k3s_system_node.rules
    );
    assert_eq!(
        decode_role("/registry/clusterroles/system:controller:resource-claim-controller").rules,
        k3s_rc_ctrl.rules
    );
    assert_eq!(
        decode_role("/registry/clusterroles/system:controller:service-account-controller").rules,
        k3s_sa_ctrl.rules
    );
    assert_eq!(
        decode_role("/registry/clusterroles/system:controller:storage-version-migrator-controller")
            .rules,
        k3s_svm_ctrl.rules
    );

    // Operator-edited `system:controller:node-controller` preserves the post-import rule!
    let edited_nc = decode_role("/registry/clusterroles/system:controller:node-controller");
    assert!(
        edited_nc
            .rules
            .unwrap_or_default()
            .iter()
            .any(|r| r.api_groups == vec!["custom.example.com"] && r.resources == vec!["widgets"]),
        "operator post-import edit to system:controller:node-controller was lost"
    );

    // `kube-system/extension-apiserver-authentication` restored to original K3s CAs.
    let ext_cm = ConfigMap::decode_from_storage(
        by_key
            .get("/registry/configmaps/kube-system/extension-apiserver-authentication")
            .unwrap(),
        &storage_opts(),
    )
    .unwrap();
    assert_eq!(ext_cm.data, k3s_ext_auth.data);

    // Post-import write, pre-existing CM, Retain PV, and K3s bootstrap key all survived.
    assert!(by_key.contains_key("/registry/configmaps/default/post-import-write"));
    assert!(by_key.contains_key("/registry/configmaps/default/k3s-preexisting"));
    assert!(by_key.contains_key("/registry/persistentvolumes/pv-retain-1"));
    assert_eq!(
        by_key.get("/bootstrap/abcdef0123456789").map(Vec::as_slice),
        Some(b"k3s-bootstrap-blob".as_slice())
    );
}
