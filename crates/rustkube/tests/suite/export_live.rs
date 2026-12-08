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
        // The server's own Events carry a TTL lease, and exporting those is
        // F-047 (a separate slice): a zero TTL stores them lease-free so this
        // suite isolates the APIService path.
        config.event_ttl = std::time::Duration::ZERO;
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
