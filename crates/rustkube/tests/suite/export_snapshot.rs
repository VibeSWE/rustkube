//! End-to-end CLI integration tests for `rustkube migrate export-snapshot` and
//! `rustkube migrate verify-export` (F-023):
//!
//! 1. Full round trip from a real `RaftStore` (`ctl snapshot save` -> `migrate
//!    export-snapshot` with RustKube KMS decryption, K3s `identity` and `aescbc`
//!    targets, CRD/CR remapping, CTB `v1->v1beta1`, `local.csi.rustkube.io` PV
//!    conversion, ownerRefs, PV `claimRef`, ServiceAccount -> `migrate
//!    verify-export` -> `migrate import-snapshot`).
//! 2. Negative CLI refusal of tampered / partial / undecrypted exports at both
//!    export time (`export-snapshot`) and restore-prep time (`verify-export`).

// BCE: integration test module only; never compiled into shipped binaries.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;

use bytes::Bytes;
use rk_api_certificates::{ClusterTrustBundle, ClusterTrustBundleSpec};
use rk_api_core::{
    CSIPersistentVolumeSource, ConfigMap, LocalVolumeSource, NodeSelector, NodeSelectorRequirement,
    NodeSelectorTerm, ObjectReference, PersistentVolume, PersistentVolumeClaim,
    PersistentVolumeClaimSpec, PersistentVolumeSource, PersistentVolumeSpec, Secret,
    ServiceAccount, VolumeNodeAffinity,
};
use rk_api_meta::{ObjectMeta, OwnerReference, TypeMeta};
use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{CustomResourceDefinition, StorageClass};
use rk_raft_store::{RaftConfig, RaftStore};
use rk_store_api::{TxnOutcome, TxnRequest};
use rk_wal::LinuxStoreConfig;
use rk_wire::{DecodeOptions, FieldValidation};
use rustkube::migrate::bolt;
use rustkube_server_single::store::{KmsConfig, build_encryption_config};
use serde_json::Value;

use super::{Gated, SAVE_FLAGS, cli, open, s, test_dir, wal};

fn pb<K: ApiKind>(mut obj: K) -> Vec<u8> {
    obj.stamp_type_meta();
    let mut out = Vec::new();
    obj.encode_for_storage(&mut out).unwrap();
    out
}

fn storage_opts() -> DecodeOptions {
    DecodeOptions {
        validation: FieldValidation::Ignore,
        max_len: usize::MAX,
        ..DecodeOptions::default()
    }
}

pub(super) fn put(store: &rk_raft_store::RaftStore, key: &str, val: Vec<u8>) {
    let o = store
        .txn_blocking(TxnRequest::put(key.to_owned(), val))
        .unwrap();
    assert!(matches!(o, TxnOutcome::Committed { .. }));
}

fn seed_store_with_kms(root: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    let kek = root.join("kms.key");
    fs::write(
        &kek,
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff\n",
    )
    .unwrap();
    fs::set_permissions(&kek, fs::Permissions::from_mode(0o600)).unwrap();
    let kms_cfg = KmsConfig::key_file(&kek);
    let enc_cfg = build_encryption_config(&kms_cfg).unwrap();

    let dir = root.join("src-store");
    let store = open(&dir);

    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "app-cfg".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-cm-rt".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("env".to_owned(), "prod".to_owned())])),
        ..ConfigMap::default()
    };
    put(&store, "/registry/configmaps/default/app-cfg", pb(cm));

    let sec = Secret {
        metadata: ObjectMeta {
            name: "app-secret".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-sec-rt".to_owned(),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "app-cfg".to_owned(),
                uid: "uid-cm-rt".to_owned(),
                ..OwnerReference::default()
            }],
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "token".to_owned(),
            Some(b"secret-payload-v1".to_vec()),
        )])),
        type_: "Opaque".to_owned(),
        ..Secret::default()
    };
    let sec_key = "/registry/secrets/default/app-secret";
    let sec_ct = enc_cfg
        .encrypt_value(sec_key.as_bytes(), &Bytes::from(pb(sec)))
        .unwrap();
    assert!(sec_ct.starts_with(b"k8s:enc:kms:v2:local-kms:"));
    put(&store, sec_key, sec_ct.to_vec());

    let sa = ServiceAccount {
        metadata: ObjectMeta {
            name: "runner".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-sa-rt".to_owned(),
            ..ObjectMeta::default()
        },
        ..ServiceAccount::default()
    };
    put(&store, "/registry/serviceaccounts/default/runner", pb(sa));

    let pvc = PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: "data-0".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-pvc-rt".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            volume_name: "pvc-rk-0".to_owned(),
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    };
    put(
        &store,
        "/registry/persistentvolumeclaims/default/data-0",
        pb(pvc),
    );

    // The RustKube-provisioned volume directory, with data in it, where the
    // provisioner's layout puts it (`<data-dir>/csi-local/volumes/<handle>`):
    // F-036 re-cutover adopts it in place only when it exists on the
    // importing host.
    let vol = root.join("csi-local").join("volumes").join("pvc-rk-0");
    fs::create_dir_all(&vol).unwrap();
    fs::write(vol.join("payload"), b"f036-data").unwrap();
    let pv = PersistentVolume {
        metadata: ObjectMeta {
            name: "pvc-rk-0".to_owned(),
            uid: "uid-pv-rt".to_owned(),
            finalizers: vec!["local.csi.rustkube.io/pv-deletion".to_owned()],
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: "local.csi.rustkube.io".to_owned(),
                    volume_handle: "pvc-rk-0".to_owned(),
                    volume_attributes: Some(BTreeMap::from([
                        ("local.csi.rustkube.io/path".to_owned(), s(&vol).to_owned()),
                        (
                            "local.csi.rustkube.io/origin".to_owned(),
                            "provisioned".to_owned(),
                        ),
                    ])),
                    ..CSIPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            claim_ref: Some(Box::new(ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                namespace: "default".to_owned(),
                name: "data-0".to_owned(),
                uid: "uid-pvc-rt".to_owned(),
                ..ObjectReference::default()
            })),
            node_affinity: Some(Box::new(VolumeNodeAffinity {
                required: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(vec![NodeSelectorTerm {
                        match_expressions: vec![NodeSelectorRequirement {
                            key: "kubernetes.io/hostname".to_owned(),
                            operator: "In".to_owned(),
                            values: vec!["node-1".to_owned()],
                        }],
                        match_fields: Vec::new(),
                    }]),
                })),
            })),
            persistent_volume_reclaim_policy: "Delete".to_owned(),
            // RustKube's built-in default class shares K3s's `local-path` name.
            storage_class_name: "local-path".to_owned(),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };
    put(&store, "/registry/persistentvolumes/pvc-rk-0", pb(pv));

    let crd_json = serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.example.com", "uid": "uid-crd-rt" },
        "spec": {
            "group": "example.com",
            "names": { "plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList" },
            "scope": "Namespaced",
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": { "openAPIV3Schema": { "type": "object", "properties": {
                    "spec": { "type": "object", "properties": { "color": { "type": "string" } } }
                }}}
            }]
        },
        "status": { "storedVersions": ["v1"] }
    });
    let mut warnings = Vec::new();
    let crd: CustomResourceDefinition = rk_wire::decode_json(
        &serde_json::to_vec(&crd_json).unwrap(),
        &storage_opts(),
        &mut warnings,
    )
    .unwrap();
    put(
        &store,
        "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
        pb(crd),
    );
    let cr_json = serde_json::json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {
            "name": "w1", "namespace": "default", "uid": "uid-cr-rt",
            "ownerReferences": [{ "apiVersion": "v1", "kind": "ConfigMap", "name": "app-cfg", "uid": "uid-cm-rt" }]
        },
        "spec": { "color": "blue" }
    });
    put(
        &store,
        "/registry/crds/example.com/widgets/default/w1",
        serde_json::to_vec(&cr_json).unwrap(),
    );

    let ctb = ClusterTrustBundle {
        type_meta: TypeMeta::new("certificates.k8s.io/v1", "ClusterTrustBundle"),
        metadata: ObjectMeta {
            name: "example.com:ca".to_owned(),
            uid: "uid-ctb-rt".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ClusterTrustBundleSpec {
            signer_name: "example.com/ca".to_owned(),
            trust_bundle: "-----BEGIN CERTIFICATE-----\nBBBB\n-----END CERTIFICATE-----\n"
                .to_owned(),
        },
    };
    put(
        &store,
        "/registry/clustertrustbundles/example.com:ca",
        pb(ctb),
    );

    // RustKube-internal keys that MUST be omitted on export.
    put(
        &store,
        "/registry/rustkube.internal/single-node-bootstrap",
        b"v3-complete".to_vec(),
    );
    put(
        &store,
        "/registry/ranges/serviceips/10.96.0.99",
        b"default/uid-svc".to_vec(),
    );
    put(
        &store,
        "/registry/leases/kube-system/kube-controller-manager",
        b"leader".to_vec(),
    );

    store.shutdown();
    (dir, kek)
}

#[test]
fn cli_roundtrip_save_export_verify_reimport_with_kms_and_conversions() {
    let root = test_dir("export-roundtrip");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let rksnap = root.join("fence.rksnap");

    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);

    // 1. Export with KMS decrypt -> explicit K3s identity (plaintext) target.
    let etcd_id = root.join("k3s-id.db");
    let exp = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&etcd_id),
        "--kms-key-file",
        s(&kek),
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
    assert_eq!(j["ok"], true);
    assert_eq!(j["exported_keys"], 8);
    assert_eq!(j["secrets_decrypted"], 1);
    assert_eq!(j["secrets_encryption_mode"], "identity");
    assert_eq!(j["converted_ctbs"], 1);
    assert_eq!(j["converted_local_pvs"], 1);
    assert_eq!(j["custom_resources"], 1);
    assert_eq!(j["skipped"], 3);

    // 2. Restore-prep CLI verification passes.
    let ver = cli(&["migrate", "verify-export", s(&etcd_id), "-o", "json"]);
    assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);
    let vj: Value = serde_json::from_str(&ver.stdout).unwrap();
    assert_eq!(vj["ok"], true);
    assert_eq!(vj["exported_keys"], 8);
    assert_eq!(vj["secret_count"], 1);

    // 3. Export with KMS decrypt -> K3s aescbc EncryptionConfiguration target.
    let k3s_enc = root.join("encryption-config.json");
    let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    fs::write(
        &k3s_enc,
        serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "aescbc": { "keys": [{ "name": "aescbckey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    // Inline keys: private like K3s's own encryption-config.json (F-052).
    fs::set_permissions(&k3s_enc, fs::Permissions::from_mode(0o600)).unwrap();
    let etcd_cbc = root.join("k3s-cbc.db");
    let exp_cbc = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&etcd_cbc),
        "--kms-key-file",
        s(&kek),
        "--k3s-encryption-config",
        s(&k3s_enc),
        "-o",
        "json",
    ]);
    assert_eq!(exp_cbc.code, 0, "cbc stdout={}", exp_cbc.stdout);
    let cj: Value = serde_json::from_str(&exp_cbc.stdout).unwrap();
    assert_eq!(cj["secrets_encryption_mode"], "aescbc:v1:aescbckey");
    let ver_cbc = cli(&["migrate", "verify-export", s(&etcd_cbc), "-o", "json"]);
    assert_eq!(ver_cbc.code, 0, "verify cbc stdout={}", ver_cbc.stdout);
    let cbc_src = bolt::read_etcd(&fs::read(&etcd_cbc).unwrap()).unwrap();
    let cbc_sec = cbc_src
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/secrets/default/app-secret")
        .unwrap();
    assert!(cbc_sec.value.starts_with(b"k8s:enc:aescbc:v1:aescbckey:"));

    // 3b. Export with KMS decrypt -> K3s secretbox target (both config JSON and --target-provider + key file).
    let k3s_sb = root.join("encryption-secretbox.json");
    fs::write(
        &k3s_sb,
        serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "secretbox": { "keys": [{ "name": "secretboxkey", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    // Inline keys: private like K3s's own encryption-config.json (F-052).
    fs::set_permissions(&k3s_sb, fs::Permissions::from_mode(0o600)).unwrap();
    let etcd_sb = root.join("k3s-sb.db");
    let exp_sb = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&etcd_sb),
        "--kms-key-file",
        s(&kek),
        "--k3s-encryption-config",
        s(&k3s_sb),
        "-o",
        "json",
    ]);
    assert_eq!(exp_sb.code, 0, "secretbox stdout={}", exp_sb.stdout);
    let sbj: Value = serde_json::from_str(&exp_sb.stdout).unwrap();
    assert_eq!(sbj["secrets_encryption_mode"], "secretbox:v1:secretboxkey");
    let ver_sb = cli(&["migrate", "verify-export", s(&etcd_sb), "-o", "json"]);
    assert_eq!(ver_sb.code, 0, "verify sb stdout={}", ver_sb.stdout);
    let sb_src = bolt::read_etcd(&fs::read(&etcd_sb).unwrap()).unwrap();
    let sb_sec = sb_src
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/secrets/default/app-secret")
        .unwrap();
    assert!(
        sb_sec
            .value
            .starts_with(b"k8s:enc:secretbox:v1:secretboxkey:")
    );

    // Explicit --target-provider secretbox --target-key-file PATH --target-key-name NAME.
    let sb_key = root.join("sb.key");
    fs::write(&sb_key, format!("{b64_32}\n")).unwrap();
    fs::set_permissions(&sb_key, fs::Permissions::from_mode(0o600)).unwrap();
    let etcd_sb2 = root.join("k3s-sb2.db");
    let exp_sb2 = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&etcd_sb2),
        "--kms-key-file",
        s(&kek),
        "--target-provider",
        "secretbox",
        "--target-key-file",
        s(&sb_key),
        "--target-key-name",
        "sbcli",
        "-o",
        "json",
    ]);
    assert_eq!(exp_sb2.code, 0, "secretbox cli stdout={}", exp_sb2.stdout);
    let sbj2: Value = serde_json::from_str(&exp_sb2.stdout).unwrap();
    assert_eq!(sbj2["secrets_encryption_mode"], "secretbox:v1:sbcli");

    // 4. Re-import the identity etcd snapshot back through `migrate import-snapshot`
    //    to confirm complete structural/codec compatibility in both directions.
    //    F-036: the RustKube-provisioned volume was exported as a `Retain`
    //    `hostPath` PV of type `Directory` carrying a truthful `rustkube.io/exported-local-pv` marker;
    //    its directory exists here, so the plain re-import passes the D-7b
    //    precheck and restores the `local.csi.rustkube.io` PV, data in place.
    let reimport_dir = root.join("reimport");
    let imp = cli(&[
        "migrate",
        "import-snapshot",
        s(&etcd_id),
        "--data-dir",
        s(&reimport_dir),
        "--unsafe-allow-volatile",
        "-o",
        "json",
    ]);
    assert_eq!(imp.code, 0, "reimport stdout={}", imp.stdout);
    let ij: Value = serde_json::from_str(&imp.stdout).unwrap();
    assert_eq!(ij["ok"], true);
    assert_eq!(ij["builtin_objects"], 7);
    assert_eq!(ij["custom_resources"], 1);
    assert_eq!(ij["rejected"], 0);
    assert_eq!(ij["pv_adoption_issues"], serde_json::json!([]), "{ij}");
    assert_eq!(
        ij["restored_exported_pvs"],
        serde_json::json!(["pvc-rk-0"]),
        "{ij}"
    );
    let pv = imported_pv(&reimport_dir, "pvc-rk-0");
    let csi = pv.spec.persistent_volume_source.csi.as_ref().unwrap();
    assert_eq!(csi.driver, "local.csi.rustkube.io");
    assert_eq!(csi.volume_handle, "pvc-rk-0");
    let attrs = csi.volume_attributes.as_ref().unwrap();
    let vol = root.join("csi-local").join("volumes").join("pvc-rk-0");
    assert_eq!(
        attrs.get("local.csi.rustkube.io/path").map(String::as_str),
        Some(s(&vol))
    );
    assert_eq!(
        attrs
            .get("local.csi.rustkube.io/origin")
            .map(String::as_str),
        Some("provisioned")
    );
    assert!(pv.spec.persistent_volume_source.local.is_none());
    assert!(
        pv.metadata.annotations.as_ref().is_none_or(|a| !a
            .keys()
            .any(|k| k.starts_with("rustkube.io/exported-local-pv"))),
        "the marker is dropped on restore: {:?}",
        pv.metadata.annotations
    );
    assert_eq!(pv.metadata.uid, "uid-pv-rt");
    assert_eq!(pv.spec.claim_ref.as_ref().unwrap().uid, "uid-pvc-rt");
    assert_eq!(pv.spec.persistent_volume_reclaim_policy, "Retain");
    assert_eq!(fs::read(vol.join("payload")).unwrap(), b"f036-data");
}

/// The PV `name` as stored in an imported `<data_dir>/store`.
fn imported_pv(data_dir: &std::path::Path, name: &str) -> PersistentVolume {
    let store = data_dir.join("store");
    let cfg = LinuxStoreConfig {
        dir: store.join("wal"),
        ..wal()
    };
    let st = RaftStore::open_linux(cfg, store.join("checkpoints"), RaftConfig::default())
        .unwrap()
        .0;
    let key = format!("/registry/persistentvolumes/{name}");
    let snap = st.mvcc().snapshot();
    let e = snap
        .iter_prefix(key.as_bytes())
        .find(|e| e.key[..] == *key.as_bytes())
        .unwrap_or_else(|| panic!("{key} missing"));
    let pv = PersistentVolume::decode_from_storage(&e.value, &storage_opts()).unwrap();
    drop(snap);
    st.shutdown();
    pv
}

/// F-036 (policy 21): an export marker that no longer matches its PV, and an
/// unmarked classless `local` PV, are refused by the real binary's re-import
/// (exit 6, nothing written), with or without `--skip-rejects` (RC16FA-10).
/// RC16FA-11 (r11): a marked PV that is not a `local.csi.rustkube.io` one
/// never leaves RustKube either: the export refuses it (exit 6, nothing
/// written, `--skip-rejects` or not), so the re-import fixture adds the
/// tampered PV to the exported K3s keys directly.
/// It reopens a WAL right after closing it, so it runs in its own process.
#[test]
fn cli_reimport_refuses_tampered_export_marker_and_unmarked_local_pv() {
    super::in_own_process(
        "export_snapshot::cli_reimport_refuses_tampered_export_marker_and_unmarked_local_pv_alone",
    );
}

#[test]
#[ignore = "run in its own process by cli_reimport_refuses_tampered_export_marker_and_unmarked_local_pv"]
fn cli_reimport_refuses_tampered_export_marker_and_unmarked_local_pv_alone() {
    use super::import_snapshot::{etcd_snapshot, put as ev_put};

    let root = test_dir("export-f036-neg");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let vol = root.join("csi-local").join("volumes").join("pvc-rk-0");
    let local_pv = |name: &str, marker: Option<String>| {
        let mut pv = PersistentVolume {
            metadata: ObjectMeta {
                name: name.to_owned(),
                uid: format!("uid-{name}"),
                ..ObjectMeta::default()
            },
            ..PersistentVolume::default()
        };
        pv.metadata.annotations = marker.map(|m| {
            BTreeMap::from([
                ("rustkube.io/exported-local-pv".to_owned(), m),
                (
                    "rustkube.io/exported-local-pv-uid".to_owned(),
                    format!("uid-{name}"),
                ),
            ])
        });
        pv.spec.persistent_volume_source.local = Some(Box::new(LocalVolumeSource {
            path: s(&vol).to_owned(),
            ..LocalVolumeSource::default()
        }));
        pv.spec.node_affinity = Some(Box::new(VolumeNodeAffinity {
            required: Some(Box::new(NodeSelector {
                node_selector_terms: Some(vec![NodeSelectorTerm {
                    match_expressions: vec![NodeSelectorRequirement {
                        key: "kubernetes.io/hostname".to_owned(),
                        operator: "In".to_owned(),
                        values: vec!["node-1".to_owned()],
                    }],
                    match_fields: Vec::new(),
                }]),
            })),
        }));
        pv.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
        pb(pv)
    };
    // Marker names another node than the PV's node affinity.
    let tampered = local_pv("pv-tampered", Some(format!("node-2:{}", s(&vol))));
    let store = open(&src_dir);
    put(
        &store,
        "/registry/persistentvolumes/pv-unmarked",
        local_pv("pv-unmarked", None),
    );
    store.shutdown();
    let save = |tag: &str| {
        let rksnap = root.join(format!("{tag}.rksnap"));
        let save = cli(&[
            "ctl",
            "snapshot",
            "save",
            s(&rksnap),
            "--data-dir",
            s(&src_dir),
            SAVE_FLAGS[0],
            SAVE_FLAGS[1],
            SAVE_FLAGS[2],
        ]);
        assert_eq!(save.code, 0, "save stderr={}", save.stderr);
        rksnap
    };
    let export = |rksnap: &std::path::Path, out: &std::path::Path, extra: &[&str]| {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(rksnap),
            "--out",
            s(out),
            "--kms-key-file",
            s(&kek),
            "--target-provider",
            "identity",
            "-o",
            "json",
        ];
        args.extend_from_slice(extra);
        cli(&args)
    };
    let clean = save("clean");
    let store = open(&src_dir);
    put(
        &store,
        "/registry/persistentvolumes/pv-tampered",
        tampered.clone(),
    );
    store.shutdown();
    let with_tampered = save("tampered");
    for extra in [&[][..], &["--skip-rejects"][..]] {
        let out = root.join(format!("refused-{}.db", extra.len()));
        let refused = export(&with_tampered, &out, extra);
        assert_eq!(refused.code, 6, "{extra:?}: stdout={}", refused.stdout);
        assert!(
            refused.stdout.contains("pv-tampered")
                && refused.stdout.contains("carries a RustKube export marker"),
            "{extra:?}: stdout={}",
            refused.stdout
        );
        assert!(!out.exists(), "{extra:?}: a refused export writes nothing");
    }

    let exported = root.join("k3s-clean.db");
    let exp = export(&clean, &exported, &[]);
    assert_eq!(
        exp.code, 0,
        "export stdout={} stderr={}",
        exp.stdout, exp.stderr
    );
    // The exported keys plus the tampered PV, as a K3s snapshot.
    let k3s = bolt::read_etcd(&fs::read(&exported).unwrap()).unwrap();
    let mut events: Vec<_> = k3s
        .kvs
        .iter()
        .enumerate()
        .map(|(i, kv)| {
            ev_put(
                10 + i as u64,
                core::str::from_utf8(&kv.key).unwrap(),
                kv.value.clone(),
            )
        })
        .collect();
    events.push(ev_put(
        10 + events.len() as u64,
        "/registry/persistentvolumes/pv-tampered",
        tampered,
    ));
    let etcd_id = root.join("k3s-id.db");
    fs::write(&etcd_id, etcd_snapshot(&events)).unwrap();

    let reimport_dir = root.join("reimport");
    let reimport = |extra: &[&str]| {
        let mut args = vec![
            "migrate",
            "import-snapshot",
            s(&etcd_id),
            "--data-dir",
            s(&reimport_dir),
            "--unsafe-allow-volatile",
            "-o",
            "json",
        ];
        args.extend_from_slice(extra);
        cli(&args)
    };
    let refused = reimport(&[]);
    assert_eq!(refused.code, 6, "reimport stdout={}", refused.stdout);
    assert!(
        refused.stdout.contains("pv-tampered")
            && refused.stdout.contains("marker refused")
            && refused.stdout.contains("pv-unmarked"),
        "the refusal names both PVs: {}",
        refused.stdout
    );
    assert!(
        !reimport_dir.join("store").exists(),
        "a refused re-import writes nothing"
    );

    // RC16FA-10: --skip-rejects does NOT override a PV adoption failure: a
    // PV that failed the guard is never served as stored (exit 6, nothing
    // written), and the report still names both.
    let imp = reimport(&["--skip-rejects"]);
    assert_eq!(imp.code, 6, "reimport stdout={}", imp.stdout);
    let ij: Value = serde_json::from_str(&imp.stdout).unwrap();
    assert_eq!(ij["ok"], false, "{ij}");
    let issues: Vec<&str> = ij["pv_adoption_issues"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["name"].as_str().unwrap())
        .collect();
    assert_eq!(issues, ["pv-tampered", "pv-unmarked"], "{ij}");
    assert!(
        ij["error"]["message"]
            .as_str()
            .unwrap()
            .contains("--skip-rejects cannot override"),
        "{ij}"
    );
    assert!(
        !reimport_dir.join("store").exists(),
        "a refused --skip-rejects re-import writes nothing"
    );
    assert_eq!(fs::read(vol.join("payload")).unwrap(), b"f036-data");

    // F-077: the directory is checked only on the marker's node (node-1).
    // Without --node-name, or on another node, pvc-rk-0 is restored but
    // reported pending that node's own check (never "verified" here).
    // (Refused overall because of pv-tampered / pv-unmarked: the report is
    // still complete.)
    let pending_of = |extra: &[&str]| {
        let mut args = vec!["--dry-run"];
        args.extend_from_slice(extra);
        let out = reimport(&args);
        assert_eq!(out.code, 6, "{extra:?} stdout={}", out.stdout);
        let j: Value = serde_json::from_str(&out.stdout).unwrap();
        assert_eq!(
            j["restored_exported_pvs"],
            serde_json::json!(["pvc-rk-0"]),
            "{extra:?} {j}"
        );
        j["exported_pvs_pending_node_verification"].clone()
    };
    let pending = serde_json::json!([{"name": "pvc-rk-0", "node": "node-1", "path": s(&vol)}]);
    assert_eq!(pending_of(&[]), pending);
    assert_eq!(pending_of(&["--node-name", "node-2"]), pending);
    assert_eq!(
        pending_of(&["--node-name", "node-1"]),
        serde_json::json!([]),
        "verified on its own node"
    );
    // Data gone from node-1: refused on node-1 itself, but NOT on another
    // node, whose disk says nothing about node-1's (the pre-F-077 import
    // checked whatever host it ran on).
    let moved = root.join("csi-local").join("moved-away");
    fs::rename(&vol, &moved).unwrap();
    let on_node_1 = reimport(&["--node-name", "node-1", "--dry-run"]);
    assert_eq!(on_node_1.code, 6, "{}", on_node_1.stdout);
    let j: Value = serde_json::from_str(&on_node_1.stdout).unwrap();
    let missing: Vec<&Value> = j["pv_adoption_issues"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|i| i["name"] == "pvc-rk-0")
        .collect();
    assert!(
        missing.len() == 1
            && missing[0]["reason"]
                .as_str()
                .unwrap()
                .contains("does not exist"),
        "{j}"
    );
    assert_eq!(j["restored_exported_pvs"], serde_json::json!([]), "{j}");
    assert_eq!(pending_of(&["--node-name", "node-2"]), pending);
    fs::rename(&moved, &vol).unwrap();
    // The flag must name a node.
    assert_eq!(reimport(&["--node-name", ""]).code, 2);
}

#[test]
fn cli_negative_tampered_and_partial_exports_refused() {
    let root = test_dir("export-negative");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let rksnap = root.join("fence.rksnap");

    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0);

    // 1. Export without KMS key refuses undecrypted Secret even with --skip-rejects.
    let out_blocked = root.join("blocked.db");
    let no_kms = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out_blocked),
        "--target-provider",
        "identity",
        "--skip-rejects",
        "-o",
        "json",
    ]);
    assert_eq!(no_kms.code, 6, "stdout={}", no_kms.stdout);
    assert!(!out_blocked.exists());

    // 1b. Export with KMS key but NO target (--k3s-encryption-config or --target-provider)
    //     refuses fail-closed (exit 6) and writes nothing.
    let no_target = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out_blocked),
        "--kms-key-file",
        s(&kek),
        "--skip-rejects",
        "-o",
        "json",
    ]);
    assert_eq!(no_target.code, 6, "no_target stdout={}", no_target.stdout);
    assert!(!out_blocked.exists());

    // 1c. Export with unknown first (write) provider in K3s config refuses (exit 5), writes nothing.
    let bad_prov_cfg = root.join("unknown-provider.json");
    fs::write(
        &bad_prov_cfg,
        serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["secrets"],
                "providers": [
                    { "kms": { "apiVersion": "v2", "name": "ext", "endpoint": "unix:///tmp/k.sock" } },
                    { "identity": {} }
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let bad_prov = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out_blocked),
        "--kms-key-file",
        s(&kek),
        "--k3s-encryption-config",
        s(&bad_prov_cfg),
        "-o",
        "json",
    ]);
    assert_eq!(bad_prov.code, 5, "bad_prov stdout={}", bad_prov.stdout);
    assert!(!out_blocked.exists());

    // 1d. Export with wrong target key length refuses (exit 3), writes nothing.
    let short_key = root.join("short.key");
    fs::write(&short_key, b"0123456789abcdef").unwrap();
    fs::set_permissions(&short_key, fs::Permissions::from_mode(0o600)).unwrap();
    let bad_keylen = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out_blocked),
        "--kms-key-file",
        s(&kek),
        "--target-provider",
        "secretbox",
        "--target-key-file",
        s(&short_key),
        "-o",
        "json",
    ]);
    assert_eq!(
        bad_keylen.code, 3,
        "bad_keylen stdout={}",
        bad_keylen.stdout
    );
    assert!(!out_blocked.exists());

    // 2. Export on tampered RKSNAP refuses with exit 3 (corrupt).
    let mut bad_rksnap = fs::read(&rksnap).unwrap();
    let mid = bad_rksnap.len() / 2;
    bad_rksnap[mid] ^= 0x55;
    let bad_rksnap_path = root.join("tampered.rksnap");
    fs::write(&bad_rksnap_path, &bad_rksnap).unwrap();
    let bad_exp = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&bad_rksnap_path),
        "--out",
        s(&out_blocked),
        "--kms-key-file",
        s(&kek),
        "--target-provider",
        "identity",
        "-o",
        "json",
    ]);
    assert_eq!(bad_exp.code, 3, "stdout={}", bad_exp.stdout);
    assert!(!out_blocked.exists());

    // 3. Create one valid export, then tamper/truncate it and verify CLI refuses each case.
    let good = root.join("good.db");
    let good_manifest = root.join("good.db.manifest.json");
    let ok = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&good),
        "--kms-key-file",
        s(&kek),
        "--target-provider",
        "identity",
    ]);
    assert_eq!(ok.code, 0, "stderr={}", ok.stderr);
    let good_bytes = fs::read(&good).unwrap();
    let good_mbytes = fs::read(&good_manifest).unwrap();

    // 3a. Flipped byte in bbolt DB body.
    let bad_body = root.join("bad-body.db");
    let mut b = good_bytes.clone();
    b[4096 * 3 + 24] ^= 0x01;
    fs::write(&bad_body, &b).unwrap();
    let r = cli(&[
        "migrate",
        "verify-export",
        s(&bad_body),
        "--manifest",
        s(&good_manifest),
        "-o",
        "json",
    ]);
    assert_eq!(r.code, 3, "bad body stdout={}", r.stdout);

    // 3b. Flipped byte in 32-byte SHA-256 trailer.
    let bad_trailer = root.join("bad-trailer.db");
    let mut t = good_bytes.clone();
    let last = t.len() - 1;
    t[last] ^= 0x01;
    fs::write(&bad_trailer, &t).unwrap();
    let r = cli(&[
        "migrate",
        "verify-export",
        s(&bad_trailer),
        "--manifest",
        s(&good_manifest),
        "-o",
        "json",
    ]);
    assert_eq!(r.code, 3, "bad trailer stdout={}", r.stdout);

    // 3c. Truncated export (partial file).
    let trunc = root.join("trunc.db");
    fs::write(&trunc, &good_bytes[..good_bytes.len() - 5]).unwrap();
    let r = cli(&[
        "migrate",
        "verify-export",
        s(&trunc),
        "--manifest",
        s(&good_manifest),
        "-o",
        "json",
    ]);
    assert_eq!(r.code, 3, "trunc stdout={}", r.stdout);

    // 3d. Manifest missing `exported_keys`.
    let mut mdoc: Value = serde_json::from_slice(&good_mbytes).unwrap();
    mdoc.as_object_mut().unwrap().remove("exported_keys");
    let bad_m = root.join("missing-kc.manifest.json");
    fs::write(&bad_m, serde_json::to_vec(&mdoc).unwrap()).unwrap();
    let r = cli(&[
        "migrate",
        "verify-export",
        s(&good),
        "--manifest",
        s(&bad_m),
        "-o",
        "json",
    ]);
    assert_eq!(r.code, 3, "missing exported_keys stdout={}", r.stdout);

    // 3e. Manifest with mismatched `exported_keys`.
    let mut mdoc2: Value = serde_json::from_slice(&good_mbytes).unwrap();
    mdoc2["exported_keys"] = serde_json::json!(7);
    let bad_m2 = root.join("wrong-kc.manifest.json");
    fs::write(&bad_m2, serde_json::to_vec(&mdoc2).unwrap()).unwrap();
    let r = cli(&[
        "migrate",
        "verify-export",
        s(&good),
        "--manifest",
        s(&bad_m2),
        "-o",
        "json",
    ]);
    assert_eq!(r.code, 3, "wrong exported_keys stdout={}", r.stdout);
}

/// Independent AES-CBC decryption with `openssl enc` (falls back to RustCrypto
/// only when no `openssl` binary is installed).
pub(super) fn independent_cbc_decrypt(
    key: &[u8],
    iv: &[u8],
    ct: &[u8],
    dir: &std::path::Path,
) -> Vec<u8> {
    let hex = rk_raft_store_snapshot::hex;
    let ct_path = dir.join("ct.bin");
    fs::write(&ct_path, ct).unwrap();
    let alg = format!("-aes-{}-cbc", key.len() * 8);
    match std::process::Command::new("openssl")
        .args(["enc", "-d", &alg, "-K", &hex(key), "-iv", &hex(iv), "-in"])
        .arg(&ct_path)
        .gated_output()
    {
        Ok(o) => {
            assert!(
                o.status.success(),
                "openssl could not decrypt with the intended key: {}",
                String::from_utf8_lossy(&o.stderr)
            );
            o.stdout
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            use cbc::cipher::{BlockDecryptMut as _, KeyIvInit as _, block_padding::Pkcs7};
            match key.len() {
                16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv)
                    .unwrap()
                    .decrypt_padded_vec_mut::<Pkcs7>(ct),
                32 => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv)
                    .unwrap()
                    .decrypt_padded_vec_mut::<Pkcs7>(ct),
                n => panic!("unsupported AES key length {n}"),
            }
            .expect("decrypt with the intended key")
        }
        Err(e) => panic!("spawn openssl: {e}"),
    }
}

/// F-049 (Astra rc1 #9): the release CLI with the same 32-character hex key
/// file, with and without a final newline, encrypts the exported Secret
/// under the INTENDED 16-byte key (checked by an independent reader:
/// `openssl enc` for AES-CBC, `ring` with the test's own key for AES-GCM);
/// without `--target-key-encoding` the ambiguous file is refused (exit 4)
/// and nothing is written.
#[test]
fn cli_hex_key_file_encrypts_under_the_intended_key_or_is_refused() {
    let root = test_dir("export-hex-key");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let rksnap = root.join("fence.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);
    let hex = "00112233445566778899aabbccddeeff";
    let key: Vec<u8> = (0..16)
        .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
        .collect();
    let sec_key = b"/registry/secrets/default/app-secret";
    for (i, body) in [hex.to_owned(), format!("{hex}\n")].iter().enumerate() {
        let key_file = root.join(format!("k{i}.hex"));
        fs::write(&key_file, body).unwrap();
        fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600)).unwrap();
        for provider in ["aescbc", "aesgcm"] {
            let out = root.join(format!("{provider}-{i}.db"));
            let run = |extra: &[&str]| {
                let mut args = vec![
                    "migrate",
                    "export-snapshot",
                    "--fence-rev",
                    "1",
                    s(&rksnap),
                    "--out",
                    s(&out),
                    "--kms-key-file",
                    s(&kek),
                    "--target-provider",
                    provider,
                    "--target-key-file",
                    s(&key_file),
                    "-o",
                    "json",
                ];
                args.extend_from_slice(extra);
                cli(&args)
            };
            // Ambiguous without an explicit encoding (the newline-terminated
            // file is still hex-vs-base64 ambiguous for AES-CBC; for AES-GCM
            // it is only hex, so it is accepted as that).
            if i == 0 || provider == "aescbc" {
                let refused = run(&[]);
                assert_eq!(refused.code, 4, "{provider}/{i}: {}", refused.stdout);
                assert!(refused.stdout.contains("ambiguous"), "{}", refused.stdout);
                assert!(!out.exists(), "a refused export writes nothing");
            }
            let ok = run(&["--target-key-encoding", "hex"]);
            assert_eq!(ok.code, 0, "{provider}/{i}: {} {}", ok.stdout, ok.stderr);
            let db = bolt::read_etcd(&fs::read(&out).unwrap()).unwrap();
            let stored = &db.kvs.iter().find(|k| k.key == sec_key).unwrap().value;
            let body = stored
                .strip_prefix(format!("k8s:enc:{provider}:v1:key1:").as_bytes())
                .unwrap();
            let plain = if provider == "aescbc" {
                independent_cbc_decrypt(&key, &body[..16], &body[16..], &root)
            } else {
                let lsk = ring::aead::LessSafeKey::new(
                    ring::aead::UnboundKey::new(&ring::aead::AES_128_GCM, &key).unwrap(),
                );
                let nonce = ring::aead::Nonce::try_assume_unique_for_key(&body[..12]).unwrap();
                let mut buf = body[12..].to_vec();
                lsk.open_in_place(nonce, ring::aead::Aad::from(&sec_key[..]), &mut buf)
                    .expect("AES-GCM opens with the intended 16-byte key")
                    .to_vec()
            };
            assert!(plain.starts_with(b"k8s\0"), "{provider}/{i}");
            assert!(
                plain
                    .windows(b"secret-payload-v1".len())
                    .any(|w| w == b"secret-payload-v1")
            );
        }
    }
}

/// F-051 + F-052 (Astra rc1 #11, #12) through the release CLI: a fresh
/// `--out` with an occupied `--manifest` is refused (exit 4) without leaving
/// a database behind, and the retry at the same paths succeeds; `--force`
/// republishes the pair atomically; a group-readable K3s encryption config
/// carrying inline keys is refused (exit 4) and nothing is written.
#[test]
fn cli_export_pair_collision_retry_and_private_inline_key_config() {
    let root = test_dir("export-publish");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let rksnap = root.join("fence.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);
    let out = root.join("pair.db");
    let manifest = root.join("pair.db.manifest.json");
    let export = |extra: &[&str]| {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(&out),
            "--kms-key-file",
            s(&kek),
            "-o",
            "json",
        ];
        args.extend_from_slice(extra);
        cli(&args)
    };
    let identity = ["--target-provider", "identity"];

    fs::write(&manifest, b"occupied").unwrap();
    let r = export(&identity);
    assert_eq!(r.code, 4, "collision stdout={}", r.stdout);
    assert!(fs::symlink_metadata(&out).is_err(), "no orphan database");
    assert!(!root.join("pair.db.d").exists());
    assert_eq!(fs::read(&manifest).unwrap(), b"occupied");
    fs::remove_file(&manifest).unwrap();
    let r = export(&identity);
    assert_eq!(r.code, 0, "retry stdout={} stderr={}", r.stdout, r.stderr);
    let v = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(v.code, 0, "verify stdout={}", v.stdout);
    let first: Value = serde_json::from_str(&r.stdout).unwrap();
    // Without --force the published pair is kept; with it, republished.
    assert_eq!(export(&identity).code, 4);
    let r = export(&["--target-provider", "identity", "--force"]);
    assert_eq!(r.code, 0, "force stdout={}", r.stdout);
    let v = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
    assert_eq!(v.code, 0, "verify stdout={}", v.stdout);
    let second: Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(first["exported_keys"], second["exported_keys"]);

    // Group-readable inline-key K3s encryption config: refused, nothing written.
    let cfg = root.join("group-readable.json");
    fs::write(
        &cfg,
        serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{ "resources": ["secrets"], "providers": [
                { "aescbc": { "keys": [{ "name": "k", "secret": "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=" }] } }
            ] }]
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o640)).unwrap();
    let blocked = root.join("blocked.db");
    let r = cli(&[
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&blocked),
        "--kms-key-file",
        s(&kek),
        "--k3s-encryption-config",
        s(&cfg),
    ]);
    assert_eq!(r.code, 4, "group-readable config stderr={}", r.stderr);
    assert!(r.stderr.contains("inline keys") || r.stdout.contains("inline keys"));
    assert!(fs::symlink_metadata(&blocked).is_err());
}

/// F-046 export side (Astra rc1 #6): the release CLI publishes a rollback
/// export only with `--fence-rev R` and only when the snapshot's verified
/// head revision covers it (`head_rev >= R`). A missing `--fence-rev`
/// (usage, exit 2) and `R = head_rev + 1` (refused, exit 4, naming both
/// revisions and the HA re-save command) write no output files;
/// `R = head_rev` and `R < head_rev` succeed.
#[test]
fn cli_export_requires_fence_rev_covered_by_the_snapshot() {
    let root = test_dir("export-fence");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let rksnap = root.join("fence.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
        "-o",
        "json",
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);
    let head = serde_json::from_str::<Value>(&save.stdout).unwrap()["header"]["head_rev"]
        .as_u64()
        .unwrap();
    let export = |name: &str, fence: Option<String>| {
        let out = root.join(format!("{name}.db"));
        let mut args = vec![
            "migrate".to_owned(),
            "export-snapshot".to_owned(),
            s(&rksnap).to_owned(),
            "--out".to_owned(),
            s(&out).to_owned(),
            "--kms-key-file".to_owned(),
            s(&kek).to_owned(),
            "--target-provider".to_owned(),
            "identity".to_owned(),
            "-o".to_owned(),
            "json".to_owned(),
        ];
        if let Some(r) = fence {
            args.extend(["--fence-rev".to_owned(), r]);
        }
        let argv: Vec<&str> = args.iter().map(String::as_str).collect();
        (cli(&argv), out)
    };
    let nothing_written = |out: &std::path::Path| {
        assert!(fs::symlink_metadata(out).is_err());
        let mut d = out.as_os_str().to_owned();
        d.push(".d");
        assert!(!std::path::Path::new(&d).exists());
    };

    let (r, out) = export("missing", None);
    assert_eq!(r.code, 2, "missing --fence-rev stdout={}", r.stdout);
    assert!(r.stdout.contains("--fence-rev"), "{}", r.stdout);
    nothing_written(&out);

    let (r, out) = export("behind", Some((head + 1).to_string()));
    assert_eq!(r.code, 4, "head_rev < R stdout={}", r.stdout);
    for want in [
        head.to_string(),
        (head + 1).to_string(),
        "--ha-data-dirs".to_owned(),
    ] {
        assert!(r.stdout.contains(&want), "missing `{want}`: {}", r.stdout);
    }
    nothing_written(&out);

    for (name, fence) in [("exact", head), ("older", head - 1)] {
        let (r, out) = export(name, Some(fence.to_string()));
        assert_eq!(r.code, 0, "{name}: stdout={} stderr={}", r.stdout, r.stderr);
        let j: Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(j["fence_rev"], fence);
        assert_eq!(j["source_head_rev"], head);
        let v = cli(&["migrate", "verify-export", s(&out), "-o", "json"]);
        assert_eq!(v.code, 0, "{name}: verify stdout={}", v.stdout);
    }
}

fn storage_class(name: &str, uid: &str, edit: impl FnOnce(&mut StorageClass)) -> StorageClass {
    let mut sc = StorageClass {
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: uid.to_owned(),
            ..ObjectMeta::default()
        },
        provisioner: "local.csi.rustkube.io".to_owned(),
        reclaim_policy: Some("Delete".to_owned()),
        volume_binding_mode: Some("WaitForFirstConsumer".to_owned()),
        ..StorageClass::default()
    };
    edit(&mut sc);
    // Stamped as `pb` stores it, so a decoded copy compares equal.
    sc.stamp_type_meta();
    sc
}

/// F-099 + F-123 (Astra rc2 #2, rc3 P0): strict export carries every
/// StorageClass as stored, the built-in `local-csi` included, so the object
/// K3s restores equals the source object field for field: a user-created
/// `local.csi.rustkube.io` class (UID, annotation, parameters, Retain,
/// expansion), an administrator-edited built-in, an older built-in, and
/// the built-in customized only by a finalizer and an owner reference (the
/// rc3 repro). `verify-export` passes on each result and nothing is skipped.
#[test]
fn cli_export_keeps_every_storage_class_as_stored() {
    let root = test_dir("export-user-sc");
    let dir = root.join("src-store");
    let store = open(&dir);
    let p = "/registry/storageclasses/";
    let user = storage_class("rc2-user-retain", "uid-sc-user", |sc| {
        sc.metadata.annotations = Some(BTreeMap::from([(
            "example.com/owner".to_owned(),
            "ops".to_owned(),
        )]));
        sc.parameters = Some(BTreeMap::from([("tier".to_owned(), "gold".to_owned())]));
        sc.reclaim_policy = Some("Retain".to_owned());
        sc.allow_volume_expansion = Some(true);
    });
    put(&store, &format!("{p}rc2-user-retain"), pb(user.clone()));
    let edited = storage_class("local-csi", "uid-sc-builtin", |sc| {
        sc.mount_options = vec!["noatime".to_owned()];
    });
    put(&store, &format!("{p}local-csi"), pb(edited.clone()));
    let pvc = PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: "user-claim".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-pvc-user".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeClaimSpec {
            storage_class_name: Some("rc2-user-retain".to_owned()),
            ..PersistentVolumeClaimSpec::default()
        },
        ..PersistentVolumeClaim::default()
    };
    put(
        &store,
        "/registry/persistentvolumeclaims/default/user-claim",
        pb(pvc),
    );
    store.shutdown();

    let export = |tag: &str| {
        let rksnap = root.join(format!("{tag}.rksnap"));
        let save = cli(&[
            "ctl",
            "snapshot",
            "save",
            s(&rksnap),
            "--data-dir",
            s(&dir),
            SAVE_FLAGS[0],
            SAVE_FLAGS[1],
            SAVE_FLAGS[2],
        ]);
        assert_eq!(save.code, 0, "save stderr={}", save.stderr);
        let db = root.join(format!("{tag}.db"));
        let exp = cli(&[
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(&db),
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
        let ver = cli(&["migrate", "verify-export", s(&db), "-o", "json"]);
        assert_eq!(ver.code, 0, "verify stdout={}", ver.stdout);
        let j: Value = serde_json::from_str(&exp.stdout).unwrap();
        let back = bolt::read_etcd(&fs::read(&db).unwrap()).unwrap();
        let kvs: Vec<(Vec<u8>, Vec<u8>)> = back
            .kvs
            .iter()
            .map(|e| (e.key.clone(), e.value.clone()))
            .collect();
        (kvs, j)
    };
    let get_sc = |kvs: &[(Vec<u8>, Vec<u8>)], name: &str| {
        let k = format!("{p}{name}");
        kvs.iter()
            .find(|(key, _)| key.as_slice() == k.as_bytes())
            .map(|(_, v)| StorageClass::decode_from_storage(v, &storage_opts()).unwrap())
    };

    // Exports the store and checks that the restored classes equal `source`.
    let export_equal = |tag: &str, builtin: &StorageClass| {
        let (back, j) = export(tag);
        assert_eq!(j["skipped"], 0, "{j}");
        assert_eq!(
            get_sc(&back, "rc2-user-retain").as_ref(),
            Some(&user),
            "{tag}: user class restored as stored"
        );
        assert_eq!(
            get_sc(&back, "local-csi").as_ref(),
            Some(builtin),
            "{tag}: built-in local-csi restored as stored"
        );
        back
    };

    // 1. The user class and the edited built-in, next to the claim that
    //    references the user class.
    let back = export_equal("edited", &edited);
    let (_, claim) = back
        .iter()
        .find(|(k, _)| k.as_slice() == b"/registry/persistentvolumeclaims/default/user-claim")
        .expect("claim exported");
    let claim = PersistentVolumeClaim::decode_from_storage(claim, &storage_opts()).unwrap();
    assert_eq!(
        claim.spec.storage_class_name.as_deref(),
        Some("rc2-user-retain")
    );

    // 2. The built-in without bootstrap's description and expansion (an
    //    older or edited copy) is exported too. Only the class exactly as
    //    bootstrap creates it is RustKube's residue
    //    (ROLLBACK-RESIDUE-STORAGECLASS, export_live).
    let pristine = storage_class("local-csi", "uid-sc-builtin", |_| {});
    let store = open(&dir);
    put(&store, &format!("{p}local-csi"), pb(pristine.clone()));
    store.shutdown();
    export_equal("pristine", &pristine);

    // 3. F-123 repro: the built-in customized only by a finalizer and an
    //    owner reference keeps its UID and both fields.
    let held = storage_class("local-csi", "uid-sc-builtin", |sc| {
        sc.metadata.finalizers = vec!["review.example/retain".to_owned()];
        sc.metadata.owner_references = vec![OwnerReference {
            api_version: "v1".to_owned(),
            kind: "ConfigMap".to_owned(),
            name: "storage-owner".to_owned(),
            uid: "uid-cm-owner".to_owned(),
            controller: None,
            block_owner_deletion: None,
        }];
    });
    let store = open(&dir);
    put(&store, &format!("{p}local-csi"), pb(held.clone()));
    store.shutdown();
    export_equal("finalizer", &held);
}

/// Runs the shipped `rustkube` binary (F-102), optionally with the
/// publication fault hook set.
fn bin(args: &[&str], fault: Option<&str>) -> super::Out {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_rustkube"));
    cmd.args(args)
        .env_remove(rustkube::migrate::export_manifest::PUBLISH_FAULT_ENV);
    if let Some(f) = fault {
        cmd.env(rustkube::migrate::export_manifest::PUBLISH_FAULT_ENV, f);
    }
    let o = cmd.gated_output().unwrap();
    super::Out {
        code: u8::try_from(o.status.code().unwrap()).unwrap(),
        stdout: String::from_utf8(o.stdout).unwrap(),
        stderr: String::from_utf8(o.stderr).unwrap(),
    }
}

/// The `gen-*` directories of `<out>.d` and the one `current` names.
fn generations(d: &std::path::Path) -> (Vec<String>, String) {
    let mut gens: Vec<String> = fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with("gen-"))
        .collect();
    gens.sort();
    let cur = fs::read_link(d.join("current")).unwrap();
    (gens, cur.to_str().unwrap().to_owned())
}

/// F-102 (Astra rc2 #5) through the shipped binary: (1) a `--manifest` whose
/// parent is absent is refused (exit 4) before any switch, keeping the
/// previous complete pair; (2) F-130: a publication failing between the
/// manifest link and the database link (installed last) exposes no database,
/// and any plain retry finishes it, while a database link without its
/// manifest is finished by an identical retry (different content needs
/// `--force`);
/// (3) an overlapping publisher (held lock, then two real processes) is
/// refused and never removes the other's or the current generation.
#[test]
fn cli_export_publication_is_locked_prepared_and_recoverable() {
    let root = test_dir("export-f102");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let rksnap = root.join("f102.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);
    let sb_key = root.join("sb.key");
    fs::write(&sb_key, "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n").unwrap();
    fs::set_permissions(&sb_key, fs::Permissions::from_mode(0o600)).unwrap();
    let identity: Vec<&str> = vec!["--target-provider", "identity"];
    let secretbox: Vec<&str> = vec![
        "--target-provider",
        "secretbox",
        "--target-key-file",
        s(&sb_key),
        "--target-key-name",
        "f102",
    ];
    let export = |out: &std::path::Path, extra: &[&str], fault: Option<&str>| {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(&rksnap),
            "--out",
            s(out),
            "--kms-key-file",
            s(&kek),
            "-o",
            "json",
        ];
        args.extend_from_slice(extra);
        bin(&args, fault)
    };
    let verify = |out: &std::path::Path, man: Option<&std::path::Path>| {
        let mut args = vec!["migrate", "verify-export", s(out), "-o", "json"];
        if let Some(m) = man {
            args.extend(["--manifest", s(m)]);
        }
        let v = bin(&args, None);
        assert_eq!(
            v.code,
            0,
            "verify {}: {} {}",
            out.display(),
            v.stdout,
            v.stderr
        );
        serde_json::from_str::<Value>(&v.stdout).unwrap()
    };
    let digest = |out: &std::path::Path| {
        let m: Value = serde_json::from_slice(
            &fs::read(fs::canonicalize(out.with_extension("db.manifest.json")).unwrap()).unwrap(),
        )
        .unwrap();
        m["snapshot_sha256"].as_str().unwrap().to_owned()
    };

    // A complete previous pair.
    let pair = root.join("pair.db");
    let pair_d = root.join("pair.db.d");
    let r = export(&pair, &identity, None);
    assert_eq!(r.code, 0, "first stdout={} stderr={}", r.stdout, r.stderr);
    verify(&pair, None);
    let before = generations(&pair_d);
    let old_digest = digest(&pair);

    // (1) Missing --manifest parent: refused before any switch.
    let absent = root.join("absent-dir").join("m.json");
    let mut args = secretbox.clone();
    args.extend(["--force", "--manifest", s(&absent)]);
    let r = export(&pair, &args, None);
    assert_eq!(r.code, 4, "absent parent stdout={}", r.stdout);
    assert!(r.stdout.contains("does not exist"), "{}", r.stdout);
    assert_eq!(generations(&pair_d), before, "nothing switched or written");
    verify(&pair, None);
    assert_eq!(digest(&pair), old_digest);
    // ... and a first publication with an absent manifest parent leaves nothing.
    let first = root.join("first.db");
    let mut args = identity.clone();
    args.extend(["--manifest", s(&absent)]);
    assert_eq!(export(&first, &args, None).code, 4);
    assert!(fs::symlink_metadata(&first).is_err());
    assert!(!root.join("first.db.d").exists());
    // Once the parent exists, the same command succeeds.
    fs::create_dir(absent.parent().unwrap()).unwrap();
    let r = export(&first, &args, None);
    assert_eq!(
        r.code, 0,
        "after mkdir stdout={} stderr={}",
        r.stdout, r.stderr
    );
    verify(&first, Some(&absent));

    // (2) F-130: failure between the manifest link and the database link
    // (installed last): no database is reachable without its manifest.
    let mid = root.join("mid.db");
    let mid_man = root.join("mid.db.manifest.json");
    let r = export(&mid, &secretbox, Some("manifest-linked"));
    assert_eq!(r.code, 1, "fault stdout={}", r.stdout);
    assert!(fs::symlink_metadata(&mid_man).is_ok() && fs::symlink_metadata(&mid).is_err());
    // A plain retry, even of different (freshly encrypted) content, needs no
    // --force: the interrupted publication never exposed a database.
    let r = export(&mid, &secretbox, None);
    assert_eq!(r.code, 0, "retry stdout={} stderr={}", r.stdout, r.stderr);
    verify(&mid, None);
    assert_eq!(generations(&root.join("mid.db.d")).0.len(), 1);
    // F-102: a database link without its manifest (an older binary, or a
    // removed manifest) is finished by an identical retry ...
    let odd = root.join("odd.db");
    let odd_man = root.join("odd.db.manifest.json");
    assert_eq!(export(&odd, &identity, None).code, 0);
    fs::remove_file(&odd_man).unwrap();
    let r = export(&odd, &identity, None);
    assert_eq!(r.code, 0, "identical retry stdout={}", r.stdout);
    verify(&odd, None);
    // ... while different content still needs --force.
    fs::remove_file(&odd_man).unwrap();
    let r = export(&odd, &secretbox, None);
    assert_eq!(r.code, 4, "different content stdout={}", r.stdout);
    assert!(r.stdout.contains("interrupted publication"), "{}", r.stdout);
    let mut args = secretbox.clone();
    args.push("--force");
    assert_eq!(export(&odd, &args, None).code, 0);
    verify(&odd, None);
    // F-145 (Astra rc4): an ENCRYPTED database link without its manifest. A
    // same-input retry re-encrypts (fresh nonces) and is refused, naming the
    // recovery; `verify-export --finish-publication` verifies the published
    // generation and adds only the manifest link: same generation, same bytes.
    fs::remove_file(&odd_man).unwrap();
    let odd_d = root.join("odd.db.d");
    let held = generations(&odd_d);
    let db_before = fs::read(&odd).unwrap();
    let r = export(&odd, &secretbox, None);
    assert_eq!(r.code, 4, "encrypted retry stdout={}", r.stdout);
    assert!(r.stdout.contains("--finish-publication"), "{}", r.stdout);
    let fin = bin(
        &[
            "migrate",
            "verify-export",
            s(&odd),
            "--finish-publication",
            "-o",
            "json",
        ],
        None,
    );
    assert_eq!(
        fin.code, 0,
        "finish stdout={} stderr={}",
        fin.stdout, fin.stderr
    );
    assert!(fs::read_link(&odd_man).is_ok(), "manifest link installed");
    assert_eq!(generations(&odd_d), held, "nothing re-exported");
    assert_eq!(
        fs::read(&odd).unwrap(),
        db_before,
        "database bytes unchanged"
    );
    verify(&odd, None);
    // Finishing a complete pair only verifies it; a foreign manifest file is
    // never replaced.
    let again = bin(
        &["migrate", "verify-export", s(&odd), "--finish-publication"],
        None,
    );
    assert_eq!(again.code, 0, "{}", again.stdout);
    fs::remove_file(&odd_man).unwrap();
    fs::write(&odd_man, b"{}").unwrap();
    let foreign = bin(
        &["migrate", "verify-export", s(&odd), "--finish-publication"],
        None,
    );
    assert_eq!(foreign.code, 4, "{}", foreign.stdout);
    assert_eq!(fs::read(&odd_man).unwrap(), b"{}");
    fs::remove_file(&odd_man).unwrap();
    let mut args = secretbox.clone();
    args.push("--force");
    assert_eq!(export(&odd, &args, None).code, 0);
    verify(&odd, None);
    // Termination right after the switch: the new pair is complete.
    let mut args = secretbox.clone();
    args.push("--force");
    assert_eq!(export(&pair, &args, Some("switched")).code, 1);
    verify(&pair, None);
    assert_ne!(digest(&pair), old_digest);
    let mut args = identity.clone();
    args.push("--force");
    assert_eq!(export(&pair, &args, None).code, 0);
    assert_eq!(digest(&pair), old_digest);
    let before = generations(&pair_d);
    assert_eq!(before.0, vec![before.1.clone()]);

    // (3a) A publisher holding the lock: the overlapping one is refused,
    // writes nothing and removes nothing.
    let held = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pair_d.join(".publish.lock"))
        .unwrap();
    rustix::fs::flock(&held, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let mut args = secretbox.clone();
    args.push("--force");
    let r = export(&pair, &args, None);
    assert_eq!(r.code, 4, "locked stdout={}", r.stdout);
    assert!(
        r.stdout.contains("another export is publishing"),
        "{}",
        r.stdout
    );
    assert_eq!(generations(&pair_d), before);
    verify(&pair, None);
    drop(held);
    assert_eq!(export(&pair, &args, None).code, 0);
    verify(&pair, None);

    // (3b) Two real overlapping publishers of different content: each exits
    // 0 or is refused by the lock (4); the result is always one complete
    // pair whose generation `current` names.
    for round in 0..4 {
        let run = |extra: &[&str]| {
            let mut args: Vec<String> = [
                "migrate",
                "export-snapshot",
                "--fence-rev",
                "1",
                s(&rksnap),
                "--out",
                s(&pair),
                "--kms-key-file",
                s(&kek),
                "--force",
            ]
            .iter()
            .map(ToString::to_string)
            .collect();
            args.extend(extra.iter().map(ToString::to_string));
            std::process::Command::new(env!("CARGO_BIN_EXE_rustkube"))
                .args(&args)
                .env_remove(rustkube::migrate::export_manifest::PUBLISH_FAULT_ENV)
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .gated_spawn()
                .unwrap()
        };
        let (mut a, mut b) = (run(&identity), run(&secretbox));
        let codes = [a.wait().unwrap().code(), b.wait().unwrap().code()];
        assert!(
            codes.iter().all(|c| matches!(c, Some(0 | 4))) && codes.contains(&Some(0)),
            "round {round}: {codes:?}"
        );
        verify(&pair, None);
        let (gens, cur) = generations(&pair_d);
        assert_eq!(gens, vec![cur], "round {round}");
    }
}

/// F-329 A2-R2-1 through the shipped binary: a stored CRD the export cannot
/// validate (an update may keep a `generateName` that create validation
/// refuses) is a mandatory reject. With or without `--skip-rejects`, export
/// exits 6 and writes no snapshot or manifest, though an unrelated key is valid.
#[test]
fn cli_export_refuses_a_crd_it_cannot_export_even_with_skip_rejects() {
    let root = test_dir("export-crd-mandatory");
    let dir = root.join("src-store");
    let store = open(&dir);
    let crd_json = serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.example.com", "generateName": "Widgets-", "uid": "uid-crd-gn" },
        "spec": {
            "group": "example.com",
            "names": { "plural": "widgets", "singular": "widget", "kind": "Widget", "listKind": "WidgetList" },
            "scope": "Namespaced",
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": { "openAPIV3Schema": { "type": "object", "properties": {
                    "spec": { "type": "object", "properties": { "color": { "type": "string" } } }
                }}}
            }]
        },
        "status": { "storedVersions": ["v1"] }
    });
    let mut warnings = Vec::new();
    let crd: CustomResourceDefinition = rk_wire::decode_json(
        &serde_json::to_vec(&crd_json).unwrap(),
        &storage_opts(),
        &mut warnings,
    )
    .unwrap();
    put(
        &store,
        "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
        pb(crd),
    );
    let cr_json = serde_json::json!({
        "apiVersion": "example.com/v1", "kind": "Widget",
        "metadata": { "name": "w1", "namespace": "default", "uid": "uid-cr-gn" },
        "spec": { "color": "blue" }
    });
    put(
        &store,
        "/registry/crds/example.com/widgets/default/w1",
        serde_json::to_vec(&cr_json).unwrap(),
    );
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "unrelated".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-cm-unrelated".to_owned(),
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    };
    put(&store, "/registry/configmaps/default/unrelated", pb(cm));
    store.shutdown();

    let rksnap = root.join("crd.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);
    for (tag, extra) in [("strict", None), ("skip", Some("--skip-rejects"))] {
        let out = root.join(format!("{tag}.db"));
        let mut args = vec![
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
        ];
        args.extend(extra);
        let exp = cli(&args);
        assert_eq!(
            exp.code, 6,
            "{tag}: stdout={} stderr={}",
            exp.stdout, exp.stderr
        );
        assert!(exp.stdout.contains("mandatory"), "{tag}: {}", exp.stdout);
        assert!(fs::symlink_metadata(&out).is_err(), "{tag}: no snapshot");
        assert!(
            fs::symlink_metadata(out.with_extension("db.manifest.json")).is_err(),
            "{tag}: no manifest"
        );
        let mut d = out.as_os_str().to_owned();
        d.push(".d");
        assert!(
            !std::path::Path::new(&d).exists(),
            "{tag}: no generation dir"
        );
    }
}

/// A valid v1 CRD `widgets.example.com` as JSON text, `scope` written `scope`
/// and `extra` members added to its metadata.
fn widgets_crd_text(scope: &str, extra: &str) -> String {
    format!(
        r#"{{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{{"name":"widgets.example.com","uid":"uid-crd-dup"{extra}}},"spec":{{"group":"example.com","names":{{"plural":"widgets","singular":"widget","kind":"Widget","listKind":"WidgetList"}},{scope},"versions":[{{"name":"v1","served":true,"storage":true,"schema":{{"openAPIV3Schema":{{"type":"object"}}}}}}]}},"status":{{"storedVersions":["v1"]}}}}"#
    )
}

/// F-329 A2-R7-3: a store holding the CRD value `crd` next to an unrelated
/// ConfigMap exports to nothing: with or without `--skip-rejects`, exit 6 for a
/// mandatory reject (its reason is checked by the export planner's unit tests;
/// the CLI's JSON error names only the count).
fn assert_export_refuses_crd(label: &str, crd: Vec<u8>) {
    let root = test_dir(label);
    let dir = root.join("src-store");
    let store = open(&dir);
    put(
        &store,
        "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
        crd,
    );
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "unrelated".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-cm-dup".to_owned(),
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    };
    put(&store, "/registry/configmaps/default/unrelated", pb(cm));
    store.shutdown();
    let rksnap = root.join("crd.rksnap");
    let mut save = vec!["ctl", "snapshot", "save", s(&rksnap), "--data-dir", s(&dir)];
    save.extend(SAVE_FLAGS);
    let save = cli(&save);
    assert_eq!(save.code, 0, "{label}: save stderr={}", save.stderr);
    for (tag, extra) in [("strict", None), ("skip", Some("--skip-rejects"))] {
        let out = root.join(format!("{tag}.db"));
        let mut args = vec!["migrate", "export-snapshot", "--fence-rev", "1", s(&rksnap)];
        args.extend([
            "--out",
            s(&out),
            "--target-provider",
            "identity",
            "-o",
            "json",
        ]);
        args.extend(extra);
        let exp = cli(&args);
        assert!(
            exp.code == 6 && exp.stdout.contains("mandatory"),
            "{label}/{tag}: exited {}: stdout={} stderr={}",
            exp.code,
            exp.stdout,
            exp.stderr
        );
        assert!(
            fs::symlink_metadata(&out).is_err(),
            "{label}/{tag}: no snapshot"
        );
    }
}

/// F-329 A2-R7-3: a native protobuf CRD whose `managedFields[0].fieldsV1` (raw
/// JSON, carried verbatim) repeats `f:spec`.
#[test]
fn cli_export_refuses_a_protobuf_crd_with_a_repeated_fields_v1_member() {
    let managed = r#","managedFields":[{"manager":"kubectl","operation":"Update","apiVersion":"apiextensions.k8s.io/v1","time":"2026-01-02T03:04:05Z","fieldsType":"FieldsV1","fieldsV1":{"f:spec":{"f:group":{}},"f:spec":{"f:names":{}}}}]"#;
    let text = widgets_crd_text(r#""scope":"Namespaced""#, managed);
    let mut warnings = Vec::new();
    let crd: CustomResourceDefinition =
        rk_wire::decode_json(text.as_bytes(), &storage_opts(), &mut warnings).unwrap();
    let raw = crd.metadata.managed_fields[0]
        .fields_v1
        .as_ref()
        .unwrap()
        .raw()
        .to_vec();
    assert_eq!(raw.windows(8).filter(|w| *w == b"\"f:spec\"").count(), 2);
    assert_export_refuses_crd("export-crd-dup-fieldsv1", pb(crd));
}

/// F-329 A2-R7-3: a JSON CRD value with `scope` twice (the typed decode keeps
/// the last one).
#[test]
fn cli_export_refuses_a_json_crd_with_a_repeated_typed_member() {
    let text = widgets_crd_text(r#""scope":"Namespaced","scope":"Cluster""#, "");
    assert_export_refuses_crd("export-crd-dup-scope", text.into_bytes());
}

/// An adopted (`origin=local-path`) `local.csi.rustkube.io` PV, pinned to
/// `node` when given.
fn adopted_csi_pv(name: &str, path: &str, reclaim: &str, node: Option<&str>) -> PersistentVolume {
    PersistentVolume {
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: "local.csi.rustkube.io".to_owned(),
                    volume_handle: name.to_owned(),
                    volume_attributes: Some(BTreeMap::from([
                        ("local.csi.rustkube.io/path".to_owned(), path.to_owned()),
                        (
                            "local.csi.rustkube.io/origin".to_owned(),
                            "local-path".to_owned(),
                        ),
                    ])),
                    ..CSIPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            node_affinity: node.map(|n| {
                Box::new(VolumeNodeAffinity {
                    required: Some(Box::new(NodeSelector {
                        node_selector_terms: Some(vec![NodeSelectorTerm {
                            match_expressions: vec![NodeSelectorRequirement {
                                key: "kubernetes.io/hostname".to_owned(),
                                operator: "In".to_owned(),
                                values: vec![n.to_owned()],
                            }],
                            match_fields: Vec::new(),
                        }]),
                    })),
                })
            }),
            persistent_volume_reclaim_policy: reclaim.to_owned(),
            storage_class_name: "local-path".to_owned(),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    }
}

/// Seeds a store with `pvs` plus an import-time adoption record of every
/// adopted local-path PV among them (as `migrate import-snapshot` writes),
/// saves it and runs the real `migrate export-snapshot` (identity target, then
/// `extra`).
fn export_pvs(
    tag: &str,
    pvs: &[PersistentVolume],
    extra: &[&str],
) -> (super::Out, std::path::PathBuf) {
    let records: Vec<PersistentVolume> = pvs
        .iter()
        .filter(|pv| rustkube::migrate::adopted_pv::is_adopted_local_path(pv))
        .cloned()
        .collect();
    export_pvs_recorded(
        tag,
        pvs,
        &records,
        &["--target-provider", "identity"],
        extra,
    )
}

/// [`export_pvs`] with explicit adoption records (each made from the PV
/// given for it, which may differ from the stored one) and target flags.
fn export_pvs_recorded(
    tag: &str,
    pvs: &[PersistentVolume],
    records: &[PersistentVolume],
    target: &[&str],
    extra: &[&str],
) -> (super::Out, std::path::PathBuf) {
    let root = test_dir(&format!("export-rc16fa11-{tag}"));
    let (src_dir, kek) = seed_store_with_kms(&root);
    let store = open(&src_dir);
    for pv in pvs {
        let key = format!("/registry/persistentvolumes/{}", pv.metadata.name);
        put(&store, &key, pb(pv.clone()));
    }
    for pv in records {
        let rec = rustkube::migrate::adopted_pv::AdoptedPvRecord::new(pv, &pb(pv.clone()));
        put(
            &store,
            core::str::from_utf8(&rec.key()).unwrap(),
            rec.to_json(),
        );
    }
    store.shutdown();
    let rksnap = root.join("fence.rksnap");
    let save = cli(&[
        "ctl",
        "snapshot",
        "save",
        s(&rksnap),
        "--data-dir",
        s(&src_dir),
        SAVE_FLAGS[0],
        SAVE_FLAGS[1],
        SAVE_FLAGS[2],
    ]);
    assert_eq!(save.code, 0, "save stderr={}", save.stderr);
    let out = root.join("k3s.db");
    let mut args = vec![
        "migrate",
        "export-snapshot",
        "--fence-rev",
        "1",
        s(&rksnap),
        "--out",
        s(&out),
        "--kms-key-file",
        s(&kek),
    ];
    args.extend_from_slice(target);
    args.extend_from_slice(extra);
    let exp = cli(&args);
    (exp, out)
}

/// RC16FA-11 (r11): a `local.csi.rustkube.io` PV with origin `local-path`
/// was adopted outside import, so no K3s original was recorded for it: the
/// real binary refuses to export it (exit 6, nothing written), with or
/// without `--skip-rejects`, pinned or not. Before (r10): it was rewritten
/// into a `hostPath` from its own attributes.
#[test]
fn cli_export_refuses_csi_pvs_adopted_outside_import() {
    let path = "/var/lib/rancher/k3s/storage/pvc-a_default_data";
    for (tag, node) in [("pinned", Some("node-1")), ("unpinned", None)] {
        for (i, extra) in [&["-o", "json"][..], &["--skip-rejects", "-o", "json"][..]]
            .into_iter()
            .enumerate()
        {
            let (refused, out) = export_pvs(
                &format!("csi-adopted-{tag}-{i}"),
                &[adopted_csi_pv("pvc-a", path, "Retain", node)],
                extra,
            );
            assert_eq!(
                refused.code, 6,
                "{tag} {extra:?}: stdout={}",
                refused.stdout
            );
            assert!(
                refused.stdout.contains("pvc-a") && refused.stdout.contains("origin local-path"),
                "{tag} {extra:?}: stdout={}",
                refused.stdout
            );
            assert!(!out.exists(), "{tag}: a refused export writes nothing");
        }
    }
}

/// RC16FA-11-R11-02: a `local.csi.rustkube.io` PV pinned to one node is
/// exported only when the built-in provisioner made it: origin
/// `provisioned` and the path attribute its layout gives the volume handle.
/// A PV without an origin (handle `pvc-a`, path of `pvc-b`), one with an
/// unknown origin, and a provisioned one whose path is another volume's
/// directory all refuse the export (exit 6, nothing written), overrides or
/// not, naming the PV and the reason. Before the fix all three exported a
/// hostPath to the path attribute, a directory RustKube never wrote to.
#[test]
fn cli_export_local_csi_needs_provisioned_origin_and_its_handle_path() {
    let vols = "/var/lib/rustkube/csi-local/volumes";
    let pv = |origin: Option<&str>, path: &str| {
        let mut pv = adopted_csi_pv("pvc-a", path, "Delete", Some("node-1"));
        let attrs = pv
            .spec
            .persistent_volume_source
            .csi
            .as_mut()
            .unwrap()
            .volume_attributes
            .as_mut()
            .unwrap();
        match origin {
            Some(o) => attrs.insert("local.csi.rustkube.io/origin".to_owned(), o.to_owned()),
            None => attrs.remove("local.csi.rustkube.io/origin"),
        };
        pv.spec.storage_class_name = "rustkube-local".to_owned();
        pv
    };
    let other = format!("{vols}/pvc-b");
    let own = format!("{vols}/pvc-a");
    let cases = [
        ("no-origin", pv(None, &other), "has origin (none)"),
        (
            "unknown-origin",
            pv(Some("static"), &own),
            "has origin \"static\"",
        ),
        (
            "conflicting-path",
            pv(Some("provisioned"), &other),
            "is not the built-in provisioner's directory for volume handle \"pvc-a\"",
        ),
    ];
    for (tag, pv, why) in &cases {
        for (i, extra) in [
            &["-o", "json"][..],
            &["--force", "--skip-rejects", "-o", "json"][..],
        ]
        .into_iter()
        .enumerate()
        {
            let tag = format!("r11-02-{tag}-{i}");
            let (refused, out) = export_pvs(&tag, std::slice::from_ref(pv), extra);
            assert_eq!(refused.code, 6, "{tag}: stdout={}", refused.stdout);
            // The reasons quote values, so match the decoded message, not
            // the JSON text (which escapes the quotes).
            let j: Value = serde_json::from_str(refused.stdout.trim())
                .unwrap_or_else(|e| panic!("{tag}: {e}: stdout={}", refused.stdout));
            let msg = j["error"]["message"].as_str().unwrap_or_default();
            assert!(
                msg.contains("pvc-a") && msg.contains(why),
                "{tag}: want `pvc-a` and `{why}` in error.message: {j}"
            );
            assert!(!out.exists(), "{tag}: a refused export writes nothing");
        }
    }
    // The provisioner's own volume still exports, to its own directory.
    let (ok, out) = export_pvs(
        "r11-02-ok",
        &[pv(Some("provisioned"), &own)],
        &["-o", "json"],
    );
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let hp = exported_pv(&out, "pvc-a")
        .spec
        .persistent_volume_source
        .host_path
        .unwrap();
    assert_eq!(
        (hp.path.as_str(), hp.type_.as_deref()),
        (own.as_str(), Some("Directory"))
    );
}

/// A `NodeSelectorTerm` requiring `key In values`.
fn term(key: &str, values: &[&str]) -> NodeSelectorTerm {
    NodeSelectorTerm {
        match_expressions: vec![NodeSelectorRequirement {
            key: key.to_owned(),
            operator: "In".to_owned(),
            values: values.iter().map(|v| (*v).to_owned()).collect(),
        }],
        match_fields: Vec::new(),
    }
}

/// A stored K3s `rancher.io/local-path` PV (as import keeps it): `hostPath`
/// of `hp_type`, or `spec.local` when `hp_type` is `None`, bound to
/// `default/data`, with `terms` as its required node affinity.
fn rancher_pv(
    name: &str,
    path: &str,
    reclaim: &str,
    hp_type: Option<&str>,
    terms: Vec<NodeSelectorTerm>,
) -> PersistentVolume {
    let mut src = PersistentVolumeSource::default();
    match hp_type {
        Some(t) => {
            src.host_path = Some(Box::new(rk_api_core::HostPathVolumeSource {
                path: path.to_owned(),
                type_: Some(t.to_owned()),
            }));
        }
        None => {
            src.local = Some(Box::new(LocalVolumeSource {
                path: path.to_owned(),
                ..LocalVolumeSource::default()
            }));
        }
    }
    PersistentVolume {
        metadata: ObjectMeta {
            name: name.to_owned(),
            uid: format!("uid-{name}"),
            annotations: Some(BTreeMap::from([(
                "pv.kubernetes.io/provisioned-by".to_owned(),
                "rancher.io/local-path".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            persistent_volume_source: src,
            claim_ref: Some(Box::new(ObjectReference {
                kind: "PersistentVolumeClaim".to_owned(),
                namespace: "default".to_owned(),
                name: "data".to_owned(),
                uid: format!("uid-claim-{name}"),
                ..ObjectReference::default()
            })),
            node_affinity: Some(Box::new(VolumeNodeAffinity {
                required: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(terms),
                })),
            })),
            persistent_volume_reclaim_policy: reclaim.to_owned(),
            storage_class_name: "local-path".to_owned(),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    }
}

fn exported_pv(out: &std::path::Path, name: &str) -> PersistentVolume {
    let src = bolt::read_etcd(&fs::read(out).unwrap()).unwrap();
    let key = format!("/registry/persistentvolumes/{name}");
    let kv = src
        .kvs
        .iter()
        .find(|k| k.key == key.as_bytes())
        .unwrap_or_else(|| panic!("{key} not exported"));
    PersistentVolume::decode_from_storage(&kv.value, &storage_opts()).unwrap()
}

/// RC16FA-11-A / 11-B (r11): an adopted `rancher.io/local-path` PV (import
/// keeps the source form and records the original next to it; only the
/// kubelet adopts it, in memory) is rolled back by the real binary only as
/// its recorded original, as an existing directory with `Retain` pinned to
/// one node: `DirectoryOrCreate` becomes `Directory` (listed in the report as
/// a rewrite), a `spec.local` source goes back unchanged, byte for byte
/// (ROLLBACK-PV-LOCAL-SPEC: it fails closed on K3s already; r11 turned it
/// into a hostPath), and `Delete`, a hostPath of another type,
/// a multi-node or partly unpinned affinity and a directory named for another
/// PV or claim refuse the export (nothing written). The report names every
/// rolled-back volume (uid, node, path); an unrelated `hostPath` passes
/// through untouched. Before the fix: stored bytes passed through,
/// `DirectoryOrCreate` and `Delete` included, and any affinity with one
/// hostname value was accepted.
#[test]
fn cli_export_rancher_local_path_pv_only_as_a_pinned_existing_directory() {
    let lp = "/var/lib/rancher/k3s/storage";
    let one = || vec![term("kubernetes.io/hostname", &["node-1"])];
    let mut unrelated = rancher_pv(
        "pv-manual",
        "/srv/manual",
        "Delete",
        Some("DirectoryOrCreate"),
        Vec::new(),
    );
    unrelated.metadata.annotations = None;
    unrelated.spec.storage_class_name = "manual".to_owned();
    unrelated.spec.node_affinity = None;
    let pvs = vec![
        rancher_pv(
            "pvc-r1",
            &format!("{lp}/pvc-r1_default_data"),
            "Retain",
            Some("DirectoryOrCreate"),
            one(),
        ),
        rancher_pv(
            "pvc-r2",
            &format!("{lp}/pvc-r2_default_data"),
            "Retain",
            Some("Directory"),
            // Two ORed terms naming the same node stay pinned.
            vec![
                term("kubernetes.io/hostname", &["node-1"]),
                term("kubernetes.io/hostname", &["node-1"]),
            ],
        ),
        rancher_pv(
            "pvc-r3",
            &format!("{lp}/pvc-r3_default_data"),
            "Retain",
            None,
            vec![term("kubernetes.io/hostname", &["node-2"])],
        ),
        unrelated.clone(),
    ];
    let (ok, out) = export_pvs("rancher-ok", &pvs, &["-o", "json"]);
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let r1 = exported_pv(&out, "pvc-r1");
    let hp = r1.spec.persistent_volume_source.host_path.as_ref().unwrap();
    assert_eq!(hp.path, format!("{lp}/pvc-r1_default_data"));
    assert_eq!(
        hp.type_.as_deref(),
        Some("Directory"),
        "never DirectoryOrCreate"
    );
    assert_eq!(r1.spec.persistent_volume_reclaim_policy, "Retain");
    assert_eq!(r1.metadata.uid, "uid-pvc-r1");
    assert_eq!(r1.spec, {
        let mut want = pvs[0].spec.clone();
        want.persistent_volume_source
            .host_path
            .as_mut()
            .unwrap()
            .type_ = Some("Directory".to_owned());
        want
    });
    let r2 = exported_pv(&out, "pvc-r2");
    assert_eq!(r2.spec, pvs[1].spec);
    let r3 = exported_pv(&out, "pvc-r3");
    assert_eq!(r3.spec, pvs[2].spec, "a local PV goes back as spec.local");
    let db = bolt::read_etcd(&fs::read(&out).unwrap()).unwrap();
    let r3_raw = db
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/persistentvolumes/pvc-r3")
        .unwrap();
    assert_eq!(r3_raw.value, pb(pvs[2].clone()), "byte for byte");
    let manual = exported_pv(&out, "pv-manual");
    assert_eq!(manual.spec, unrelated.spec, "unrelated hostPath untouched");
    let j: Value = serde_json::from_str(ok.stdout.trim()).unwrap();
    let vols = j["rollback_volumes"].as_array().unwrap();
    let names: Vec<&str> = vols.iter().map(|v| v["name"].as_str().unwrap()).collect();
    // The seeded store's RustKube-provisioned local CSI PV is listed too.
    assert_eq!(
        names,
        ["pvc-r1", "pvc-r2", "pvc-r3", "pvc-rk-0"],
        "{}",
        ok.stdout
    );
    assert_eq!(vols[3]["rancher_local_path"], false);
    assert_eq!(vols[0]["uid"], "uid-pvc-r1");
    assert_eq!(vols[0]["node"], "node-1");
    assert_eq!(vols[0]["kind"], "hostPath");
    assert_eq!(vols[0]["path"], format!("{lp}/pvc-r1_default_data"));
    assert_eq!(vols[0]["rancher_local_path"], true);
    assert_eq!(vols[2]["node"], "node-2");
    assert_eq!(vols[2]["kind"], "local");
    assert_eq!(
        j["rewritten_pv_types"],
        serde_json::json!([{"name": "pvc-r1", "from": "DirectoryOrCreate", "to": "Directory"}]),
        "every hostPath type change is listed"
    );
    assert_eq!(vols[3]["kind"], "hostPath");

    // The text report names each volume's directory and its one node.
    let (text, _) = export_pvs("rancher-text", &pvs, &[]);
    assert_eq!(
        text.code, 0,
        "stdout={} stderr={}",
        text.stdout, text.stderr
    );
    assert!(
        text.stdout.contains(&format!(
            "PV pvc-r1 (uid uid-pvc-r1): hostPath {lp}/pvc-r1_default_data (type Directory, \
             Retain) pinned to node node-1"
        )) && text
            .stdout
            .contains("PV pvc-r1: hostPath type DirectoryOrCreate rewritten to Directory")
            && text.stdout.contains(&format!(
                "PV pvc-r3 (uid uid-pvc-r3): local {lp}/pvc-r3_default_data (Retain) pinned to \
             node node-2"
            )),
        "stdout={}",
        text.stdout
    );

    let mut claim_mismatch = rancher_pv(
        "pvc-c1",
        &format!("{lp}/pvc-c1_other_data"),
        "Retain",
        Some("Directory"),
        one(),
    );
    claim_mismatch.metadata.uid = "uid-pvc-c1".to_owned();
    let mut adopted_two = adopted_csi_pv(
        "pvc-a2",
        &format!("{lp}/pvc-a2_default_data"),
        "Retain",
        Some("node-1"),
    );
    adopted_two
        .spec
        .node_affinity
        .as_mut()
        .unwrap()
        .required
        .as_mut()
        .unwrap()
        .node_selector_terms = Some(vec![term("kubernetes.io/hostname", &["node-1", "node-2"])]);
    let refusals: Vec<(&str, PersistentVolume, &str)> = vec![
        (
            "delete",
            rancher_pv(
                "pvc-d1",
                &format!("{lp}/pvc-d1_default_data"),
                "Delete",
                Some("DirectoryOrCreate"),
                one(),
            ),
            "recorded with reclaimPolicy",
        ),
        (
            "two-values",
            rancher_pv(
                "pvc-m1",
                &format!("{lp}/pvc-m1_default_data"),
                "Retain",
                Some("Directory"),
                vec![term("kubernetes.io/hostname", &["node-1", "node-2"])],
            ),
            "ambiguous node affinity",
        ),
        (
            "or-hosts",
            rancher_pv(
                "pvc-o1",
                &format!("{lp}/pvc-o1_default_data"),
                "Retain",
                Some("Directory"),
                vec![
                    term("kubernetes.io/hostname", &["node-1"]),
                    term("kubernetes.io/hostname", &["node-2"]),
                ],
            ),
            "pin both",
        ),
        (
            "or-zone",
            rancher_pv(
                "pvc-z1",
                &format!("{lp}/pvc-z1_default_data"),
                "Retain",
                Some("Directory"),
                vec![
                    term("kubernetes.io/hostname", &["node-1"]),
                    term("topology.kubernetes.io/zone", &["zone-a"]),
                ],
            ),
            "does not pin",
        ),
        (
            "file",
            rancher_pv(
                "pvc-f1",
                &format!("{lp}/pvc-f1_default_data"),
                "Retain",
                Some("File"),
                one(),
            ),
            "only a directory volume",
        ),
        (
            "other-pv-dir",
            rancher_pv(
                "pvc-i1",
                &format!("{lp}/pvc-other_default_data"),
                "Retain",
                Some("Directory"),
                one(),
            ),
            "another volume's directory",
        ),
        (
            "other-claim-dir",
            claim_mismatch,
            "another volume's directory",
        ),
        ("adopted-two-values", adopted_two, "origin local-path"),
    ];
    for (tag, pv, why) in refusals {
        let name = pv.metadata.name.clone();
        // Mandatory: --skip-rejects cannot override it either.
        for (i, extra) in [&["-o", "json"][..], &["--skip-rejects", "-o", "json"][..]]
            .into_iter()
            .enumerate()
        {
            let (refused, out) = export_pvs(
                &format!("rancher-{tag}-{i}"),
                std::slice::from_ref(&pv),
                extra,
            );
            assert_ne!(
                refused.code, 0,
                "{tag} {extra:?}: stdout={}",
                refused.stdout
            );
            assert!(
                refused.stdout.contains(&name) && refused.stdout.contains(why),
                "{tag} {extra:?}: want `{name}` and `{why}`: stdout={}",
                refused.stdout
            );
            assert!(!out.exists(), "{tag}: a refused export writes nothing");
        }
    }
}

/// RC16FA-11 (r11): rollback derives an adopted local-path PV from API state
/// alone: the real binary exports the ORIGINAL object recorded at import
/// while the live PV still is it. A live PV that differs only in status, the
/// ownership-handoff annotation and resourceVersion exports the recorded
/// original byte for byte (a `Directory` hostPath), and no RustKube-internal
/// key reaches K3s. Before (r10): the live PV's own fields were exported.
#[test]
fn cli_export_adopted_pv_as_its_recorded_original() {
    let original = recorded_original();
    let mut handed_off = original.clone();
    handed_off.metadata.annotations.as_mut().unwrap().insert(
        "local.csi.rustkube.io/ownership-handoff".to_owned(),
        "true".to_owned(),
    );
    handed_off.status.phase = "Released".to_owned();
    handed_off.metadata.resource_version = "123".to_owned();
    let (ok, out) = export_pvs_recorded(
        "recorded-ok",
        std::slice::from_ref(&handed_off),
        std::slice::from_ref(&original),
        &["--target-provider", "identity"],
        &["-o", "json"],
    );
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let db = bolt::read_etcd(&fs::read(&out).unwrap()).unwrap();
    let kv = db
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/persistentvolumes/pvc-o")
        .unwrap();
    assert_eq!(
        kv.value,
        pb(original),
        "the recorded original, verbatim"
    );
    let back = PersistentVolume::decode_from_storage(&kv.value, &storage_opts()).unwrap();
    let hp = back.spec.persistent_volume_source.host_path.unwrap();
    assert_eq!(hp.type_.as_deref(), Some("Directory"));
    assert!(
        db.kvs
            .iter()
            .all(|k| !k.key.starts_with(b"/registry/rustkube.internal/")),
        "no RustKube-internal key reaches K3s"
    );
}

/// The unchanged adopted PV every refusal case of
/// [`cli_export_refuses_a_recreated_or_changed_adopted_pv`] starts from.
fn recorded_original() -> PersistentVolume {
    rancher_pv(
        "pvc-o",
        "/var/lib/rancher/k3s/storage/pvc-o_default_data",
        "Retain",
        Some("Directory"),
        vec![term("kubernetes.io/hostname", &["node-1"])],
    )
}

/// RC16FA-11 (r11): a live adopted PV that is no longer the object recorded
/// at import refuses the export (exit 6, nothing written), `--skip-rejects`
/// or not, naming the PV and the field: a same-name PV recreated with a new
/// uid, one bound to a new claim, a changed reclaim policy, and a PV with no
/// record. Before (r10): any live PV of that shape was exported from its own
/// fields, a recreated one included.
#[test]
fn cli_export_refuses_a_recreated_or_changed_adopted_pv() {
    let original = recorded_original();
    let mut recreated = original.clone();
    recreated.metadata.uid = "uid-pvc-o-new".to_owned();
    let mut reclaimed = original.clone();
    reclaimed.spec.persistent_volume_reclaim_policy = "Delete".to_owned();
    let mut reclaimed_record = reclaimed.clone();
    reclaimed_record.spec.persistent_volume_reclaim_policy = "Retain".to_owned();
    let mut rebound = original.clone();
    rebound.spec.claim_ref.as_mut().unwrap().uid = "uid-claim-other".to_owned();
    let cases: Vec<(&str, PersistentVolume, Vec<PersistentVolume>, &str)> = vec![
        (
            "recreated",
            recreated,
            vec![original.clone()],
            "metadata.uid",
        ),
        (
            "rebound",
            rebound,
            vec![original.clone()],
            "spec.claimRef.uid",
        ),
        (
            "reclaim",
            reclaimed,
            vec![reclaimed_record],
            "spec.persistentVolumeReclaimPolicy",
        ),
        (
            "no-record",
            original,
            Vec::new(),
            "has no adoption record",
        ),
    ];
    for (tag, live, records, why) in cases {
        for (i, extra) in [&["-o", "json"][..], &["--skip-rejects", "-o", "json"][..]]
            .into_iter()
            .enumerate()
        {
            let (refused, out) = export_pvs_recorded(
                &format!("recorded-{tag}-{i}"),
                std::slice::from_ref(&live),
                &records,
                &["--target-provider", "identity"],
                extra,
            );
            assert_eq!(
                refused.code, 6,
                "{tag} {extra:?}: stdout={}",
                refused.stdout
            );
            assert!(
                refused.stdout.contains("pvc-o") && refused.stdout.contains(why),
                "{tag} {extra:?}: want `pvc-o` and `{why}`: stdout={}",
                refused.stdout
            );
            assert!(!out.exists(), "{tag}: a refused export writes nothing");
        }
    }
}

/// RC16FA-11-R11-01: the import record decides before any classification of
/// the live PV. An adopted PV with a custom class (`fast-local`, so only its
/// `provisioned-by` annotation made it look adopted) whose live copy lost
/// that annotation, and a same-name replacement with another source, class
/// and uid, both refuse the export (exit 6, nothing written) with
/// `--skip-rejects`, `--force` or both, naming the PV and the field. Before
/// the fix both passed through as stored (the lost-annotation one still
/// `DirectoryOrCreate`).
#[test]
fn cli_export_record_first_covers_a_lost_annotation_and_a_replacement() {
    let mut original = rancher_pv(
        "pvc-o",
        "/var/lib/rancher/k3s/storage/pvc-o_default_data",
        "Retain",
        Some("DirectoryOrCreate"),
        vec![term("kubernetes.io/hostname", &["node-1"])],
    );
    original.spec.storage_class_name = "fast-local".to_owned();
    let mut lost = original.clone();
    lost.metadata.annotations = None;
    let mut replaced = lost.clone();
    replaced.metadata.uid = "uid-pvc-o-new".to_owned();
    replaced.spec.storage_class_name = "manual".to_owned();
    replaced.spec.persistent_volume_source.host_path =
        Some(Box::new(rk_api_core::HostPathVolumeSource {
            path: "/srv/elsewhere".to_owned(),
            type_: Some("DirectoryOrCreate".to_owned()),
        }));
    for (tag, live, why) in [
        ("lost-annotation", lost, "metadata.annotations"),
        ("replaced", replaced, "metadata.uid"),
    ] {
        for (i, extra) in [
            &["-o", "json"][..],
            &["--skip-rejects", "-o", "json"][..],
            &["--force", "--skip-rejects", "-o", "json"][..],
        ]
        .into_iter()
        .enumerate()
        {
            let (refused, out) = export_pvs_recorded(
                &format!("record-first-{tag}-{i}"),
                std::slice::from_ref(&live),
                std::slice::from_ref(&original),
                &["--target-provider", "identity"],
                extra,
            );
            assert_eq!(
                refused.code, 6,
                "{tag} {extra:?}: stdout={}",
                refused.stdout
            );
            assert!(
                refused.stdout.contains("pvc-o") && refused.stdout.contains(why),
                "{tag} {extra:?}: want `pvc-o` and `{why}`: stdout={}",
                refused.stdout
            );
            assert!(!out.exists(), "{tag}: a refused export writes nothing");
        }
    }
}

/// Every file, directory and link under `dir` whose name starts with `stem`
/// (recursively), with its bytes or link target: the published state of one
/// export destination.
fn published_state(dir: &std::path::Path, stem: &str) -> BTreeMap<String, Vec<u8>> {
    fn walk(p: &std::path::Path, rel: String, out: &mut BTreeMap<String, Vec<u8>>) {
        let md = fs::symlink_metadata(p).unwrap();
        if md.file_type().is_symlink() {
            let t = fs::read_link(p).unwrap();
            out.insert(rel, format!("-> {}", t.display()).into_bytes());
        } else if md.is_dir() {
            out.insert(format!("{rel}/"), Vec::new());
            for e in fs::read_dir(p).unwrap() {
                let e = e.unwrap();
                let name = e.file_name().into_string().unwrap();
                walk(&e.path(), format!("{rel}/{name}"), out);
            }
        } else {
            out.insert(rel, fs::read(p).unwrap());
        }
    }
    let mut out = BTreeMap::new();
    for e in fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().into_string().unwrap();
        if name.starts_with(stem) {
            walk(&e.path(), name, &mut out);
        }
    }
    out
}

/// RC16FA-11-F (r11): the rollback export is one all-or-nothing pass. After
/// a good pair is published, an export of a store whose adopted PV was
/// recreated (new uid) is refused (exit 6) and leaves the published pair
/// byte-identical (every generation, link and manifest), with `--force`,
/// `--skip-rejects` or both, as does one whose adopted PV (custom class)
/// only lost its provisioned-by annotation (RC16FA-11-R11-01); and in the
/// recovery state (a database link without its manifest) the refused export
/// touches nothing, so `verify-export --finish-publication` still completes
/// the good pair.
#[test]
fn cli_refused_export_leaves_the_published_pair_byte_identical() {
    let root = test_dir("export-rc16fa11-f");
    let (src_dir, kek) = seed_store_with_kms(&root);
    let lp = "/var/lib/rancher/k3s/storage";
    let mut original = rancher_pv(
        "pvc-f",
        &format!("{lp}/pvc-f_default_data"),
        "Retain",
        Some("DirectoryOrCreate"),
        vec![term("kubernetes.io/hostname", &["node-1"])],
    );
    // A custom class: only the provisioned-by annotation marks it adopted.
    original.spec.storage_class_name = "fast-local".to_owned();
    let pv_key = "/registry/persistentvolumes/pvc-f";
    let rec = rustkube::migrate::adopted_pv::AdoptedPvRecord::new(&original, &pb(original.clone()));
    let store = open(&src_dir);
    put(&store, pv_key, pb(original.clone()));
    put(
        &store,
        core::str::from_utf8(&rec.key()).unwrap(),
        rec.to_json(),
    );
    store.shutdown();
    let save = |tag: &str| {
        let rksnap = root.join(format!("{tag}.rksnap"));
        let o = cli(&[
            "ctl",
            "snapshot",
            "save",
            s(&rksnap),
            "--data-dir",
            s(&src_dir),
            SAVE_FLAGS[0],
            SAVE_FLAGS[1],
            SAVE_FLAGS[2],
        ]);
        assert_eq!(o.code, 0, "save {tag}: {o:?}");
        rksnap
    };
    let pair = root.join("pair.db");
    let export = |rksnap: &std::path::Path, extra: &[&str]| {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(rksnap),
            "--out",
            s(&pair),
            "--kms-key-file",
            s(&kek),
            "--target-provider",
            "identity",
            "-o",
            "json",
        ];
        args.extend_from_slice(extra);
        bin(&args, None)
    };
    let verify = || {
        let v = bin(&["migrate", "verify-export", s(&pair), "-o", "json"], None);
        assert_eq!(v.code, 0, "verify: {} {}", v.stdout, v.stderr);
    };

    let good = save("good");
    let r = export(&good, &[]);
    assert_eq!(r.code, 0, "good: {} {}", r.stdout, r.stderr);
    verify();
    let published = published_state(&root, "pair.db");
    assert!(published.len() >= 4, "{:?}", published.keys());

    // The PV recreated under the same name with a new uid.
    let mut recreated = original.clone();
    recreated.metadata.uid = "uid-pvc-f-new".to_owned();
    let store = open(&src_dir);
    put(&store, pv_key, pb(recreated));
    store.shutdown();
    let bad = save("bad");
    for extra in [
        &["--force"][..],
        &["--force", "--skip-rejects"][..],
        &[][..],
        &["--skip-rejects"][..],
    ] {
        let r = export(&bad, extra);
        assert_eq!(r.code, 6, "{extra:?}: {}", r.stdout);
        assert!(
            r.stdout.contains("pvc-f") && r.stdout.contains("metadata.uid"),
            "{extra:?}: {}",
            r.stdout
        );
        assert_eq!(
            published_state(&root, "pair.db"),
            published,
            "{extra:?}: the published pair is byte-identical"
        );
        verify();
    }

    // RC16FA-11-R11-01: the same PV with its provisioned-by annotation
    // removed (uid unchanged) is refused just the same, under every override.
    let mut lost = original;
    lost.metadata.annotations = None;
    let store = open(&src_dir);
    put(&store, pv_key, pb(lost));
    store.shutdown();
    let lost_snap = save("lost");
    for extra in [
        &["--force"][..],
        &["--force", "--skip-rejects"][..],
        &[][..],
        &["--skip-rejects"][..],
    ] {
        let r = export(&lost_snap, extra);
        assert_eq!(r.code, 6, "lost {extra:?}: {}", r.stdout);
        assert!(
            r.stdout.contains("pvc-f") && r.stdout.contains("metadata.annotations"),
            "lost {extra:?}: {}",
            r.stdout
        );
        assert_eq!(
            published_state(&root, "pair.db"),
            published,
            "lost {extra:?}: the published pair is byte-identical"
        );
        verify();
    }

    // Recovery state: the database link without its manifest link.
    let man = root.join("pair.db.manifest.json");
    fs::remove_file(&man).unwrap();
    let interrupted = published_state(&root, "pair.db");
    let r = export(&bad, &["--force"]);
    assert_eq!(r.code, 6, "recovery: {}", r.stdout);
    assert_eq!(
        published_state(&root, "pair.db"),
        interrupted,
        "the refused export touches nothing in recovery"
    );
    let fin = bin(
        &["migrate", "verify-export", s(&pair), "--finish-publication"],
        None,
    );
    assert_eq!(fin.code, 0, "finish: {} {}", fin.stdout, fin.stderr);
    assert_eq!(
        published_state(&root, "pair.db"),
        published,
        "finishing restores exactly the good pair"
    );
    verify();
}

/// RC16FA-11-E (r11): the PV set a rollback checks is the verified snapshot's
/// own, whatever the target encryption covers. With a wildcard (`*.*`)
/// aescbc target the real binary still refuses an adopted PV without its
/// record (exit 6, nothing written, `--skip-rejects` or not), and with its
/// record exports the original as a `Directory` hostPath, encrypted under the
/// configured key (decrypted here independently).
#[test]
fn cli_export_wildcard_encryption_never_hides_a_local_pv() {
    let root = test_dir("export-rc16fa11-wildcard-cfg");
    let cfg = root.join("encryption-config.json");
    let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    fs::write(
        &cfg,
        serde_json::json!({
            "apiVersion": "apiserver.config.k8s.io/v1",
            "kind": "EncryptionConfiguration",
            "resources": [{
                "resources": ["*.*"],
                "providers": [
                    { "aescbc": { "keys": [{ "name": "k1", "secret": b64_32 }] } },
                    { "identity": {} }
                ]
            }]
        })
        .to_string(),
    )
    .unwrap();
    fs::set_permissions(&cfg, fs::Permissions::from_mode(0o600)).unwrap();
    let target = ["--k3s-encryption-config", s(&cfg)];
    let lp = "/var/lib/rancher/k3s/storage";
    let pv = rancher_pv(
        "pvc-w",
        &format!("{lp}/pvc-w_default_data"),
        "Retain",
        Some("DirectoryOrCreate"),
        vec![term("kubernetes.io/hostname", &["node-1"])],
    );
    for (i, extra) in [&["-o", "json"][..], &["--skip-rejects", "-o", "json"][..]]
        .into_iter()
        .enumerate()
    {
        let (refused, out) = export_pvs_recorded(
            &format!("wildcard-missing-{i}"),
            std::slice::from_ref(&pv),
            &[],
            &target,
            extra,
        );
        assert_eq!(refused.code, 6, "{extra:?}: stdout={}", refused.stdout);
        assert!(
            refused.stdout.contains("pvc-w") && refused.stdout.contains("has no adoption record"),
            "{extra:?}: stdout={}",
            refused.stdout
        );
        assert!(!out.exists(), "a refused export writes nothing");
    }
    let (ok, out) = export_pvs_recorded(
        "wildcard-ok",
        std::slice::from_ref(&pv),
        std::slice::from_ref(&pv),
        &target,
        &["-o", "json"],
    );
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let db = bolt::read_etcd(&fs::read(&out).unwrap()).unwrap();
    let stored = &db
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/persistentvolumes/pvc-w")
        .unwrap()
        .value;
    let body = stored
        .strip_prefix(b"k8s:enc:aescbc:v1:k1:")
        .expect("the PV is encrypted under the wildcard rule");
    let plain = independent_cbc_decrypt(
        b"0123456789abcdef0123456789abcdef",
        &body[..16],
        &body[16..],
        &root,
    );
    let got = PersistentVolume::decode_from_storage(&plain, &storage_opts()).unwrap();
    let hp = got
        .spec
        .persistent_volume_source
        .host_path
        .as_ref()
        .unwrap();
    assert_eq!(hp.type_.as_deref(), Some("Directory"));
    assert_eq!(got.metadata.uid, "uid-pvc-w");
}

/// RC16FA-11-C: every built-in `local.csi.rustkube.io` volume the real binary
/// converts to a node-local path (provisioned, or with no `origin` at all,
/// not only adopted ones) needs a hostname affinity pinning exactly one node:
/// a missing affinity, a multi-value hostname and an ORed alternative term
/// each refuse the export, `--skip-rejects` or not, and nothing is written.
/// `hostPath` and external CSI PVs without any affinity still pass through
/// unchanged. Before the fix: a provisioned or origin-less volume with any of
/// those selectors exported as an unmarked `local` PV K3s could mount on a
/// node without its data. Since r11 every one goes out as a `Directory`
/// hostPath.
#[test]
fn cli_export_every_local_csi_volume_needs_a_single_node_pin() {
    let csi_pv = |name: &str, origin: Option<&str>, terms: Option<Vec<NodeSelectorTerm>>| {
        let mut pv = adopted_csi_pv(
            name,
            &format!("/var/lib/rustkube/csi-local/volumes/{name}"),
            "Delete",
            None,
        );
        let csi = pv.spec.persistent_volume_source.csi.as_mut().unwrap();
        let attrs = csi.volume_attributes.as_mut().unwrap();
        match origin {
            Some(o) => attrs.insert("local.csi.rustkube.io/origin".to_owned(), o.to_owned()),
            None => attrs.remove("local.csi.rustkube.io/origin"),
        };
        pv.spec.storage_class_name = "rustkube-local".to_owned();
        pv.spec.node_affinity = terms.map(|t| {
            Box::new(VolumeNodeAffinity {
                required: Some(Box::new(NodeSelector {
                    node_selector_terms: Some(t),
                })),
            })
        });
        pv
    };
    let host = "kubernetes.io/hostname";
    let selectors: Vec<(&str, Option<Vec<NodeSelectorTerm>>, &str)> = vec![
        (
            "missing",
            None,
            "has no kubernetes.io/hostname node affinity",
        ),
        (
            "multi-value",
            Some(vec![term(host, &["node-1", "node-2"])]),
            "ambiguous node affinity",
        ),
        (
            "alt-term",
            Some(vec![
                term(host, &["node-1"]),
                term("topology.kubernetes.io/zone", &["zone-a"]),
            ]),
            "does not pin",
        ),
    ];
    for origin in [Some("provisioned"), None] {
        for (sel, terms, why) in &selectors {
            let name = format!("pvc-{}-{sel}", origin.unwrap_or("none"));
            let pv = csi_pv(&name, origin, terms.clone());
            for (i, extra) in [&["-o", "json"][..], &["--skip-rejects", "-o", "json"][..]]
                .into_iter()
                .enumerate()
            {
                let tag = format!("11c-{name}-{i}");
                let (refused, out) = export_pvs(&tag, std::slice::from_ref(&pv), extra);
                assert_eq!(refused.code, 6, "{tag}: stdout={}", refused.stdout);
                assert!(
                    refused.stdout.contains(&name)
                        && refused.stdout.contains(why)
                        && refused.stdout.contains("as a hostPath"),
                    "{tag}: want `{name}` and `{why}`: stdout={}",
                    refused.stdout
                );
                assert!(!out.exists(), "{tag}: a refused export writes nothing");
            }
        }
    }

    // A provisioned volume with one pin still exports (as a `Directory`
    // hostPath, Retain).
    let good = csi_pv(
        "pvc-prov-ok",
        Some("provisioned"),
        Some(vec![term(host, &["node-3"])]),
    );
    // hostPath and external CSI without any affinity pass through untouched.
    let mut manual = rancher_pv(
        "pv-hp",
        "/srv/hp",
        "Delete",
        Some("DirectoryOrCreate"),
        Vec::new(),
    );
    manual.metadata.annotations = None;
    manual.spec.storage_class_name = "manual".to_owned();
    manual.spec.node_affinity = None;
    let mut external = csi_pv("pv-ext", None, None);
    external
        .spec
        .persistent_volume_source
        .csi
        .as_mut()
        .unwrap()
        .driver = "seaweedfs-csi-driver".to_owned();
    let (ok, out) = export_pvs(
        "11c-pass",
        &[good, manual.clone(), external.clone()],
        &["-o", "json"],
    );
    assert_eq!(ok.code, 0, "stdout={} stderr={}", ok.stdout, ok.stderr);
    let prov = exported_pv(&out, "pvc-prov-ok");
    let hp = prov
        .spec
        .persistent_volume_source
        .host_path
        .as_ref()
        .unwrap();
    assert_eq!(hp.path, "/var/lib/rustkube/csi-local/volumes/pvc-prov-ok");
    assert_eq!(hp.type_.as_deref(), Some("Directory"));
    assert!(prov.spec.persistent_volume_source.local.is_none());
    assert_eq!(prov.spec.persistent_volume_reclaim_policy, "Retain");
    assert_eq!(exported_pv(&out, "pv-hp").spec, manual.spec);
    assert_eq!(exported_pv(&out, "pv-ext").spec, external.spec);
}

// Exercise real publication, including the links and every retained generation.
fn assert_reverse_refusal(tag: &str, key: &str, value: Vec<u8>, reason: &str) {
    let root = test_dir(tag);
    let (dir, kek) = seed_store_with_kms(&root);
    let pair = root.join("pair.db");
    let save = |name: &str| {
        let snap = root.join(name);
        let saved = cli(&[
            "ctl",
            "snapshot",
            "save",
            s(&snap),
            "--data-dir",
            s(&dir),
            SAVE_FLAGS[0],
            SAVE_FLAGS[1],
            SAVE_FLAGS[2],
        ]);
        assert_eq!(saved.code, 0, "{saved:?}");
        snap
    };
    let export = |snap: &std::path::Path, more: &[&str]| {
        let mut args = vec![
            "migrate",
            "export-snapshot",
            "--fence-rev",
            "1",
            s(snap),
            "--out",
            s(&pair),
            "--kms-key-file",
            s(&kek),
            "--target-provider",
            "identity",
            "-o",
            "json",
        ];
        args.extend_from_slice(more);
        bin(&args, None)
    };
    let good = export(&save("good.rksnap"), &[]);
    assert_eq!(good.code, 0, "{good:?}");
    let published = published_state(&root, "pair.db");
    assert!(published.len() >= 4);
    let store = open(&dir);
    put(&store, key, value);
    store.shutdown();
    let bad = save("bad.rksnap");
    for more in [
        &["--force", "--skip-rejects"][..],
        &[],
        &["--force"],
        &["--skip-rejects"],
    ] {
        let r = export(&bad, more);
        assert_eq!(
            r.code, 6,
            "{tag} must refuse incompatible rollback {more:?}"
        );
        let report = format!("{} {}", r.stdout, r.stderr);
        assert!(
            report.contains(key.rsplit('/').next().unwrap()) && report.contains(reason),
            "{report}"
        );
        assert!(!report.contains("inert-example"));
        assert_eq!(published_state(&root, "pair.db"), published);
    }
}

#[test]
fn r12_reverse_pv_handle_must_survive_reimport() {
    let mut pv = adopted_csi_pv(
        "pvc-a",
        "/var/lib/rustkube/csi-local/volumes/pvc-a",
        "Delete",
        Some("node-1"),
    );
    pv.spec.storage_class_name = "rustkube-local".to_owned();
    pv.spec
        .persistent_volume_source
        .csi
        .as_mut()
        .unwrap()
        .volume_attributes
        .as_mut()
        .unwrap()
        .insert(
            "local.csi.rustkube.io/origin".to_owned(),
            "provisioned".to_owned(),
        );
    pv.metadata.name = "pv-alias".to_owned();
    assert_reverse_refusal(
        "r12-pv-alias",
        "/registry/persistentvolumes/pv-alias",
        pb(pv),
        "volume handle",
    );
}

#[test]
fn r12_reverse_legacy_token_blocks_publication() {
    for (tag, immutable, strings) in [
        ("mutable", false, false),
        ("immutable", true, false),
        ("strings", false, true),
    ] {
        let mut secret = Secret::default();
        secret.metadata.name = "runner-token".to_owned();
        secret.metadata.namespace = "default".to_owned();
        secret.metadata.uid = "uid-runner-token".to_owned();
        secret.type_ = "kubernetes.io/service-account-token".to_owned();
        secret.immutable = Some(immutable);
        if strings {
            secret.string_data = Some(BTreeMap::from([(
                "token".to_owned(),
                "inert-example".to_owned(),
            )]));
        } else {
            secret.data = Some(BTreeMap::from([(
                "token".to_owned(),
                Some(b"inert-example".to_vec()),
            )]));
        }
        assert_reverse_refusal(
            &format!("r12-legacy-{tag}"),
            "/registry/secrets/default/runner-token",
            pb(secret),
            "roll out",
        );
    }
}
