// BCE: unit test module only (`#[cfg(test)]`); never compiled into shipped binaries.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

use bytes::Bytes;
use rk_api_certificates::{ClusterTrustBundle, ClusterTrustBundleSpec, certificates_v1beta1};
use rk_api_core::{
    CSIPersistentVolumeSource, ConfigMap, Event, HostPathVolumeSource, NodeSelector,
    NodeSelectorRequirement, NodeSelectorTerm, ObjectReference, PersistentVolume,
    PersistentVolumeSource, PersistentVolumeSpec, Secret, VolumeNodeAffinity,
};
use rk_api_meta::{ObjectMeta, OwnerReference, TypeMeta};
use rk_apiserver::ApiKind;
use rk_apiserver::kind::types::{
    CustomResourceDefinition, HorizontalPodAutoscaler, HorizontalPodAutoscalerV2,
};
use rk_raft_store_snapshot::{
    InventoryBuilder, SnapshotHeader, SnapshotWriter, SourceIdentity, SourceKind,
};
use rk_store_api::{INITIAL_REVISION, KvEntry, Revision};

use super::*;
use crate::migrate::export_bolt::SHA_TRAILER_LEN;
use crate::migrate::export_convert::{
    LOCAL_CSI_DRIVER, LOCAL_CSI_FINALIZER, LOCAL_CSI_PATH_ATTR, LOCAL_PATH_PROVISIONER,
    PROVISIONED_BY_ANNOTATION, storage_opts,
};

fn pb<K: ApiKind>(mut obj: K) -> Vec<u8> {
    obj.stamp_type_meta();
    let mut out = Vec::new();
    obj.encode_for_storage(&mut out).unwrap();
    out
}

fn make_rksnap(entries: Vec<KvEntry>, head: u64, compacted: u64) -> Vec<u8> {
    make_rksnap_ttl(entries, &[], head, compacted)
}

/// [`make_rksnap`] with archived lease TTLs (`(key, ttl_secs)`).
fn make_rksnap_ttl(
    mut entries: Vec<KvEntry>,
    ttls: &[(&str, u32)],
    head: u64,
    compacted: u64,
) -> Vec<u8> {
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    let mut inv = InventoryBuilder::default();
    let mut val_bytes = 0u64;
    for e in &entries {
        inv.observe(&e.key, &e.value);
        val_bytes += e.value.len() as u64;
    }
    let header = SnapshotHeader {
        format_version: rk_raft_store_snapshot::FORMAT_VERSION,
        created_unix_secs: 1_700_000_000,
        head_rev: Revision(head),
        compacted_rev: Revision(compacted),
        source_term: 1,
        source_applied_index: 5,
        key_count: entries.len() as u64,
        value_bytes: val_bytes,
        source: SourceKind::DataDir,
        identity: SourceIdentity::default(),
        tool: "test".to_owned(),
        inventory: inv.finish(),
    };
    let mut buf = Vec::new();
    let mut w = SnapshotWriter::begin(&mut buf, &header).unwrap();
    for e in &entries {
        let ttl = ttls
            .iter()
            .find(|(k, _)| k.as_bytes() == &e.key[..])
            .map(|&(_, t)| t);
        w.push(e, ttl).unwrap();
    }
    w.finish().unwrap();
    buf
}

fn kv(key: &str, value: Vec<u8>, rev: u64) -> KvEntry {
    KvEntry {
        key: Bytes::from(key.to_owned()),
        value: Bytes::from(value),
        create_rev: Revision(rev),
        mod_rev: Revision(rev),
        version: 1,
    }
}

/// ROLLBACK-RESIDUE-CSINODE. Exercise the planner, then decode the CSINode
/// from the exported bbolt snapshot.
mod csinode {
    use rk_api_meta::FieldsV1;
    use rk_apiserver::kind::types::CSINode;
    use serde_json::json;

    use super::*;
    use crate::migrate::{export_cli, import_baseline};

    const KEY: &str = "/registry/csinodes/node-a";
    const LOCAL: &str = r#"k:{"name":"local.csi.rustkube.io"}"#;
    const EXTERNAL: &str = r#"k:{"name":"other.example.org"}"#;

    fn driver() -> Value {
        json!({"name": LOCAL_CSI_DRIVER, "nodeID": "node-a", "topologyKeys": ["example.org/zone"]})
    }

    fn manager(name: &str, fields: Value) -> Value {
        let mut entry = json!({
            "manager": name, "operation": "Update", "apiVersion": "storage.k8s.io/v1",
            "time": "2026-01-02T03:04:05Z", "fieldsType": "FieldsV1"
        });
        entry["fieldsV1"] = fields;
        entry
    }

    fn local_manager() -> Value {
        manager(
            "local",
            json!({"f:spec": {"f:drivers": {(LOCAL): {".": {}, "f:nodeID": {}}}}}),
        )
    }

    fn node(drivers: Value, managers: Value) -> Value {
        let mut obj = json!({
            "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
            "metadata": {
                "name": "node-a", "uid": "uid-csinode", "generation": 7,
                "ownerReferences": [{"apiVersion": "v1", "kind": "Node",
                    "name": "node-a", "uid": "uid-node", "controller": true}],
                "labels": {"example.org/keep": "yes"}, "finalizers": ["example.org/hold"]
            },
            "spec": {},
            "status": {"storageHealth": [{"name": "other.example.org"}]}
        });
        obj["metadata"]["managedFields"] = managers;
        obj["spec"]["drivers"] = drivers;
        obj
    }

    fn typed(obj: &Value) -> CSINode {
        decode_typed::<CSINode>(&serde_json::to_vec(obj).unwrap())
            .unwrap()
            .0
    }

    fn plan(raw: Vec<u8>) -> ExportPlan {
        let rev = INITIAL_REVISION + 1;
        let src = read_rksnap_bytes(&make_rksnap(vec![kv(KEY, raw, rev)], rev, 0)).unwrap();
        plan_export(&src, &[], &mut SecretPolicy::NoTarget)
    }

    fn exported(raw: Vec<u8>) -> CSINode {
        let exp = encode_and_verify(plan(raw), false).unwrap();
        let back = bolt::read_etcd(&exp.bytes).unwrap();
        assert_eq!(back.kvs.len(), 1);
        let kv = &back.kvs[0];
        assert_eq!(kv.key, KEY.as_bytes());
        assert_eq!(
            (kv.create_rev, kv.mod_rev, kv.version),
            (INITIAL_REVISION + 1, INITIAL_REVISION + 1, 1)
        );
        CSINode::decode_from_storage(&kv.value, &storage_opts()).unwrap()
    }

    #[test]
    fn mixed_drivers_and_managers_keep_every_other_field_and_owner() {
        let a = json!({"name": "other.example.org", "nodeID": "external-id",
            "topologyKeys": ["region", "rack"], "allocatable": {"count": 17}});
        let b = json!({"name": "local.csi.rustkube.io.example.org", "nodeID": LOCAL_CSI_DRIVER});
        let keep = json!({"f:metadata": {"f:labels": {"f:example.org/keep": {}}}});
        let mut mixed = keep.clone();
        mixed["f:spec"] = json!({"f:drivers": {
            (LOCAL): {"f:nodeID": {}}, (EXTERNAL): {".": {}, "f:allocatable": {"f:count": {}}}
        }});
        let mut label = keep.clone();
        label["f:spec"] = json!({"f:drivers": {(LOCAL): {}}});
        let parent = json!({"f:spec": {"f:drivers": {".": {}, (LOCAL): {}}}});
        let unrelated = manager(
            "other",
            json!({
                "f:status": {"f:drivers": {(LOCAL): {}}},
                "f:spec": {"f:drivers": {
                    "k:{\"name\":\"local.csi.rustkube.io.example.org\"}": {},
                    "k:{\"name\":\"local.csi.rustkube.io\",\"other\":true}": {}
                }}
            }),
        );
        let source = node(
            json!([a, driver(), b]),
            json!([
                manager("mixed", mixed),
                local_manager(),
                manager("label", label),
                manager("parent", parent),
                manager("empty-before-export", json!({})),
                unrelated
            ]),
        );
        let expected = node(
            json!([a, b]),
            json!([
                manager(
                    "mixed",
                    json!({
                        "f:metadata": keep["f:metadata"],
                        "f:spec": {"f:drivers": {(EXTERNAL): {".": {}, "f:allocatable": {"f:count": {}}}}}
                    })
                ),
                manager("label", keep),
                manager("parent", json!({"f:spec": {"f:drivers": {".": {}}}})),
                manager("empty-before-export", json!({})),
                unrelated
            ]),
        );
        let got = exported(pb(typed(&source)));
        let expected = typed(&expected);
        assert_eq!(got.spec, expected.spec);
        assert_eq!(got, expected);
        let cleaned = pb(got);
        let again = plan(cleaned.clone());
        assert!(again.report.rejects.is_empty());
        assert_eq!(again.kvs.len(), 1);
        assert_eq!(again.kvs[0].value, cleaned);
    }

    #[test]
    fn sole_driver_becomes_k3s_null_and_sole_manager_disappears() {
        let raw = serde_json::to_vec(&node(json!([driver()]), json!([local_manager()]))).unwrap();
        let got = exported(raw);
        assert_eq!(got, typed(&node(Value::Null, json!([]))));
        let mut bytes = Vec::new();
        rk_wire::encode_json(&got, &mut bytes).unwrap();
        let json: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["spec"].get("drivers"), Some(&Value::Null));
        assert!(json["metadata"].get("managedFields").is_none());
        assert!(!String::from_utf8(bytes).unwrap().contains(LOCAL_CSI_DRIVER));
    }

    #[test]
    fn stale_ownership_is_cleaned_even_after_the_driver_has_gone() {
        let drivers = json!([{"name": "other.example.org", "nodeID": "ext"}]);
        let owner = manager("other", json!({"f:spec": {"f:drivers": {(EXTERNAL): {}}}}));
        let stale = manager(
            "old",
            json!({"f:spec": {"f:drivers": {
                "k:{ \"name\" : \"local.csi.rustkube.\\u0069o\" }": {}
            }}}),
        );
        let raw = pb(typed(&node(drivers.clone(), json!([stale, owner]))));
        assert_eq!(exported(raw), typed(&node(drivers, json!([owner]))));
    }

    #[test]
    fn unrelated_nodes_and_existing_import_baseline_pass_through() {
        check_external_node(TrustChange::OperatorOnly);
        check_external_node(TrustChange::Unproven);
        check_external_node(TrustChange::Published);
    }

    #[derive(Clone, Copy)]
    enum TrustChange {
        OperatorOnly,
        Unproven,
        Published,
    }

    fn check_external_node(change: TrustChange) {
        use rk_apiserver::pipeline::publication;
        let mut external = typed(&node(
            json!([{"name": "other.example.org", "nodeID": LOCAL_CSI_DRIVER}]),
            json!([manager("keep", json!({}))]),
        ));
        external.metadata.managed_fields[0].fields_v1 = Some(FieldsV1::new(
            br#"{ "f:spec": { "f:drivers": {} } }"#.to_vec(),
        ));
        let node_raw = decode_typed::<rk_api_core::Node>(&serde_json::to_vec(&json!({
            "apiVersion": "v1", "kind": "Node", "metadata": {"name": "node-a", "uid": "uid-node"},
            "status": {"volumesInUse": [LOCAL_CSI_DRIVER]}
        })).unwrap()).unwrap().1.value;
        // The publisher owns client-ca-file. The operator's adjacent field
        // must survive both an unchanged publisher and an approved reversal.
        let cm = |source: &str, ca: &str| ConfigMap {
            metadata: ObjectMeta {
                name: "extension-apiserver-authentication".to_owned(),
                namespace: "kube-system".to_owned(),
                uid: "cm-uid".to_owned(),
                ..ObjectMeta::default()
            },
            data: Some(BTreeMap::from([
                ("source".to_owned(), source.to_owned()),
                ("client-ca-file".to_owned(), ca.to_owned()),
            ])),
            ..ConfigMap::default()
        };
        let trust = import_baseline::EXTENSION_AUTH_KEY;
        let base = cm("baseline", "imported");
        let desired = cm("live", "imported");
        let live = if matches!(change, TrustChange::OperatorOnly) {
            desired.clone()
        } else {
            cm("live", "updated")
        };
        let rev = INITIAL_REVISION;
        let mut entries = vec![
            kv(KEY, pb(external.clone()), rev + 1),
            kv("/registry/minions/node-a", node_raw.clone(), rev + 2),
            kv(trust, pb(live.clone()), rev + 3),
            kv(
                &import_baseline::record_key(trust).unwrap(),
                pb(base.clone()),
                rev + 4,
            ),
            kv(
                import_baseline::BASELINE_COMPLETE_KEY,
                import_baseline::BASELINE_FORMAT.to_vec(),
                rev + 5,
            ),
        ];
        if matches!(change, TrustChange::Published) {
            entries.push(kv(
                &publication::key(&live),
                publication::record(Some(&base), &live, None),
                rev + 6,
            ));
        }
        let src = read_rksnap_bytes(&make_rksnap(entries, rev + 6, 0)).unwrap();
        let plan = plan_export(&src, &[], &mut SecretPolicy::NoTarget);
        assert!(plan.report.import_baseline);
        assert!(plan.report.rbac_restored.is_empty());
        match change {
            TrustChange::Unproven => {
                assert_eq!(plan.report.rejects.len(), 1);
                assert!(
                    plan.report.rejects[0]
                        .reason
                        .contains("unproven extension authentication changes")
                );
                assert_eq!(
                    encode_and_verify(plan, true).unwrap_err().kind(),
                    ErrorKind::Rejected
                );
                return;
            }
            TrustChange::Published => assert_eq!(plan.report.configmaps_rewritten, [trust]),
            TrustChange::OperatorOnly => assert!(plan.report.configmaps_rewritten.is_empty()),
        }
        assert!(plan.report.residue_dropped.is_empty());
        let exp = encode_and_verify(plan, false).unwrap();
        let back = bolt::read_etcd(&exp.bytes).unwrap();
        assert_eq!(back.kvs.len(), 3);
        let stored = |key: &str| {
            &back
                .kvs
                .iter()
                .find(|kv| kv.key == key.as_bytes())
                .unwrap()
                .value
        };
        assert_eq!(stored(KEY), &pb(external));
        assert_eq!(stored("/registry/minions/node-a"), &node_raw);
        assert_eq!(stored(trust), &pb(desired));
    }

    #[test]
    fn reports_each_affected_csinode_once_in_json_and_text() {
        let dir = tempfile::tempdir().unwrap();
        let input = dir.path().join("export.rksnap");
        let mut entries = Vec::new();
        for (i, name) in ["node-c", "node-b", "node-a"].iter().enumerate() {
            let mut obj = if *name == "node-b" {
                node(Value::Null, json!([]))
            } else {
                node(json!([driver()]), json!([local_manager()]))
            };
            obj["metadata"]["name"] = json!(name);
            obj["metadata"]["uid"] = json!(format!("uid-{name}"));
            entries.push(kv(
                &format!("/registry/csinodes/{name}"),
                pb(typed(&obj)),
                INITIAL_REVISION + 1 + i as u64,
            ));
        }
        std::fs::write(&input, make_rksnap(entries, INITIAL_REVISION + 3, 0)).unwrap();
        let run = |format: &str| {
            let args = [
                input.to_str().unwrap(),
                "--fence-rev",
                "1",
                "--dry-run",
                "-o",
                format,
            ]
            .map(str::to_owned);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            assert_eq!(
                export_cli::run_export(&args, &mut out, &mut err),
                0,
                "{out:?} {err:?}"
            );
            assert!(err.is_empty());
            String::from_utf8(out).unwrap()
        };
        let report: Value = serde_json::from_str(&run("json")).unwrap();
        assert_eq!(
            report["csinode_drivers_stripped"],
            json!(["node-a", "node-c"])
        );
        assert_eq!(report["resources"]["csinodes.storage.k8s.io"], 3);
        assert_eq!(report["skipped"], 0);
        assert_eq!(report["residue_dropped"], json!([]));
        let text = run("text");
        for name in ["node-a", "node-c"] {
            assert_eq!(
                text.lines()
                    .filter(|l| l.contains(name) && l.contains(LOCAL_CSI_DRIVER))
                    .count(),
                1
            );
        }
        assert!(!text.contains("node-b"));
    }

    #[test]
    fn malformed_ownership_cannot_silently_lose_a_csinode() {
        for bad in [
            "{",
            r#"{"f:spec":{"f:drivers":[]}}"#,
            r#"{"f:spec":{"f:drivers":{"k:{\"name\":\"local.csi.rustkube.io\"}":7}}}"#,
            r#"{"f:spec":{},"f:spec":{"f:drivers":{}}}"#,
            r#"{"f:spec":{"f:drivers":{"k:not-json":{}}}}"#,
            r#"{"f:spec":{"f:drivers":{"k:{\"name\":\"other\",\"name\":\"local.csi.rustkube.io\"}":{}}}}"#,
        ] {
            let mut source = typed(&node(json!([driver()]), json!([local_manager()])));
            source.metadata.managed_fields[0].fields_v1 =
                Some(FieldsV1::new(bad.as_bytes().to_vec()));
            let plan = plan(pb(source));
            assert_eq!(plan.report.rejects.len(), 1, "{bad}");
            assert!(plan.report.rejects[0].reason.contains("managedFields"));
            assert_eq!(
                encode_and_verify(plan, true).unwrap_err().kind(),
                ErrorKind::Rejected
            );
        }
    }

    #[test]
    fn invalid_storage_identity_and_malformed_drivers_are_rejected() {
        let mut bad_name = node(json!([driver()]), json!([]));
        bad_name["metadata"]["name"] = json!("elsewhere");
        let mut bad_uid = node(json!([driver()]), json!([]));
        bad_uid["metadata"]["uid"] = json!("");
        for invalid in [
            bad_name,
            bad_uid,
            node(json!({}), json!([])),
            node(json!([driver(), driver()]), json!([])),
        ] {
            let plan = plan(serde_json::to_vec(&invalid).unwrap());
            assert_eq!(plan.report.rejects.len(), 1, "{invalid}");
            assert_eq!(
                encode_and_verify(plan, false).unwrap_err().kind(),
                ErrorKind::Rejected
            );
        }
    }
}

fn sample_crd_and_cr(r0: u64) -> (KvEntry, KvEntry) {
    let crd_json = serde_json::json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": { "name": "widgets.example.com", "uid": "uid-crd-1" },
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
        "status": {
            "storedVersions": ["v1"]
        }
    });
    let mut warnings = Vec::new();
    let crd: CustomResourceDefinition = rk_wire::decode_json(
        &serde_json::to_vec(&crd_json).unwrap(),
        &storage_opts(),
        &mut warnings,
    )
    .unwrap();
    let cr_json = serde_json::json!({
        "apiVersion": "example.com/v1",
        "kind": "Widget",
        "metadata": {
            "name": "w1", "namespace": "default", "uid": "uid-cr-1",
            "ownerReferences": [{ "apiVersion": "v1", "kind": "ConfigMap", "name": "cm1", "uid": "uid-cm-1" }]
        },
        "spec": { "color": "teal" }
    });
    (
        kv(
            "/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com",
            pb(crd),
            r0,
        ),
        kv(
            "/registry/crds/example.com/widgets/default/w1",
            serde_json::to_vec(&cr_json).unwrap(),
            r0 + 1,
        ),
    )
}

fn sample_rksnap() -> Vec<u8> {
    let r0 = INITIAL_REVISION + 10;
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "cm1".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-cm-1".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("k".to_owned(), "v".to_owned())])),
        ..ConfigMap::default()
    };
    let sec = Secret {
        metadata: ObjectMeta {
            name: "s1".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-sec-1".to_owned(),
            owner_references: vec![OwnerReference {
                api_version: "v1".to_owned(),
                kind: "ConfigMap".to_owned(),
                name: "cm1".to_owned(),
                uid: "uid-cm-1".to_owned(),
                ..OwnerReference::default()
            }],
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([(
            "pw".to_owned(),
            Some(b"hunter2".to_vec()),
        )])),
        type_: "Opaque".to_owned(),
        ..Secret::default()
    };
    let ctb = ClusterTrustBundle {
        type_meta: TypeMeta::new("certificates.k8s.io/v1", "ClusterTrustBundle"),
        metadata: ObjectMeta {
            name: "example.com:root".to_owned(),
            uid: "uid-ctb-1".to_owned(),
            ..ObjectMeta::default()
        },
        spec: ClusterTrustBundleSpec {
            signer_name: "example.com/root".to_owned(),
            trust_bundle: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
                .to_owned(),
        },
    };
    let hpa_v1 = HorizontalPodAutoscaler {
        type_meta: TypeMeta::new("autoscaling/v1", "HorizontalPodAutoscaler"),
        metadata: ObjectMeta {
            name: "web".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-hpa-1".to_owned(),
            ..ObjectMeta::default()
        },
        spec: rk_api_autoscaling::HorizontalPodAutoscalerSpec {
            scale_target_ref: rk_api_autoscaling::CrossVersionObjectReference {
                kind: "Deployment".to_owned(),
                name: "web".to_owned(),
                api_version: "apps/v1".to_owned(),
            },
            min_replicas: Some(2),
            max_replicas: 6,
            target_cpu_utilization_percentage: Some(75),
        },
        ..HorizontalPodAutoscaler::default()
    };
    let mut hpa_v1_raw = Vec::new();
    rk_wire::encode_protobuf(&hpa_v1, &mut hpa_v1_raw).unwrap();

    let node_aff = Some(Box::new(VolumeNodeAffinity {
        required: Some(Box::new(NodeSelector {
            node_selector_terms: Some(vec![NodeSelectorTerm {
                match_expressions: vec![NodeSelectorRequirement {
                    key: "kubernetes.io/hostname".to_owned(),
                    operator: "In".to_owned(),
                    values: vec!["node-a".to_owned()],
                }],
                match_fields: Vec::new(),
            }]),
        })),
    }));
    let pv_provisioned = PersistentVolume {
        metadata: ObjectMeta {
            name: "pvc-new-1".to_owned(),
            uid: "uid-pv-new".to_owned(),
            finalizers: vec![LOCAL_CSI_FINALIZER.to_owned()],
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: LOCAL_CSI_DRIVER.to_owned(),
                    volume_handle: "pvc-new-1".to_owned(),
                    volume_attributes: Some(BTreeMap::from([
                        (
                            LOCAL_CSI_PATH_ATTR.to_owned(),
                            "/var/lib/rustkube/csi-local/volumes/pvc-new-1".to_owned(),
                        ),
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
                uid: "uid-pvc-0".to_owned(),
                ..ObjectReference::default()
            })),
            persistent_volume_reclaim_policy: "Delete".to_owned(),
            node_affinity: node_aff.clone(),
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };
    // An adopted K3s local-path PV as import keeps it (source form), with
    // the adoption record import wrote for it.
    let pv_adopted = PersistentVolume {
        metadata: ObjectMeta {
            name: "pvc-old-1".to_owned(),
            uid: "uid-pv-old".to_owned(),
            annotations: Some(BTreeMap::from([(
                PROVISIONED_BY_ANNOTATION.to_owned(),
                LOCAL_PATH_PROVISIONER.to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            persistent_volume_source: PersistentVolumeSource {
                host_path: Some(Box::new(HostPathVolumeSource {
                    path: "/opt/local-path-provisioner/pvc-old-1_default_old".to_owned(),
                    type_: Some("DirectoryOrCreate".to_owned()),
                })),
                ..PersistentVolumeSource::default()
            },
            persistent_volume_reclaim_policy: "Retain".to_owned(),
            storage_class_name: "local-path".to_owned(),
            node_affinity: node_aff,
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };
    let adopted_raw = pb(pv_adopted.clone());
    let record = crate::migrate::adopted_pv::AdoptedPvRecord::new(&pv_adopted, &adopted_raw);
    let pv_seaweed = PersistentVolume {
        metadata: ObjectMeta {
            name: "pv-seaweed-1".to_owned(),
            uid: "uid-pv-sw".to_owned(),
            ..ObjectMeta::default()
        },
        spec: PersistentVolumeSpec {
            persistent_volume_source: PersistentVolumeSource {
                csi: Some(Box::new(CSIPersistentVolumeSource {
                    driver: "seaweedfs-csi-driver".to_owned(),
                    volume_handle: "vol-sw-1".to_owned(),
                    volume_attributes: Some(BTreeMap::from([(
                        "path".to_owned(),
                        "/buckets/app".to_owned(),
                    )])),
                    ..CSIPersistentVolumeSource::default()
                })),
                ..PersistentVolumeSource::default()
            },
            ..PersistentVolumeSpec::default()
        },
        ..PersistentVolume::default()
    };
    let (crd_kv, cr_kv) = sample_crd_and_cr(r0 + 2);
    let entries = vec![
        kv("/registry/configmaps/default/cm1", pb(cm), r0),
        kv("/registry/secrets/default/s1", pb(sec), r0 + 1),
        crd_kv,
        cr_kv,
        kv(
            "/registry/clustertrustbundles/example.com:root",
            pb(ctb),
            r0 + 4,
        ),
        kv(
            "/registry/horizontalpodautoscalers/default/web",
            hpa_v1_raw,
            r0 + 5,
        ),
        kv(
            "/registry/persistentvolumes/pvc-new-1",
            pb(pv_provisioned),
            r0 + 6,
        ),
        kv("/registry/persistentvolumes/pvc-old-1", adopted_raw, r0 + 7),
        kv(
            core::str::from_utf8(&record.key()).unwrap(),
            record.to_json(),
            r0 + 7,
        ),
        kv(
            "/registry/persistentvolumes/pv-seaweed-1",
            pb(pv_seaweed),
            r0 + 8,
        ),
        kv(
            "/registry/rustkube.internal/single-node-bootstrap",
            b"v3-complete".to_vec(),
            r0 + 9,
        ),
        kv(
            "/registry/ranges/serviceips/10.96.0.10",
            b"default/uid-svc".to_vec(),
            r0 + 9,
        ),
        kv(
            "/registry/leases/kube-system/kube-controller-manager",
            b"lease".to_vec(),
            r0 + 9,
        ),
        kv(
            "/registry/events/default/ev1",
            pb(sample_event("ev1")),
            r0 + 9,
        ),
    ];
    make_rksnap_ttl(
        entries,
        &[("/registry/events/default/ev1", 3600)],
        r0 + 20,
        r0,
    )
}

fn sample_event(name: &str) -> Event {
    Event {
        metadata: ObjectMeta {
            name: name.to_owned(),
            namespace: "default".to_owned(),
            uid: format!("uid-{name}"),
            ..ObjectMeta::default()
        },
        involved_object: ObjectReference {
            kind: "ConfigMap".to_owned(),
            namespace: "default".to_owned(),
            name: "cm1".to_owned(),
            ..ObjectReference::default()
        },
        reason: "F047".to_owned(),
        message: "default-TTL Event".to_owned(),
        ..Event::default()
    }
}

/// F-036: the RustKube-provisioned PV carries a truthful RustKube marker
/// (`<node>:<path>` + uid), never local-path's provisioned-by; the adopted
/// local-path PV goes back unmarked.
fn assert_f036_export_markers(pv_new: &PersistentVolume, pv_old: &PersistentVolume) {
    let new_anns = pv_new.metadata.annotations.as_ref().unwrap();
    assert_eq!(
        new_anns
            .get("rustkube.io/exported-local-pv")
            .map(String::as_str),
        Some("node-a:/var/lib/rustkube/csi-local/volumes/pvc-new-1")
    );
    assert_eq!(
        new_anns
            .get("rustkube.io/exported-local-pv-uid")
            .map(String::as_str),
        Some("uid-pv-new")
    );
    assert_ne!(
        new_anns.get(PROVISIONED_BY_ANNOTATION).map(String::as_str),
        Some(LOCAL_PATH_PROVISIONER)
    );
    assert!(
        !pv_old
            .metadata
            .annotations
            .as_ref()
            .unwrap()
            .contains_key("rustkube.io/exported-local-pv"),
        "an adopted local-path PV goes back to local-path unmarked"
    );
}

#[test]
#[allow(clippy::cognitive_complexity)] // one end-to-end scenario, asserted step by step
fn exports_all_kinds_converts_ctb_hpa_local_pvs_remaps_crs_and_preserves_uids() {
    let rksnap = sample_rksnap();
    let src = read_rksnap_bytes(&rksnap).unwrap();
    let mut policy = SecretPolicy::identity();
    let plan = plan_export(&src, &[], &mut policy);
    assert!(plan.report.rejects.is_empty(), "{:?}", plan.report.rejects);
    assert_eq!(plan.report.skipped.len(), 4, "incl. the adoption record");
    assert_eq!(plan.report.exported_keys, 10);
    assert_eq!(plan.report.leased_events, 1);
    assert_eq!(plan.report.converted_ctbs, vec!["example.com:root"]);
    assert_eq!(plan.report.converted_hpas, vec!["default/web"]);
    assert_eq!(plan.report.converted_local_pvs.len(), 2);

    let exported = encode_and_verify(plan, false).unwrap();
    let back = bolt::read_etcd(&exported.bytes).unwrap();
    assert_eq!(back.kvs.len(), 10);
    // F-047: the live Event is exported bound to a lease of its TTL.
    let ev = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/events/default/ev1")
        .unwrap();
    assert_ne!(ev.lease, 0);
    assert_eq!(
        bolt::read_etcd_leases(&exported.bytes).unwrap(),
        BTreeMap::from([(ev.lease, 3600)])
    );
    assert!(back.kvs.iter().all(|k| k.lease == 0 || k.key == ev.key));
    assert_eq!(back.head_rev, INITIAL_REVISION + 30);

    let cr = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/example.com/widgets/default/w1")
        .unwrap();
    let cr_val: Value = serde_json::from_slice(&cr.value).unwrap();
    assert_eq!(cr_val["metadata"]["uid"], "uid-cr-1");
    assert_eq!(cr_val["metadata"]["ownerReferences"][0]["uid"], "uid-cm-1");

    let ctb_kv = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/clustertrustbundles/example.com:root")
        .unwrap();
    assert_eq!(
        rk_wire::parse_unknown(&ctb_kv.value).unwrap().api_version,
        "certificates.k8s.io/v1beta1"
    );
    let ctb_dec: certificates_v1beta1::ClusterTrustBundle =
        rk_wire::decode_protobuf(&ctb_kv.value, &storage_opts()).unwrap();
    assert_eq!(ctb_dec.metadata.uid, "uid-ctb-1");

    let hpa_kv = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/horizontalpodautoscalers/default/web")
        .unwrap();
    assert_eq!(
        rk_wire::parse_unknown(&hpa_kv.value).unwrap().api_version,
        "autoscaling/v2"
    );
    let hpa_dec =
        HorizontalPodAutoscalerV2::decode_from_storage(&hpa_kv.value, &storage_opts()).unwrap();
    assert_eq!(hpa_dec.metadata.uid, "uid-hpa-1");

    let pv_new_kv = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/persistentvolumes/pvc-new-1")
        .unwrap();
    let pv_new = PersistentVolume::decode_from_storage(&pv_new_kv.value, &storage_opts()).unwrap();
    assert_eq!(pv_new.metadata.uid, "uid-pv-new");
    assert!(pv_new.metadata.finalizers.is_empty());
    assert!(pv_new.spec.persistent_volume_source.csi.is_none());
    let hp = pv_new
        .spec
        .persistent_volume_source
        .host_path
        .as_ref()
        .unwrap();
    assert_eq!(hp.path, "/var/lib/rustkube/csi-local/volumes/pvc-new-1");
    assert_eq!(hp.type_.as_deref(), Some("Directory"));
    assert_eq!(pv_new.spec.persistent_volume_reclaim_policy, "Retain");
    assert_eq!(pv_new.spec.claim_ref.as_ref().unwrap().uid, "uid-pvc-0");

    let pv_old_kv = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/persistentvolumes/pvc-old-1")
        .unwrap();
    let pv_old = PersistentVolume::decode_from_storage(&pv_old_kv.value, &storage_opts()).unwrap();
    assert_eq!(pv_old.metadata.uid, "uid-pv-old");
    let hp = pv_old
        .spec
        .persistent_volume_source
        .host_path
        .as_ref()
        .unwrap();
    assert_eq!(hp.path, "/opt/local-path-provisioner/pvc-old-1_default_old");
    assert_eq!(
        hp.type_.as_deref(),
        Some("Directory"),
        "never DirectoryOrCreate"
    );
    assert_eq!(
        pv_old
            .metadata
            .annotations
            .as_ref()
            .unwrap()
            .get(PROVISIONED_BY_ANNOTATION)
            .map(String::as_str),
        Some(LOCAL_PATH_PROVISIONER)
    );
    assert_f036_export_markers(&pv_new, &pv_old);

    let pv_sw_kv = back
        .kvs
        .iter()
        .find(|k| k.key == b"/registry/persistentvolumes/pv-seaweed-1")
        .unwrap();
    let pv_sw = PersistentVolume::decode_from_storage(&pv_sw_kv.value, &storage_opts()).unwrap();
    assert_eq!(
        pv_sw
            .spec
            .persistent_volume_source
            .csi
            .as_ref()
            .unwrap()
            .driver,
        "seaweedfs-csi-driver"
    );
}

/// Policy 21 negative test: tampered or partial exports are refused at BOTH
/// export time (damaged/truncated RKSNAP, undecrypted KMS Secret) AND
/// restore-prep time (checksum mismatch, flipped trailer, truncation,
/// extension, missing `exported_keys` manifest, wrong key count).
#[test]
fn negative_tampered_or_partial_export_refused_at_export_and_restore_prep() {
    let rksnap = sample_rksnap();

    // Export-time refusals: tampered byte, truncated RKSNAP, undecrypted KMS Secret.
    let mut tampered_in = rksnap.clone();
    let mid = tampered_in.len() / 2;
    tampered_in[mid] ^= 0xff;
    assert_eq!(
        read_rksnap_bytes(&tampered_in).unwrap_err().kind(),
        ErrorKind::Corrupt
    );
    assert_eq!(
        read_rksnap_bytes(&rksnap[..rksnap.len() - 10])
            .unwrap_err()
            .kind(),
        ErrorKind::Corrupt
    );
    let enc_snap = make_rksnap(
        vec![kv(
            "/registry/secrets/default/locked",
            b"k8s:enc:kms:v2:local-kms:ciphertext".to_vec(),
            INITIAL_REVISION + 1,
        )],
        INITIAL_REVISION + 1,
        0,
    );
    let enc_src = read_rksnap_bytes(&enc_snap).unwrap();
    let mut policy = SecretPolicy::identity();
    let enc_plan = plan_export(&enc_src, &[], &mut policy);
    assert_eq!(enc_plan.report.rejects.len(), 1);
    assert!(enc_plan.report.rejects[0].mandatory);
    assert_eq!(
        encode_and_verify(enc_plan, true).unwrap_err().kind(),
        ErrorKind::Rejected
    );

    // Restore-prep refusals: checksum, trailer, truncation, extension, manifest.
    let src = read_rksnap_bytes(&rksnap).unwrap();
    let plan = plan_export(&src, &[], &mut policy);
    let exported = encode_and_verify(plan, false).unwrap();
    let manifest_json = exported.manifest.to_json();
    assert_eq!(
        verify_export_bytes(&exported.bytes, manifest_json.as_bytes())
            .unwrap()
            .key_count,
        10 // 9 objects + the TTL-leased Event (F-047)
    );

    let mut bad_body = exported.bytes.clone();
    bad_body[4096 * 3 + 32] ^= 0x01;
    assert_eq!(
        verify_export_bytes(&bad_body, manifest_json.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::Corrupt
    );

    let mut bad_trailer = exported.bytes.clone();
    let last = bad_trailer.len() - 1;
    bad_trailer[last] ^= 0x80;
    assert_eq!(
        verify_export_bytes(&bad_trailer, manifest_json.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::Corrupt
    );

    assert_eq!(
        verify_export_bytes(
            &exported.bytes[..exported.bytes.len() - 1],
            manifest_json.as_bytes()
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Corrupt
    );
    assert_eq!(
        verify_export_bytes(
            &exported.bytes[..exported.bytes.len() - SHA_TRAILER_LEN],
            manifest_json.as_bytes()
        )
        .unwrap_err()
        .kind(),
        ErrorKind::Corrupt
    );

    let mut ext = exported.bytes.clone();
    ext.push(0);
    assert_eq!(
        verify_export_bytes(&ext, manifest_json.as_bytes())
            .unwrap_err()
            .kind(),
        ErrorKind::Corrupt
    );

    let mut mdoc: Value = serde_json::from_str(&manifest_json).unwrap();
    mdoc.as_object_mut().unwrap().remove("exported_keys");
    let missing_kc = serde_json::to_vec(&mdoc).unwrap();
    let err = verify_export_bytes(&exported.bytes, &missing_kc).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
    assert!(err.to_string().contains("exported_keys"), "{err}");

    let mut wrong_kc = exported.manifest.clone();
    wrong_kc.exported_keys = 9;
    let err = verify_export_bytes(&exported.bytes, wrong_kc.to_json().as_bytes()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
    assert!(err.to_string().contains("live key count"), "{err}");
}

/// Policy 21 negative test: omitting the K3s Secrets target (`SecretPolicy::NoTarget`)
/// fails closed whenever any Secret is to be exported (even plaintext Secrets and
/// even with `skip_rejects = true`), while still allowing Secret-free snapshots.
#[test]
fn negative_missing_target_refused_when_secrets_present() {
    // Snapshot with a plaintext Secret: must fail closed under `NoTarget`.
    let rksnap = sample_rksnap();
    let src = read_rksnap_bytes(&rksnap).unwrap();
    let mut no_target = SecretPolicy::NoTarget;
    let plan = plan_export(&src, &[], &mut no_target);
    assert_eq!(plan.report.rejects.len(), 1);
    assert!(plan.report.rejects[0].mandatory);
    assert!(
        plan.report.rejects[0]
            .reason
            .contains("no K3s Secrets target"),
        "{:?}",
        plan.report.rejects[0]
    );
    assert_eq!(
        encode_and_verify(plan, true).unwrap_err().kind(),
        ErrorKind::Rejected
    );

    // Snapshot with zero Secrets: `NoTarget` succeeds cleanly (`mode == "none"`).
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "only-cm".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-only-cm".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("a".to_owned(), "b".to_owned())])),
        ..ConfigMap::default()
    };
    let cm_snap = make_rksnap(
        vec![kv(
            "/registry/configmaps/default/only-cm",
            pb(cm),
            INITIAL_REVISION + 1,
        )],
        INITIAL_REVISION + 1,
        0,
    );
    let cm_src = read_rksnap_bytes(&cm_snap).unwrap();
    let cm_plan = plan_export(&cm_src, &[], &mut no_target);
    assert!(cm_plan.report.rejects.is_empty());
    let exported = encode_and_verify(cm_plan, false).unwrap();
    assert_eq!(exported.manifest.secrets_encryption_mode, "none");
}

fn api_service_json(name: &str, uid: &str, labels: Option<&str>, service: bool) -> Vec<u8> {
    let (version, group) = name.split_once('.').unwrap();
    let mut obj = serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": name, "uid": uid },
        "spec": {
            "group": group, "version": version,
            "groupPriorityMinimum": 1000, "versionPriority": 15
        }
    });
    if let Some(l) = labels {
        obj["metadata"]["labels"] =
            serde_json::json!({ "kube-aggregator.kubernetes.io/automanaged": l });
    }
    if service {
        obj["spec"]["service"] =
            serde_json::json!({ "namespace": "wardle", "name": "api", "port": 8443 });
        obj["spec"]["caBundle"] = serde_json::json!("Q0EtQlVORExFLUYwNDQ=");
    }
    serde_json::to_vec(&obj).unwrap()
}

/// F-044 (Astra rc1 #4): user-created `APIService`s (remote backend + CA,
/// a user-owned local one, a metrics-style takeover of an `onstart` name)
/// are exported verbatim; only individually identified automanaged local
/// registrations are skipped.
#[test]
fn exports_user_api_services_and_skips_only_automanaged_local_ones() {
    let r0 = INITIAL_REVISION;
    let p = "/registry/apiregistration.k8s.io/apiservices/";
    let entries = vec![
        kv(
            &format!("{p}v1.apps"),
            api_service_json("v1.apps", "uid-apps", Some("onstart"), false),
            r0 + 1,
        ),
        kv(
            &format!("{p}v1.example.com"),
            api_service_json("v1.example.com", "uid-crd-gv", Some("true"), false),
            r0 + 2,
        ),
        kv(
            &format!("{p}v1alpha1.wardle.example.com"),
            api_service_json("v1alpha1.wardle.example.com", "uid-wardle", None, true),
            r0 + 3,
        ),
        kv(
            &format!("{p}v1beta1.metrics.k8s.io"),
            api_service_json(
                "v1beta1.metrics.k8s.io",
                "uid-metrics",
                Some("onstart"),
                true,
            ),
            r0 + 4,
        ),
        kv(
            &format!("{p}v1.local.example.com"),
            api_service_json("v1.local.example.com", "uid-local-user", None, false),
            r0 + 5,
        ),
    ];
    let src = read_rksnap_bytes(&make_rksnap(entries, r0 + 5, 0)).unwrap();
    let plan = plan_export(&src, &[], &mut SecretPolicy::NoTarget);
    assert!(plan.report.rejects.is_empty(), "{:?}", plan.report.rejects);
    let skipped: Vec<&str> = plan.report.skipped.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        skipped,
        vec![
            "/registry/apiregistration.k8s.io/apiservices/v1.apps",
            "/registry/apiregistration.k8s.io/apiservices/v1.example.com",
        ]
    );
    let exported = encode_and_verify(plan, false).unwrap();
    let back = bolt::read_etcd(&exported.bytes).unwrap();
    assert_eq!(back.kvs.len(), 3);
    let get = |name: &str| {
        let k = format!("{p}{name}");
        let e = back.kvs.iter().find(|e| e.key == k.as_bytes()).unwrap();
        APIService::decode_from_storage(&e.value, &storage_opts()).unwrap()
    };
    let wardle = get("v1alpha1.wardle.example.com");
    assert_eq!(wardle.metadata.uid, "uid-wardle");
    let svc = wardle.spec.service.as_ref().unwrap();
    assert_eq!(
        (svc.namespace.as_str(), svc.name.as_str()),
        ("wardle", "api")
    );
    assert_eq!(
        wardle.spec.ca_bundle.as_deref(),
        Some(&b"CA-BUNDLE-F044"[..])
    );
    assert_eq!(get("v1beta1.metrics.k8s.io").metadata.uid, "uid-metrics");
    assert_eq!(get("v1.local.example.com").metadata.uid, "uid-local-user");
}

/// K3s cutover round-trip fields: `v1beta1.metrics.k8s.io` (`insecureSkipTLSVerify: true`,
/// no `caBundle`) and KEDA `v1beta1.external.metrics.k8s.io` (`caBundle`, custom port 6443,
/// Helm labels/annotations, priorities) export verbatim while local automanaged registrations
/// (`v1.`, `v1.apps`, `v1.keda.sh`) are skipped.
#[test]
fn exports_k3s_metrics_and_keda_external_apiservices_with_all_fields() {
    let r0 = INITIAL_REVISION;
    let p = "/registry/apiregistration.k8s.io/apiservices/";
    let metrics = serde_json::to_vec(&serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1beta1.metrics.k8s.io",
            "uid": "uid-k3s-metrics",
            "labels": { "k8s-app": "metrics-server" },
            "annotations": { "meta.helm.sh/release-name": "k3s-metrics-server" }
        },
        "spec": {
            "group": "metrics.k8s.io",
            "version": "v1beta1",
            "service": { "namespace": "kube-system", "name": "metrics-server", "port": 443 },
            "insecureSkipTLSVerify": true,
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        }
    }))
    .unwrap();
    let keda = serde_json::to_vec(&serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": {
            "name": "v1beta1.external.metrics.k8s.io",
            "uid": "uid-keda-ext",
            "labels": {
                "app.kubernetes.io/managed-by": "Helm",
                "app.kubernetes.io/name": "v1beta1.external.metrics.k8s.io"
            },
            "annotations": { "meta.helm.sh/release-namespace": "keda" }
        },
        "spec": {
            "group": "external.metrics.k8s.io",
            "version": "v1beta1",
            "service": {
                "namespace": "keda",
                "name": "keda-operator-metrics-apiserver",
                "port": 6443
            },
            "caBundle": "S0VEQS1DQS1CVU5ETEU=",
            "insecureSkipTLSVerify": false,
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        }
    }))
    .unwrap();
    let entries = vec![
        kv(
            &format!("{p}v1."),
            api_service_json("v1.", "uid-core", Some("onstart"), false),
            r0 + 1,
        ),
        kv(
            &format!("{p}v1.apps"),
            api_service_json("v1.apps", "uid-apps", Some("onstart"), false),
            r0 + 2,
        ),
        kv(
            &format!("{p}v1.keda.sh"),
            api_service_json("v1.keda.sh", "uid-keda-crd", Some("true"), false),
            r0 + 3,
        ),
        kv(&format!("{p}v1beta1.metrics.k8s.io"), metrics, r0 + 4),
        kv(&format!("{p}v1beta1.external.metrics.k8s.io"), keda, r0 + 5),
    ];
    let src = read_rksnap_bytes(&make_rksnap(entries, r0 + 5, 0)).unwrap();
    let plan = plan_export(&src, &[], &mut SecretPolicy::NoTarget);
    assert!(plan.report.rejects.is_empty(), "{:?}", plan.report.rejects);
    assert_eq!(
        plan.report
            .resources
            .get("apiservices.apiregistration.k8s.io")
            .copied(),
        Some(2)
    );
    let skipped: Vec<&str> = plan.report.skipped.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        skipped,
        vec![
            "/registry/apiregistration.k8s.io/apiservices/v1.",
            "/registry/apiregistration.k8s.io/apiservices/v1.apps",
            "/registry/apiregistration.k8s.io/apiservices/v1.keda.sh",
        ]
    );
    let exported = encode_and_verify(plan, false).unwrap();
    let back = bolt::read_etcd(&exported.bytes).unwrap();
    assert_eq!(back.kvs.len(), 2);
    let get = |name: &str| {
        let k = format!("{p}{name}");
        let e = back.kvs.iter().find(|e| e.key == k.as_bytes()).unwrap();
        (
            e.mod_rev,
            APIService::decode_from_storage(&e.value, &storage_opts()).unwrap(),
        )
    };
    let (m_rev, m) = get("v1beta1.metrics.k8s.io");
    assert_eq!(m_rev, r0 + 4);
    assert_eq!(m.metadata.uid, "uid-k3s-metrics");
    assert_eq!(
        m.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("k8s-app"))
            .map(String::as_str),
        Some("metrics-server")
    );
    assert_eq!(
        m.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("meta.helm.sh/release-name"))
            .map(String::as_str),
        Some("k3s-metrics-server")
    );
    let m_svc = m.spec.service.as_ref().unwrap();
    assert_eq!(
        (m_svc.namespace.as_str(), m_svc.name.as_str(), m_svc.port),
        ("kube-system", "metrics-server", Some(443))
    );
    assert!(m.spec.insecure_skip_tls_verify);
    assert!(m.spec.ca_bundle.as_deref().unwrap_or_default().is_empty());
    assert_eq!(
        (m.spec.group_priority_minimum, m.spec.version_priority),
        (100, 100)
    );

    let (k_rev, k) = get("v1beta1.external.metrics.k8s.io");
    assert_eq!(k_rev, r0 + 5);
    assert_eq!(k.metadata.uid, "uid-keda-ext");
    assert_eq!(
        k.metadata
            .labels
            .as_ref()
            .and_then(|l| l.get("app.kubernetes.io/managed-by"))
            .map(String::as_str),
        Some("Helm")
    );
    assert_eq!(
        k.metadata
            .annotations
            .as_ref()
            .and_then(|a| a.get("meta.helm.sh/release-namespace"))
            .map(String::as_str),
        Some("keda")
    );
    let k_svc = k.spec.service.as_ref().unwrap();
    assert_eq!(
        (k_svc.namespace.as_str(), k_svc.name.as_str(), k_svc.port),
        ("keda", "keda-operator-metrics-apiserver", Some(6443))
    );
    assert!(!k.spec.insecure_skip_tls_verify);
    assert_eq!(k.spec.ca_bundle.as_deref(), Some(&b"KEDA-CA-BUNDLE"[..]));
    assert_eq!(
        (k.spec.group_priority_minimum, k.spec.version_priority),
        (100, 100)
    );
}

/// Fail-closed symmetry with import (RC16FA-06): malformed, non-UTF-8, undecodable,
/// metadata-mismatched, and invalid-registration `apiregistration.k8s.io` keys are
/// mandatory export rejects — never skipped, and never bypassed by `--skip-rejects`.
#[test]
fn export_apiservice_malformed_and_corrupt_records_are_mandatory_rejects() {
    let r0 = INITIAL_REVISION;
    let p = "/registry/apiregistration.k8s.io/apiservices/";
    let mut bad_utf8 = format!("{p}bad").into_bytes();
    bad_utf8.push(0xff);
    let missing_uid = serde_json::to_vec(&serde_json::json!({
        "apiVersion": "apiregistration.k8s.io/v1",
        "kind": "APIService",
        "metadata": { "name": "v1beta1.metrics.k8s.io" },
        "spec": {
            "group": "metrics.k8s.io",
            "version": "v1beta1",
            "service": { "namespace": "kube-system", "name": "metrics-server", "port": 443 },
            "groupPriorityMinimum": 100,
            "versionPriority": 100
        }
    }))
    .unwrap();
    let cases: Vec<(&str, Vec<u8>, Vec<u8>)> = vec![
        ("non-utf8", bad_utf8, b"{}".to_vec()),
        (
            "other-in-group",
            b"/registry/apiregistration.k8s.io/other".to_vec(),
            b"{}".to_vec(),
        ),
        ("empty-name", p.as_bytes().to_vec(), b"{}".to_vec()),
        (
            "nested-name",
            format!("{p}a/b").into_bytes(),
            api_service_json("v1beta1.metrics.k8s.io", "uid-1", None, true),
        ),
        (
            "undecodable",
            format!("{p}v1beta1.metrics.k8s.io").into_bytes(),
            b"not an object".to_vec(),
        ),
        (
            "name-mismatch",
            format!("{p}v1.apps").into_bytes(),
            api_service_json("v1.batch", "uid-2", Some("onstart"), false),
        ),
        (
            "missing-uid",
            format!("{p}v1beta1.metrics.k8s.io").into_bytes(),
            missing_uid,
        ),
        (
            "invalid-registration",
            format!("{p}v1.apps%2Fextra").into_bytes(),
            api_service_json("v1.apps%2Fextra", "uid-3", Some("onstart"), false),
        ),
    ];
    for (label, key, value) in cases {
        let entry = KvEntry {
            key: Bytes::from(key),
            value: Bytes::from(value),
            create_rev: Revision(r0 + 1),
            mod_rev: Revision(r0 + 1),
            version: 1,
        };
        let src = read_rksnap_bytes(&make_rksnap(vec![entry], r0 + 1, 0)).unwrap();
        let plan = plan_export(&src, &[], &mut SecretPolicy::NoTarget);
        assert!(
            plan.report.skipped.is_empty(),
            "{label}: must not skip: {:?}",
            plan.report.skipped
        );
        assert_eq!(
            plan.report.rejects.len(),
            1,
            "{label}: expected 1 reject: {:?}",
            plan.report.rejects
        );
        assert!(
            plan.report.rejects[0].mandatory,
            "{label}: reject must be mandatory: {:?}",
            plan.report.rejects[0]
        );
        let err = encode_and_verify(plan, true).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Rejected, "{label}: {err}");
    }
}

/// F-047 (Astra rc1 #7): a TTL-bound key that is not an Event (or an Event
/// with a zero TTL) stays fail-closed as a mandatory reject.
#[test]
fn negative_unknown_ttl_bearing_keys_fail_closed() {
    let r0 = INITIAL_REVISION;
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "leased".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-leased".to_owned(),
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    };
    let snap = make_rksnap_ttl(
        vec![
            kv("/registry/configmaps/default/leased", pb(cm), r0 + 1),
            kv(
                "/registry/events/default/ev0",
                pb(sample_event("ev0")),
                r0 + 2,
            ),
        ],
        &[
            ("/registry/configmaps/default/leased", 60),
            ("/registry/events/default/ev0", 0),
        ],
        r0 + 2,
        0,
    );
    let src = read_rksnap_bytes(&snap).unwrap();
    let plan = plan_export(&src, &[], &mut SecretPolicy::NoTarget);
    assert_eq!(plan.report.rejects.len(), 2, "{:?}", plan.report.rejects);
    assert!(plan.report.rejects.iter().all(|r| r.mandatory));
    assert!(
        plan.report.rejects[0]
            .reason
            .contains("not a Kubernetes Event")
            && plan.report.rejects[1].reason.contains("zero lease TTL"),
        "{:?}",
        plan.report.rejects
    );
    assert_eq!(
        encode_and_verify(plan, true).unwrap_err().kind(),
        ErrorKind::Rejected
    );
}

/// F-048 (Astra rc1 #8): with a K3s `EncryptionConfiguration` whose core
/// wildcard (`*.`) follows unrelated group wildcards (incl. the `*.secrets`
/// decoy), the protected ConfigMap marker is written encrypted (absent from
/// the raw export bytes, decryptable with the target key), a CR uses its
/// own rule with the remapped target key as AES-GCM AAD, and the manifest
/// records the prefixes verify-export enforces.
#[test]
fn every_resource_uses_its_first_matching_target_encryption_rule() {
    use crate::migrate::export_secrets::{K3sEncryptionConfig, SecretPipeline};

    let r0 = INITIAL_REVISION + 10;
    let marker = "F048-PROTECTED-CONFIGMAP-MARKER";
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "protected".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-protected".to_owned(),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("m".to_owned(), marker.to_owned())])),
        ..ConfigMap::default()
    };
    let sec = Secret {
        metadata: ObjectMeta {
            name: "s1".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-s1".to_owned(),
            ..ObjectMeta::default()
        },
        ..Secret::default()
    };
    let (crd, cr) = sample_crd_and_cr(r0 + 2);
    let snap = make_rksnap(
        vec![
            kv("/registry/configmaps/default/protected", pb(cm), r0),
            kv("/registry/secrets/default/s1", pb(sec), r0 + 1),
            crd,
            cr,
        ],
        r0 + 3,
        0,
    );
    let b64_32 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    let cfg = serde_json::json!({
        "apiVersion": "apiserver.config.k8s.io/v1",
        "kind": "EncryptionConfiguration",
        "resources": [
            { "resources": ["*.apps", "*.secrets"],
              "providers": [{ "secretbox": { "keys": [{ "name": "sb", "secret": b64_32 }] } }] },
            { "resources": ["widgets.example.com"],
              "providers": [{ "aesgcm": { "keys": [{ "name": "gcm", "secret": b64_32 }] } }] },
            { "resources": ["*."],
              "providers": [{ "aescbc": { "keys": [{ "name": "cbc", "secret": b64_32 }] } }, { "identity": {} }] }
        ]
    });
    let cfg = K3sEncryptionConfig::parse_json(&serde_json::to_vec(&cfg).unwrap()).unwrap();
    let mut policy = SecretPolicy::Configured(Box::new(
        SecretPipeline::with_encryption_config(None, cfg.clone()).unwrap(),
    ));
    let src = read_rksnap_bytes(&snap).unwrap();
    let plan = plan_export(&src, &[], &mut policy);
    assert!(plan.report.rejects.is_empty(), "{:?}", plan.report.rejects);
    let exported = encode_and_verify(plan, false).unwrap();
    assert!(
        !exported
            .bytes
            .windows(marker.len())
            .any(|w| w == marker.as_bytes()),
        "the protected marker must never appear in plaintext"
    );
    assert_eq!(exported.manifest.secrets_encryption_mode, "aescbc:v1:cbc");
    assert_eq!(
        exported.manifest.encrypted_prefixes,
        BTreeMap::from([
            (
                "/registry/configmaps/".to_owned(),
                "k8s:enc:aescbc:v1:cbc:".to_owned()
            ),
            (
                "/registry/example.com/widgets/".to_owned(),
                "k8s:enc:aesgcm:v1:gcm:".to_owned()
            ),
        ])
    );
    let back = bolt::read_etcd(&exported.bytes).unwrap();
    let get = |k: &str| {
        &back
            .kvs
            .iter()
            .find(|e| e.key == k.as_bytes())
            .unwrap()
            .value
    };
    let cbc = cfg.resolve("", "configmaps").unwrap();
    let cm_key = "/registry/configmaps/default/protected";
    let plain = cbc.decrypt(cm_key.as_bytes(), get(cm_key)).unwrap();
    assert!(plain.windows(marker.len()).any(|w| w == marker.as_bytes()));
    assert!(get("/registry/secrets/default/s1").starts_with(b"k8s:enc:aescbc:v1:cbc:"));
    let cr_key = "/registry/example.com/widgets/default/w1";
    let gcm = cfg.resolve("example.com", "widgets").unwrap();
    let cr_plain = gcm.decrypt(cr_key.as_bytes(), get(cr_key)).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&cr_plain).unwrap()["spec"]["color"],
        "teal"
    );
    // No rule selects CRDs: plaintext, in upstream's v1beta1 JSON storage form.
    assert!(
        get("/registry/apiextensions.k8s.io/customresourcedefinitions/widgets.example.com")
            .starts_with(b"{")
    );

    // verify-export enforces the recorded prefixes: a manifest claiming
    // ConfigMaps use another key is refused.
    let mut lying = exported.manifest.clone();
    lying.encrypted_prefixes.insert(
        "/registry/configmaps/".to_owned(),
        "k8s:enc:secretbox:v1:sb:".to_owned(),
    );
    let err = verify_export_bytes(&exported.bytes, lying.to_json().as_bytes()).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Corrupt);
    assert!(
        err.to_string().contains("target encryption prefix"),
        "{err}"
    );
}

/// F-051 (Astra rc1 #11): the db + manifest pair is published under ONE
/// commit point. A manifest collision is refused before anything is written
/// (and a retry then succeeds); a publication terminated before or after the
/// commit leaves the complete old or the complete new pair; a retry at the
/// same paths succeeds and leaves one generation.
#[test]
fn export_pair_publishes_atomically_and_survives_termination() {
    use crate::migrate::export_manifest::{PublishStage, publish_pair, verify_export_files};

    let dir = std::env::temp_dir().join(format!("rk-f051-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    let export = |snap: &[u8]| {
        let src = read_rksnap_bytes(snap).unwrap();
        encode_and_verify(plan_export(&src, &[], &mut SecretPolicy::identity()), false).unwrap()
    };
    let a = export(&sample_rksnap());
    let cm = ConfigMap {
        metadata: ObjectMeta {
            name: "b".to_owned(),
            namespace: "default".to_owned(),
            uid: "uid-b".to_owned(),
            ..ObjectMeta::default()
        },
        ..ConfigMap::default()
    };
    let b = export(&make_rksnap(
        vec![kv(
            "/registry/configmaps/default/b",
            pb(cm),
            INITIAL_REVISION + 1,
        )],
        INITIAL_REVISION + 1,
        0,
    ));
    assert_ne!(a.manifest.snapshot_sha256, b.manifest.snapshot_sha256);
    let out = dir.join("x.db");
    let man = dir.join("x.db.manifest.json");
    let root = dir.join("x.db.d");
    let publish = |e: &ExportedSnapshot, force: bool, stop: Option<PublishStage>| {
        publish_pair(&out, &man, &e.bytes, &e.manifest, force, stop)
    };
    let current = || verify_export_files(&out, &man).map(|v| v.manifest.snapshot_sha256);

    // Manifest collision: refused, nothing written; the retry succeeds.
    std::fs::write(&man, b"foreign").unwrap();
    assert_eq!(
        publish(&a, false, None).unwrap_err().kind(),
        ErrorKind::Refused
    );
    assert!(std::fs::symlink_metadata(&out).is_err() && !root.exists());
    assert_eq!(std::fs::read(&man).unwrap(), b"foreign");
    std::fs::remove_file(&man).unwrap();
    publish(&a, false, None).unwrap();
    assert_eq!(current().unwrap(), a.manifest.snapshot_sha256);
    assert_eq!(
        publish(&b, false, None).unwrap_err().kind(),
        ErrorKind::Refused
    );

    // Terminated before the commit: the complete old pair.
    assert!(publish(&b, true, Some(PublishStage::GenerationWritten)).is_err());
    assert_eq!(current().unwrap(), a.manifest.snapshot_sha256);
    // Terminated after the commit: the complete new pair.
    assert!(publish(&b, true, Some(PublishStage::Switched)).is_err());
    assert_eq!(current().unwrap(), b.manifest.snapshot_sha256);
    // Retry: succeeds, prunes to one generation.
    publish(&a, true, None).unwrap();
    assert_eq!(current().unwrap(), a.manifest.snapshot_sha256);
    let gens = std::fs::read_dir(&root)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .file_name()
                .to_str()
                .unwrap()
                .starts_with("gen-")
        })
        .count();
    assert_eq!(gens, 1);

    // A first publication terminated before its commit leaves no output;
    // its retry (no --force needed) succeeds.
    let y = dir.join("y.db");
    let ym = dir.join("y.db.manifest.json");
    for stop in [PublishStage::GenerationWritten, PublishStage::Switched] {
        assert!(publish_pair(&y, &ym, &b.bytes, &b.manifest, false, Some(stop)).is_err());
        assert!(std::fs::symlink_metadata(&y).is_err());
    }
    publish_pair(&y, &ym, &b.bytes, &b.manifest, false, None).unwrap();
    assert_eq!(
        verify_export_files(&y, &ym)
            .unwrap()
            .manifest
            .snapshot_sha256,
        b.manifest.snapshot_sha256
    );

    // A foreign symlink is still refused by verify-export.
    let elsewhere = dir.join("elsewhere.db");
    std::os::unix::fs::symlink("/etc/hostname", &elsewhere).unwrap();
    assert_eq!(
        verify_export_files(&elsewhere, &ym).unwrap_err().kind(),
        ErrorKind::Refused
    );
    drop(std::fs::remove_dir_all(&dir));
}

/// F-129 (Astra rc3 P1): pruning deletes nothing unless `current` still
/// names the generation the publication verified. An unreadable `current`
/// (missing, or not a symlink) or one naming another generation is an
/// error, and every generation stays; once confirmed, only the others and
/// stale temporary links go.
#[test]
fn prune_keeps_every_generation_unless_current_names_the_verified_one() {
    use crate::migrate::export_manifest::prune;

    let root = std::env::temp_dir().join(format!("rk-f129-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&root));
    std::fs::create_dir_all(root.join("gen-a")).unwrap();
    std::fs::create_dir_all(root.join("gen-b")).unwrap();
    std::fs::write(root.join(".rk-export-link-x.tmp"), b"").unwrap();
    let cur = root.join("current");
    let both = || root.join("gen-a").is_dir() && root.join("gen-b").is_dir();

    let err = prune(&root, "gen-b").unwrap_err();
    assert!(err.contains("old generations kept"), "{err}");
    assert!(both(), "missing current: nothing pruned");

    std::fs::write(&cur, b"gen-b").unwrap();
    let err = prune(&root, "gen-b").unwrap_err();
    assert!(err.contains("old generations kept"), "{err}");
    assert!(both(), "unreadable current: nothing pruned");

    std::fs::remove_file(&cur).unwrap();
    std::os::unix::fs::symlink("gen-a", &cur).unwrap();
    let err = prune(&root, "gen-b").unwrap_err();
    assert!(err.contains("not the verified `gen-b`"), "{err}");
    assert!(both(), "current names another generation: nothing pruned");

    std::fs::remove_file(&cur).unwrap();
    std::os::unix::fs::symlink("gen-b", &cur).unwrap();
    prune(&root, "gen-b").unwrap();
    assert!(!root.join("gen-a").exists(), "old generation pruned");
    assert!(root.join("gen-b").is_dir(), "verified generation kept");
    assert!(!root.join(".rk-export-link-x.tmp").exists());
    std::fs::remove_dir_all(&root).unwrap();
}

/// F-115: the publication fault hook is honored only with the test-only
/// `export-fault-hook` feature; without it every value is ignored.
#[test]
fn publish_fault_hook_needs_the_test_feature() {
    use crate::migrate::export_manifest::PublishStage;

    for v in ["generation-written", "switched", "manifest-linked"] {
        assert_eq!(PublishStage::parse_hook(false, Some(v)), None, "{v}");
        assert!(PublishStage::parse_hook(true, Some(v)).is_some(), "{v}");
    }
    assert_eq!(PublishStage::parse_hook(true, Some("bogus")), None);
    assert_eq!(PublishStage::parse_hook(true, None), None);
}

/// F-147 (Astra rc4): pruning names every stale entry it could not remove,
/// removes the others, treats an already-removed entry as removed and never
/// touches the verified generation.
#[test]
fn prune_names_failed_entries_and_is_idempotent() {
    use crate::migrate::export_manifest::{prune_with, remove_stale};

    let root = std::env::temp_dir().join(format!("rk-f147-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&root));
    for g in ["gen-a", "gen-b", "gen-c"] {
        std::fs::create_dir_all(root.join(g)).unwrap();
        std::fs::write(root.join(g).join("snapshot.db"), b"x").unwrap();
    }
    std::fs::write(root.join(".rk-export-link-x.tmp"), b"").unwrap();
    std::os::unix::fs::symlink("gen-b", root.join("current")).unwrap();

    let err = prune_with(&root, "gen-b", |p| {
        if p.ends_with("gen-a") {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        } else {
            remove_stale(p)
        }
    })
    .unwrap_err();
    assert!(
        err.contains("gen-a") && err.contains("1 stale entry"),
        "{err}"
    );
    assert!(err.contains("`gen-b` is kept"), "{err}");
    assert!(root.join("gen-a").is_dir(), "failed entry still there");
    assert!(!root.join("gen-c").exists() && !root.join(".rk-export-link-x.tmp").exists());
    assert!(
        root.join("gen-b").join("snapshot.db").is_file(),
        "verified generation kept"
    );

    // Already gone counts as removed; a dangling symlink is removed as a link.
    remove_stale(&root.join("gen-zzz")).unwrap();
    std::os::unix::fs::symlink("nowhere", root.join(".rk-export-link-y.tmp")).unwrap();
    crate::migrate::export_manifest::prune(&root, "gen-b").unwrap();
    assert!(!root.join("gen-a").exists() && !root.join(".rk-export-link-y.tmp").exists());
    assert!(root.join("gen-b").is_dir());
    std::fs::remove_dir_all(&root).unwrap();
}

/// F-169 (Astra rc5): a repair whose directory barrier failed after the link
/// rename must, on retry, sync again before reporting success, on both the
/// `--finish-publication` already-linked branch and the export retry that
/// recovers an existing generation.
#[test]
fn repair_retry_after_failed_barrier_syncs_again() {
    use crate::migrate::export_manifest::{
        finish_publication, fsync_probe, publish_pair, verify_export_files,
    };

    let dir = std::env::temp_dir().join(format!("rk-f169-{}", std::process::id()));
    drop(std::fs::remove_dir_all(&dir));
    std::fs::create_dir_all(&dir).unwrap();
    let src = read_rksnap_bytes(&sample_rksnap()).unwrap();
    let e =
        encode_and_verify(plan_export(&src, &[], &mut SecretPolicy::identity()), false).unwrap();
    let out = dir.join("x.db");
    let man = dir.join("x.db.manifest.json");
    let root = dir.join("x.db.d");
    publish_pair(&out, &man, &e.bytes, &e.manifest, false, None).unwrap();
    let generation = root.join(std::fs::read_link(root.join("current")).unwrap());
    let synced_all = |log: &[std::path::PathBuf]| {
        [&dir, &root, &generation]
            .iter()
            .all(|d| log.iter().any(|l| l == *d))
    };

    // An older release left the database link without its manifest link.
    std::fs::remove_file(&man).unwrap();
    fsync_probe::take_log();
    fsync_probe::fail_once(&dir);
    let err = finish_publication(&out, &man).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Io, "{err}");
    assert!(
        err.to_string().contains("injected barrier failure"),
        "{err}"
    );
    // The rename happened; only its barrier failed.
    assert!(std::fs::read_link(&man).is_ok());

    // Retry takes the already-linked branch and must sync again.
    fsync_probe::take_log();
    let v = finish_publication(&out, &man).unwrap();
    assert_eq!(v.manifest.snapshot_sha256, e.manifest.snapshot_sha256);
    let log = fsync_probe::take_log();
    assert!(
        synced_all(&log),
        "already-linked retry skipped a barrier: {log:?}"
    );

    // A failing barrier on that branch is reported, never success.
    fsync_probe::fail_once(&root);
    assert_eq!(
        finish_publication(&out, &man).unwrap_err().kind(),
        ErrorKind::Io
    );

    // Export retry recovering the same generation (manifest link missing):
    // also synced before success.
    std::fs::remove_file(&man).unwrap();
    fsync_probe::take_log();
    publish_pair(&out, &man, &e.bytes, &e.manifest, false, None).unwrap();
    let log = fsync_probe::take_log();
    assert!(
        synced_all(&log),
        "recovered-generation retry skipped a barrier: {log:?}"
    );
    assert_eq!(
        root.join(std::fs::read_link(root.join("current")).unwrap()),
        generation
    );
    verify_export_files(&out, &man).unwrap();
    drop(std::fs::remove_dir_all(&dir));
}

#[test]
fn export_static_skip_handles_vtep_peers_without_skipping_unknown_keys() {
    for key in [
        "/registry/masterleases-vtep-peers/192.0.2.1",
        "/registry/masterleases-vtep-peers/192.0.2.2",
        "/registry/masterleases-vtep-peers/192.0.2.3",
    ] {
        let reason = export_static_skip(key).expect("vtep-peers record must be skipped");
        assert!(
            reason.contains("server-private") && reason.contains("VXLAN"),
            "{key}: {reason}"
        );
        let plan_reason =
            super::super::plan::static_skip(key).expect("plan must skip vtep-peers record");
        assert!(
            plan_reason.contains("server-private") && plan_reason.contains("VXLAN"),
            "{key}: {plan_reason}"
        );
    }
    for key in [
        "/registry/masterleases-vtep-peers",
        "/registry/masterleases-vtep-peers-extra/192.0.2.1",
        "/registry/masterleases-other/192.0.2.1",
        "/registry/unknown.example.io/items/default/x",
    ] {
        assert_eq!(
            export_static_skip(key),
            None,
            "must not skip unknown key {key}"
        );
        assert_eq!(
            super::super::plan::static_skip(key),
            None,
            "plan must not skip unknown key {key}"
        );
    }
}
