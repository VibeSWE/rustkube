//! F-320: the shipped server accepts the upstream external-snapshotter v8.7.0
//! `VolumeSnapshot` CRD. Its `status.restoreSize` is `type: string` plus
//! `x-kubernetes-int-or-string: true`, which upstream v1.37.3 and kind both
//! accept. `restoreSize` then takes an integer or a string through `/status`.
//! The CRD shapes upstream rejects are still `422`. Everything runs over HTTPS
//! through [`SingleNodeServer::start`], the release binary's construction path.

use serde_json::{Value, json};

use super::served_r2::Https;
use super::*;

/// The upstream file byte for byte, under a license and provenance header.
const CRD_YAML: &str =
    include_str!("../fixtures/external-snapshotter/snapshot.storage.k8s.io_volumesnapshots.yaml");
/// `CRD_YAML` as the JSON `kubectl apply --server-side -f` sends (kubectl
/// decodes the YAML client-side), generated with
/// `python3 -c 'import yaml,json,sys; print(json.dumps(yaml.safe_load(open(sys.argv[1])),
/// separators=(",",":")))' <yaml>`.
const CRD_JSON: &str =
    include_str!("../fixtures/external-snapshotter/snapshot.storage.k8s.io_volumesnapshots.json");
const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const VS: &str = "/apis/snapshot.storage.k8s.io/v1/namespaces/default/volumesnapshots";

/// A one-version CRD whose `spec.p` is `prop`.
fn crd_with(plural: &str, prop: &Value) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.f320.example.com")},
        "spec": {
            "group": "f320.example.com",
            "scope": "Namespaced",
            "names": {"plural": plural, "kind": "F320", "listKind": "F320List"},
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": {"p": prop}},
                }}},
            }],
        },
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_upstream_volume_snapshot_crd_applies_and_restore_size_is_int_or_string() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-node"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);

    // The JSON rendering is the vendored YAML: spot-check what F-320 is about.
    let rendered: Value = serde_json::from_str(CRD_JSON).unwrap();
    let schema = |crd: &Value| crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"].clone();
    let restore_of =
        |crd: &Value| schema(crd)["properties"]["status"]["properties"]["restoreSize"].clone();
    let restore = restore_of(&rendered);
    let pattern = restore["pattern"].as_str().unwrap();
    assert!(
        CRD_YAML.contains(&format!("pattern: {pattern}\n")),
        "{pattern}"
    );
    assert!(CRD_YAML.contains("restoreSize:\n                type: string\n"));

    // `kubectl apply --server-side -f` of the upstream CRD.
    let crd = format!("{CRDS}/volumesnapshots.snapshot.storage.k8s.io");
    let applied = admin
        .apply_body(&format!("{crd}?fieldManager=kubectl"), CRD_JSON)
        .await
        .expect(201);
    assert_eq!(restore_of(&applied.json), restore);
    assert_eq!(restore["type"], "string", "{restore}");
    assert_eq!(restore["x-kubernetes-int-or-string"], true, "{restore}");
    let a = &admin;
    let crd = crd.as_str();
    wait_until("VolumeSnapshot CRD Established", move || async move {
        a.get(crd).await.json["status"]["conditions"]
            .as_array()
            .is_some_and(|cs| {
                cs.iter()
                    .any(|c| c["type"] == "Established" && c["status"] == "True")
            })
    })
    .await;

    let snap = json!({
        "apiVersion": "snapshot.storage.k8s.io/v1",
        "kind": "VolumeSnapshot",
        "metadata": {"name": "snap-1"},
        "spec": {"source": {"persistentVolumeClaimName": "data-0"}},
    });
    let mut obj = admin.post(VS, &snap).await.expect(201).json;

    // The status subresource is how the snapshot controller writes it.
    let status = format!("{VS}/snap-1/status");
    for size in [json!(1_073_741_824_i64), json!("10Gi")] {
        obj["status"] = json!({"readyToUse": true, "restoreSize": size});
        obj = admin.put(&status, &obj).await.expect(200).json;
        assert_eq!(obj["status"]["restoreSize"], size);
        let got = admin.get(&format!("{VS}/snap-1")).await.expect(200);
        assert_eq!(got.json["status"]["restoreSize"], size);
    }
    // Upstream rejects these too: not integer-or-string, or failing `pattern`.
    for bad in [json!(true), json!(1.5), json!({"a": 1}), json!("10 GB")] {
        let mut body = obj.clone();
        body["status"]["restoreSize"] = bad.clone();
        let reply = admin.put(&status, &body).await;
        assert_eq!(reply.code, 422, "restoreSize {bad}: {}", reply.text);
    }
    // The CRD's own CEL rules are live: exactly one source.
    let mut both = snap.clone();
    both["metadata"]["name"] = json!("snap-2");
    both["spec"]["source"]["volumeSnapshotContentName"] = json!("content-0");
    admin.post(VS, &both).await.expect(422);

    // Int-or-string CRD shapes upstream v1.37.3 accepts.
    let int = json!({"type": "integer"});
    let string = json!({"type": "string"});
    for (plural, prop) in [
        (
            "typedints",
            json!({"type": "integer", "x-kubernetes-int-or-string": true}),
        ),
        (
            "allofextras",
            json!({"x-kubernetes-int-or-string": true, "allOf": [
                {"anyOf": [int, string], "maxLength": 8}, {"minimum": 1}]}),
        ),
        (
            "plainanyofs",
            json!({"type": "string", "anyOf": [int, string]}),
        ),
    ] {
        admin.post(CRDS, &crd_with(plural, &prop)).await.expect(201);
    }
    // ... and shapes it rejects.
    for (plural, prop) in [
        (
            "preserves",
            json!({"type": "string", "x-kubernetes-int-or-string": true,
                "x-kubernetes-preserve-unknown-fields": true}),
        ),
        (
            "embeddeds",
            json!({"type": "object", "x-kubernetes-int-or-string": true,
                "x-kubernetes-embedded-resource": true,
                "x-kubernetes-preserve-unknown-fields": true}),
        ),
        (
            "stringfirsts",
            json!({"x-kubernetes-int-or-string": true, "anyOf": [string, int]}),
        ),
        (
            "secondallofs",
            json!({"x-kubernetes-int-or-string": true, "allOf": [
                {"minimum": 1}, {"anyOf": [int, string]}]}),
        ),
    ] {
        let reply = admin.post(CRDS, &crd_with(plural, &prop)).await;
        assert_eq!(reply.code, 422, "{plural}: {}", reply.text);
        admin
            .get(&format!("{CRDS}/{plural}.f320.example.com"))
            .await
            .expect(404);
    }
    handle.shutdown().await.unwrap();
}
