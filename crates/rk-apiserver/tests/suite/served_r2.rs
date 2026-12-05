//! Served-surface R2 regression tests: what clients can read and store
//! through the kinds the shipped server newly serves (`batch/v1` Jobs,
//! `storage.k8s.io/v1`, `node.k8s.io/v1`). One section per review finding,
//! every scenario a JSON request through the REST layer of an
//! [`ApiPipeline`] configured like `rustkube-server-single` (the default
//! built-in admission chain).

use rk_admission::AdmissionChain;
use rk_apiserver::rest::RestReply;
use rk_apiserver::{ApiPipeline, PipelineConfig};
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

type Api = ApiPipeline<MvccCacher>;

/// The pipeline `rustkube-server-single` builds (`server::new_pipeline`).
fn api() -> Api {
    ApiPipeline::new(MvccCacher::new()).with_config(PipelineConfig {
        elide_noop_updates: true,
        admission: Some(AdmissionChain::default()),
    })
}

fn req(api: &Api, m: Method, p: &str, body: Value) -> (u16, Value) {
    json_of(call(api, m, p, &body))
}

/// `(code, body, Warning header payloads)`.
fn req_w(api: &Api, m: Method, p: &str, body: Value) -> (u16, Value, Vec<String>) {
    match call(api, m, p, &body) {
        RestReply::Response(r) => (
            r.code,
            serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            r.warnings,
        ),
        _ => (0, Value::Null, Vec::new()),
    }
}

#[track_caller]
fn ok(api: &Api, m: Method, p: &str, body: Value) -> Value {
    let (c, o) = req(api, m, p, body);
    assert!(c == 200 || c == 201, "{m:?} {p}: {c} {o}");
    o
}

fn message(o: &Value) -> &str {
    o["message"].as_str().unwrap_or_default()
}

fn causes(o: &Value) -> Vec<String> {
    o["details"]["causes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            format!(
                "{} {}",
                c["field"].as_str().unwrap_or_default(),
                c["reason"].as_str().unwrap_or_default()
            )
        })
        .collect()
}

const VAS: &str = "/apis/storage.k8s.io/v1/volumeattachments";
const CSINODES: &str = "/apis/storage.k8s.io/v1/csinodes";
const OTHER_UID: &str = "22222222-2222-4222-8222-222222222222";

fn volume_attachment(name: &str) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
        "metadata": {"name": name},
        "spec": {"attacher": "csi.example.com", "nodeName": "node-a",
                 "source": {"persistentVolumeName": "pv-1"}},
    })
}

fn csi_node(name: &str) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "CSINode",
        "metadata": {"name": name},
        "spec": {"drivers": [{"name": "csi.example.com", "nodeID": "n-1"}]},
    })
}

// ---------------------------------------------------------------------------
// Finding 2: `rest.BeforeUpdate` common object-meta validation
// ---------------------------------------------------------------------------

/// A PUT carrying a different, non-empty UID is
/// `422 metadata.uid: field is immutable`, reported before the kind's own
/// rules, and the stored UID is unchanged. (`/status` writes onto the stored
/// object's metadata, so a UID sent there is never stored either.)
#[test]
fn f2_put_with_another_uid_is_rejected_for_volume_attachment_and_csi_node() {
    let a = api();
    for (base, obj) in [
        (VAS, volume_attachment("va")),
        (CSINODES, csi_node("node-a")),
    ] {
        let created = ok(&a, Method::Post, base, obj);
        let name = created["metadata"]["name"].as_str().unwrap();
        let uid = created["metadata"]["uid"].clone();
        let mut put = created.clone();
        put["metadata"]["uid"] = json!(OTHER_UID);
        // Also break a kind-specific rule: the common error comes first.
        put["spec"] = json!({});
        let (c, o) = req(&a, Method::Put, &format!("{base}/{name}"), put.clone());
        assert_eq!(c, 422, "{base}: {o}");
        assert_eq!(
            causes(&o).first().map(String::as_str),
            Some("metadata.uid FieldValueInvalid"),
            "{o}"
        );
        assert!(message(&o).contains("metadata.uid: Invalid value"), "{o}");
        assert!(message(&o).contains("field is immutable"), "{o}");
        if base == VAS {
            put["spec"] = created["spec"].clone();
            let (c, o) = req(&a, Method::Put, &format!("{base}/{name}/status"), put);
            assert!(c == 422 || o["metadata"]["uid"] == uid, "{c} {o}");
        }
        let (_, cur) = req(&a, Method::Get, &format!("{base}/{name}"), Value::Null);
        assert_eq!(cur["metadata"]["uid"], uid);
    }
}

/// While an object is being deleted no finalizer can be added.
#[test]
fn f2_no_new_finalizer_while_deleting() {
    let a = api();
    for (base, mut obj) in [
        (VAS, volume_attachment("va")),
        (CSINODES, csi_node("node-a")),
    ] {
        obj["metadata"]["finalizers"] = json!(["example.com/hold"]);
        let created = ok(&a, Method::Post, base, obj);
        let path = format!("{base}/{}", created["metadata"]["name"].as_str().unwrap());
        let (c, o) = req(&a, Method::Delete, &path, Value::Null);
        assert_eq!(c, 200, "{o}");
        let mut cur = ok(&a, Method::Get, &path, Value::Null);
        assert!(cur["metadata"]["deletionTimestamp"].is_string(), "{cur}");
        cur["metadata"]["finalizers"] = json!(["example.com/hold", "example.com/more"]);
        let (c, o) = req(&a, Method::Put, &path, cur.clone());
        assert_eq!(c, 422, "{o}");
        assert!(
            message(&o).contains(
                "metadata.finalizers: Forbidden: no new finalizers can be added if the object is being deleted"
            ),
            "{o}"
        );
        // Removing the last finalizer still completes the deletion.
        cur["metadata"]["finalizers"] = json!([]);
        let (c, o) = req(&a, Method::Put, &path, cur);
        assert_eq!(c, 200, "{o}");
        assert_eq!(req(&a, Method::Get, &path, Value::Null).0, 404);
    }
}

// ---------------------------------------------------------------------------
// Finding 3: `spec.source.inlineVolumeSpec` is a validated inline PV spec
// ---------------------------------------------------------------------------

fn inline_attachment(name: &str, spec: Value) -> Value {
    json!({
        "apiVersion": "storage.k8s.io/v1", "kind": "VolumeAttachment",
        "metadata": {"name": name},
        "spec": {"attacher": "csi.example.com", "nodeName": "node-a",
                 "source": {"inlineVolumeSpec": spec}},
    })
}

#[test]
fn f3_empty_inline_volume_spec_is_rejected() {
    let a = api();
    let (c, o) = req(&a, Method::Post, VAS, inline_attachment("va", json!({})));
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        causes(&o),
        [
            "spec.source.inlineVolumeSpec.csi FieldValueRequired",
            "spec.source.inlineVolumeSpec.accessModes FieldValueRequired",
            "spec.source.inlineVolumeSpec FieldValueRequired",
        ],
        "{o}"
    );
    assert!(
        message(&o).contains(
            "spec.source.inlineVolumeSpec.csi: Required value: has to be specified in the context of inline volumes"
        ),
        "{o}"
    );
}

#[test]
fn f3_inline_volume_spec_rules_and_nested_defaults() {
    let a = api();
    let csi = json!({"driver": "csi.example.com", "volumeHandle": "vol-1"});
    // A valid inline CSI spec is stored as sent (no PV-level defaults).
    let o = ok(
        &a,
        Method::Post,
        VAS,
        inline_attachment("good", json!({"accessModes": ["ReadWriteOnce"], "csi": csi})),
    );
    assert_eq!(
        o["spec"]["source"]["inlineVolumeSpec"],
        json!({"accessModes": ["ReadWriteOnce"], "csi": csi}),
        "{o}"
    );
    // `capacity` and `claimRef` are forbidden inline; the CSI source is checked.
    let (c, o) = req(
        &a,
        Method::Post,
        VAS,
        inline_attachment(
            "bad",
            json!({
                "accessModes": ["ReadWriteOnce"],
                "capacity": {"storage": "1Gi"},
                "claimRef": {"namespace": "ns", "name": "claim"},
                "csi": {"driver": "csi.example.com"},
            }),
        ),
    );
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        causes(&o),
        [
            "spec.source.inlineVolumeSpec.claimRef FieldValueForbidden",
            "spec.source.inlineVolumeSpec.capacity FieldValueForbidden",
            "spec.source.inlineVolumeSpec.csi.volumeHandle FieldValueRequired",
        ],
        "{o}"
    );
    // A non-CSI source: `csi` is required; the nested hostPath default
    // (`type: ""`) was applied before validation.
    let (c, o) = req(
        &a,
        Method::Post,
        VAS,
        inline_attachment(
            "hp",
            json!({"accessModes": ["ReadWriteOnce"], "hostPath": {"path": "/data"}}),
        ),
    );
    assert_eq!(c, 422, "{o}");
    assert_eq!(
        causes(&o),
        ["spec.source.inlineVolumeSpec.csi FieldValueRequired"],
        "{o}"
    );
}
