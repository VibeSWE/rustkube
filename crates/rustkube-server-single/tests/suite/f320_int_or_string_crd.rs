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
/// A `f320.example.com` CRD with `spec` properties `props`.
fn crd_with_props(plural: &str, kind: &str, props: &Value) -> Value {
    let mut c = crd_with(plural, &json!({}));
    c["spec"]["names"]["kind"] = json!(kind);
    c["spec"]["names"]["listKind"] = json!(format!("{kind}List"));
    c["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"] =
        props.clone();
    c
}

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

pub(super) const LEGACY_GROUP: &str = "f320legacy.example.com";

/// A CRD as an rc16 server admitted and stored it (established). `v1` is
/// served and is the storage version; `v1beta1` is not served.
pub(super) fn stored_crd(plural: &str, kind: &str, v1: &Value, v1beta1: &Value) -> Value {
    let names = json!({"plural": plural, "singular": plural.trim_end_matches('s'),
        "kind": kind, "listKind": format!("{kind}List")});
    // Converged as the naming controller leaves it, so loading writes nothing.
    let condition = |t: &str, reason: &str, message: &str| {
        json!({"type": t, "status": "True", "reason": reason, "message": message,
            "lastTransitionTime": "2026-12-01T00:00:00Z"})
    };
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{LEGACY_GROUP}"), "generation": 1,
            "uid": format!("f3200000-0000-4000-8000-{:012}", plural.len()),
            "creationTimestamp": "2026-12-01T00:00:00Z"},
        "spec": {"group": LEGACY_GROUP, "scope": "Namespaced", "names": names,
            "conversion": {"strategy": "None"},
            "versions": [
                {"name": "v1", "served": true, "storage": true,
                 "schema": {"openAPIV3Schema": v1}, "subresources": {"status": {}}},
                {"name": "v1beta1", "served": false, "storage": false,
                 "schema": {"openAPIV3Schema": v1beta1}}]},
        "status": {"acceptedNames": names, "storedVersions": ["v1"], "conditions": [
            condition("NamesAccepted", "NoConflicts", "no conflicts found"),
            condition("Established", "InitialNamesAccepted", "")]},
    })
}

/// rc16 admitted all four int-or-string forms; upstream and a strict compile
/// refuse them (audit2 A2-1).
fn legacy_schema() -> Value {
    let ios = |extra: Value| {
        let mut p = json!({"x-kubernetes-int-or-string": true});
        if let (Some(p), Value::Object(e)) = (p.as_object_mut(), extra) {
            p.extend(e);
        }
        p
    };
    let fields = json!({
        "reversed": ios(json!({"anyOf": [{"type": "string"}, {"type": "integer"}]})),
        "documented": ios(json!({"anyOf": [
            {"type": "integer", "description": "a count"}, {"type": "string", "title": "pct"}]})),
        "wrapped": ios(json!({"allOf": [
            {"minimum": 1}, {"anyOf": [{"type": "integer"}, {"type": "string"}]}]})),
        "free": ios(json!({"x-kubernetes-preserve-unknown-fields": true})),
    });
    json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": fields},
        "status": {"type": "object", "properties": fields},
    }})
}

pub(super) fn valid_schema() -> Value {
    json!({"type": "object", "properties": {"spec": {"type": "object", "properties": {
        "port": {"x-kubernetes-int-or-string": true}}}}})
}

/// Storage bytes of a CRD, as the server writes them.
pub(super) fn storage_bytes(crd: &Value) -> Vec<u8> {
    storage_bytes_raw(&crd.to_string())
}

/// Storage bytes of a CRD given as JSON text: raw JSON values (`default`,
/// `enum`, `example`) keep their exact bytes, spacing and key order included.
fn storage_bytes_raw(crd: &str) -> Vec<u8> {
    use rk_apiserver::ApiKind as _;
    let mut warnings = Vec::new();
    let mut typed: rk_apiserver::kind::types::CustomResourceDefinition = rk_wire::decode_json(
        crd.as_bytes(),
        &rk_wire::DecodeOptions {
            validation: rk_wire::FieldValidation::Ignore,
            max_len: usize::MAX,
            ..rk_wire::DecodeOptions::default()
        },
        &mut warnings,
    )
    .unwrap();
    typed.stamp_type_meta();
    let mut out = Vec::new();
    typed.encode_for_storage(&mut out).unwrap();
    out
}

fn legacy_cr(name: &str, a: &Value, b: &Value) -> Value {
    json!({"apiVersion": format!("{LEGACY_GROUP}/v1"), "kind": "Legacy",
        "metadata": {"name": name},
        "spec": {"reversed": a, "documented": b, "wrapped": a, "free": b}})
}

pub(super) async fn wait_listable(admin: &Https, path: &str) {
    let path = path.to_owned();
    wait_until(&format!("{path} served"), move || {
        let path = path.clone();
        async move { admin.get(&path).await.code == 200 }
    })
    .await;
}

/// F-320 r2 (audit2 A2-1): CRDs an rc16 server stored with the four legacy
/// int-or-string forms keep serving on the shipped server. That holds through
/// a live refresh, a restart, CR writes, `/status`, watch, a metadata-only CRD
/// update and the finalizer-driven delete. A create, or an update that changes
/// the legacy version's schema, gets the strict rules (`422`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r2_rc16_legacy_crds_keep_serving_across_restart_update_and_delete() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-legacy"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let legacy = stored_crd("legacies", "Legacy", &legacy_schema(), &valid_schema());
    // A legacy form only in the unserved version, beside a valid served one.
    let mixed = stored_crd("mixeds", "Mixed", &valid_schema(), &legacy_schema());
    for crd in [&legacy, &mixed] {
        let name = crd["metadata"]["name"].as_str().unwrap();
        let mut create = crd.clone();
        create.as_object_mut().unwrap().remove("status");
        let reply = admin.post(CRDS, &create).await;
        assert_eq!(reply.code, 422, "{name}: create is strict: {}", reply.text);
        admin.get(&format!("{CRDS}/{name}")).await.expect(404);
        // As rc16 left it in the store; the live watch refresh picks it up.
        let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
        let put = TxnRequest::put(key, storage_bytes(crd));
        handle.store().txn(put).await.unwrap();
    }
    let crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/legacies");
    let mixed_crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/mixeds");
    wait_listable(&admin, &crs).await;
    wait_listable(&admin, &mixed_crs).await;
    admin
        .post(&crs, &legacy_cr("before-restart", &json!(8), &json!("8%")))
        .await
        .expect(201);

    // Cold load after a restart.
    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-legacy"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    wait_listable(&admin, &crs).await;
    wait_listable(&admin, &mixed_crs).await;
    let got = admin
        .get(&format!("{crs}/before-restart"))
        .await
        .expect(200);
    assert_eq!(got.json["spec"]["documented"], "8%");
    let port = json!({"apiVersion": format!("{LEGACY_GROUP}/v1"), "kind": "Mixed",
        "metadata": {"name": "m1"}, "spec": {"port": "http"}});
    admin.post(&mixed_crs, &port).await.expect(201);
    admin
        .get(&format!(
            "/apis/{LEGACY_GROUP}/v1beta1/namespaces/default/mixeds"
        ))
        .await
        .expect(404);

    // Value validation still runs on the legacy schemas.
    let list = admin.get(&crs).await.expect(200);
    let rv = list.json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut obj = admin
        .post(&crs, &legacy_cr("w1", &json!(3), &json!("50%")))
        .await
        .expect(201)
        .json;
    for (field, bad) in [
        ("reversed", json!(true)),
        ("wrapped", json!(0)),
        ("free", json!([1])),
    ] {
        let mut cr = legacy_cr("bad", &json!(1), &json!(1));
        cr["spec"][field] = bad.clone();
        let reply = admin.post(&crs, &cr).await;
        assert_eq!(reply.code, 422, "{field}={bad}: {}", reply.text);
    }
    obj["spec"]["reversed"] = json!("4");
    obj = admin.put(&format!("{crs}/w1"), &obj).await.expect(200).json;
    obj["status"] = json!({"reversed": 5, "documented": "5%"});
    let status = admin
        .put(&format!("{crs}/w1/status"), &obj)
        .await
        .expect(200);
    assert_eq!(status.json["status"]["reversed"], 5);
    assert_eq!(status.json["spec"]["reversed"], "4");
    obj = status.json;
    obj["status"]["wrapped"] = json!(0);
    admin
        .put(&format!("{crs}/w1/status"), &obj)
        .await
        .expect(422);
    // A watch from before the writes sees them.
    let watch = format!("{crs}?watch=1&resourceVersion={rv}&timeoutSeconds=1");
    let events = admin.get(&watch).await.expect(200);
    assert!(events.text.contains(r#""type":"ADDED""#), "{}", events.text);
    assert!(events.text.contains(r#""name":"w1""#), "{}", events.text);

    // Metadata-only CRD update: the unchanged schema is ratcheted.
    let crd_path = format!("{CRDS}/legacies.{LEGACY_GROUP}");
    let mut crd = admin.get(&crd_path).await.expect(200).json;
    crd["metadata"]["labels"] = json!({"f320": "relabeled"});
    let mut crd = admin.put(&crd_path, &crd).await.expect(200).json;
    // Changing the legacy version's schema gets the strict rules.
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["description"] = json!("edited");
    let reply = admin.put(&crd_path, &crd).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    assert!(reply.text.contains("spec.versions[0]"), "{}", reply.text);

    // Delete: finalizer cleanup removes the CRs, then the definition.
    admin.delete(&crd_path).await;
    let (a, path) = (&admin, crd_path.as_str());
    wait_until("legacy CRD deleted", move || async move {
        a.get(path).await.code == 404
    })
    .await;
    handle.shutdown().await.unwrap();
}

/// F-320 r2 (audit2 A2-3): upstream's nested restrictions on admission. A CEL
/// rule, `title` or `description` inside the `allOf[0]` pair wrapper is `422`
/// and nothing is stored. A field-level CEL rule on an int-or-string field
/// runs for both union arms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r2_nested_wrapper_rules_are_422_and_field_cel_covers_both_arms() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-cel"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let pair = json!([{"type": "integer"}, {"type": "string"}]);
    for (plural, extra) in [
        (
            "nestedcels",
            json!({"x-kubernetes-validations": [{"rule": "false"}]}),
        ),
        ("nestedtitles", json!({"maxLength": 5, "title": "t"})),
        ("nesteddescs", json!({"description": "d"})),
    ] {
        let mut wrapper = json!({"anyOf": pair});
        if let (Some(w), Value::Object(e)) = (wrapper.as_object_mut(), extra) {
            w.extend(e);
        }
        let prop = json!({"x-kubernetes-int-or-string": true, "allOf": [wrapper]});
        let reply = admin.post(CRDS, &crd_with(plural, &prop)).await;
        assert_eq!(reply.code, 422, "{plural}: {}", reply.text);
        assert!(
            reply.text.contains("forbidden inside"),
            "{plural}: {}",
            reply.text
        );
        let gone = format!("{CRDS}/{plural}.f320.example.com");
        admin.get(&gone).await.expect(404);
    }

    let rule = "type(self) == int ? self > 0 : self != 'blocked'";
    let prop = json!({"x-kubernetes-int-or-string": true,
        "x-kubernetes-validations": [{"rule": rule, "message": "bad port"}]});
    admin
        .post(CRDS, &crd_with("celports", &prop))
        .await
        .expect(201);
    let crs = "/apis/f320.example.com/v1/namespaces/default/celports";
    wait_listable(&admin, crs).await;
    for (i, (p, code)) in [
        (json!(5), 201),
        (json!(0), 422),
        (json!("http"), 201),
        (json!("blocked"), 422),
    ]
    .into_iter()
    .enumerate()
    {
        let cr = json!({"apiVersion": "f320.example.com/v1", "kind": "F320",
            "metadata": {"name": format!("p{i}")}, "spec": {"p": p}});
        let reply = admin.post(crs, &cr).await;
        assert_eq!(reply.code, code, "p={p}: {}", reply.text);
        if code == 422 {
            assert!(reply.text.contains("bad port"), "p={p}: {}", reply.text);
        }
    }
    handle.shutdown().await.unwrap();
}

pub(super) async fn seed(handle: &ServerHandle, name: &str, bytes: Vec<u8>) {
    let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
    handle
        .store()
        .txn(TxnRequest::put(key, bytes))
        .await
        .unwrap();
}

/// F-320 r3 (audit2 R2-1): "schema unchanged" is decided semantically, like
/// upstream (`v1/conversion.go:58-70` decodes raw JSON,
/// `validation.go:203-218` compares). An rc16 CRD stored with a spaced array
/// default and reordered object-default keys keeps its legacy forms through a
/// GET, relabel, PUT round trip, and the relabel keeps the generation (r4,
/// audit2 R3-2: `strategy.go:91-107` compares the decoded spec). A real
/// default change, or a new version with a legacy form, is still 422; an
/// allowed spec change bumps the generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r3_rc16_raw_json_defaults_compare_semantically_on_update() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-raw"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let schema = raw_defaults_schema();
    let crd = stored_crd("rawdefaults", "RawDefault", &schema, &valid_schema())
        .to_string()
        .replace(r#""__ARR__""#, "[1, 2]")
        .replace(r#""__OBJ__""#, r#"{"b": 1, "a": 2}"#);
    let bytes = storage_bytes_raw(&crd);
    let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
    assert!(
        has(b"[1, 2]") && has(br#"{"b": 1, "a": 2}"#),
        "raw bytes stored as rc16 wrote them"
    );
    let name = format!("rawdefaults.{LEGACY_GROUP}");
    seed(&handle, &name, bytes).await;
    let crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/rawdefaults");
    wait_listable(&admin, &crs).await;

    let path = format!("{CRDS}/{name}");
    let mut got = admin.get(&path).await.expect(200).json;
    let list = &got["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["list"];
    assert_eq!(list["default"], json!([1, 2]));
    let generation = got["metadata"]["generation"].clone();
    assert!(generation.as_i64().is_some(), "{got}");
    got["metadata"]["labels"] = json!({"f320": "relabeled"});
    let relabeled = admin.put(&path, &got).await.expect(200).json;
    assert_eq!(
        relabeled["metadata"]["generation"], generation,
        "a relabel with reformatted JSON values keeps the generation"
    );
    let reread = admin.get(&path).await.expect(200).json;
    assert_eq!(reread["metadata"]["generation"], generation);
    assert_eq!(reread["metadata"]["labels"]["f320"], "relabeled");

    let mut changed = relabeled.clone();
    changed["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["list"]["default"] = json!([1, 3]);
    let reply = admin.put(&path, &changed).await;
    assert_eq!(
        reply.code, 422,
        "a real default change is Strict: {}",
        reply.text
    );
    assert!(reply.text.contains("spec.versions[0]"), "{}", reply.text);

    let mut added = relabeled.clone();
    let versions = added["spec"]["versions"].as_array_mut().unwrap();
    versions.push(json!({"name": "v2", "served": false, "storage": false,
        "schema": {"openAPIV3Schema": legacy_schema()}}));
    let reply = admin.put(&path, &added).await;
    assert_eq!(reply.code, 422, "a new version is Strict: {}", reply.text);
    assert!(reply.text.contains("spec.versions[2]"), "{}", reply.text);
    let now = admin.get(&path).await.expect(200).json;
    assert_eq!(now["spec"]["versions"].as_array().map(Vec::len), Some(2));
    assert_eq!(now["spec"], relabeled["spec"], "nothing persisted");

    // An allowed spec change (the valid version's schema) bumps the generation.
    let mut allowed = now.clone();
    allowed["spec"]["versions"][1]["schema"]["openAPIV3Schema"]["description"] = json!("r4 edit");
    let bumped = admin.put(&path, &allowed).await.expect(200).json;
    let next = generation.as_i64().map(|g| g + 1);
    assert_eq!(bumped["metadata"]["generation"].as_i64(), next, "{bumped}");
    let reread = admin.get(&path).await.expect(200).json;
    assert_eq!(reread["metadata"]["generation"].as_i64(), next);

    handle.shutdown().await.unwrap();
}

/// The rc16 legacy schema plus an integer-array `list` and an object `obj`,
/// both with a placeholder raw default (`"__ARR__"`, `"__OBJ__"`).
fn raw_defaults_schema() -> Value {
    let mut schema = legacy_schema();
    let spec = &mut schema["properties"]["spec"]["properties"];
    spec["list"] = json!({"type": "array", "items": {"type": "integer"}, "default": "__ARR__"});
    spec["obj"] = json!({"type": "object", "default": "__OBJ__", "properties": {
        "a": {"type": "integer"}, "b": {"type": "integer"}}});
    schema
}

/// F-320 r4 (audit2 R3-1): numbers keep Go's
/// `UnmarshalCaseSensitivePreserveInts` types (`int64` exact). Editing a
/// stored rc16 CRD's int64 default above 2^53 to its float64-equal neighbour
/// is a schema change, so it is Strict: 422, and storage (bytes and mod
/// revision) is untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r4_int64_default_edit_is_422_with_storage_unchanged() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-int64"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let schema = raw_defaults_schema();
    let crd = stored_crd("bigintdefaults", "BigIntDefault", &schema, &valid_schema())
        .to_string()
        .replace(r#""__ARR__""#, "[9007199254740992, 2]")
        .replace(r#""__OBJ__""#, r#"{"b": 1, "a": 2}"#);
    let bytes = storage_bytes_raw(&crd);
    let name = format!("bigintdefaults.{LEGACY_GROUP}");
    seed(&handle, &name, bytes).await;
    let crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/bigintdefaults");
    wait_listable(&admin, &crs).await;
    let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
    let path = format!("{CRDS}/{name}");
    let before = admin.get(&path).await.expect(200).json;
    let list = &before["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["list"];
    assert_eq!(list["default"], json!([9_007_199_254_740_992_i64, 2]));
    let changed = before
        .to_string()
        .replace("9007199254740992", "9007199254740993");
    assert_ne!(changed, before.to_string());
    let changed: Value = serde_json::from_str(&changed).unwrap();
    let h = &handle;
    let entry = |key: String| async move {
        let e = h.store().get(key.as_bytes(), None).await.unwrap().0;
        e.map(|e| (e.mod_rev, e.value))
    };
    let stored = entry(key.clone()).await;
    assert!(stored.is_some());
    let reply = admin.put(&path, &changed).await;
    assert_eq!(
        reply.code, 422,
        "2^53 + 1 is a different int64 default: {}",
        reply.text
    );
    assert!(reply.text.contains("spec.versions[0]"), "{}", reply.text);
    let after = admin.get(&path).await.expect(200).json;
    assert_eq!(after, before, "nothing persisted");
    assert_eq!(entry(key).await, stored, "storage unchanged");
    handle.shutdown().await.unwrap();
}

/// The raw JSON text of `"key":<value>` in `text` (first occurrence).
fn raw_field(text: &str, key: &str) -> String {
    let pat = format!("\"{key}\":");
    let Some(at) = text.find(&pat) else {
        return String::new();
    };
    let rest = &text[at + pat.len()..];
    let end = rest.find([',', '}']).unwrap_or(rest.len());
    rest[..end].to_owned()
}

/// F-320 r5 (audit2 R4-1): schema values compile to what upstream decodes
/// (`UnmarshalCaseSensitivePreserveInts`: an integer token above `i64::MAX`
/// is a `float64`), so a PUT editing a default from 9223372036854775808 to
/// 9223372036854775809 (one `float64`, so the generation stays) and a
/// singleton enum alike cannot leave a refreshed server and a cold load
/// with different defaulting or enum results. A CRD created with an integer
/// default above 2^53 is refused (upstream: not a JSON integer); one stored
/// that way still serves, and its custom resources get the default then
/// fail validation, as upstream's do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r5_u64_default_and_enum_edits_compile_alike_on_refresh_and_cold_load() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-u64"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let group = "f320.example.com";
    let crs = format!("/apis/{group}/v1/namespaces/default/u64s");
    let props = json!({"p": {"type": "number", "default": 9_223_372_036_854_775_808_u64},
        "q": {"type": "number", "enum": [9_223_372_036_854_775_808_u64]}});
    admin
        .post(CRDS, &crd_with_props("u64s", "U64", &props))
        .await
        .expect(201);
    wait_listable(&admin, &crs).await;
    let path = format!("{CRDS}/u64s.{group}");

    // What a custom resource gets: the defaulted `p` bytes, and the codes of
    // `q` writes of both spellings.
    let seq = std::sync::atomic::AtomicUsize::new(0);
    let observe = |admin: Https| {
        let crs = crs.clone();
        let n = seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        async move {
            let cr = |name: String, spec: Value| {
                json!({"apiVersion": format!("{group}/v1"), "kind": "U64",
                    "metadata": {"name": name}, "spec": spec})
            };
            let created = admin
                .post(&crs, &cr(format!("d{n}"), json!({})))
                .await
                .expect(201);
            let mut codes = Vec::new();
            for (i, q) in [9_223_372_036_854_775_808_u64, 9_223_372_036_854_775_809_u64]
                .into_iter()
                .enumerate()
            {
                let reply = admin
                    .post(&crs, &cr(format!("q{n}-{i}"), json!({"q": q})))
                    .await;
                codes.push(reply.code);
            }
            (raw_field(&created.text, "p"), codes)
        }
    };
    let before = observe(Https::admin(&handle)).await;

    let mut obj = admin.get(&path).await.expect(200).json;
    let generation = obj["metadata"]["generation"].clone();
    let spec_props = &mut obj["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]
        ["properties"];
    spec_props["p"]["default"] = json!(9_223_372_036_854_775_809_u64);
    spec_props["q"]["enum"] = json!([9_223_372_036_854_775_809_u64]);
    let put = admin.put(&path, &obj).await.expect(200);
    assert_eq!(
        put.json["metadata"]["generation"], generation,
        "one float64 for upstream: the spec is unchanged"
    );
    assert!(
        put.text.contains("9223372036854775809"),
        "raw bytes kept: {}",
        put.text
    );
    // The live server: its next write refreshes onto the new revision (the
    // watch refresh or the write-fence retry, both `refresh_compiled`).
    let refreshed = observe(Https::admin(&handle)).await;

    // A cold load of the same revision.
    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-u64"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    wait_listable(&admin, &crs).await;
    let cold = observe(Https::admin(&handle)).await;
    assert_eq!(
        cold, refreshed,
        "a cold load and a refreshed server compile the same revision alike"
    );
    assert_eq!(refreshed, before, "and like the original spelling");
    // Go value: float64 2^63 (no longer the exact u64 9223372036854775808).
    // Its bytes differ from Go's `9223372036854776000` only by the response
    // encoder (F-347). The `q` codes follow F-348 (the write's own 2^63 + 1
    // stays a u64 here).
    assert_eq!(
        before.0.parse::<f64>().ok(),
        Some(2_f64.powi(63)),
        "{before:?}"
    );
    assert!(
        before.0.contains(['.', 'e']) || before.0.ends_with("776000"),
        "a float64 spelling: {before:?}"
    );
    assert_eq!(before.1, [201, 422], "{before:?}");

    // Integer typed: a create is refused (2^63 is no JSON integer upstream);
    // a stored one still serves and its resources fail value validation.
    let int_props = json!({"p": {"type": "integer", "default": 9_223_372_036_854_775_808_u64}});
    let reply = admin
        .post(CRDS, &crd_with_props("u64ints", "U64Int", &int_props))
        .await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    let int_schema = json!({"type": "object", "properties": {"spec": {"type": "object",
        "properties": int_props}}});
    let stored = stored_crd("u64ints", "U64Int", &int_schema, &valid_schema());
    seed(
        &handle,
        &format!("u64ints.{LEGACY_GROUP}"),
        storage_bytes(&stored),
    )
    .await;
    let int_crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/u64ints");
    wait_listable(&admin, &int_crs).await;
    let cr = json!({"apiVersion": format!("{LEGACY_GROUP}/v1"), "kind": "U64Int",
        "metadata": {"name": "i0"}, "spec": {}});
    let reply = admin.post(&int_crs, &cr).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    assert!(reply.text.contains("spec.p"), "{}", reply.text);

    // R5-3 (r6): an API update validates the defaults of every version, the
    // unchanged one included (upstream `ValidateDefaults`; only the CEL cost
    // of an unchanged version is skipped). A relabel of this stored CRD is
    // 422 like upstream, nothing is written, and the definition keeps
    // serving; its finalizer-driven delete still completes.
    let int_name = format!("u64ints.{LEGACY_GROUP}");
    let int_path = format!("{CRDS}/{int_name}");
    let before = crd_entry(&handle, &int_name).await;
    let mut obj = admin.get(&int_path).await.expect(200).json;
    obj["metadata"]["labels"] = json!({"review": "one"});
    let reply = admin.put(&int_path, &obj).await;
    assert_eq!(reply.code, 422, "relabel: {}", reply.text);
    assert!(
        reply
            .text
            .contains("spec.versions[0].schema.openAPIV3Schema")
            && reply.text.contains("properties[p].default"),
        "{}",
        reply.text
    );
    assert_eq!(
        crd_entry(&handle, &int_name).await,
        before,
        "nothing written"
    );
    let again = admin.get(&int_path).await.expect(200).json;
    assert_eq!(
        again["metadata"]["resourceVersion"], obj["metadata"]["resourceVersion"],
        "{again}"
    );
    admin.get(&int_crs).await.expect(200);
    admin.delete(&int_path).await;
    let (a, p) = (&admin, int_path.as_str());
    wait_until("u64ints CRD deleted", move || async move {
        a.get(p).await.code == 404
    })
    .await;
    handle.shutdown().await.unwrap();
}

/// F-320 r3 (audit2 R2-2): `properties.metadata` at a nested value-validation
/// node is 422 on create and on a schema edit, with nothing stored (upstream
/// `schema/validation.go:285-290,366-369`). Legal sibling constraints on the
/// `allOf[0]` pair wrapper stay accepted and enforced.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r3_nested_metadata_is_422_on_create_and_schema_edit() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-meta"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let pair = json!([{"type": "integer"}, {"type": "string"}]);
    let bad = json!({"x-kubernetes-int-or-string": true,
        "properties": {"metadata": {"type": "string"}},
        "allOf": [{"anyOf": pair, "properties": {"metadata": {"maxLength": 1}}}]});
    let reply = admin.post(CRDS, &crd_with("nestedmetas", &bad)).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    admin
        .get(&format!("{CRDS}/nestedmetas.f320.example.com"))
        .await
        .expect(404);

    let legal = json!({"x-kubernetes-int-or-string": true,
        "allOf": [{"anyOf": pair, "maxLength": 5, "minimum": 1}]});
    admin
        .post(CRDS, &crd_with("legalwraps", &legal))
        .await
        .expect(201);
    let crs = "/apis/f320.example.com/v1/namespaces/default/legalwraps";
    wait_listable(&admin, crs).await;
    for (i, (p, code)) in [
        (json!(3), 201),
        (json!(0), 422),
        (json!("abc"), 201),
        (json!("abcdef"), 422),
    ]
    .into_iter()
    .enumerate()
    {
        let cr = json!({"apiVersion": "f320.example.com/v1", "kind": "F320",
            "metadata": {"name": format!("w{i}")}, "spec": {"p": p}});
        let reply = admin.post(crs, &cr).await;
        assert_eq!(reply.code, code, "p={p}: {}", reply.text);
    }

    let path = format!("{CRDS}/legalwraps.f320.example.com");
    let before = admin.get(&path).await.expect(200).json;
    let mut edit = before.clone();
    edit["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["p"] = bad;
    let reply = admin.put(&path, &edit).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    let after = admin.get(&path).await.expect(200).json;
    assert_eq!(after["spec"], before["spec"], "nothing persisted");
    handle.shutdown().await.unwrap();
}

/// F-320 r3 (audit2 R2-3): persisted CRDs with a field-level rule plus a rule
/// in an `allOf` branch. An ordinary branch is an rc16 shape: the CRD keeps
/// serving and its field rule is enforced. The canonical `allOf[0]` pair
/// wrapper with a rule was never admissible (not rc16, not upstream), so even
/// the stored compile refuses it and that CRD is not served. The same holds
/// for a rule one `allOf` below a non-pure wrapper (r4, audit2 R3-3): such a
/// wrapper is a current shape only, so its whole subtree gets the current
/// restrictions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r3_persisted_field_rule_with_allof_rule() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-rules"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let pair = json!([{"type": "integer"}, {"type": "string"}]);
    let field_rule = json!([{"rule": "type(self) == int ? self > 0 : self != 'blocked'",
        "message": "bad p"}]);
    let with_p = |p: Value| {
        json!({"type": "object", "properties": {"spec": {"type": "object",
            "properties": {"p": p}}}})
    };
    let ordinary = with_p(json!({"x-kubernetes-int-or-string": true,
        "x-kubernetes-validations": field_rule,
        "allOf": [{"anyOf": pair}, {"x-kubernetes-validations": [{"rule": "true"}]}]}));
    let wrapper = with_p(json!({"x-kubernetes-int-or-string": true,
        "x-kubernetes-validations": field_rule,
        "allOf": [{"anyOf": pair, "x-kubernetes-validations": [{"rule": "true"}]}]}));
    let deeper = with_p(json!({"x-kubernetes-int-or-string": true,
        "x-kubernetes-validations": field_rule,
        "allOf": [{"anyOf": pair,
            "allOf": [{"x-kubernetes-validations": [{"rule": "false"}]}]}]}));
    let rc16 = stored_crd("ordinaryrules", "OrdinaryRule", &ordinary, &valid_schema());
    let never = stored_crd("wrapperrules", "WrapperRule", &wrapper, &valid_schema());
    let deep = stored_crd("deeperrules", "DeeperRule", &deeper, &valid_schema());
    let log_mark = rustkube_server_single::log::cursor();
    let refused = [
        // R5-5: the report names the field and a fixed reason only.
        (
            "deeperrules",
            storage_bytes(&deep),
            "properties.p.allOf[0].allOf[0]",
        ),
        (
            "wrapperrules",
            storage_bytes(&never),
            "properties.p.allOf[0]",
        ),
    ];
    for (plural, bytes, _) in &refused {
        seed(&handle, &format!("{plural}.{LEGACY_GROUP}"), bytes.clone()).await;
    }
    seed(
        &handle,
        &format!("ordinaryrules.{LEGACY_GROUP}"),
        storage_bytes(&rc16),
    )
    .await;

    let crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/ordinaryrules");
    wait_listable(&admin, &crs).await;
    for (i, (p, code)) in [
        (json!(5), 201),
        (json!(0), 422),
        (json!("ok"), 201),
        (json!("blocked"), 422),
    ]
    .into_iter()
    .enumerate()
    {
        let cr = json!({"apiVersion": format!("{LEGACY_GROUP}/v1"), "kind": "OrdinaryRule",
            "metadata": {"name": format!("r{i}")}, "spec": {"p": p}});
        let reply = admin.post(&crs, &cr).await;
        assert_eq!(reply.code, code, "p={p}: {}", reply.text);
        if code == 422 {
            assert!(reply.text.contains("bad p"), "p={p}: {}", reply.text);
        }
    }
    // Seeded first and refused on load; the stored object is left as it was.
    admin
        .get(&format!(
            "/apis/{LEGACY_GROUP}/v1/namespaces/default/wrapperrules"
        ))
        .await
        .expect(404);
    let stored = admin
        .get(&format!("{CRDS}/wrapperrules.{LEGACY_GROUP}"))
        .await
        .expect(200)
        .json;
    let p = &stored["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["p"];
    assert_eq!(p["allOf"][0]["x-kubernetes-validations"][0]["rule"], "true");
    admin
        .get(&format!(
            "/apis/{LEGACY_GROUP}/v1/namespaces/default/deeperrules"
        ))
        .await
        .expect(404);
    let stored = admin
        .get(&format!("{CRDS}/deeperrules.{LEGACY_GROUP}"))
        .await
        .expect(200)
        .json;
    let p = &stored["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["p"];
    assert_eq!(
        p["allOf"][0]["allOf"][0]["x-kubernetes-validations"][0]["rule"],
        "false"
    );

    // R4-3: each refusal is reported once, with the compile error, as a WARN
    // log line and a Warning Event on the CRD; the stored CRD (seeded with
    // converged status) is never written: same bytes, same mod revision.
    for (plural, bytes, needle) in &refused {
        let name = format!("{plural}.{LEGACY_GROUP}");
        let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
        let entry = handle
            .store()
            .get(key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .unwrap();
        assert_eq!(
            entry.value.as_ref(),
            bytes.as_slice(),
            "{name}: stored bytes"
        );
        let event_path = format!(
            "/api/v1/namespaces/default/events/{name}.rk-not-served-{}",
            entry.mod_rev.0
        );
        let (a, ev_ref) = (&admin, event_path.as_str());
        wait_until(&format!("{name} not-served event"), move || async move {
            a.get(ev_ref).await.code == 200
        })
        .await;
        let ev = admin.get(&event_path).await.expect(200).json;
        assert_eq!(ev["type"], "Warning", "{ev}");
        assert_eq!(ev["reason"], rk_apiserver::REASON_NOT_SERVED, "{ev}");
        assert_eq!(ev["involvedObject"]["kind"], "CustomResourceDefinition");
        assert_eq!(ev["involvedObject"]["name"], name.as_str());
        let message = ev["message"].as_str().unwrap_or_default();
        assert!(message.contains(needle), "{name}: {message}");
        let logged = rustkube_server_single::log::entries_since(log_mark)
            .into_iter()
            .filter(|e| {
                e.component == "crd-controller"
                    && e.event == "crd_not_served"
                    && e.detail.contains(name.as_str())
            })
            .collect::<Vec<_>>();
        assert_eq!(logged.len(), 1, "{name}: one WARN line: {logged:?}");
        assert!(logged[0].detail.contains(needle), "{:?}", logged[0]);
        let after = handle
            .store()
            .get(key.as_bytes(), None)
            .await
            .unwrap()
            .0
            .unwrap();
        assert_eq!(
            (after.mod_rev, after.value.as_ref()),
            (entry.mod_rev, bytes.as_slice()),
            "{name}: the refused CRD is never written"
        );
    }
    handle.shutdown().await.unwrap();
}

/// 2^63 + 30720 and its binary64 neighbours, each as an integer token or as
/// the shortest float spelling (what `serde_json` writes; a parser without
/// `float_roundtrip` reads `9.223372036854807e18` one ulp high).
const F320_R6_NUMBERS: [(&str, &str, u64); 4] = [
    ("f320exact", "9223372036854806528", 0x43e0_0000_0000_000f),
    ("f320short", "9.223372036854807e18", 0x43e0_0000_0000_000f),
    ("f320below", "9223372036854804480", 0x43e0_0000_0000_000e),
    ("f320above", "9.223372036854809e18", 0x43e0_0000_0000_0010),
];

/// Every raw `"key":<number>` token in `text`, decoded by `str::parse`
/// (correctly rounded): the oracle never decodes with `serde_json`.
fn raw_bits(text: &str, key: &str) -> Vec<u64> {
    let pat = format!("\"{key}\":");
    text.match_indices(&pat)
        .map(|(at, _)| {
            let rest = &text[at + pat.len()..];
            let end = rest.find([',', '}', ']']).unwrap_or(rest.len());
            rest[..end].trim().parse::<f64>().map_or(0, f64::to_bits)
        })
        .collect()
}

/// Each [`F320_R6_NUMBERS`] field appears `n` times in `text` with its bits.
#[track_caller]
fn assert_bits(what: &str, text: &str, n: usize) {
    for (key, _, bits) in F320_R6_NUMBERS {
        let got = raw_bits(text, key);
        assert_eq!(got.len(), n, "{what}: {key} count: {text}");
        for b in got {
            assert_eq!(
                b, bits,
                "{what}: {key} is {b:#018x}, want {bits:#018x}: {text}"
            );
        }
    }
}

/// The bits of the raw `default` token of property `key` in an OpenAPI
/// document.
fn openapi_default_bits(text: &str, key: &str) -> Option<u64> {
    let text: String = text.split_whitespace().collect();
    let at = text.find(&format!("\"{key}\":{{"))?;
    let rest = text.get(at..)?;
    let d = rest.find("\"default\":")?;
    if rest.get(..d)?.contains('}') {
        return None;
    }
    let tok = rest.get(d + "\"default\":".len()..)?;
    let end = tok.find([',', '}'])?;
    tok.get(..end)?.parse::<f64>().ok().map(f64::to_bits)
}

/// F-320 r6 (audit2 R5-1): number defaults and values above 2^63 keep their
/// exact binary64 (`float_roundtrip`, as Go's `strconv.ParseFloat`) through
/// the compiled default, the published OpenAPI, CEL, POST, GET, LIST, watch
/// and a restart. Defaults and values are spelled both as integer tokens and
/// as the shortest float spelling; every check decodes the raw response
/// token with `str::parse`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r6_number_defaults_keep_their_exact_binary64_end_to_end() {
    for (_, spelled, bits) in F320_R6_NUMBERS {
        assert_eq!(
            spelled.parse::<f64>().map(f64::to_bits),
            Ok(bits),
            "{spelled}"
        );
    }
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-bits"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let group = "f320.example.com";
    let props: serde_json::Map<String, Value> = F320_R6_NUMBERS
        .iter()
        .map(|(k, _, _)| {
            (
                (*k).to_owned(),
                json!({"type": "number", "default": format!("__{k}__")}),
            )
        })
        .collect();
    let mut crd = crd_with_props("bits", "Bits", &Value::Object(props));
    let rule = "self.f320short == self.f320exact && self.f320exact - self.f320below == 2048.0 \
                && self.f320above - self.f320exact == 2048.0";
    let spec = &mut crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"];
    spec["x-kubernetes-validations"] = json!([{"rule": rule, "message": "f320 bits"}]);
    let mut text = crd.to_string();
    for (k, spelled, _) in F320_R6_NUMBERS {
        text = text.replace(&format!("\"__{k}__\""), spelled);
    }
    admin.send_raw("POST", CRDS, &text).await.expect(201);
    let crs = format!("/apis/{group}/v1/namespaces/default/bits");
    wait_listable(&admin, &crs).await;

    // The published OpenAPI keeps each default's binary64.
    let v3 = format!("/openapi/v3/apis/{group}/v1");
    let a = &admin;
    let v3_ref = v3.as_str();
    wait_until("bits OpenAPI published", move || async move {
        let r = a.get(v3_ref).await;
        r.code == 200 && r.text.contains("f320exact")
    })
    .await;
    let doc = admin.get(&v3).await.expect(200).text;
    for (k, _, bits) in F320_R6_NUMBERS {
        assert_eq!(
            openapi_default_bits(&doc, k).map(|b| format!("{b:#018x}")),
            Some(format!("{bits:#018x}")),
            "published default of {k}"
        );
    }

    let rv = admin.get(&crs).await.expect(200).json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let cr = |name: &str, spec: &str| {
        format!(
            r#"{{"apiVersion":"{group}/v1","kind":"Bits","metadata":{{"name":"{name}"}},"spec":{spec}}}"#
        )
    };
    // Defaulted: CEL sees the compiled defaults' exact values.
    let created = admin
        .send_raw("POST", &crs, &cr("defaulted", "{}"))
        .await
        .expect(201);
    assert_bits("POST defaulted", &created.text, 1);
    // Explicit values, each spelled the other way round.
    let swapped = r#"{"f320exact":9.223372036854807e18,"f320short":9223372036854806528,
        "f320below":9.223372036854805e18,"f320above":9223372036854808576}"#;
    let created = admin
        .send_raw("POST", &crs, &cr("explicit", swapped))
        .await
        .expect(201);
    assert_bits("POST explicit", &created.text, 1);
    // CEL compares exact values: one ulp off is refused.
    let off = r#"{"f320short":9223372036854808576}"#;
    let reply = admin.send_raw("POST", &crs, &cr("off", off)).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    assert!(reply.text.contains("f320 bits"), "{}", reply.text);

    let check_reads = |admin: Https, phase: &'static str| {
        let crs = crs.clone();
        async move {
            for name in ["defaulted", "explicit"] {
                let got = admin.get(&format!("{crs}/{name}")).await.expect(200);
                assert_bits(&format!("{phase} GET {name}"), &got.text, 1);
            }
            let list = admin.get(&crs).await.expect(200);
            assert_bits(&format!("{phase} LIST"), &list.text, 2);
        }
    };
    check_reads(Https::admin(&handle), "live").await;
    let events = admin
        .get(&format!(
            "{crs}?watch=1&resourceVersion={rv}&timeoutSeconds=1"
        ))
        .await
        .expect(200);
    assert_bits("watch", &events.text, 2);

    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-bits"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    wait_listable(&admin, &crs).await;
    check_reads(Https::admin(&handle), "restarted").await;
    let created = admin
        .send_raw("POST", &crs, &cr("cold", "{}"))
        .await
        .expect(201);
    assert_bits("POST after restart", &created.text, 1);
    handle.shutdown().await.unwrap();
}

/// The mod revision and bytes of CRD `name` in the store.
async fn crd_entry(handle: &ServerHandle, name: &str) -> (u64, Vec<u8>) {
    let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
    let e = handle
        .store()
        .get(key.as_bytes(), None)
        .await
        .unwrap()
        .0
        .unwrap();
    (e.mod_rev.0, e.value.to_vec())
}

/// F-320 r6 (audit2 R5-2): a stored CRD whose defaults hold unknown fields
/// (an object property, an array item, embedded-resource `metadata`) serves
/// each default pruned in its own structural context, like upstream's
/// `PruneDefaults` deep copy, on create, read of a stored resource missing
/// the properties, watch and cold load. The CRD itself is never rewritten
/// and still publishes its defaults as written; a create with such a
/// default is refused (upstream `requirePrunedDefaults`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r6_stored_unpruned_defaults_are_served_pruned() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-prune"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let props = json!({
        "p": {"type": "object", "properties": {"kept": {"type": "string"}},
              "default": {"kept": "yes", "extra": "unexpected"}},
        "l": {"type": "array", "items": {"type": "object",
              "properties": {"a": {"type": "string"}}},
              "default": [{"a": "1", "b": "2"}]},
        "e": {"type": "object", "x-kubernetes-embedded-resource": true,
              "properties": {"s": {"type": "string"}},
              "default": {"apiVersion": "v1", "kind": "K", "s": "v", "z": 1,
                          "metadata": {"name": "n", "bogus": 1, "labels": {"a": 1}}}},
    });
    let schema = json!({"type": "object", "properties": {"spec": {"type": "object",
        "properties": props}}});
    let crd = stored_crd("pruneds", "Pruned", &schema, &valid_schema());
    let name = format!("pruneds.{LEGACY_GROUP}");
    let mut create = crd.clone();
    create.as_object_mut().unwrap().remove("status");
    let reply = admin.post(CRDS, &create).await;
    assert_eq!(
        reply.code, 422,
        "unpruned defaults on create: {}",
        reply.text
    );
    let bytes = storage_bytes(&crd);
    seed(&handle, &name, bytes.clone()).await;
    let crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/pruneds");
    wait_listable(&admin, &crs).await;
    let stored = crd_entry(&handle, &name).await;
    assert_eq!(stored.1, bytes, "seeded bytes");

    let want = json!({"e": {"apiVersion": "v1", "kind": "K", "metadata": {"name": "n"},
        "s": "v"}, "l": [{"a": "1"}], "p": {"kept": "yes"}});
    let rv = admin.get(&crs).await.expect(200).json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let obj = |n: &str| {
        json!({"apiVersion": format!("{LEGACY_GROUP}/v1"), "kind": "Pruned",
            "metadata": {"name": n}, "spec": {}})
    };
    let created = admin.post(&crs, &obj("created")).await.expect(201);
    assert_eq!(created.json["spec"], want, "create");
    // A stored resource missing every defaulted property (as an older
    // release or an import left it): defaulted on read.
    let mut raw = obj("raw");
    raw["metadata"]["namespace"] = json!("default");
    raw["metadata"]["uid"] = json!("f3200000-0000-4000-8000-000000000062");
    raw["metadata"]["creationTimestamp"] = json!("2026-12-01T00:00:00Z");
    let raw_key = format!("/registry/crds/{LEGACY_GROUP}/pruneds/default/raw");
    handle
        .store()
        .txn(TxnRequest::put(raw_key, serde_json::to_vec(&raw).unwrap()))
        .await
        .unwrap();
    let check_reads = |admin: Https, phase: &'static str| {
        let (crs, want) = (crs.clone(), want.clone());
        async move {
            for n in ["created", "raw"] {
                let got = admin.get(&format!("{crs}/{n}")).await.expect(200);
                assert_eq!(got.json["spec"], want, "{phase} GET {n}");
            }
            let list = admin.get(&crs).await.expect(200).json;
            let items = list["items"].as_array().cloned().unwrap_or_default();
            assert_eq!(items.len(), 2, "{phase}: {list}");
            for item in items {
                assert_eq!(item["spec"], want, "{phase} LIST");
            }
        }
    };
    check_reads(Https::admin(&handle), "live").await;
    let events = admin
        .get(&format!(
            "{crs}?watch=1&resourceVersion={rv}&timeoutSeconds=1"
        ))
        .await
        .expect(200);
    let specs: Vec<Value> = events
        .text
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .map(|e| e["object"]["spec"].clone())
        .collect();
    assert_eq!(
        specs,
        [want.clone(), want.clone()],
        "watch: {}",
        events.text
    );
    // The published schema and the CRD keep the defaults as written.
    let got = admin.get(&format!("{CRDS}/{name}")).await.expect(200).json;
    let p = &got["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["p"];
    assert_eq!(p["default"]["extra"], "unexpected", "{got}");
    assert_eq!(
        crd_entry(&handle, &name).await,
        stored,
        "the CRD is never rewritten"
    );

    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-prune"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    wait_listable(&admin, &crs).await;
    check_reads(Https::admin(&handle), "cold load").await;
    let cold = admin.post(&crs, &obj("cold")).await.expect(201);
    assert_eq!(cold.json["spec"], want, "create after cold load");
    assert_eq!(
        crd_entry(&handle, &name).await,
        stored,
        "the CRD is never rewritten"
    );
    handle.shutdown().await.unwrap();
}

/// F-320 r6 (audit2 R5-5): the WARN line and the Warning Event for a stored
/// CRD refused on load name the field and a fixed reason only: a refused
/// CEL rule, default and enum holding a sentinel never reach either sink.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r6_refusal_reports_carry_no_schema_literals() {
    let sentinel = "rk-sentinel-5f3c9";
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-sentinel"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let schema = json!({"type": "object", "properties": {"spec": {"type": "object",
        "x-kubernetes-validations": [{"rule": format!("self.p == '{sentinel}' &&"),
            "message": sentinel}],
        "properties": {"p": {"type": "string", "default": sentinel, "enum": [sentinel]}}}}});
    let crd = stored_crd("sentinels", "Sentinel", &schema, &valid_schema());
    let name = format!("sentinels.{LEGACY_GROUP}");
    // The Event lands in `default`: let bootstrap finish creating it.
    wait_listable(&admin, "/api/v1/namespaces/default/events").await;
    let mark = rustkube_server_single::log::cursor();
    seed(&handle, &name, storage_bytes(&crd)).await;
    let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
    let entry = handle
        .store()
        .get(key.as_bytes(), None)
        .await
        .unwrap()
        .0
        .unwrap();
    let event_path = format!(
        "/api/v1/namespaces/default/events/{name}.rk-not-served-{}",
        entry.mod_rev.0
    );
    // A direct store write bypasses after_crd_write. A custom route
    // polls the CRD watch, while a built-in Event GET does not. Trigger
    // reconciliation here instead of racing the 10s background resync.
    let refused_path = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/sentinels");
    admin.get(&refused_path).await.expect(404);
    let (a, ev_ref) = (&admin, event_path.as_str());
    wait_until(&format!("{name} not-served event"), move || async move {
        a.get(ev_ref).await.code == 200
    })
    .await;
    let ev = admin.get(&event_path).await.expect(200);
    let message = ev.json["message"].as_str().unwrap_or_default();
    assert!(
        message.contains("x-kubernetes-validations[0].rule: Invalid value"),
        "{message}"
    );
    assert!(!ev.text.contains(sentinel), "Event: {}", ev.text);
    let logged = rustkube_server_single::log::entries_since(mark);
    let warn = logged
        .iter()
        .filter(|e| e.event == "crd_not_served" && e.detail.contains(name.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(warn.len(), 1, "{logged:?}");
    assert!(
        warn[0].detail.contains("x-kubernetes-validations[0].rule"),
        "{:?}",
        warn[0]
    );
    for e in &logged {
        assert!(!e.detail.contains(sentinel), "log: {e:?}");
    }
    admin.get(&refused_path).await.expect(404);
    handle.shutdown().await.unwrap();
}
