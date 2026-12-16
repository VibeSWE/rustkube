//! F-333 r2 (audit2 A2-01/A2-03/A2-04/A2-06/A2-07) on the shipped server,
//! over HTTPS through [`SingleNodeServer::start`]. Expected causes have the
//! form apiextensions-apiserver v0.37.3's own validator (Go 1.26) produced
//! for the same schemas and values: kube-openapi `InvalidType` turned into
//! `field.TypeInvalid`.

use serde_json::{Value, json};

use super::served_r2::{Https, Reply};
use super::*;

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const GROUP: &str = "f333r2.example.com";

fn crd(plural: &str, kind: &str, schema: &Value) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{GROUP}")},
        "spec": {
            "group": GROUP,
            "scope": "Namespaced",
            "names": {"plural": plural, "kind": kind},
            "versions": [{
                "name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": schema},
                "subresources": {"status": {}},
            }],
        },
    })
}

fn spec_schema(spec_props: &Value) -> Value {
    json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": spec_props}}})
}

fn cr(kind: &str, name: &str, spec: &Value) -> Value {
    json!({"apiVersion": format!("{GROUP}/v1"), "kind": kind,
        "metadata": {"name": name}, "spec": spec})
}

async fn wait_listable(admin: &Https, path: &str) {
    let path = path.to_owned();
    wait_until(&format!("{path} served"), move || {
        let path = path.clone();
        async move { admin.get(&path).await.code == 200 }
    })
    .await;
}

/// `(reason, field, message)` of every cause of a `422`.
fn causes(reply: &Reply) -> Vec<(String, String, String)> {
    assert_eq!(reply.code, 422, "{}", reply.text);
    reply.json["details"]["causes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
            (s("reason"), s("field"), s("message"))
        })
        .collect()
}

/// One upstream format cause: `FieldValueTypeInvalid` at `field`, the
/// kube-openapi text naming `inner` (the path below where validation
/// started) and both values quoted as Go `%q`.
fn format_cause(field: &str, inner: &str, format: &str, quoted: &str) -> (String, String, String) {
    (
        "FieldValueTypeInvalid".to_owned(),
        field.to_owned(),
        format!("Invalid value: {quoted}: {inner} in body must be of type {format}: {quoted}"),
    )
}

/// Storage bytes of a CRD as the server writes them.
fn storage_bytes(crd: &Value) -> Vec<u8> {
    use rk_apiserver::ApiKind as _;
    let mut warnings = Vec::new();
    let mut typed: rk_apiserver::kind::types::CustomResourceDefinition = rk_wire::decode_json(
        crd.to_string().as_bytes(),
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

/// A01: an rc16 server ignored `hostname`, so it admitted and stored a CRD
/// whose default `"a b"` is not a hostname. Stored CRDs are compiled without
/// default checks (upstream checks defaults only when the CRD strategy
/// admits them), so it stays served across a refresh and a cold restart and
/// its instances can be read and written. Admitting such a default is still
/// `422`: a create, an update changing it, and (F-320 audit2 R5-3, as
/// upstream's `ValidateDefaults` on every version of an update) a relabel
/// that leaves it unchanged; the stored CRD keeps serving.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r2_rc16_crd_with_now_invalid_default_stays_served_across_restart() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r2-default"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let props = json!({"host": {"type": "string", "format": "hostname", "default": "a b"},
        "n": {"type": "integer"}});
    let name = format!("hdefaults.{GROUP}");
    let names = json!({"plural": "hdefaults", "singular": "hdefault", "kind": "HDefault",
        "listKind": "HDefaultList"});
    let condition = |t: &str, reason: &str, message: &str| {
        json!({"type": t, "status": "True", "reason": reason, "message": message,
            "lastTransitionTime": "2026-12-01T00:00:00Z"})
    };
    let stored = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": name, "generation": 1,
            "uid": "f3330000-0000-4000-8000-000000000001",
            "creationTimestamp": "2026-12-01T00:00:00Z"},
        "spec": {"group": GROUP, "scope": "Namespaced", "names": names,
            "conversion": {"strategy": "None"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": spec_schema(&props)}}]},
        "status": {"acceptedNames": names, "storedVersions": ["v1"], "conditions": [
            condition("NamesAccepted", "NoConflicts", "no conflicts found"),
            condition("Established", "InitialNamesAccepted", "")]},
    });

    // Admission is strict: the same CRD cannot be created today. The cause
    // keeps upstream's reason, value and default path (F-333 audit2 R2-04:
    // `ValidateDefaults` passes kube-openapi's `InvalidType` through as
    // `field.TypeInvalid`, `validation.go:221-226`; the error names the
    // validator's root, the default itself, so its relative path is empty).
    let default_cause = |v: &str| {
        format_cause(
            "spec.versions[0].schema.openAPIV3Schema.properties[spec].properties[host].default",
            "",
            "hostname",
            &format!("{v:?}"),
        )
    };
    let mut create = stored.clone();
    create.as_object_mut().unwrap().remove("status");
    let reply = admin.post(CRDS, &create).await;
    assert_eq!(causes(&reply), [default_cause("a b")], "create");

    let key = format!("/registry/apiextensions.k8s.io/customresourcedefinitions/{name}");
    handle
        .store()
        .txn(TxnRequest::put(key, storage_bytes(&stored)))
        .await
        .unwrap();
    let base = format!("/apis/{GROUP}/v1/namespaces/default/hdefaults");
    wait_listable(&admin, &base).await;
    admin
        .post(
            &base,
            &cr("HDefault", "h1", &json!({"host": "example.com", "n": 1})),
        )
        .await
        .expect(201);

    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r2-default"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    wait_listable(&admin, &base).await;
    let h1 = format!("{base}/h1");
    let mut got = admin.get(&h1).await.expect(200).json;
    assert_eq!(got["spec"]["host"], "example.com");
    let list = admin.get(&base).await.expect(200).json;
    assert_eq!(list["items"].as_array().map(Vec::len), Some(1), "{list}");
    got["metadata"]["labels"] = json!({"touched": "yes"});
    got = admin.put(&h1, &got).await.expect(200).json;
    got["spec"]["n"] = json!(2);
    admin.put(&h1, &got).await.expect(200);
    admin
        .post(
            &base,
            &cr("HDefault", "h2", &json!({"host": "b.example.com"})),
        )
        .await
        .expect(201);

    // A CRD update validates the defaults of the unchanged version too ...
    let crd_path = format!("{CRDS}/{name}");
    let mut obj = admin.get(&crd_path).await.expect(200).json;
    obj["metadata"]["labels"] = json!({"touched": "yes"});
    let reply = admin.put(&crd_path, &obj).await;
    assert_eq!(causes(&reply), [default_cause("a b")], "relabel");
    admin.get(&base).await.expect(200);
    // ... and of a changed default.
    obj["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["host"]
        ["default"] = json!("c d");
    let reply = admin.put(&crd_path, &obj).await;
    assert_eq!(causes(&reply), [default_cause("c d")], "changed default");
    admin.get(&h1).await.expect(200);
    handle.shutdown().await.unwrap();
}

/// A03: upstream ratchets every declared root property but the type meta
/// (`ratcheting.go:167-168,220-221`), so a stored CR whose `metadata.name`
/// a later schema rejects keeps accepting label, finalizer, spec, SSA and
/// `/status` writes; a `/status` write validates only `status`
/// (`customresource/validator.go:111-113`). A new invalid name is `422`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r2_old_dotted_name_ratchets_on_every_write() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r2-name"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let schema = |name: Value| {
        json!({"type": "object", "properties": {
            "metadata": {"type": "object", "properties": {"name": name}},
            "spec": {"type": "object", "properties": {"n": {"type": "integer"}}},
            "status": {"type": "object", "properties": {"ready": {"type": "boolean"}}}}})
    };
    admin
        .post(
            CRDS,
            &crd("names", "Name", &schema(json!({"type": "string"}))),
        )
        .await
        .expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/names");
    wait_listable(&admin, &base).await;
    admin
        .post(&base, &cr("Name", "a.b", &json!({"n": 1})))
        .await
        .expect(201);

    let crd_path = format!("{CRDS}/names.{GROUP}");
    let mut obj = admin.get(&crd_path).await.expect(200).json;
    obj["spec"]["versions"][0]["schema"]["openAPIV3Schema"] =
        schema(json!({"type": "string", "format": "k8s-short-name"}));
    admin.put(&crd_path, &obj).await.expect(200);
    let a = &admin;
    let base_ref = base.as_str();
    let seq = &std::sync::atomic::AtomicUsize::new(0);
    wait_until("k8s-short-name live", move || async move {
        let i = seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let probe = cr("Name", &format!("p.{i}"), &json!({}));
        a.post(base_ref, &probe).await.code == 422
    })
    .await;

    let path = format!("{base}/a.b");
    let mut got = admin.get(&path).await.expect(200).json;
    got["metadata"]["labels"] = json!({"touched": "yes"});
    got = admin.put(&path, &got).await.expect(200).json;
    got["metadata"]["finalizers"] = json!(["example.com/keep"]);
    got = admin.put(&path, &got).await.expect(200).json;
    got["spec"]["n"] = json!(2);
    admin.put(&path, &got).await.expect(200);
    let apply = format!(
        r#"{{"apiVersion":"{GROUP}/v1","kind":"Name","metadata":{{"name":"a.b"}},"spec":{{"n":3}}}}"#
    );
    let applied = admin
        .apply_body(&format!("{path}?fieldManager=f333&force=true"), &apply)
        .await;
    assert_eq!(applied.code, 200, "{}", applied.text);
    got = admin.get(&path).await.expect(200).json;
    assert_eq!(got["spec"]["n"], 3);
    got["status"] = json!({"ready": true});
    got = admin
        .put(&format!("{path}/status"), &got)
        .await
        .expect(200)
        .json;
    assert_eq!(got["status"]["ready"], true);
    got["metadata"]["finalizers"] = json!([]);
    admin.put(&path, &got).await.expect(200);

    let reply = admin.post(&base, &cr("Name", "e.f", &json!({}))).await;
    assert_eq!(
        causes(&reply),
        [format_cause(
            "metadata.name",
            "metadata.name",
            "k8s-short-name",
            r#""e.f""#
        )]
    );
    handle.shutdown().await.unwrap();
}

/// A04: the format left after stripping drives the type check
/// (`validate/type.go:157-167`): a `string` field with a kept format stores
/// an array, an untyped `x-kubernetes-preserve-unknown-fields` field with a
/// kept format rejects a boolean, number or object; a stripped format (or
/// none) changes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r2_kept_formats_drive_type_decisions() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r2-types"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let props = json!({
        "host": {"type": "string", "format": "hostname"},
        "plain": {"type": "string"},
        "custom": {"type": "string", "format": "custom-x"},
        "free": {"x-kubernetes-preserve-unknown-fields": true, "format": "hostname"},
        "loose": {"x-kubernetes-preserve-unknown-fields": true, "format": "custom-x"},
    });
    admin
        .post(CRDS, &crd("types", "Type", &spec_schema(&props)))
        .await
        .expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/types");
    wait_listable(&admin, &base).await;
    let mut n = 0;
    let mut post = |spec: Value| {
        n += 1;
        let body = cr("Type", &format!("t{n}"), &spec);
        let admin = &admin;
        let base = base.clone();
        async move { admin.post(&base, &body).await }
    };

    let stored = post(json!({"host": [1]})).await.expect(201);
    assert_eq!(stored.json["spec"]["host"], json!([1]));
    for ok in [
        json!({"free": "example.com"}),
        json!({"free": [1]}),
        json!({"loose": true}),
        json!({"loose": {"a": 1}}),
    ] {
        post(ok).await.expect(201);
    }
    for (value, data_format) in [
        (json!(true), ""),
        (json!({"a": 1}), ""),
        (json!(5), "int64"),
        (json!(2.5), "float64"),
    ] {
        let reply = post(json!({ "free": value })).await;
        assert_eq!(
            causes(&reply),
            [format_cause(
                "spec.free",
                "spec.free",
                "hostname",
                &format!("{data_format:?}")
            )],
            "{value}"
        );
    }
    for bad in [json!({"plain": [1]}), json!({"custom": [1]})] {
        let reply = post(bad.clone()).await;
        assert_eq!(reply.code, 422, "{bad}: {}", reply.text);
    }

    // F-333-A2-R3-1: removing only `host.format` is a legal CRD update. The
    // stored `host: [1]` (t1) is still served and an unchanged-field relabel
    // ratchets it, while a new write of it is refused.
    let crd_path = format!("{CRDS}/types.{GROUP}");
    let mut def = admin.get(&crd_path).await.expect(200).json;
    def["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]
        ["host"]
        .as_object_mut()
        .unwrap()
        .remove("format");
    admin.put(&crd_path, &def).await.expect(200);
    let mut refused = false;
    for i in 0..100 {
        let probe = admin
            .post(
                &base,
                &cr("Type", &format!("probe{i}"), &json!({"host": [1]})),
            )
            .await;
        if probe.code == 422 {
            refused = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(refused, "the plain-string schema never served");
    let t1 = format!("{base}/t1");
    let got = admin.get(&t1).await.expect(200);
    assert_eq!(got.json["spec"]["host"], json!([1]));
    let mut relabeled = got.json.clone();
    relabeled["metadata"]["labels"] = json!({"r3": "1"});
    let put = admin.put(&t1, &relabeled).await.expect(200);
    assert_eq!(put.json["spec"]["host"], json!([1]));
    assert_eq!(put.json["metadata"]["labels"]["r3"], "1");
    handle.shutdown().await.unwrap();
}

/// A06/A07: format causes carry upstream's reason, field and message on
/// create, update and `/status` (a `/status` write starts at the status
/// node, so the message names the path below `status`), nested fields
/// included; quotes are Go `%q`, in the error and in the CRD warning.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r2_format_causes_match_upstream_on_create_update_and_status() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r2-causes"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let host = json!({"type": "string", "format": "hostname"});
    let schema = json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": {"host": host,
            "odd": {"type": "string", "format": "x\u{7}y"}}},
        "status": {"type": "object", "properties": {"host": host,
            "inner": {"type": "object", "properties": {"host": host}}}}}});
    let created = admin
        .post(CRDS, &crd("causes", "Cause", &schema))
        .await
        .expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/causes");
    wait_listable(&admin, &base).await;

    let reply = admin
        .post(&base, &cr("Cause", "c0", &json!({"host": "a b"})))
        .await;
    let want = format_cause("spec.host", "spec.host", "hostname", r#""a b""#);
    assert_eq!(causes(&reply), std::slice::from_ref(&want));
    assert_eq!(
        reply.json["message"],
        format!(r#"Cause.{GROUP} "c0" is invalid: spec.host: {}"#, want.2)
    );
    let reply = admin
        .post(&base, &cr("Cause", "c0", &json!({"host": "a\u{7}b"})))
        .await;
    assert_eq!(
        causes(&reply),
        [format_cause(
            "spec.host",
            "spec.host",
            "hostname",
            r#""a\ab""#
        )]
    );

    let path = format!("{base}/c1");
    let mut obj = admin
        .post(&base, &cr("Cause", "c1", &json!({"host": "example.com"})))
        .await
        .expect(201)
        .json;
    obj["spec"]["host"] = json!("c d");
    let reply = admin.put(&path, &obj).await;
    assert_eq!(
        causes(&reply),
        [format_cause(
            "spec.host",
            "spec.host",
            "hostname",
            r#""c d""#
        )]
    );

    let mut obj = admin.get(&path).await.expect(200).json;
    obj["status"] = json!({"host": "e f"});
    let reply = admin.put(&format!("{path}/status"), &obj).await;
    assert_eq!(
        causes(&reply),
        [format_cause("status.host", "host", "hostname", r#""e f""#)]
    );
    obj["status"] = json!({"host": "ok.example.com", "inner": {"host": "g h"}});
    let reply = admin.put(&format!("{path}/status"), &obj).await;
    assert_eq!(
        causes(&reply),
        [format_cause(
            "status.inner.host",
            "inner.host",
            "hostname",
            r#""g h""#
        )]
    );
    obj["status"] = json!({"host": "ok.example.com", "inner": {"host": "in.example.com"}});
    admin.put(&format!("{path}/status"), &obj).await.expect(200);
    // The CRD warning quotes the format as Go `%q` does (`\a`).
    assert!(
        created
            .warnings
            .iter()
            .any(|w| w.contains(r#"unrecognized format \"x\\ay\""#)),
        "{:?}",
        created.warnings
    );
    handle.shutdown().await.unwrap();
}
