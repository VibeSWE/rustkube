//! F-333 r3 (audit2 R2-02..R2-06) on the shipped server, over HTTPS through
//! [`SingleNodeServer::start`]. Expected causes are what apiextensions-apiserver
//! v0.37.3 produces for the same schemas and values: kube-openapi
//! `InvalidType` turned into `field.TypeInvalid` (`validation.go:221-226`).

use serde_json::{Value, json};

use super::served_r2::{Https, Reply};
use super::*;

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const GROUP: &str = "f333r3.example.com";

/// A one-version CRD with the `/status` subresource and root `schema`.
fn crd(plural: &str, kind: &str, schema: &Value) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{GROUP}")},
        "spec": {"group": GROUP, "scope": "Namespaced",
            "names": {"plural": plural, "kind": kind},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": schema},
                "subresources": {"status": {}}}]},
    })
}

fn spec_schema(spec_props: &Value) -> Value {
    json!({"type": "object", "properties": {
        "spec": {"type": "object", "properties": spec_props}}})
}

fn status_schema(status: &Value) -> Value {
    json!({"type": "object", "properties": {"status": status}})
}

fn cr(kind: &str, name: &str, spec: &Value) -> Value {
    json!({"apiVersion": format!("{GROUP}/v1"), "kind": kind,
        "metadata": {"name": name}, "spec": spec})
}

/// Creates the CRD and waits until its resources are served; returns
/// their collection path.
async fn established(admin: &Https, plural: &str, kind: &str, schema: &Value) -> String {
    admin
        .post(CRDS, &crd(plural, kind, schema))
        .await
        .expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/{plural}");
    let path = base.clone();
    wait_until(&format!("{path} served"), move || {
        let path = path.clone();
        async move { admin.get(&path).await.code == 200 }
    })
    .await;
    base
}

/// `(reason, field, message)` of every cause of a `422`.
fn causes(reply: &Reply) -> Vec<(String, String, String)> {
    assert_eq!(reply.code, 422, "{}", reply.text);
    let mut out: Vec<_> = reply.json["details"]["causes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| {
            let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
            (s("reason"), s("field"), s("message"))
        })
        .collect();
    out.sort();
    out
}

/// One upstream `InvalidType` cause: `FieldValueTypeInvalid` at `field`,
/// the kube-openapi text naming `inner` (the path below the validator's
/// root) and the value quoted as Go `%q`.
fn type_cause(field: &str, inner: &str, type_name: &str, value: &str) -> (String, String, String) {
    let q = format!("{value:?}");
    (
        "FieldValueTypeInvalid".to_owned(),
        field.to_owned(),
        format!("Invalid value: {q}: {inner} in body must be of type {type_name}: {q}"),
    )
}

/// R2-02: an int-or-string union keeps a supported string format whatever
/// `type` it declares (upstream gives it the effective type
/// `[integer,string]` before stripping formats, `validation.go:261-269`,
/// `formats.go:98-108`). Its strings must be hostnames; integers are exempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r3_int_or_string_keeps_string_formats_for_every_declared_type() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r3-union"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let types = ["", "string", "integer", "object", "array"];
    let key = |t: &str| format!("v{t}");
    let mut props = serde_json::Map::new();
    for t in types {
        let mut p = json!({"x-kubernetes-int-or-string": true, "format": "hostname"});
        if !t.is_empty() {
            p["type"] = json!(t);
        }
        if t == "array" {
            // Structural schemas need `items` (schema/validation.go:113-115).
            p["items"] = json!({"type": "string"});
        }
        props.insert(key(t), p);
    }
    let base = established(&admin, "unions", "Union", &spec_schema(&props.into())).await;
    let all = |v: Value| -> Value { types.iter().map(|t| (key(t), v.clone())).collect() };
    for (name, v) in [("ints", json!(7)), ("hosts", json!("example.com"))] {
        let got = admin.post(&base, &cr("Union", name, &all(v))).await;
        assert_eq!(got.code, 201, "{name}: {}", got.text);
    }
    let reply = admin
        .post(&base, &cr("Union", "bad", &all(json!("bad host"))))
        .await;
    let mut want: Vec<_> = types
        .iter()
        .map(|t| {
            let k = key(t);
            let q = r#""bad host""#;
            (
                "FieldValueTypeInvalid".to_owned(),
                format!("spec.{k}"),
                format!("Invalid value: {q}: spec.{k} in body must be of type hostname: {q}"),
            )
        })
        .collect();
    want.sort();
    assert_eq!(causes(&reply), want);
    handle.shutdown().await.unwrap();
}

/// R2-03/R2-04: CRD defaults are validated like upstream `ValidateDefaults`,
/// with `s.ToKubeOpenAPI()`'s raw type and format (`type.go:160-167`), not
/// the live CR conversion: an untyped int-or-string node with `format:
/// hostname` refuses the integer default `7`, while `type: string` with an
/// unknown format accepts the array default `[1]` (with upstream's
/// `unrecognized format` warning). The cause stays `FieldValueTypeInvalid`
/// on create and update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r3_defaults_use_the_raw_schema_type_and_format() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r3-defaults"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let field = "spec.versions[0].schema.openAPIV3Schema.properties[spec].properties[v].default";
    let untyped = json!({"v": {"x-kubernetes-int-or-string": true, "format": "hostname",
        "default": 7}});
    let reply = admin
        .post(CRDS, &crd("untypeds", "Untyped", &spec_schema(&untyped)))
        .await;
    assert_eq!(
        causes(&reply),
        [type_cause(field, "", "hostname", "int64")],
        "create"
    );
    let custom = json!({"v": {"type": "string", "format": "custom-x", "default": [1]}});
    let created = admin
        .post(CRDS, &crd("customs", "Custom", &spec_schema(&custom)))
        .await;
    assert_eq!(created.code, 201, "{}", created.text);
    assert!(
        created
            .warnings
            .iter()
            .any(|w| w.contains("unrecognized format") && w.contains("custom-x")),
        "{:?}",
        created.warnings
    );
    // An update to a default the raw schema refuses keeps the cause.
    let host = |d: &Value| json!({"v": {"type": "string", "format": "hostname", "default": d}});
    let base = established(
        &admin,
        "hosts",
        "Host",
        &spec_schema(&host(&json!("example.com"))),
    )
    .await;
    admin
        .post(&base, &cr("Host", "h", &json!({})))
        .await
        .expect(201);
    let path = format!("{CRDS}/hosts.{GROUP}");
    let mut obj = admin.get(&path).await.expect(200).json;
    obj["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = spec_schema(&host(&json!("a b")));
    let reply = admin.put(&path, &obj).await;
    assert_eq!(
        causes(&reply),
        [type_cause(field, "", "hostname", "a b")],
        "update"
    );
    handle.shutdown().await.unwrap();
}

/// R2-05: a `/status` write runs a separate validator rooted at the status
/// value (`customresource_handler.go:826-827`), where ratcheting never
/// correlates `kind` and `apiVersion` (`ratcheting.go:166-175,220-222`): a
/// stored status whose `kind` a later `format` rejects is refused once a
/// sibling changes, while an identical status still passes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r3_status_type_meta_never_ratchets_at_the_status_root() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r3-status"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let schema = status_schema(&json!({"type": "object", "properties": {
        "kind": {"type": "string", "format": "hostname"},
        "ready": {"type": "boolean"}}}));
    let base = established(&admin, "metas", "Meta", &schema).await;
    // Stored before the schema gained `format: hostname`.
    let stored = json!({"apiVersion": format!("{GROUP}/v1"), "kind": "Meta",
        "metadata": {"name": "m", "namespace": "default",
            "uid": "f3330000-0000-4000-8000-000000000305",
            "creationTimestamp": "2026-12-01T00:00:00Z"},
        "status": {"kind": "a b", "ready": false}});
    handle
        .store()
        .txn(TxnRequest::put(
            format!("/registry/crds/{GROUP}/metas/default/m"),
            serde_json::to_vec(&stored).unwrap(),
        ))
        .await
        .unwrap();
    let path = format!("{base}/m");
    let mut obj = admin.get(&path).await.expect(200).json;
    assert_eq!(obj["status"]["kind"], "a b");
    admin.put(&format!("{path}/status"), &obj).await.expect(200);
    let mut obj2 = admin.get(&path).await.expect(200).json;
    obj2["status"]["ready"] = json!(true);
    let reply = admin.put(&format!("{path}/status"), &obj2).await;
    assert_eq!(
        causes(&reply),
        [type_cause("status.kind", "kind", "hostname", "a b")]
    );
    obj = admin.get(&path).await.expect(200).json;
    assert_eq!(obj["status"]["ready"], false, "refused write left no trace");
    handle.shutdown().await.unwrap();
}

/// R2-06: the status path follows `field.NewPath("status").Child(<path>)`
/// (apimachinery `field/path.go:73-77,92-115`) with the kube-openapi path
/// relative to the status root: an array status is `status.[0]` with
/// `[0] in body`, an `additionalProperties` status `status.k` with
/// `k in body`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r3_status_causes_use_upstream_paths_for_array_and_map_roots() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r3-paths"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let host = json!({"type": "string", "format": "hostname"});
    let roots = [
        (
            "arrays",
            "Array",
            json!({"type": "array", "items": host}),
            json!(["a b"]),
            "status.[0]",
            "[0]",
        ),
        (
            "maps",
            "Map",
            json!({"type": "object", "additionalProperties": host}),
            json!({"k": "a b"}),
            "status.k",
            "k",
        ),
    ];
    for (plural, kind, status, value, field, inner) in roots {
        let base = established(&admin, plural, kind, &status_schema(&status)).await;
        let path = format!("{base}/x");
        let created = admin
            .post(
                &base,
                &json!({"apiVersion": format!("{GROUP}/v1"), "kind": kind,
                    "metadata": {"name": "x"}}),
            )
            .await
            .expect(201);
        let mut obj = created.json;
        obj["status"] = value;
        let reply = admin.put(&format!("{path}/status"), &obj).await;
        assert_eq!(
            causes(&reply),
            [type_cause(field, inner, "hostname", "a b")],
            "{plural}"
        );
    }
    handle.shutdown().await.unwrap();
}

/// F-333-R3-NUMRANGE: upstream keeps `int32`/`int64` on integers and
/// `float`/`double` on numbers (`formats.go:110-114`), and kube-openapi's
/// numeric validator range-checks them (`validator.go:139-204`,
/// `values.go:329-386`). The plain error lands at the validator's nil root:
/// `field.Invalid(nil, "", msg)`, so the cause field is `<nil>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_r3_numeric_formats_are_range_checked() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-r3-numrange"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let props = json!({
        "i": {"type": "integer", "format": "int32"},
        "f": {"type": "number", "format": "float"},
        "d": {"type": "number", "format": "double"},
        "m": {"type": "integer", "format": "int32", "maximum": 5_000_000_000_u64}});
    let base = established(&admin, "numbers", "Number", &spec_schema(&props)).await;
    let range = |msg: &str| {
        vec![(
            "FieldValueInvalid".to_owned(),
            "<nil>".to_owned(),
            format!(r#"Invalid value: "": {msg}"#),
        )]
    };
    let cases = [
        (
            "big",
            json!({"i": 3_000_000_000_u64}),
            "Checked value must be of type integer with format int32 in spec.i",
        ),
        (
            "wide",
            json!({"f": 1e39}),
            "Checked value must be of type number with format float in spec.f",
        ),
        (
            "bound",
            json!({"m": 1}),
            "Maximum boundary value must be of type integer with format int32 in spec.m",
        ),
    ];
    for (name, spec, msg) in cases {
        let reply = admin.post(&base, &cr("Number", name, &spec)).await;
        assert_eq!(causes(&reply), range(msg), "{name}");
    }
    let fine = json!({"i": 2_147_483_647, "f": 3.4e38, "d": 1e300});
    let got = admin.post(&base, &cr("Number", "fine", &fine)).await;
    assert_eq!(got.code, 201, "{}", got.text);
    handle.shutdown().await.unwrap();
}
