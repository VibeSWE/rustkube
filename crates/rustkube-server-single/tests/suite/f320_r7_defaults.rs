//! F-320 r7: CRD schema defaults follow upstream v1.37.3's own algorithms
//! over HTTPS through [`SingleNodeServer::start`]. Pruning is a literal port
//! of `apiextensions-apiserver/pkg/apiserver/schema/pruning/algorithm.go`
//! (audit2 R6-1). Admission is a literal port of
//! `apiserver/schema/defaulting/validation.go` `ValidateDefaults` (R6-2..R6-5,
//! plus the raw kube-openapi formats F-333 R2-03/R2-04 need). Only a
//! structural old version lifts `requirePrunedDefaults` (R6-6). Every
//! refusal is checked on a regular `POST` or `PUT`, with its cause.

use serde_json::{Value, json};

use super::f320_int_or_string_crd::{
    LEGACY_GROUP, seed, storage_bytes, stored_crd, valid_schema, wait_listable,
};
use super::served_r2::{Https, Reply};
use super::*;

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const GROUP: &str = "f320r7.example.com";

/// The kind of the CRD `plural` (kinds must differ within a group).
fn kind_of(plural: &str) -> String {
    let mut c = plural.chars();
    c.next()
        .map(|f| format!("{}{}", f.to_ascii_uppercase(), c.as_str()))
        .unwrap_or_default()
}

/// A new one-version `GROUP` CRD whose `spec` has `props`.
fn new_crd(plural: &str, props: &Value) -> Value {
    let kind = kind_of(plural);
    json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{GROUP}")},
        "spec": {"group": GROUP, "scope": "Namespaced",
            "names": {"plural": plural, "kind": kind, "listKind": format!("{kind}List")},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": props}}}}}]},
    })
}

/// The `spec` schema of a CRD whose `spec` has `props`.
fn spec_schema(props: &Value) -> Value {
    json!({"type": "object", "properties": {"spec": {"type": "object", "properties": props}}})
}

/// Seeds a CRD as an older server stored it, with `v1`'s `spec` holding
/// `props`, and waits until it serves. Returns its resource path.
async fn stored(handle: &ServerHandle, admin: &Https, plural: &str, props: &Value) -> String {
    let mut crd = stored_crd(
        plural,
        &kind_of(plural),
        &spec_schema(props),
        &valid_schema(),
    );
    // A distinct uid per seeded CRD (`stored_crd` derives it from the length).
    let n: u64 = plural.bytes().map(u64::from).sum();
    crd["metadata"]["uid"] = json!(format!("f3207000-0000-4000-8000-{n:012}"));
    let name = format!("{plural}.{LEGACY_GROUP}");
    seed(handle, &name, storage_bytes(&crd)).await;
    wait_listable(
        admin,
        &format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/{plural}"),
    )
    .await;
    format!("{CRDS}/{name}")
}

/// A metadata-only `PUT` of the CRD at `path`.
async fn relabel(admin: &Https, path: &str) -> Reply {
    let mut crd = admin.get(path).await.expect(200).json;
    crd["metadata"]["labels"] = json!({"f320": "r7"});
    admin.put(path, &crd).await
}

/// `(reason, field)` of every cause of a refusal.
fn causes(reply: &Reply) -> Vec<(String, String)> {
    reply.json["details"]["causes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .map(|c| {
            let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
            (s("reason"), s("field"))
        })
        .collect()
}

/// Asserts `reply` is a `422` whose only cause is `reason` at a field
/// ending in `field`.
#[track_caller]
fn assert_refused(what: &str, reply: &Reply, reason: &str, field: &str) {
    assert_eq!(reply.code, 422, "{what}: {}", reply.text);
    let got = causes(reply);
    assert!(
        got.len() == 1 && got.iter().all(|(r, f)| r == reason && f.ends_with(field)),
        "{what}: want one {reason} at ...{field}, got {got:?}: {}",
        reply.text
    );
}

/// The `spec` a create of an empty `plural` resource comes back with, as
/// the create and a read return it.
async fn defaulted_spec(admin: &Https, crs: &str, plural: &str, name: &str) -> Value {
    let obj = json!({"apiVersion": format!("{LEGACY_GROUP}/v1"), "kind": kind_of(plural),
        "metadata": {"name": name}, "spec": {}});
    let created = admin.post(crs, &obj).await.expect(201);
    let got = admin.get(&format!("{crs}/{name}")).await.expect(200);
    assert_eq!(got.json["spec"], created.json["spec"], "GET {name}");
    created.json["spec"].clone()
}

/// audit2 R6-1: `skipPrune` reaches the items of a preserved array (its
/// default keeps undeclared item fields), and a boolean
/// `additionalProperties` gives a nil child schema (the key stays, the
/// nested object is emptied). The admission and serving paths share the
/// upstream algorithm.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_defaults_prune_preserved_items_and_boolean_maps_like_upstream() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-prune"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let l = json!({"type": "array", "x-kubernetes-preserve-unknown-fields": true,
        "items": {"type": "object", "properties": {"a": {"type": "string"}}},
        "default": [{"a": "1", "b": "2"}]});
    let m = json!({"type": "object", "additionalProperties": true,
        "default": {"k": {"extra": 1}}});
    // The preserved default is already pruned: accepted, and served as is.
    let reply = admin
        .post(CRDS, &new_crd("preserveds", &json!({"l": l})))
        .await;
    assert_eq!(reply.code, 201, "preserved items default: {}", reply.text);
    let crs = format!("/apis/{GROUP}/v1/namespaces/default/preserveds");
    wait_listable(&admin, &crs).await;
    let obj = json!({"apiVersion": format!("{GROUP}/v1"), "kind": "Preserveds",
        "metadata": {"name": "a"}, "spec": {}});
    let created = admin.post(&crs, &obj).await.expect(201);
    assert_eq!(created.json["spec"], json!({"l": [{"a": "1", "b": "2"}]}));
    // Under a boolean map the nested object is pruned: refused on create
    // (`requirePrunedDefaults`), served pruned from a stored CRD.
    let reply = admin.post(CRDS, &new_crd("maps", &json!({"m": m}))).await;
    assert_refused(
        "boolean map default",
        &reply,
        "FieldValueInvalid",
        "properties[m].default",
    );
    stored(&handle, &admin, "prunesr7", &json!({"l": l, "m": m})).await;
    let crs = format!("/apis/{LEGACY_GROUP}/v1/namespaces/default/prunesr7");
    let spec = defaulted_spec(&admin, &crs, "prunesr7", "a").await;
    assert_eq!(spec, json!({"l": [{"a": "1", "b": "2"}], "m": {"k": {}}}));
    handle.shutdown().await.unwrap();
}

/// audit2 R6-2: a default is checked against the declared type
/// (`s.ToKubeOpenAPI()`); `x-kubernetes-int-or-string` only widens values
/// of resources. The resources themselves still take both forms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_typed_int_or_string_default_meets_its_declared_type() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-type"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let p = json!({"type": "string", "x-kubernetes-int-or-string": true, "default": 7});
    let reply = admin.post(CRDS, &new_crd("typeds", &json!({"p": p}))).await;
    assert_refused(
        "create",
        &reply,
        "FieldValueTypeInvalid",
        "properties[p].default",
    );
    let path = stored(&handle, &admin, "typedsr7", &json!({"p": p})).await;
    let reply = relabel(&admin, &path).await;
    assert_refused(
        "relabel",
        &reply,
        "FieldValueTypeInvalid",
        "properties[p].default",
    );

    let mut p = p;
    p.as_object_mut().unwrap().remove("default");
    admin
        .post(CRDS, &new_crd("untypeds", &json!({"p": p})))
        .await
        .expect(201);
    let crs = format!("/apis/{GROUP}/v1/namespaces/default/untypeds");
    wait_listable(&admin, &crs).await;
    for (name, v) in [("int", json!(7)), ("str", json!("7"))] {
        let obj = json!({"apiVersion": format!("{GROUP}/v1"), "kind": "Untypeds",
            "metadata": {"name": name}, "spec": {"p": v}});
        let got = admin.post(&crs, &obj).await.expect(201);
        assert_eq!(got.json["spec"]["p"], v, "{name}");
    }
    handle.shutdown().await.unwrap();
}

/// F-320 audit2 R7-4: a fractional default of an untyped int-or-string
/// node with a kept format is refused naming the decoded value's Go kind,
/// `float64` (kube-openapi `type.go:102-104,160-162`), never `double`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_4_fractional_default_names_float64() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-4"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let p = json!({"x-kubernetes-int-or-string": true, "format": "ipv4", "default": 2.5});
    let reply = admin
        .post(CRDS, &new_crd("fractions", &json!({"p": p})))
        .await;
    assert_refused(
        "create",
        &reply,
        "FieldValueTypeInvalid",
        "properties[p].default",
    );
    let message = reply.json["details"]["causes"][0]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    println!("F320-R7-4 cause: {message}");
    assert!(
        message.contains(r#"must be of type ipv4: "float64""#) && !message.contains("double"),
        "{}",
        reply.text
    );
    handle.shutdown().await.unwrap();
}

/// audit2 R6-3: a metadata-only update checks the default with the field's
/// CEL rules (old = default, then old = nil) and decodes embedded
/// `metadata` without dropping invalid fields. Both CRDs stay loadable.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_updates_check_default_cel_and_typed_metadata() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-cel"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let cel = json!({"p": {"type": "string", "default": "bad",
        "x-kubernetes-validations": [{"rule": "self != 'bad'"}]}});
    let path = stored(&handle, &admin, "celsr7", &cel).await;
    let reply = relabel(&admin, &path).await;
    assert_refused(
        "CEL default",
        &reply,
        "FieldValueInvalid",
        "properties[p].default",
    );
    let meta = json!({"e": {"type": "object", "x-kubernetes-embedded-resource": true,
        "properties": {"s": {"type": "string"}},
        "default": {"apiVersion": "v1", "kind": "K", "metadata": {"generation": "bad"}}}});
    let path = stored(&handle, &admin, "metasr7", &meta).await;
    let reply = relabel(&admin, &path).await;
    assert_eq!(reply.code, 422, "embedded metadata: {}", reply.text);
    let got = causes(&reply);
    assert!(
        !got.is_empty() && got.iter().all(|(_, f)| f.contains("properties[e].default")),
        "embedded metadata: {got:?}: {}",
        reply.text
    );
    for plural in ["celsr7", "metasr7"] {
        admin
            .get(&format!(
                "/apis/{LEGACY_GROUP}/v1/namespaces/default/{plural}"
            ))
            .await
            .expect(200);
    }
    handle.shutdown().await.unwrap();
}

/// audit2 R6-4: the default is validated as written, before any child
/// default applies: `{}` misses a required field, while a one-key default
/// under `maxProperties: 1` passes although a child default would add a
/// second key. Both directions on create and on a metadata-only update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_supplied_default_is_validated_before_child_defaults() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-supplied"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let required = json!({"q": {"type": "object", "required": ["x"],
        "properties": {"x": {"type": "string", "default": "a"}}, "default": {}}});
    let bounded = json!({"q": {"type": "object", "maxProperties": 1,
        "properties": {"x": {"type": "string"}, "y": {"type": "string", "default": "b"}},
        "default": {"x": "a"}}});
    let reply = admin.post(CRDS, &new_crd("requireds", &required)).await;
    assert_refused(
        "create {}",
        &reply,
        "FieldValueRequired",
        "properties[q].default.x",
    );
    let path = stored(&handle, &admin, "requiredsr7", &required).await;
    let reply = relabel(&admin, &path).await;
    assert_refused(
        "relabel {}",
        &reply,
        "FieldValueRequired",
        "properties[q].default.x",
    );
    let reply = admin.post(CRDS, &new_crd("boundeds", &bounded)).await;
    assert_eq!(reply.code, 201, "create bounded: {}", reply.text);
    let path = stored(&handle, &admin, "boundedsr7", &bounded).await;
    relabel(&admin, &path).await.expect(200);
    handle.shutdown().await.unwrap();
}

/// audit2 R6-5: `ValidateDefaults` walks only `properties` and `items`; a
/// default under an `additionalProperties` schema is not checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_defaults_under_additional_properties_are_not_validated() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-ap"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let props = json!({"a": {"type": "object",
        "additionalProperties": {"type": "integer", "default": "legacy"}}});
    let path = stored(&handle, &admin, "apsr7", &props).await;
    let reply = relabel(&admin, &path).await;
    assert_eq!(reply.code, 200, "{}", reply.text);
    assert_eq!(reply.json["metadata"]["labels"]["f320"], "r7");
    handle.shutdown().await.unwrap();
}

/// audit2 R6-6: an old version lifts `requirePrunedDefaults` only when it
/// passes upstream's `ValidateStructural`; a legacy nonstructural version
/// with an unpruned embedded default never does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_only_structural_versions_lift_required_pruning() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-structural"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let e = json!({"type": "object", "x-kubernetes-embedded-resource": true,
        "properties": {"s": {"type": "string"}},
        "default": {"apiVersion": "v1", "kind": "K", "metadata": {"name": "n", "bogus": 1}}});
    let replacement = spec_schema(&json!({"p": {"type": "object",
        "properties": {"kept": {"type": "string"}}, "default": {"kept": "yes", "extra": "x"}}}));
    let legacy = json!({"u": {"x-kubernetes-int-or-string": true,
        "anyOf": [{"type": "string"}, {"type": "integer"}]}, "e": e});
    for (plural, old, code) in [
        ("legacyr7", legacy, 422),
        ("structuralr7", json!({"e": e}), 200),
    ] {
        let path = stored(&handle, &admin, plural, &old).await;
        let mut crd = admin.get(&path).await.expect(200).json;
        crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"] = replacement.clone();
        let reply = admin.put(&path, &crd).await;
        if code == 422 {
            assert_refused(plural, &reply, "FieldValueInvalid", "properties[p].default");
        } else {
            assert_eq!(reply.code, code, "{plural}: {}", reply.text);
        }
    }
    handle.shutdown().await.unwrap();
}

/// The r7 addition for F-333 R2-03/R2-04: defaults are checked with raw
/// kube-openapi format semantics (`validate/type.go:160-167`): an untyped
/// formatted node refuses an integer, a string node with an unknown format
/// takes an array, and a known string format refuses a bad string. The
/// cause stays `FieldValueTypeInvalid` on create and update.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_default_formats_use_raw_kube_openapi_semantics() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-format"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let untyped = json!({"p": {"x-kubernetes-int-or-string": true, "format": "ipv4",
        "default": 7}});
    let reply = admin.post(CRDS, &new_crd("untypedfmts", &untyped)).await;
    assert_refused(
        "ipv4 7",
        &reply,
        "FieldValueTypeInvalid",
        "properties[p].default",
    );
    let custom = json!({"p": {"type": "string", "format": "custom-x", "default": [1]}});
    let reply = admin.post(CRDS, &new_crd("customfmts", &custom)).await;
    assert_eq!(reply.code, 201, "custom-x [1]: {}", reply.text);
    let date = |d: &str| json!({"d": {"type": "string", "format": "date", "default": d}});
    let reply = admin.post(CRDS, &new_crd("datefmts", &date("nope"))).await;
    assert_refused(
        "create date",
        &reply,
        "FieldValueTypeInvalid",
        "properties[d].default",
    );
    let reply = admin
        .post(CRDS, &new_crd("gooddates", &date("2026-12-14")))
        .await;
    assert_eq!(reply.code, 201, "good date: {}", reply.text);
    let path = stored(&handle, &admin, "datefmtsr7", &date("nope")).await;
    let reply = relabel(&admin, &path).await;
    assert_refused(
        "relabel date",
        &reply,
        "FieldValueTypeInvalid",
        "properties[d].default",
    );
    handle.shutdown().await.unwrap();
}

/// The stored bytes of custom resource `key`, as text.
async fn stored_text(handle: &ServerHandle, key: &str) -> String {
    String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap()
}

/// F-320 audit2 R7-1: data already persisted is never pruned harder than
/// rc16 pruned it. rc16 kept the whole value of an
/// `additionalProperties: true` key; upstream prunes a request body's value
/// there against a nil schema, so a create here stores `k: {}`. The rc16
/// bytes of the same object (`count: 7` under `spec.m.k` and `status.m.k`)
/// survive a restart, a read, a status-only `PUT` and a label merge patch;
/// a `PUT` that adds `spec.m.n` gets upstream request pruning for what it
/// added (`n: {}`, reported), and the stored payload stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r7_1_rc16_map_payload_survives_restart_status_and_label_writes() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-1"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let map = json!({"type": "object", "additionalProperties": true});
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("maps.{GROUP}")},
        "spec": {"group": GROUP, "scope": "Namespaced",
            "names": {"plural": "maps", "kind": "Maps", "listKind": "MapsList"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "subresources": {"status": {}},
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": {"m": map, "s": {"type": "string"}}},
                    "status": {"type": "object",
                        "properties": {"ready": {"type": "boolean"}, "m": map}}}}}}]},
    });
    admin.post(CRDS, &crd).await.expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/maps");
    wait_listable(&admin, &base).await;
    let obj = json!({"apiVersion": format!("{GROUP}/v1"), "kind": "Maps",
        "metadata": {"name": "a"}, "spec": {"m": {"k": {"count": 7}}, "s": "x"}});
    let created = admin.post(&base, &obj).await.expect(201);
    assert_eq!(
        created.json["spec"]["m"]["k"],
        json!({}),
        "{}",
        created.text
    );
    let key = format!("/registry/crds/{GROUP}/maps/default/a");
    let now = stored_text(&handle, &key).await;
    // What rc16 stored for the same object, with a status written by rc16.
    let rc16 = now.replacen(r#""k":{}"#, r#""k":{"count":7}"#, 1);
    assert_ne!(rc16, now, "{now}");
    let rc16 = format!(
        r#"{},"status":{{"m":{{"k":{{"count":7}}}}}}}}"#,
        rc16.strip_suffix('}').unwrap()
    );
    handle
        .store()
        .txn(TxnRequest::put(key.clone(), rc16.into_bytes()))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f320-r7-1"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    wait_listable(&admin, &base).await;
    let path = format!("{base}/a");
    let seven = |v: &Value, what: &str| {
        assert_eq!(v["spec"]["m"]["k"]["count"], 7, "{what}: {v}");
        assert_eq!(v["status"]["m"]["k"]["count"], 7, "{what}: {v}");
    };
    let got = admin.get(&path).await.expect(200);
    seven(&got.json, "read after restart");

    let mut status = got.json.clone();
    status["status"]["ready"] = json!(true);
    let put = admin
        .put(&format!("{path}/status"), &status)
        .await
        .expect(200);
    seven(&put.json, "status PUT");
    assert_eq!(put.json["status"]["ready"], true);
    let stored = stored_text(&handle, &key).await;
    assert_eq!(stored.matches(r#""count":7"#).count(), 2, "{stored}");

    let patched = admin
        .send_typed(
            "PATCH",
            &path,
            "application/merge-patch+json",
            r#"{"metadata":{"labels":{"a":"b"}}}"#,
        )
        .await
        .expect(200);
    seven(&patched.json, "label merge patch");
    assert_eq!(patched.json["metadata"]["labels"]["a"], "b");
    let stored = stored_text(&handle, &key).await;
    assert_eq!(stored.matches(r#""count":7"#).count(), 2, "{stored}");

    let mut added = patched.json.clone();
    added["spec"]["m"]["n"] = json!({"y": 2});
    added["spec"]["s"] = json!("z");
    let put = admin.put(&path, &added).await.expect(200);
    seven(&put.json, "PUT adding spec.m.n");
    assert_eq!(put.json["spec"]["m"]["n"], json!({}), "{}", put.text);
    assert_eq!(put.json["spec"]["s"], "z");
    assert!(
        put.warnings.iter().any(|w| w.contains("spec.m.n.y")),
        "{:?}",
        put.warnings
    );
    let stored = stored_text(&handle, &key).await;
    assert_eq!(stored.matches(r#""count":7"#).count(), 2, "{stored}");
    handle.shutdown().await.unwrap();
}

/// Independent rc16 seed per operation. The first rewrite of the raw number
/// must be the operation under test, including when that operation is a PUT.
async fn seed_map(dir: &TempDir, count: &str) -> (ServerHandle, String, String) {
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "map-seed"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let map = json!({"type":"object","additionalProperties":true});
    let mut crd = new_crd("maps", &json!({"m":map,"s":{"type":"string"}}));
    let v = &mut crd["spec"]["versions"][0];
    v["subresources"] = json!({"status":{}});
    v["schema"]["openAPIV3Schema"]["properties"]["status"] = json!({
        "type":"object","properties":{"ready":{"type":"boolean"},"m":map}
    });
    let mut alt = v.clone();
    alt["name"] = json!("v1beta1");
    alt["storage"] = json!(false);
    crd["spec"]["versions"].as_array_mut().unwrap().push(alt);
    admin.post(CRDS, &crd).await.expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/maps");
    wait_listable(&admin, &base).await;
    let obj = json!({"apiVersion":format!("{GROUP}/v1"),"kind":"Maps",
        "metadata":{"name":"a"},"spec":{"m":{"k":{}},"s":"x"}});
    admin.post(&base, &obj).await.expect(201);
    let key = format!("/registry/crds/{GROUP}/maps/default/a");
    let now = stored_text(&handle, &key).await;
    let rc16 = now.replacen(r#""k":{}"#, &format!(r#""k":{{"count":{count}}}"#), 1);
    assert_ne!(rc16, now, "{now}");
    let rc16 = format!(
        r#"{},"status":{{"m":{{"k":{{"count":7}}}}}}}}"#,
        rc16.strip_suffix('}').unwrap()
    );
    handle
        .store()
        .txn(TxnRequest::put(key.clone(), rc16.into_bytes()))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();
    let handle = reopen_map(dir, &base).await;
    (handle, base, key)
}

async fn reopen_map(dir: &TempDir, base: &str) -> ServerHandle {
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "map-seed"))
        .await
        .unwrap();
    wait_listable(&Https::admin(&handle), base).await;
    handle
}

async fn patch_status_map(version: &str, json_patch: bool) {
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_map(&dir, "7")).await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let av = format!("{GROUP}/{version}");
    let (mime, body) = if json_patch {
        (
            "application/json-patch+json",
            json!([
                {"op":"replace","path":"/apiVersion","value":av},
                {"op":"add","path":"/status/ready","value":true},
                {"op":"add","path":"/status/m/n","value":{"extra":9}}
            ]),
        )
    } else {
        (
            "application/merge-patch+json",
            json!({"apiVersion":av,"status":{"ready":true}}),
        )
    };
    let mode = if json_patch { "Warn" } else { "Strict" };
    let resp = admin
        .send_typed(
            "PATCH",
            &format!("{path}/status?fieldValidation={mode}"),
            mime,
            &body.to_string(),
        )
        .await
        .expect(200);
    let check = |v: &Value| {
        assert_eq!(v["status"]["ready"], true, "{v}");
        assert_eq!(v["spec"]["m"]["k"]["count"], 7, "{v}");
        assert_eq!(v["status"]["m"]["k"]["count"], 7, "status map lost: {v}");
        if json_patch {
            assert_eq!(v["status"]["m"]["n"], json!({}), "{v}");
        }
    };
    check(&resp.json);
    assert_eq!(
        resp.warnings.iter().any(|w| w.contains("status.m.n.extra")),
        json_patch,
        "{:?}",
        resp.warnings
    );
    assert!(
        !resp.warnings.iter().any(|w| w.contains("count")),
        "{:?}",
        resp.warnings
    );
    check(&serde_json::from_str(&stored_text(&handle, &key).await).unwrap());
    check(&admin.get(&path).await.expect(200).json);
    let bad = json!({"apiVersion":av,"status":{"m":{"k":{"count":8}}}});
    admin
        .send_typed(
            "PATCH",
            &format!("{path}/status?fieldValidation=Strict"),
            "application/merge-patch+json",
            &bad.to_string(),
        )
        .await
        .expect(422);
    handle.shutdown().await.unwrap();
    let handle = reopen_map(&dir, &base).await;
    check(&Https::admin(&handle).get(&path).await.expect(200).json);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r8_1_status_merge_patch_other_version() {
    Box::pin(patch_status_map("v1beta1", false)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r8_1_status_json_patch_other_version() {
    Box::pin(patch_status_map("v1beta1", true)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r8_1_status_patch_same_version() {
    Box::pin(patch_status_map("v1", false)).await;
    Box::pin(patch_status_map("v1", true)).await;
}

/// Independent rc16 seed where only `v1beta1`'s `status.m` preserves unknown
/// fields while `v1` (URL and storage) uses `additionalProperties: true`.
async fn seed_mixed_status_map(dir: &TempDir) -> (ServerHandle, String, String) {
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "map-seed"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let map = json!({"type":"object","additionalProperties":true});
    let mut crd = new_crd("maps", &json!({"m":map,"s":{"type":"string"}}));
    let v = &mut crd["spec"]["versions"][0];
    v["subresources"] = json!({"status":{}});
    v["schema"]["openAPIV3Schema"]["properties"]["status"] = json!({
        "type":"object","properties":{"ready":{"type":"boolean"},"m":map}
    });
    let mut alt = v.clone();
    alt["name"] = json!("v1beta1");
    alt["storage"] = json!(false);
    alt["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["m"] =
        json!({"type":"object","x-kubernetes-preserve-unknown-fields":true});
    crd["spec"]["versions"].as_array_mut().unwrap().push(alt);
    admin.post(CRDS, &crd).await.expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/maps");
    wait_listable(&admin, &base).await;
    let obj = json!({"apiVersion":format!("{GROUP}/v1"),"kind":"Maps",
        "metadata":{"name":"a"},"spec":{"m":{"k":{}},"s":"x"}});
    admin.post(&base, &obj).await.expect(201);
    let key = format!("/registry/crds/{GROUP}/maps/default/a");
    let now = stored_text(&handle, &key).await;
    let rc16 = now.replacen(r#""k":{}"#, r#""k":{"count":7}"#, 1);
    assert_ne!(rc16, now, "{now}");
    let rc16 = format!(
        r#"{},"status":{{"m":{{"k":{{"count":7}}}}}}}}"#,
        rc16.strip_suffix('}').unwrap()
    );
    handle
        .store()
        .txn(TxnRequest::put(key.clone(), rc16.into_bytes()))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();
    let handle = reopen_map(dir, &base).await;
    (handle, base, key)
}

async fn patch_mixed_status_map(version: &str, json_patch: bool, edit_existing: bool) {
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_mixed_status_map(&dir)).await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let av = format!("{GROUP}/{version}");
    let (mime, body) = if json_patch {
        let mut ops = vec![
            json!({"op":"replace","path":"/apiVersion","value":av}),
            json!({"op":"add","path":"/status/ready","value":true}),
        ];
        if edit_existing {
            ops.push(json!({"op":"replace","path":"/status/m/k/count","value":8}));
        } else {
            ops.push(json!({"op":"add","path":"/status/m/n","value":{"extra":9}}));
        }
        ("application/json-patch+json", Value::Array(ops))
    } else {
        let m = if edit_existing {
            json!({"k":{"count":8}})
        } else {
            json!({"n":{"extra":9}})
        };
        (
            "application/merge-patch+json",
            json!({"apiVersion":av,"status":{"ready":true,"m":m}}),
        )
    };
    let resp = admin
        .send_typed(
            "PATCH",
            &format!("{path}/status?fieldValidation=Warn"),
            mime,
            &body.to_string(),
        )
        .await
        .expect(200);
    let want_status_m = if edit_existing {
        json!({"k":{}})
    } else {
        json!({"k":{"count":7},"n":{}})
    };
    let check = |v: &Value, where_: &str| {
        assert_eq!(v["status"]["ready"], true, "{where_}: {v}");
        assert_eq!(v["spec"]["m"]["k"]["count"], 7, "{where_}: {v}");
        assert_eq!(v["status"]["m"], want_status_m, "{where_}: {v}");
    };
    check(&resp.json, "response");
    let expected_warn = if edit_existing {
        "status.m.k.count"
    } else {
        "status.m.n.extra"
    };
    assert_eq!(
        resp.warnings.iter().any(|w| w.contains(expected_warn)),
        version == "v1",
        "warnings for version={version}: {:?}",
        resp.warnings
    );
    let stored_raw = stored_text(&handle, &key).await;
    assert!(!stored_raw.contains("extra"), "{stored_raw}");
    if edit_existing {
        assert!(!stored_raw.contains(":8"), "{stored_raw}");
    }
    check(&serde_json::from_str(&stored_raw).unwrap(), "stored");
    check(&admin.get(&path).await.expect(200).json, "get");
    handle.shutdown().await.unwrap();
    let handle = reopen_map(&dir, &base).await;
    check(
        &Https::admin(&handle).get(&path).await.expect(200).json,
        "after restart",
    );
    handle.shutdown().await.unwrap();
}

/// F-320-A2-R9-1: mixed-schema `/status` merge patch (`v1beta1` preserves
/// unknown fields under `status.m`, `v1` uses `additionalProperties: true`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r9_1_mixed_schema_status_merge_patch_prunes_new_and_edited_children() {
    Box::pin(patch_mixed_status_map("v1beta1", false, false)).await;
    Box::pin(patch_mixed_status_map("v1", false, false)).await;
    Box::pin(patch_mixed_status_map("v1beta1", false, true)).await;
    Box::pin(patch_mixed_status_map("v1", false, true)).await;
}

/// F-320-A2-R9-1: mixed-schema `/status` JSON Patch (`v1beta1` preserves
/// unknown fields under `status.m`, `v1` uses `additionalProperties: true`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_r9_1_mixed_schema_status_json_patch_prunes_new_and_edited_children() {
    Box::pin(patch_mixed_status_map("v1beta1", true, false)).await;
    Box::pin(patch_mixed_status_map("v1", true, false)).await;
    Box::pin(patch_mixed_status_map("v1beta1", true, true)).await;
    Box::pin(patch_mixed_status_map("v1", true, true)).await;
}

/// The float is exactly 1000000000000000128 in binary64, but the Go wire
/// token is a different exact signed integer. One more than that token
/// would round to the very same float, yet is a genuine edit.
const LEGACY_FLOAT: &str = "1.0000000000000001e+18";
const GO_INTEGER: &str = "1000000000000000100";

/// A YAML PUT must use the same previous object as the JSON PUT. Otherwise
/// strict pruning drops the legacy child even for an unrelated spec edit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f320_yaml_put_preserves_legacy_number_and_obeys_dry_run() {
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_map(&dir, LEGACY_FLOAT)).await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let strict = format!("{path}?fieldValidation=Strict");
    let raw = stored_text(&handle, &key).await;
    assert!(raw.contains(LEGACY_FLOAT));
    let got = admin.get(&path).await.expect(200);
    let rv = got.json["metadata"]["resourceVersion"].as_str().unwrap();
    let body = format!(
        r#"apiVersion: {GROUP}/v1
kind: Maps
metadata:
  name: a
  namespace: default
  resourceVersion: "{rv}"
spec:
  s: from-yaml
  m:
    k:
      count: {GO_INTEGER}
"#
    );
    let edited = body.replace(GO_INTEGER, "1000000000000000101");
    let reject = admin
        .send_typed("PUT", &strict, "application/yaml", &edited)
        .await
        .expect(400);
    assert!(reject.text.contains("spec.m.k.count"), "{}", reject.text);
    assert_eq!(stored_text(&handle, &key).await, raw);

    let check = |reply: &Reply| {
        assert_eq!(reply.json["spec"]["s"], "from-yaml");
        assert_eq!(
            reply.json["spec"]["m"]["k"]["count"].as_i64(),
            Some(1_000_000_000_000_000_100)
        );
        assert_eq!(reply.json["status"]["m"]["k"]["count"], 7);
        assert!(!reply.warnings.iter().any(|w| w.contains("spec.m.k.count")));
    };
    let dry = format!("{strict}&dryRun=All");
    check(
        &admin
            .send_typed("PUT", &dry, "application/yaml", &body)
            .await
            .expect(200),
    );
    assert_eq!(stored_text(&handle, &key).await, raw);
    check(
        &admin
            .send_typed("PUT", &strict, "application/yaml", &body)
            .await
            .expect(200),
    );
    let stored = stored_text(&handle, &key).await;
    assert!(stored.contains(GO_INTEGER), "{stored}");
    assert!(!stored.contains(LEGACY_FLOAT), "{stored}");
    handle.shutdown().await.unwrap();
    let handle = reopen_map(&dir, &base).await;
    check(&Https::admin(&handle).get(&path).await.expect(200));
    handle.shutdown().await.unwrap();
}

async fn write_old_float(op: &str) {
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_map(&dir, LEGACY_FLOAT)).await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let got = admin.get(&path).await.expect(200);
    let token = format!(r#""count":{GO_INTEGER}}}"#);
    assert!(
        got.text.contains(&token),
        "unexpected GET spelling: {}",
        got.text
    );
    assert!(stored_text(&handle, &key).await.contains(LEGACY_FLOAT));
    let resp = match op {
        "merge" => {
            admin
                .send_typed(
                    "PATCH",
                    &path,
                    "application/merge-patch+json",
                    r#"{"metadata":{"labels":{"a":"b"}}}"#,
                )
                .await
        }
        "json" => {
            admin
                .send_typed(
                    "PATCH",
                    &path,
                    "application/json-patch+json",
                    r#"[{"op":"replace","path":"/spec/s","value":"z"}]"#,
                )
                .await
        }
        "put" => admin.send_raw("PUT", &path, &got.text).await,
        "edit" => {
            let edit = got.text.replacen(GO_INTEGER, "1000000000000000101", 1);
            assert_ne!(edit, got.text);
            admin
                .send_raw("PUT", &format!("{path}?fieldValidation=Strict"), &edit)
                .await
                .expect(400);
            assert!(stored_text(&handle, &key).await.contains(LEGACY_FLOAT));
            admin
                .send_raw("PUT", &format!("{path}?fieldValidation=Warn"), &edit)
                .await
        }
        _ => panic!("unknown test operation {op}"),
    }
    .expect(200);
    let check = |text: &str| {
        let v: Value = serde_json::from_str(text).unwrap();
        if op == "edit" {
            assert_eq!(v["spec"]["m"]["k"], json!({}), "{text}");
        } else {
            assert!(text.contains(&token), "{op} lost wire token: {text}");
        }
        if op == "merge" {
            assert_eq!(v["metadata"]["labels"]["a"], "b", "{text}");
        }
        if op == "json" {
            assert_eq!(v["spec"]["s"], "z", "{text}");
        }
        assert_eq!(v["status"]["m"]["k"]["count"], 7, "{text}");
    };
    check(&resp.text);
    assert_eq!(
        resp.warnings.iter().any(|w| w.contains("spec.m.k.count")),
        op == "edit",
        "{:?}",
        resp.warnings
    );
    check(&stored_text(&handle, &key).await);
    check(&admin.get(&path).await.expect(200).text);
    handle.shutdown().await.unwrap();
    let handle = reopen_map(&dir, &base).await;
    check(&Https::admin(&handle).get(&path).await.expect(200).text);
    handle.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_2_legacy_float_label_merge() {
    Box::pin(write_old_float("merge")).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_2_legacy_float_json_patch() {
    Box::pin(write_old_float("json")).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_2_legacy_float_raw_put() {
    Box::pin(write_old_float("put")).await;
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_2_legacy_float_one_unit_edit() {
    Box::pin(write_old_float("edit")).await;
}

async fn write_exact_int_unchanged(sign: &str) {
    let exact = format!("{sign}1000000000000000128");
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_map(&dir, &exact)).await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let got = admin.get(&path).await.expect(200);
    let exact_token = format!(r#""count":{exact}}}"#);
    assert!(got.text.contains(&exact_token), "{}", got.text);
    let ok = admin
        .send_raw("PUT", &format!("{path}?fieldValidation=Strict"), &got.text)
        .await
        .expect(200);
    assert!(ok.text.contains(&exact_token), "{}", ok.text);
    assert!(stored_text(&handle, &key).await.contains(&exact_token));
    assert!(
        admin
            .get(&path)
            .await
            .expect(200)
            .text
            .contains(&exact_token)
    );
    handle.shutdown().await.unwrap();
    let handle = reopen_map(&dir, &base).await;
    let after = Https::admin(&handle).get(&path).await.expect(200);
    assert!(after.text.contains(&exact_token), "{}", after.text);
    handle.shutdown().await.unwrap();
}

async fn write_reverse_float_edit(sign: &str, replacement: &str) {
    let exact = format!("{sign}1000000000000000128");
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_map(&dir, &exact)).await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let got = admin.get(&path).await.expect(200);
    let exact_token = format!(r#""count":{exact}}}"#);
    assert!(got.text.contains(&exact_token), "{}", got.text);
    assert!(stored_text(&handle, &key).await.contains(&exact_token));

    let edited = got.text.replacen(&exact, replacement, 1);
    assert_ne!(edited, got.text, "{exact} -> {replacement}");

    // Strict mode must reject without altering stored exact integer bytes.
    admin
        .send_raw("PUT", &format!("{path}?fieldValidation=Strict"), &edited)
        .await
        .expect(400);
    assert!(stored_text(&handle, &key).await.contains(&exact_token));
    assert!(
        admin
            .get(&path)
            .await
            .expect(200)
            .text
            .contains(&exact_token)
    );

    // Warn mode must prune spec.m.k to {} with the count path warning and never commit ...100.
    let resp = admin
        .send_raw("PUT", &format!("{path}?fieldValidation=Warn"), &edited)
        .await
        .expect(200);
    assert!(
        resp.warnings.iter().any(|w| w.contains("spec.m.k.count")),
        "{:?}",
        resp.warnings
    );
    let bad_wire = format!("{sign}1000000000000000100");
    let check_pruned = |text: &str, stage: &str| {
        let v: Value = serde_json::from_str(text).unwrap();
        assert_eq!(v["spec"]["m"]["k"], json!({}), "{stage}: {text}");
        assert!(!text.contains(&bad_wire), "{stage}: {text}");
        assert_eq!(v["status"]["m"]["k"]["count"], 7, "{stage}: {text}");
    };
    check_pruned(&resp.text, "response");
    check_pruned(&stored_text(&handle, &key).await, "stored");
    check_pruned(&admin.get(&path).await.expect(200).text, "get");
    handle.shutdown().await.unwrap();
    let handle = reopen_map(&dir, &base).await;
    check_pruned(
        &Https::admin(&handle).get(&path).await.expect(200).text,
        "restart",
    );
    handle.shutdown().await.unwrap();
}

/// F-347-A2-3: incoming floats whose binary64 value equals an exact stored
/// signed integer (`±1000000000000000128`) but whose Go wire spelling commits
/// a different integer (`±1000000000000000100`) must be treated as changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_3_reverse_float_edit_cannot_alter_exact_stored_integer() {
    for sign in ["", "-"] {
        Box::pin(write_exact_int_unchanged(sign)).await;
        for repl in [
            format!("{sign}1000000000000000100.0"),
            format!("{sign}1.0000000000000001e+18"),
            format!("{sign}1000000000000000100"),
        ] {
            Box::pin(write_reverse_float_edit(sign, &repl)).await;
        }
    }
}
