//! F-347 on the shipped server: custom-resource JSON spells numbers the way
//! upstream's Go `encoding/json` writes the decoded values, so a typed Go
//! client decoding an `integer` field into `int64` reads `1`, never `1.0`.
//! Every expected spelling is what kind v1.37.3 returns for the same request
//! bytes (the branch's verify workflow replays them in its `kind-oracle`
//! leg).

use serde_json::{Value, json};

use super::served_r2::Https;
use super::*;

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const GROUP: &str = "f347.example.com";
const BASE: &str = "/apis/f347.example.com/v1/namespaces/default/floats";

fn crd() -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("floats.{GROUP}")},
        "spec": {
            "group": GROUP,
            "scope": "Namespaced",
            "names": {"plural": "floats", "singular": "float", "kind": "Float",
                "listKind": "FloatList"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": {
                        "i": {"type": "integer"},
                        "n": {"type": "number"},
                        "q": {"type": "number"},
                        "d": {"type": "number", "default": 1.0},
                        "p": {"type": "number", "default": 9_223_372_036_854_775_808_u64},
                    }}}}}}],
        },
    })
}

fn cr_raw(name: &str, spec: &str) -> String {
    format!(
        r#"{{"apiVersion":"{GROUP}/v1","kind":"Float","metadata":{{"name":"{name}"}},"spec":{spec}}}"#
    )
}

/// The raw bytes of `"<key>":` inside the first `"spec":{...}` of `text`.
fn spec_field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let spec = text.split_once(r#""spec":{"#)?.1;
    let spec = spec.split_once('}')?.0;
    let at = spec.find(&format!(r#""{key}":"#))? + key.len() + 3;
    let rest = spec.get(at..)?;
    Some(rest.split(',').next().unwrap_or(rest))
}

async fn served(handle: &ServerHandle) -> Https {
    let admin = Https::admin(handle);
    admin.post(CRDS, &crd()).await.expect(201);
    let a = &admin;
    wait_until("floats served", move || async move {
        a.get(BASE).await.code == 200
    })
    .await;
    admin
}

/// (i)–(iii), the two defaults and the `'f'` / `'e'` boundaries, on the
/// create reply, a GET, a list, a watch event and the stored bytes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_custom_resource_numbers_are_spelled_like_go() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-bytes"))
        .await
        .unwrap();
    let admin = served(&handle).await;
    let rv0 = admin.get(BASE).await.expect(200).json["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    // (name, spec bytes sent, field, kind's bytes for it)
    let cases = [
        ("i10", r#"{"i":1.0}"#, "i", "1"),
        ("n10", r#"{"n":1.0}"#, "n", "1"),
        ("i1e3", r#"{"i":1e3}"#, "i", "1000"),
        ("n25", r#"{"n":2.5}"#, "n", "2.5"),
        (
            "i2p53",
            r#"{"i":9007199254740993}"#,
            "i",
            "9007199254740993",
        ),
        ("n1e20", r#"{"n":1e20}"#, "n", "100000000000000000000"),
        ("n1e21", r#"{"n":1e21}"#, "n", "1e+21"),
        ("n1em6", r#"{"n":0.000001}"#, "n", "0.000001"),
        ("n1em7", r#"{"n":1e-7}"#, "n", "1e-7"),
    ];
    let key = |name: &str| format!("/registry/crds/{GROUP}/floats/default/{name}");
    for (name, spec, field, want) in cases {
        let created = admin
            .send_raw("POST", BASE, &cr_raw(name, spec))
            .await
            .expect(201);
        let got = admin.get(&format!("{BASE}/{name}")).await.expect(200);
        let stored = stored_value(handle.store(), key(name).as_bytes())
            .await
            .unwrap();
        let stored = String::from_utf8(stored).unwrap();
        for (what, text) in [
            ("create", &created.text),
            ("get", &got.text),
            ("stored", &stored),
        ] {
            assert_eq!(spec_field(text, field), Some(want), "{name} {what}: {text}");
            // The defaults: `1.0` and `2^63` as Go writes those float64s.
            assert_eq!(spec_field(text, "d"), Some("1"), "{name} {what}: {text}");
            assert_eq!(
                spec_field(text, "p"),
                Some("9223372036854776000"),
                "{name} {what}: {text}"
            );
        }
    }
    let list = admin.get(BASE).await.expect(200).text;
    let events = admin
        .get(&format!(
            "{BASE}?watch=1&resourceVersion={rv0}&timeoutSeconds=1"
        ))
        .await
        .expect(200)
        .text;
    for text in [&list, &events] {
        for bad in [
            r#"":1.0"#,
            r#"":1000.0"#,
            r#""p":9.2"#,
            r#"":1e21"#,
            r#"":1e-07"#,
        ] {
            assert!(!text.contains(bad), "{bad} in {text}");
        }
        for good in [r#""i":1,"#, r#""i":1000,"#, r#""n":1e+21,"#, r#""n":1e-7,"#] {
            assert!(text.contains(good), "{good} missing from {text}");
        }
    }

    // Integers are untouched, beyond int64 too: kind rounds
    // `9223372036854775808` to float64 (`9223372036854776000`) on decode;
    // that decode-side gap is F-348's, so this pins today's exact echo.
    let q = admin
        .send_raw(
            "POST",
            BASE,
            &cr_raw("q808", r#"{"q":9223372036854775808}"#),
        )
        .await
        .expect(201);
    assert_eq!(
        spec_field(&q.text, "q"),
        Some("9223372036854775808"),
        "{}",
        q.text
    );
    handle.shutdown().await.unwrap();
}

/// Durability: an rc16 object stored with `"n":1.0` reads back as the same
/// value (spelled `1`). Like upstream, which writes only when the encoded
/// object differs from the stored bytes (`GuaranteedUpdate`'s
/// `bytes.Equal`), the first unchanged PUT of such an object rewrites it
/// once in the new spelling (a new `resourceVersion` and one `MODIFIED`
/// event: kind does the same for an etcd value spelled `1.0`, see the
/// `kind-oracle` leg); every later unchanged PUT is a no-op. As on kind
/// (`generation` 1 → 2: upstream's semantic spec comparison sees `float64`
/// 1 against `int64` 1), that first rewrite also bumps the generation.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_rc16_float_bytes_decode_identically_and_rewrite_once() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-legacy"))
        .await
        .unwrap();
    let admin = served(&handle).await;
    let created = admin
        .send_raw("POST", BASE, &cr_raw("legacy", r#"{"n":1.0,"i":2}"#))
        .await
        .expect(201);
    let key = format!("/registry/crds/{GROUP}/floats/default/legacy");
    let now =
        String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
    assert!(
        now.contains(r#""n":1,"#) || now.contains(r#""n":1}"#),
        "{now}"
    );
    // What rc16 wrote for the same object.
    let rc16 = now.replacen(r#""n":1"#, r#""n":1.0"#, 1);
    assert_ne!(rc16, now);
    handle
        .store()
        .txn(TxnRequest::put(key.clone(), rc16.into_bytes()))
        .await
        .unwrap();
    let path = format!("{BASE}/legacy");
    let rv_of = |v: &Value| {
        v["metadata"]["resourceVersion"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let got = wait_for_rv_change(&admin, &path, &rv_of(&created.json)).await;
    assert_eq!(spec_field(&got.text, "n"), Some("1"), "{}", got.text);
    assert_eq!(got.json["spec"]["n"].as_f64(), Some(1.0));
    let seeded = rv_of(&got.json);

    let first = admin.put(&path, &got.json).await.expect(200);
    let after_first = rv_of(&first.json);
    let stored =
        String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
    println!("F347-MEASURE legacy no-op PUT: rv {seeded} -> {after_first}; stored {stored}");
    assert_ne!(
        after_first, seeded,
        "the first unchanged PUT rewrites rc16 bytes"
    );
    assert!(!stored.contains("1.0"), "{stored}");
    let generation = |v: &Value| v["metadata"]["generation"].as_i64();
    assert_eq!(
        (generation(&got.json), generation(&first.json)),
        (Some(1), Some(2)),
        "kind: generation 1 -> 2 on the rewrite"
    );
    let second = admin.put(&path, &first.json).await.expect(200);
    assert_eq!(
        rv_of(&second.json),
        after_first,
        "later unchanged PUTs are no-ops"
    );
    assert_eq!(generation(&second.json), Some(2));

    let events = admin
        .get(&format!(
            "{BASE}?watch=1&resourceVersion={seeded}&timeoutSeconds=1"
        ))
        .await
        .expect(200)
        .text;
    println!("F347-MEASURE watch from {seeded}: {events}");
    assert_eq!(
        events.matches(r#""type":"MODIFIED""#).count(),
        1,
        "{events}"
    );
    handle.shutdown().await.unwrap();
}

/// F-347 audit2 A2-1: the server reads back its own Go spelling of a
/// float64 beyond the integer range (`1e20` is `100000000000000000000`), as
/// sigs.k8s.io/json decodes it: a merge patch and a JSON Patch of other
/// fields, a PUT of the raw GET text, and the stored bytes, for `1e20` and
/// `-1e20`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_1_go_spelled_floats_beyond_int64_are_read_back() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-a2-1"))
        .await
        .unwrap();
    let admin = served(&handle).await;
    for (name, spec, want) in [
        ("p1e20", r#"{"n":1e20}"#, "100000000000000000000"),
        ("m1e20", r#"{"n":-1e20}"#, "-100000000000000000000"),
    ] {
        admin
            .send_raw("POST", BASE, &cr_raw(name, spec))
            .await
            .expect(201);
        let path = format!("{BASE}/{name}");
        let merged = admin
            .send_typed(
                "PATCH",
                &path,
                "application/merge-patch+json",
                r#"{"metadata":{"labels":{"a":"b"}}}"#,
            )
            .await
            .expect(200);
        assert_eq!(spec_field(&merged.text, "n"), Some(want), "{}", merged.text);
        assert_eq!(merged.json["metadata"]["labels"]["a"], "b");
        let patched = admin
            .send_typed(
                "PATCH",
                &path,
                "application/json-patch+json",
                r#"[{"op":"add","path":"/spec/i","value":3}]"#,
            )
            .await
            .expect(200);
        assert_eq!(
            spec_field(&patched.text, "n"),
            Some(want),
            "{}",
            patched.text
        );
        assert_eq!(patched.json["spec"]["i"], 3);
        // The GET text exactly as served, never parsed on the client.
        let got = admin.get(&path).await.expect(200);
        let put = admin.send_raw("PUT", &path, &got.text).await.expect(200);
        assert_eq!(spec_field(&put.text, "n"), Some(want), "{}", put.text);
        let key = format!("/registry/crds/{GROUP}/floats/default/{name}");
        let stored =
            String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
        assert_eq!(spec_field(&stored, "n"), Some(want), "{stored}");
    }
    handle.shutdown().await.unwrap();
}

/// GETs `path` until it is served at a `resourceVersion` other than `old`
/// (the watch cache applies a direct store put asynchronously).
async fn wait_for_rv_change(admin: &Https, path: &str, old: &str) -> super::served_r2::Reply {
    for _ in 0..100 {
        let got = admin.get(path).await.expect(200);
        if got.json["metadata"]["resourceVersion"].as_str() != Some(old) {
            return got;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("{path} still at resourceVersion {old}");
}

const A2_4_ENUM_EXACT: &str = "1000000000000000128";
const A2_4_RC16_FLOAT: &str = "1.0000000000000001e+18";
const A2_4_GO_TOKEN: &str = "1000000000000000100";
const A2_4_GO_NEIGHBOR: &str = "1000000000000000101";

async fn seed_enum_float_cr(
    dir: &TempDir,
    plural: &str,
    kind: &str,
    with_status: bool,
    seed_status_kind: bool,
) -> (ServerHandle, String, String) {
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-a2-4"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let enum_num = json!({"type": "number", "enum": [1_000_000_000_000_000_128_i64]});
    let mut props = json!({
        "spec": {"type": "object", "properties": {
            "n": enum_num,
            "nested": {"type": "object", "properties": {"n": enum_num}},
            "s": {"type": "string"},
        }}
    });
    let mut ver = json!({
        "name": "v1",
        "served": true,
        "storage": true,
        "schema": {"openAPIV3Schema": {"type": "object", "properties": props}}
    });
    if with_status {
        props["status"] = json!({
            "type": "object",
            "properties": {
                "ready": {"type": "boolean"},
                "n": enum_num,
                "kind": enum_num,
            }
        });
        ver["subresources"] = json!({"status": {}});
        ver["schema"]["openAPIV3Schema"]["properties"] = props;
    }
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.{GROUP}")},
        "spec": {
            "group": GROUP,
            "scope": "Namespaced",
            "names": {"plural": plural, "kind": kind, "listKind": format!("{kind}List")},
            "versions": [ver],
        }
    });
    admin.post(CRDS, &crd).await.expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/{plural}");
    let a = &admin;
    let b = &base;
    wait_until(
        "a2-4 served",
        move || async move { a.get(b).await.code == 200 },
    )
    .await;

    // Fresh CREATE with the Go-rounded token must still fail exact enum validation.
    let bad_create = format!(
        r#"{{"apiVersion":"{GROUP}/v1","kind":"{kind}","metadata":{{"name":"bad"}},"spec":{{"n":{A2_4_GO_TOKEN}}}}}"#
    );
    admin.send_raw("POST", &base, &bad_create).await.expect(422);

    // Create with the exact allowed integer, then seed raw rc16 exponent bytes.
    let good_create = format!(
        r#"{{"apiVersion":"{GROUP}/v1","kind":"{kind}","metadata":{{"name":"a"}},"spec":{{"n":{A2_4_ENUM_EXACT},"nested":{{"n":{A2_4_ENUM_EXACT}}},"s":"x"}}}}"#
    );
    admin
        .send_raw("POST", &base, &good_create)
        .await
        .expect(201);
    let key = format!("/registry/crds/{GROUP}/{plural}/default/a");
    let now =
        String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
    let mut rc16 = now.replace(A2_4_ENUM_EXACT, A2_4_RC16_FLOAT);
    assert_ne!(rc16, now, "{now}");
    if with_status {
        let st_body = if seed_status_kind {
            format!(r#","status":{{"ready":false,"kind":{A2_4_RC16_FLOAT}}}}}"#)
        } else {
            format!(r#","status":{{"ready":false,"n":{A2_4_RC16_FLOAT}}}}}"#)
        };
        rc16 = format!("{}{st_body}", rc16.strip_suffix('}').unwrap());
    }
    handle
        .store()
        .txn(TxnRequest::put(key.clone(), rc16.into_bytes()))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-a2-4"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let a = &admin;
    let b = &base;
    wait_until("a2-4 reopened", move || async move {
        a.get(b).await.code == 200
    })
    .await;
    (handle, base, key)
}

async fn apply_a2_4_spec_op(
    admin: &Https,
    path: &str,
    got_text: &str,
    op: &str,
) -> super::served_r2::Reply {
    match op {
        "merge" => {
            admin
                .send_typed(
                    "PATCH",
                    path,
                    "application/merge-patch+json",
                    r#"{"metadata":{"labels":{"a":"b"}}}"#,
                )
                .await
        }
        "json" => {
            admin
                .send_typed(
                    "PATCH",
                    path,
                    "application/json-patch+json",
                    r#"[{"op":"replace","path":"/spec/s","value":"z"}]"#,
                )
                .await
        }
        "put" => admin.send_raw("PUT", path, got_text).await,
        _ => panic!("unknown op {op}"),
    }
    .expect(200)
}

async fn run_a2_4_enum_op(op: &str) {
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_enum_float_cr(
        &dir, "enumnums", "EnumNum", false, false,
    ))
    .await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let got = admin.get(&path).await.expect(200);
    assert!(got.text.contains(A2_4_GO_TOKEN), "{}", got.text);
    let raw_before =
        String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
    assert!(raw_before.contains(A2_4_RC16_FLOAT), "{raw_before}");

    // One-unit edit of the returned token must fail validation before rewrite.
    let edited = got.text.replacen(A2_4_GO_TOKEN, A2_4_GO_NEIGHBOR, 1);
    assert_ne!(edited, got.text);
    admin.send_raw("PUT", &path, &edited).await.expect(422);

    let resp = apply_a2_4_spec_op(&admin, &path, &got.text, op).await;
    assert_eq!(resp.text.matches(A2_4_GO_TOKEN).count(), 2, "{}", resp.text);
    assert_eq!(resp.json["metadata"]["generation"].as_i64(), Some(2));
    let stored =
        String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
    assert_eq!(stored.matches(A2_4_GO_TOKEN).count(), 2, "{stored}");
    let after = admin.get(&path).await.expect(200);
    assert_eq!(
        after.text.matches(A2_4_GO_TOKEN).count(),
        2,
        "{}",
        after.text
    );

    // Subsequent unchanged PUT is a no-op; one-unit edit still fails with 422.
    let noop = admin.send_raw("PUT", &path, &after.text).await.expect(200);
    assert_eq!(
        noop.json["metadata"]["resourceVersion"],
        after.json["metadata"]["resourceVersion"]
    );
    let post_edit = after.text.replacen(A2_4_GO_TOKEN, A2_4_GO_NEIGHBOR, 1);
    admin.send_raw("PUT", &path, &post_edit).await.expect(422);

    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-a2-4"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let a = &admin;
    let b = &base;
    wait_until("a2-4 restarted", move || async move {
        a.get(b).await.code == 200
    })
    .await;
    let reread = admin.get(&path).await.expect(200);
    assert_eq!(
        reread.text.matches(A2_4_GO_TOKEN).count(),
        2,
        "{}",
        reread.text
    );
    handle.shutdown().await.unwrap();
}

/// F-347-A2-4: a valid rc16 float matching an exact signed enum survives
/// label merge PATCH, unrelated JSON Patch and raw GET-to-PUT before any
/// rewrite, while one-unit edits and fresh creates with the rounded token fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_4_legacy_enum_float_survives_patch_and_raw_put() {
    for op in ["merge", "json", "put"] {
        Box::pin(run_a2_4_enum_op(op)).await;
    }
}

async fn run_a2_4_int32_op(op: &str) {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-a2-4-i32"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let crd_name = format!("tightints.{GROUP}");
    let mut crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": crd_name},
        "spec": {
            "group": GROUP,
            "scope": "Namespaced",
            "names": {"plural": "tightints", "kind": "TightInt", "listKind": "TightIntList"},
            "versions": [{"name": "v1", "served": true, "storage": true,
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": {
                        "n": {"type": "number"},
                        "s": {"type": "string"},
                    }}
                }}}}],
        }
    });
    admin.post(CRDS, &crd).await.expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/tightints");
    let a = &admin;
    let b = &base;
    wait_until("tightints served", move || async move {
        a.get(b).await.code == 200
    })
    .await;
    let obj = format!(
        r#"{{"apiVersion":"{GROUP}/v1","kind":"TightInt","metadata":{{"name":"a"}},"spec":{{"n":3000000000,"s":"x"}}}}"#
    );
    admin.send_raw("POST", &base, &obj).await.expect(201);
    // Tighten schema to integer/int32 and seed rc16 float bytes `3000000000.0`.
    let live_crd = admin
        .get(&format!("{CRDS}/{crd_name}"))
        .await
        .expect(200)
        .json;
    crd["metadata"]["resourceVersion"] = live_crd["metadata"]["resourceVersion"].clone();
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["n"] =
        json!({"type": "integer", "format": "int32"});
    admin
        .put(&format!("{CRDS}/{crd_name}"), &crd)
        .await
        .expect(200);
    let key = format!("/registry/crds/{GROUP}/tightints/default/a");
    let now =
        String::from_utf8(stored_value(handle.store(), key.as_bytes()).await.unwrap()).unwrap();
    let rc16 = now.replacen("3000000000", "3000000000.0", 1);
    assert_ne!(rc16, now, "{now}");
    handle
        .store()
        .txn(TxnRequest::put(key.clone(), rc16.into_bytes()))
        .await
        .unwrap();
    handle.shutdown().await.unwrap();

    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f347-a2-4-i32"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let a = &admin;
    let b = &base;
    wait_until("tightints reopened", move || async move {
        a.get(b).await.code == 200
    })
    .await;
    let path = format!("{base}/a");
    let got = admin.get(&path).await.expect(200);
    assert!(got.text.contains("3000000000"), "{}", got.text);
    let edited = got.text.replacen("3000000000", "3000000001", 1);
    admin.send_raw("PUT", &path, &edited).await.expect(422);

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
        _ => panic!("unknown op {op}"),
    }
    .expect(200);
    assert!(resp.text.contains("3000000000"), "{}", resp.text);
    handle.shutdown().await.unwrap();
}

async fn run_a2_4_status_op(op: &str) {
    let dir = TempDir::new().unwrap();
    let (handle, base, _key) = Box::pin(seed_enum_float_cr(
        &dir,
        "enumstats",
        "EnumStat",
        true,
        false,
    ))
    .await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let st_path = format!("{path}/status");
    let got = admin.get(&path).await.expect(200);
    assert!(got.text.contains(A2_4_GO_TOKEN), "{}", got.text);
    let resp = match op {
        "merge" => {
            admin
                .send_typed(
                    "PATCH",
                    &st_path,
                    "application/merge-patch+json",
                    r#"{"status":{"ready":true}}"#,
                )
                .await
        }
        "json" => {
            admin
                .send_typed(
                    "PATCH",
                    &st_path,
                    "application/json-patch+json",
                    r#"[{"op":"replace","path":"/status/ready","value":true}]"#,
                )
                .await
        }
        "put" => admin.send_raw("PUT", &st_path, &got.text).await,
        _ => panic!("unknown op {op}"),
    }
    .expect(200);
    assert!(resp.text.contains(A2_4_GO_TOKEN), "{}", resp.text);
    // One-unit edit of status.n must fail validation.
    admin
        .send_typed(
            "PATCH",
            &st_path,
            "application/merge-patch+json",
            &format!(r#"{{"status":{{"n":{A2_4_GO_NEIGHBOR}}}}}"#),
        )
        .await
        .expect(422);
    handle.shutdown().await.unwrap();
}

/// F-347-A2-4: tightened `int32` legacy floats and `/status` legacy enum
/// floats ratchet on unchanged writes while preserving status-root `kind`
/// non-ratcheting and exact one-unit rejections.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_a2_4_tightened_int32_and_status_legacy_floats_ratchet() {
    for op in ["merge", "json", "put"] {
        Box::pin(run_a2_4_int32_op(op)).await;
        Box::pin(run_a2_4_status_op(op)).await;
    }
    // Status-root exception: changing `status.ready` must NOT ratchet `status.kind`.
    let dir = TempDir::new().unwrap();
    let (handle, base, _key) = Box::pin(seed_enum_float_cr(
        &dir,
        "enumkinds",
        "EnumKind",
        true,
        true,
    ))
    .await;
    let admin = Https::admin(&handle);
    admin
        .send_typed(
            "PATCH",
            &format!("{base}/a/status"),
            "application/merge-patch+json",
            r#"{"status":{"ready":true}}"#,
        )
        .await
        .expect(422);
    handle.shutdown().await.unwrap();
}

/// A legacy float and its served JSON integer can have the same wire spelling
/// but different exact values. Keep the unchanged status field when updating
/// its sibling through another served version, including composed schemas.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f347_cross_version_status_preserves_a_legacy_composed_enum() {
    for op in ["allOf", "anyOf", "oneOf"] {
        Box::pin(update_composed_status(op)).await;
    }
}

async fn serve_composed_status(admin: &Https, path: &str, op: &str) -> String {
    let definition = format!("{CRDS}/wrappedstats.{GROUP}");
    let mut schema = admin.get(&definition).await.expect(200).json;
    let versions = schema["spec"]["versions"].as_array_mut().unwrap();
    let mut alt = versions[0].clone();
    alt["name"] = json!("v1beta1");
    alt["storage"] = json!(false);
    alt["schema"]["openAPIV3Schema"]["properties"]["status"]["properties"]["n"] =
        json!({"type":"number", (op):[{"enum":[1_000_000_000_000_000_128_i64]}]});
    versions.push(alt);
    admin.put(&definition, &schema).await.expect(200);
    let beta = path.replace("/v1/", "/v1beta1/");
    let b = &beta;
    wait_until("composed status served", move || async move {
        admin.get(b).await.code == 200
    })
    .await;
    beta
}

async fn update_composed_status(op: &str) {
    let dir = TempDir::new().unwrap();
    let (handle, base, key) = Box::pin(seed_enum_float_cr(
        &dir,
        "wrappedstats",
        "WrappedStat",
        true,
        false,
    ))
    .await;
    let admin = Https::admin(&handle);
    let path = format!("{base}/a");
    let beta = Box::pin(serve_composed_status(&admin, &path, op)).await;
    let status = format!("{beta}/status");
    let observed = admin.get(&beta).await.expect(200);
    assert_eq!(observed.json["apiVersion"], format!("{GROUP}/v1beta1"));
    assert_eq!(observed.json["status"]["ready"], false);
    let n = A2_4_GO_TOKEN.parse::<i64>().unwrap();
    assert_eq!(observed.json["status"]["n"], n, "{op}");
    let before = stored_value(handle.store(), key.as_bytes()).await.unwrap();
    assert!(
        std::str::from_utf8(&before)
            .unwrap()
            .contains(A2_4_RC16_FLOAT)
    );
    let changed = format!(r#"{{"status":{{"n":{A2_4_GO_NEIGHBOR}}}}}"#);
    admin
        .send_typed("PATCH", &status, "application/merge-patch+json", &changed)
        .await
        .expect(422);
    let raw = observed
        .text
        .replacen(r#""ready":false"#, r#""ready":true"#, 1);
    assert_ne!(observed.text, raw);
    let preview = admin
        .send_raw("PUT", &format!("{status}?dryRun=All"), &raw)
        .await
        .expect(200);
    assert_eq!(preview.json["status"]["ready"], true);
    assert_eq!(preview.json["status"]["n"], n);
    assert_eq!(
        stored_value(handle.store(), key.as_bytes()).await.unwrap(),
        before
    );
    Box::pin(save_composed_status(
        &admin, &path, &status, &raw, &observed, n,
    ))
    .await;
    let committed = stored_value(handle.store(), key.as_bytes()).await.unwrap();
    admin
        .send_typed("PATCH", &status, "application/merge-patch+json", &changed)
        .await
        .expect(422);
    assert_eq!(
        stored_value(handle.store(), key.as_bytes()).await.unwrap(),
        committed
    );
    handle.shutdown().await.unwrap();
}

async fn save_composed_status(
    admin: &Https,
    path: &str,
    status: &str,
    raw: &str,
    observed: &super::served_r2::Reply,
    n: i64,
) {
    let saved = admin.send_raw("PUT", status, raw).await.expect(200);
    assert_eq!(
        saved.json["metadata"]["generation"],
        observed.json["metadata"]["generation"]
    );
    assert_ne!(
        saved.json["metadata"]["resourceVersion"],
        observed.json["metadata"]["resourceVersion"]
    );
    let actual = admin.get(path).await.expect(200);
    assert_eq!(actual.json["status"]["ready"], true);
    assert_eq!(actual.json["status"]["n"], n);
    assert_eq!(actual.json["spec"], observed.json["spec"]);
}
