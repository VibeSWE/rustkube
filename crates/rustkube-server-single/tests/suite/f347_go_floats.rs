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
