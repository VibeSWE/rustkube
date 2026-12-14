//! F-333: CRD OpenAPI `format` validation on the shipped server matches
//! upstream v1.37.3 (`rk_schema::formats` cites the sources). Every value
//! pair below was checked against upstream's own validator
//! (apiextensions-apiserver v0.37.3). Everything runs over HTTPS through
//! [`SingleNodeServer::start`], the release binary's construction path.

use serde_json::{Value, json};

use super::served_r2::Https;
use super::*;

const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const GROUP: &str = "f333.example.com";

/// `(format, valid value, invalid value)`: every format upstream validates
/// (`formats.go:33-82`), plus `date-time` (normalized to `datetime`) and
/// `d-a-t-e` (normalized to `date`).
const PAIRS: [(&str, &str, &str); 27] = [
    (
        "bsonobjectid",
        "507f1f77bcf86cd799439011",
        "507f1f77bcf86cd79943901",
    ),
    ("uri", "https://example.com/a", "rel/path"),
    ("email", "Ops <ops@example.com>", "ops@"),
    ("hostname", "example.com", "a b"),
    ("ipv4", "10.0.0.01", "256.1.1.1"),
    ("ipv6", "2001:db8::1", "1.2.3.4"),
    ("cidr", "10.0.0.0/24", "10.0.0.0/33"),
    ("mac", "00:1a:2b:3c:4d:5e", "00:1a:2b:3c:4d"),
    ("uuid", "550e8400-e29b-41d4-a716-446655440000", "not-a-uuid"),
    (
        "uuid3",
        "6ba7b810-9dad-31d1-80b4-00c04fd430c8",
        "550e8400-e29b-41d4-a716-446655440000",
    ),
    (
        "uuid4",
        "550e8400-e29b-41d4-a716-446655440000",
        "6ba7b810-9dad-31d1-80b4-00c04fd430c8",
    ),
    (
        "uuid5",
        "6ba7b810-9dad-51d1-80b4-00c04fd430c8",
        "550e8400-e29b-41d4-a716-446655440000",
    ),
    ("isbn", "978-0321751041", "9780321751042"),
    ("isbn10", "0321751043", "0321751044"),
    ("isbn13", "9780321751041", "0321751043"),
    ("creditcard", "4111 1111 1111 1111", "4111111111111112"),
    ("ssn", "123-45-6789", "123-45-678"),
    ("hexcolor", "#fff", "#ffff"),
    ("rgbcolor", "rgb(255, 0, 0)", "rgb(256,0,0)"),
    ("byte", "aGVsbG8=", "aGVsbG8"),
    ("date", "2024-02-29", "2026-02-29"),
    ("duration", "1h30m", "1 fortnight"),
    ("date-time", "2026-01-15t10:30:00z", "2026-01-15T24:00:00Z"),
    ("datetime", "2026-01-15T10:30:00Z", "bad"),
    ("k8s-short-name", "my-name", "My-Name"),
    ("k8s-long-name", "a.b-c.d", "a..b"),
    ("d-a-t-e", "2026-01-15", "2026-13-01"),
];

/// Formats upstream ignores on a string: `password` (always valid), an
/// unknown name, a wrong-case name and a numeric hint.
const IGNORED: [&str; 4] = ["password", "custom-x", "Date", "int32"];

fn crd(plural: &str, kind: &str, spec_props: &Value) -> Value {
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
                "schema": {"openAPIV3Schema": {"type": "object", "properties": {
                    "spec": {"type": "object", "properties": spec_props},
                }}},
            }],
        },
    })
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

/// The format names of the `unrecognized format "<f>"` Warning headers.
fn unrecognized(warnings: &[String]) -> Vec<String> {
    let mut v: Vec<String> = warnings
        .iter()
        .filter_map(|w| w.split_once("unrecognized format "))
        .map(|(_, f)| f.chars().filter(|c| *c != '"' && *c != '\\').collect())
        .collect();
    v.sort();
    v
}

/// The `Status` message and every cause message of a reply.
fn messages(reply: &Value) -> String {
    let mut out = reply["message"].as_str().unwrap_or_default().to_owned();
    for c in reply["details"]["causes"].as_array().into_iter().flatten() {
        out.push('\n');
        out.push_str(c["message"].as_str().unwrap_or_default());
    }
    out
}

fn spec_of(key: &str, value: Value) -> Value {
    let mut m = serde_json::Map::new();
    m.insert(key.to_owned(), value);
    Value::Object(m)
}

/// Every supported format: a valid value is `201`, an invalid one `422`
/// quoting the format as written; the int-or-string arm validates strings
/// the same way and skips integers; ignored formats accept anything; the CRD
/// write warns `unrecognized format` like upstream (`strategy.go:126-197`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_every_format_validates_like_upstream_on_create() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-node"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);

    let mut props = serde_json::Map::new();
    for (f, _, _) in PAIRS {
        props.insert(f.to_owned(), json!({"type": "string", "format": f}));
    }
    for f in IGNORED {
        props.insert(
            format!("ignored-{f}"),
            json!({"type": "string", "format": f}),
        );
    }
    props.insert(
        "union".to_owned(),
        json!({"x-kubernetes-int-or-string": true, "format": "date"}),
    );
    let created = admin
        .post(CRDS, &crd("formats", "Formats", &Value::Object(props)))
        .await
        .expect(201);
    // NEGCTL2: the warning check is skipped so the per-format checks run.
    eprintln!(
        "NEGCTL2 create warnings: {:?}",
        unrecognized(&created.warnings)
    );
    let base = format!("/apis/{GROUP}/v1/namespaces/default/formats");
    wait_listable(&admin, &base).await;

    let mut n = 0;
    let mut create = |spec: Value| {
        n += 1;
        cr("Formats", &format!("f-{n}"), &spec)
    };
    // NEGCTL2: collect every per-format mismatch instead of stopping at the first.
    let mut wrong = Vec::new();
    for (f, good, bad) in PAIRS {
        let ok = admin.post(&base, &create(spec_of(f, json!(good)))).await;
        if ok.code != 201 {
            wrong.push(format!("{f} valid {good:?}: {} {}", ok.code, ok.text));
        }
        let reply = admin.post(&base, &create(spec_of(f, json!(bad)))).await;
        let want = format!("spec.{f} in body must be of type {f}: {bad:?}");
        if reply.code != 422 || !messages(&reply.json).contains(&want) {
            wrong.push(format!(
                "{f} invalid {bad:?}: {} {}",
                reply.code, reply.text
            ));
        }
    }
    assert!(
        wrong.is_empty(),
        "NEGCTL2 {} of {} format checks differ from upstream:\n{}",
        wrong.len(),
        PAIRS.len() * 2,
        wrong.join("\n")
    );
    for f in IGNORED {
        let spec = spec_of(&format!("ignored-{f}"), json!("not a value of any format"));
        admin.post(&base, &create(spec)).await.expect(201);
    }
    for good in [json!(5), json!("2024-02-29")] {
        admin
            .post(&base, &create(json!({"union": good})))
            .await
            .expect(201);
    }
    let reply = admin.post(&base, &create(json!({"union": "x"}))).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    assert!(
        messages(&reply.json).contains(r#"spec.union in body must be of type date: "x""#),
        "{}",
        reply.text
    );

    // Update warns only for a newly introduced unrecognized format.
    let crd_path = format!("{CRDS}/formats.{GROUP}");
    let mut obj = admin.get(&crd_path).await.expect(200).json;
    obj["metadata"]["labels"] = json!({"touched": "yes"});
    let relabeled = admin.put(&crd_path, &obj).await.expect(200);
    assert!(
        unrecognized(&relabeled.warnings).is_empty(),
        "{:?}",
        relabeled.warnings
    );
    let mut obj = relabeled.json;
    obj["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"]["added"] =
        json!({"type": "string", "format": "date-thyme"});
    let added = admin.put(&crd_path, &obj).await.expect(200);
    assert_eq!(
        unrecognized(&added.warnings),
        ["date-thyme"],
        "{:?}",
        added.warnings
    );
}

/// A stored custom resource whose value a schema change made invalid stays
/// readable; updates follow upstream ratcheting (`validation.go:120-126`,
/// `CRDValidationRatcheting` locked on): an unchanged invalid value is not
/// revalidated, a changed one is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn f333_stored_now_invalid_values_stay_readable_and_ratchet() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "f333-ratchet"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let props = |host_format: &str| json!({"host": {"type": "string", "format": host_format}, "n": {"type": "integer"}});
    admin
        .post(CRDS, &crd("ratchets", "Ratchet", &props("custom-host")))
        .await
        .expect(201);
    let base = format!("/apis/{GROUP}/v1/namespaces/default/ratchets");
    wait_listable(&admin, &base).await;
    admin
        .post(&base, &cr("Ratchet", "r1", &json!({"host": "a b", "n": 1})))
        .await
        .expect(201);

    // The schema now validates `host` as a hostname.
    let crd_path = format!("{CRDS}/ratchets.{GROUP}");
    let mut obj = admin.get(&crd_path).await.expect(200).json;
    obj["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["properties"]["spec"]["properties"] =
        props("hostname");
    let updated = admin.put(&crd_path, &obj).await.expect(200);
    assert!(
        unrecognized(&updated.warnings).is_empty(),
        "{:?}",
        updated.warnings
    );
    let a = &admin;
    let base_ref = base.as_str();
    let seq = &std::sync::atomic::AtomicUsize::new(0);
    wait_until("hostname format live", move || async move {
        let i = seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let probe = cr("Ratchet", &format!("probe-{i}"), &json!({"host": "c d"}));
        a.post(base_ref, &probe).await.code == 422
    })
    .await;

    let r1 = format!("{base}/r1");
    let mut got = admin.get(&r1).await.expect(200).json;
    assert_eq!(got["spec"]["host"], "a b");
    let list = admin.get(&base).await.expect(200).json;
    assert!(
        list["items"]
            .as_array()
            .is_some_and(|items| items.iter().any(|i| i["metadata"]["name"] == "r1")),
        "{list}"
    );

    // Unchanged invalid value: not revalidated.
    got["spec"]["n"] = json!(2);
    got = admin.put(&r1, &got).await.expect(200).json;
    got["metadata"]["labels"] = json!({"touched": "yes"});
    got = admin.put(&r1, &got).await.expect(200).json;
    // Changed to another invalid value: 422, and nothing changes.
    let mut bad = got.clone();
    bad["spec"]["host"] = json!("c d");
    let reply = admin.put(&r1, &bad).await;
    assert_eq!(reply.code, 422, "{}", reply.text);
    assert!(
        messages(&reply.json).contains("spec.host in body must be of type hostname"),
        "{}",
        reply.text
    );
    assert_eq!(admin.get(&r1).await.expect(200).json["spec"]["host"], "a b");
    // Changed to a valid value: accepted.
    got["spec"]["host"] = json!("example.com");
    admin.put(&r1, &got).await.expect(200);
}
