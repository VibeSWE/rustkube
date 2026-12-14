//! DO-NOT-LAND: prints this server's raw replies to the kind-oracle requests
//! (F-347/F-348 triage). Never asserts.

use serde_json::Value;

use super::served_r2::Https;
use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rk_oracle_probe_prints_number_bytes() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "rk-oracle"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    let crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    let crd = |plural: &str, kind: &str, props: &str| -> Value {
        serde_json::from_str(&format!(
            r#"{{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{{"name":"{plural}.oracle.example.com"}},"spec":{{"group":"oracle.example.com","scope":"Namespaced","names":{{"plural":"{plural}","singular":"{}","kind":"{kind}","listKind":"{kind}List"}},"versions":[{{"name":"v1","served":true,"storage":true,"schema":{{"openAPIV3Schema":{{"type":"object","properties":{{"spec":{{"type":"object","properties":{props}}}}}}}}}}}]}}}}"#,
            plural.trim_end_matches('s')
        ))
        .unwrap()
    };
    let r = admin
        .post(crds, &crd("u64s", "U64", r#"{"p":{"type":"number","default":9223372036854775808},"q":{"type":"number","enum":[9223372036854775808]},"i":{"type":"integer"},"n":{"type":"number"},"d":{"type":"number","default":1.0}}"#))
        .await;
    println!("### POST crd u64s code={} body={}", r.code, r.text);
    let r = admin
        .post(crds, &crd("u64ints", "U64Int", r#"{"p":{"type":"integer","default":9223372036854775808}}"#))
        .await;
    println!("### POST crd u64ints code={} body={}", r.code, r.text);
    let base = "/apis/oracle.example.com/v1/namespaces/default/u64s";
    for _ in 0..100 {
        if admin.get(base).await.code == 200 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let crd_get = admin.get(&format!("{crds}/u64s.oracle.example.com")).await;
    println!("### GET crd code={} body={}", crd_get.code, crd_get.text);
    for (name, spec) in [
        ("d0", "{}"),
        ("q808", r#"{"q":9223372036854775808}"#),
        ("q809", r#"{"q":9223372036854775809}"#),
        ("i10", r#"{"i":1.0}"#),
        ("n10", r#"{"n":1.0}"#),
        ("i1e3", r#"{"i":1e3}"#),
        ("n25", r#"{"n":2.5,"i":9007199254740993}"#),
    ] {
        let raw = format!(
            r#"{{"apiVersion":"oracle.example.com/v1","kind":"U64","metadata":{{"name":"{name}"}},"spec":{spec}}}"#
        );
        let r = admin.post_raw(base, &raw).await;
        println!("### POST {name} {spec} code={} body={}", r.code, r.text);
        if r.code == 201 {
            let g = admin.get(&format!("{base}/{name}")).await;
            println!("### GET {name} code={} body={}", g.code, g.text);
        }
    }
    handle.shutdown().await.unwrap();
}
