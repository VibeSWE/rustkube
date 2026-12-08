//! Shipped-server object size limits (etcd's `--max-request-bytes`, 1.5 MiB).
//!
//! * Helm-release-shaped `Secret`s (900 KiB of data, and upstream's
//!   `MaxSecretSize` of 1 MiB with annotations for a ~1.45 MiB JSON body) and
//!   a CRD whose stored form is ~1.45 MiB commit (`201`), read back intact
//!   and survive a restart (WAL replay of large-frame segments).
//! * A CRD whose stored form exceeds 1.5 MiB (upstream's classic
//!   `etcdserver: request is too large`) is `413 RequestEntityTooLarge`,
//!   never `503`, and is never persisted.
//! * A body over the 3 MiB HTTP limit is `413` before it is decoded.

use rk_api_core::validation::MAX_SECRET_SIZE;
use rk_apiserver::server::MAX_BODY_BYTES;
use rk_store_api::MAX_OBJECT_BYTES;
use serde_json::{Value, json};

use super::served_r2::{Https, Reply};
use super::*;

const SECRETS: &str = "/api/v1/namespaces/default/secrets";
const CRDS: &str = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard padded base64 (the JSON encoding of `[]byte`).
fn b64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0_usize, |n, (i, &b)| n | (usize::from(b) << (16 - 8 * i)));
        for i in 0..4 {
            let c = if i <= chunk.len() {
                B64[(n >> (18 - 6 * i)) & 63]
            } else {
                b'='
            };
            out.push(char::from(c));
        }
    }
    out
}

/// `len` deterministic pseudo-random bytes (xorshift32).
fn payload(len: usize, salt: u32) -> Vec<u8> {
    let mut x = salt | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x.to_le_bytes()[0]
        })
        .collect()
}

fn secret(name: &str, data: &[u8], pad: usize) -> Value {
    json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "metadata": {
            "name": name,
            "namespace": "default",
            "annotations": {"pad.example.com/blob": "a".repeat(pad)},
        },
        "type": "helm.sh/release.v1",
        "data": {"release": b64(data)},
    })
}

/// A CRD carrying `description_len` bytes in its schema description: the
/// stored object is at least that large.
fn crd(plural: &str, description_len: usize) -> Value {
    json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("{plural}.big.example.com")},
        "spec": {
            "group": "big.example.com",
            "scope": "Namespaced",
            "names": {"plural": plural, "kind": "Big", "listKind": "BigList"},
            "versions": [{
                "name": "v1",
                "served": true,
                "storage": true,
                "schema": {"openAPIV3Schema": {
                    "type": "object",
                    "description": "d".repeat(description_len),
                }},
            }],
        },
    })
}

fn description(crd: &Value) -> &str {
    crd["spec"]["versions"][0]["schema"]["openAPIV3Schema"]["description"]
        .as_str()
        .unwrap_or_default()
}

#[track_caller]
fn assert_too_large(reply: &Reply, what: &str) {
    assert_eq!(reply.code, 413, "{what}: {}", reply.text);
    assert_eq!(reply.json["reason"], "RequestEntityTooLarge", "{what}");
}

async fn assert_intact(admin: &Https, secrets: &[(&str, String)], crd_name: &str, len: usize) {
    for (name, data) in secrets {
        let got = admin.get(&format!("{SECRETS}/{name}")).await.expect(200);
        let same = got.json["data"]["release"] == data.as_str();
        assert!(same, "{name} changed");
    }
    let got = admin.get(&format!("{CRDS}/{crd_name}")).await.expect(200);
    assert_eq!(description(&got.json).len(), len);
    assert!(description(&got.json).bytes().all(|b| b == b'd'));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn objects_up_to_the_etcd_request_limit_commit_and_larger_ones_are_413_never_503() {
    let dir = TempDir::new().unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "big-object-node"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);

    // 900 KiB of data, then upstream's 1 MiB `MaxSecretSize` plus 120 KiB of
    // annotations: a ~1.45 MiB JSON body (a large Helm release).
    let bodies = [
        secret("helm-900k", &payload(900 << 10, 7), 0),
        secret("helm-1450k", &payload(MAX_SECRET_SIZE, 11), 120 << 10),
    ];
    let wire = bodies[1].to_string().len();
    let in_band = (1_500_000..MAX_OBJECT_BYTES).contains(&wire);
    assert!(in_band, "body {wire}");
    let mut secrets = Vec::new();
    for body in &bodies {
        admin.post(SECRETS, body).await.expect(201);
        let name = body["metadata"]["name"].as_str().unwrap();
        let data = body["data"]["release"].as_str().unwrap().to_owned();
        secrets.push((name, data));
    }

    // A CRD stored at ~1.45 MiB commits; one stored above 1.5 MiB is the
    // etcd `request is too large` 413 and leaves nothing behind.
    let fits = MAX_OBJECT_BYTES - (64 << 10);
    admin.post(CRDS, &crd("fits", fits)).await.expect(201);
    let reply = admin.post(CRDS, &crd("toobigs", MAX_OBJECT_BYTES)).await;
    assert_too_large(&reply, "CRD above the etcd request limit");
    let msg = reply.json["message"].as_str().unwrap_or_default();
    assert!(msg.ends_with("etcdserver: request is too large"), "{msg}");
    let gone = format!("{CRDS}/toobigs.big.example.com");
    admin.get(&gone).await.expect(404);

    // A body above the 3 MiB HTTP limit is refused before decoding.
    let huge = payload(MAX_BODY_BYTES / 4 * 3 + 1024, 13);
    let huge = secret("helm-huge", &huge, 0);
    assert!(huge.to_string().len() > MAX_BODY_BYTES);
    assert_too_large(&admin.post(SECRETS, &huge).await, "body above 3 MiB");
    let huge_path = format!("{SECRETS}/helm-huge");
    admin.get(&huge_path).await.expect(404);

    let fits_name = "fits.big.example.com";
    assert_intact(&admin, &secrets, fits_name, fits).await;

    // WAL replay of the large-frame segments on the shipped binary.
    handle.shutdown().await.unwrap();
    let handle = SingleNodeServer::start(durable_cfg(dir.path(), "big-object-node"))
        .await
        .unwrap();
    let admin = Https::admin(&handle);
    assert_intact(&admin, &secrets, fits_name, fits).await;
    admin.get(&gone).await.expect(404);
    handle.shutdown().await.unwrap();
}
