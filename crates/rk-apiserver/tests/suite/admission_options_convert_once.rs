//! R9-06: the finalizer update of a DELETE commits the bytes it compared
//! with the stored ones (upstream `etcd3/store.go:555-562,588,606` uses
//! the one encoded value): a custom resource stored before a
//! storage-version switch is converted to the new storage version ONCE.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use rk_wire::Method;
use serde_json::{Value, json};

use super::{
    CRDS, ca_b64, conversion_spec, converting, crd_two_versions, ok, pipeline, pki, req, serve,
};

/// A finalizer-held Relic stored at `v1`; the CRD then stores `v2` (`v1`
/// still served). Its DELETE through `v1` makes exactly one `v1` → `v2`
/// conversion (the mock fails an identical second one) and answers `200`
/// with the deletion timestamp persisted at a new revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finalizer_delete_converts_a_stale_stored_object_once() {
    let p = pki();
    let deleting = Arc::new(AtomicBool::new(false));
    let to_storage = Arc::new(AtomicUsize::new(0));
    let (d, n) = (Arc::clone(&deleting), Arc::clone(&to_storage));
    let mock = serve(
        &p,
        Arc::new(move |_, review| {
            let to_v2 = review["request"]["desiredAPIVersion"] == "example.com/v2";
            if d.load(Ordering::SeqCst) && to_v2 && n.fetch_add(1, Ordering::SeqCst) >= 1 {
                return ok(json!({"apiVersion": "apiextensions.k8s.io/v1",
                    "kind": "ConversionReview",
                    "response": {"uid": review["request"]["uid"],
                                 "result": {"status": "Failure",
                                            "message": "a second identical conversion"}}}));
            }
            ok(converting(review))
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let ca = ca_b64(&p);
    let crd = crd_two_versions(
        ("example.com", "relics"),
        "Relic",
        &conversion_spec(&mock, &ca),
    );
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v1 = "/apis/example.com/v1/namespaces/default/relics";
    let relic = json!({"apiVersion": "example.com/v1", "kind": "Relic",
        "metadata": {"name": "held", "namespace": "default",
                     "finalizers": ["example.com/hold"]},
        "spec": {"size": 1}});
    let r = req(&api, Method::Post, v1, &relic).await;
    assert_eq!(r.code, 201, "{}", r.body);

    // The CRD now stores `v2`; the row stays at `v1`.
    let named = format!("{CRDS}/relics.example.com");
    let mut cur = req(&api, Method::Get, &named, &Value::Null).await.body;
    cur["spec"]["versions"][0]["storage"] = json!(false);
    cur["spec"]["versions"][1]["storage"] = json!(true);
    let r = req(&api, Method::Put, &named, &cur).await;
    assert_eq!(r.code, 200, "{}", r.body);
    let before = req(&api, Method::Get, &format!("{v1}/held"), &Value::Null).await;
    assert_eq!(before.code, 200, "{}", before.body);

    deleting.store(true, Ordering::SeqCst);
    let r = req(&api, Method::Delete, &format!("{v1}/held"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        to_storage.load(Ordering::SeqCst),
        1,
        "one conversion to the storage version"
    );
    assert!(
        r.body["metadata"]["deletionTimestamp"].is_string(),
        "{}",
        r.body
    );
    let after = req(&api, Method::Get, &format!("{v1}/held"), &Value::Null).await;
    assert_eq!(after.code, 200, "{}", after.body);
    assert!(
        after.body["metadata"]["deletionTimestamp"].is_string(),
        "persisted: {}",
        after.body
    );
    assert_ne!(
        after.body["metadata"]["resourceVersion"], before.body["metadata"]["resourceVersion"],
        "a new revision"
    );
    assert_eq!(
        after.body["metadata"]["resourceVersion"], r.body["metadata"]["resourceVersion"],
        "{}",
        r.body
    );
}
