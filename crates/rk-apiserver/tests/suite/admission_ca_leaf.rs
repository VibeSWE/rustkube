//! [WEBHOOK-CA-LEAF]: a webhook that serves a self-signed `cA: TRUE`
//! certificate (`openssl req -x509`'s default) with that same certificate
//! as its `caBundle` is called, as kube-apiserver v1.37.3 calls it (Go
//! `crypto/x509` takes a leaf in the roots pool as its own chain). Before,
//! the WebPKI verifier refused a CA as the end entity: `Fail` answered
//! `500` and `Ignore` silently skipped the hook (fail-open).
//!
//! A child of [`super`] (the admission and conversion webhook suite).

use super::*;
use crate::test_cert::{Spec, self_signed};

/// The self-signed CA the webhook serves, for `localhost` (the mock's URL
/// host).
fn ca_leaf() -> crate::test_cert::Minted {
    self_signed(&Spec::ca_leaf("webhook"))
}

/// Validating and mutating hooks, each with `Fail` and with `Ignore`, are
/// all called: the mutation lands and both hooks see the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_webhooks_serving_a_self_signed_ca_are_called() {
    let p = pki();
    let served = ca_leaf();
    let mock = serve_cert(
        &p,
        served.cert(),
        served.key(),
        Arc::new(|path, review| {
            if path == "/m" {
                ok(patch(
                    review,
                    &json!([{"op": "add", "path": "/metadata/labels", "value": {"mutated": "yes"}}]),
                ))
            } else {
                ok(allow(review))
            }
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let bundle = b64(&served.pem);
    for (i, (m_policy, v_policy)) in [("Fail", "Ignore"), ("Ignore", "Fail")]
        .into_iter()
        .enumerate()
    {
        api.set_mutating_webhook_configurations(&[mutating(
            "m",
            vec![webhook(
                "m.example.com",
                url_client(&mock, "/m", &bundle),
                &json!({"failurePolicy": m_policy}),
            )],
        )])
        .unwrap();
        api.set_validating_webhook_configurations(&[validating(
            "v",
            vec![webhook(
                "v.example.com",
                url_client(&mock, "/v", &bundle),
                &json!({"failurePolicy": v_policy}),
            )],
        )])
        .unwrap();
        let before = mock.calls().len();
        let what = format!("mutating {m_policy}, validating {v_policy}");
        let r = req(
            &api,
            Method::Post,
            CMS,
            &cm(&format!("leaf-{i}"), &json!({})),
        )
        .await;
        assert_eq!(r.code, 201, "{what}: {}", r.body);
        assert_eq!(labels(&r), json!({"mutated": "yes"}), "{what}: mutated");
        let paths: Vec<String> = mock
            .calls()
            .get(before..)
            .unwrap_or_default()
            .iter()
            .map(|(p, _)| p.clone())
            .collect();
        assert_eq!(paths, ["/m", "/v"], "{what}: both hooks called");
    }
}

/// A `strategy: Webhook` CRD conversion webhook serving a self-signed CA
/// is called: a `v2` write is stored as `v1` through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_conversion_webhook_serving_a_self_signed_ca_is_called() {
    let p = pki();
    let served = ca_leaf();
    let mock = serve_cert(
        &p,
        served.cert(),
        served.key(),
        Arc::new(|_, review| {
            let desired = review["request"]["desiredAPIVersion"].clone();
            let objs: Vec<Value> = review["request"]["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let mut o = o.clone();
                    o["apiVersion"] = desired.clone();
                    o
                })
                .collect();
            ok(
                json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
                      "response": {"uid": review["request"]["uid"],
                                   "result": {"status": "Success"},
                                   "convertedObjects": objs}}),
            )
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let schema = json!({"openAPIV3Schema": {"type": "object",
                                            "x-kubernetes-preserve-unknown-fields": true}});
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": "leaves.example.com"},
        "spec": {
            "group": "example.com", "scope": "Namespaced",
            "names": {"plural": "leaves", "singular": "leaf", "kind": "Leaf"},
            "conversion": {"strategy": "Webhook", "webhook": {
                "clientConfig": {"url": mock.url("/convert"), "caBundle": b64(&served.pem)},
                "conversionReviewVersions": ["v1"]}},
            "versions": [
                {"name": "v1", "served": true, "storage": true, "schema": schema},
                {"name": "v2", "served": true, "storage": false, "schema": schema}
            ]
        }
    });
    let crds = "/apis/apiextensions.k8s.io/v1/customresourcedefinitions";
    let r = req(&api, Method::Post, crds, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v2 = "/apis/example.com/v2/namespaces/default/leaves";
    let leaf = json!({"apiVersion": "example.com/v2", "kind": "Leaf",
                      "metadata": {"name": "l1", "namespace": "default"}, "spec": {"n": 1}});
    let r = req(&api, Method::Post, v2, &leaf).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert!(
        mock.calls().iter().any(|(p, _)| p == "/convert"),
        "converted to the storage version through the webhook"
    );
    let r = req(
        &api,
        Method::Get,
        "/apis/example.com/v1/namespaces/default/leaves/l1",
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["apiVersion"], "example.com/v1");
}
