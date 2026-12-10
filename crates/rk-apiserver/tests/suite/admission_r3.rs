//! Astra 6.2 R2 regressions of dynamic admission and CRD conversion
//! (a child of [`super`], sharing its mTLS mock webhooks and helpers):
//!
//! * P1-3 — `TokenRequest` and custom resource `/scale` admission run every
//!   mutating hook BEFORE static validation (a webhook-mutated invalid
//!   value is caught),
//! * P1-4 — `matchPolicy: Equivalent` on a custom resource's `/scale`, and
//!   an `Exact` `MutatingAdmissionPolicyBinding` paired with an
//!   `Equivalent` policy,
//! * P1-6 — a cross-version `/status` write with genuinely different
//!   version schemas never sends a relabelled placeholder to the webhook,
//! * P1-7 — a watch never bookmarks past an event parked for conversion,
//! * P1-8 — an unpaginated cross-version LIST whose converted output
//!   exceeds the webhook response limit converts in bounded batches;
//!
//! and the Astra 6.2 R3 regressions:
//!
//! * P1-3 — a built-in `/scale` carries a typed `Scale` through mutation
//!   and static validation (`as_scale()` sees the post-mutation replicas),
//! * P1-4 — a custom resource `/scale`'s `Equivalent` candidates are only
//!   the served versions exposing `/scale`.

use core::future::poll_fn;
use core::sync::atomic::{AtomicBool, AtomicUsize};

use rk_admission::{AdmissionAttributes, AdmissionError, AdmissionObject};
use rk_api_meta::GroupResource;
use rk_apiserver::AdmissionPlugin;
use rk_authn::{ServiceAccountTokenAuthenticator, SigningKey, SigningKeyRing};

use super::*;

/// A static validating plugin: rejects a `TokenRequest` audience
/// `INVALID` and a custom resource `/scale` of 13 replicas, recording what
/// it validated.
#[derive(Default)]
struct StaticValidation {
    seen: Mutex<Vec<String>>,
}

impl AdmissionPlugin for StaticValidation {
    fn validate(
        &self,
        attrs: &AdmissionAttributes,
        obj: &AdmissionObject,
        _old: Option<&AdmissionObject>,
    ) -> Result<(), AdmissionError> {
        let refuse = |resource: &'static str, msg: &str| -> Result<(), AdmissionError> {
            Err(AdmissionError::forbidden(
                "StaticValidation",
                GroupResource {
                    group: "",
                    resource,
                },
                &attrs.name,
                msg,
            ))
        };
        if let Some(tr) = obj.as_token_request() {
            let auds = tr.spec.audiences.clone().unwrap_or_default();
            self.seen
                .lock()
                .unwrap()
                .push(format!("token:{}", auds.join(",")));
            if auds.iter().any(|a| a == "INVALID") {
                return refuse("serviceaccounts", "invalid audience");
            }
        }
        if let Some(s) = obj.as_scale() {
            self.seen
                .lock()
                .unwrap()
                .push(format!("scale:{}", s.spec.replicas));
            if s.spec.replicas == 13 {
                return refuse("widgets", "unlucky replicas");
            }
        }
        Ok(())
    }
}

/// P1-3: a mutating webhook rewriting a `TokenRequest`'s audience to an
/// invalid value is caught by static validation — which runs on the
/// post-mutation object.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn token_request_static_validation_sees_mutated_audience() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            if review["request"]["object"]["spec"]["audiences"][0] == "mutate-me" {
                ok(patch(
                    review,
                    &json!([{"op": "replace", "path": "/spec/audiences", "value": ["INVALID"]}]),
                ))
            } else {
                ok(allow(review))
            }
        }),
    )
    .await;
    let ring = SigningKeyRing::new(SigningKey::generate().unwrap());
    let issuer = Arc::new(
        ServiceAccountTokenAuthenticator::new("https://kubernetes.default.svc", Arc::new(ring))
            .unwrap(),
    );
    let plugin = Arc::new(StaticValidation::default());
    let api = pipeline(&p, mock.port, true)
        .with_token_issuer(issuer)
        .with_admission_plugin(plugin.clone());
    let sa = json!({"apiVersion": "v1", "kind": "ServiceAccount",
                    "metadata": {"name": "sa", "namespace": "default"}});
    let r = req(
        &api,
        Method::Post,
        "/api/v1/namespaces/default/serviceaccounts",
        &sa,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    api.set_mutating_webhook_configurations(&[mutating(
        "aud",
        vec![webhook(
            "aud.example.com",
            url_client(&mock, "/aud", &ca_b64(&p)),
            &json!({"rules": [{"operations": ["CREATE"], "apiGroups": [""], "apiVersions": ["v1"],
                               "resources": ["serviceaccounts/token"]}]}),
        )],
    )])
    .unwrap();
    let token = "/api/v1/namespaces/default/serviceaccounts/sa/token";
    let tr = |aud: &str| {
        json!({"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
               "spec": {"audiences": [aud]}})
    };
    let r = req(&api, Method::Post, token, &tr("mutate-me")).await;
    assert_eq!(r.code, 403, "the mutated audience is validated: {}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("invalid audience"),
        "{}",
        r.body
    );
    assert_eq!(mock.count("/aud"), 1);
    let r = req(&api, Method::Post, token, &tr("api")).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let seen = plugin.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["token:INVALID".to_owned(), "token:api".to_owned()],
        "static validation only ever saw post-mutation TokenRequests"
    );
}

/// A two-version (`v1` storage, `v2`) `strategy: None` CRD with `/status`
/// and `/scale` on both versions.
fn scalable_crd(group: &str) -> Value {
    let schema = json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "properties": {"replicas": {"type": "integer"}}},
        "status": {"type": "object", "properties": {"replicas": {"type": "integer"}}}}}});
    let sub = json!({"status": {}, "scale": {"specReplicasPath": ".spec.replicas",
                                              "statusReplicasPath": ".status.replicas"}});
    json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("widgets.{group}")},
        "spec": {
            "group": group, "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [
                {"name": "v1", "served": true, "storage": true, "schema": schema,
                 "subresources": sub},
                {"name": "v2", "served": true, "storage": false, "schema": schema,
                 "subresources": sub}
            ]
        }
    })
}

async fn create_widget(api: &ApiPipeline<MvccCacher>, group: &str, replicas: i64) {
    let r = req(api, Method::Post, CRDS, &scalable_crd(group)).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let w = json!({"apiVersion": format!("{group}/v1"), "kind": "Widget",
                   "metadata": {"name": "w", "namespace": "default"},
                   "spec": {"replicas": replicas}});
    let r = req(
        api,
        Method::Post,
        &format!("/apis/{group}/v1/namespaces/default/widgets"),
        &w,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
}

fn scale_body(n: i64) -> Value {
    json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
           "metadata": {"name": "w", "namespace": "default"}, "spec": {"replicas": n}})
}

/// P1-3: a mutating webhook rewriting a custom resource `/scale` to an
/// invalid replica count is caught by static validation of the
/// post-mutation `Scale`; nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cr_scale_static_validation_sees_mutated_replicas() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            if review["request"]["object"]["spec"]["replicas"] == 4 {
                ok(patch(
                    review,
                    &json!([{"op": "replace", "path": "/spec/replicas", "value": 13}]),
                ))
            } else {
                ok(allow(review))
            }
        }),
    )
    .await;
    let plugin = Arc::new(StaticValidation::default());
    let api = pipeline(&p, mock.port, true).with_admission_plugin(plugin.clone());
    create_widget(&api, "scale.example.com", 1).await;
    api.set_mutating_webhook_configurations(&[mutating(
        "rescale",
        vec![webhook(
            "rescale.example.com",
            url_client(&mock, "/rescale", &ca_b64(&p)),
            &json!({"rules": [{"operations": ["UPDATE"], "apiGroups": ["scale.example.com"],
                               "apiVersions": ["v1"], "resources": ["widgets/scale"]}]}),
        )],
    )])
    .unwrap();
    let w = "/apis/scale.example.com/v1/namespaces/default/widgets/w";
    let r = req(&api, Method::Put, &format!("{w}/scale"), &scale_body(4)).await;
    assert_eq!(r.code, 403, "the mutated Scale is validated: {}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("unlucky replicas"),
        "{}",
        r.body
    );
    let r = req(&api, Method::Get, w, &Value::Null).await;
    assert_eq!(r.body["spec"]["replicas"], 1, "nothing written: {}", r.body);
    let r = req(&api, Method::Put, &format!("{w}/scale"), &scale_body(3)).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 3);
    let seen = plugin.seen.lock().unwrap().clone();
    assert!(seen.contains(&"scale:13".to_owned()), "{seen:?}");
    assert!(!seen.contains(&"scale:4".to_owned()), "{seen:?}");
}

/// P1-4: a custom resource `/scale` request carries the CRD's served
/// versions, so a webhook / policy naming ANOTHER served version's `/scale`
/// matches under `matchPolicy: Equivalent` (never under `Exact`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cr_scale_matches_equivalent_served_versions() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            if review["request"]["object"]["spec"]["replicas"].as_i64() == Some(7) {
                ok(deny(review, 422, "seven is denied at v2"))
            } else {
                ok(allow(review))
            }
        }),
    )
    .await;
    let api = pipeline(&p, mock.port, true);
    let group = "eqscale.example.com";
    create_widget(&api, group, 1).await;
    let install = |policy: &str| {
        api.set_validating_webhook_configurations(&[validating(
            "v2scale",
            vec![webhook(
                "v2scale.example.com",
                url_client(&mock, "/v2scale", &ca_b64(&p)),
                &json!({"matchPolicy": policy,
                        "rules": [{"operations": ["UPDATE"], "apiGroups": [group],
                                   "apiVersions": ["v2"], "resources": ["widgets/scale"]}]}),
            )],
        )])
        .unwrap();
    };
    let scale = format!("/apis/{group}/v1/namespaces/default/widgets/w/scale");
    install("Exact");
    let r = req(&api, Method::Put, &scale, &scale_body(7)).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(mock.count("/v2scale"), 0, "Exact never matches v1 /scale");

    install("Equivalent");
    let r = req(&api, Method::Put, &scale, &scale_body(7)).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("seven is denied at v2"),
        "{}",
        r.body
    );
    let (_, review) = mock.calls().pop().unwrap();
    let rq = &review["request"];
    assert_eq!(rq["resource"]["version"], "v2", "{review}");
    assert_eq!(rq["requestResource"]["version"], "v1", "{review}");
    assert_eq!(rq["subResource"], "scale");
    assert_eq!(
        rq["kind"],
        json!({"group": "autoscaling", "version": "v1", "kind": "Scale"})
    );
    api.set_validating_webhook_configurations(&[]).unwrap();

    // A ValidatingAdmissionPolicy naming v2 `/scale` evaluates a v1
    // `/scale` request under Equivalent too.
    let policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "max-scale"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "matchPolicy": "Equivalent",
                "resourceRules": [{"operations": ["UPDATE"], "apiGroups": [group],
                                   "apiVersions": ["v2"], "resources": ["widgets/scale"]}]
            },
            "validations": [{"expression": "request.resource.version == 'v2' && object.spec.replicas < 100",
                             "message": "too many"}]
        }
    }));
    let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "max-scale-binding"},
        "spec": {"policyName": "max-scale", "validationActions": ["Deny"]}}));
    api.set_validating_admission_policies(&[policy], &[binding])
        .unwrap();
    let r = req(&api, Method::Put, &scale, &scale_body(150)).await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"].as_str().unwrap().contains("too many"),
        "{}",
        r.body
    );
    let r = req(&api, Method::Put, &scale, &scale_body(5)).await;
    assert_eq!(r.code, 200, "{}", r.body);
}

/// P1-4: an `Exact` binding on the INCOMING version paired with an
/// `Equivalent` `MutatingAdmissionPolicy` naming another served version
/// still mutates: the binding is matched against the original request,
/// never re-matched against the converted one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_binding_with_equivalent_mutating_policy_mutates() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let r = req(
        &api,
        Method::Post,
        CRDS,
        &crd_two_versions(("map.example.com", "widgets"), "Widget", &json!({})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let map: MutatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "label-at-v2"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {
                "matchPolicy": "Equivalent",
                "resourceRules": [{"operations": ["CREATE"], "apiGroups": ["map.example.com"],
                                   "apiVersions": ["v2"], "resources": ["widgets"]}]
            },
            "mutations": [{"patchType": "ApplyConfiguration", "applyConfiguration": {
                "expression": "Object{metadata: Object.metadata{labels: {'seen': object.apiVersion == 'map.example.com/v2' ? 'v2' : 'other'}}}"}}]
        }
    }));
    let mb: MutatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "label-at-v2-binding"},
        "spec": {"policyName": "label-at-v2", "matchResources": {
            "matchPolicy": "Exact",
            "resourceRules": [{"operations": ["CREATE"], "apiGroups": ["map.example.com"],
                               "apiVersions": ["v1"], "resources": ["widgets"]}]}}}));
    api.set_mutating_admission_policies(&[map], &[mb]).unwrap();
    let w = json!({"apiVersion": "map.example.com/v1", "kind": "Widget",
                   "metadata": {"name": "w", "namespace": "default"}, "spec": {"size": 1}});
    let r = req(
        &api,
        Method::Post,
        "/apis/map.example.com/v1/namespaces/default/widgets",
        &w,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(r.body["apiVersion"], "map.example.com/v1");
    assert_eq!(
        labels(&r),
        json!({"seen": "v2"}),
        "the policy mutated the v2 view and the result was converted back"
    );
    // The Exact binding still excludes requests at other versions.
    let mut w2 = w.clone();
    w2["apiVersion"] = json!("map.example.com/v2");
    w2["metadata"]["name"] = json!("w2");
    let r = req(
        &api,
        Method::Post,
        "/apis/map.example.com/v2/namespaces/default/widgets",
        &w2,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert!(labels(&r).is_null(), "{}", r.body);
}

/// Strictly validating conversion between genuinely different schemas:
/// `v1` `spec.hostPort` ("host:port") ⇄ `v2` `spec.host` + `spec.port`.
/// An input that is not a valid object of its own version (a relabelled
/// placeholder) fails the review and is counted.
fn host_port_convert(review: &Value, invalid: &AtomicUsize) -> Value {
    let desired = review["request"]["desiredAPIVersion"]
        .as_str()
        .unwrap()
        .to_owned();
    let uid = review["request"]["uid"].clone();
    let fail = |msg: String| {
        invalid.fetch_add(1, Ordering::SeqCst);
        json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
               "response": {"uid": uid, "result": {"status": "Failure", "message": msg}}})
    };
    let mut out = Vec::new();
    for o in review["request"]["objects"].as_array().unwrap() {
        let mut o = o.clone();
        let spec = o["spec"].clone();
        let (host, port) = match o["apiVersion"].as_str() {
            Some("hp.example.com/v1") => {
                let hp = spec["hostPort"].as_str().unwrap_or("");
                if !spec["host"].is_null() || !spec["port"].is_null() {
                    return fail(format!("v1 input carries v2 fields: {o}"));
                }
                let Some((h, p)) = hp.split_once(':') else {
                    return fail(format!("v1 input lacks spec.hostPort: {o}"));
                };
                (h.to_owned(), p.parse::<i64>().unwrap_or(0))
            }
            Some("hp.example.com/v2") => {
                if !spec["hostPort"].is_null() {
                    return fail(format!("v2 input carries spec.hostPort: {o}"));
                }
                match (spec["host"].as_str(), spec["port"].as_i64()) {
                    (Some(h), Some(p)) => (h.to_owned(), p),
                    _ => return fail(format!("v2 input lacks spec.host/port: {o}")),
                }
            }
            other => return fail(format!("unexpected apiVersion {other:?}")),
        };
        o["spec"] = if desired.ends_with("/v1") {
            json!({"hostPort": format!("{host}:{port}")})
        } else {
            json!({"host": host, "port": port})
        };
        o["apiVersion"] = json!(desired);
        out.push(o);
    }
    json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "ConversionReview",
           "response": {"uid": uid, "result": {"status": "Success"}, "convertedObjects": out}})
}

/// P1-6: a cross-version `/status` write of a `strategy: Webhook` CRD whose
/// versions have genuinely different `spec` schemas: the forward conversion
/// is awaited first, the status spliced onto the REAL request-version
/// object, then converted back — the webhook never receives a relabelled
/// placeholder (it would reject it).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_version_status_write_converts_in_two_phases() {
    let p = pki();
    let invalid = Arc::new(AtomicUsize::new(0));
    let inv = Arc::clone(&invalid);
    let mock = serve(
        &p,
        Arc::new(move |_, review| ok(host_port_convert(review, &inv))),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let status = json!({"type": "object", "properties": {"state": {"type": "string"}}});
    let v1 = json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "required": ["hostPort"],
                 "properties": {"hostPort": {"type": "string"}}},
        "status": status}}});
    let v2 = json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "required": ["host", "port"],
                 "properties": {"host": {"type": "string"}, "port": {"type": "integer"}}},
        "status": status}}});
    let mut crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": "endpoints.hp.example.com"},
        "spec": {
            "group": "hp.example.com", "scope": "Namespaced",
            "names": {"plural": "endpoints", "singular": "endpoint", "kind": "Endpoint"},
            "versions": [
                {"name": "v1", "served": true, "storage": true, "schema": v1,
                 "subresources": {"status": {}}},
                {"name": "v2", "served": true, "storage": false, "schema": v2,
                 "subresources": {"status": {}}}
            ]
        }
    });
    crd["spec"]["conversion"] = conversion_spec(&mock, &ca_b64(&p))["conversion"].clone();
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let at1 = "/apis/hp.example.com/v1/namespaces/default/endpoints";
    let at2 = "/apis/hp.example.com/v2/namespaces/default/endpoints";
    let e = json!({"apiVersion": "hp.example.com/v1", "kind": "Endpoint",
                   "metadata": {"name": "db", "namespace": "default"},
                   "spec": {"hostPort": "db:5432"}});
    let r = req(&api, Method::Post, at1, &e).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let r = req(&api, Method::Get, &format!("{at2}/db"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"], json!({"host": "db", "port": 5432}));
    let mut obj = r.body;
    obj["status"] = json!({"state": "ready"});
    let before = mock.calls().len();
    let r = req(&api, Method::Put, &format!("{at2}/db/status"), &obj).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["apiVersion"], "hp.example.com/v2");
    assert_eq!(r.body["spec"], json!({"host": "db", "port": 5432}));
    assert_eq!(r.body["status"]["state"], "ready");
    assert!(mock.calls().len() > before, "the write converted");
    assert_eq!(
        invalid.load(Ordering::SeqCst),
        0,
        "no relabelled placeholder ever reached the webhook: {:?}",
        mock.calls()
    );
    let r = req(&api, Method::Get, &format!("{at1}/db"), &Value::Null).await;
    assert_eq!(r.body["spec"], json!({"hostPort": "db:5432"}), "{}", r.body);
    assert_eq!(r.body["status"]["state"], "ready", "{}", r.body);
}

fn rv_of(v: &Value) -> u64 {
    v["metadata"]["resourceVersion"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// P1-7: while an event waits for a slow conversion webhook, a progress
/// bookmark never claims its revision; it does once the converted event is
/// delivered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn watch_never_bookmarks_past_a_parked_event() {
    let p = pki();
    let slow = Arc::new(AtomicBool::new(false));
    let gate = Arc::new(tokio::sync::Notify::new());
    let (s, g) = (Arc::clone(&slow), Arc::clone(&gate));
    let handler: AsyncHandler = Arc::new(move |_path, review| {
        let (s, g) = (Arc::clone(&s), Arc::clone(&g));
        Box::pin(async move {
            if s.load(Ordering::SeqCst) {
                g.notified().await;
            }
            ok(converting(&review))
        })
    });
    let mock = serve_async(&p, handler).await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let crd = crd_two_versions(
        ("example.com", "gadgets"),
        "Gadget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v1 = "/apis/example.com/v1/namespaces/default/gadgets";
    let g = |name: &str| {
        json!({"apiVersion": "example.com/v1", "kind": "Gadget",
               "metadata": {"name": name, "namespace": "default"}, "spec": {"size": 1}})
    };
    let r = req(&api, Method::Post, v1, &g("first")).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let rv1 = rv_of(&r.body);
    let id = Identity::new("system:admin").with_group("system:masters");
    let target = format!(
        "/apis/example.com/v2/namespaces/default/gadgets?watch=true&allowWatchBookmarks=true&resourceVersion={rv1}"
    );
    let reply = api
        .handle(&RestRequest {
            method: Method::Get,
            target: &target,
            accept: "application/json",
            content_type: "",
            body: &[],
            identity: &id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    let RestReply::Watch(mut w) = reply else {
        panic!("not a watch");
    };
    slow.store(true, Ordering::SeqCst);
    let calls_before = mock.calls().len();
    let r = req(&api, Method::Post, v1, &g("second")).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let rv2 = rv_of(&r.body);
    assert!(rv2 > rv1);
    // The event is parked: its conversion is in flight.
    let parked = tokio::time::timeout(
        Duration::from_millis(500),
        poll_fn(|cx| w.stream.poll_out(cx)),
    )
    .await;
    assert!(parked.is_err(), "the slow conversion is still in flight");
    assert_eq!(
        mock.calls().len(),
        calls_before + 1,
        "the parked event's conversion reached the webhook"
    );
    let b = w.stream.progress_bookmark().expect("a progress bookmark");
    let at: u64 = b.resource_version.parse().unwrap();
    assert!(
        at < rv2,
        "bookmark {at} claims the undelivered event at {rv2}"
    );
    // Released: the converted event is delivered, then bookmarks advance.
    gate.notify_one();
    let ev = tokio::time::timeout(Duration::from_secs(10), poll_fn(|cx| w.stream.poll_out(cx)))
        .await
        .expect("converted event delivered")
        .expect("stream open");
    let body: Value = serde_json::from_slice(&ev.body).unwrap();
    assert_eq!(body["metadata"]["name"], "second", "{body}");
    assert_eq!(body["apiVersion"], "example.com/v2", "{body}");
    assert_eq!(ev.resource_version, rv2.to_string());
    let b = w.stream.progress_bookmark().expect("a progress bookmark");
    assert_eq!(b.resource_version, rv2.to_string());
}

/// Astra R1 P2: when an atomic multi-key batch at revision `R` delivers one
/// object (`ADDED R`) and parks the last object of `R` in webhook conversion
/// (`rev_has_more() == false`), periodic bookmark ticks must suppress the
/// bookmark rather than emitting `BOOKMARK R` (skipping the parked object) or
/// a backwards `BOOKMARK R-1` (410 on reconnect after compaction to `R`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn parked_batch_conversion_suppresses_backwards_bookmark() {
    use rk_store_api::{BatchOp, BatchTxnRequest, KvStore, Revision};
    use rk_wire::EventType;

    let p = pki();
    let slow = Arc::new(AtomicBool::new(false));
    let reached = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (s, r_notify, g) = (Arc::clone(&slow), Arc::clone(&reached), Arc::clone(&gate));
    let handler: AsyncHandler = Arc::new(move |_, review| {
        let (s, r_notify, g) = (Arc::clone(&s), Arc::clone(&r_notify), Arc::clone(&g));
        Box::pin(async move {
            if s.load(Ordering::SeqCst) {
                r_notify.notify_one();
                g.notified().await;
            }
            ok(converting(&review))
        })
    });
    let mock = serve_async(&p, handler).await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let crd = crd_two_versions(
        ("example.com", "gadgets"),
        "Gadget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v1 = "/apis/example.com/v1/namespaces/default/gadgets";
    let seed = json!({"apiVersion": "example.com/v1", "kind": "Gadget",
        "metadata": {"name": "seed", "namespace": "default"}, "spec": {"size": 1}});
    let r = req(&api, Method::Post, v1, &seed).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let rv1 = rv_of(&r.body);

    let id = Identity::new("system:admin").with_group("system:masters");
    let target = format!(
        "/apis/example.com/v2/namespaces/default/gadgets?watch=true&allowWatchBookmarks=true&resourceVersion={rv1}"
    );
    let RestReply::Watch(mut w) = api
        .handle(&RestRequest {
            method: Method::Get,
            target: &target,
            accept: "application/json",
            content_type: "",
            body: &[],
            identity: &id,
            user_agent: "",
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await
    else {
        panic!("not a watch");
    };

    // Commit an atomic multi-key batch at revision `R`: `a-fast` is already in
    // `v2` (delivered immediately at `R`) while `b-slow` is stored in `v1`
    // (requires webhook conversion and parks with `rev_has_more() == false`).
    slow.store(true, Ordering::SeqCst);
    let fast_obj = json!({
        "apiVersion": "example.com/v2",
        "kind": "Gadget",
        "metadata": {"name": "a-fast", "namespace": "default", "uid": "uid-fast"},
        "spec": {"size": 1}
    });
    let slow_obj = json!({
        "apiVersion": "example.com/v1",
        "kind": "Gadget",
        "metadata": {"name": "b-slow", "namespace": "default", "uid": "uid-slow"},
        "spec": {"size": 2}
    });
    let batch_rev = api
        .store()
        .batch_txn_sync(BatchTxnRequest::new(vec![
            BatchOp::put(
                "/registry/crds/example.com/gadgets/default/a-fast",
                serde_json::to_vec(&fast_obj).unwrap(),
            ),
            BatchOp::put(
                "/registry/crds/example.com/gadgets/default/b-slow",
                serde_json::to_vec(&slow_obj).unwrap(),
            ),
        ]))
        .unwrap()
        .rev;
    assert!(batch_rev.get() > rv1);

    // 1. First object of the batch is delivered immediately at `batch_rev`.
    let ev1 = tokio::time::timeout(Duration::from_secs(5), poll_fn(|cx| w.stream.poll_out(cx)))
        .await
        .expect("first batch object delivered")
        .expect("stream open");
    assert_eq!(ev1.event, EventType::Added);
    assert_eq!(ev1.resource_version, batch_rev.get().to_string());
    let body1: Value = serde_json::from_slice(&ev1.body).unwrap();
    assert_eq!(body1["metadata"]["name"], "a-fast", "{body1}");

    // 2. Drive the stream until the second (last) object of `batch_rev` has
    //    been popped from the cursor (`rev_has_more() == false`) and parked in
    //    the conversion webhook.
    tokio::time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            res = poll_fn(|cx| w.stream.poll_out(cx)) => {
                panic!("second batch object must stay parked in conversion, got {res:?}");
            }
            () = reached.notified() => {}
        }
    })
    .await
    .expect("parked batch object must reach conversion webhook");

    // 3. Across bookmark ticks while parked, bookmarks MUST be suppressed:
    //    never `BOOKMARK R` and never backwards `BOOKMARK R-1`.
    let progress = api.store().watch_progress_revision();
    assert_eq!(progress, batch_rev);
    assert!(
        w.stream.progress_bookmark().is_none(),
        "must suppress bookmark while parked batch object shares last delivered RV"
    );
    assert!(
        w.stream.progress_bookmark_at(progress).is_none(),
        "tick must suppress bookmark instead of emitting backwards R-1"
    );
    assert!(
        w.stream
            .progress_bookmark_at(Revision(batch_rev.get() + 5))
            .is_none(),
        "tick with higher store progress must still suppress bookmark while parked"
    );

    // 4. Release the webhook: second object is delivered at `R`, then bookmarks
    //    resume cleanly at `R`.
    gate.notify_one();
    let ev2 = tokio::time::timeout(Duration::from_secs(10), poll_fn(|cx| w.stream.poll_out(cx)))
        .await
        .expect("converted batch object delivered")
        .expect("stream open");
    assert_eq!(ev2.event, EventType::Added);
    assert_eq!(ev2.resource_version, batch_rev.get().to_string());
    let body2: Value = serde_json::from_slice(&ev2.body).unwrap();
    assert_eq!(body2["metadata"]["name"], "b-slow", "{body2}");
    assert_eq!(body2["apiVersion"], "example.com/v2", "{body2}");

    let b = w
        .stream
        .progress_bookmark_at(api.store().watch_progress_revision())
        .expect("bookmark resumes once batch conversion completes");
    assert_eq!(b.event, EventType::Bookmark);
    assert_eq!(b.resource_version, batch_rev.get().to_string());
}

/// P1-8: an unpaginated cross-version LIST whose converted output exceeds
/// the webhook response limit (3 MiB) converts completely, in several
/// bounded `ConversionReview`s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn huge_cross_version_list_converts_in_bounded_batches() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(converting(review)))).await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();
    let schema = json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "properties": {"blob": {"type": "string"}}}}}});
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": "blobs.example.com"},
        "spec": {
            "group": "example.com", "scope": "Namespaced",
            "names": {"plural": "blobs", "singular": "blob", "kind": "Blob"},
            "versions": [
                {"name": "v1", "served": true, "storage": true, "schema": schema},
                {"name": "v2", "served": true, "storage": false, "schema": schema}
            ],
            "conversion": conversion_spec(&mock, &ca_b64(&p))["conversion"]
        }
    });
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let v1 = "/apis/example.com/v1/namespaces/default/blobs";
    let blob = "x".repeat(100 * 1024);
    let n = 40;
    for i in 0..n {
        let b = json!({"apiVersion": "example.com/v1", "kind": "Blob",
                       "metadata": {"name": format!("b{i:02}"), "namespace": "default"},
                       "spec": {"blob": blob}});
        let r = req(&api, Method::Post, v1, &b).await;
        assert_eq!(r.code, 201, "{}", r.body);
    }
    let before = mock.calls().len();
    let r = req(
        &api,
        Method::Get,
        "/apis/example.com/v2/namespaces/default/blobs",
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    let items = r.body["items"].as_array().unwrap();
    assert_eq!(items.len(), n);
    assert!(
        items
            .iter()
            .all(|i| i["apiVersion"] == "example.com/v2" && i["spec"]["blob"] == json!(blob))
    );
    let reviews: Vec<Value> = mock
        .calls()
        .into_iter()
        .skip(before)
        .map(|(_, r)| r)
        .collect();
    assert!(
        reviews.len() > 1,
        "several bounded reviews: {}",
        reviews.len()
    );
    let total: usize = reviews
        .iter()
        .map(|r| r["request"]["objects"].as_array().unwrap().len())
        .sum();
    assert_eq!(total, n, "every object converted exactly once");
    for r in &reviews {
        let bytes = serde_json::to_vec(&r["request"]["objects"]).unwrap().len();
        assert!(bytes <= 768 * 1024, "a review stays bounded: {bytes} bytes");
    }
}

// ---------------------------------------------------------------------------
// Astra 6.2 R3 regressions
// ---------------------------------------------------------------------------

/// R3 P1-3: a built-in `/scale` (`apps/v1 deployments/scale`) carries a
/// typed `Scale` through admission: a mutating webhook rewriting
/// `spec.replicas` is caught by a static validating plugin reading
/// `as_scale()` on the post-mutation `Scale`; nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn builtin_scale_static_validation_sees_mutated_typed_scale() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            if review["request"]["object"]["spec"]["replicas"] == 4 {
                ok(patch(
                    review,
                    &json!([{"op": "replace", "path": "/spec/replicas", "value": 13}]),
                ))
            } else {
                ok(allow(review))
            }
        }),
    )
    .await;
    let plugin = Arc::new(StaticValidation::default());
    let api = pipeline(&p, mock.port, true).with_admission_plugin(plugin.clone());
    let deps = "/apis/apps/v1/namespaces/default/deployments";
    let r = req(&api, Method::Post, deps, &super::deployment("web")).await;
    assert_eq!(r.code, 201, "{}", r.body);
    api.set_mutating_webhook_configurations(&[mutating(
        "rescale",
        vec![webhook(
            "rescale.example.com",
            url_client(&mock, "/rescale", &ca_b64(&p)),
            &json!({"rules": [{"operations": ["UPDATE"], "apiGroups": ["apps"],
                               "apiVersions": ["v1"], "resources": ["deployments/scale"]}]}),
        )],
    )])
    .unwrap();
    let scale = |n: i64| {
        json!({"apiVersion": "autoscaling/v1", "kind": "Scale",
               "metadata": {"name": "web", "namespace": "default"}, "spec": {"replicas": n}})
    };
    let url = format!("{deps}/web/scale");
    let r = req(&api, Method::Put, &url, &scale(4)).await;
    assert_eq!(r.code, 403, "the mutated Scale is validated: {}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("unlucky replicas"),
        "{}",
        r.body
    );
    assert_eq!(mock.count("/rescale"), 1);
    let r = req(&api, Method::Get, &format!("{deps}/web"), &Value::Null).await;
    assert_eq!(r.body["spec"]["replicas"], 1, "nothing written: {}", r.body);
    let r = req(&api, Method::Put, &url, &scale(3)).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["spec"]["replicas"], 3);
    let seen = plugin.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec!["scale:13".to_owned(), "scale:3".to_owned()],
        "static validation saw typed post-mutation Scales only"
    );
}

/// R3 P1-4: a custom resource `/scale` request's `Equivalent` candidates
/// are only the served versions exposing `/scale`: with `/scale` on `v1`
/// only, a policy exclusion naming `v2` `widgets/scale` never suppresses
/// enforcement on `v1` `/scale` (an exclusion naming `v1` still does).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cr_scale_exclusion_on_version_without_scale_never_suppresses() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let group = "noscale.example.com";
    let mut crd = scalable_crd(group);
    crd["spec"]["versions"][1]["subresources"] = json!({"status": {}});
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let w = json!({"apiVersion": format!("{group}/v1"), "kind": "Widget",
                   "metadata": {"name": "w", "namespace": "default"},
                   "spec": {"replicas": 1}});
    let r = req(
        &api,
        Method::Post,
        &format!("/apis/{group}/v1/namespaces/default/widgets"),
        &w,
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let scale = format!("/apis/{group}/v1/namespaces/default/widgets/w/scale");
    let r = req(
        &api,
        Method::Get,
        &format!("/apis/{group}/v2/namespaces/default/widgets/w/scale"),
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 404, "v2 has no /scale: {}", r.body);

    let install = |excluded: &str| {
        let policy: ValidatingAdmissionPolicy = decode(&json!({
            "metadata": {"name": "max-scale"},
            "spec": {
                "failurePolicy": "Fail",
                "matchConstraints": {
                    "matchPolicy": "Equivalent",
                    "resourceRules": [{"operations": ["UPDATE"], "apiGroups": [group],
                                       "apiVersions": ["v1"], "resources": ["widgets/scale"]}],
                    "excludeResourceRules": [{"operations": ["UPDATE"], "apiGroups": [group],
                                              "apiVersions": [excluded],
                                              "resources": ["widgets/scale"]}]
                },
                "validations": [{"expression": "object.spec.replicas < 100",
                                 "message": "too many"}]
            }
        }));
        let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
            "metadata": {"name": "max-scale-binding"},
            "spec": {"policyName": "max-scale", "validationActions": ["Deny"]}}));
        api.set_validating_admission_policies(&[policy], &[binding])
            .unwrap();
    };
    install("v2");
    let r = req(&api, Method::Put, &scale, &scale_body(150)).await;
    assert_eq!(
        r.code, 422,
        "an exclusion naming v2 (no /scale) never suppresses v1 /scale: {}",
        r.body
    );
    assert!(
        r.body["message"].as_str().unwrap().contains("too many"),
        "{}",
        r.body
    );
    let r = req(&api, Method::Put, &scale, &scale_body(5)).await;
    assert_eq!(r.code, 200, "{}", r.body);

    install("v1");
    let r = req(&api, Method::Put, &scale, &scale_body(150)).await;
    assert_eq!(
        r.code, 200,
        "an exclusion naming v1 /scale applies: {}",
        r.body
    );
}

/// Astra 6.2 R4 P1-1: an `ApplyConfiguration` adding a keyless item to an
/// ABSENT list-map field fails the mutation (never cloned around the key
/// check); under `failurePolicy: Ignore` the object is left uncorrupted
/// and a later policy's valid item lands alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ignored_keyless_item_on_absent_list_map_does_not_corrupt() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let schema = json!({"openAPIV3Schema": {"type": "object", "properties": {
        "spec": {"type": "object", "properties": {
            "size": {"type": "integer"},
            "l": {"type": "array", "x-kubernetes-list-type": "map",
                  "x-kubernetes-list-map-keys": ["name"],
                  "items": {"type": "object", "required": ["name"], "properties": {
                      "name": {"type": "string"}, "v": {"type": "integer"}}}}}}}}});
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition",
        "metadata": {"name": "lists.lm.example.com"},
        "spec": {
            "group": "lm.example.com", "scope": "Namespaced",
            "names": {"plural": "lists", "singular": "list", "kind": "List"},
            "versions": [{"name": "v1", "served": true, "storage": true, "schema": schema}]
        }
    });
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let policy = |name: &str, failure: &str, item: &str| -> MutatingAdmissionPolicy {
        decode(&json!({
            "metadata": {"name": name},
            "spec": {
                "failurePolicy": failure,
                "matchConstraints": {"resourceRules": [{"operations": ["CREATE"],
                    "apiGroups": ["lm.example.com"], "apiVersions": ["v1"],
                    "resources": ["lists"]}]},
                "mutations": [{"patchType": "ApplyConfiguration", "applyConfiguration": {
                    "expression": format!("Object{{spec: Object.spec{{l: [Object.spec.l{{{item}}}]}}}}")}}]
            }
        }))
    };
    let binding = |name: &str| -> MutatingAdmissionPolicyBinding {
        decode(&json!({"metadata": {"name": format!("{name}-binding")},
                       "spec": {"policyName": name}}))
    };
    // Bindings run in name order: the keyless item first, then a valid one.
    api.set_mutating_admission_policies(
        &[
            policy("a-keyless", "Ignore", "v: 1"),
            policy("b-named", "Fail", "name: 'ok', v: 2"),
        ],
        &[binding("a-keyless"), binding("b-named")],
    )
    .unwrap();
    let r = req(
        &api,
        Method::Post,
        "/apis/lm.example.com/v1/namespaces/default/lists",
        &json!({"apiVersion": "lm.example.com/v1", "kind": "List",
                "metadata": {"name": "x", "namespace": "default"}, "spec": {"size": 1}}),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        r.body["spec"],
        json!({"size": 1, "l": [{"name": "ok", "v": 2}]}),
        "the ignored keyless item never reached the object"
    );
}

/// Astra R2 P1-12: a quota-charged custom resource create never holds the
/// namespace quota lock across its (slow) conversion webhook — a concurrent
/// quota-charged ConfigMap create in the same namespace completes while the
/// conversion is parked, and both writes are charged exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cr_quota_charge_never_holds_quota_lock_across_conversion_webhook() {
    let p = pki();
    let armed = Arc::new(AtomicBool::new(false));
    let entered = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(tokio::sync::Notify::new());
    let (a, e, g) = (Arc::clone(&armed), Arc::clone(&entered), Arc::clone(&gate));
    let handler: AsyncHandler = Arc::new(move |_path, review| {
        let (a, e, g) = (Arc::clone(&a), Arc::clone(&e), Arc::clone(&g));
        Box::pin(async move {
            if a.swap(false, Ordering::SeqCst) {
                e.notify_one();
                g.notified().await;
            }
            ok(converting(&review))
        })
    });
    let mock = serve_async(&p, handler).await;
    let quota_only = rk_admission::AdmissionConfig::none()
        .with_plugin(rk_admission::BuiltinPlugin::ResourceQuota, true);
    let api = Arc::new(
        pipeline(&p, mock.port, true).with_config(rk_apiserver::PipelineConfig {
            elide_noop_updates: true,
            admission: Some(rk_admission::AdmissionChain::with_config(quota_only)),
        }),
    );
    api.enable_conversion_webhooks().unwrap();
    let crd = crd_two_versions(
        ("example.com", "gadgets"),
        "Gadget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);
    let quotas = "/api/v1/namespaces/default/resourcequotas";
    let r = req(
        &api,
        Method::Post,
        quotas,
        &json!({"apiVersion": "v1", "kind": "ResourceQuota", "metadata": {"name": "q"},
            "spec": {"hard": {"configmaps": "5", "count/gadgets.example.com": "5"}}}),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);

    // A v2 create needs a request conversion to the v1 storage version.
    armed.store(true, Ordering::SeqCst);
    let api2 = Arc::clone(&api);
    let gadget = tokio::spawn(Box::pin(async move {
        let body = json!({"apiVersion": "example.com/v2", "kind": "Gadget",
            "metadata": {"name": "slow", "namespace": "default"}, "spec": {"size": 1}});
        req(
            &api2,
            Method::Post,
            "/apis/example.com/v2/namespaces/default/gadgets",
            &body,
        )
        .await
    }));
    tokio::time::timeout(Duration::from_secs(10), entered.notified())
        .await
        .expect("the gadget create reached the conversion webhook");

    let cm = json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "fast"}});
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        req(
            &api,
            Method::Post,
            "/api/v1/namespaces/default/configmaps",
            &cm,
        ),
    )
    .await
    .expect("a quota-charged write is not blocked behind a parked conversion");
    assert_eq!(r.code, 201, "{}", r.body);

    gate.notify_one();
    let r = tokio::time::timeout(Duration::from_secs(10), gadget)
        .await
        .expect("gadget create finishes once released")
        .unwrap();
    assert_eq!(r.code, 201, "{}", r.body);
    let r = req(&api, Method::Get, &format!("{quotas}/q"), &Value::Null).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        r.body["status"]["used"],
        json!({"configmaps": "1", "count/gadgets.example.com": "1"}),
        "{}",
        r.body
    );
}

/// B4 fix-forward P1-4: CR LIST refill must decode, filter, and convert rows
/// one at a time and stop once `items.len() >= limit`
/// (`staging/src/k8s.io/apiserver/pkg/storage/etcd3/store.go:1065-1079`).
/// Rows: `a` (match), `b` (miss), `c` (match), `d` (match, conversion webhook
/// rejects `d`) with `labelSelector=app=x&limit=2`. Read #1 fetches `[a, b]`
/// (1 match, 1 miss); doubled refill fetches `[c, d]`; page 1 must return
/// `200 [a, c]` with `continue` resuming after `c` (never converting `d`),
/// and page 2 reaches `d` and returns `500`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b4_fixfwd_4_cr_list_refill_does_not_convert_past_page_limit() {
    let p = pki();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_h = Arc::clone(&seen);
    let mock = serve(
        &p,
        Arc::new(move |_, review| {
            let uid = review["request"]["uid"].clone();
            for obj in review["request"]["objects"].as_array().unwrap() {
                let name = obj["metadata"]["name"].as_str().unwrap_or("").to_owned();
                seen_h.lock().unwrap().push(name.clone());
                if name == "d" {
                    return ok(json!({
                        "apiVersion": "apiextensions.k8s.io/v1",
                        "kind": "ConversionReview",
                        "response": {
                            "uid": uid,
                            "result": {"status": "Failure", "message": "webhook rejects d"}
                        }
                    }));
                }
            }
            ok(converting(review))
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();

    let group = "b4ff.example.com";
    let crd = crd_two_versions(
        (group, "widgets"),
        "Widget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);

    let v1 = format!("/apis/{group}/v1/namespaces/default/widgets");
    let v2 = format!("/apis/{group}/v2/namespaces/default/widgets");
    for (name, app) in [("a", "x"), ("b", "other"), ("c", "x"), ("d", "x")] {
        let w = json!({
            "apiVersion": format!("{group}/v1"),
            "kind": "Widget",
            "metadata": {"name": name, "namespace": "default", "labels": {"app": app}},
            "spec": {"size": 1}
        });
        let r = req(&api, Method::Post, &v1, &w).await;
        assert_eq!(r.code, 201, "create {name}: {}", r.body);
    }

    seen.lock().unwrap().clear();
    let r1 = req(
        &api,
        Method::Get,
        &format!("{v2}?labelSelector=app%3Dx&limit=2"),
        &Value::Null,
    )
    .await;
    assert_eq!(
        r1.code, 200,
        "page 1 must not convert past limit=2 (row d): {}",
        r1.body
    );
    let names: Vec<&str> = r1.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["a", "c"], "{}", r1.body);
    let tok = r1.body["metadata"]["continue"]
        .as_str()
        .expect("continue token must resume after c")
        .to_owned();
    assert!(!tok.is_empty());
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
        "in-page candidates [a, b, c] are converted before selector filtering, never row d past limit=2"
    );

    seen.lock().unwrap().clear();
    let r2 = req(
        &api,
        Method::Get,
        &format!("{v2}?labelSelector=app%3Dx&limit=2&continue={tok}"),
        &Value::Null,
    )
    .await;
    assert_eq!(r2.code, 500, "page 2 must reach d and fail: {}", r2.body);
    assert!(
        r2.body["message"]
            .as_str()
            .unwrap_or("")
            .contains("webhook rejects d"),
        "{}",
        r2.body
    );
    assert_eq!(*seen.lock().unwrap(), vec!["d".to_owned()]);
}

/// B4 R2 Blocker (a): `DELETE .../v2/.../widgets?labelSelector=app=old` must
/// evaluate `labelSelector` AFTER webhook conversion to `v2`. Stored `v1`
/// Widget `a` has `app=old`, webhook returns `app=new` in `v2`: upstream leaves
/// `a` intact (`v2` filtered LIST is empty and `GET a` still returns `200`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b4_r2_a_cr_delete_collection_filters_after_conversion() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            let desired = review["request"]["desiredAPIVersion"]
                .as_str()
                .unwrap()
                .to_owned();
            let objs: Vec<Value> = review["request"]["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let mut o = o.clone();
                    o["apiVersion"] = json!(desired);
                    if desired.ends_with("/v2")
                        && o["metadata"]["labels"]["app"].as_str() == Some("old")
                    {
                        o["metadata"]["labels"]["app"] = json!("new");
                    }
                    o
                })
                .collect();
            ok(json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "ConversionReview",
                "response": {
                    "uid": review["request"]["uid"],
                    "result": {"status": "Success"},
                    "convertedObjects": objs
                }
            }))
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();

    let group = "b4r2a.example.io";
    let crd = crd_two_versions(
        (group, "widgets"),
        "Widget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    assert_eq!(req(&api, Method::Post, CRDS, &crd).await.code, 201);

    let v1 = format!("/apis/{group}/v1/namespaces/default/widgets");
    let v2 = format!("/apis/{group}/v2/namespaces/default/widgets");
    let w = json!({
        "apiVersion": format!("{group}/v1"),
        "kind": "Widget",
        "metadata": {"name": "a", "namespace": "default", "labels": {"app": "old"}},
        "spec": {"size": 1}
    });
    assert_eq!(req(&api, Method::Post, &v1, &w).await.code, 201);

    // Filtered DeleteCollection on v2 with app=old must NOT delete `a` (which is app=new in v2).
    let del = req(
        &api,
        Method::Delete,
        &format!("{v2}?labelSelector=app%3Dold"),
        &json!({}),
    )
    .await;
    assert_eq!(del.code, 200, "{}", del.body);
    assert_eq!(
        del.body["items"].as_array().unwrap().len(),
        0,
        "DeleteCollection must not delete widget whose v2 converted label is app=new: {}",
        del.body
    );

    let list_v2 = req(
        &api,
        Method::Get,
        &format!("{v2}?labelSelector=app%3Dold"),
        &Value::Null,
    )
    .await;
    assert_eq!(list_v2.code, 200, "{}", list_v2.body);
    assert_eq!(
        list_v2.body["items"].as_array().unwrap().len(),
        0,
        "v2 filtered LIST for app=old must be empty: {}",
        list_v2.body
    );

    let get_v1 = req(&api, Method::Get, &format!("{v1}/a"), &Value::Null).await;
    assert_eq!(
        get_v1.code, 200,
        "widget `a` must still exist (200) after non-matching v2 DeleteCollection: {}",
        get_v1.body
    );
    let get_v2 = req(&api, Method::Get, &format!("{v2}/a"), &Value::Null).await;
    assert_eq!(get_v2.code, 200, "{}", get_v2.body);
    assert_eq!(get_v2.body["metadata"]["labels"]["app"], "new");
}

/// B4 R2 Blocker (b): inverse of (a) — stored `v1` Widget `a` has `app=new`,
/// conversion webhook returns `app=old` in `v2`; `GET .../v2/.../widgets?labelSelector=app=old`
/// must return `[a]`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b4_r2_b_cr_list_matches_webhook_converted_label() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            let desired = review["request"]["desiredAPIVersion"]
                .as_str()
                .unwrap()
                .to_owned();
            let objs: Vec<Value> = review["request"]["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let mut o = o.clone();
                    o["apiVersion"] = json!(desired);
                    if desired.ends_with("/v2")
                        && o["metadata"]["labels"]["app"].as_str() == Some("new")
                    {
                        o["metadata"]["labels"]["app"] = json!("old");
                    }
                    o
                })
                .collect();
            ok(json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "ConversionReview",
                "response": {
                    "uid": review["request"]["uid"],
                    "result": {"status": "Success"},
                    "convertedObjects": objs
                }
            }))
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();

    let group = "b4r2b.example.io";
    let crd = crd_two_versions(
        (group, "widgets"),
        "Widget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    assert_eq!(req(&api, Method::Post, CRDS, &crd).await.code, 201);

    let v1 = format!("/apis/{group}/v1/namespaces/default/widgets");
    let v2 = format!("/apis/{group}/v2/namespaces/default/widgets");
    let w = json!({
        "apiVersion": format!("{group}/v1"),
        "kind": "Widget",
        "metadata": {"name": "a", "namespace": "default", "labels": {"app": "new"}},
        "spec": {"size": 1}
    });
    assert_eq!(req(&api, Method::Post, &v1, &w).await.code, 201);

    let list_v2 = req(
        &api,
        Method::Get,
        &format!("{v2}?labelSelector=app%3Dold"),
        &Value::Null,
    )
    .await;
    assert_eq!(list_v2.code, 200, "{}", list_v2.body);
    let items = list_v2.body["items"].as_array().unwrap();
    assert_eq!(
        items.len(),
        1,
        "v2 LIST must match webhook-converted label app=old: {}",
        list_v2.body
    );
    assert_eq!(items[0]["metadata"]["name"], "a");
    assert_eq!(items[0]["metadata"]["labels"]["app"], "old");
    assert_eq!(items[0]["apiVersion"], format!("{group}/v2"));
}

/// B4 R2 Blocker (c): CRD `selectableFields` (`fieldSelector`) combined with
/// `labelSelector` must evaluate BOTH selectors AFTER conversion to `v2` (both
/// for LIST and for DeleteCollection).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b4_r2_c_cr_list_and_delete_collection_filter_selectable_fields_after_conversion() {
    let p = pki();
    let mock = serve(
        &p,
        Arc::new(|_, review| {
            let desired = review["request"]["desiredAPIVersion"]
                .as_str()
                .unwrap()
                .to_owned();
            let objs: Vec<Value> = review["request"]["objects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|o| {
                    let mut o = o.clone();
                    o["apiVersion"] = json!(desired);
                    if desired.ends_with("/v2") {
                        match o["metadata"]["name"].as_str() {
                            Some("a") => {
                                o["metadata"]["labels"]["app"] = json!("old");
                                o["spec"]["color"] = json!("blue");
                            }
                            Some("b") => {
                                o["metadata"]["labels"]["app"] = json!("new");
                                o["spec"]["color"] = json!("blue");
                            }
                            _ => {}
                        }
                    }
                    o
                })
                .collect();
            ok(json!({
                "apiVersion": "apiextensions.k8s.io/v1",
                "kind": "ConversionReview",
                "response": {
                    "uid": review["request"]["uid"],
                    "result": {"status": "Success"},
                    "convertedObjects": objs
                }
            }))
        }),
    )
    .await;
    let api = Arc::new(pipeline(&p, mock.port, true));
    api.enable_conversion_webhooks().unwrap();

    let group = "b4r2c.example.io";
    let schema = json!({
        "openAPIV3Schema": {
            "type": "object",
            "properties": {
                "spec": {
                    "type": "object",
                    "properties": {
                        "size": {"type": "integer"},
                        "color": {"type": "string"}
                    }
                }
            }
        }
    });
    let crd = json!({
        "apiVersion": "apiextensions.k8s.io/v1",
        "kind": "CustomResourceDefinition",
        "metadata": {"name": format!("widgets.{group}")},
        "spec": {
            "group": group,
            "scope": "Namespaced",
            "names": {"plural": "widgets", "singular": "widget", "kind": "Widget"},
            "versions": [
                {"name": "v1", "served": true, "storage": true, "schema": schema},
                {
                    "name": "v2",
                    "served": true,
                    "storage": false,
                    "schema": schema,
                    "selectableFields": [{"jsonPath": ".spec.color"}]
                }
            ],
            "conversion": conversion_spec(&mock, &ca_b64(&p))["conversion"]
        }
    });
    let r = req(&api, Method::Post, CRDS, &crd).await;
    assert_eq!(r.code, 201, "{}", r.body);

    let v1 = format!("/apis/{group}/v1/namespaces/default/widgets");
    let v2 = format!("/apis/{group}/v2/namespaces/default/widgets");
    // `a`: stored app=new, color=red -> v2 app=old, color=blue (matches query)
    // `b`: stored app=old, color=blue -> v2 app=new, color=blue (must NOT match query)
    for (name, app, color) in [("a", "new", "red"), ("b", "old", "blue")] {
        let w = json!({
            "apiVersion": format!("{group}/v1"),
            "kind": "Widget",
            "metadata": {"name": name, "namespace": "default", "labels": {"app": app}},
            "spec": {"size": 1, "color": color}
        });
        assert_eq!(req(&api, Method::Post, &v1, &w).await.code, 201);
    }

    // Combined labelSelector + selectableFields fieldSelector must return only `a`.
    let q = "labelSelector=app%3Dold&fieldSelector=spec.color%3Dblue";
    let list = req(&api, Method::Get, &format!("{v2}?{q}"), &Value::Null).await;
    assert_eq!(list.code, 200, "{}", list.body);
    let names: Vec<&str> = list.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        vec!["a"],
        "v2 LIST with labelSelector + selectableFields must match post-conversion object `a`, not `b`: {}",
        list.body
    );

    // DeleteCollection with the same query must delete `a` and leave `b` intact.
    let del = req(&api, Method::Delete, &format!("{v2}?{q}"), &json!({})).await;
    assert_eq!(del.code, 200, "{}", del.body);
    let del_names: Vec<&str> = del.body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(del_names, vec!["a"], "{}", del.body);
    assert_eq!(
        req(&api, Method::Get, &format!("{v1}/a"), &Value::Null)
            .await
            .code,
        404
    );
    assert_eq!(
        req(&api, Method::Get, &format!("{v1}/b"), &Value::Null)
            .await
            .code,
        200,
        "widget `b` must remain intact"
    );

    // Pure fieldSelector DeleteCollection for stored color=red (v2 color=blue) leaves `b` intact.
    let del_red = req(
        &api,
        Method::Delete,
        &format!("{v2}?fieldSelector=spec.color%3Dred"),
        &json!({}),
    )
    .await;
    assert_eq!(del_red.code, 200, "{}", del_red.body);
    assert_eq!(del_red.body["items"].as_array().unwrap().len(), 0);
    assert_eq!(
        req(&api, Method::Get, &format!("{v1}/b"), &Value::Null)
            .await
            .code,
        200
    );
}

/// B4 R3 Blocker (rule 2): an exact-name CR LIST authorized for Widget `a`
/// alone (`GET .../v2/namespaces/default/widgets?fieldSelector=metadata.name=a`)
/// must narrow by immutable storage identity (`metadata.name` / `metadata.namespace`,
/// taking the single-key path per upstream `registry/generic/registry/store.go:482`)
/// BEFORE webhook conversion so another object's conversion rejection (`d`)
/// never leaks as a 500 to a caller who only has permission on `a`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn b4_r3_exact_name_list_does_not_convert_unauthorized_objects() {
    struct BearerUserAuthn;
    impl rk_apiserver::Authenticator for BearerUserAuthn {
        fn authenticate<'a>(
            &'a self,
            creds: &'a rk_apiserver::Credentials<'a>,
        ) -> rk_apiserver::auth::AuthFuture<'a> {
            let auth = creds.authorization.map(str::to_owned);
            Box::pin(async move {
                match auth.as_deref() {
                    Some("Bearer admin-tok") => Ok(Identity::new("system:admin")
                        .with_group(rk_client_api::GROUP_SYSTEM_MASTERS)),
                    Some("Bearer alice-tok") => Ok(Identity::new("alice")),
                    _ => Err(rk_apiserver::ApiError::unauthorized("unauthorized")),
                }
            })
        }
    }

    struct WidgetAOnlyAuthz;
    impl Authorizer for WidgetAOnlyAuthz {
        fn authorize(&self, a: &AuthzAttributes<'_>) -> Decision {
            if a.identity.username == "system:admin" {
                return Decision::Allow;
            }
            if a.identity.username == "alice"
                && a.verb == "list"
                && a.api_group == "b4ff.example.com"
                && a.resource == "widgets"
                && a.namespace == "default"
                && a.name == "a"
            {
                Decision::Allow
            } else {
                Decision::Deny("forbidden".to_owned())
            }
        }
    }

    async fn http_req(
        addr: SocketAddr,
        token: &str,
        method: &str,
        target: &str,
        body: &Value,
    ) -> (u16, Value) {
        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let conn_task = tokio::spawn(async move {
            let _ignored = conn.await;
        });
        let raw = if body.is_null() {
            Bytes::new()
        } else {
            Bytes::from(serde_json::to_vec(body).unwrap())
        };
        let req = hyper::Request::builder()
            .method(method)
            .uri(target)
            .header("host", addr.to_string())
            .header("accept", "application/json")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .body(Full::new(raw))
            .unwrap();
        let resp = sender.send_request(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        conn_task.abort();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap_or_else(|e| {
            panic!(
                "invalid json (status {status}): {e}: {}",
                String::from_utf8_lossy(&bytes)
            )
        });
        (status, parsed)
    }

    let p = pki();
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_h = Arc::clone(&seen);
    let mock = serve(
        &p,
        Arc::new(move |_, review| {
            let uid = review["request"]["uid"].clone();
            for obj in review["request"]["objects"].as_array().unwrap() {
                let name = obj["metadata"]["name"].as_str().unwrap_or("").to_owned();
                seen_h.lock().unwrap().push(name.clone());
                if name == "d" {
                    return ok(json!({
                        "apiVersion": "apiextensions.k8s.io/v1",
                        "kind": "ConversionReview",
                        "response": {
                            "uid": uid,
                            "result": {"status": "Failure", "message": "webhook rejects d"}
                        }
                    }));
                }
            }
            ok(converting(review))
        }),
    )
    .await;

    let api = Arc::new(pipeline(&p, mock.port, true).with_authorizer(WidgetAOnlyAuthz));
    api.enable_conversion_webhooks().unwrap();
    let srv = rk_apiserver::ApiServer::new(Arc::clone(&api))
        .with_authenticator(BearerUserAuthn)
        .bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
    let addr = srv.local_addr();

    let group = "b4ff.example.com";
    let crd = crd_two_versions(
        (group, "widgets"),
        "Widget",
        &conversion_spec(&mock, &ca_b64(&p)),
    );
    let (code, body) = http_req(addr, "admin-tok", "POST", CRDS, &crd).await;
    assert_eq!(code, 201, "{body}");

    let v1 = format!("/apis/{group}/v1/namespaces/default/widgets");
    let v2 = format!("/apis/{group}/v2/namespaces/default/widgets");
    for (name, app) in [("a", "x"), ("b", "other"), ("c", "x"), ("d", "x")] {
        let w = json!({
            "apiVersion": format!("{group}/v1"),
            "kind": "Widget",
            "metadata": {"name": name, "namespace": "default", "labels": {"app": app}},
            "spec": {"size": 1}
        });
        let (code, body) = http_req(addr, "admin-tok", "POST", &v1, &w).await;
        assert_eq!(code, 201, "create {name}: {body}");
    }

    // Unrestricted list by alice is forbidden by authz (403).
    let (code, body) = http_req(addr, "alice-tok", "GET", &v2, &Value::Null).await;
    assert_eq!(code, 403, "unrestricted list must be denied: {body}");

    // Exact-name LIST for `a` by alice (authorized on `a` only) over real HTTP.
    seen.lock().unwrap().clear();
    let (code, body) = http_req(
        addr,
        "alice-tok",
        "GET",
        &format!("{v2}?fieldSelector=metadata.name%3Da"),
        &Value::Null,
    )
    .await;
    assert_eq!(
        code, 200,
        "exact-name LIST on `a` must return 200 without converting `d`: {body}"
    );
    let names: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["a"], "{body}");
    assert_eq!(body["items"][0]["apiVersion"], format!("{group}/v2"));
    assert!(body["metadata"].get("continue").is_none(), "{body}");
    assert_eq!(
        *seen.lock().unwrap(),
        vec!["a".to_owned()],
        "webhook must receive ONLY `a`, never unauthorized widgets b/c/d"
    );

    // Exact-name DeleteCollection on `a` must likewise convert ONLY `a` (never `d`).
    seen.lock().unwrap().clear();
    let (code, body) = http_req(
        addr,
        "admin-tok",
        "DELETE",
        &format!("{v2}?fieldSelector=metadata.name%3Da"),
        &json!({}),
    )
    .await;
    assert_eq!(
        code, 200,
        "exact-name DeleteCollection on `a` must not convert `d`: {body}"
    );
    let dc_names: Vec<&str> = body["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["metadata"]["name"].as_str().unwrap())
        .collect();
    assert_eq!(dc_names, vec!["a"], "{body}");
    let dc_seen = seen.lock().unwrap().clone();
    assert!(
        !dc_seen.is_empty() && dc_seen.iter().all(|n| n == "a"),
        "DeleteCollection webhook must receive ONLY `a` (list + per-item delete), got: {dc_seen:?}"
    );

    srv.shutdown().await;
}
