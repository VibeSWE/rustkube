//! RC16FB-02: the `AdmissionReview` a webhook receives carries the
//! operation's decoded options in `request.options`, exactly like upstream
//! `pkg/admission/plugin/webhook/request/admissionreview.go`
//! (`Options: attr.GetOperationOptions()`):
//!
//! * POST / PUT: the `CreateOptions` / `UpdateOptions` the handler decoded —
//!   the explicit `fieldManager` (never the User-Agent fallback managed
//!   fields are tracked under) and `fieldValidation` (never the server
//!   default);
//! * PATCH and server-side apply: `PatchOptions` converted like
//!   `endpoints/handlers/patch.go` `patchToCreateOptions` /
//!   `patchToUpdateOptions` (`force` dropped, the explicit manager kept);
//! * DELETE: the `DeleteOptions` from the body or the query
//!   (`propagationPolicy`, `gracePeriodSeconds`, `preconditions`), always
//!   under `meta.k8s.io/v1`;
//! * `dryRun=All` previews carry the same options, and persist nothing;
//! * a `ValidatingAdmissionPolicy` sees the same `request.options`.
//!
//! A child of [`super`], sharing its mTLS mock webhooks and helpers.

use super::*;

const UA: &str = "kubectl/v1.37.3 (linux/amd64) kubernetes/abcdef0";

async fn send(
    api: &ApiPipeline<MvccCacher>,
    method: Method,
    target: &str,
    content_type: &str,
    body: &Value,
) -> Resp {
    let raw = if body.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(body).unwrap()
    };
    let id = Identity::new("system:admin").with_group("system:masters");
    let reply = api
        .handle(&RestRequest {
            method,
            target,
            accept: "application/json",
            content_type,
            body: &raw,
            identity: &id,
            user_agent: UA,
            raw_items: false,
            if_none_match: "",
            accept_encoding: "",
        })
        .await;
    match reply {
        RestReply::Response(r) => Resp {
            code: r.code,
            body: serde_json::from_slice(&r.body).unwrap_or(Value::Null),
            warnings: r.warnings,
        },
        _ => panic!("unexpected streaming reply"),
    }
}

const JSON: &str = "application/json";
const MERGE: &str = "application/merge-patch+json";
const APPLY: &str = "application/apply-patch+yaml";

/// `request.options` of the one mutating (`/m`) and one validating (`/v`)
/// review the request at `before` calls produced; both must agree.
fn options_since(mock: &Mock, before: usize, what: &str) -> Value {
    let calls = mock.calls();
    let new = calls.get(before..).unwrap_or_default();
    let of = |path: &str| -> Vec<&Value> {
        new.iter()
            .filter(|(p, _)| p == path)
            .map(|(_, r)| &r["request"])
            .collect()
    };
    let (m, v) = (of("/m"), of("/v"));
    assert_eq!((m.len(), v.len()), (1, 1), "{what}: one call per hook");
    let (m, v) = (m.first().unwrap(), v.first().unwrap());
    assert_eq!(m["options"], v["options"], "{what}: hooks disagree");
    assert_eq!(m["operation"], v["operation"], "{what}");
    v["options"].clone()
}

fn cm_all_ops_rule() -> Value {
    json!([{"operations": ["CREATE", "UPDATE", "DELETE"], "apiGroups": [""],
            "apiVersions": ["v1"], "resources": ["configmaps"]}])
}

/// Every create / update / delete flavour, mutating and validating, on the
/// shipped REST path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_review_carries_decoded_operation_options() {
    let p = pki();
    let mock = serve(&p, Arc::new(|_, review| ok(allow(review)))).await;
    let api = pipeline(&p, mock.port, true);
    let ca = ca_b64(&p);
    let extra = json!({"rules": cm_all_ops_rule()});
    api.set_mutating_webhook_configurations(&[mutating(
        "m",
        vec![webhook(
            "m.example.com",
            url_client(&mock, "/m", &ca),
            &extra,
        )],
    )])
    .unwrap();
    api.set_validating_webhook_configurations(&[validating(
        "v",
        vec![webhook(
            "v.example.com",
            url_client(&mock, "/v", &ca),
            &extra,
        )],
    )])
    .unwrap();

    // POST: CreateOptions with the explicit manager and validation.
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Post,
        &format!("{CMS}?fieldManager=rc16-check&fieldValidation=Strict"),
        JSON,
        &cm("created", &json!({"a": "1"})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "create"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "rc16-check", "fieldValidation": "Strict"})
    );

    // POST without options: no User-Agent manager, no default validation.
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Post,
        CMS,
        JSON,
        &cm("plain", &json!({"a": "1"})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        r.body["metadata"]["managedFields"][0]["manager"], "kubectl",
        "managed fields still track the User-Agent fallback"
    );
    assert_eq!(
        options_since(&mock, n, "create without options"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions"})
    );

    // Server-side apply creating: PatchOptions -> CreateOptions.
    let applied = json!({"apiVersion": "v1", "kind": "ConfigMap",
        "metadata": {"name": "applied", "namespace": "default"}, "data": {"k": "1"}});
    let apply_target =
        format!("{CMS}/applied?fieldManager=rc16-check&fieldValidation=Strict&force=true");
    let n = mock.calls().len();
    let r = send(&api, Method::Patch, &apply_target, APPLY, &applied).await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "apply create"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions",
               "fieldManager": "rc16-check", "fieldValidation": "Strict"})
    );

    // Server-side apply updating: PatchOptions -> UpdateOptions (`force`
    // is not an UpdateOptions field).
    let mut changed = applied.clone();
    changed["data"]["k"] = json!("2");
    let n = mock.calls().len();
    let r = send(&api, Method::Patch, &apply_target, APPLY, &changed).await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "apply update"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldManager": "rc16-check", "fieldValidation": "Strict"})
    );

    // PUT: UpdateOptions with only what the client gave.
    let mut put = r.body.clone();
    put["data"]["k"] = json!("3");
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Put,
        &format!("{CMS}/applied?fieldValidation=Ignore"),
        JSON,
        &put,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "update"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldValidation": "Ignore"})
    );

    // Merge PATCH: PatchOptions -> UpdateOptions.
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Patch,
        &format!("{CMS}/applied?fieldManager=patcher&fieldValidation=Warn"),
        MERGE,
        &json!({"data": {"p": "1"}}),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "merge patch"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions",
               "fieldManager": "patcher", "fieldValidation": "Warn"})
    );
    let rv_before_dry = r.body["metadata"]["resourceVersion"].clone();

    // dryRun=All: the same options plus dryRun, and nothing persists.
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Post,
        &format!("{CMS}?dryRun=All&fieldManager=rc16-check&fieldValidation=Strict"),
        JSON,
        &cm("dry", &json!({})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "dry-run create"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "CreateOptions", "dryRun": ["All"],
               "fieldManager": "rc16-check", "fieldValidation": "Strict"})
    );
    let mut dry_apply = applied.clone();
    dry_apply["data"]["k"] = json!("dry");
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Patch,
        &format!("{apply_target}&dryRun=All"),
        APPLY,
        &dry_apply,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "dry-run apply update"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions", "dryRun": ["All"],
               "fieldManager": "rc16-check", "fieldValidation": "Strict"})
    );
    let r = send(&api, Method::Get, &format!("{CMS}/dry"), JSON, &Value::Null).await;
    assert_eq!(r.code, 404, "dry-run create never persists");
    let r = send(
        &api,
        Method::Get,
        &format!("{CMS}/applied"),
        JSON,
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(r.body["metadata"]["resourceVersion"], rv_before_dry);
    assert_eq!(r.body["data"]["k"], "3", "dry-run apply never persists");
    let uid = r.body["metadata"]["uid"].as_str().unwrap().to_owned();

    // Dry-run DELETE from the query: DeleteOptions, nothing deleted.
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Delete,
        &format!(
            "{CMS}/applied?dryRun=All&propagationPolicy=Foreground&gracePeriodSeconds=5&uid={uid}"
        ),
        JSON,
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "dry-run delete"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions",
               "gracePeriodSeconds": 5, "preconditions": {"uid": uid},
               "propagationPolicy": "Foreground", "dryRun": ["All"]})
    );
    let r = send(
        &api,
        Method::Get,
        &format!("{CMS}/applied"),
        JSON,
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "dry-run delete never deletes: {}", r.body);

    // DELETE with a DeleteOptions body: propagation, grace period and the
    // UID precondition, re-labelled meta.k8s.io/v1.
    let n = mock.calls().len();
    let r = send(
        &api,
        Method::Delete,
        &format!("{CMS}/applied"),
        JSON,
        &json!({"apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions",
                "propagationPolicy": "Background", "gracePeriodSeconds": 0,
                "preconditions": {"uid": uid}}),
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
    assert_eq!(
        options_since(&mock, n, "delete"),
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions",
               "gracePeriodSeconds": 0, "preconditions": {"uid": uid},
               "propagationPolicy": "Background"})
    );
    let r = send(
        &api,
        Method::Get,
        &format!("{CMS}/applied"),
        JSON,
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 404, "{}", r.body);
}

/// The CEL `request` variable of a `ValidatingAdmissionPolicy` carries the
/// same `request.options`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_policy_sees_decoded_operation_options() {
    let p = pki();
    let api = pipeline(&p, 1, true);
    let policy: ValidatingAdmissionPolicy = decode(&json!({
        "metadata": {"name": "options"},
        "spec": {
            "failurePolicy": "Fail",
            "matchConstraints": {"resourceRules": cm_all_ops_rule()},
            "validations": [
                {"expression": "!has(request.options.fieldManager) || request.options.fieldManager != 'blocked'",
                 "message": "blocked manager"},
                {"expression": "!has(request.options.propagationPolicy) || request.options.propagationPolicy != 'Orphan'",
                 "message": "orphaning refused"},
                {"expression": "request.operation != 'UPDATE' || request.options.kind == 'UpdateOptions'",
                 "message": "update options kind"}
            ]
        }
    }));
    let binding: ValidatingAdmissionPolicyBinding = decode(&json!({
        "metadata": {"name": "options-binding"},
        "spec": {"policyName": "options", "validationActions": ["Deny"]}
    }));
    api.set_validating_admission_policies(&[policy], &[binding])
        .unwrap();

    let r = send(
        &api,
        Method::Post,
        &format!("{CMS}?fieldManager=blocked"),
        JSON,
        &cm("x", &json!({})),
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("blocked manager"),
        "{}",
        r.body
    );
    let r = send(
        &api,
        Method::Post,
        &format!("{CMS}?fieldManager=fine"),
        JSON,
        &cm("x", &json!({})),
    )
    .await;
    assert_eq!(r.code, 201, "{}", r.body);
    let r = send(
        &api,
        Method::Patch,
        &format!("{CMS}/x?fieldManager=blocked"),
        MERGE,
        &json!({"data": {"a": "1"}}),
    )
    .await;
    assert_eq!(
        r.code, 422,
        "merge PATCH options reach the policy: {}",
        r.body
    );
    let r = send(
        &api,
        Method::Delete,
        &format!("{CMS}/x?propagationPolicy=Orphan"),
        JSON,
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 422, "{}", r.body);
    assert!(
        r.body["message"]
            .as_str()
            .unwrap()
            .contains("orphaning refused"),
        "{}",
        r.body
    );
    let r = send(
        &api,
        Method::Delete,
        &format!("{CMS}/x"),
        JSON,
        &Value::Null,
    )
    .await;
    assert_eq!(r.code, 200, "{}", r.body);
}
