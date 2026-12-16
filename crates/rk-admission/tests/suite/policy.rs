//! Dynamic admission (`rk_admission::policy`): ValidatingAdmissionPolicy,
//! MutatingAdmissionPolicy, webhook configuration validation, the
//! AdmissionReview codec, metadata immutability and bounded reinvocation.

use std::sync::Arc;

use base64::Engine as _;
use rk_admission::AdmissionOperation;
use rk_admission::policy::cache::{PolicyCache, fingerprint};
use rk_admission::policy::jsonpatch::BuiltinMergeSchema;
use rk_admission::policy::matching::MatchInputs;
use rk_admission::policy::mutating::{self, MutateInputs, MutatingPolicySet, ReinvocationTracker};
use rk_admission::policy::params::{ParamQuery, ParamSnapshot};
use rk_admission::policy::validating::{self, EvalInputs, ValidatingPolicySet};
use rk_admission::policy::webhook::{
    self, ReviewVersion, SideEffects, WebhookTarget, check_immutable_metadata, parse_webhook_url,
    request_json,
};
use rk_admission::policy::{FailurePolicy, OperationOptions, ReinvocationPolicy, RequestAttrs};
use rk_api_admissionregistration::{
    ApplyConfiguration, JSONPatch, MatchCondition, MatchResources, MutatingAdmissionPolicy,
    MutatingAdmissionPolicyBinding, MutatingAdmissionPolicyBindingSpec,
    MutatingAdmissionPolicySpec, MutatingWebhook, MutatingWebhookConfiguration, Mutation,
    NamedRuleWithOperations, ParamKind, ParamRef, Rule, RuleWithOperations, ServiceReference,
    ValidatingAdmissionPolicy, ValidatingAdmissionPolicyBinding,
    ValidatingAdmissionPolicyBindingSpec, ValidatingAdmissionPolicySpec, ValidatingWebhook,
    ValidatingWebhookConfiguration, Validation, Variable, WebhookClientConfig,
};
use rk_api_meta::ObjectMeta;
use rk_client_api::Identity;
use serde_json::{Value, json};

fn meta(name: &str) -> ObjectMeta {
    ObjectMeta {
        name: name.to_owned(),
        ..ObjectMeta::default()
    }
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| (*x).to_owned()).collect()
}

fn deployments_rule() -> RuleWithOperations {
    RuleWithOperations {
        operations: s(&["CREATE", "UPDATE"]),
        rule: Rule {
            api_groups: s(&["apps"]),
            api_versions: s(&["v1"]),
            resources: s(&["deployments"]),
            scope: None,
        },
    }
}

fn constraints() -> MatchResources {
    MatchResources {
        resource_rules: vec![NamedRuleWithOperations {
            resource_names: Vec::new(),
            rule_with_operations: deployments_rule(),
        }],
        ..MatchResources::default()
    }
}

fn req(op: AdmissionOperation) -> RequestAttrs {
    RequestAttrs {
        uid: "req-1".to_owned(),
        group: "apps".to_owned(),
        version: "v1".to_owned(),
        resource: "deployments".to_owned(),
        subresource: String::new(),
        kind: "Deployment".to_owned(),
        name: "web".to_owned(),
        namespace: "default".to_owned(),
        operation: op,
        identity: Identity::new("alice").with_group("devs"),
        dry_run: false,
        kind_gv: None,
        served_versions: Vec::new(),
        original: None,
        options: OperationOptions::Implied,
    }
}

fn deployment(replicas: i64) -> Value {
    json!({
        "apiVersion": "apps/v1", "kind": "Deployment",
        "metadata": {"name": "web", "namespace": "default", "labels": {"app": "web"}},
        "spec": {"replicas": replicas}
    })
}

fn vap(
    validations: Vec<Validation>,
    failure: Option<&str>,
    params: bool,
) -> ValidatingAdmissionPolicy {
    ValidatingAdmissionPolicy {
        metadata: meta("replica-limit"),
        spec: ValidatingAdmissionPolicySpec {
            param_kind: params.then(|| {
                Box::new(ParamKind {
                    api_version: "v1".to_owned(),
                    kind: "ConfigMap".to_owned(),
                })
            }),
            match_constraints: Some(Box::new(constraints())),
            validations,
            failure_policy: failure.map(str::to_owned),
            variables: vec![Variable {
                name: "replicas".to_owned(),
                expression: "object.spec.replicas".to_owned(),
            }],
            match_conditions: vec![MatchCondition {
                name: "not-system".to_owned(),
                expression: "!request.userInfo.username.startsWith('system:')".to_owned(),
            }],
            ..ValidatingAdmissionPolicySpec::default()
        },
        ..ValidatingAdmissionPolicy::default()
    }
}

fn validation(expr: &str, msg: &str, msg_expr: &str, reason: Option<&str>) -> Validation {
    Validation {
        expression: expr.to_owned(),
        message: msg.to_owned(),
        message_expression: msg_expr.to_owned(),
        reason: reason.map(str::to_owned),
    }
}

fn vap_binding(actions: &[&str], param: Option<ParamRef>) -> ValidatingAdmissionPolicyBinding {
    ValidatingAdmissionPolicyBinding {
        metadata: meta("replica-limit-binding"),
        spec: ValidatingAdmissionPolicyBindingSpec {
            policy_name: "replica-limit".to_owned(),
            param_ref: param.map(Box::new),
            validation_actions: s(actions),
            ..ValidatingAdmissionPolicyBindingSpec::default()
        },
        ..ValidatingAdmissionPolicyBinding::default()
    }
}

fn set_of(
    p: &ValidatingAdmissionPolicy,
    b: &ValidatingAdmissionPolicyBinding,
) -> ValidatingPolicySet {
    ValidatingPolicySet::new(
        vec![Arc::new(validating::compile_policy(p))],
        vec![validating::compile_binding(b).unwrap()],
    )
}

fn eval_vap(
    set: &ValidatingPolicySet,
    r: &RequestAttrs,
    obj: &Value,
    src: &ParamSnapshot,
) -> validating::Decisions {
    let request = request_json(r, Some(obj), None);
    let e = EvalInputs {
        inp: MatchInputs {
            req: r,
            object: Some(obj),
            old_object: None,
            namespace_labels: None,
        },
        request: &request,
        namespace_object: None,
        views: &[],
        authorizer: None,
    };
    set.evaluate(&e, src)
}

#[test]
fn vap_deny_warn_audit_message_expression_and_reason() {
    let p = vap(
        vec![validation(
            "variables.replicas <= 5",
            "too many",
            "'replicas ' + string(variables.replicas) + ' > 5'",
            Some("Forbidden"),
        )],
        None,
        false,
    );
    let r = req(AdmissionOperation::Create);
    let none = ParamSnapshot::default();

    let deny = set_of(&p, &vap_binding(&["Deny", "Audit"], None));
    let d = eval_vap(&deny, &r, &deployment(3), &none);
    assert!(d.denial.is_none() && d.warnings.is_empty());
    let d = eval_vap(&deny, &r, &deployment(9), &none);
    let st = d.denial.expect("denied").into_status();
    assert_eq!(st.code, 403);
    assert_eq!(st.reason, "Forbidden");
    assert_eq!(
        st.message,
        "ValidatingAdmissionPolicy 'replica-limit' with binding 'replica-limit-binding' denied request: replicas 9 > 5"
    );
    let (k, v) = d.audit_annotations.last().unwrap();
    assert_eq!(k, validating::VALIDATION_FAILURE_ANNOTATION);
    assert!(
        v.contains("\"expressionIndex\":0") && v.contains("Audit"),
        "{v}"
    );

    let warn = set_of(&p, &vap_binding(&["Warn"], None));
    let d = eval_vap(&warn, &r, &deployment(9), &none);
    assert!(d.denial.is_none());
    assert_eq!(
        d.warnings,
        vec!["Validation failed for ValidatingAdmissionPolicy 'replica-limit' with binding 'replica-limit-binding': replicas 9 > 5".to_owned()]
    );

    // matchConditions skip system users.
    let mut sys = r.clone();
    sys.identity = Identity::new("system:kube-controller-manager");
    assert!(
        eval_vap(&deny, &sys, &deployment(9), &none)
            .denial
            .is_none()
    );

    // Non-matching resources are untouched.
    let mut pods = r.clone();
    pods.group = String::new();
    pods.resource = "pods".to_owned();
    assert!(
        eval_vap(&deny, &pods, &deployment(9), &none)
            .denial
            .is_none()
    );
}

#[test]
fn vap_binding_validation_and_message_fallbacks() {
    for bad in [&[][..], &["Deny", "Deny"], &["Deny", "Warn"], &["Nope"]] {
        assert!(
            validating::compile_binding(&vap_binding(bad, None)).is_err(),
            "{bad:?}"
        );
    }
    // Empty / multi-line messageExpression results fall back to `message`,
    // then to `failed expression: …`.
    let p = vap(
        vec![
            validation("variables.replicas < 0", "", "'line1\\nline2'", None),
            validation("variables.replicas < 0", "static", "''", None),
        ],
        None,
        false,
    );
    let set = set_of(&p, &vap_binding(&["Warn"], None));
    let d = eval_vap(
        &set,
        &req(AdmissionOperation::Create),
        &deployment(1),
        &ParamSnapshot::default(),
    );
    assert!(
        d.warnings[0].ends_with("failed expression: variables.replicas < 0"),
        "{:?}",
        d.warnings
    );
    assert!(d.warnings[1].ends_with(": static"));
    let bad_reason = vap(
        vec![validation("true", "", "", Some("Teapot"))],
        None,
        false,
    );
    assert!(validating::compile_policy(&bad_reason).error.is_some());
}

#[test]
fn vap_failure_policy_on_errors_and_compile_errors() {
    let r = req(AdmissionOperation::Create);
    let none = ParamSnapshot::default();
    let broken = vec![validation("object.spec.nope.deeper > 1", "m", "", None)];
    let fail = set_of(
        &vap(broken.clone(), Some("Fail"), false),
        &vap_binding(&["Deny"], None),
    );
    let st = eval_vap(&fail, &r, &deployment(1), &none)
        .denial
        .unwrap()
        .into_status();
    assert_eq!(st.code, 422);
    assert!(st.message.contains("resulted in error"), "{}", st.message);
    let ignore = set_of(
        &vap(broken, Some("Ignore"), false),
        &vap_binding(&["Deny"], None),
    );
    assert!(
        eval_vap(&ignore, &r, &deployment(1), &none)
            .denial
            .is_none()
    );

    let uncompilable = vec![validation("object.spec.(", "m", "", None)];
    let p = vap(uncompilable, Some("Fail"), false);
    assert!(validating::compile_policy(&p).error.is_some());
    let set = set_of(&p, &vap_binding(&["Deny"], None));
    let st = eval_vap(&set, &r, &deployment(1), &none)
        .denial
        .unwrap()
        .into_status();
    assert!(
        st.message.contains("failed to compile policy"),
        "{}",
        st.message
    );
}

#[test]
fn vap_params_and_not_found_actions() {
    let p = vap(
        vec![validation(
            "variables.replicas <= int(params.data.maxReplicas)",
            "over the limit",
            "",
            None,
        )],
        None,
        true,
    );
    let pref = |action: Option<&str>| ParamRef {
        name: "limits".to_owned(),
        parameter_not_found_action: action.map(str::to_owned),
        ..ParamRef::default()
    };
    let r = req(AdmissionOperation::Create);
    let set = set_of(&p, &vap_binding(&["Deny"], Some(pref(Some("Deny")))));
    let inp = MatchInputs {
        req: &r,
        object: None,
        old_object: None,
        namespace_labels: None,
    };
    let queries = set.param_queries(&inp);
    assert_eq!(queries.len(), 1);
    assert_eq!(queries[0].kind, "ConfigMap");
    assert_eq!(queries[0].request_namespace, "default");

    let mut snap = ParamSnapshot::default();
    snap.insert(&queries[0], Ok(vec![json!({"data": {"maxReplicas": "4"}})]));
    assert!(eval_vap(&set, &r, &deployment(4), &snap).denial.is_none());
    assert!(eval_vap(&set, &r, &deployment(5), &snap).denial.is_some());

    let mut empty = ParamSnapshot::default();
    empty.insert(&queries[0], Ok(Vec::new()));
    let st = eval_vap(&set, &r, &deployment(1), &empty)
        .denial
        .unwrap()
        .into_status();
    assert!(st.message.contains("no params found"), "{}", st.message);
    let allow = set_of(&p, &vap_binding(&["Deny"], Some(pref(Some("Allow")))));
    assert!(
        eval_vap(&allow, &r, &deployment(100), &empty)
            .denial
            .is_none()
    );
    // A binding without paramRef for a policy with paramKind is a
    // configuration error (failurePolicy Fail).
    let missing = set_of(&p, &vap_binding(&["Deny"], None));
    assert!(
        eval_vap(&missing, &r, &deployment(1), &empty)
            .denial
            .is_some()
    );
}

fn map_policy(mutations: Vec<Mutation>, reinvocation: &str) -> MutatingAdmissionPolicy {
    MutatingAdmissionPolicy {
        metadata: meta("add-label"),
        spec: MutatingAdmissionPolicySpec {
            match_constraints: Some(Box::new(constraints())),
            mutations,
            reinvocation_policy: reinvocation.to_owned(),
            ..MutatingAdmissionPolicySpec::default()
        },
        ..MutatingAdmissionPolicy::default()
    }
}

fn map_binding() -> MutatingAdmissionPolicyBinding {
    MutatingAdmissionPolicyBinding {
        metadata: meta("add-label-binding"),
        spec: MutatingAdmissionPolicyBindingSpec {
            policy_name: "add-label".to_owned(),
            ..MutatingAdmissionPolicyBindingSpec::default()
        },
        ..MutatingAdmissionPolicyBinding::default()
    }
}

fn apply_cfg(expr: &str) -> Mutation {
    Mutation {
        patch_type: "ApplyConfiguration".to_owned(),
        apply_configuration: Some(Box::new(ApplyConfiguration {
            expression: expr.to_owned(),
        })),
        json_patch: None,
    }
}

fn json_patch(expr: &str) -> Mutation {
    Mutation {
        patch_type: "JSONPatch".to_owned(),
        apply_configuration: None,
        json_patch: Some(Box::new(JSONPatch {
            expression: expr.to_owned(),
        })),
    }
}

#[test]
fn map_apply_configuration_and_json_patch_chain() {
    let p = map_policy(
        vec![
            apply_cfg("Object{metadata: Object.metadata{labels: {'team': 'blue'}}}"),
            json_patch(
                "[JSONPatch{op: 'replace', path: '/spec/replicas', value: object.spec.replicas * 2}]",
            ),
        ],
        "IfNeeded",
    );
    let compiled = Arc::new(mutating::compile_policy(&p));
    assert!(compiled.error.is_none(), "{:?}", compiled.error);
    assert_eq!(compiled.reinvocation, ReinvocationPolicy::IfNeeded);
    let set = MutatingPolicySet::new(
        &[compiled],
        vec![mutating::compile_binding(&map_binding()).unwrap()],
    );
    assert_eq!(set.hooks().len(), 1);
    let r = req(AdmissionOperation::Create);
    let obj = deployment(2);
    let request = request_json(&r, Some(&obj), None);
    let m = MutateInputs {
        inp: MatchInputs {
            req: &r,
            object: Some(&obj),
            old_object: None,
            namespace_labels: None,
        },
        request: &request,
        namespace_object: None,
        merge_schema: &BuiltinMergeSchema,
        authorizer: None,
        defaulter: None,
    };
    let out = set.hooks()[0]
        .invoke(&obj, &m, &ParamSnapshot::default())
        .unwrap()
        .expect("mutated");
    assert_eq!(
        out["metadata"]["labels"],
        json!({"app": "web", "team": "blue"})
    );
    assert_eq!(out["spec"]["replicas"], json!(4));
    assert!(set.hooks()[0].param_query(&m.inp).is_none());
}

#[test]
fn map_failure_policy_and_invalid_specs() {
    let bad_patch = map_policy(
        vec![json_patch("[JSONPatch{op: 'remove', path: '/nope'}]")],
        "Never",
    );
    let r = req(AdmissionOperation::Create);
    let obj = deployment(1);
    let request = request_json(&r, Some(&obj), None);
    let m = MutateInputs {
        inp: MatchInputs {
            req: &r,
            object: Some(&obj),
            old_object: None,
            namespace_labels: None,
        },
        request: &request,
        namespace_object: None,
        merge_schema: &BuiltinMergeSchema,
        authorizer: None,
        defaulter: None,
    };
    let hook = |p: &MutatingAdmissionPolicy| {
        MutatingPolicySet::new(
            &[Arc::new(mutating::compile_policy(p))],
            vec![mutating::compile_binding(&map_binding()).unwrap()],
        )
        .hooks()[0]
            .clone()
    };
    let err = hook(&bad_patch)
        .invoke(&obj, &m, &ParamSnapshot::default())
        .unwrap_err();
    assert_eq!(err.status_code(), 500);
    let mut ignored = bad_patch.clone();
    ignored.spec.failure_policy = Some("Ignore".to_owned());
    assert!(
        hook(&ignored)
            .invoke(&obj, &m, &ParamSnapshot::default())
            .unwrap()
            .is_none()
    );

    // Mismatched patchType / missing mutations / bad reinvocation are
    // compile errors.
    let mut mismatched = apply_cfg("Object{}");
    mismatched.patch_type = "JSONPatch".to_owned();
    for p in [
        map_policy(vec![mismatched], "Never"),
        map_policy(Vec::new(), "Never"),
        map_policy(vec![apply_cfg("Object{}")], "Always"),
    ] {
        assert!(mutating::compile_policy(&p).error.is_some());
    }
    // Apply configurations must be objects.
    let scalar = map_policy(vec![apply_cfg("1")], "Never");
    assert!(
        hook(&scalar)
            .invoke(&obj, &m, &ParamSnapshot::default())
            .is_err()
    );
}

#[test]
fn reinvocation_is_bounded_to_one_extra_pass() {
    use ReinvocationPolicy::{IfNeeded, Never};
    // hook0 IfNeeded (no change), hook1 Never (changes) => hook0 reinvoked.
    let mut t = ReinvocationTracker::new(vec![IfNeeded, Never]);
    t.record(0, false);
    t.record(1, true);
    assert!(t.needs_reinvocation());
    assert!(t.should_invoke(1, 0));
    assert!(!t.should_invoke(1, 1));
    assert!(!t.should_invoke(2, 0));
    // Its own change never re-triggers a hook.
    let mut t = ReinvocationTracker::new(vec![IfNeeded, Never]);
    t.record(0, true);
    t.record(1, false);
    assert!(!t.needs_reinvocation());
    // Ping-pong mutators still stop after the second pass.
    let mut t = ReinvocationTracker::new(vec![IfNeeded, IfNeeded]);
    t.record(0, true);
    t.record(1, true);
    assert!(t.should_invoke(1, 0) && !t.should_invoke(1, 1));
    t.record(0, true);
    assert!(t.should_invoke(1, 1));
    t.record(1, true);
    assert!(!t.should_invoke(2, 0) && !t.should_invoke(2, 1));
}

fn client(url: Option<&str>) -> WebhookClientConfig {
    WebhookClientConfig {
        url: url.map(str::to_owned),
        service: url.is_none().then(|| {
            Box::new(ServiceReference {
                namespace: "hooks".to_owned(),
                name: "webhook".to_owned(),
                path: Some("/mutate".to_owned()),
                port: Some(8443),
            })
        }),
        ca_bundle: Some(b"pem".to_vec()),
    }
}

fn mutating_hook(name: &str) -> MutatingWebhook {
    MutatingWebhook {
        name: name.to_owned(),
        client_config: client(None),
        rules: vec![deployments_rule()],
        side_effects: Some("None".to_owned()),
        admission_review_versions: Some(s(&["v1", "v1beta1"])),
        ..MutatingWebhook::default()
    }
}

#[test]
fn webhook_configuration_validation() {
    let cfg = |hooks: Vec<MutatingWebhook>| MutatingWebhookConfiguration {
        metadata: meta("cfg"),
        webhooks: hooks,
        ..MutatingWebhookConfiguration::default()
    };
    let ok = webhook::compile_mutating(&cfg(vec![mutating_hook("a.example.com")])).unwrap();
    let h = &ok[0];
    assert_eq!(h.timeout.as_secs(), 10);
    assert_eq!(h.failure_policy, FailurePolicy::Fail);
    assert_eq!(h.review_version, ReviewVersion::V1);
    assert_eq!(h.side_effects, SideEffects::None);
    assert_eq!(h.target.server_name(), "webhook.hooks.svc");
    assert_eq!(h.target.path(), "/mutate");

    let mut variants: Vec<MutatingWebhook> = Vec::new();
    for t in [0, 31, -1] {
        let mut w = mutating_hook("t.example.com");
        w.timeout_seconds = Some(t);
        variants.push(w);
    }
    let mut w = mutating_hook("v.example.com");
    w.admission_review_versions = Some(s(&["v2"]));
    variants.push(w);
    let mut w = mutating_hook("e.example.com");
    w.admission_review_versions = None;
    variants.push(w);
    let mut w = mutating_hook("f.example.com");
    w.failure_policy = Some("Sometimes".to_owned());
    variants.push(w);
    let mut w = mutating_hook("c.example.com");
    w.client_config.url = Some("https://x".to_owned());
    variants.push(w);
    let mut w = mutating_hook("m.example.com");
    w.match_conditions = vec![MatchCondition {
        name: "bad".to_owned(),
        expression: "object.(".to_owned(),
    }];
    variants.push(w);
    let mut w = mutating_hook("s.example.com");
    w.side_effects = Some("Maybe".to_owned());
    variants.push(w);
    for w in variants {
        let name = w.name.clone();
        assert!(webhook::compile_mutating(&cfg(vec![w])).is_err(), "{name}");
    }
    assert!(
        webhook::compile_mutating(&cfg(vec![mutating_hook("d"), mutating_hook("d")]))
            .unwrap_err()
            .contains("Duplicate")
    );
    for t in [1, 30] {
        let mut w = mutating_hook("ok.example.com");
        w.timeout_seconds = Some(t);
        assert!(webhook::compile_mutating(&cfg(vec![w])).is_ok());
    }
}

#[test]
fn webhook_url_parsing() {
    assert_eq!(
        parse_webhook_url("https://127.0.0.1:8443/validate").unwrap(),
        WebhookTarget::Url {
            host: "127.0.0.1".to_owned(),
            port: 8443,
            path: "/validate".to_owned()
        }
    );
    assert_eq!(
        parse_webhook_url("https://[::1]/").unwrap(),
        WebhookTarget::Url {
            host: "::1".to_owned(),
            port: 443,
            path: "/".to_owned()
        }
    );
    assert_eq!(
        parse_webhook_url("https://hooks.example.com")
            .unwrap()
            .path(),
        "/"
    );
    for bad in [
        "http://a/",
        "https://user@a/",
        "https://a/?q=1",
        "https://a/#f",
        "https://:443/",
        "https://a:0/",
        "https://a:99999/",
        "ftp://a",
    ] {
        assert!(parse_webhook_url(bad).is_err(), "{bad}");
    }
}

fn validating_hook(versions: &[&str]) -> webhook::CompiledWebhook {
    let cfg = ValidatingWebhookConfiguration {
        metadata: meta("vcfg"),
        webhooks: vec![ValidatingWebhook {
            name: "v.example.com".to_owned(),
            client_config: client(Some("https://127.0.0.1:9/v")),
            rules: vec![deployments_rule()],
            side_effects: Some("NoneOnDryRun".to_owned()),
            admission_review_versions: Some(s(versions)),
            match_conditions: vec![MatchCondition {
                name: "only-web".to_owned(),
                expression: "object.metadata.name == 'web'".to_owned(),
            }],
            ..ValidatingWebhook::default()
        }],
        ..ValidatingWebhookConfiguration::default()
    };
    webhook::compile_validating(&cfg).unwrap().remove(0)
}

fn b64(v: &Value) -> String {
    base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(v).unwrap())
}

#[test]
fn admission_review_codec() {
    let r = req(AdmissionOperation::Update);
    let obj = deployment(2);
    let old = deployment(1);
    let request = request_json(&r, Some(&obj), Some(&old));
    assert_eq!(request["userInfo"]["groups"], json!(["devs"]));
    assert_eq!(request["options"]["kind"], "UpdateOptions");
    assert_eq!(request["oldObject"]["spec"]["replicas"], 1);
    let v = validating_hook(&["v1"]);
    let inp = MatchInputs {
        req: &r,
        object: Some(&obj),
        old_object: Some(&old),
        namespace_labels: None,
    };
    assert!(v.matches(&inp).unwrap());
    assert!(v.match_conditions_hold(&inp, &request, None).unwrap());
    let body: Value = serde_json::from_slice(&v.review_body(&request)).unwrap();
    assert_eq!(body["apiVersion"], "admission.k8s.io/v1");
    assert_eq!(body["request"]["uid"], "req-1");

    let ok = json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
        "response": {"uid": "req-1", "allowed": true, "warnings": ["w1", " "],
                     "auditAnnotations": {"k": "v"}}});
    let resp = v
        .parse_response(&serde_json::to_vec(&ok).unwrap(), "req-1")
        .unwrap();
    assert!(resp.allowed);
    assert_eq!(v.warnings(&resp), vec!["w1".to_owned()]);
    assert_eq!(
        v.audit_annotations(&resp),
        vec![("v.example.com/k".to_owned(), "v".to_owned())]
    );

    let bad = [
        json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
               "response": {"uid": "other", "allowed": true}}),
        json!({"apiVersion": "admission.k8s.io/v1beta1", "kind": "AdmissionReview",
               "response": {"uid": "req-1", "allowed": true}}),
        json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview"}),
        json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
               "response": {"uid": "req-1", "allowed": true, "patchType": "JSONPatch",
                            "patch": b64(&json!([]))}}),
    ];
    for b in bad {
        assert!(
            v.parse_response(&serde_json::to_vec(&b).unwrap(), "req-1")
                .is_err(),
            "{b}"
        );
    }
    assert!(v.parse_response(b"not json", "req-1").is_err());

    // v1beta1 is lenient about apiVersion / kind, never about the uid.
    let legacy = validating_hook(&["v1beta1"]);
    for wrong in [
        json!({"response": {"allowed": true}}),
        json!({"response": {"uid": "", "allowed": true}}),
        json!({"response": {"uid": "req-2", "allowed": true}}),
    ] {
        let e = legacy
            .parse_response(&serde_json::to_vec(&wrong).unwrap(), "req-1")
            .unwrap_err();
        assert!(e.contains("expected response.uid"), "{wrong}: {e}");
    }
    assert!(
        legacy
            .parse_response(
                &serde_json::to_vec(&json!({"response": {"uid": "x"}})).unwrap(),
                ""
            )
            .is_err(),
        "an empty request uid never verifies"
    );
    let lax = json!({"response": {"uid": "req-1", "allowed": false,
                                  "status": {"code": 200, "message": "nope"}}});
    let resp = legacy
        .parse_response(&serde_json::to_vec(&lax).unwrap(), "req-1")
        .unwrap();
    let st = legacy.denial(&resp).into_status();
    assert_eq!(st.code, 400);
    assert_eq!(
        st.message,
        "admission webhook \"v.example.com\" denied the request: nope"
    );
    let bare = legacy
        .denial(&webhook::ReviewResponse::default())
        .into_status();
    assert!(bare.message.ends_with("without explanation"));

    // Dry run: NoneOnDryRun is fine; Unknown / Some reject with 400.
    let mut dry = r.clone();
    dry.dry_run = true;
    assert!(v.check_dry_run(&dry).is_ok());
    let mut unknown = v.clone();
    unknown.side_effects = SideEffects::Unknown;
    assert_eq!(unknown.check_dry_run(&dry).unwrap_err().status_code(), 400);
    assert!(unknown.check_dry_run(&r).is_ok());
    assert!(unknown.call_failure("x").is_some());
    unknown.failure_policy = FailurePolicy::Ignore;
    assert!(unknown.call_failure("x").is_none());
    assert_eq!(unknown.hard_failure("x").status_code(), 500);
}

#[test]
fn mutating_patch_decoding() {
    let cfg = MutatingWebhookConfiguration {
        metadata: meta("cfg"),
        webhooks: vec![mutating_hook("m.example.com")],
        ..MutatingWebhookConfiguration::default()
    };
    let m = webhook::compile_mutating(&cfg).unwrap().remove(0);
    let patch = json!([{"op": "add", "path": "/metadata/labels/x", "value": "y"}]);
    let resp = json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
        "response": {"uid": "u", "allowed": true, "patchType": "JSONPatch", "patch": b64(&patch)}});
    let r = m
        .parse_response(&serde_json::to_vec(&resp).unwrap(), "u")
        .unwrap();
    assert_eq!(r.patch, Some(patch.clone()));
    for bad in [
        json!({"uid": "u", "allowed": true, "patch": b64(&patch)}),
        json!({"uid": "u", "allowed": true, "patchType": "Merge", "patch": b64(&patch)}),
        json!({"uid": "u", "allowed": true, "patchType": "JSONPatch", "patch": "!!"}),
        json!({"uid": "u", "allowed": true, "patchType": "JSONPatch"}),
    ] {
        let full = json!({"apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview", "response": bad});
        assert!(
            m.parse_response(&serde_json::to_vec(&full).unwrap(), "u")
                .is_err(),
            "{full}"
        );
    }
}

#[test]
fn immutable_metadata() {
    let before = json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": "a", "namespace": "ns", "uid": "1", "creationTimestamp": "t",
                     "resourceVersion": "7"}});
    let mut ok = before.clone();
    ok["metadata"]["labels"] = json!({"x": "y"});
    assert!(check_immutable_metadata(&before, &ok).is_ok());
    for (path, val) in [
        ("name", json!("b")),
        ("namespace", json!("other")),
        ("uid", json!("2")),
        ("creationTimestamp", json!("later")),
        ("resourceVersion", json!("8")),
    ] {
        let mut bad = before.clone();
        bad["metadata"][path] = val;
        assert!(
            check_immutable_metadata(&before, &bad)
                .unwrap_err()
                .contains(path)
        );
    }
    let mut kind = before.clone();
    kind["kind"] = json!("Secret");
    assert!(check_immutable_metadata(&before, &kind).is_err());
    assert!(check_immutable_metadata(&before, &json!([1])).is_err());
    // generateName creates may receive a name.
    let unnamed = json!({"metadata": {"generateName": "a-"}});
    let named = json!({"metadata": {"generateName": "a-", "name": "a-1"}});
    assert!(check_immutable_metadata(&unnamed, &named).is_ok());
}

#[test]
fn compiled_policy_cache_reuses_until_resource_version_changes() {
    let mut cache: PolicyCache<validating::CompiledValidatingPolicy> = PolicyCache::new(8);
    let mut p = vap(vec![validation("true", "", "", None)], None, false);
    p.metadata.uid = "uid-1".to_owned();
    p.metadata.resource_version = "10".to_owned();
    let fp = fingerprint(&p.metadata, &p.spec);
    let a = cache.get_or_compile(&p.metadata.name, &fp, || validating::compile_policy(&p));
    let b = cache.get_or_compile(&p.metadata.name, &fp, || validating::compile_policy(&p));
    assert!(Arc::ptr_eq(&a, &b));
    p.metadata.resource_version = "11".to_owned();
    let fp2 = fingerprint(&p.metadata, &p.spec);
    let c = cache.get_or_compile(&p.metadata.name, &fp2, || validating::compile_policy(&p));
    assert!(!Arc::ptr_eq(&a, &c));
    assert_eq!(cache.compiles(), 2);
    let q = ParamQuery {
        api_version: "v1".to_owned(),
        kind: "ConfigMap".to_owned(),
        namespace: String::new(),
        request_namespace: "ns".to_owned(),
        name: "x".to_owned(),
        selector: None,
    };
    assert!(q.key().contains("ConfigMap"));
}

/// A `Deny` policy whose validation fails AND whose audit annotation
/// errors under `failurePolicy: Ignore` still denies: the audit error is
/// ignored on its own, never erasing the collected validation failure.
#[test]
fn audit_annotation_error_never_erases_a_denial() {
    let mut p = vap(
        vec![validation("variables.replicas <= 5", "too many", "", None)],
        Some("Ignore"),
        false,
    );
    p.spec.audit_annotations = vec![rk_api_admissionregistration::AuditAnnotation {
        key: "boom".to_owned(),
        value_expression: "string(object.spec.missing.deeper)".to_owned(),
    }];
    let set = set_of(&p, &vap_binding(&["Deny"], None));
    let r = req(AdmissionOperation::Create);
    let d = eval_vap(&set, &r, &deployment(9), &ParamSnapshot::default());
    let st = d.denial.expect("still denied").into_status();
    assert_eq!(st.code, 422);
    assert!(
        st.message.ends_with("denied request: too many"),
        "{}",
        st.message
    );
    // Passing validation + erroring audit annotation under Ignore: allowed.
    let d = eval_vap(&set, &r, &deployment(1), &ParamSnapshot::default());
    assert!(d.denial.is_none());
    // Under Fail, the audit error itself denies when validations pass, and
    // the validation failure is still the reported one when both fail.
    p.spec.failure_policy = Some("Fail".to_owned());
    let set = set_of(&p, &vap_binding(&["Deny"], None));
    let st = eval_vap(&set, &r, &deployment(1), &ParamSnapshot::default())
        .denial
        .expect("audit error under Fail denies")
        .into_status();
    assert!(
        st.message.contains("audit annotation \"boom\""),
        "{}",
        st.message
    );
    let st = eval_vap(&set, &r, &deployment(9), &ParamSnapshot::default())
        .denial
        .unwrap()
        .into_status();
    assert!(
        st.message.ends_with("denied request: too many"),
        "{}",
        st.message
    );
}

/// `paramKind` with a binding lacking `paramRef`: evaluated once with
/// `params == null` (never a configuration error).
#[test]
fn param_kind_without_param_ref_evaluates_with_null_params() {
    let p = vap(
        vec![validation(
            "params == null",
            "params must be null",
            "",
            None,
        )],
        Some("Fail"),
        true,
    );
    let set = set_of(&p, &vap_binding(&["Deny"], None));
    let r = req(AdmissionOperation::Create);
    let d = eval_vap(&set, &r, &deployment(1), &ParamSnapshot::default());
    assert!(d.denial.is_none(), "{:?}", d.denial);
}

/// All mutations of one `MutatingAdmissionPolicy` evaluation share ONE
/// runtime cost budget: many individually cheap-enough mutations exhaust
/// it together.
#[test]
fn map_mutations_share_one_cost_budget() {
    // Each mutation stays well within its 1M per-call cap, but 300 of them
    // exceed the 10M aggregate budget shared by the whole evaluation.
    let heavy = "Object{metadata: Object.metadata{labels: {'n': string(lists.range(9000).map(x, x * 2).filter(x, x % 3 == 0).map(x, x + 1).size())}}}";
    let one = map_policy(vec![apply_cfg(heavy)], "Never");
    let p = map_policy((0..300).map(|_| apply_cfg(heavy)).collect(), "Never");
    let compiled = Arc::new(mutating::compile_policy(&p));
    assert!(compiled.error.is_none(), "{:?}", compiled.error);
    let set = MutatingPolicySet::new(
        &[compiled],
        vec![mutating::compile_binding(&map_binding()).unwrap()],
    );
    let r = req(AdmissionOperation::Create);
    let obj = deployment(1);
    let request = request_json(&r, Some(&obj), None);
    let m = MutateInputs {
        inp: MatchInputs {
            req: &r,
            object: Some(&obj),
            old_object: None,
            namespace_labels: None,
        },
        request: &request,
        namespace_object: None,
        merge_schema: &BuiltinMergeSchema,
        authorizer: None,
        defaulter: None,
    };
    let err = set.hooks()[0]
        .invoke(&obj, &m, &ParamSnapshot::default())
        .unwrap_err();
    // A single such mutation alone is fine.
    let single = MutatingPolicySet::new(
        &[Arc::new(mutating::compile_policy(&one))],
        vec![mutating::compile_binding(&map_binding()).unwrap()],
    );
    assert!(
        single.hooks()[0]
            .invoke(&obj, &m, &ParamSnapshot::default())
            .is_ok()
    );
    assert!(err.message().contains("cost"), "{}", err.message());
}

/// R3 P1-1: a syntactically invalid audit-annotation expression never
/// disables the policy's validations: under `failurePolicy: Ignore` the
/// validation denial still denies, and a passing request is allowed.
#[test]
fn uncompilable_audit_annotation_never_disables_validations() {
    let mut p = vap(
        vec![validation("variables.replicas <= 5", "too many", "", None)],
        Some("Ignore"),
        false,
    );
    p.spec.audit_annotations = vec![rk_api_admissionregistration::AuditAnnotation {
        key: "broken".to_owned(),
        value_expression: "object.spec.(".to_owned(),
    }];
    let compiled = validating::compile_policy(&p);
    assert!(compiled.error.is_none(), "{:?}", compiled.error);
    let set = set_of(&p, &vap_binding(&["Deny"], None));
    let r = req(AdmissionOperation::Create);
    let none = ParamSnapshot::default();
    let st = eval_vap(&set, &r, &deployment(9), &none)
        .denial
        .expect("validation denial survives the audit compile error")
        .into_status();
    assert!(
        st.message.ends_with("denied request: too many"),
        "{}",
        st.message
    );
    assert!(eval_vap(&set, &r, &deployment(1), &none).denial.is_none());
    // Under Fail the audit compile error itself denies a passing request,
    // while a failing validation stays the reported denial.
    p.spec.failure_policy = Some("Fail".to_owned());
    let set = set_of(&p, &vap_binding(&["Deny"], None));
    let st = eval_vap(&set, &r, &deployment(1), &none)
        .denial
        .expect("audit compile error under Fail denies")
        .into_status();
    assert!(
        st.message.contains("failed to compile audit annotation"),
        "{}",
        st.message
    );
    let st = eval_vap(&set, &r, &deployment(9), &none)
        .denial
        .unwrap()
        .into_status();
    assert!(
        st.message.ends_with("denied request: too many"),
        "{}",
        st.message
    );
}

/// R3 P1-2: with several parameter objects, a `matchConditions` error on
/// one parameter under `failurePolicy: Ignore` skips only that parameter —
/// the denial collected from an earlier parameter still denies.
#[test]
fn multi_param_match_condition_error_keeps_earlier_denials() {
    let mut p = vap(
        vec![validation(
            "variables.replicas <= int(params.data.maxReplicas)",
            "over the limit",
            "",
            None,
        )],
        Some("Ignore"),
        true,
    );
    p.spec.match_conditions.push(MatchCondition {
        name: "enabled".to_owned(),
        expression: "params.data.mode == 'on'".to_owned(),
    });
    let pref = ParamRef {
        name: "limits".to_owned(),
        ..ParamRef::default()
    };
    let r = req(AdmissionOperation::Create);
    let set = set_of(&p, &vap_binding(&["Deny"], Some(pref)));
    let inp = MatchInputs {
        req: &r,
        object: None,
        old_object: None,
        namespace_labels: None,
    };
    let queries = set.param_queries(&inp);
    assert_eq!(queries.len(), 1);
    let mut snap = ParamSnapshot::default();
    // Param 1 denies (limit 4); param 2 has no `mode`, so its
    // matchCondition errors.
    snap.insert(
        &queries[0],
        Ok(vec![
            json!({"data": {"maxReplicas": "4", "mode": "on"}}),
            json!({"data": {"maxReplicas": "100"}}),
        ]),
    );
    let st = eval_vap(&set, &r, &deployment(9), &snap)
        .denial
        .expect("param 1's denial survives param 2's matchCondition error")
        .into_status();
    assert!(
        st.message.ends_with("denied request: over the limit"),
        "{}",
        st.message
    );
    // Order-independent: the erroring parameter first.
    snap.insert(
        &queries[0],
        Ok(vec![
            json!({"data": {"maxReplicas": "100"}}),
            json!({"data": {"maxReplicas": "4", "mode": "on"}}),
        ]),
    );
    assert!(eval_vap(&set, &r, &deployment(9), &snap).denial.is_some());
    // Within limits: the erroring parameter alone is ignored.
    assert!(eval_vap(&set, &r, &deployment(2), &snap).denial.is_none());
    // Under Fail the erroring parameter fails closed.
    p.spec.failure_policy = Some("Fail".to_owned());
    let set = set_of(
        &p,
        &vap_binding(
            &["Deny"],
            Some(ParamRef {
                name: "limits".to_owned(),
                ..ParamRef::default()
            }),
        ),
    );
    let st = eval_vap(&set, &r, &deployment(2), &snap)
        .denial
        .expect("fail closed")
        .into_status();
    assert!(st.message.contains("matchConditions"), "{}", st.message);
}

/// R3 P1-5: a `MutatingAdmissionPolicy` adding UDP port 53 to a container
/// that already exposes TCP port 53 (protocol omitted) keeps both ports —
/// container `ports` merge on `(containerPort, protocol)`.
#[test]
fn map_adds_udp_port_next_to_tcp_port() {
    let p = map_policy(
        vec![apply_cfg(
            "Object{spec: Object.spec{template: Object.spec.template{spec: Object.spec.template.spec{containers: [Object.spec.template.spec.containers{name: 'dns', ports: [Object.spec.template.spec.containers.ports{containerPort: 53, protocol: 'UDP'}]}]}}}}",
        )],
        "Never",
    );
    let compiled = Arc::new(mutating::compile_policy(&p));
    assert!(compiled.error.is_none(), "{:?}", compiled.error);
    let set = MutatingPolicySet::new(
        &[compiled],
        vec![mutating::compile_binding(&map_binding()).unwrap()],
    );
    let r = req(AdmissionOperation::Create);
    let mut obj = deployment(1);
    obj["spec"]["template"] = json!({"spec": {"containers": [
        {"name": "dns", "image": "coredns", "ports": [{"containerPort": 53}]}]}});
    let request = request_json(&r, Some(&obj), None);
    let m = MutateInputs {
        inp: MatchInputs {
            req: &r,
            object: Some(&obj),
            old_object: None,
            namespace_labels: None,
        },
        request: &request,
        namespace_object: None,
        merge_schema: &BuiltinMergeSchema,
        authorizer: None,
        defaulter: None,
    };
    let out = set.hooks()[0]
        .invoke(&obj, &m, &ParamSnapshot::default())
        .unwrap()
        .expect("mutated");
    assert_eq!(
        out["spec"]["template"]["spec"]["containers"][0]["ports"],
        json!([{"containerPort": 53}, {"containerPort": 53, "protocol": "UDP"}])
    );
}

/// RC16FB-02: `request.options` carries the decoded operation options
/// (upstream `admissionreview.go` `Options: attr.GetOperationOptions()`),
/// never another operation's fields.
#[test]
fn request_options_carry_decoded_operation_options() {
    let mut r = req(AdmissionOperation::Create);
    r.dry_run = true;
    r.options = OperationOptions::Write {
        field_manager: "rc16-check".to_owned(),
        field_validation: "Strict",
        dry_run: 2,
    };
    assert_eq!(
        request_json(&r, None, None)["options"],
        json!({
            "apiVersion": "meta.k8s.io/v1",
            "kind": "CreateOptions",
            "dryRun": ["All", "All"],
            "fieldManager": "rc16-check",
            "fieldValidation": "Strict",
        })
    );
    r.operation = AdmissionOperation::Create;
    r.dry_run = false;
    r.options = OperationOptions::Write {
        field_manager: String::new(),
        field_validation: "",
        dry_run: 2,
    };
    assert_eq!(
        request_json(&r, None, None)["options"],
        json!({
            "apiVersion": "meta.k8s.io/v1",
            "kind": "CreateOptions",
            "dryRun": ["All", "All"],
        })
    );
    r.operation = AdmissionOperation::Update;
    r.dry_run = true;
    r.options = OperationOptions::Write {
        field_manager: String::new(),
        field_validation: "",
        dry_run: 0,
    };
    assert_eq!(
        request_json(&r, None, None)["options"],
        json!({
            "apiVersion": "meta.k8s.io/v1",
            "kind": "UpdateOptions",
            "dryRun": ["All"],
        })
    );
    r.operation = AdmissionOperation::Update;
    r.dry_run = false;
    r.options = OperationOptions::Write {
        field_manager: String::new(),
        field_validation: "",
        dry_run: 0,
    };
    assert_eq!(
        request_json(&r, None, None)["options"],
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "UpdateOptions"})
    );
    // Write options never leak into a DELETE.
    r.operation = AdmissionOperation::Delete;
    r.options = OperationOptions::Write {
        field_manager: "m".to_owned(),
        field_validation: "Strict",
        dry_run: 0,
    };
    assert_eq!(
        request_json(&r, None, None)["options"],
        json!({"apiVersion": "meta.k8s.io/v1", "kind": "DeleteOptions"})
    );
    let d = rk_api_meta::DeleteOptions {
        type_meta: rk_api_meta::TypeMeta {
            kind: "DeleteOptions".to_owned(),
            api_version: "v1".to_owned(),
        },
        grace_period_seconds: Some(0),
        preconditions: Some(Box::new(rk_api_meta::Preconditions {
            uid: Some("u-1".to_owned()),
            resource_version: None,
        })),
        propagation_policy: Some("Foreground".to_owned()),
        dry_run: vec!["All".to_owned()],
        ..rk_api_meta::DeleteOptions::default()
    };
    r.dry_run = true;
    r.options = OperationOptions::Delete(Box::new(d));
    assert_eq!(
        request_json(&r, None, None)["options"],
        json!({
            "apiVersion": "meta.k8s.io/v1",
            "kind": "DeleteOptions",
            "gracePeriodSeconds": 0,
            "preconditions": {"uid": "u-1"},
            "propagationPolicy": "Foreground",
            "dryRun": ["All"],
        })
    );
}

#[test]
fn match_conditions_reject_policy_variables_in_scope() {
    let mut vap = ValidatingAdmissionPolicy {
        metadata: meta("vap-mc-no-vars"),
        spec: ValidatingAdmissionPolicySpec {
            match_constraints: Some(Box::new(constraints())),
            variables: vec![Variable {
                name: "isProd".to_owned(),
                expression: "object.metadata.name == 'prod'".to_owned(),
            }],
            match_conditions: vec![MatchCondition {
                name: "uses-var".to_owned(),
                expression: "variables.isProd".to_owned(),
            }],
            validations: vec![Validation {
                expression: "variables.isProd".to_owned(),
                ..Validation::default()
            }],
            ..ValidatingAdmissionPolicySpec::default()
        },
        ..ValidatingAdmissionPolicy::default()
    };
    let compiled_vap = validating::compile_policy(&vap);
    assert!(
        compiled_vap
            .error
            .as_deref()
            .is_some_and(|e| e.contains("matchConditions")),
        "VAP matchConditions must reject variables.*: {:?}",
        compiled_vap.error
    );

    // Validations CAN still reference variables.* once matchConditions does not.
    vap.spec.match_conditions[0].expression = "object.metadata.name != 'skip'".to_owned();
    let ok_vap = validating::compile_policy(&vap);
    assert!(ok_vap.error.is_none(), "{:?}", ok_vap.error);

    let map = MutatingAdmissionPolicy {
        metadata: meta("map-mc-no-vars"),
        spec: MutatingAdmissionPolicySpec {
            match_constraints: Some(Box::new(constraints())),
            variables: vec![Variable {
                name: "isProd".to_owned(),
                expression: "object.metadata.name == 'prod'".to_owned(),
            }],
            match_conditions: vec![MatchCondition {
                name: "uses-var".to_owned(),
                expression: "variables.isProd".to_owned(),
            }],
            mutations: vec![apply_cfg(
                "Object{metadata: Object.metadata{labels: {'a': 'b'}}}",
            )],
            reinvocation_policy: "Never".to_owned(),
            ..MutatingAdmissionPolicySpec::default()
        },
        ..MutatingAdmissionPolicy::default()
    };
    let compiled_map = mutating::compile_policy(&map);
    assert!(
        compiled_map
            .error
            .as_deref()
            .is_some_and(|e| e.contains("matchConditions")),
        "MAP matchConditions must reject variables.*: {:?}",
        compiled_map.error
    );
}
