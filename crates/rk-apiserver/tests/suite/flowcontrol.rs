//! `flowcontrol.apiserver.k8s.io/v1` serving + the bootstrap maintenance /
//! live APF reload controller ([`ApiPipeline::with_flowcontrol`]).

use std::sync::Arc;

use rk_apf::{AUTOUPDATE_ANNOTATION, ApfConfig, ApfController, WorkEstimate};
use rk_api_flowcontrol::{FlowSchema, PriorityLevelConfiguration};
use rk_apiserver::ApiPipeline;
use rk_apiserver::flowcontrol::{MaintenanceOutcome, apf_request};
use rk_client_api::Identity;
use rk_dst::block_on;
use rk_mvcc_cacher::MvccCacher;
use rk_wire::Method;
use serde_json::{Value, json};

use crate::common::{call, json_of};

const FS: &str = "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas";
const PL: &str = "/apis/flowcontrol.apiserver.k8s.io/v1/prioritylevelconfigurations";

fn api() -> ApiPipeline<MvccCacher> {
    ApiPipeline::new(MvccCacher::new()).with_flowcontrol(Arc::new(ApfController::with_bootstrap(
        ApfConfig::default(),
    )))
}

fn fs(api: &ApiPipeline<MvccCacher>, name: &str) -> FlowSchema {
    block_on(api.lookup::<FlowSchema>("", name))
        .unwrap()
        .expect(name)
}

fn pl(api: &ApiPipeline<MvccCacher>, name: &str) -> PriorityLevelConfiguration {
    block_on(api.lookup::<PriorityLevelConfiguration>("", name))
        .unwrap()
        .expect(name)
}

/// `(FlowSchema UID, PriorityLevel UID)` headers APF stamps on a request.
fn pf_headers(
    api: &ApiPipeline<MvccCacher>,
    id: &Identity,
    verb: &str,
    target: &str,
) -> (String, String) {
    let uri: http::Uri = target.parse().unwrap();
    let info = apf_request(verb, Method::parse(verb), target, &uri, id).expect("tracked");
    let permit = block_on(
        api.flowcontrol_apf()
            .unwrap()
            .acquire(&info, WorkEstimate::single()),
    )
    .expect("admitted");
    let mut h = http::HeaderMap::new();
    permit.write_http_headers(&mut h);
    let get = |k: &str| {
        h.get(k)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    (
        get("X-Kubernetes-PF-FlowSchema-UID"),
        get("X-Kubernetes-PF-PriorityLevel-UID"),
    )
}

fn names(list: &Value) -> Vec<String> {
    let mut v: Vec<String> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["metadata"]["name"].as_str().unwrap().to_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn bootstrap_is_served_and_headers_carry_stored_uids() {
    let a = api();
    block_on(a.flowcontrol_pass(true)).unwrap();
    let (code, list) = json_of(call(&a, Method::Get, FS, &Value::Null));
    assert_eq!(code, 200);
    assert_eq!(
        names(&list),
        [
            "catch-all",
            "exempt",
            "global-default",
            "kube-controller-manager",
            "kube-scheduler",
            "kube-system-service-accounts",
            "probes",
            "service-accounts",
            "system-leader-election",
            "system-node-high",
            "system-nodes",
        ]
    );
    let (code, list) = json_of(call(&a, Method::Get, PL, &Value::Null));
    assert_eq!(code, 200);
    assert_eq!(names(&list).len(), 8);
    for item in list["items"].as_array().unwrap() {
        assert_eq!(
            item["metadata"]["annotations"][AUTOUPDATE_ANNOTATION],
            "true"
        );
    }
    let le = fs(&a, "system-leader-election");
    assert_eq!(le.metadata.generation, 1);
    let dangling = &le.status.conditions[0];
    assert_eq!(
        (dangling.type_.as_str(), dangling.status.as_str()),
        ("Dangling", "False")
    );

    // Headers carry the STORED UIDs (storage assigned them, not the
    // deterministic bootstrap placeholders).
    let admin = Identity::new("admin").with_group("system:masters");
    assert_eq!(
        pf_headers(&a, &admin, "GET", "/api/v1/namespaces"),
        (fs(&a, "exempt").metadata.uid, pl(&a, "exempt").metadata.uid)
    );
    assert_ne!(
        fs(&a, "exempt").metadata.uid,
        rk_apf::flow_schema_uid("exempt")
    );
    let sa = Identity::new("system:serviceaccount:kube-system:x")
        .with_group("system:serviceaccounts")
        .with_group("system:serviceaccounts:kube-system")
        .with_group("system:authenticated");
    let lease = "/apis/coordination.k8s.io/v1/namespaces/kube-system/leases/x";
    assert_eq!(
        pf_headers(&a, &sa, "PUT", lease),
        (
            le.metadata.uid.clone(),
            pl(&a, "leader-election").metadata.uid
        )
    );

    // Second pass: nothing to do (idempotent), no status churn.
    let rv = le.metadata.resource_version;
    assert_eq!(
        block_on(a.ensure_flowcontrol_bootstrap()).unwrap(),
        MaintenanceOutcome::default()
    );
    let again = block_on(a.reconcile_flowcontrol()).unwrap();
    assert!(!again.reloaded);
    assert_eq!(again.status_writes, 0);
    assert_eq!(
        fs(&a, "system-leader-election").metadata.resource_version,
        rv
    );
}

#[test]
fn admin_edits_follow_upstream_ensurer_rules() {
    let a = api();
    block_on(a.flowcontrol_pass(true)).unwrap();

    // Mandatory specs are fixed by validation.
    let (code, body) = json_of(call(
        &a,
        Method::Patch,
        &format!("{FS}/catch-all"),
        &json!({"spec": {"matchingPrecedence": 9999}}),
    ));
    assert_eq!(code, 422, "{body}");
    assert!(
        body["message"]
            .as_str()
            .unwrap()
            .contains("must equal the fixed value")
    );
    // ...except the exempt level's tunables.
    let (code, body) = json_of(call(
        &a,
        Method::Patch,
        &format!("{PL}/exempt"),
        &json!({"spec": {"exempt": {"nominalConcurrencyShares": 4}}}),
    ));
    assert_eq!(code, 200, "{body}");
    block_on(a.flowcontrol_pass(true)).unwrap();
    let ex = pl(&a, "exempt");
    assert_eq!(ex.spec.exempt.unwrap().nominal_concurrency_shares, Some(4));

    // A server-owned suggested object is restored...
    let (code, _) = json_of(call(
        &a,
        Method::Patch,
        &format!("{FS}/system-nodes"),
        &json!({"spec": {"matchingPrecedence": 600}}),
    ));
    assert_eq!(code, 200);
    // ...an admin-owned one (annotation false) keeps the admin spec.
    let (code, _) = json_of(call(
        &a,
        Method::Patch,
        &format!("{FS}/global-default"),
        &json!({"metadata": {"annotations": {AUTOUPDATE_ANNOTATION: "false"}},
                "spec": {"matchingPrecedence": 9800}}),
    ));
    assert_eq!(code, 200);
    // A bumped generation without the annotation is admin-owned too, and
    // the annotation is normalized to "false".
    let (code, _) = json_of(call(
        &a,
        Method::Patch,
        &format!("{FS}/probes"),
        &json!({"metadata": {"annotations": {AUTOUPDATE_ANNOTATION: null}},
                "spec": {"matchingPrecedence": 3}}),
    ));
    assert_eq!(code, 200);
    let out = block_on(a.ensure_flowcontrol_bootstrap()).unwrap();
    assert_eq!(out.updated, 2, "{out:?}");
    assert_eq!(fs(&a, "system-nodes").spec.matching_precedence, 500);
    assert_eq!(fs(&a, "global-default").spec.matching_precedence, 9800);
    let probes = fs(&a, "probes");
    assert_eq!(probes.spec.matching_precedence, 3);
    assert_eq!(
        probes.metadata.annotations.unwrap()[AUTOUPDATE_ANNOTATION],
        "false"
    );

    // Deleted bootstrap objects are recreated, with a new UID that the live
    // APF snapshot picks up.
    let old = fs(&a, "service-accounts").metadata.uid;
    let (code, _) = json_of(call(
        &a,
        Method::Delete,
        &format!("{FS}/service-accounts"),
        &Value::Null,
    ));
    assert_eq!(code, 200);
    block_on(a.flowcontrol_pass(true)).unwrap();
    let new = fs(&a, "service-accounts").metadata.uid;
    assert_ne!(new, old);
    let sa = Identity::new("system:serviceaccount:ns:x")
        .with_group("system:serviceaccounts")
        .with_group("system:authenticated");
    assert_eq!(
        pf_headers(&a, &sa, "GET", "/api/v1/namespaces/ns/pods").0,
        new
    );

    // A stale server-owned object outside the bootstrap set is removed; an
    // admin's own schema is not.
    for (name, ann) in [("stale", "true"), ("mine", "false")] {
        let (code, body) = json_of(call(
            &a,
            Method::Post,
            FS,
            &json!({"metadata": {"name": name, "annotations": {AUTOUPDATE_ANNOTATION: ann}},
                    "spec": {"priorityLevelConfiguration": {"name": "global-default"},
                             "matchingPrecedence": 5000}}),
        ));
        assert_eq!(code, 201, "{body}");
    }
    let out = block_on(a.ensure_flowcontrol_bootstrap()).unwrap();
    assert_eq!(out.deleted, 1, "{out:?}");
    assert!(
        block_on(a.lookup::<FlowSchema>("", "stale"))
            .unwrap()
            .is_none()
    );
    assert!(
        block_on(a.lookup::<FlowSchema>("", "mine"))
            .unwrap()
            .is_some()
    );
}

#[test]
fn custom_schemas_reload_live_and_report_dangling() {
    let a = api();
    block_on(a.flowcontrol_pass(true)).unwrap();
    let (code, body) = json_of(call(
        &a,
        Method::Post,
        FS,
        &json!({"metadata": {"name": "alice"},
                "spec": {"priorityLevelConfiguration": {"name": "tiny"},
                         "matchingPrecedence": 50,
                         "distinguisherMethod": {"type": "ByUser"},
                         "rules": [{"subjects": [{"kind": "User", "user": {"name": "alice"}}],
                                    "nonResourceRules": [{"verbs": ["*"], "nonResourceURLs": ["*"]}]}]}}),
    ));
    assert_eq!(code, 201, "{body}");
    let out = block_on(a.reconcile_flowcontrol()).unwrap();
    assert!(out.reloaded);
    let st = &fs(&a, "alice").status.conditions[0];
    assert_eq!(
        (st.type_.as_str(), st.status.as_str()),
        ("Dangling", "True")
    );

    let (code, body) = json_of(call(
        &a,
        Method::Post,
        PL,
        &json!({"metadata": {"name": "tiny"},
                "spec": {"type": "Limited",
                         "limited": {"nominalConcurrencyShares": 1, "borrowingLimitPercent": 0,
                                     "limitResponse": {"type": "Reject"}}}}),
    ));
    assert_eq!(code, 201, "{body}");
    let created = pl(&a, "tiny");
    let lim = created.spec.limited.unwrap();
    assert_eq!(lim.lendable_percent, Some(0), "defaulted");
    block_on(a.reconcile_flowcontrol()).unwrap();
    let alice = fs(&a, "alice");
    assert_eq!(alice.status.conditions[0].status, "False");
    assert_eq!(
        pf_headers(
            &a,
            &Identity::new("alice").with_group("system:authenticated"),
            "GET",
            "/version"
        ),
        (alice.metadata.uid, created.metadata.uid)
    );

    // Validation: unsupported verbs / a type mismatch are rejected.
    let (code, _) = json_of(call(
        &a,
        Method::Post,
        PL,
        &json!({"metadata": {"name": "bad"}, "spec": {"type": "Exempt"}}),
    ));
    assert_eq!(code, 422);
}
